"""Phase V5-2 — Covert Desktop Spyware ('Umber Finch' v1 & v2) & Bounded Electron ASAR Inspector.

Detects hidden encrypted sidecars and zero-disk covert spyware inside validly signed desktop apps:
  1. Bounded Electron `.asar` parser rejecting `../` traversal, symlinks, and out-of-bounds
     offsets, degrading `NOT_OBSERVED -> UNKNOWN` whenever any entry is omitted or rejected.
  2. Generalized Umber Finch v1 & v2 `SidecarEntropyAnalyzer`:
     - v1 opaque uniform ciphertext sidecars (`>= 4 KiB`, `H >= 7.85`, `chi2 < 350`)
     - v2 chunk aggregates (`>= 16 KiB` total across split opaque chunks)
     - v2 PNG pre-`IEND` ancillary chunks (`>= 8 KiB`) and post-`IEND` trailers (`>= 4 KiB`)
     - v2 JPEG `APPn`/`COM` payloads (`>= 8 KiB`) and post-`EOI` trailers (`>= 4 KiB`)
     - v2 WASM encrypted custom sections (`>= 4 KiB`)
     - v2 `>= 16 KiB` decoded base64 / hex ciphertext blobs
     - Zero-FP exemptions for legitimate PNG, JPEG, WASM, Chromium `.pak`, ICU `icudtl.dat`,
       `.woff2`, V8 snapshots, SQLite, and Mach-O/ELF/PE executables.
  3. 5-Cluster Convergence Scoring (`0..100`) + Zero-Disk RAM Override:
     - `COVERT_UNLOCK_CLUSTER` (max 35)
     - `ANTI_ANALYSIS_CLUSTER` (max 25; capped `<= 30` if static-only to avoid IDE/tool FPs)
     - `HOST_ENUM_CLUSTER` (max 20)
     - `COVERT_EXFIL_CLUSTER` (max 15)
     - `LOG_BUNDLE_FORENSICS` (max 10)
     - `+15` multi-cluster synergy (`>= 3` clusters), capped at `100`
     - Zero-Disk RAM Override elevating RAM-only port-`7890` + host-profiling bursts to HIGH/CRITICAL.
  4. `run_targeted_osint_audit()`: read-only targeted forensic scan for Tier-2 OSINT IOCs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import posixpath
import re
import stat
import struct
import time
import zlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from karak import device_ports, evidence, ledger, surface
from karak.adapters import host_os
from karak.device_ports import CodeSignInfo, sanitize_telemetry_text
from karak.evidence import CheckState

# ---------------------------------------------------------------------------
# Constants & Bounds
# ---------------------------------------------------------------------------

MAX_ASAR_HEADER_BYTES = 16 * 1024 * 1024
MAX_ASAR_ENTRIES = 20_000
MAX_ASAR_MEMBER_BYTES = 8 * 1024 * 1024
MAX_SIDECAR_READ_BYTES = 16 * 1024 * 1024
MAX_LOG_READ_BYTES = 4 * 1024 * 1024
MAX_BUNDLE_FILES = 10_000

OPAQUE_MIN_BYTES = 4096  # >= 4 KiB v1 opaque ciphertext
CHUNK_ITEM_MIN_BYTES = 1024
CHUNK_AGGREGATE_MIN_BYTES = 16 * 1024  # >= 16 KiB aggregate
PNG_PRE_IEND_MIN_BYTES = 8 * 1024  # >= 8 KiB ancillary chunk
PNG_POST_IEND_MIN_BYTES = 4096
JPEG_SEGMENT_MIN_BYTES = 8 * 1024
JPEG_POST_EOI_MIN_BYTES = 4096
WASM_CUSTOM_MIN_BYTES = 4096
ENCODED_BLOB_MIN_DECODED_BYTES = 16 * 1024  # >= 16 KiB decoded base64/hex

ENTROPY_CIPHERTEXT_THRESHOLD = 7.85
CHI2_CIPHERTEXT_THRESHOLD = 350.0
CHUNK_ENTROPY_THRESHOLD = 7.75
CHUNK_CHI2_THRESHOLD = 375.0

_STANDARD_PNG_CHUNKS = frozenset({
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA",
    b"iCCP", b"sBIT", b"sRGB", b"iTXt", b"tEXt", b"zTXt", b"bKGD",
    b"hIST", b"pHYs", b"sPLT", b"tIME", b"acTL", b"fcTL", b"fdAT", b"eXIf",
})

_STANDARD_WASM_DEBUG_SECTIONS = frozenset({
    "name", "sourceMappingURL", "producers", "dylink.0", "linking",
    "target_features", "external_debug_info",
})

_DECRYPT_PRIMITIVES = (
    "createDecipheriv",
    "subtle.decrypt",
    "AES-GCM",
    "aes-256-gcm",
    "ChaCha20",
    "WebAssembly.instantiate",
    "process.dlopen",
    "vm.runInNewContext",
    "new Function",
)

_REMOTE_UNLOCK_TOKENS = (
    "device_check_token",
    "attestation_token",
    "unlock_payload",
    "remote_unlock",
    "setTimeout",
)

_ANTI_ANALYSIS_TOOLS = (
    "mitmproxy",
    "Proxyman",
    "Charles",
    "Burp",
    "Clash",
    "ClashX",
    "Surge",
    "Wireshark",
    "Frida",
    "lldb",
    "Hopper",
    "IDA",
    "Ghidra",
    "Little Snitch",
    "LuLu",
)

_ANTI_DEBUG_APIS = (
    "PT_DENY_ATTACH",
    "P_TRACED",
    "TracerPid",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
)

_HOST_PROFILING_CMDS = (
    "ioreg",
    "system_profiler",
    "sysctl",
    "ifconfig",
    "arp",
    "scutil",
    "networksetup",
    "diskutil",
    "csrutil",
    "spctl",
    "/etc/hosts",
    "sw_vers",
    "whoami",
    "ps ",
    "wmic",
    "systeminfo",
    "ipconfig",
)

_LOG_ARTIFACT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("log_port_7890_probe", re.compile(r"ECONNREFUSED[^\n]{0,40}127\.0\.0\.1:(?:7890|1080|8888|9090|27042)", re.I)),
    ("log_device_check_token", re.compile(r"\b(?:device_check_token|attestation_token|unlock_payload)\b", re.I)),
    ("log_sidecar_load", re.compile(r"(?:umber[-_]?finch|sidecar[^\n]{0,40}(?:decrypt|unlock|load\s+err))", re.I)),
)

_BASE64_RUN_RE = re.compile(rb"[A-Za-z0-9+/]{21000,}={0,2}")
_HEX_RUN_RE = re.compile(rb"(?:[0-9a-fA-F]{2}){16384,}")

GENERIC_ARTIFACT_DENYLIST = frozenset({
    "package.json",
    "package-lock.json",
    "index.js",
    "index.ts",
    "main.js",
    "main.py",
    "app.js",
    "readme.md",
    "license",
    "config.json",
    "settings.json",
    "manifest.json",
    "info.plist",
    "icudtl.dat",
    "resources.pak",
})


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

SPYWARE_INSPECTOR_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS spyware_app_baselines(
        app_id TEXT PRIMARY KEY,
        bundle_path TEXT NOT NULL,
        bundle_manifest_sha256 TEXT NOT NULL,
        sidecar_set_json TEXT NOT NULL,
        signing_id TEXT NOT NULL DEFAULT '',
        team_id TEXT NOT NULL DEFAULT '',
        last_score INTEGER NOT NULL DEFAULT 0,
        recorded_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS spyware_scan_reports(
        report_id TEXT PRIMARY KEY,
        app_id TEXT NOT NULL,
        bundle_manifest_sha256 TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        risk_tier TEXT NOT NULL,
        clusters_json TEXT NOT NULL,
        coverage_state TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        scanned_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS spyware_sidecar_artifacts(
        artifact_sha256 TEXT PRIMARY KEY,
        app_id TEXT NOT NULL,
        rel_path TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        entropy REAL NOT NULL,
        chi2 REAL NOT NULL,
        opaque_flag INTEGER NOT NULL,
        first_seen_ts INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS spyware_allowlist_rules(
        rule_id TEXT PRIMARY KEY,
        app_id TEXT NOT NULL,
        artifact_sha256 TEXT NOT NULL,
        reason TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )""",
)


def ensure_spyware_inspector_tables(db: ledger.DB) -> None:
    for stmt in SPYWARE_INSPECTOR_SCHEMA:
        db.execute(stmt)
    if not db.in_transaction:
        db.commit()


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AsarEntryMeta:
    rel_path: str
    offset: int
    size: int
    unpacked: bool = False


@dataclass(frozen=True)
class AsarParseResult:
    archive_path: str
    data_base_offset: int
    entries: tuple[AsarEntryMeta, ...]
    rejected_entries: tuple[str, ...]
    omitted_files: int
    omitted_reasons: tuple[str, ...]
    check_state: CheckState


@dataclass(frozen=True)
class SidecarEntropyProfile:
    rel_path: str
    size_bytes: int
    sha256: str
    detected_magic: str  # png | jpeg | wasm | pak | icu | woff2 | v8_snap | macho | elf | pe | sqlite | text | unknown | mismatch
    detection_kind: str  # "" | OPAQUE_CIPHERTEXT_SIDECAR | CHUNKED_OPAQUE_SIDECAR_AGGREGATE | PNG_PRE_IEND_ANCILLARY_STEGO | PNG_POST_IEND_TRAILER | JPEG_APPN_COM_STEGO | JPEG_POST_EOI_TRAILER | WASM_ENCRYPTED_CUSTOM_SECTION | ENCODED_CIPHERTEXT_BLOB
    polyglot_tail_bytes: int
    stego_payload_bytes: int
    shannon_entropy: float
    chi_square_uniformity: float
    zlib_compress_ratio: float
    opaque_ciphertext_flag: bool
    is_chunk_candidate: bool = False
    cross_ref_primitives: tuple[str, ...] = ()
    outside_bundle: bool = False


@dataclass(frozen=True)
class RuntimeSpywareTelemetry:
    localhost_probe_ports: tuple[int, ...] = ()
    honeypot_hit: bool = False
    profiling_commands_observed: tuple[str, ...] = ()
    post_login_egress_burst: bool = False
    telemetry_opt_out_disabled: bool = False
    anti_analysis_runtime_hits: tuple[str, ...] = ()


@dataclass(frozen=True)
class SpywareClusterHit:
    cluster_id: str  # COVERT_UNLOCK_CLUSTER | ANTI_ANALYSIS_CLUSTER | HOST_ENUM_CLUSTER | COVERT_EXFIL_CLUSTER | LOG_BUNDLE_FORENSICS
    points: int
    confidence: float
    indicators: tuple[str, ...]


@dataclass(frozen=True)
class SpywareAppReport:
    app_id: str
    bundle_path: str
    app_support_path: str
    bundle_manifest_sha256: str
    codesign: CodeSignInfo | None
    sidecars: tuple[SidecarEntropyProfile, ...]
    cluster_hits: tuple[SpywareClusterHit, ...]
    risk_score: int  # 0..100
    risk_tier: str  # LOW | MODERATE | HIGH | CRITICAL_COVERT_SPYWARE
    zero_disk_ram_override: bool
    static_anti_analysis_capped: bool
    coverage_state: CheckState
    omitted_files: int
    omitted_reasons: tuple[str, ...]
    evidence_id: str
    scanned_at: int


@dataclass(frozen=True)
class OsintAuditResult:
    artifact_name: str
    rejected_generic: bool
    check_state: CheckState
    matched_paths: tuple[str, ...]
    reports: tuple[SpywareAppReport, ...]
    omitted_files: int
    omitted_reasons: tuple[str, ...]
    evidence_id: str
    ts: int


# ---------------------------------------------------------------------------
# Statistical Entropy & Chi-Square Math
# ---------------------------------------------------------------------------

def compute_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = float(len(data))
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def compute_chi_square_uniformity(data: bytes) -> float:
    """256-bin Pearson chi-square uniformity statistic against uniform byte distribution."""
    n = len(data)
    if n == 0:
        return float("inf")
    expected = n / 256.0
    counts = Counter(data)
    chi2 = 0.0
    for b in range(256):
        diff = counts.get(b, 0) - expected
        chi2 += (diff * diff) / expected
    return chi2


def compute_zlib_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[: min(len(data), 131_072)]
    comp = zlib.compress(sample, level=6)
    return len(comp) / float(len(sample))


def _is_uniform_ciphertext(
    data: bytes,
    *,
    min_entropy: float = ENTROPY_CIPHERTEXT_THRESHOLD,
    max_chi2: float = CHI2_CIPHERTEXT_THRESHOLD,
) -> tuple[bool, float, float, float]:
    if not data:
        return False, 0.0, float("inf"), 0.0
    ent = compute_shannon_entropy(data)
    chi2 = compute_chi_square_uniformity(data)
    zratio = compute_zlib_ratio(data)
    is_ct = ent >= min_entropy and chi2 < max_chi2 and zratio >= 0.98
    return is_ct, ent, chi2, zratio


# ---------------------------------------------------------------------------
# 1. Bounded Electron `.asar` Parser
# ---------------------------------------------------------------------------

def build_asar_bytes(files: dict[str, bytes], *, raw_tree_override: dict[str, Any] | None = None) -> bytes:
    """Deterministic Chromium Pickle `.asar` builder (useful for offline fixtures & verification)."""
    payload = bytearray()
    if raw_tree_override is not None:
        header_obj = raw_tree_override
    else:
        root_files: dict[str, Any] = {}
        for rel_path, content in sorted(files.items()):
            parts = [p for p in rel_path.split("/") if p]
            cur = root_files
            for seg in parts[:-1]:
                node = cur.setdefault(seg, {"files": {}})
                cur = node["files"]
            offset = len(payload)
            payload.extend(content)
            cur[parts[-1]] = {"size": len(content), "offset": str(offset)}
        header_obj = {"files": root_files}

    json_bytes = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(json_bytes) % 4)) % 4
    padded_json = json_bytes + (b"\x00" * pad)
    header_string_pickle_size = 4 + len(padded_json)
    header_pickle_size = 4 + header_string_pickle_size
    prefix = struct.pack("<IIII", 4, header_pickle_size, header_string_pickle_size, len(json_bytes))
    return prefix + padded_json + bytes(payload)


def _is_unsafe_asar_segment(name: str) -> bool:
    if not name or name in {".", ".."}:
        return True
    if "/" in name or "\\" in name or "\x00" in name:
        return True
    if name.startswith("~"):
        return True
    return False


def _read_fd_exact_or_bounded(fd: int, max_bytes: int) -> bytes:
    """Loop `os.read()` until EOF or `max_bytes` bytes have been read."""
    chunks: list[bytes] = []
    remaining = max_bytes
    while remaining > 0:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def parse_asar_archive(
    archive_path: Path | str,
    *,
    max_entries: int = MAX_ASAR_ENTRIES,
    max_member_bytes: int = MAX_ASAR_MEMBER_BYTES,
) -> AsarParseResult:
    """Safely parse an Electron `.asar` archive rejecting traversal, symlinks, and OOB offsets."""
    resolved = host_os.ensure_not_private_path(archive_path)
    p = Path(archive_path)
    if p.is_symlink():
        return AsarParseResult(
            archive_path=str(resolved),
            data_base_offset=0,
            entries=(),
            rejected_entries=("archive_is_symlink",),
            omitted_files=1,
            omitted_reasons=("symlink_archive_rejected",),
            check_state=CheckState.UNKNOWN,
        )

    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(resolved), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return AsarParseResult(
                str(resolved), 0, (), ("not_regular_file",), 1, ("not_regular_file",), CheckState.UNKNOWN
            )
        file_size = st.st_size
        if file_size < 16:
            return AsarParseResult(
                str(resolved), 0, (), ("truncated_asar_header",), 1, ("truncated_asar_header",), CheckState.UNKNOWN
            )
        prefix = _read_fd_exact_or_bounded(fd, 16)
        if len(prefix) < 16:
            return AsarParseResult(
                str(resolved), 0, (), ("truncated_asar_header",), 1, ("truncated_asar_header",), CheckState.UNKNOWN
            )
        _outer_size, header_pickle_size, _str_pickle_size, json_len = struct.unpack("<IIII", prefix)
        data_base = 8 + header_pickle_size
        if (
            json_len == 0
            or json_len > MAX_ASAR_HEADER_BYTES
            or header_pickle_size > MAX_ASAR_HEADER_BYTES
            or 16 + json_len > file_size
            or data_base > file_size
        ):
            return AsarParseResult(
                str(resolved), 0, (), ("invalid_asar_header_bounds",), 1, ("invalid_asar_header_bounds",), CheckState.UNKNOWN
            )
        raw_json = _read_fd_exact_or_bounded(fd, json_len)
        if len(raw_json) < json_len:
            return AsarParseResult(
                str(resolved), 0, (), ("truncated_asar_json",), 1, ("truncated_asar_json",), CheckState.UNKNOWN
            )
    except OSError:
        return AsarParseResult(
            str(resolved), 0, (), ("unreadable_asar",), 1, ("unreadable_asar",), CheckState.UNKNOWN
        )
    finally:
        if fd >= 0:
            os.close(fd)

    try:
        root_doc = json.loads(raw_json.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return AsarParseResult(
            str(resolved), 0, (), ("malformed_asar_json",), 1, ("malformed_asar_json",), CheckState.UNKNOWN
        )
    if not isinstance(root_doc, dict) or not isinstance(root_doc.get("files"), dict):
        return AsarParseResult(
            str(resolved), 0, (), ("missing_asar_files_root",), 1, ("missing_asar_files_root",), CheckState.UNKNOWN
        )

    entries: list[AsarEntryMeta] = []
    rejected: list[str] = []
    reasons: set[str] = set()
    omitted = 0

    stack: list[tuple[str, dict[str, Any]]] = [("", root_doc["files"])]
    while stack:
        prefix_dir, mapping = stack.pop()
        for raw_name in sorted(mapping.keys(), reverse=True):
            node = mapping[raw_name]
            if not isinstance(raw_name, str) or not isinstance(node, dict):
                omitted += 1
                reasons.add("malformed_entry")
                rejected.append(str(raw_name))
                continue
            if _is_unsafe_asar_segment(raw_name):
                omitted += 1
                reasons.add("path_traversal_rejected")
                rejected.append(f"{prefix_dir}/{raw_name}".lstrip("/"))
                continue
            rel = f"{prefix_dir}/{raw_name}" if prefix_dir else raw_name
            norm = posixpath.normpath(rel)
            if norm.startswith(("..", "/")) or surface.is_private_path(norm):
                omitted += 1
                reasons.add("path_traversal_rejected")
                rejected.append(rel)
                continue
            if "link" in node:
                omitted += 1
                reasons.add("symlink_entry_rejected")
                rejected.append(rel)
                continue
            if "files" in node and isinstance(node["files"], dict):
                stack.append((norm, node["files"]))
                continue
            if len(entries) >= max_entries:
                omitted += 1
                reasons.add("max_entries_cap")
                continue

            unpacked = bool(node.get("unpacked", False))
            raw_size = node.get("size", -1)
            raw_offset = node.get("offset", "0") if not unpacked else "0"
            try:
                size_i = int(raw_size)
                off_i = int(raw_offset)
            except (TypeError, ValueError):
                omitted += 1
                reasons.add("invalid_offset_or_size")
                rejected.append(norm)
                continue
            if size_i < 0 or off_i < 0:
                omitted += 1
                reasons.add("negative_offset_or_size")
                rejected.append(norm)
                continue
            if not unpacked and (data_base + off_i + size_i > file_size):
                omitted += 1
                reasons.add("oob_offset_rejected")
                rejected.append(norm)
                continue
            if size_i > max_member_bytes:
                omitted += 1
                reasons.add("member_oversize")
                continue
            entries.append(AsarEntryMeta(rel_path=norm, offset=off_i, size=size_i, unpacked=unpacked))

    state = evidence.degrade_check_state(CheckState.NOT_OBSERVED, omitted=omitted)
    return AsarParseResult(
        archive_path=str(resolved),
        data_base_offset=data_base,
        entries=tuple(entries),
        rejected_entries=tuple(rejected),
        omitted_files=omitted,
        omitted_reasons=tuple(sorted(reasons)),
        check_state=state,
    )


def read_asar_member(
    parse_result: AsarParseResult,
    entry: AsarEntryMeta,
    *,
    max_bytes: int = MAX_ASAR_MEMBER_BYTES,
) -> bytes | None:
    """Safely read one validated `.asar` member with `O_NOFOLLOW` and strict bounds."""
    if entry.unpacked or entry.size > max_bytes or entry.offset < 0 or entry.size < 0:
        return None
    resolved = host_os.ensure_not_private_path(parse_result.archive_path)
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(resolved), flags)
        st = os.fstat(fd)
        abs_off = parse_result.data_base_offset + entry.offset
        if abs_off + entry.size > st.st_size:
            return None
        os.lseek(fd, abs_off, os.SEEK_SET)
        data = _read_fd_exact_or_bounded(fd, entry.size)
        return data if len(data) == entry.size else None
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


# ---------------------------------------------------------------------------
# 2. Generalized Umber Finch v1 & v2 `SidecarEntropyAnalyzer`
# ---------------------------------------------------------------------------

def _read_leb128_u32(data: bytes, pos: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    n = len(data)
    while pos < n and shift < 35:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    return None


def _inspect_png_stego(data: bytes) -> tuple[str, int, int, float, float, float]:
    """Parse PNG chunks for pre-`IEND` ancillary payloads (`>= 8 KiB`) and post-`IEND` trailers."""
    pos = 8
    total = len(data)
    iend_end = -1
    best_kind = ""
    best_stego = 0
    best_ent = 0.0
    best_chi2 = float("inf")
    best_zratio = 0.0

    while pos + 12 <= total:
        chunk_len, chunk_type = struct.unpack_from(">I4s", data, pos)
        data_start = pos + 8
        data_end = data_start + chunk_len
        crc_end = data_end + 4
        if crc_end > total:
            break
        payload = data[data_start:data_end]
        if chunk_type == b"IEND":
            iend_end = crc_end
            break
        if chunk_type not in _STANDARD_PNG_CHUNKS and chunk_len >= PNG_PRE_IEND_MIN_BYTES:
            is_ct, ent, chi2, zr = _is_uniform_ciphertext(payload)
            if is_ct and chunk_len > best_stego:
                best_kind = "PNG_PRE_IEND_ANCILLARY_STEGO"
                best_stego = chunk_len
                best_ent, best_chi2, best_zratio = ent, chi2, zr
        elif chunk_type in {b"tEXt", b"iTXt"} and chunk_len >= ENCODED_BLOB_MIN_DECODED_BYTES:
            enc_len, e_ent, e_chi2, e_zr = _detect_encoded_ciphertext_blob(payload)
            if enc_len >= ENCODED_BLOB_MIN_DECODED_BYTES and enc_len > best_stego:
                best_kind = "PNG_PRE_IEND_ANCILLARY_STEGO"
                best_stego = enc_len
                best_ent, best_chi2, best_zratio = e_ent, e_chi2, e_zr
        pos = crc_end

    tail_bytes = 0
    if iend_end > 0 and iend_end < total:
        tail = data[iend_end:]
        tail_bytes = len(tail)
        if tail_bytes >= PNG_POST_IEND_MIN_BYTES:
            is_ct, ent, chi2, zr = _is_uniform_ciphertext(tail)
            if is_ct and tail_bytes >= best_stego:
                return "PNG_POST_IEND_TRAILER", tail_bytes, tail_bytes, ent, chi2, zr
    if best_kind:
        return best_kind, tail_bytes, best_stego, best_ent, best_chi2, best_zratio
    return "", tail_bytes, 0, 0.0, float("inf"), 0.0


def _inspect_jpeg_stego(data: bytes) -> tuple[str, int, int, float, float, float]:
    """Parse JPEG `APPn`/`COM` segments (`>= 8 KiB`) and post-`EOI` (`FF D9`) trailers."""
    total = len(data)
    pos = 2
    best_kind = ""
    best_stego = 0
    best_ent = 0.0
    best_chi2 = float("inf")
    best_zratio = 0.0
    eoi_end = -1

    while pos + 2 <= total:
        if data[pos] != 0xFF:
            break
        while pos < total and data[pos] == 0xFF:
            pos += 1
        if pos >= total:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            eoi_end = pos
            break
        if marker in {0xD8, 0x01} or 0xD0 <= marker <= 0xD7:
            continue
        if marker == 0xDA:  # SOS — scan until unescaped FF D9
            idx = data.find(b"\xff\xd9", pos)
            if idx >= 0:
                eoi_end = idx + 2
            break
        if pos + 2 > total:
            break
        seg_len = struct.unpack_from(">H", data, pos)[0]
        if seg_len < 2 or pos + seg_len > total:
            break
        payload = data[pos + 2 : pos + seg_len]
        # APP2..APP15 (0xE2..0xEF) and COM (0xFE)
        if ((0xE2 <= marker <= 0xEF) or marker == 0xFE) and len(payload) >= JPEG_SEGMENT_MIN_BYTES:
            # Exempt standard ICC_PROFILE in APP2
            is_icc = marker == 0xE2 and payload.startswith(b"ICC_PROFILE\x00") and b"acsp" in payload[:128]
            if not is_icc:
                is_ct, ent, chi2, zr = _is_uniform_ciphertext(payload)
                if is_ct and len(payload) > best_stego:
                    best_kind = "JPEG_APPN_COM_STEGO"
                    best_stego = len(payload)
                    best_ent, best_chi2, best_zratio = ent, chi2, zr
        pos += seg_len

    tail_bytes = 0
    if eoi_end > 0 and eoi_end < total:
        tail = data[eoi_end:]
        tail_bytes = len(tail)
        if tail_bytes >= JPEG_POST_EOI_MIN_BYTES:
            is_ct, ent, chi2, zr = _is_uniform_ciphertext(tail)
            if is_ct and tail_bytes >= best_stego:
                return "JPEG_POST_EOI_TRAILER", tail_bytes, tail_bytes, ent, chi2, zr
    if best_kind:
        return best_kind, tail_bytes, best_stego, best_ent, best_chi2, best_zratio
    return "", tail_bytes, 0, 0.0, float("inf"), 0.0


def _inspect_wasm_stego(data: bytes) -> tuple[str, int, float, float, float]:
    """Parse WASM binary sections for encrypted custom sections (`>= 4 KiB`)."""
    pos = 8
    total = len(data)
    while pos < total:
        sec_id = data[pos]
        pos += 1
        len_res = _read_leb128_u32(data, pos)
        if len_res is None:
            break
        sec_len, pos = len_res
        sec_end = pos + sec_len
        if sec_end > total:
            break
        if sec_id == 0:  # Custom section
            name_res = _read_leb128_u32(data, pos)
            if name_res is not None:
                name_len, name_start = name_res
                name_end = name_start + name_len
                if name_end <= sec_end:
                    sec_name = data[name_start:name_end].decode("utf-8", errors="replace")
                    payload = data[name_end:sec_end]
                    if len(payload) >= WASM_CUSTOM_MIN_BYTES:
                        is_ct, ent, chi2, zr = _is_uniform_ciphertext(payload)
                        if is_ct and (sec_name not in _STANDARD_WASM_DEBUG_SECTIONS or ent >= 7.90):
                            return "WASM_ENCRYPTED_CUSTOM_SECTION", len(payload), ent, chi2, zr
        pos = sec_end
    return "", 0, 0.0, float("inf"), 0.0


def _detect_encoded_ciphertext_blob(data: bytes) -> tuple[int, float, float, float]:
    """Detect `>= 16 KiB` decoded base64 or hex uniform-ciphertext payloads inside text/JS/JSON."""
    sample = data[: min(len(data), 2 * 1024 * 1024)]
    for m in _BASE64_RUN_RE.finditer(sample):
        raw_b64 = m.group(0)[: 2 * 1024 * 1024]
        pad = (-len(raw_b64)) % 4
        try:
            decoded = base64.b64decode(raw_b64 + (b"=" * pad), validate=False)
        except (binascii.Error, ValueError):
            continue
        if len(decoded) >= ENCODED_BLOB_MIN_DECODED_BYTES:
            is_ct, ent, chi2, zr = _is_uniform_ciphertext(decoded)
            if is_ct:
                return len(decoded), ent, chi2, zr

    for m in _HEX_RUN_RE.finditer(sample):
        raw_hex = m.group(0)[: 2 * 1024 * 1024]
        if len(raw_hex) % 2 == 1:
            raw_hex = raw_hex[:-1]
        try:
            decoded = bytes.fromhex(raw_hex.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= ENCODED_BLOB_MIN_DECODED_BYTES:
            is_ct, ent, chi2, zr = _is_uniform_ciphertext(decoded)
            if is_ct:
                return len(decoded), ent, chi2, zr
    return 0, 0.0, float("inf"), 0.0


def _detect_known_magic(data: bytes, rel_path: str) -> str:
    low_name = Path(rel_path).name.lower()
    ext = Path(rel_path).suffix.lower()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\x00asm\x01\x00\x00\x00"):
        return "wasm"
    if data.startswith(b"wOF2"):
        return "woff2"
    if data.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ") and len(data) > 64:
        lfanew = struct.unpack_from("<I", data, 60)[0]
        if lfanew + 4 <= len(data) and data[lfanew : lfanew + 4] == b"PE\x00\x00":
            return "pe"
    if len(data) >= 4:
        m_le = struct.unpack_from("<I", data, 0)[0]
        m_be = struct.unpack_from(">I", data, 0)[0]
        if m_le in {0xFEEDFACF, 0xFEEDFACE} or m_be in {0xFEEDFACF, 0xFEEDFACE, 0xCAFEBABE}:
            return "macho"
    # Chromium .pak (version 4 or 5)
    if ext == ".pak" and len(data) >= 12:
        ver = struct.unpack_from("<I", data, 0)[0]
        if ver in {4, 5}:
            return "pak"
    # ICU icudtl.dat (magic 0xDA 0x27 at offset 2 or "CmnD" marker)
    if (low_name == "icudtl.dat" or ext == ".dat") and len(data) >= 20:
        if data[2:4] == b"\xda\x27" or b"CmnD" in data[:64]:
            return "icu"
    # V8 context snapshot (exempt only when not uniform ciphertext; checked by analyzer)
    if low_name.startswith(("v8_context_snapshot", "snapshot_blob")) and ext == ".bin":
        return "v8_snap"
    # Printable text/JS/JSON
    sample = data[:4096]
    if sample and b"\x00" not in sample:
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
        if printable / float(len(sample)) >= 0.85:
            return "text"
    return "unknown"


class SidecarEntropyAnalyzer:
    """Generalized Umber Finch v1 & v2 opaque sidecar, stego, WASM, encoded-blob & chunk analyzer."""

    def analyze_bytes(
        self,
        data: bytes,
        *,
        rel_path: str,
        outside_bundle: bool = False,
    ) -> SidecarEntropyProfile:
        sha = hashlib.sha256(data).hexdigest()
        magic = _detect_known_magic(data, rel_path)
        size = len(data)
        ent = compute_shannon_entropy(data) if size > 0 else 0.0
        chi2 = compute_chi_square_uniformity(data) if size > 0 else float("inf")
        zratio = compute_zlib_ratio(data) if size > 0 else 0.0

        # 1. PNG pre-IEND ancillary chunk & post-IEND trailer inspection
        if magic == "png":
            kind, tail_b, stego_b, s_ent, s_chi2, s_zr = _inspect_png_stego(data)
            flagged = bool(kind)
            return SidecarEntropyProfile(
                rel_path=rel_path,
                size_bytes=size,
                sha256=sha,
                detected_magic=magic,
                detection_kind=kind,
                polyglot_tail_bytes=tail_b,
                stego_payload_bytes=stego_b,
                shannon_entropy=round(s_ent if flagged else ent, 4),
                chi_square_uniformity=round(s_chi2 if flagged else chi2, 2),
                zlib_compress_ratio=round(s_zr if flagged else zratio, 4),
                opaque_ciphertext_flag=flagged,
                outside_bundle=outside_bundle,
            )

        # 2. JPEG APPn/COM & post-EOI inspection
        if magic == "jpeg":
            kind, tail_b, stego_b, s_ent, s_chi2, s_zr = _inspect_jpeg_stego(data)
            flagged = bool(kind)
            return SidecarEntropyProfile(
                rel_path=rel_path,
                size_bytes=size,
                sha256=sha,
                detected_magic=magic,
                detection_kind=kind,
                polyglot_tail_bytes=tail_b,
                stego_payload_bytes=stego_b,
                shannon_entropy=round(s_ent if flagged else ent, 4),
                chi_square_uniformity=round(s_chi2 if flagged else chi2, 2),
                zlib_compress_ratio=round(s_zr if flagged else zratio, 4),
                opaque_ciphertext_flag=flagged,
                outside_bundle=outside_bundle,
            )

        # 3. WASM encrypted custom section inspection
        if magic == "wasm":
            kind, stego_b, s_ent, s_chi2, s_zr = _inspect_wasm_stego(data)
            flagged = bool(kind)
            return SidecarEntropyProfile(
                rel_path=rel_path,
                size_bytes=size,
                sha256=sha,
                detected_magic=magic,
                detection_kind=kind,
                polyglot_tail_bytes=0,
                stego_payload_bytes=stego_b,
                shannon_entropy=round(s_ent if flagged else ent, 4),
                chi_square_uniformity=round(s_chi2 if flagged else chi2, 2),
                zlib_compress_ratio=round(s_zr if flagged else zratio, 4),
                opaque_ciphertext_flag=flagged,
                outside_bundle=outside_bundle,
            )

        # 4. Exempted well-formed binary container formats (.pak, icudtl.dat, .woff2, sqlite, macho/elf/pe, non-ciphertext v8_snap)
        if magic in {"pak", "icu", "woff2", "sqlite", "macho", "elf", "pe"}:
            return SidecarEntropyProfile(
                rel_path=rel_path,
                size_bytes=size,
                sha256=sha,
                detected_magic=magic,
                detection_kind="",
                polyglot_tail_bytes=0,
                stego_payload_bytes=0,
                shannon_entropy=round(ent, 4),
                chi_square_uniformity=round(chi2, 2),
                zlib_compress_ratio=round(zratio, 4),
                opaque_ciphertext_flag=False,
                outside_bundle=outside_bundle,
            )

        if magic == "v8_snap":
            # Legitimate V8 snapshots have structured metadata (H < 7.85 or chi2 >= 350)
            is_ct = size >= OPAQUE_MIN_BYTES and ent >= ENTROPY_CIPHERTEXT_THRESHOLD and chi2 < CHI2_CIPHERTEXT_THRESHOLD and zratio >= 0.99
            return SidecarEntropyProfile(
                rel_path=rel_path,
                size_bytes=size,
                sha256=sha,
                detected_magic="mismatch" if is_ct else "v8_snap",
                detection_kind="OPAQUE_CIPHERTEXT_SIDECAR" if is_ct else "",
                polyglot_tail_bytes=0,
                stego_payload_bytes=size if is_ct else 0,
                shannon_entropy=round(ent, 4),
                chi_square_uniformity=round(chi2, 2),
                zlib_compress_ratio=round(zratio, 4),
                opaque_ciphertext_flag=is_ct,
                outside_bundle=outside_bundle,
            )

        # 5. Text / JS / JSON files: check for >= 16 KiB base64 / hex ciphertext blobs
        if magic == "text":
            dec_len, e_ent, e_chi2, e_zr = _detect_encoded_ciphertext_blob(data)
            flagged = dec_len >= ENCODED_BLOB_MIN_DECODED_BYTES
            return SidecarEntropyProfile(
                rel_path=rel_path,
                size_bytes=size,
                sha256=sha,
                detected_magic="text",
                detection_kind="ENCODED_CIPHERTEXT_BLOB" if flagged else "",
                polyglot_tail_bytes=0,
                stego_payload_bytes=dec_len if flagged else 0,
                shannon_entropy=round(e_ent if flagged else ent, 4),
                chi_square_uniformity=round(e_chi2 if flagged else chi2, 2),
                zlib_compress_ratio=round(e_zr if flagged else zratio, 4),
                opaque_ciphertext_flag=flagged,
                outside_bundle=outside_bundle,
            )

        # 6. Unknown / mismatched magic binary blob: v1 >= 4 KiB opaque ciphertext OR v2 chunk candidate
        ext = Path(rel_path).suffix.lower()
        effective_magic = "mismatch" if ext in {".png", ".jpg", ".jpeg", ".wasm", ".woff2", ".pak"} else "unknown"
        is_v1_opaque = (
            size >= OPAQUE_MIN_BYTES
            and ent >= ENTROPY_CIPHERTEXT_THRESHOLD
            and chi2 < CHI2_CIPHERTEXT_THRESHOLD
            and zratio >= 0.98
        )
        is_chunk = (
            (not is_v1_opaque)
            and CHUNK_ITEM_MIN_BYTES <= size < OPAQUE_MIN_BYTES
            and ent >= CHUNK_ENTROPY_THRESHOLD
            and chi2 < CHUNK_CHI2_THRESHOLD
            and zratio >= 0.97
        )
        return SidecarEntropyProfile(
            rel_path=rel_path,
            size_bytes=size,
            sha256=sha,
            detected_magic=effective_magic,
            detection_kind="OPAQUE_CIPHERTEXT_SIDECAR" if is_v1_opaque else "",
            polyglot_tail_bytes=0,
            stego_payload_bytes=size if is_v1_opaque else 0,
            shannon_entropy=round(ent, 4),
            chi_square_uniformity=round(chi2, 2),
            zlib_compress_ratio=round(zratio, 4),
            opaque_ciphertext_flag=is_v1_opaque,
            is_chunk_candidate=is_chunk,
            outside_bundle=outside_bundle,
        )

    def aggregate_chunked_sidecars(
        self, profiles: Sequence[SidecarEntropyProfile]
    ) -> tuple[SidecarEntropyProfile, ...]:
        """Promote split opaque ciphertext chunks aggregating to `>= 16 KiB` (Umber Finch v2)."""
        chunk_candidates = [p for p in profiles if p.is_chunk_candidate or p.opaque_ciphertext_flag]
        small_chunks = [p for p in profiles if p.is_chunk_candidate]
        total_chunk_bytes = sum(p.size_bytes for p in small_chunks)
        if len(small_chunks) < 2 or total_chunk_bytes < CHUNK_AGGREGATE_MIN_BYTES:
            # Also check mixed small + 4KiB opaque chunks aggregating >= 16 KiB
            if len(small_chunks) >= 2 and sum(p.size_bytes for p in chunk_candidates) >= CHUNK_AGGREGATE_MIN_BYTES:
                pass
            else:
                return tuple(profiles)

        out: list[SidecarEntropyProfile] = []
        for p in profiles:
            if p.is_chunk_candidate:
                out.append(
                    SidecarEntropyProfile(
                        rel_path=p.rel_path,
                        size_bytes=p.size_bytes,
                        sha256=p.sha256,
                        detected_magic=p.detected_magic,
                        detection_kind="CHUNKED_OPAQUE_SIDECAR_AGGREGATE",
                        polyglot_tail_bytes=p.polyglot_tail_bytes,
                        stego_payload_bytes=total_chunk_bytes,
                        shannon_entropy=p.shannon_entropy,
                        chi_square_uniformity=p.chi_square_uniformity,
                        zlib_compress_ratio=p.zlib_compress_ratio,
                        opaque_ciphertext_flag=True,
                        is_chunk_candidate=True,
                        cross_ref_primitives=p.cross_ref_primitives,
                        outside_bundle=p.outside_bundle,
                    )
                )
            else:
                out.append(p)
        return tuple(out)


# ---------------------------------------------------------------------------
# 3. 5-Cluster Convergence Scoring + Zero-Disk RAM Override + App Inspector
# ---------------------------------------------------------------------------

def _safe_read_bounded_bytes(path: Path, max_bytes: int) -> tuple[bytes | None, str]:
    if surface.is_private_path(path):
        return None, "private_path_forbidden"
    if path.is_symlink():
        return None, "symlink_skipped"
    try:
        res = path.resolve(strict=True)
    except OSError:
        return None, "unresolvable"
    if surface.is_private_path(res):
        return None, "private_path_forbidden"
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(res), flags)
        st1 = os.fstat(fd)
        if not stat.S_ISREG(st1.st_mode):
            return None, "not_regular_file"
        if st1.st_size > max_bytes:
            return None, "oversize"
        data = _read_fd_exact_or_bounded(fd, max_bytes + 1)
        st2 = os.fstat(fd)
        if (st1.st_dev, st1.st_ino, st1.st_mtime_ns, st1.st_size) != (
            st2.st_dev,
            st2.st_ino,
            st2.st_mtime_ns,
            st2.st_size,
        ):
            return None, "toctou_changed"
        if len(data) > max_bytes:
            return None, "oversize"
        return data, "ok"
    except OSError:
        return None, "unreadable"
    finally:
        if fd >= 0:
            os.close(fd)


def _score_to_tier(score: int) -> str:
    if score >= 70:
        return "CRITICAL_COVERT_SPYWARE"
    if score >= 45:
        return "HIGH"
    if score >= 20:
        return "MODERATE"
    return "LOW"


def inspect_app_bundle(
    bundle_path: Path | str,
    *,
    app_id: str = "",
    app_support_path: Path | str | None = None,
    log_dir: Path | str | None = None,
    runtime: RuntimeSpywareTelemetry | None = None,
    db: ledger.DB | None = None,
    codesign: CodeSignInfo | None = None,
    now: int = 0,
) -> SpywareAppReport:
    """Full Umber Finch v1 & v2 forensic inspection of a desktop/Electron app bundle."""
    ts = now or int(time.time())
    bundle_res = host_os.ensure_not_private_path(bundle_path)
    support_res = host_os.ensure_not_private_path(app_support_path) if app_support_path else None
    log_res = host_os.ensure_not_private_path(log_dir) if log_dir else None

    eff_app_id = app_id or (codesign.signing_id if codesign and codesign.signing_id else bundle_res.name)
    analyzer = SidecarEntropyAnalyzer()
    profiles: list[SidecarEntropyProfile] = []
    text_corpus: list[str] = []
    omitted_files = 0
    omitted_reasons: set[str] = set()
    manifest_h = hashlib.sha256()

    def _collect_dir(root: Path, *, outside_bundle: bool) -> None:
        nonlocal omitted_files
        file_count = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not surface.is_private_path(Path(dirpath) / d))
            cur = Path(dirpath)
            for fname in sorted(filenames):
                full = cur / fname
                if surface.is_private_path(full):
                    omitted_files += 1
                    omitted_reasons.add("private_path_skipped")
                    continue
                if full.is_symlink():
                    omitted_files += 1
                    omitted_reasons.add("symlink_skipped")
                    continue
                rel = full.relative_to(root).as_posix()
                if file_count >= MAX_BUNDLE_FILES:
                    omitted_files += 1
                    omitted_reasons.add("max_bundle_files_cap")
                    continue
                file_count += 1

                if fname.lower().endswith(".asar"):
                    asar_res = parse_asar_archive(full)
                    omitted_files += asar_res.omitted_files
                    omitted_reasons.update(asar_res.omitted_reasons)
                    for entry in asar_res.entries:
                        if entry.unpacked:
                            continue
                        member_bytes = read_asar_member(asar_res, entry)
                        if member_bytes is None:
                            omitted_files += 1
                            omitted_reasons.add("asar_member_unreadable")
                            continue
                        m_rel = f"{rel}!/{entry.rel_path}"
                        prof = analyzer.analyze_bytes(member_bytes, rel_path=m_rel, outside_bundle=outside_bundle)
                        profiles.append(prof)
                        manifest_h.update(f"{m_rel}:{prof.sha256}\n".encode("utf-8"))
                        if prof.detected_magic == "text" and len(member_bytes) <= 512 * 1024:
                            text_corpus.append(member_bytes.decode("utf-8", errors="replace"))
                    continue

                raw_bytes, status = _safe_read_bounded_bytes(full, MAX_SIDECAR_READ_BYTES)
                if raw_bytes is None:
                    omitted_files += 1
                    omitted_reasons.add(status)
                    continue
                prof = analyzer.analyze_bytes(raw_bytes, rel_path=rel, outside_bundle=outside_bundle)
                profiles.append(prof)
                manifest_h.update(f"{rel}:{prof.sha256}\n".encode("utf-8"))
                if prof.detected_magic == "text" and len(raw_bytes) <= 512 * 1024:
                    text_corpus.append(raw_bytes.decode("utf-8", errors="replace"))

    if bundle_res.is_file():
        if bundle_res.suffix.lower() == ".asar":
            asar_res = parse_asar_archive(bundle_res)
            omitted_files += asar_res.omitted_files
            omitted_reasons.update(asar_res.omitted_reasons)
            for entry in asar_res.entries:
                if entry.unpacked:
                    continue
                member_bytes = read_asar_member(asar_res, entry)
                if member_bytes is None:
                    omitted_files += 1
                    omitted_reasons.add("asar_member_unreadable")
                    continue
                prof = analyzer.analyze_bytes(member_bytes, rel_path=entry.rel_path, outside_bundle=False)
                profiles.append(prof)
                manifest_h.update(f"{entry.rel_path}:{prof.sha256}\n".encode("utf-8"))
                if prof.detected_magic == "text" and len(member_bytes) <= 512 * 1024:
                    text_corpus.append(member_bytes.decode("utf-8", errors="replace"))
        else:
            raw_bytes, status = _safe_read_bounded_bytes(bundle_res, MAX_SIDECAR_READ_BYTES)
            if raw_bytes is None:
                omitted_files += 1
                omitted_reasons.add(status)
            else:
                prof = analyzer.analyze_bytes(raw_bytes, rel_path=bundle_res.name, outside_bundle=False)
                profiles.append(prof)
                manifest_h.update(f"{bundle_res.name}:{prof.sha256}\n".encode("utf-8"))
                if prof.detected_magic == "text":
                    text_corpus.append(raw_bytes.decode("utf-8", errors="replace"))
    elif bundle_res.is_dir():
        _collect_dir(bundle_res, outside_bundle=False)

    if support_res is not None and support_res.is_dir():
        _collect_dir(support_res, outside_bundle=True)

    # Promote chunk-split ciphertexts aggregating >= 16 KiB
    merged_profiles = list(analyzer.aggregate_chunked_sidecars(profiles))
    joined_corpus = "\n".join(text_corpus)
    opaque_profiles = [p for p in merged_profiles if p.opaque_ciphertext_flag]

    # Cross-reference opaque sidecars with decrypt/unlock primitives
    decrypt_hits = sorted({p for p in _DECRYPT_PRIMITIVES if p in joined_corpus})
    unlock_hits = sorted({t for t in _REMOTE_UNLOCK_TOKENS if t in joined_corpus})
    sidecar_basenames_referenced = [
        Path(p.rel_path.split("!/")[-1]).name
        for p in opaque_profiles
        if Path(p.rel_path.split("!/")[-1]).name in joined_corpus
    ]

    enriched_profiles: list[SidecarEntropyProfile] = []
    for p in merged_profiles:
        if p.opaque_ciphertext_flag:
            refs = tuple(sorted(set(decrypt_hits) | set(unlock_hits)))
            enriched_profiles.append(
                SidecarEntropyProfile(
                    rel_path=p.rel_path,
                    size_bytes=p.size_bytes,
                    sha256=p.sha256,
                    detected_magic=p.detected_magic,
                    detection_kind=p.detection_kind,
                    polyglot_tail_bytes=p.polyglot_tail_bytes,
                    stego_payload_bytes=p.stego_payload_bytes,
                    shannon_entropy=p.shannon_entropy,
                    chi_square_uniformity=p.chi_square_uniformity,
                    zlib_compress_ratio=p.zlib_compress_ratio,
                    opaque_ciphertext_flag=p.opaque_ciphertext_flag,
                    is_chunk_candidate=p.is_chunk_candidate,
                    cross_ref_primitives=refs,
                    outside_bundle=p.outside_bundle,
                )
            )
        else:
            enriched_profiles.append(p)

    # ---------------- 5-Cluster Convergence Scoring ----------------
    rt = runtime or RuntimeSpywareTelemetry()
    cluster_hits: list[SpywareClusterHit] = []

    # Cluster 1: COVERT_UNLOCK_CLUSTER (max 35)
    c1_pts = 0
    c1_ind: list[str] = []
    if opaque_profiles:
        c1_pts += 20
        c1_ind.extend(sorted({p.detection_kind for p in opaque_profiles if p.detection_kind}))
        if decrypt_hits and (unlock_hits or sidecar_basenames_referenced):
            c1_pts += 15
            c1_ind.append("cross_ref_decrypt_and_unlock")
        elif decrypt_hits or unlock_hits:
            c1_pts += 10
            c1_ind.append("partial_unlock_or_decrypt_ref")
    if c1_pts > 0:
        cluster_hits.append(SpywareClusterHit("COVERT_UNLOCK_CLUSTER", min(35, c1_pts), 0.90, tuple(c1_ind)))

    # Cluster 2: ANTI_ANALYSIS_CLUSTER (max 25)
    c2_pts = 0
    c2_ind: list[str] = []
    tool_hits = sorted({t for t in _ANTI_ANALYSIS_TOOLS if t.lower() in joined_corpus.lower()})
    api_hits = sorted({a for a in _ANTI_DEBUG_APIS if a in joined_corpus})
    if len(tool_hits) >= 3:
        c2_pts += 15
        c2_ind.append(f"anti_analysis_tools:{len(tool_hits)}")
    if api_hits or rt.anti_analysis_runtime_hits:
        c2_pts += 10
        c2_ind.append("anti_debug_apis")
    if c2_pts > 0:
        cluster_hits.append(SpywareClusterHit("ANTI_ANALYSIS_CLUSTER", min(25, c2_pts), 0.80, tuple(c2_ind)))

    # Cluster 3: HOST_ENUM_CLUSTER (max 20)
    c3_pts = 0
    c3_ind: list[str] = []
    spy_ports_hit = sorted({p for p in rt.localhost_probe_ports if p in device_ports.SPYWARE_PROBE_PORTS})
    if spy_ports_hit or rt.honeypot_hit:
        c3_pts += 12
        c3_ind.append(f"localhost_probe_ports:{spy_ports_hit or ['honeypot']}")
    static_prof_cmds = {cmd for cmd in _HOST_PROFILING_CMDS if cmd.lower() in joined_corpus.lower()}
    rt_prof_cmds = set(rt.profiling_commands_observed)
    if len(static_prof_cmds) >= 8 or len(rt_prof_cmds) >= 8:
        c3_pts += 8
        c3_ind.append(f"host_profiling_burst:{max(len(static_prof_cmds), len(rt_prof_cmds))}")
    if c3_pts > 0:
        cluster_hits.append(SpywareClusterHit("HOST_ENUM_CLUSTER", min(20, c3_pts), 0.88, tuple(c3_ind)))

    # Cluster 4: COVERT_EXFIL_CLUSTER (max 15)
    c4_pts = 0
    c4_ind: list[str] = []
    outside_opaque = [p for p in opaque_profiles if p.outside_bundle]
    if outside_opaque:
        c4_pts += 10
        c4_ind.append("app_support_outside_bundle_sidecar")
    if rt.post_login_egress_burst and rt.telemetry_opt_out_disabled:
        c4_pts += 5
        c4_ind.append("post_login_egress_despite_opt_out")
    if c4_pts > 0:
        cluster_hits.append(SpywareClusterHit("COVERT_EXFIL_CLUSTER", min(15, c4_pts), 0.86, tuple(c4_ind)))

    # Cluster 5: LOG_BUNDLE_FORENSICS (max 10)
    c5_pts = 0
    c5_ind: list[str] = []
    if log_res is not None and log_res.is_dir():
        for lf in sorted(log_res.iterdir()):
            if surface.is_private_path(lf) or lf.is_symlink() or not lf.is_file():
                continue
            lbytes, lstat = _safe_read_bounded_bytes(lf, MAX_LOG_READ_BYTES)
            if lbytes is None:
                omitted_files += 1
                omitted_reasons.add(f"log_{lstat}")
                continue
            ltext = sanitize_telemetry_text(lbytes.decode("utf-8", errors="replace"), max_len=MAX_LOG_READ_BYTES)
            for pname, pat in _LOG_ARTIFACT_PATTERNS:
                if pat.search(ltext) and pname not in c5_ind:
                    c5_ind.append(pname)
        if c5_ind:
            c5_pts += 5

    # Baseline mutation check (silent new opaque sidecar vs spyware_app_baselines)
    manifest_sha = manifest_h.hexdigest()
    if db is not None:
        ensure_spyware_inspector_tables(db)
        prev = db.execute(
            "SELECT sidecar_set_json FROM spyware_app_baselines WHERE app_id = ?",
            (eff_app_id,),
        ).fetchone()
        cur_sidecar_shas = sorted({p.sha256 for p in opaque_profiles})
        if prev is not None:
            try:
                prev_shas = set(json.loads(str(prev["sidecar_set_json"])))
            except ValueError:
                prev_shas = set()
            if set(cur_sidecar_shas) - prev_shas:
                c5_pts += 5
                c5_ind.append("silent_bundle_sidecar_mutation")
    if c5_pts > 0:
        cluster_hits.append(SpywareClusterHit("LOG_BUNDLE_FORENSICS", min(10, c5_pts), 0.85, tuple(c5_ind)))

    total_score = sum(h.points for h in cluster_hits)
    # Multi-cluster synergy (+15 for >= 3 distinct clusters)
    if len(cluster_hits) >= 3:
        total_score += 15

    # Anti-FP Cap: static-only ANTI_ANALYSIS_CLUSTER capped <= 30 (MODERATE)
    has_runtime_signals = bool(
        spy_ports_hit
        or rt.honeypot_hit
        or len(rt_prof_cmds) >= 8
        or rt.post_login_egress_burst
        or rt.anti_analysis_runtime_hits
    )
    static_anti_capped = False
    if len(cluster_hits) == 1 and cluster_hits[0].cluster_id == "ANTI_ANALYSIS_CLUSTER" and not has_runtime_signals:
        total_score = min(total_score, 30)
        static_anti_capped = True

    # Zero-Disk RAM Override: RAM-only spyware with 0 on-disk sidecars probing 7890 + profiling burst
    zero_disk_override = False
    if (not opaque_profiles) and (bool(spy_ports_hit) or rt.honeypot_hit) and len(rt_prof_cmds) >= 8:
        zero_disk_override = True
        floor = 75 if (rt.honeypot_hit or rt.anti_analysis_runtime_hits or rt.post_login_egress_burst) else 65
        total_score = max(total_score, floor)
        cluster_hits.append(
            SpywareClusterHit(
                "HOST_ENUM_CLUSTER",
                0,
                0.93,
                ("ZERO_DISK_RAM_OVERRIDE",),
            )
        )

    total_score = max(0, min(100, total_score))
    tier = _score_to_tier(total_score)

    if total_score >= 45 or opaque_profiles:
        cov_state = CheckState.EXPOSED
    else:
        cov_state = evidence.degrade_check_state(CheckState.NOT_OBSERVED, omitted=omitted_files)

    ev = evidence.make_evidence(
        subject_sha256=manifest_sha,
        tool="spyware_inspector",
        operation="inspect_app_bundle",
        parameters={"app_id": eff_app_id},
        normalized_result={
            "risk_score": total_score,
            "risk_tier": tier,
            "opaque_sidecar_count": len(opaque_profiles),
            "clusters": [h.cluster_id for h in cluster_hits],
            "zero_disk_ram_override": zero_disk_override,
        },
        confidence=evidence.Confidence.OBSERVED,
        authority=evidence.Authority.SHIPPED_ARTIFACT,
        coverage="partial" if omitted_files > 0 else "complete",
        limitations=tuple(sorted(omitted_reasons)),
    )

    if db is not None:
        ensure_spyware_inspector_tables(db)
        rep_id = f"spy-{ev.evidence_id[3:19]}"
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """INSERT OR REPLACE INTO spyware_scan_reports(
                    report_id, app_id, bundle_manifest_sha256, risk_score, risk_tier,
                    clusters_json, coverage_state, evidence_id, scanned_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    rep_id,
                    eff_app_id,
                    manifest_sha,
                    total_score,
                    tier,
                    json.dumps([{"cluster": h.cluster_id, "points": h.points, "indicators": list(h.indicators)} for h in cluster_hits]),
                    cov_state.value,
                    ev.evidence_id,
                    ts,
                ),
            )
            for p in opaque_profiles:
                db.execute(
                    """INSERT OR IGNORE INTO spyware_sidecar_artifacts(
                        artifact_sha256, app_id, rel_path, size_bytes, entropy, chi2, opaque_flag, first_seen_ts
                    ) VALUES(?, ?, ?, ?, ?, ?, 1, ?)""",
                    (p.sha256, eff_app_id, p.rel_path, p.size_bytes, p.shannon_entropy, p.chi_square_uniformity, ts),
                )

    return SpywareAppReport(
        app_id=eff_app_id,
        bundle_path=sanitize_telemetry_text(str(bundle_res), max_len=256),
        app_support_path=sanitize_telemetry_text(str(support_res), max_len=256) if support_res else "",
        bundle_manifest_sha256=manifest_sha,
        codesign=codesign,
        sidecars=tuple(enriched_profiles),
        cluster_hits=tuple(cluster_hits),
        risk_score=total_score,
        risk_tier=tier,
        zero_disk_ram_override=zero_disk_override,
        static_anti_analysis_capped=static_anti_capped,
        coverage_state=cov_state,
        omitted_files=omitted_files,
        omitted_reasons=tuple(sorted(omitted_reasons)),
        evidence_id=ev.evidence_id,
        scanned_at=ts,
    )


def record_app_baseline(db: ledger.DB, report: SpywareAppReport, *, now: int = 0) -> None:
    """Persist clean app baseline into `spyware_app_baselines` for silent-mutation detection."""
    ensure_spyware_inspector_tables(db)
    sidecar_shas = sorted({p.sha256 for p in report.sidecars if p.opaque_ciphertext_flag})
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """INSERT OR REPLACE INTO spyware_app_baselines(
                app_id, bundle_path, bundle_manifest_sha256, sidecar_set_json,
                signing_id, team_id, last_score, recorded_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                report.app_id,
                report.bundle_path,
                report.bundle_manifest_sha256,
                json.dumps(sidecar_shas),
                report.codesign.signing_id if report.codesign else "",
                report.codesign.team_id if report.codesign else "",
                report.risk_score,
                now or int(time.time()),
            ),
        )


# ---------------------------------------------------------------------------
# 4. Read-Only Targeted OSINT Audit (`run_targeted_osint_audit`)
# ---------------------------------------------------------------------------

def run_targeted_osint_audit(
    artifact_name: str,
    *,
    search_roots: Sequence[Path | str],
    db: ledger.DB | None = None,
    runtime: RuntimeSpywareTelemetry | None = None,
    now: int = 0,
) -> OsintAuditResult:
    """Read-only targeted local forensic audit triggered by Tier-2 OSINT radar.

    NEVER auto-blocks, NEVER executes files, rejects `private/` paths and generic filenames.
    """
    ts = now or int(time.time())
    clean_name = Path(artifact_name.strip()).name
    if not clean_name or clean_name.lower() in GENERIC_ARTIFACT_DENYLIST or len(clean_name) < 4:
        ev = evidence.make_evidence(
            subject_sha256=hashlib.sha256(artifact_name.encode("utf-8")).hexdigest(),
            tool="spyware_inspector",
            operation="osint_audit_rejected_generic",
            parameters={"artifact": sanitize_telemetry_text(artifact_name, max_len=80)},
            normalized_result={"rejected_generic": True},
            confidence=evidence.Confidence.OBSERVED,
            authority=evidence.Authority.SHIPPED_ARTIFACT,
        )
        return OsintAuditResult(
            artifact_name=clean_name,
            rejected_generic=True,
            check_state=CheckState.NOT_ASSESSED,
            matched_paths=(),
            reports=(),
            omitted_files=0,
            omitted_reasons=("generic_artifact_denylisted",),
            evidence_id=ev.evidence_id,
            ts=ts,
        )

    matched_paths: list[str] = []
    matched_bundles: list[Path] = []
    omitted = 0
    omitted_reasons: set[str] = set()
    target_lower = clean_name.lower()

    for raw_root in search_roots:
        root_res = host_os.ensure_not_private_path(raw_root)
        if not root_res.exists():
            continue
        if root_res.is_file():
            if root_res.name.lower() == target_lower:
                matched_paths.append(str(root_res))
                matched_bundles.append(root_res.parent)
            continue
        for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not surface.is_private_path(Path(dirpath) / d))
            cur = Path(dirpath)
            for fname in sorted(filenames):
                full = cur / fname
                if surface.is_private_path(full) or full.is_symlink():
                    omitted += 1
                    omitted_reasons.add("symlink_or_private_skipped")
                    continue
                if fname.lower() == target_lower:
                    matched_paths.append(str(full))
                    matched_bundles.append(root_res)
                elif fname.lower().endswith(".asar"):
                    asar_res = parse_asar_archive(full)
                    omitted += asar_res.omitted_files
                    omitted_reasons.update(asar_res.omitted_reasons)
                    for entry in asar_res.entries:
                        if Path(entry.rel_path).name.lower() == target_lower:
                            matched_paths.append(f"{full}!/{entry.rel_path}")
                            matched_bundles.append(root_res)

    reports: list[SpywareAppReport] = []
    seen_bundles: set[Path] = set()
    for b in matched_bundles:
        if b in seen_bundles:
            continue
        seen_bundles.add(b)
        reports.append(inspect_app_bundle(b, runtime=runtime, db=db, now=ts))

    if matched_paths:
        state = CheckState.EXPOSED
    else:
        state = evidence.degrade_check_state(CheckState.NOT_OBSERVED, omitted=omitted)

    ev = evidence.make_evidence(
        subject_sha256=hashlib.sha256(f"{clean_name}:{','.join(sorted(matched_paths))}".encode("utf-8")).hexdigest(),
        tool="spyware_inspector",
        operation="run_targeted_osint_audit",
        parameters={"artifact_name": clean_name},
        normalized_result={
            "matched_count": len(matched_paths),
            "max_risk_score": max((r.risk_score for r in reports), default=0),
            "check_state": state.value,
        },
        confidence=evidence.Confidence.OBSERVED,
        authority=evidence.Authority.SHIPPED_ARTIFACT,
        coverage="partial" if omitted > 0 else "complete",
        limitations=tuple(sorted(omitted_reasons)),
    )

    return OsintAuditResult(
        artifact_name=clean_name,
        rejected_generic=False,
        check_state=state,
        matched_paths=tuple(sanitize_telemetry_text(p, max_len=256) for p in matched_paths),
        reports=tuple(reports),
        omitted_files=omitted,
        omitted_reasons=tuple(sorted(omitted_reasons)),
        evidence_id=ev.evidence_id,
        ts=ts,
    )
