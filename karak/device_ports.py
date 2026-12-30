"""Phase V5-2 — Full-Device Port, Outbound Socket, C2 Beacon & DNS Anomaly Engine.

Consumes `karak.adapters.host_os` for cross-OS (Linux, macOS, Windows) collection:
  - PID-reuse-safe `ProcessAttribution` identified by `(pid, proc_start_ns)` + `CodeSignInfo`.
  - Reusable `attribute_loopback_peer(local_port, peer_port)` for `deception.py` honeypots.
  - `DevicePortWatcher`: `NEW_LISTENING_PORT`, `LISTENER_BINARY_HIJACK`, `WILDCARD_PORT_EXPOSURE`,
    `EXPOSED_LOCAL_LLM_PORT` (11434/8000/1234), `UNSIGNED_NETWORK_BINARY`,
    `DELETED_BINARY_SOCKET`, `LOCALHOST_SPYWARE_PORT_PROBE` (7890/1080/8888/9090/9222/27042
    ONLY when not OS proxy-configured and no proxy daemon owns that port), `C2_TIER1_OUTBOUND`,
    `IMDS_EGRESS`, and `LOCALHOST_PORT_SWEEP`.
  - Negative controls suppressing Docker/OrbStack/Podman/Colima & dev build parents on loopback
    while keeping wildcard and `/tmp` external sockets `CRITICAL`.
  - `BeaconAnalyzer`: periodic C2 beaconing (`CV < 0.30` over `>= 6` intervals) with CDN and
    WebSocket exclusions.
  - `DnsAnomalyEngine`: resolver hijack + `>= 15` high-entropy subdomain tunneling, honestly
    degrading macOS `<private>` redactions to `CheckState.UNKNOWN`.
"""

from __future__ import annotations

import enum
import hashlib
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from karak import ai_guard, evidence, ledger, rag_guard, surface
from karak.adapters import host_os
from karak.evidence import CheckState

# ---------------------------------------------------------------------------
# Constants & Negative-Control Allowlists
# ---------------------------------------------------------------------------

LOCAL_LLM_PORTS = frozenset({11434, 8000, 1234})
SPYWARE_PROBE_PORTS = frozenset({7890, 1080, 8888, 9090, 9222, 27042})
WILDCARD_ADDRS = frozenset({"0.0.0.0", "::", "*"})
LOOPBACK_ADDRS = frozenset({"127.0.0.1", "::1"})
IMDS_ADDRS = frozenset({"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"})

CONTAINER_RUNTIME_NAMES = frozenset({
    "docker",
    "dockerd",
    "docker-proxy",
    "com.docker.backend",
    "com.docker.vpnkit",
    "orbstack",
    "orbstack helper",
    "orb",
    "podman",
    "gvproxy",
    "colima",
    "lima",
    "limactl",
    "vfkit",
    "qemu-system-aarch64",
    "qemu-system-x86_64",
})

DEV_BUILD_PARENTS = frozenset({
    "go",
    "cargo",
    "rustc",
    "pytest",
    "xcodebuild",
    "swift",
    "swiftc",
    "make",
    "ninja",
    "bazel",
    "gradle",
    "mvn",
    "npm",
    "pnpm",
    "yarn",
    "vite",
    "next",
    "vitest",
    "jest",
    "dotnet",
})

PROXY_DAEMON_NAMES = frozenset({
    "clash",
    "clashx",
    "clash-meta",
    "mihomo",
    "surge",
    "v2ray",
    "xray",
    "sing-box",
    "privoxy",
    "tinyproxy",
    "mitmproxy",
    "mitmdump",
    "proxyman",
    "charles",
    "squid",
    "shadowsocks",
    "ss-local",
    "tor",
})

_TEMP_EXEC_PREFIXES = (
    "/tmp/",
    "/private/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "c:\\temp\\",
    "c:\\users\\public\\",
)

_CDN_DOMAIN_SUFFIXES = (
    "cloudflare.com",
    "cloudflare.net",
    "fastly.net",
    "akamai.net",
    "akamaiedge.net",
    "akamaihd.net",
    "cloudfront.net",
    "googleapis.com",
    "gstatic.com",
    "azureedge.net",
    "edgecastcdn.net",
    "jsdelivr.net",
    "unpkg.com",
    "apple.com",
    "icloud.com",
)

_CDN_CIDRS = (
    ipaddress.ip_network("104.16.0.0/12"),  # Cloudflare
    ipaddress.ip_network("172.64.0.0/13"),  # Cloudflare
    ipaddress.ip_network("151.101.0.0/16"),  # Fastly
    ipaddress.ip_network("13.32.0.0/15"),  # CloudFront
    ipaddress.ip_network("23.0.0.0/12"),  # Akamai
)

_BENIGN_BEACON_PORTS = frozenset({67, 68, 123, 5223, 5353})
_DNS_BENIGN_TXT_PREFIXES = ("_dmarc.", "_dkim.", "_domainkey.", "_acme-challenge.", "_spf.", "_mta-sts.")
_DEFAULT_ALLOWED_RESOLVERS = frozenset({"127.0.0.1", "::1", "127.0.0.53", "100.100.100.100"})
_ANSI_CTRL_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]")

MAX_HASH_FILE_BYTES = 128 * 1024 * 1024
MAX_BEACON_ROWS = 10_000
MAX_DNS_WINDOW_ROWS = 10_000


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

DEVICE_PORTS_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS device_port_baselines(
        baseline_key TEXT PRIMARY KEY,
        protocol TEXT NOT NULL,
        family TEXT NOT NULL,
        interface_scope TEXT NOT NULL,
        port INTEGER NOT NULL,
        exe_path TEXT NOT NULL,
        exe_sha256 TEXT NOT NULL,
        signing_id TEXT NOT NULL,
        team_id TEXT NOT NULL,
        cdhash TEXT NOT NULL,
        publisher TEXT NOT NULL DEFAULT '',
        approved_by TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS device_codesign_cache(
        cache_key TEXT PRIMARY KEY,
        exe_path TEXT NOT NULL,
        dev INTEGER NOT NULL,
        ino INTEGER NOT NULL,
        mtime_ns INTEGER NOT NULL,
        size INTEGER NOT NULL,
        exe_sha256 TEXT NOT NULL,
        codesign_json TEXT NOT NULL,
        cached_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS device_c2_beacons(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entity_key TEXT NOT NULL,
        remote_ip TEXT NOT NULL,
        remote_port INTEGER NOT NULL,
        local_port INTEGER NOT NULL DEFAULT 0,
        protocol TEXT NOT NULL DEFAULT 'TCP',
        domain_hint TEXT NOT NULL DEFAULT '',
        bytes_out INTEGER NOT NULL DEFAULT 0,
        is_websocket INTEGER NOT NULL DEFAULT 0,
        ts INTEGER NOT NULL
    )""",
    """CREATE INDEX IF NOT EXISTS idx_device_c2_beacons_key
        ON device_c2_beacons(entity_key, remote_ip, remote_port, ts)""",
    """CREATE TABLE IF NOT EXISTS device_dns_resolvers_baseline(
        resolver_ip TEXT PRIMARY KEY,
        recorded_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS device_dns_window(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        apex TEXT NOT NULL,
        subdomain_hash TEXT NOT NULL,
        qtype TEXT NOT NULL,
        rcode TEXT NOT NULL,
        label_len INTEGER NOT NULL,
        total_len INTEGER NOT NULL,
        entropy REAL NOT NULL,
        pid INTEGER NOT NULL DEFAULT 0,
        ts INTEGER NOT NULL
    )""",
    """CREATE INDEX IF NOT EXISTS idx_device_dns_apex_ts
        ON device_dns_window(apex, ts)""",
    """CREATE TABLE IF NOT EXISTS device_port_findings(
        finding_id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        rule_code TEXT NOT NULL,
        severity TEXT NOT NULL,
        target_id TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        safe_summary TEXT NOT NULL,
        first_seen_ts INTEGER NOT NULL,
        last_seen_ts INTEGER NOT NULL
    )""",
)


def ensure_device_ports_tables(db: ledger.DB) -> None:
    """Create `device_port_baselines`, `device_codesign_cache`, `device_c2_beacons`, and helpers."""
    for stmt in DEVICE_PORTS_SCHEMA:
        db.execute(stmt)
    if not db.in_transaction:
        db.commit()


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

class ObservationTier(str, enum.Enum):
    TIER_A_UNPRIVILEGED = "tier_a_unprivileged"
    TIER_B_ELEVATED = "tier_b_elevated"
    TIER_C_KERNEL_EBPF = "tier_c_kernel_ebpf"


@dataclass(frozen=True)
class CodeSignInfo:
    signed: bool
    valid_signature: bool
    adhoc: bool = False
    linker_signed: bool = False
    team_id: str = ""
    signing_id: str = ""
    cdhash: str = ""
    publisher: str = ""
    apple_or_notarized: bool = False
    hardened_runtime: bool = False
    allow_dyld_env_vars: bool = False
    disable_library_validation: bool = False
    platform: str = ""

    @classmethod
    def from_raw(cls, raw: host_os.RawCodeSignResult) -> CodeSignInfo:
        return cls(
            signed=raw.signed,
            valid_signature=raw.valid_signature,
            adhoc=raw.adhoc,
            linker_signed=raw.linker_signed,
            team_id=raw.team_id,
            signing_id=raw.signing_id,
            cdhash=raw.cdhash,
            publisher=raw.publisher,
            apple_or_notarized=raw.apple_or_notarized,
            hardened_runtime=raw.hardened_runtime,
            allow_dyld_env_vars=raw.allow_dyld_env_vars,
            disable_library_validation=raw.disable_library_validation,
            platform=raw.platform,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "signed": self.signed,
            "valid_signature": self.valid_signature,
            "adhoc": self.adhoc,
            "linker_signed": self.linker_signed,
            "team_id": self.team_id,
            "signing_id": self.signing_id,
            "cdhash": self.cdhash,
            "publisher": self.publisher,
            "apple_or_notarized": self.apple_or_notarized,
            "hardened_runtime": self.hardened_runtime,
            "allow_dyld_env_vars": self.allow_dyld_env_vars,
            "disable_library_validation": self.disable_library_validation,
            "platform": self.platform,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeSignInfo:
        return cls(
            signed=bool(data.get("signed", False)),
            valid_signature=bool(data.get("valid_signature", False)),
            adhoc=bool(data.get("adhoc", False)),
            linker_signed=bool(data.get("linker_signed", False)),
            team_id=str(data.get("team_id", "")),
            signing_id=str(data.get("signing_id", "")),
            cdhash=str(data.get("cdhash", "")),
            publisher=str(data.get("publisher", "")),
            apple_or_notarized=bool(data.get("apple_or_notarized", False)),
            hardened_runtime=bool(data.get("hardened_runtime", False)),
            allow_dyld_env_vars=bool(data.get("allow_dyld_env_vars", False)),
            disable_library_validation=bool(data.get("disable_library_validation", False)),
            platform=str(data.get("platform", "")),
        )


@dataclass(frozen=True)
class ProcessAttribution:
    """PID-reuse-safe process attribution keyed by `(pid, proc_start_ns)`."""

    pid: int
    ppid: int
    proc_start_ns: int
    uid: int
    comm: str
    exe_path: str
    exe_sha256: str
    exe_deleted_or_memfd: bool
    codesign: CodeSignInfo | None
    is_os_protected: bool = False
    ancestry: tuple[str, ...] = ()
    argv_digest: str = ""
    argv_safe_summary: str = ""
    check_state: CheckState = CheckState.NOT_OBSERVED
    limitation_code: str = ""

    @property
    def identity_key(self) -> tuple[int, int]:
        return (self.pid, self.proc_start_ns)

    @property
    def stable_entity_key(self) -> str:
        """PID-free entity key for anti-storm deduplication."""
        if self.exe_sha256:
            return self.exe_sha256
        if self.codesign and self.codesign.signing_id:
            return f"sig:{self.codesign.signing_id}"
        if self.exe_path:
            return f"exe:{self.exe_path}"
        return f"comm:{self.comm or 'unknown'}"


@dataclass(frozen=True)
class DeviceListenerRecord:
    protocol: str  # TCP | UDP
    family: str  # IPv4 | IPv6
    local_ip: str
    local_port: int
    is_public_bind: bool
    proc: ProcessAttribution
    first_seen_ts: int


@dataclass(frozen=True)
class OutboundSocketEvent:
    ts: int
    protocol: str  # TCP | UDP
    family: str  # IPv4 | IPv6
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    proc: ProcessAttribution
    bytes_out: int = 0
    bytes_in: int = 0
    domain_hint: str = ""
    is_websocket: bool = False


@dataclass(frozen=True)
class LocalhostProbeEvent:
    ts: int
    proc: ProcessAttribution
    target_ip: str
    target_port: int
    outcome: str = "SYN_SENT"
    configured_system_proxy: bool = False


@dataclass(frozen=True)
class DnsQueryEvent:
    ts: int
    proc_comm: str
    pid: int
    qname: str
    qtype: str = "A"
    rcode: str = "NOERROR"
    resolver_ip: str = ""


@dataclass(frozen=True)
class DevicePortAlert:
    rule_code: str
    fingerprint: str  # sha256(rule_code|entity_key|target_id) — NO pid/src_port/ts!
    severity: str  # INFO | LOW | MEDIUM | HIGH | CRITICAL
    confidence: float
    attribution_verified: bool
    entity_key: str
    target_id: str
    safe_summary: str
    structured_facts: dict[str, Any]
    evidence_id: str
    mitre_tags: tuple[str, ...]
    requires_llm_triage: bool
    check_state: CheckState = CheckState.EXPOSED
    limitation_code: str = ""
    ts: int = 0


@dataclass(frozen=True)
class DevicePortScanReport:
    alerts: tuple[DevicePortAlert, ...]
    listeners: tuple[DeviceListenerRecord, ...]
    outbound_events: tuple[OutboundSocketEvent, ...]
    localhost_probes: tuple[LocalhostProbeEvent, ...]
    check_state: CheckState
    observation_tier: ObservationTier
    limitations: tuple[str, ...]
    omitted_pids: int
    ts: int


@dataclass(frozen=True)
class BeaconDetection:
    entity_key: str
    remote_ip: str
    remote_port: int
    interval_count: int
    mean_interval_s: float
    std_interval_s: float
    cv: float
    iqr_ratio: float
    alert: DevicePortAlert


@dataclass(frozen=True)
class DnsAnomalyReport:
    alerts: tuple[DevicePortAlert, ...]
    check_state: CheckState
    limitations: tuple[str, ...]
    redacted_queries: int
    ts: int


# ---------------------------------------------------------------------------
# Pure Helpers (Sanitization, Fingerprinting, Entropy, Hashing)
# ---------------------------------------------------------------------------

def sanitize_telemetry_text(text: str, *, max_len: int = 160) -> str:
    """L1 telemetry prompt-injection & secret firewall with control-char stripping."""
    if not text:
        return ""
    stripped = _ANSI_CTRL_RE.sub(" ", text)
    # Pre-normalize macOS /private/(tmp|var|etc) before rag_guard redaction
    norm = re.sub(r"(?<![A-Za-z0-9_])/private/(tmp|var|etc)(/|$)", r"/\1\2", stripped)
    step1 = rag_guard.sanitize_for_model_context(norm)
    step2 = ai_guard.sanitize_untrusted_text(step1).clean_text
    collapsed = " ".join(step2.split())
    return collapsed[:max_len]


def compute_stable_fingerprint(rule_code: str, entity_key: str, target_id: str) -> str:
    """PID/src_port/ts-free deterministic watermark fingerprint."""
    payload = f"{rule_code}|{entity_key}|{target_id}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def shannon_entropy_text(text: str) -> float:
    """Shannon entropy (bits/char) for DNS label/subdomain tunneling analysis."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = float(len(text))
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def extract_apex_and_leftmost(qname: str) -> tuple[str, str]:
    clean = qname.strip().lower().rstrip(".")
    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) < 2:
        return clean, clean
    apex = ".".join(labels[-2:])
    return apex, labels[0]


def is_loopback_ip(ip_str: str) -> bool:
    if ip_str in LOOPBACK_ADDRS:
        return True
    try:
        return ipaddress.ip_address(ip_str).is_loopback
    except ValueError:
        return False


def is_public_or_wildcard_bind(ip_str: str) -> bool:
    if ip_str in WILDCARD_ADDRS:
        return True
    return not is_loopback_ip(ip_str)


def _safe_hash_executable(exe_path: str) -> tuple[str, tuple[int, int, int, int] | None]:
    """TOCTOU-hardened SHA-256 hash for an executable binary (`<= 128 MiB`, rejects private/)."""
    if not exe_path:
        return "", None
    if surface.is_private_path(exe_path):
        raise PermissionError("private_path_forbidden")
    try:
        resolved = Path(exe_path).resolve(strict=True)
    except OSError:
        return "", None
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(resolved), flags)
        st1 = os.fstat(fd)
        if not stat.S_ISREG(st1.st_mode) or st1.st_size > MAX_HASH_FILE_BYTES:
            return "", (st1.st_dev, st1.st_ino, st1.st_mtime_ns, st1.st_size)
        h = hashlib.sha256()
        remaining = MAX_HASH_FILE_BYTES
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
        st2 = os.fstat(fd)
        if (st1.st_dev, st1.st_ino, st1.st_mtime_ns, st1.st_size) != (
            st2.st_dev,
            st2.st_ino,
            st2.st_mtime_ns,
            st2.st_size,
        ):
            return "", None
        return h.hexdigest(), (st1.st_dev, st1.st_ino, st1.st_mtime_ns, st1.st_size)
    except OSError:
        return "", None
    finally:
        if fd >= 0:
            os.close(fd)


def _is_temp_exec_path(exe_path: str) -> bool:
    low = exe_path.lower().replace("/", "\\") if exe_path.lower().startswith("c:\\") else exe_path.lower()
    if any(low.startswith(pref) for pref in _TEMP_EXEC_PREFIXES):
        return True
    if "/downloads/" in low or "\\downloads\\" in low or "\\appdata\\local\\temp\\" in low:
        return True
    return False


def _is_container_or_dev_parent(proc: ProcessAttribution) -> bool:
    names = {proc.comm.lower(), Path(proc.exe_path).name.lower() if proc.exe_path else ""}
    names.update(a.lower() for a in proc.ancestry)
    if names & CONTAINER_RUNTIME_NAMES:
        return True
    if names & DEV_BUILD_PARENTS:
        return True
    low_exe = proc.exe_path.lower()
    if any(tok in low_exe for tok in ("/target/debug/", "/deriveddata/", "/.orbstack/", "docker.app", "/podman/")):
        return True
    return False


def _is_proxy_daemon(proc: ProcessAttribution) -> bool:
    names = {proc.comm.lower(), Path(proc.exe_path).name.lower() if proc.exe_path else ""}
    if proc.codesign and proc.codesign.signing_id:
        sig_l = proc.codesign.signing_id.lower()
        if any(p in sig_l for p in ("clash", "surge", "proxyman", "charles", "mitmproxy", "v2ray", "sing-box")):
            return True
    return bool(names & PROXY_DAEMON_NAMES)


def _is_cdn_target(remote_ip: str, domain_hint: str) -> bool:
    dom = domain_hint.strip().lower().rstrip(".")
    if dom and any(dom == suf or dom.endswith("." + suf) for suf in _CDN_DOMAIN_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(remote_ip)
        for net in _CDN_CIDRS:
            if ip.version == net.version and ip in net:
                return True
    except ValueError:
        pass
    return False


def _build_alert(
    *,
    rule_code: str,
    severity: str,
    confidence: float,
    attribution_verified: bool,
    entity_key: str,
    target_id: str,
    summary: str,
    facts: dict[str, Any],
    mitre_tags: tuple[str, ...],
    requires_llm_triage: bool,
    ts: int,
    check_state: CheckState = CheckState.EXPOSED,
    limitation_code: str = "",
) -> DevicePortAlert:
    fp = compute_stable_fingerprint(rule_code, entity_key, target_id)
    safe_sum = sanitize_telemetry_text(summary, max_len=256)
    ev = evidence.make_evidence(
        subject_sha256=fp,
        tool="device_ports",
        operation=rule_code.lower(),
        parameters={"entity_key": entity_key, "target_id": target_id},
        normalized_result=facts,
        confidence=evidence.Confidence.OBSERVED if attribution_verified else evidence.Confidence.DERIVED,
        authority=evidence.Authority.SHIPPED_ARTIFACT,
        coverage="partial" if limitation_code else "complete",
        limitations=(limitation_code,) if limitation_code else (),
    )
    return DevicePortAlert(
        rule_code=rule_code,
        fingerprint=fp,
        severity=severity,
        confidence=confidence,
        attribution_verified=attribution_verified,
        entity_key=entity_key,
        target_id=target_id,
        safe_summary=safe_sum,
        structured_facts=facts,
        evidence_id=ev.evidence_id,
        mitre_tags=mitre_tags,
        requires_llm_triage=requires_llm_triage,
        check_state=check_state,
        limitation_code=limitation_code,
        ts=ts,
    )


# ---------------------------------------------------------------------------
# Process Attribution & Reusable Loopback Peer Attribution
# ---------------------------------------------------------------------------

def _lookup_or_cache_codesign(
    db: ledger.DB | None,
    *,
    exe_path: str,
    backend: host_os.HostOSBackend,
    now: int,
) -> tuple[str, CodeSignInfo | None]:
    if not exe_path:
        return "", None
    if surface.is_private_path(exe_path):
        raise PermissionError("private_path_forbidden")

    exe_sha256, st_meta = _safe_hash_executable(exe_path)
    if db is not None and st_meta is not None:
        ensure_device_ports_tables(db)
        dev, ino, mtime_ns, size = st_meta
        ckey = f"{exe_path}|{dev}|{ino}|{mtime_ns}|{size}"
        row = db.execute(
            "SELECT exe_sha256, codesign_json FROM device_codesign_cache WHERE cache_key = ?",
            (ckey,),
        ).fetchone()
        if row is not None:
            try:
                cs = CodeSignInfo.from_dict(json.loads(str(row["codesign_json"])))
                return str(row["exe_sha256"]), cs
            except (ValueError, TypeError):
                pass
        raw_cs = backend.verify_codesign(exe_path)
        cs = CodeSignInfo.from_raw(raw_cs)
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """INSERT OR REPLACE INTO device_codesign_cache(
                    cache_key, exe_path, dev, ino, mtime_ns, size, exe_sha256, codesign_json, cached_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ckey, exe_path, dev, ino, mtime_ns, size, exe_sha256, json.dumps(cs.to_dict()), int(now)),
            )
        return exe_sha256, cs

    raw_cs = backend.verify_codesign(exe_path)
    return exe_sha256, CodeSignInfo.from_raw(raw_cs)


def build_process_attribution(
    raw: host_os.RawProcessInfo,
    *,
    backend: host_os.HostOSBackend,
    db: ledger.DB | None = None,
    all_procs: dict[int, host_os.RawProcessInfo] | None = None,
    now: int = 0,
) -> ProcessAttribution:
    """Build a PID-reuse-safe `ProcessAttribution` from a `RawProcessInfo`."""
    ancestry: list[str] = []
    seen_pids = {raw.pid}
    cur_ppid = raw.ppid
    for _ in range(6):
        if cur_ppid <= 0 or cur_ppid in seen_pids:
            break
        seen_pids.add(cur_ppid)
        parent = all_procs.get(cur_ppid) if all_procs else None
        if parent is None:
            parent = backend.get_process_info(cur_ppid)
        if parent.comm:
            ancestry.append(parent.comm)
        if parent.ppid <= 0 or parent.ppid == cur_ppid:
            break
        cur_ppid = parent.ppid

    exe_sha256 = ""
    codesign: CodeSignInfo | None = None
    if raw.exe_path and not raw.exe_deleted_or_memfd:
        exe_sha256, codesign = _lookup_or_cache_codesign(db, exe_path=raw.exe_path, backend=backend, now=now)

    raw_argv_joined = " ".join(raw.argv)
    argv_digest = hashlib.sha256(raw_argv_joined.encode("utf-8", errors="replace")).hexdigest() if raw.argv else ""
    argv_safe = sanitize_telemetry_text(raw_argv_joined, max_len=160) if raw.argv else ""

    return ProcessAttribution(
        pid=raw.pid,
        ppid=raw.ppid,
        proc_start_ns=raw.proc_start_ns,
        uid=raw.uid,
        comm=sanitize_telemetry_text(raw.comm, max_len=64),
        exe_path=sanitize_telemetry_text(raw.exe_path, max_len=256) if raw.exe_path else "",
        exe_sha256=exe_sha256,
        exe_deleted_or_memfd=raw.exe_deleted_or_memfd,
        codesign=codesign,
        is_os_protected=raw.is_os_protected,
        ancestry=tuple(ancestry),
        argv_digest=argv_digest,
        argv_safe_summary=argv_safe,
        check_state=raw.check_state,
        limitation_code=raw.limitation_code,
    )


def attribute_loopback_peer(
    local_port: int,
    peer_port: int,
    *,
    local_ip: str = "127.0.0.1",
    backend: host_os.HostOSBackend | None = None,
    db: ledger.DB | None = None,
    now: int = 0,
) -> ProcessAttribution | None:
    """Zero-fork socket-to-PID loopback peer attribution shared directly with `deception.py`.

    Given a honeypot listening on `(local_ip, local_port)` that accepted a connection from
    client source port `peer_port`, locates the client socket whose `local_port == peer_port`
    and `remote_port == local_port` on loopback and returns its PID-reuse-safe `ProcessAttribution`.
    """
    if not (1 <= int(local_port) <= 65535 and 1 <= int(peer_port) <= 65535):
        raise ValueError("invalid_port")
    os_backend = backend or host_os.get_host_os_backend()
    collected = os_backend.collect_sockets_and_processes()
    for sock in collected.sockets:
        if sock.protocol != "TCP":
            continue
        if (
            sock.local_port == peer_port
            and sock.remote_port == local_port
            and is_loopback_ip(sock.local_ip)
            and (is_loopback_ip(sock.remote_ip) or sock.remote_ip == local_ip)
            and sock.pid > 0
        ):
            raw_proc = collected.processes.get(sock.pid) or os_backend.get_process_info(sock.pid)
            return build_process_attribution(
                raw_proc,
                backend=os_backend,
                db=db,
                all_procs=collected.processes,
                now=now or int(time.time()),
            )
    return None


# ---------------------------------------------------------------------------
# DevicePortWatcher
# ---------------------------------------------------------------------------

class DevicePortWatcher:
    """Full-device listener, outbound socket, and localhost spyware probe detector."""

    def __init__(
        self,
        db: ledger.DB,
        *,
        backend: host_os.HostOSBackend | None = None,
        c2_lookup: Callable[[str], bool] | None = None,
        observation_tier: ObservationTier = ObservationTier.TIER_A_UNPRIVILEGED,
    ) -> None:
        self.db = db
        self.backend = backend or host_os.get_host_os_backend()
        self._c2_lookup = c2_lookup
        self.observation_tier = observation_tier
        ensure_device_ports_tables(self.db)
        self._recent_probes: dict[str, list[tuple[int, int]]] = {}

    def record_baseline(
        self,
        listeners: Sequence[DeviceListenerRecord],
        *,
        approved_by: str = "operator",
        now: int = 0,
    ) -> int:
        """Persist approved listening port baselines into `device_port_baselines`."""
        ts = now or int(time.time())
        ensure_device_ports_tables(self.db)
        count = 0
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            for rec in listeners:
                scope = "public" if rec.is_public_bind else "loopback"
                bkey = f"{rec.protocol}:{rec.family}:{rec.local_port}:{scope}"
                cs = rec.proc.codesign
                self.db.execute(
                    """INSERT OR REPLACE INTO device_port_baselines(
                        baseline_key, protocol, family, interface_scope, port,
                        exe_path, exe_sha256, signing_id, team_id, cdhash, publisher, approved_by, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        bkey,
                        rec.protocol,
                        rec.family,
                        scope,
                        rec.local_port,
                        rec.proc.exe_path,
                        rec.proc.exe_sha256,
                        cs.signing_id if cs else "",
                        cs.team_id if cs else "",
                        cs.cdhash if cs else "",
                        cs.publisher if cs else "",
                        approved_by,
                        ts,
                    ),
                )
                count += 1
        return count

    def _load_baselines(self) -> dict[tuple[str, str, int, str], dict[str, Any]]:
        rows = self.db.execute("SELECT * FROM device_port_baselines").fetchall()
        out: dict[tuple[str, str, int, str], dict[str, Any]] = {}
        for row in rows:
            out[
                (
                    str(row["protocol"]),
                    str(row["family"]),
                    int(row["port"]),
                    str(row["interface_scope"]),
                )
            ] = dict(row)
        return out

    @staticmethod
    def _lookup_baseline(
        baselines: dict[tuple[str, str, int, str], dict[str, Any]],
        lst: DeviceListenerRecord,
    ) -> dict[str, Any] | None:
        scope = "public" if lst.is_public_bind else "loopback"
        # 1) Exact (protocol, family, port, scope) match
        hit = baselines.get((lst.protocol, lst.family, lst.local_port, scope))
        if hit is not None:
            return hit
        # 2) Same (protocol, family, port) with opposite scope (detects loopback -> wildcard widening!)
        alt_scope = "loopback" if scope == "public" else "public"
        hit = baselines.get((lst.protocol, lst.family, lst.local_port, alt_scope))
        if hit is not None:
            return hit
        # 3) Cross-family fallback for dual-stack listeners bound under one family
        other_fam = "IPv6" if lst.family == "IPv4" else "IPv4"
        return baselines.get((lst.protocol, other_fam, lst.local_port, scope)) or baselines.get(
            (lst.protocol, other_fam, lst.local_port, alt_scope)
        )

    def _persist_finding(self, alert: DevicePortAlert) -> None:
        fid = f"dpf-{alert.fingerprint[:16]}"
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                """INSERT INTO device_port_findings(
                    finding_id, fingerprint, rule_code, severity, target_id,
                    evidence_id, safe_summary, first_seen_ts, last_seen_ts
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    severity = excluded.severity,
                    evidence_id = excluded.evidence_id,
                    safe_summary = excluded.safe_summary,
                    last_seen_ts = excluded.last_seen_ts""",
                (
                    fid,
                    alert.fingerprint,
                    alert.rule_code,
                    alert.severity,
                    alert.target_id,
                    alert.evidence_id,
                    alert.safe_summary,
                    alert.ts,
                    alert.ts,
                ),
            )

    def _collect_from_backend(
        self, now: int
    ) -> tuple[
        tuple[DeviceListenerRecord, ...],
        tuple[OutboundSocketEvent, ...],
        tuple[LocalhostProbeEvent, ...],
        CheckState,
        tuple[str, ...],
        int,
    ]:
        collected = self.backend.collect_sockets_and_processes()
        proxy_cfg = self.backend.get_proxy_config()

        attr_cache: dict[int, ProcessAttribution] = {}

        def _attr(pid: int) -> ProcessAttribution:
            if pid in attr_cache:
                return attr_cache[pid]
            raw = collected.processes.get(pid)
            if raw is None:
                raw = host_os.RawProcessInfo(
                    pid=pid,
                    check_state=CheckState.UNKNOWN,
                    limitation_code="ATTRIBUTION_DENIED_BY_OS_POLICY",
                )
            built = build_process_attribution(
                raw,
                backend=self.backend,
                db=self.db,
                all_procs=collected.processes,
                now=now,
            )
            attr_cache[pid] = built
            return built

        listeners: list[DeviceListenerRecord] = []
        outbound: list[OutboundSocketEvent] = []
        probes: list[LocalhostProbeEvent] = []

        for sock in collected.sockets:
            proc = _attr(sock.pid)
            if sock.state == "LISTEN":
                listeners.append(
                    DeviceListenerRecord(
                        protocol=sock.protocol,
                        family=sock.family,
                        local_ip=sock.local_ip,
                        local_port=sock.local_port,
                        is_public_bind=is_public_or_wildcard_bind(sock.local_ip),
                        proc=proc,
                        first_seen_ts=now,
                    )
                )
            elif sock.remote_port > 0:
                if is_loopback_ip(sock.remote_ip):
                    probes.append(
                        LocalhostProbeEvent(
                            ts=now,
                            proc=proc,
                            target_ip=sock.remote_ip,
                            target_port=sock.remote_port,
                            outcome=sock.state,
                            configured_system_proxy=(sock.remote_port in proxy_cfg.configured_ports),
                        )
                    )
                else:
                    outbound.append(
                        OutboundSocketEvent(
                            ts=now,
                            protocol=sock.protocol,
                            family=sock.family,
                            local_ip=sock.local_ip,
                            local_port=sock.local_port,
                            remote_ip=sock.remote_ip,
                            remote_port=sock.remote_port,
                            state=sock.state,
                            proc=proc,
                            bytes_out=sock.bytes_out,
                            bytes_in=sock.bytes_in,
                        )
                    )
        return (
            tuple(listeners),
            tuple(outbound),
            tuple(probes),
            collected.check_state,
            collected.limitations,
            collected.omitted_pids,
        )

    def scan_cycle(
        self,
        *,
        now: int = 0,
        listeners: Sequence[DeviceListenerRecord] | None = None,
        outbound: Sequence[OutboundSocketEvent] | None = None,
        probes: Sequence[LocalhostProbeEvent] | None = None,
    ) -> DevicePortScanReport:
        """Evaluate listeners, outbound sockets, and localhost probes deterministically at L0."""
        ts = now or int(time.time())
        limitations: list[str] = []
        omitted_pids = 0
        base_state = CheckState.NOT_OBSERVED

        if listeners is None and outbound is None and probes is None:
            col_l, col_o, col_p, base_state, col_lims, omitted_pids = self._collect_from_backend(ts)
            listeners_t = col_l
            outbound_t = col_o
            probes_t = col_p
            limitations.extend(col_lims)
        else:
            listeners_t = tuple(listeners or ())
            outbound_t = tuple(outbound or ())
            probes_t = tuple(probes or ())

        proxy_cfg = self.backend.get_proxy_config()
        baselines = self._load_baselines()
        alerts: list[DevicePortAlert] = []

        # Track which ports are currently owned by a legitimate proxy daemon
        proxy_owned_ports: set[int] = set()
        for lst in listeners_t:
            if _is_proxy_daemon(lst.proc):
                proxy_owned_ports.add(lst.local_port)

        # Track attribution denial metadata across all observed procs
        for proc in [*(lst.proc for lst in listeners_t), *(o.proc for o in outbound_t), *(p.proc for p in probes_t)]:
            if proc.check_state == CheckState.UNKNOWN:
                base_state = CheckState.UNKNOWN
                omitted_pids += 1
                if proc.limitation_code and proc.limitation_code not in limitations:
                    limitations.append(proc.limitation_code)

        # 1. Listening sockets checks
        for lst in listeners_t:
            proc = lst.proc
            entity_key = proc.stable_entity_key
            target_id = f"{lst.protocol}:{lst.local_ip}:{lst.local_port}"
            attr_ok = proc.check_state != CheckState.UNKNOWN and proc.pid > 0
            dev_or_container_loopback = (not lst.is_public_bind) and _is_container_or_dev_parent(proc)

            # Deleted or memfd listening binary -> CRITICAL
            if proc.exe_deleted_or_memfd:
                alerts.append(
                    _build_alert(
                        rule_code="DELETED_BINARY_SOCKET",
                        severity="CRITICAL",
                        confidence=0.96,
                        attribution_verified=attr_ok,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Deleted/memfd binary listening on {target_id} ({proc.comm})",
                        facts={"protocol": lst.protocol, "local_ip": lst.local_ip, "port": lst.local_port, "comm": proc.comm},
                        mitre_tags=("T1070.004", "T1059"),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

            # Exposed Local LLM port on wildcard/non-loopback -> CRITICAL
            if lst.local_port in LOCAL_LLM_PORTS and lst.is_public_bind:
                alerts.append(
                    _build_alert(
                        rule_code="EXPOSED_LOCAL_LLM_PORT",
                        severity="CRITICAL",
                        confidence=0.95,
                        attribution_verified=attr_ok,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Local LLM service port {lst.local_port} exposed on {lst.local_ip} ({proc.comm or 'unknown'})",
                        facts={"port": lst.local_port, "local_ip": lst.local_ip, "comm": proc.comm},
                        mitre_tags=("AML.T0040", "T1190"),
                        requires_llm_triage=True,
                        ts=ts,
                        limitation_code=proc.limitation_code,
                    )
                )

            base = self._lookup_baseline(baselines, lst)
            if base is not None:
                # Check wildcard scope widening
                if base["interface_scope"] == "loopback" and lst.is_public_bind:
                    alerts.append(
                        _build_alert(
                            rule_code="WILDCARD_PORT_EXPOSURE",
                            severity="CRITICAL",
                            confidence=0.92,
                            attribution_verified=attr_ok,
                            entity_key=entity_key,
                            target_id=target_id,
                            summary=f"Baselined loopback port {lst.local_port} widened to {lst.local_ip}",
                            facts={"port": lst.local_port, "from_scope": "loopback", "local_ip": lst.local_ip},
                            mitre_tags=("T1562.004", "T1190"),
                            requires_llm_triage=True,
                            ts=ts,
                        )
                    )
                # Check listener binary hijack (CDHash / SHA-256 / Authenticode / exe_path drift)
                if attr_ok:
                    cs = proc.codesign
                    sha_drift = bool(base["exe_sha256"] and proc.exe_sha256 and base["exe_sha256"] != proc.exe_sha256)
                    cdhash_drift = bool(base["cdhash"] and cs and cs.cdhash and base["cdhash"] != cs.cdhash)
                    path_drift = bool(base["exe_path"] and proc.exe_path and base["exe_path"] != proc.exe_path)
                    pub_drift = bool(base["publisher"] and cs and cs.publisher and base["publisher"] != cs.publisher)
                    if sha_drift or cdhash_drift or path_drift or pub_drift:
                        alerts.append(
                            _build_alert(
                                rule_code="LISTENER_BINARY_HIJACK",
                                severity="CRITICAL",
                                confidence=0.95,
                                attribution_verified=True,
                                entity_key=entity_key,
                                target_id=target_id,
                                summary=f"Listener on port {lst.local_port} drifted from baseline binary",
                                facts={
                                    "port": lst.local_port,
                                    "expected_exe": base["exe_path"],
                                    "actual_exe": proc.exe_path,
                                    "sha_drift": sha_drift,
                                    "cdhash_drift": cdhash_drift,
                                },
                                mitre_tags=("T1574", "T1036"),
                                requires_llm_triage=True,
                                ts=ts,
                            )
                        )
            else:
                # Unbaselined listening port
                if lst.local_ip in WILDCARD_ADDRS:
                    alerts.append(
                        _build_alert(
                            rule_code="WILDCARD_PORT_EXPOSURE",
                            severity="CRITICAL" if (lst.local_port in LOCAL_LLM_PORTS or _is_temp_exec_path(proc.exe_path)) else "HIGH",
                            confidence=0.88,
                            attribution_verified=attr_ok,
                            entity_key=entity_key,
                            target_id=target_id,
                            summary=f"Unapproved wildcard listener {target_id} ({proc.comm or 'unknown'})",
                            facts={"protocol": lst.protocol, "local_ip": lst.local_ip, "port": lst.local_port},
                            mitre_tags=("T1046", "T1190"),
                            requires_llm_triage=True,
                            ts=ts,
                            limitation_code=proc.limitation_code,
                        )
                    )
                if not dev_or_container_loopback:
                    sev = "CRITICAL" if (lst.is_public_bind or _is_temp_exec_path(proc.exe_path)) else "MEDIUM"
                    alerts.append(
                        _build_alert(
                            rule_code="NEW_LISTENING_PORT",
                            severity=sev,
                            confidence=0.80 if sev == "MEDIUM" else 0.90,
                            attribution_verified=attr_ok,
                            entity_key=entity_key,
                            target_id=target_id,
                            summary=f"New unbaselined listener on {target_id} ({proc.comm or 'unknown'})",
                            facts={
                                "protocol": lst.protocol,
                                "local_ip": lst.local_ip,
                                "port": lst.local_port,
                                "is_public_bind": lst.is_public_bind,
                                "comm": proc.comm,
                            },
                            mitre_tags=("T1571", "T1049"),
                            requires_llm_triage=(sev in {"HIGH", "CRITICAL"}),
                            ts=ts,
                            limitation_code=proc.limitation_code,
                        )
                    )

            # Unsigned network binary (skipped for dev/container loopback, Linux ELF without platform
            # codesign, or an explicit operator-approved baseline whose SHA-256 & path match exactly;
            # any binary change immediately triggers CRITICAL LISTENER_BINARY_HIJACK above).
            operator_pinned_unchanged = bool(
                base is not None
                and str(base.get("approved_by") or "") == "operator"
                and (not lst.is_public_bind or str(base.get("interface_scope") or "") == "public")
                and not _is_temp_exec_path(proc.exe_path)
                and bool(base.get("exe_sha256"))
                and bool(proc.exe_sha256)
                and str(base.get("exe_sha256")) == str(proc.exe_sha256)
                and (not base.get("exe_path") or str(base.get("exe_path")) == str(proc.exe_path))
            )
            cs = proc.codesign
            if (
                attr_ok
                and cs is not None
                and cs.platform in {"darwin", "windows"}
                and (not cs.signed or not cs.valid_signature or cs.adhoc)
                and not dev_or_container_loopback
                and not operator_pinned_unchanged
            ):
                sev = "CRITICAL" if (lst.is_public_bind or _is_temp_exec_path(proc.exe_path)) else "HIGH"
                alerts.append(
                    _build_alert(
                        rule_code="UNSIGNED_NETWORK_BINARY",
                        severity=sev,
                        confidence=0.86 if sev == "HIGH" else 0.92,
                        attribution_verified=True,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Unsigned/ad-hoc binary listening on {target_id} ({proc.comm})",
                        facts={"exe_path": proc.exe_path, "adhoc": cs.adhoc, "port": lst.local_port},
                        mitre_tags=("T1036.001", "T1553.002"),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

        # 2. Outbound socket checks
        for out in outbound_t:
            proc = out.proc
            entity_key = proc.stable_entity_key
            target_id = f"{out.protocol}:{out.remote_ip}:{out.remote_port}"
            attr_ok = proc.check_state != CheckState.UNKNOWN and proc.pid > 0

            if proc.exe_deleted_or_memfd:
                alerts.append(
                    _build_alert(
                        rule_code="DELETED_BINARY_SOCKET",
                        severity="CRITICAL",
                        confidence=0.96,
                        attribution_verified=attr_ok,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Deleted/memfd binary communicating with {target_id} ({proc.comm})",
                        facts={"remote_ip": out.remote_ip, "remote_port": out.remote_port, "comm": proc.comm},
                        mitre_tags=("T1070.004", "T1071"),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

            if out.remote_ip in IMDS_ADDRS:
                alerts.append(
                    _build_alert(
                        rule_code="IMDS_EGRESS",
                        severity="CRITICAL",
                        confidence=0.97,
                        attribution_verified=attr_ok,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Outbound connection to cloud metadata endpoint {target_id} ({proc.comm})",
                        facts={"remote_ip": out.remote_ip, "remote_port": out.remote_port, "comm": proc.comm},
                        mitre_tags=("T1552.005",),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

            if self._c2_lookup is not None and self._c2_lookup(out.remote_ip):
                alerts.append(
                    _build_alert(
                        rule_code="C2_TIER1_OUTBOUND",
                        severity="CRITICAL",
                        confidence=0.98,
                        attribution_verified=attr_ok,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Outbound connection to Tier-1 C2 indicator {target_id} ({proc.comm})",
                        facts={"remote_ip": out.remote_ip, "remote_port": out.remote_port, "comm": proc.comm},
                        mitre_tags=("T1071", "T1041"),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

            cs = proc.codesign
            is_temp = _is_temp_exec_path(proc.exe_path)
            is_unsigned_plat = bool(
                cs is not None
                and cs.platform in {"darwin", "windows"}
                and (not cs.signed or not cs.valid_signature or cs.adhoc)
            )
            if attr_ok and (is_unsigned_plat or is_temp):
                # External socket from /tmp is ALWAYS CRITICAL (never suppressed by dev-parent negative control!)
                sev = "CRITICAL" if is_temp else "HIGH"
                alerts.append(
                    _build_alert(
                        rule_code="UNSIGNED_NETWORK_BINARY",
                        severity=sev,
                        confidence=0.92 if is_temp else 0.82,
                        attribution_verified=True,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Unsigned or temp-staged binary connecting externally to {target_id} ({proc.comm})",
                        facts={"exe_path": proc.exe_path, "remote_ip": out.remote_ip, "remote_port": out.remote_port, "temp_staged": is_temp},
                        mitre_tags=("T1071", "T1553.002"),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

        # 3. Localhost spyware port probe & sweep checks (Umber Finch port 7890 etc.)
        for probe in probes_t:
            proc = probe.proc
            entity_key = proc.stable_entity_key
            target_id = f"127.0.0.1:{probe.target_port}"
            attr_ok = proc.check_state != CheckState.UNKNOWN and proc.pid > 0

            # Track distinct probed loopback ports in 60s window
            hist = self._recent_probes.setdefault(entity_key, [])
            hist.append((ts, probe.target_port))
            hist[:] = [(t, p) for t, p in hist if ts - t <= 60]
            distinct_ports = {p for _, p in hist}

            is_proxy_configured = probe.configured_system_proxy or (probe.target_port in proxy_cfg.configured_ports)
            is_proxy_owned = probe.target_port in proxy_owned_ports
            if (
                probe.target_port in SPYWARE_PROBE_PORTS
                and not is_proxy_configured
                and not is_proxy_owned
                and not _is_proxy_daemon(proc)
                and not _is_container_or_dev_parent(proc)
            ):
                alerts.append(
                    _build_alert(
                        rule_code="LOCALHOST_SPYWARE_PORT_PROBE",
                        severity="HIGH",
                        confidence=0.88,
                        attribution_verified=attr_ok,
                        entity_key=entity_key,
                        target_id=target_id,
                        summary=f"Unconfigured loopback proxy/debugger probe on port {probe.target_port} by {proc.comm}",
                        facts={
                            "target_port": probe.target_port,
                            "outcome": probe.outcome,
                            "comm": proc.comm,
                            "signing_id": proc.codesign.signing_id if proc.codesign else "",
                        },
                        mitre_tags=("T1046", "T1497.001"),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

            if len(distinct_ports) >= 5 and not _is_container_or_dev_parent(proc):
                alerts.append(
                    _build_alert(
                        rule_code="LOCALHOST_PORT_SWEEP",
                        severity="CRITICAL",
                        confidence=0.92,
                        attribution_verified=attr_ok,
                        entity_key=entity_key,
                        target_id="127.0.0.1:sweep",
                        summary=f"Process {proc.comm} swept {len(distinct_ports)} distinct loopback ports in 60s",
                        facts={"distinct_ports": sorted(distinct_ports), "comm": proc.comm},
                        mitre_tags=("T1046",),
                        requires_llm_triage=True,
                        ts=ts,
                    )
                )

        # Persist findings and compute final 4-state check
        for al in alerts:
            self._persist_finding(al)

        if alerts:
            final_state = CheckState.EXPOSED
        else:
            final_state = evidence.degrade_check_state(base_state, omitted=omitted_pids)

        return DevicePortScanReport(
            alerts=tuple(alerts),
            listeners=listeners_t,
            outbound_events=outbound_t,
            localhost_probes=probes_t,
            check_state=final_state,
            observation_tier=self.observation_tier,
            limitations=tuple(sorted(set(limitations))),
            omitted_pids=omitted_pids,
            ts=ts,
        )


# ---------------------------------------------------------------------------
# BeaconAnalyzer (CV < 0.30 over >= 6 intervals, CDN/WebSocket Exclusions)
# ---------------------------------------------------------------------------

class BeaconAnalyzer:
    """Periodic C2 beaconing detector backed by `device_c2_beacons` SQLite ring buffer."""

    def __init__(
        self,
        *,
        min_intervals: int = 6,
        max_cv: float = 0.30,
        min_mean_interval_s: float = 5.0,
    ) -> None:
        self.min_intervals = max(3, int(min_intervals))
        self.max_cv = float(max_cv)
        self.min_mean_interval_s = float(min_mean_interval_s)

    def record_flow(
        self,
        db: ledger.DB,
        *,
        entity_key: str,
        remote_ip: str,
        remote_port: int,
        ts: int,
        bytes_out: int = 0,
        local_port: int = 0,
        domain_hint: str = "",
        protocol: str = "TCP",
        is_websocket: bool = False,
    ) -> None:
        ensure_device_ports_tables(db)
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """INSERT INTO device_c2_beacons(
                    entity_key, remote_ip, remote_port, local_port, protocol,
                    domain_hint, bytes_out, is_websocket, ts
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    entity_key,
                    remote_ip,
                    int(remote_port),
                    int(local_port),
                    protocol.upper(),
                    domain_hint.lower(),
                    int(bytes_out),
                    1 if is_websocket else 0,
                    int(ts),
                ),
            )
            # Bounded ring buffer: keep newest MAX_BEACON_ROWS
            db.execute(
                """DELETE FROM device_c2_beacons
                   WHERE id NOT IN (
                       SELECT id FROM device_c2_beacons ORDER BY id DESC LIMIT ?
                   )""",
                (MAX_BEACON_ROWS,),
            )

    def evaluate(
        self,
        db: ledger.DB,
        *,
        now: int,
        window_seconds: int = 3600,
    ) -> tuple[BeaconDetection, ...]:
        ensure_device_ports_tables(db)
        cutoff = int(now) - max(60, int(window_seconds))
        rows = db.execute(
            """SELECT entity_key, remote_ip, remote_port, local_port, protocol,
                      domain_hint, bytes_out, is_websocket, ts
               FROM device_c2_beacons
               WHERE ts >= ?
               ORDER BY entity_key, remote_ip, remote_port, ts ASC""",
            (cutoff,),
        ).fetchall()

        groups: dict[tuple[str, str, int], list[sqlite3.Row]] = {}
        for r in rows:
            key = (str(r["entity_key"]), str(r["remote_ip"]), int(r["remote_port"]))
            groups.setdefault(key, []).append(r)

        detections: list[BeaconDetection] = []
        for (entity_key, remote_ip, remote_port), items in groups.items():
            if is_loopback_ip(remote_ip) or remote_port in _BENIGN_BEACON_PORTS:
                continue
            # Exclude WebSockets or persistent single-socket keepalives
            if any(int(it["is_websocket"]) == 1 or str(it["protocol"]).upper() in {"WS", "WSS"} for it in items):
                continue
            local_ports = {int(it["local_port"]) for it in items if int(it["local_port"]) > 0}
            if len(items) >= self.min_intervals + 1 and len(local_ports) == 1:
                # Single persistent TCP socket sampled repeatedly (not repeated periodic reconnects)
                continue
            domains = [str(it["domain_hint"]) for it in items if str(it["domain_hint"])]
            domain_hint = domains[-1] if domains else ""
            if _is_cdn_target(remote_ip, domain_hint):
                continue

            timestamps = sorted(int(it["ts"]) for it in items)
            deltas = [float(timestamps[i + 1] - timestamps[i]) for i in range(len(timestamps) - 1)]
            deltas = [d for d in deltas if d > 0.0]
            if len(deltas) < self.min_intervals:
                continue

            mean = sum(deltas) / len(deltas)
            if not math.isfinite(mean) or mean < self.min_mean_interval_s:
                continue
            variance = sum((d - mean) ** 2 for d in deltas) / len(deltas)
            std = math.sqrt(max(0.0, variance))
            cv = std / mean
            if not math.isfinite(cv) or cv >= self.max_cv:
                continue

            sorted_d = sorted(deltas)
            q1 = sorted_d[len(sorted_d) // 4]
            q3 = sorted_d[(3 * len(sorted_d)) // 4]
            med = sorted_d[len(sorted_d) // 2]
            iqr_ratio = (q3 - q1) / med if med > 0 else 1.0

            target_id = f"{remote_ip}:{remote_port}"
            alert = _build_alert(
                rule_code="C2_BEACON_PERIODIC",
                severity="HIGH",
                confidence=round(min(0.94, 0.78 + (self.max_cv - cv) * 0.5), 3),
                attribution_verified=not entity_key.startswith("comm:unknown"),
                entity_key=entity_key,
                target_id=target_id,
                summary=f"Periodic C2 beacon detected to {target_id} (CV={cv:.3f}, n={len(deltas)}, mean={mean:.1f}s)",
                facts={
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "interval_count": len(deltas),
                    "mean_interval_s": round(mean, 2),
                    "cv": round(cv, 4),
                    "iqr_ratio": round(iqr_ratio, 4),
                },
                mitre_tags=("T1071", "T1573"),
                requires_llm_triage=True,
                ts=int(now),
            )
            detections.append(
                BeaconDetection(
                    entity_key=entity_key,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    interval_count=len(deltas),
                    mean_interval_s=round(mean, 2),
                    std_interval_s=round(std, 2),
                    cv=round(cv, 4),
                    iqr_ratio=round(iqr_ratio, 4),
                    alert=alert,
                )
            )
        return tuple(detections)


# ---------------------------------------------------------------------------
# DnsAnomalyEngine (Resolver Hijack, Subdomain Tunneling, macOS <private>)
# ---------------------------------------------------------------------------

class DnsAnomalyEngine:
    """DNS resolver hijack & high-entropy subdomain tunneling detector."""

    def __init__(
        self,
        *,
        tunnel_unique_subdomains: int = 15,
        tunnel_min_entropy: float = 3.5,
        tunnel_min_label_len: int = 24,
        tunnel_min_total_len: int = 64,
    ) -> None:
        self.tunnel_unique_subdomains = max(5, int(tunnel_unique_subdomains))
        self.tunnel_min_entropy = float(tunnel_min_entropy)
        self.tunnel_min_label_len = int(tunnel_min_label_len)
        self.tunnel_min_total_len = int(tunnel_min_total_len)

    def record_resolver_baseline(
        self, db: ledger.DB, resolvers: Sequence[str], *, now: int
    ) -> int:
        ensure_device_ports_tables(db)
        count = 0
        with db:
            db.execute("BEGIN IMMEDIATE")
            for ip in resolvers:
                norm, _ = host_os._normalize_ip(ip)
                db.execute(
                    "INSERT OR REPLACE INTO device_dns_resolvers_baseline(resolver_ip, recorded_at) VALUES(?, ?)",
                    (norm, int(now)),
                )
                count += 1
        return count

    def check_resolver_hijack(
        self,
        db: ledger.DB,
        current_resolvers: Sequence[str],
        *,
        now: int,
        allowed_resolvers: Sequence[str] = (),
    ) -> tuple[DevicePortAlert, ...]:
        ensure_device_ports_tables(db)
        rows = db.execute("SELECT resolver_ip FROM device_dns_resolvers_baseline").fetchall()
        baseline = {str(r["resolver_ip"]) for r in rows}
        allowed = set(_DEFAULT_ALLOWED_RESOLVERS) | {host_os._normalize_ip(r)[0] for r in allowed_resolvers}
        if not baseline:
            return ()
        alerts: list[DevicePortAlert] = []
        for raw_ip in current_resolvers:
            ip_norm, _ = host_os._normalize_ip(raw_ip)
            if ip_norm in baseline or ip_norm in allowed:
                continue
            alerts.append(
                _build_alert(
                    rule_code="DNS_RESOLVER_HIJACK",
                    severity="CRITICAL",
                    confidence=0.92,
                    attribution_verified=True,
                    entity_key="host:dns_config",
                    target_id=f"resolver:{ip_norm}",
                    summary=f"System DNS resolver drifted from baseline to unexpected server {ip_norm}",
                    facts={"unexpected_resolver": ip_norm, "baseline": sorted(baseline)},
                    mitre_tags=("T1584.002", "T1565.001"),
                    requires_llm_triage=True,
                    ts=int(now),
                )
            )
        return tuple(alerts)

    def evaluate_queries(
        self,
        db: ledger.DB,
        queries: Sequence[DnsQueryEvent],
        *,
        now: int,
        window_seconds: int = 300,
    ) -> DnsAnomalyReport:
        ensure_device_ports_tables(db)
        redacted_count = 0
        limitations: list[str] = []

        with db:
            db.execute("BEGIN IMMEDIATE")
            for q in queries:
                qclean = q.qname.strip().lower().rstrip(".")
                if not qclean or "<private>" in qclean:
                    redacted_count += 1
                    continue
                apex, leftmost = extract_apex_and_leftmost(qclean)
                ent = shannon_entropy_text(leftmost)
                sub_hash = hashlib.sha256(qclean.encode("utf-8")).hexdigest()[:24]
                db.execute(
                    """INSERT INTO device_dns_window(
                        apex, subdomain_hash, qtype, rcode, label_len, total_len, entropy, pid, ts
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        apex,
                        sub_hash,
                        q.qtype.upper(),
                        q.rcode.upper(),
                        len(leftmost),
                        len(qclean),
                        round(ent, 4),
                        int(q.pid),
                        int(q.ts),
                    ),
                )
            db.execute(
                """DELETE FROM device_dns_window
                   WHERE id NOT IN (SELECT id FROM device_dns_window ORDER BY id DESC LIMIT ?)""",
                (MAX_DNS_WINDOW_ROWS,),
            )

        if redacted_count > 0:
            limitations.append("MACOS_DNS_PRIVATE_REDACTED")

        cutoff = int(now) - max(60, int(window_seconds))
        rows = db.execute(
            """SELECT apex, subdomain_hash, qtype, rcode, label_len, total_len, entropy
               FROM device_dns_window
               WHERE ts >= ?""",
            (cutoff,),
        ).fetchall()

        by_apex: dict[str, list[sqlite3.Row]] = {}
        for r in rows:
            by_apex.setdefault(str(r["apex"]), []).append(r)

        alerts: list[DevicePortAlert] = []
        for apex, items in by_apex.items():
            if _is_cdn_target("0.0.0.0", apex):
                continue
            high_ent_subs = {
                str(r["subdomain_hash"])
                for r in items
                if float(r["entropy"]) >= self.tunnel_min_entropy
                and (int(r["label_len"]) >= self.tunnel_min_label_len or int(r["total_len"]) >= self.tunnel_min_total_len)
            }
            if len(high_ent_subs) >= self.tunnel_unique_subdomains:
                alerts.append(
                    _build_alert(
                        rule_code="DNS_TUNNEL_HIGH_ENTROPY",
                        severity="HIGH",
                        confidence=0.90,
                        attribution_verified=True,
                        entity_key=f"dns:{apex}",
                        target_id=apex,
                        summary=f"High-entropy DNS tunneling suspected under {apex} ({len(high_ent_subs)} unique subdomains in {window_seconds}s)",
                        facts={"apex": apex, "unique_high_entropy_subdomains": len(high_ent_subs)},
                        mitre_tags=("T1071.004", "T1048.003"),
                        requires_llm_triage=True,
                        ts=int(now),
                    )
                )

            txt_like = [r for r in items if str(r["qtype"]) in {"TXT", "NULL"}]
            if len(items) >= 10 and (len(txt_like) / len(items)) > 0.5:
                # Check none of the raw query batch were standard verification records
                non_benign_txt = [
                    q for q in queries
                    if extract_apex_and_leftmost(q.qname)[0] == apex
                    and q.qtype.upper() in {"TXT", "NULL"}
                    and not q.qname.lower().startswith(_DNS_BENIGN_TXT_PREFIXES)
                ]
                if not queries or non_benign_txt:
                    alerts.append(
                        _build_alert(
                            rule_code="DNS_TXT_EXFIL_BURST",
                            severity="HIGH",
                            confidence=0.86,
                            attribution_verified=True,
                            entity_key=f"dns:{apex}",
                            target_id=f"txt:{apex}",
                            summary=f"Suspicious TXT/NULL DNS exfiltration burst under {apex} ({len(txt_like)}/{len(items)} queries)",
                            facts={"apex": apex, "txt_count": len(txt_like), "total": len(items)},
                            mitre_tags=("T1071.004", "T1048.003"),
                            requires_llm_triage=True,
                            ts=int(now),
                        )
                    )

        if alerts:
            state = CheckState.EXPOSED
        elif redacted_count > 0:
            state = CheckState.UNKNOWN
        else:
            state = CheckState.NOT_OBSERVED

        return DnsAnomalyReport(
            alerts=tuple(alerts),
            check_state=state,
            limitations=tuple(limitations),
            redacted_queries=redacted_count,
            ts=int(now),
        )
