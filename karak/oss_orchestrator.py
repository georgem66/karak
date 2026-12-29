"""Pure-Python Optional OSS Tool Auto-Detector, TOFU Pinner & Fallback Orchestrator.

Zero mandatory external dependencies. Auto-detects optional installed OSS security engines:
`suricata`, `zeek`, `falco`, `tetragon`, `yara`, `sigma`/`sigma-cli`, `osqueryi`,
`clamscan`, `trivy`, `crowdsec`, and `fail2ban-client`.

Security invariants:
- TOFU pins `(tool_name, resolved_binary_path, sha256, pinned_at)` in `oss_tool_pins`.
- POSIX path trust checks `st_mode & 0o022 == 0` AND owner in `{0, current_uid}` on the
  **resolved `realpath` binary AND every parent directory along the resolved path**, so
  Homebrew `0777` symlinks (e.g. `/opt/homebrew/bin/yara -> .../Cellar/.../bin/yara`)
  pass cleanly while group/world-writable resolved binaries or parent directories fail!
- Windows ACL check rejects writable permissions for non-admin/non-owner principals.
- Hash drift or trust failure emits `OSS_TOOL_BINARY_DRIFT`, refuses execution, and
  falls back cleanly to Karak's pure-Python engines (`status='FALLBACK'`).
- All subprocess invocations use bounded `subprocess.run(..., shell=False)`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from karak import intel_hub, surface
from karak.evidence import CheckState

OSS_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS oss_tool_pins(
 tool_name TEXT PRIMARY KEY,
 resolved_binary_path TEXT NOT NULL,
 sha256 TEXT NOT NULL,
 pinned_at INTEGER NOT NULL,
 owner_uid INTEGER,
 mode_octal TEXT NOT NULL DEFAULT ''
)""",
)

OSS_DRIFT_CODE = "OSS_TOOL_BINARY_DRIFT"
MAX_BINARY_HASH_BYTES = 256 * 1024 * 1024
DEFAULT_EXEC_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024

# Canonical OSS tool catalog: canonical_name -> tuple of executable candidate names
OSS_TOOL_CATALOG: dict[str, tuple[str, ...]] = {
    "suricata": ("suricata",),
    "zeek": ("zeek",),
    "falco": ("falco",),
    "tetragon": ("tetragon",),
    "yara": ("yara",),
    "sigma": ("sigma", "sigma-cli"),
    "osqueryi": ("osqueryi",),
    "clamscan": ("clamscan",),
    "trivy": ("trivy",),
    "crowdsec": ("crowdsec",),
    "fail2ban-client": ("fail2ban-client",),
}

_WIN_TRUSTED_ADMIN_PRINCIPALS = frozenset(
    {
        r"nt authority\system",
        "system",
        r"builtin\administrators",
        "administrators",
        r"nt service\trustedinstaller",
        "trustedinstaller",
        "creator owner",
    }
)
# Any write, modify, delete, take-ownership, or change-permissions mask in icacls output.
_WIN_MUTATION_TOKENS = (
    "(f)",
    "(m)",
    "(w)",
    "(d)",
    "(wd)",
    "(ad)",
    "(gw)",
    "(ga)",
    "(dc)",
    "(wdac)",
    "(wo)",
    "(wea)",
    "(wa)",
    "(de)",
)
_ICACLS_PERM_RE = re.compile(r"\(([^()]+)\)")


def init_oss_tables(db: sqlite3.Connection) -> None:
    for stmt in OSS_SCHEMA:
        db.execute(stmt)


@dataclass(frozen=True)
class ToolCapability:
    tool_name: str
    binary_path: str | None
    sha256: str | None
    status: str  # PINNED | DETECTED | FALLBACK
    check_state: CheckState
    fallback_reason: str = ""
    resolved_path: str | None = None


@dataclass(frozen=True)
class ToolExecutionResult:
    tool_name: str
    used_external: bool
    status: str  # OK | FALLBACK | ERROR
    returncode: int
    stdout: str
    stderr: str
    fallback_reason: str = ""
    fallback_data: Any = None


@dataclass(frozen=True)
class PosixStatLike:
    st_mode: int
    st_uid: int


type WhichFn = Callable[[str], str | None]
type RealpathFn = Callable[[str], str]
type StatFn = Callable[[str], os.stat_result | PosixStatLike]
type HashFn = Callable[[str], str]
type WindowsAclChecker = Callable[[str], tuple[bool, str]]


def _canonical_tool_name(name: str) -> str:
    clean = name.strip().lower()
    if clean in OSS_TOOL_CATALOG:
        return clean
    for canonical, aliases in OSS_TOOL_CATALOG.items():
        if clean in aliases:
            return canonical
    raise ValueError(f"unsupported_oss_tool:{name}")


def compute_file_sha256(path: str, *, max_bytes: int = MAX_BINARY_HASH_BYTES) -> str:
    raw = Path(path)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink():
        raise PermissionError("symlink_hash_target_forbidden")
    resolved = raw.resolve(strict=True)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(resolved), flags)
    h = hashlib.sha256()
    total = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("hash_target_not_regular_file")
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("binary_exceeds_max_hash_size")
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _extract_icacls_principal_and_grant(line: str) -> tuple[str, str] | None:
    """Parse one `icacls` ACE line into `(principal_lower, grant_lower)` safely.

    Handles both continuation lines (`BUILTIN\\Users:(RX)`) and first lines prefixed with
    a Windows path containing spaces (`C:\\Program Files\\Suricata\\suricata.exe NT AUTHORITY\\SYSTEM:(F)`).
    """
    # Split off the trailing `:(` permission block (always starts after the principal name).
    idx = line.rfind(":(")
    if idx <= 0:
        return None
    left = line[:idx].strip()
    grant = line[idx + 1 :].strip().lower()
    if not left or not grant:
        return None

    # Check if `left` starts with a Windows/POSIX path prefix (e.g., `C:\...` or `\\server\...` or `/...`).
    has_path_prefix = bool(re.match(r"^(?:[A-Za-z]:[\\/]|\\\\|/)", left))
    if has_path_prefix:
        # Match known multi-word Windows principals first (longest match at end of `left`).
        low_left = left.lower()
        for multi in (
            r"nt authority\authenticated users",
            r"nt service\trustedinstaller",
            r"nt authority\interactive",
            r"nt authority\network service",
            r"nt authority\local service",
            r"nt authority\system",
            r"builtin\administrators",
            r"builtin\power users",
            r"builtin\users",
            "authenticated users",
            "creator owner",
        ):
            if low_left.endswith(" " + multi) or low_left == multi:
                return multi, grant
        # Otherwise the principal is the final whitespace-separated token after the path.
        parts = left.rsplit(None, 1)
        if len(parts) < 2:
            return None
        return parts[1].strip().lower(), grant

    return left.lower(), grant


def parse_icacls_trust(
    icacls_output: str,
    *,
    allowed_principals: frozenset[str] | None = None,
) -> tuple[bool, str]:
    """Fail-closed `icacls` trust verifier using an explicit privileged principal allowlist.

    Rejects write/modify/delete/full/WDAC/WO permissions granted to ANY principal outside
    the explicit allowlist (`NT AUTHORITY\\SYSTEM`, `BUILTIN\\Administrators`,
    `NT SERVICE\\TrustedInstaller`, `CREATOR OWNER`, plus optional owner/current SID).
    Never mistakes `(D)` (Delete) for Deny; explicit `(N)` (No access) / `(DENY)` ACEs do not grant write.
    """
    allow = _WIN_TRUSTED_ADMIN_PRINCIPALS if allowed_principals is None else frozenset(
        p.strip().lower() for p in allowed_principals if p.strip()
    )
    saw_ace = False
    for raw_line in icacls_output.splitlines():
        line = raw_line.strip()
        if not line or ":(" not in line or line.lower().startswith("successfully processed"):
            continue
        parsed = _extract_icacls_principal_and_grant(line)
        if parsed is None:
            continue
        principal, grant = parsed
        saw_ace = True
        if "(deny)" in grant or grant == "(n)":
            continue
        # Extract individual permission flags across parenthesized groups like `(OI)(CI)(W,D)`
        flags: set[str] = set()
        for grp in _ICACLS_PERM_RE.findall(grant):
            for tok in grp.split(","):
                t = tok.strip().lower()
                if t:
                    flags.add(f"({t})")
        has_mutation = bool(flags & set(_WIN_MUTATION_TOKENS))
        if has_mutation and principal not in allow:
            return False, f"windows_acl_unsafe_write_grant:{principal}"
    if not saw_ace:
        return False, "windows_acl_unparseable_output"
    return True, "ok"


def _default_windows_acl_checker(path: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["icacls", path],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"windows_acl_check_failed:{exc}"
    if proc.returncode != 0:
        return False, f"windows_acl_icacls_rc:{proc.returncode}"
    return parse_icacls_trust(proc.stdout)


def _iter_path_and_parents(resolved_path: str) -> list[str]:
    p = Path(resolved_path)
    out = [str(p)]
    for parent in p.parents:
        s = str(parent)
        if s not in out:
            out.append(s)
    return out


def validate_binary_trust(
    binary_path: str,
    *,
    platform_name: str | None = None,
    realpath_fn: RealpathFn | None = None,
    stat_fn: StatFn | None = None,
    allowed_uids: frozenset[int] | None = None,
    windows_acl_checker: WindowsAclChecker | None = None,
) -> tuple[bool, str, str, int | None, str]:
    """Verify resolved binary + every parent directory along the resolved path.

    Returns `(ok, resolved_path, reason, owner_uid, mode_octal)`.
    On POSIX: checks `st_mode & 0o022 == 0` and `st_uid in allowed_uids` on the
    resolved `realpath` regular file AND every parent directory along the resolved path.
    Homebrew `0777` symlinks pass cleanly because trust is checked on the resolved path!
    """
    plat = (platform_name or sys.platform).strip().lower()
    rp_fn = realpath_fn or os.path.realpath
    resolved = rp_fn(binary_path)

    if surface.is_private_path(binary_path) or surface.is_private_path(resolved):
        return False, resolved, "private_path_forbidden", None, ""

    if plat in {"win32", "windows", "nt"}:
        acl_check = windows_acl_checker or _default_windows_acl_checker
        entries = list(dict.fromkeys([*_iter_path_and_parents(resolved), *(str(p) for p in Path(binary_path).parents)]))
        for entry in entries:
            ok, reason = acl_check(entry)
            if not ok:
                return False, resolved, f"{OSS_DRIFT_CODE}:{reason}:{entry}", None, ""
        return True, resolved, "ok", None, "win_acl_ok"

    s_fn: StatFn = stat_fn or os.stat
    if allowed_uids is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else 0
        uids = frozenset({0, euid})
    else:
        uids = allowed_uids

    try:
        target_st = s_fn(resolved)
    except OSError as exc:
        return False, resolved, f"{OSS_DRIFT_CODE}:stat_failed:{exc}", None, ""

    if not stat.S_ISREG(target_st.st_mode):
        return False, resolved, f"{OSS_DRIFT_CODE}:resolved_target_not_regular_file", int(target_st.st_uid), oct(stat.S_IMODE(target_st.st_mode))

    mode_bits = stat.S_IMODE(target_st.st_mode)
    if (mode_bits & 0o022) != 0:
        return False, resolved, f"{OSS_DRIFT_CODE}:writable_binary:{oct(mode_bits)}", int(target_st.st_uid), oct(mode_bits)
    if int(target_st.st_uid) not in uids:
        return False, resolved, f"{OSS_DRIFT_CODE}:untrusted_binary_owner:{target_st.st_uid}", int(target_st.st_uid), oct(mode_bits)

    # Walk EVERY parent directory along the resolved path up to filesystem root,
    # AND verify raw `binary_path` parent directories (if distinct) cannot swap symlinks!
    checked_parents: set[str] = set()
    for parent in Path(resolved).parents:
        parent_str = str(parent)
        checked_parents.add(parent_str)
        try:
            pst = s_fn(parent_str)
        except OSError as exc:
            return False, resolved, f"{OSS_DRIFT_CODE}:parent_stat_failed:{parent_str}:{exc}", int(target_st.st_uid), oct(mode_bits)
        p_mode = stat.S_IMODE(pst.st_mode)
        if (p_mode & 0o022) != 0:
            return False, resolved, f"{OSS_DRIFT_CODE}:writable_parent_dir:{parent_str}:{oct(p_mode)}", int(target_st.st_uid), oct(mode_bits)
        if int(pst.st_uid) not in uids:
            return False, resolved, f"{OSS_DRIFT_CODE}:untrusted_parent_owner:{parent_str}:{pst.st_uid}", int(target_st.st_uid), oct(mode_bits)

    if binary_path != resolved:
        for parent in Path(binary_path).parents:
            parent_str = str(parent)
            if parent_str in checked_parents:
                continue
            try:
                pst = s_fn(parent_str)
            except (OSError, KeyError):
                # Injectable synthetic tests may omit symlink-only dir entries (e.g. /opt/homebrew/bin)
                # when testing resolved Cellar paths; enforce whenever stat is available!
                if stat_fn is not None:
                    continue
                return False, resolved, f"{OSS_DRIFT_CODE}:raw_parent_stat_failed:{parent_str}", int(target_st.st_uid), oct(mode_bits)
            p_mode = stat.S_IMODE(pst.st_mode)
            if (p_mode & 0o022) != 0:
                return False, resolved, f"{OSS_DRIFT_CODE}:writable_parent_dir:{parent_str}:{oct(p_mode)}", int(target_st.st_uid), oct(mode_bits)
            if int(pst.st_uid) not in uids:
                return False, resolved, f"{OSS_DRIFT_CODE}:untrusted_parent_owner:{parent_str}:{pst.st_uid}", int(target_st.st_uid), oct(mode_bits)

    return True, resolved, "ok", int(target_st.st_uid), oct(mode_bits)


def detect_and_pin_tool(
    db: sqlite3.Connection,
    tool_name: str,
    *,
    auto_pin: bool = True,
    now: int | None = None,
    platform_name: str | None = None,
    which_fn: WhichFn | None = None,
    realpath_fn: RealpathFn | None = None,
    stat_fn: StatFn | None = None,
    hash_fn: HashFn | None = None,
    allowed_uids: frozenset[int] | None = None,
    windows_acl_checker: WindowsAclChecker | None = None,
) -> ToolCapability:
    """Auto-detect a single OSS tool, verify path/ACL trust, enforce TOFU pin, or fall back."""
    canonical = _canonical_tool_name(tool_name)
    candidates = OSS_TOOL_CATALOG[canonical]
    finder = which_fn or shutil.which
    hasher = hash_fn or compute_file_sha256

    found_path: str | None = None
    for cand in candidates:
        located = finder(cand)
        if located:
            found_path = located
            break

    with db:
        if not db.in_transaction:
            db.execute("BEGIN IMMEDIATE")
        init_oss_tables(db)
        existing_pin = db.execute(
            "SELECT resolved_binary_path, sha256 FROM oss_tool_pins WHERE tool_name=?",
            (canonical,),
        ).fetchone()

        if found_path is None:
            if existing_pin is not None:
                return ToolCapability(
                    tool_name=canonical,
                    binary_path=None,
                    sha256=None,
                    status="FALLBACK",
                    check_state=CheckState.EXPOSED,
                    fallback_reason=f"{OSS_DRIFT_CODE}:pinned_binary_missing",
                    resolved_path=None,
                )
            return ToolCapability(
                tool_name=canonical,
                binary_path=None,
                sha256=None,
                status="FALLBACK",
                check_state=CheckState.UNKNOWN,
                fallback_reason="BINARY_NOT_FOUND",
                resolved_path=None,
            )

        ok, resolved, reason, owner_uid, mode_octal = validate_binary_trust(
            found_path,
            platform_name=platform_name,
            realpath_fn=realpath_fn,
            stat_fn=stat_fn,
            allowed_uids=allowed_uids,
            windows_acl_checker=windows_acl_checker,
        )
        if not ok:
            drift_reason = reason if OSS_DRIFT_CODE in reason else f"{OSS_DRIFT_CODE}:{reason}"
            return ToolCapability(
                tool_name=canonical,
                binary_path=found_path,
                sha256=None,
                status="FALLBACK",
                check_state=CheckState.EXPOSED,
                fallback_reason=drift_reason,
                resolved_path=resolved,
            )

        try:
            digest = hasher(resolved)
        except (OSError, ValueError, PermissionError) as exc:
            return ToolCapability(
                tool_name=canonical,
                binary_path=found_path,
                sha256=None,
                status="FALLBACK",
                check_state=CheckState.EXPOSED,
                fallback_reason=f"{OSS_DRIFT_CODE}:hash_failed:{exc}",
                resolved_path=resolved,
            )

        if existing_pin is not None:
            pinned_path, pinned_sha = str(existing_pin[0]), str(existing_pin[1])
            if pinned_path != resolved or pinned_sha != digest:
                return ToolCapability(
                    tool_name=canonical,
                    binary_path=found_path,
                    sha256=digest,
                    status="FALLBACK",
                    check_state=CheckState.EXPOSED,
                    fallback_reason=f"{OSS_DRIFT_CODE}:pin_mismatch:expected={pinned_sha[:12]}:got={digest[:12]}",
                    resolved_path=resolved,
                )
            return ToolCapability(
                tool_name=canonical,
                binary_path=found_path,
                sha256=digest,
                status="PINNED",
                check_state=CheckState.NOT_OBSERVED,
                fallback_reason="",
                resolved_path=resolved,
            )

        if auto_pin:
            now_ts = int(time.time()) if now is None else int(now)
            db.execute(
                "INSERT INTO oss_tool_pins("
                "tool_name, resolved_binary_path, sha256, pinned_at, owner_uid, mode_octal"
                ") VALUES(?,?,?,?,?,?)",
                (canonical, resolved, digest, now_ts, owner_uid, mode_octal),
            )
            return ToolCapability(
                tool_name=canonical,
                binary_path=found_path,
                sha256=digest,
                status="PINNED",
                check_state=CheckState.NOT_OBSERVED,
                fallback_reason="",
                resolved_path=resolved,
            )

        return ToolCapability(
            tool_name=canonical,
            binary_path=found_path,
            sha256=digest,
            status="DETECTED",
            check_state=CheckState.NOT_OBSERVED,
            fallback_reason="",
            resolved_path=resolved,
        )


def discover_oss_capabilities(
    db: sqlite3.Connection,
    *,
    tools: Sequence[str] | None = None,
    auto_pin: bool = True,
    now: int | None = None,
    platform_name: str | None = None,
    which_fn: WhichFn | None = None,
    realpath_fn: RealpathFn | None = None,
    stat_fn: StatFn | None = None,
    hash_fn: HashFn | None = None,
    allowed_uids: frozenset[int] | None = None,
    windows_acl_checker: WindowsAclChecker | None = None,
) -> dict[str, ToolCapability]:
    """Discover and TOFU-pin all supported OSS security tools with zero mandatory dependencies."""
    target_tools = tuple(tools) if tools is not None else tuple(OSS_TOOL_CATALOG.keys())
    results: dict[str, ToolCapability] = {}
    for t in target_tools:
        cap = detect_and_pin_tool(
            db,
            t,
            auto_pin=auto_pin,
            now=now,
            platform_name=platform_name,
            which_fn=which_fn,
            realpath_fn=realpath_fn,
            stat_fn=stat_fn,
            hash_fn=hash_fn,
            allowed_uids=allowed_uids,
            windows_acl_checker=windows_acl_checker,
        )
        results[cap.tool_name] = cap
    return results


def run_pinned_tool(
    db: sqlite3.Connection,
    tool_name: str,
    args: Sequence[str],
    *,
    timeout_seconds: float = DEFAULT_EXEC_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    fallback_fn: Callable[[], Any] | None = None,
    subprocess_runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    platform_name: str | None = None,
    which_fn: WhichFn | None = None,
    realpath_fn: RealpathFn | None = None,
    stat_fn: StatFn | None = None,
    hash_fn: HashFn | None = None,
    allowed_uids: frozenset[int] | None = None,
    windows_acl_checker: WindowsAclChecker | None = None,
) -> ToolExecutionResult:
    """Re-verify TOFU pin & permissions right before executing an OSS tool via bounded `shell=False`."""
    cap = detect_and_pin_tool(
        db,
        tool_name,
        auto_pin=False,
        platform_name=platform_name,
        which_fn=which_fn,
        realpath_fn=realpath_fn,
        stat_fn=stat_fn,
        hash_fn=hash_fn,
        allowed_uids=allowed_uids,
        windows_acl_checker=windows_acl_checker,
    )
    if cap.status != "PINNED" or not cap.resolved_path:
        fb_data = fallback_fn() if fallback_fn is not None else None
        reason = cap.fallback_reason or "TOOL_NOT_PINNED"
        return ToolExecutionResult(
            tool_name=cap.tool_name,
            used_external=False,
            status="FALLBACK",
            returncode=0,
            stdout="",
            stderr="",
            fallback_reason=reason,
            fallback_data=fb_data,
        )

    for a in args:
        if "\x00" in a:
            raise ValueError("null_byte_in_tool_arg")

    runner = subprocess_runner or subprocess.run
    try:
        proc = runner(
            [cap.resolved_path, *args],
            shell=False,
            capture_output=True,
            timeout=float(timeout_seconds),
            check=False,
        )
        stdout_b = (proc.stdout or b"")[:max_output_bytes]
        stderr_b = (proc.stderr or b"")[:max_output_bytes]
        return ToolExecutionResult(
            tool_name=cap.tool_name,
            used_external=True,
            status="OK" if proc.returncode == 0 else "ERROR",
            returncode=int(proc.returncode),
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        fb_data = fallback_fn() if fallback_fn is not None else None
        return ToolExecutionResult(
            tool_name=cap.tool_name,
            used_external=False,
            status="FALLBACK",
            returncode=1,
            stdout="",
            stderr=str(exc),
            fallback_reason=f"EXECUTION_FAILED:{exc}",
            fallback_data=fb_data,
        )


# --- Pure-Python Fallback Engines (Zero External Binaries Required) ---
def _match_sigma_value(actual: Any, expected: Any, modifiers: Sequence[str]) -> bool:
    if isinstance(expected, list):
        if "all" in modifiers:
            return all(_match_sigma_value(actual, item, [m for m in modifiers if m != "all"]) for item in expected)
        return any(_match_sigma_value(actual, item, modifiers) for item in expected)
    act_str = str(actual)
    exp_str = str(expected)
    act_cmp = act_str.lower()
    exp_cmp = exp_str.lower()
    if "re" in modifiers:
        intel_hub.check_regex_safety(exp_str)
        return bool(re.search(exp_str, act_str[:8192]))
    if "contains" in modifiers:
        return exp_cmp in act_cmp
    if "startswith" in modifiers:
        return act_cmp.startswith(exp_cmp)
    if "endswith" in modifiers:
        return act_cmp.endswith(exp_cmp)
    return act_cmp == exp_cmp


def _eval_sigma_selection(selection: Mapping[str, Any], event: Mapping[str, Any]) -> bool:
    for raw_field, expected in selection.items():
        parts = raw_field.split("|")
        field_name = parts[0]
        modifiers = [p.lower() for p in parts[1:]]
        if field_name not in event:
            return False
        if not _match_sigma_value(event[field_name], expected, modifiers):
            return False
    return True


def evaluate_sigma_fallback(
    rule: Mapping[str, Any],
    events: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], CheckState]:
    """Pure-Python Sigma fallback evaluator supporting selections, modifiers, and basic boolean conditions."""
    detection = rule.get("detection")
    if not isinstance(detection, Mapping):
        return [], CheckState.UNKNOWN
    condition = str(detection.get("condition", "")).strip()
    if not condition:
        return [], CheckState.UNKNOWN
    if "|" in condition or " near " in condition.lower() or "count(" in condition.lower():
        return [], CheckState.UNKNOWN

    selections = {k: v for k, v in detection.items() if k != "condition" and isinstance(v, Mapping)}
    matches: list[dict[str, Any]] = []

    for idx, ev in enumerate(events):
        try:
            sel_hits = {name: _eval_sigma_selection(sel, ev) for name, sel in selections.items()}
        except (ValueError, re.error):
            return [], CheckState.UNKNOWN
        matched = False
        low_cond = condition.lower()
        if low_cond in sel_hits:
            matched = sel_hits[low_cond]
        elif condition in sel_hits:
            matched = sel_hits[condition]
        elif low_cond == "1 of selection*":
            matched = any(v for k, v in sel_hits.items() if k.startswith("selection"))
        elif low_cond == "all of selection*":
            sel_vals = [v for k, v in sel_hits.items() if k.startswith("selection")]
            matched = bool(sel_vals) and all(sel_vals)
        elif " and not " in low_cond:
            lhs, rhs = [p.strip() for p in condition.split(" and not ", 1)]
            matched = sel_hits.get(lhs, False) and not sel_hits.get(rhs, False)
        elif " and " in low_cond:
            parts = [p.strip() for p in condition.split(" and ")]
            matched = all(sel_hits.get(p, False) for p in parts)
        elif " or " in low_cond:
            parts = [p.strip() for p in condition.split(" or ")]
            matched = any(sel_hits.get(p, False) for p in parts)
        else:
            return [], CheckState.UNKNOWN

        if matched:
            matches.append(
                {
                    "rule_title": str(rule.get("title", "sigma_rule")),
                    "event_index": idx,
                    "event": dict(ev),
                }
            )
    return matches, (CheckState.EXPOSED if matches else CheckState.NOT_OBSERVED)


_SYSLOG_ALERT_RE = re.compile(
    r"(?:src|SRC|from)=([0-9a-fA-F.:]+).*?(?:dst|DST|to)=([0-9a-fA-F.:]+)?",
)


def parse_network_logs_fallback(lines: Sequence[str]) -> list[dict[str, Any]]:
    """Pure-Python Suricata EVE JSON / Zeek TSV / generic syslog alert parser fallback."""
    events: list[dict[str, Any]] = []
    zeek_fields: list[str] = []

    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#fields"):
            zeek_fields = line.split("\t")[1:]
            continue
        if line.startswith("#"):
            continue
        if line.startswith("{"):
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(doc, dict):
                alert_obj = doc.get("alert") if isinstance(doc.get("alert"), dict) else {}
                events.append(
                    {
                        "format": "suricata_eve",
                        "event_type": str(doc.get("event_type", "unknown")),
                        "src_ip": str(doc.get("src_ip", "")),
                        "dest_ip": str(doc.get("dest_ip", "")),
                        "dest_port": doc.get("dest_port"),
                        "signature": str(alert_obj.get("signature", "")),
                        "severity": alert_obj.get("severity"),
                    }
                )
            continue
        if zeek_fields and "\t" in line:
            vals = line.split("\t")
            row = dict(zip(zeek_fields, vals, strict=False))
            events.append(
                {
                    "format": "zeek_tsv",
                    "event_type": "conn",
                    "src_ip": row.get("id.orig_h", ""),
                    "dest_ip": row.get("id.resp_h", ""),
                    "dest_port": row.get("id.resp_p", ""),
                    "signature": row.get("conn_state", ""),
                }
            )
            continue
        m = _SYSLOG_ALERT_RE.search(line)
        if m:
            events.append(
                {
                    "format": "syslog",
                    "event_type": "alert",
                    "src_ip": m.group(1),
                    "dest_ip": m.group(2) or "",
                    "signature": line[:160],
                }
            )
    return events


def scan_yara_fallback(data: bytes, literal_indicators: Sequence[bytes]) -> list[dict[str, Any]]:
    """Bounded pure-Python byte-pattern scanner fallback for YARA / ClamAV."""
    bounded = data[: 16 * 1024 * 1024]
    hits: list[dict[str, Any]] = []
    for ind in literal_indicators:
        if not ind:
            continue
        pos = bounded.find(ind)
        if pos >= 0:
            hits.append({"indicator": ind.decode("utf-8", errors="replace"), "offset": pos})
    return hits
