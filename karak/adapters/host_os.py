"""Unified cross-OS low-level host collector, ACL, process, and watcher abstraction.

Supports:
  - Linux: `/proc/<pid>/*`, `/proc/net/*`, `NETLINK_SOCK_DIAG`, `inotify`, `O_NOFOLLOW`/POSIX ACLs,
    `SIGSTOP`/`SIGCONT`.
  - macOS: self-calibrating loopback-canary `libproc` + merged unprivileged `netstat -anv` + `lsof`
    fallback (`LIBPROC_ABI_FALLBACK`), cached `codesign`, `scutil --dns`/`--proxy`,
    `sfltool dumpbtm`, `kqueue` strictly capped at `<= 96` FDs, `O_NOFOLLOW`/POSIX ACLs.
  - Windows: direct `ctypes.WinDLL` calls with explicit `argtypes` + `restype` ONLY (strict zero
    callback-thunk invariant) for `CreateToolhelp32Snapshot`, `GetProcessTimes` (degrading cleanly
    on `ERROR_ACCESS_DENIED` to `CheckState.UNKNOWN` + `ATTRIBUTION_DENIED_BY_OS_POLICY` while
    preserving partial socket/PID info), `GetExtendedTcpTable`/`GetExtendedUdpTable`,
    `WinVerifyTrust` (offline), `GetFileAttributesW` (`FILE_ATTRIBUTE_REPARSE_POINT`), NTFS ACLs,
    `NtSuspendProcess`/`NtResumeProcess`, `NtQuerySystemInformation(SystemProcessInformation)`
    (`WaitReason == 5`), and `ReadDirectoryChangesW`.

Every OS call is injectable via protocol/callables for 100% offline cross-OS CI testing.
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from karak import surface
from karak.evidence import CheckState

# ---------------------------------------------------------------------------
# Constants (Cross-OS)
# ---------------------------------------------------------------------------

MAX_KQUEUE_FDS = 96
MAX_PROC_READ_BYTES = 1_048_576
DEFAULT_SUBPROCESS_TIMEOUT_S = 2.0

# Windows Win32 constants
ERROR_ACCESS_DENIED = 5
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SUSPEND_RESUME = 0x0800
TH32CS_SNAPPROCESS = 0x00000002
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1
WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOCATION_CHECK_NONE = 0x00000010
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00000004
SYSTEM_PROCESS_INFORMATION_CLASS = 5
WAIT_REASON_SUSPENDED = 5
THREAD_STATE_WAITING = 5
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OVERLAPPED = 0x40000000
ERROR_IO_PENDING = 997
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
FILE_NOTIFY_CHANGE_FILE_NAME = 0x00000001
FILE_NOTIFY_CHANGE_DIR_NAME = 0x00000002
FILE_NOTIFY_CHANGE_ATTRIBUTES = 0x00000004
FILE_NOTIFY_CHANGE_SIZE = 0x00000008
FILE_NOTIFY_CHANGE_LAST_WRITE = 0x00000010
FILE_NOTIFY_CHANGE_SECURITY = 0x00000100

# Linux Netlink constants
AF_NETLINK = getattr(socket, "AF_NETLINK", 16)
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 0x01
NLM_F_DUMP = 0x300
NLMSG_DONE = 3
NLMSG_ERROR = 2

# Linux inotify constants
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_WATCH_DEFAULT = (
    IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE
)

# macOS libproc constants
PROC_PIDTBSDINFO = 3
PROC_PIDLISTFDS = 1
PROC_PIDFDSOCKETINFO = 3
PROX_FDTYPE_SOCKET = 2

# Security-relevant environment keys (NEVER capture secrets/unrelated tokens)
SECURITY_ENV_KEYS = frozenset({
    "DYLD_INSERT_LIBRARIES",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "ELECTRON_RUN_AS_NODE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
})

# Windows epoch (1601-01-01) -> Unix epoch (1970-01-01) in 100ns ticks
_FILETIME_EPOCH_DIFF_100NS = 116_444_736_000_000_000

_LINUX_TCP_STATES: dict[int, str] = {
    0x01: "ESTABLISHED",
    0x02: "SYN_SENT",
    0x03: "SYN_RECV",
    0x04: "FIN_WAIT1",
    0x05: "FIN_WAIT2",
    0x06: "TIME_WAIT",
    0x07: "CLOSE",
    0x08: "CLOSE_WAIT",
    0x09: "LAST_ACK",
    0x0A: "LISTEN",
    0x0B: "CLOSING",
}

_WIN_TCP_STATES: dict[int, str] = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RECV",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

_WIN_NOTIFY_ACTIONS: dict[int, str] = {
    1: "ADDED",
    2: "REMOVED",
    3: "MODIFIED",
    4: "RENAMED_OLD",
    5: "RENAMED_NEW",
}


# ---------------------------------------------------------------------------
# Path Safety Helpers
# ---------------------------------------------------------------------------

def ensure_not_private_path(path: Path | str) -> Path:
    """Enforce `surface.is_private_path()` before AND after `.resolve(strict=False)`."""
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    resolved = Path(path).resolve(strict=False)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    return resolved


# ---------------------------------------------------------------------------
# Normalized Cross-OS Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RawCodeSignResult:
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
    check_state: CheckState = CheckState.NOT_OBSERVED
    limitation_code: str = ""


@dataclass(frozen=True)
class RawProcessInfo:
    pid: int
    ppid: int = 0
    proc_start_ns: int = 0
    uid: int = -1
    comm: str = ""
    exe_path: str = ""
    exe_deleted_or_memfd: bool = False
    argv: tuple[str, ...] = ()
    env_items: tuple[tuple[str, str], ...] = ()
    open_paths: tuple[str, ...] = ()
    suspicious_maps: tuple[str, ...] = ()
    is_os_protected: bool = False
    check_state: CheckState = CheckState.NOT_OBSERVED
    limitation_code: str = ""

    def env_dict(self) -> dict[str, str]:
        return dict(self.env_items)


@dataclass(frozen=True)
class RawSocketEntry:
    protocol: str  # TCP | UDP
    family: str  # IPv4 | IPv6
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str  # LISTEN | ESTABLISHED | SYN_SENT | SYN_RECV | CONNECTED_UDP | UNBOUND
    pid: int = 0
    inode: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    source: str = ""


@dataclass(frozen=True)
class RawProxyConfig:
    http_host: str = ""
    http_port: int = 0
    https_host: str = ""
    https_port: int = 0
    socks_host: str = ""
    socks_port: int = 0
    configured_ports: frozenset[int] = frozenset()
    raw_source: str = ""


@dataclass(frozen=True)
class RawDnsConfig:
    resolvers: tuple[str, ...] = ()
    search_domains: tuple[str, ...] = ()
    source: str = ""


@dataclass(frozen=True)
class RawBtmItem:
    name: str
    identifier: str
    item_type: str
    path: str
    team_id: str = ""
    disposition: str = ""


@dataclass(frozen=True)
class RawWatchEvent:
    path: str
    mask: str
    ts: int


@dataclass(frozen=True)
class FileSecurityCheck:
    path: str
    exists: bool
    is_symlink_or_reparse: bool
    reparse_point: bool
    mode: int
    owner_uid: int
    acl_strict: bool
    check_state: CheckState
    limitation_code: str = ""
    detail: str = ""


@dataclass(frozen=True)
class ProcessSuspendState:
    pid: int
    exists: bool
    is_suspended: bool
    wait_reason: int | None
    state_code: str
    check_state: CheckState
    limitation_code: str = ""


@dataclass(frozen=True)
class HostCollectionResult:
    sockets: tuple[RawSocketEntry, ...]
    processes: dict[int, RawProcessInfo]
    check_state: CheckState
    limitations: tuple[str, ...] = ()
    omitted_pids: int = 0
    fallback_used: str = ""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[Sequence[str], float], CommandResult]


def default_command_runner(argv: Sequence[str], timeout_s: float = DEFAULT_SUBPROCESS_TIMEOUT_S) -> CommandResult:
    """Bounded subprocess execution with strict shell=False."""
    if not argv:
        raise ValueError("empty_command")
    try:
        proc = subprocess.run(
            list(argv),
            shell=False,
            capture_output=True,
            text=True,
            timeout=max(0.1, min(float(timeout_s), 10.0)),
            check=False,
        )
        return CommandResult(proc.returncode, proc.stdout or "", proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return CommandResult(127, "", str(exc))


# ---------------------------------------------------------------------------
# Injectable Backend Protocol
# ---------------------------------------------------------------------------

@runtime_checkable
class HostOSBackend(Protocol):
    platform_name: str

    def collect_sockets_and_processes(self) -> HostCollectionResult: ...
    def get_process_info(self, pid: int) -> RawProcessInfo: ...
    def verify_codesign(self, exe_path: str) -> RawCodeSignResult: ...
    def get_proxy_config(self) -> RawProxyConfig: ...
    def get_dns_config(self) -> RawDnsConfig: ...
    def get_btm_items(self) -> tuple[RawBtmItem, ...]: ...
    def check_file_security(self, path: Path | str) -> FileSecurityCheck: ...
    def enforce_private_acl(self, path: Path | str) -> FileSecurityCheck: ...
    def suspend_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]: ...
    def resume_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]: ...
    def query_process_suspend_state(self, pid: int) -> ProcessSuspendState: ...
    def watch_paths(
        self, paths: Sequence[Path | str], *, timeout_s: float = 0.0
    ) -> tuple[tuple[RawWatchEvent, ...], CheckState, tuple[str, ...]]: ...


# ---------------------------------------------------------------------------
# Pure Cross-OS Parsers (100% Offline Testable on Any Platform)
# ---------------------------------------------------------------------------

def _normalize_ip(raw: str) -> tuple[str, str]:
    cleaned = raw.strip().strip("[]")
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    if cleaned in {"*", ""}:
        return "0.0.0.0", "IPv4"
    try:
        ip = ipaddress.ip_address(cleaned)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped), "IPv4"
        return ip.compressed, ("IPv6" if ip.version == 6 else "IPv4")
    except ValueError:
        return cleaned, ("IPv6" if ":" in cleaned else "IPv4")


def _decode_linux_hex_ip(hex_str: str, family: str) -> str:
    raw = bytes.fromhex(hex_str)
    if family == "IPv4" and len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    if family == "IPv6" and len(raw) == 16:
        # Linux /proc/net/tcp6 stores four 32-bit little-endian words
        words = struct.unpack("<4I", raw)
        packed = struct.pack(">4I", *words)
        ip = ipaddress.IPv6Address(packed)
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return ip.compressed
    return "0.0.0.0" if family == "IPv4" else "::"


def parse_proc_net_table(text: str, *, protocol: str, family: str) -> tuple[RawSocketEntry, ...]:
    """Parse Linux `/proc/net/{tcp,tcp6,udp,udp6}` table."""
    entries: list[RawSocketEntry] = []
    proto_u = protocol.upper()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            loc_hex, loc_port_hex = parts[1].split(":", 1)
            rem_hex, rem_port_hex = parts[2].split(":", 1)
            local_ip = _decode_linux_hex_ip(loc_hex, family)
            remote_ip = _decode_linux_hex_ip(rem_hex, family)
            local_port = int(loc_port_hex, 16)
            remote_port = int(rem_port_hex, 16)
            state_num = int(parts[3], 16)
            inode = int(parts[9])
        except ValueError:
            continue
        if proto_u == "UDP":
            if state_num == 0x07 and remote_port == 0:
                state = "LISTEN"
            elif remote_port > 0:
                state = "CONNECTED_UDP"
            else:
                state = "UNBOUND"
        else:
            state = _LINUX_TCP_STATES.get(state_num, f"STATE_{state_num:02X}")
        eff_family = "IPv4" if "." in local_ip else "IPv6"
        entries.append(
            RawSocketEntry(
                protocol=proto_u,
                family=eff_family,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=state,
                pid=0,
                inode=inode,
                source="proc_net",
            )
        )
    return tuple(entries)


def parse_proc_stat(
    text: str, *, boot_time_s: int = 0, clk_tck: int = 100
) -> tuple[int, str, int, str, int]:
    """Parse Linux `/proc/<pid>/stat` handling spaces/parens inside comm.

    Returns `(pid, comm, ppid, state_char, proc_start_ns)`.
    """
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen < 0 or rparen <= lparen:
        raise ValueError("malformed_proc_stat")
    pid = int(text[:lparen].strip())
    comm = text[lparen + 1 : rparen]
    rest = text[rparen + 2 :].split()
    if len(rest) < 20:
        raise ValueError("truncated_proc_stat")
    state_char = rest[0]
    ppid = int(rest[1])
    starttime_ticks = int(rest[19])
    ticks_per_sec = max(1, int(clk_tck))
    start_ns = int(boot_time_s) * 1_000_000_000 + (starttime_ticks * 1_000_000_000) // ticks_per_sec
    return pid, comm, ppid, state_char, start_ns


def build_netlink_sock_diag_request(
    *, family: int = socket.AF_INET, protocol: int = socket.IPPROTO_TCP, seq: int = 1
) -> bytes:
    """Build a Linux `NETLINK_SOCK_DIAG` `inet_diag_req_v2` dump request."""
    # inet_diag_req_v2 (56 bytes):
    # u8 sdiag_family, u8 sdiag_protocol, u8 idiag_ext, u8 pad, u32 idiag_states,
    # inet_diag_sockid (48 bytes)
    req_body = struct.pack("=BBBBI", family, protocol, 0, 0, 0xFFFFFFFF) + (b"\x00" * 48)
    nlmsg_len = 16 + len(req_body)
    nlmsghdr = struct.pack("=IHHII", nlmsg_len, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, seq, 0)
    return nlmsghdr + req_body


def parse_netlink_sock_diag_response(
    data: bytes, *, protocol: str = "TCP"
) -> tuple[RawSocketEntry, ...]:
    """Parse Linux `NETLINK_SOCK_DIAG` (`inet_diag_msg`) binary messages."""
    entries: list[RawSocketEntry] = []
    offset = 0
    proto_u = protocol.upper()
    total = len(data)
    while offset + 16 <= total:
        nlmsg_len, nlmsg_type, _flags, _seq, _pid = struct.unpack_from("=IHHII", data, offset)
        if nlmsg_len < 16 or offset + nlmsg_len > total:
            break
        if nlmsg_type == NLMSG_DONE:
            break
        if nlmsg_type == NLMSG_ERROR:
            offset += (nlmsg_len + 3) & ~3
            continue
        payload_off = offset + 16
        # inet_diag_msg is 72 bytes:
        # u8 family, u8 state, u8 timer, u8 retrans,
        # sockid: !H sport, !H dport, 16B src, 16B dst, I iface, Q cookie (48 bytes)
        # u32 expires, u32 rqueue, u32 wqueue, u32 uid, u32 inode (20 bytes)
        if payload_off + 72 <= offset + nlmsg_len:
            fam_num, state_num, _timer, _retrans = struct.unpack_from("=BBBB", data, payload_off)
            sport, dport = struct.unpack_from("!HH", data, payload_off + 4)
            src_raw = data[payload_off + 8 : payload_off + 24]
            dst_raw = data[payload_off + 24 : payload_off + 40]
            _expires, _rqueue, _wqueue, _uid, inode = struct.unpack_from("=IIIII", data, payload_off + 52)
            if fam_num == socket.AF_INET:
                local_ip = str(ipaddress.IPv4Address(src_raw[:4]))
                remote_ip = str(ipaddress.IPv4Address(dst_raw[:4]))
                fam_str = "IPv4"
            elif fam_num == socket.AF_INET6:
                lip = ipaddress.IPv6Address(src_raw)
                rip = ipaddress.IPv6Address(dst_raw)
                local_ip = str(lip.ipv4_mapped) if lip.ipv4_mapped else lip.compressed
                remote_ip = str(rip.ipv4_mapped) if rip.ipv4_mapped else rip.compressed
                fam_str = "IPv4" if "." in local_ip else "IPv6"
            else:
                local_ip, remote_ip, fam_str = "0.0.0.0", "0.0.0.0", "IPv4"
            if proto_u == "UDP":
                state = "LISTEN" if dport == 0 else "CONNECTED_UDP"
            else:
                state = _LINUX_TCP_STATES.get(state_num, f"STATE_{state_num:02X}")
            entries.append(
                RawSocketEntry(
                    protocol=proto_u,
                    family=fam_str,
                    local_ip=local_ip,
                    local_port=sport,
                    remote_ip=remote_ip,
                    remote_port=dport,
                    state=state,
                    pid=0,
                    inode=inode,
                    source="netlink_sock_diag",
                )
            )
        offset += (nlmsg_len + 3) & ~3
    return tuple(entries)


def parse_inotify_events(
    raw_bytes: bytes, wd_to_path: dict[int, str], *, ts: int = 0
) -> tuple[RawWatchEvent, ...]:
    """Parse raw Linux `inotify_event` records from `read()`."""
    events: list[RawWatchEvent] = []
    offset = 0
    total = len(raw_bytes)
    now_ts = ts or int(time.time())
    while offset + 16 <= total:
        wd, mask, _cookie, name_len = struct.unpack_from("=iIII", raw_bytes, offset)
        offset += 16
        if offset + name_len > total:
            break
        raw_name = raw_bytes[offset : offset + name_len].split(b"\x00", 1)[0]
        offset += name_len
        base = wd_to_path.get(wd, "")
        name = raw_name.decode("utf-8", errors="replace")
        full = str(Path(base) / name) if (base and name) else (base or name)
        flags: list[str] = []
        if mask & IN_CREATE:
            flags.append("CREATE")
        if mask & (IN_MODIFY | IN_CLOSE_WRITE):
            flags.append("WRITE")
        if mask & IN_ATTRIB:
            flags.append("ATTRIB")
        if mask & IN_DELETE:
            flags.append("DELETE")
        if mask & (IN_MOVED_FROM | IN_MOVED_TO):
            flags.append("RENAME")
        events.append(RawWatchEvent(path=full, mask="|".join(flags) or f"0x{mask:x}", ts=now_ts))
    return tuple(events)


def _split_macos_netstat_endpoint(token: str) -> tuple[str, int]:
    """Parse macOS `netstat -anv` address.port tokens (e.g. `127.0.0.1.7890`, `*.11434`, `::1.8000`)."""
    cleaned = token.strip()
    if cleaned in {"*.*", "*"}:
        return "0.0.0.0", 0
    idx = cleaned.rfind(".")
    if idx < 0:
        return cleaned, 0
    host_part = cleaned[:idx]
    port_part = cleaned[idx + 1 :]
    port = int(port_part) if port_part.isdigit() else 0
    if host_part == "*":
        return "0.0.0.0", port
    if "%" in host_part:
        host_part = host_part.split("%", 1)[0]
    return host_part, port


def parse_netstat_anv(text: str) -> tuple[RawSocketEntry, ...]:
    """Parse macOS `netstat -anv` output (exposes root-owned listeners in Tier-A unprivileged mode)."""
    entries: list[RawSocketEntry] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        proto_tok = parts[0].lower()
        if not (proto_tok.startswith("tcp") or proto_tok.startswith("udp")):
            continue
        protocol = "TCP" if proto_tok.startswith("tcp") else "UDP"
        local_raw = parts[3]
        remote_raw = parts[4]
        local_host, local_port = _split_macos_netstat_endpoint(local_raw)
        remote_host, remote_port = _split_macos_netstat_endpoint(remote_raw)
        if local_host == "0.0.0.0" and "6" in proto_tok and "4" not in proto_tok:
            local_host = "::"
        local_ip, family = _normalize_ip(local_host)
        if "6" in proto_tok and "4" not in proto_tok and local_ip == "0.0.0.0":
            local_ip, family = "::", "IPv6"
        remote_ip, _ = _normalize_ip(remote_host)

        # TCP has explicit state at index 5; UDP may omit state
        if protocol == "TCP":
            state = parts[5].upper()
            search_tokens = parts[6:]
        else:
            state = "LISTEN" if remote_port == 0 else "CONNECTED_UDP"
            search_tokens = parts[5:]

        # Extract PID from macOS netstat -anv (format `procname:pid` or integer pid column)
        pid = 0
        for tok in search_tokens:
            if ":" in tok:
                _, maybe_pid = tok.rsplit(":", 1)
                if maybe_pid.isdigit():
                    pid = int(maybe_pid)
                    break
        if pid == 0 and len(parts) >= 9:
            # Older/standard macOS netstat -anv: column 8 (tcp) or 7 (udp) is pid
            pid_col = parts[8] if protocol == "TCP" else (parts[7] if len(parts) > 7 else "")
            if pid_col.isdigit():
                pid = int(pid_col)

        entries.append(
            RawSocketEntry(
                protocol=protocol,
                family=family,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=state,
                pid=pid,
                source="netstat_anv",
            )
        )
    return tuple(entries)


def parse_lsof_field_output(text: str) -> tuple[RawSocketEntry, ...]:
    """Parse `lsof -nP -F pcuftPn -iTCP -iUDP` output (`LIBPROC_ABI_FALLBACK`)."""
    entries: list[RawSocketEntry] = []
    cur_pid = 0
    cur_proto = "TCP"
    cur_state = ""
    for raw_line in text.splitlines():
        if not raw_line:
            continue
        tag, val = raw_line[0], raw_line[1:]
        if tag == "p":
            cur_pid = int(val) if val.isdigit() else 0
        elif tag == "P":
            cur_proto = val.upper() if val.upper() in {"TCP", "UDP"} else "TCP"
        elif tag == "T":
            if val.startswith("ST="):
                cur_state = val[3:].upper()
        elif tag == "n":
            # Examples: "127.0.0.1:7890 (LISTEN)", "*:11434", "127.0.0.1:51234->127.0.0.1:7890"
            body = val.strip()
            inline_state = ""
            if " (" in body and body.endswith(")"):
                body, st_part = body.rsplit(" (", 1)
                inline_state = st_part[:-1].upper()
            if "->" in body:
                loc_str, rem_str = body.split("->", 1)
            else:
                loc_str, rem_str = body, ""
            loc_host, loc_port = _split_colon_endpoint(loc_str)
            rem_host, rem_port = _split_colon_endpoint(rem_str) if rem_str else ("0.0.0.0", 0)
            local_ip, family = _normalize_ip(loc_host)
            remote_ip, _ = _normalize_ip(rem_host)
            state = inline_state or cur_state or (
                "ESTABLISHED" if rem_port > 0 else ("LISTEN" if cur_proto == "TCP" else "LISTEN")
            )
            entries.append(
                RawSocketEntry(
                    protocol=cur_proto,
                    family=family,
                    local_ip=local_ip,
                    local_port=loc_port,
                    remote_ip=remote_ip,
                    remote_port=rem_port,
                    state=state,
                    pid=cur_pid,
                    source="lsof",
                )
            )
            cur_state = ""
    return tuple(entries)


def _split_colon_endpoint(token: str) -> tuple[str, int]:
    cleaned = token.strip()
    if not cleaned or cleaned == "*":
        return "0.0.0.0", 0
    if cleaned.startswith("["):
        end = cleaned.find("]")
        if end > 0:
            host = cleaned[1:end]
            rest = cleaned[end + 1 :]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 0
            return host, port
    idx = cleaned.rfind(":")
    if idx < 0:
        return cleaned, 0
    host = cleaned[:idx]
    port_str = cleaned[idx + 1 :]
    port = int(port_str) if port_str.isdigit() else 0
    return ("0.0.0.0" if host == "*" else host), port


def merge_socket_collections(
    primary: Sequence[RawSocketEntry], secondary: Sequence[RawSocketEntry]
) -> tuple[RawSocketEntry, ...]:
    """Merge primary (e.g. `libproc`) + secondary (e.g. `netstat -anv`) socket views.

    Ensures root-owned listeners invisible to unprivileged same-UID `libproc` are retained.
    """
    seen: dict[tuple[str, str, int, str, int, str], RawSocketEntry] = {}
    for entry in primary:
        key = (entry.protocol, entry.local_ip, entry.local_port, entry.remote_ip, entry.remote_port, entry.state)
        seen[key] = entry
    for entry in secondary:
        key = (entry.protocol, entry.local_ip, entry.local_port, entry.remote_ip, entry.remote_port, entry.state)
        existing = seen.get(key)
        if existing is None:
            seen[key] = entry
        elif existing.pid == 0 and entry.pid > 0:
            seen[key] = RawSocketEntry(
                protocol=existing.protocol,
                family=existing.family,
                local_ip=existing.local_ip,
                local_port=existing.local_port,
                remote_ip=existing.remote_ip,
                remote_port=existing.remote_port,
                state=existing.state,
                pid=entry.pid,
                inode=existing.inode or entry.inode,
                bytes_out=max(existing.bytes_out, entry.bytes_out),
                bytes_in=max(existing.bytes_in, entry.bytes_in),
                source=f"{existing.source}+{entry.source}",
            )
    return tuple(seen.values())


def parse_codesign_output(
    output_text: str, *, verify_ok: bool, entitlements_text: str = ""
) -> RawCodeSignResult:
    """Parse macOS `codesign -dv --verbose=4` + optional entitlements output."""
    if "code object is not signed at all" in output_text.lower():
        return RawCodeSignResult(
            signed=False,
            valid_signature=False,
            platform="darwin",
            check_state=CheckState.NOT_OBSERVED,
        )
    signing_id = ""
    team_id = ""
    cdhash = ""
    adhoc = False
    linker_signed = False
    hardened_runtime = False
    authorities: list[str] = []
    for line in output_text.splitlines():
        s = line.strip()
        if s.startswith("Identifier="):
            signing_id = s.split("=", 1)[1].strip()
        elif s.startswith("TeamIdentifier="):
            val = s.split("=", 1)[1].strip()
            team_id = "" if val.lower() == "not set" else val
        elif s.startswith("CDHash="):
            cdhash = s.split("=", 1)[1].strip().lower()
        elif s.startswith("Signature="):
            sig = s.split("=", 1)[1].strip().lower()
            if "adhoc" in sig:
                adhoc = True
        elif s.startswith("CodeDirectory "):
            low = s.lower()
            if "adhoc" in low:
                adhoc = True
            if "linker-signed" in low:
                linker_signed = True
            if "runtime" in low:
                hardened_runtime = True
        elif s.startswith("Authority="):
            authorities.append(s.split("=", 1)[1].strip())

    apple_or_notarized = any(
        a.startswith(("Apple ", "Software Signing", "Developer ID Application:"))
        for a in authorities
    ) and not adhoc and verify_ok

    ent_low = entitlements_text.lower()
    allow_dyld = "com.apple.security.cs.allow-dyld-environment-variables" in ent_low
    disable_lib_val = "com.apple.security.cs.disable-library-validation" in ent_low
    signed = bool(signing_id or cdhash or authorities or adhoc)
    return RawCodeSignResult(
        signed=signed,
        valid_signature=bool(signed and verify_ok and not adhoc),
        adhoc=adhoc,
        linker_signed=linker_signed,
        team_id=team_id,
        signing_id=signing_id,
        cdhash=cdhash,
        publisher=authorities[0] if authorities else "",
        apple_or_notarized=apple_or_notarized,
        hardened_runtime=hardened_runtime,
        allow_dyld_env_vars=allow_dyld,
        disable_library_validation=disable_lib_val,
        platform="darwin",
        check_state=CheckState.NOT_OBSERVED,
    )


def parse_scutil_proxy(text: str) -> RawProxyConfig:
    """Parse macOS `scutil --proxy` output."""
    kv: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kv[k.strip()] = v.strip()
    ports_set: set[int] = set()
    http_host = kv.get("HTTPProxy", "") if kv.get("HTTPEnable") == "1" else ""
    http_port = int(kv["HTTPPort"]) if kv.get("HTTPEnable") == "1" and kv.get("HTTPPort", "").isdigit() else 0
    https_host = kv.get("HTTPSProxy", "") if kv.get("HTTPSEnable") == "1" else ""
    https_port = int(kv["HTTPSPort"]) if kv.get("HTTPSEnable") == "1" and kv.get("HTTPSPort", "").isdigit() else 0
    socks_host = kv.get("SOCKSProxy", "") if kv.get("SOCKSEnable") == "1" else ""
    socks_port = int(kv["SOCKSPort"]) if kv.get("SOCKSEnable") == "1" and kv.get("SOCKSPort", "").isdigit() else 0
    for p in (http_port, https_port, socks_port):
        if p > 0:
            ports_set.add(p)
    return RawProxyConfig(
        http_host=http_host,
        http_port=http_port,
        https_host=https_host,
        https_port=https_port,
        socks_host=socks_host,
        socks_port=socks_port,
        configured_ports=frozenset(ports_set),
        raw_source="scutil_proxy",
    )


def parse_scutil_dns(text: str) -> RawDnsConfig:
    """Parse macOS `scutil --dns` output."""
    resolvers: list[str] = []
    search: list[str] = []
    ns_re = re.compile(r"nameserver\[\d+\]\s*:\s*(\S+)")
    sd_re = re.compile(r"search domain\[\d+\]\s*:\s*(\S+)")
    for line in text.splitlines():
        m_ns = ns_re.search(line)
        if m_ns:
            ip, _ = _normalize_ip(m_ns.group(1))
            if ip not in resolvers:
                resolvers.append(ip)
        m_sd = sd_re.search(line)
        if m_sd:
            dom = m_sd.group(1).strip().lower()
            if dom not in search:
                search.append(dom)
    return RawDnsConfig(resolvers=tuple(resolvers), search_domains=tuple(search), source="scutil_dns")


def parse_resolv_conf(text: str) -> RawDnsConfig:
    """Parse POSIX `/etc/resolv.conf`."""
    resolvers: list[str] = []
    search: list[str] = []
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        parts = clean.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            ip, _ = _normalize_ip(parts[1])
            if ip not in resolvers:
                resolvers.append(ip)
        elif len(parts) >= 2 and parts[0] in {"search", "domain"}:
            for d in parts[1:]:
                dl = d.strip().lower()
                if dl and dl not in search:
                    search.append(dl)
    return RawDnsConfig(resolvers=tuple(resolvers), search_domains=tuple(search), source="resolv_conf")


def parse_sfltool_dumpbtm(text: str) -> tuple[RawBtmItem, ...]:
    """Parse macOS 13+ `sfltool dumpbtm` output for Background Task Management / Login Items."""
    items: list[RawBtmItem] = []
    cur: dict[str, str] = {}

    def _flush() -> None:
        if cur.get("Name") or cur.get("URL") or cur.get("Identifier"):
            raw_url = cur.get("URL", "")
            path = raw_url.replace("file://", "") if raw_url.startswith("file://") else raw_url
            items.append(
                RawBtmItem(
                    name=cur.get("Name", ""),
                    identifier=cur.get("Identifier", cur.get("Bundle Identifier", "")),
                    item_type=cur.get("Type", "btm_item"),
                    path=path,
                    team_id=cur.get("Developer Name", cur.get("Team Identifier", "")),
                    disposition=cur.get("Disposition", ""),
                )
            )

    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^#\d+:", stripped) or stripped.startswith("UUID:"):
            if cur and (cur.get("Name") or cur.get("URL") or cur.get("Identifier")):
                _flush()
                cur = {}
            continue
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip()
            val = v.strip()
            if key in {"Name", "Identifier", "Bundle Identifier", "Type", "URL", "Developer Name", "Team Identifier", "Disposition"}:
                cur[key] = val
    _flush()
    return tuple(items)


def filetime_to_unix_ns(low_dw: int, high_dw: int) -> int:
    """Convert Win32 64-bit `FILETIME` (100ns intervals since 1601-01-01) to Unix epoch nanoseconds."""
    ticks_100ns = ((int(high_dw) & 0xFFFFFFFF) << 32) | (int(low_dw) & 0xFFFFFFFF)
    if ticks_100ns <= _FILETIME_EPOCH_DIFF_100NS:
        return 0
    return (ticks_100ns - _FILETIME_EPOCH_DIFF_100NS) * 100


def check_reparse_point_attrs(attrs: int) -> bool:
    """Return True if Win32 `GetFileAttributesW` indicates `FILE_ATTRIBUTE_REPARSE_POINT`."""
    if attrs == INVALID_FILE_ATTRIBUTES or attrs < 0:
        return False
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def parse_netstat_ano_windows(text: str) -> tuple[RawSocketEntry, ...]:
    """Parse Windows `netstat -ano` output (`WIN_IPHLPAPI_FALLBACK`)."""
    entries: list[RawSocketEntry] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto not in {"TCP", "UDP"}:
            continue
        loc_host, loc_port = _split_colon_endpoint(parts[1])
        rem_host, rem_port = _split_colon_endpoint(parts[2])
        local_ip, family = _normalize_ip(loc_host)
        remote_ip, _ = _normalize_ip(rem_host)
        if proto == "TCP" and len(parts) >= 5:
            raw_state = parts[3].upper()
            state = "LISTEN" if raw_state == "LISTENING" else raw_state
            pid = int(parts[4]) if parts[4].isdigit() else 0
        else:
            state = "LISTEN" if rem_port == 0 else "CONNECTED_UDP"
            pid = int(parts[3]) if parts[3].isdigit() else 0
        entries.append(
            RawSocketEntry(
                protocol=proto,
                family=family,
                local_ip=local_ip,
                local_port=loc_port,
                remote_ip=remote_ip,
                remote_port=rem_port,
                state=state,
                pid=pid,
                source="win_netstat_ano",
            )
        )
    return tuple(entries)


def parse_windows_read_directory_changes(
    raw_bytes: bytes, base_dir: str, *, ts: int = 0
) -> tuple[RawWatchEvent, ...]:
    """Parse Win32 `FILE_NOTIFY_INFORMATION` buffer from `ReadDirectoryChangesW`."""
    events: list[RawWatchEvent] = []
    offset = 0
    total = len(raw_bytes)
    now_ts = ts or int(time.time())
    while offset + 12 <= total:
        next_entry_offset, action, name_len_bytes = struct.unpack_from("<III", raw_bytes, offset)
        name_start = offset + 12
        name_end = name_start + name_len_bytes
        if name_end > total:
            break
        rel_name = raw_bytes[name_start:name_end].decode("utf-16-le", errors="replace")
        full = f"{base_dir.rstrip('/\\')}\\{rel_name}" if base_dir else rel_name
        events.append(
            RawWatchEvent(
                path=full,
                mask=_WIN_NOTIFY_ACTIONS.get(action, f"ACTION_{action}"),
                ts=now_ts,
            )
        )
        if next_entry_offset == 0:
            break
        offset += next_entry_offset
    return tuple(events)


def parse_icacls_output(text: str) -> bool:
    """Verify Windows `icacls` output grants access ONLY to SYSTEM, Administrators, or Owner."""
    unsafe_principals = (
        "everyone",
        "builtin\\users",
        "nt authority\\authenticated users",
        "users",
        "guests",
        "anonymous logon",
    )
    saw_grant = False
    for line in text.splitlines():
        low = line.strip().lower()
        if not low or low.startswith("successfully processed"):
            continue
        if ":" in low and "(" in low:
            saw_grant = True
            for bad in unsafe_principals:
                if f"{bad}:" in low or f" {bad}:" in low:
                    return False
    return saw_grant


def parse_windows_system_process_info(
    records: Sequence[dict[str, Any]], target_pid: int
) -> ProcessSuspendState:
    """Inspect parsed `NtQuerySystemInformation(SystemProcessInformation)` records for `WaitReason == 5`."""
    for rec in records:
        if int(rec.get("pid", -1)) != int(target_pid):
            continue
        threads = rec.get("threads", ())
        if not threads:
            return ProcessSuspendState(
                pid=target_pid,
                exists=True,
                is_suspended=False,
                wait_reason=None,
                state_code="NO_THREADS",
                check_state=CheckState.UNKNOWN,
                limitation_code="NO_THREAD_RECORDS",
            )
        wait_reasons = [int(t.get("wait_reason", -1)) for t in threads if isinstance(t, dict)]
        all_suspended = bool(wait_reasons) and all(wr == WAIT_REASON_SUSPENDED for wr in wait_reasons)
        any_suspended = any(wr == WAIT_REASON_SUSPENDED for wr in wait_reasons)
        return ProcessSuspendState(
            pid=target_pid,
            exists=True,
            is_suspended=all_suspended,
            wait_reason=(WAIT_REASON_SUSPENDED if all_suspended else (wait_reasons[0] if wait_reasons else None)),
            state_code="SUSPENDED" if all_suspended else ("PARTIAL_SUSPENDED" if any_suspended else "RUNNING"),
            check_state=CheckState.NOT_OBSERVED,
        )
    return ProcessSuspendState(
        pid=target_pid,
        exists=False,
        is_suspended=False,
        wait_reason=None,
        state_code="EXITED",
        check_state=CheckState.NOT_OBSERVED,
    )


# ---------------------------------------------------------------------------
# POSIX File ACL & Watchers (`kqueue <= 96`, `inotify`)
# ---------------------------------------------------------------------------

def check_posix_file_security(path: Path | str) -> FileSecurityCheck:
    """Check POSIX file/dir security using `lstat` + `O_NOFOLLOW` + strict mode (`0o077 == 0`)."""
    resolved = ensure_not_private_path(path)
    p = Path(path)
    try:
        lst = os.lstat(str(p))
    except FileNotFoundError:
        return FileSecurityCheck(
            path=str(resolved),
            exists=False,
            is_symlink_or_reparse=False,
            reparse_point=False,
            mode=0,
            owner_uid=-1,
            acl_strict=False,
            check_state=CheckState.NOT_OBSERVED,
        )
    except OSError as exc:
        return FileSecurityCheck(
            path=str(resolved),
            exists=False,
            is_symlink_or_reparse=False,
            reparse_point=False,
            mode=0,
            owner_uid=-1,
            acl_strict=False,
            check_state=CheckState.UNKNOWN,
            limitation_code="STAT_FAILED",
            detail=str(exc),
        )
    is_link = stat.S_ISLNK(lst.st_mode)
    mode = stat.S_IMODE(lst.st_mode)
    acl_strict = (not is_link) and ((mode & 0o077) == 0)
    return FileSecurityCheck(
        path=str(resolved),
        exists=True,
        is_symlink_or_reparse=is_link,
        reparse_point=is_link,
        mode=mode,
        owner_uid=lst.st_uid,
        acl_strict=acl_strict,
        check_state=CheckState.NOT_OBSERVED,
    )


def enforce_posix_private_acl(path: Path | str) -> FileSecurityCheck:
    """Enforce `O_NOFOLLOW` + `0o600` (file) or `0o700` (dir) on POSIX."""
    ensure_not_private_path(path)
    p = Path(path)
    lst = os.lstat(str(p))
    if stat.S_ISLNK(lst.st_mode):
        raise PermissionError("symlink_destination_forbidden")
    target_mode = 0o700 if stat.S_ISDIR(lst.st_mode) else 0o600
    os.chmod(str(p), target_mode)
    return check_posix_file_security(p)


class KqueueDirectoryWatcher:
    """macOS/BSD `kqueue` watcher strictly capped at `<= 96` FDs to prevent `EMFILE`."""

    def __init__(self, *, max_fds: int = MAX_KQUEUE_FDS) -> None:
        self.max_fds = min(max(1, int(max_fds)), MAX_KQUEUE_FDS)
        self._kq: Any | None = None
        self._fd_to_path: dict[int, str] = {}
        self._path_to_fd: dict[str, int] = {}
        self.omitted_count: int = 0

    def register_paths(self, paths: Sequence[Path | str]) -> tuple[int, CheckState, tuple[str, ...]]:
        limitations: list[str] = []
        omitted = 0
        if not hasattr(select, "kqueue"):
            return 0, CheckState.UNKNOWN, ("KQUEUE_UNAVAILABLE",)
        if self._kq is None:
            self._kq = select.kqueue()
        kq_vnode = getattr(select, "KQ_FILTER_VNODE", -4)
        kq_add = getattr(select, "KQ_EV_ADD", 1) | getattr(select, "KQ_EV_CLEAR", 0x20)
        fflags = (
            getattr(select, "KQ_NOTE_WRITE", 2)
            | getattr(select, "KQ_NOTE_EXTEND", 4)
            | getattr(select, "KQ_NOTE_ATTRIB", 8)
            | getattr(select, "KQ_NOTE_DELETE", 1)
            | getattr(select, "KQ_NOTE_RENAME", 0x20)
        )
        added = 0
        for raw_p in paths:
            resolved = ensure_not_private_path(raw_p)
            key = str(resolved)
            if key in self._path_to_fd:
                continue
            if len(self._fd_to_path) >= self.max_fds:
                omitted += 1
                if "KQUEUE_FD_CAP_REACHED" not in limitations:
                    limitations.append("KQUEUE_FD_CAP_REACHED")
                continue
            try:
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_EVTONLY", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                )
                fd = os.open(key, flags)
            except OSError:
                omitted += 1
                continue
            try:
                ev = select.kevent(fd, filter=kq_vnode, flags=kq_add, fflags=fflags)
                self._kq.control([ev], 0, 0)
                self._fd_to_path[fd] = key
                self._path_to_fd[key] = fd
                added += 1
            except OSError:
                os.close(fd)
                omitted += 1
        self.omitted_count += omitted
        state = CheckState.UNKNOWN if omitted > 0 else CheckState.NOT_OBSERVED
        return added, state, tuple(limitations)

    def poll(self, *, timeout_s: float = 0.0, ts: int = 0) -> tuple[RawWatchEvent, ...]:
        if self._kq is None or not self._fd_to_path:
            return ()
        now_ts = ts or int(time.time())
        try:
            kevents = self._kq.control(None, min(64, len(self._fd_to_path)), max(0.0, timeout_s))
        except OSError:
            return ()
        out: list[RawWatchEvent] = []
        evict_fds: list[int] = []
        for kev in kevents:
            path = self._fd_to_path.get(kev.ident, "")
            if not path:
                continue
            parts: list[str] = []
            if kev.fflags & getattr(select, "KQ_NOTE_WRITE", 2):
                parts.append("WRITE")
            if kev.fflags & getattr(select, "KQ_NOTE_EXTEND", 4):
                parts.append("EXTEND")
            if kev.fflags & getattr(select, "KQ_NOTE_ATTRIB", 8):
                parts.append("ATTRIB")
            if kev.fflags & getattr(select, "KQ_NOTE_DELETE", 1):
                parts.append("DELETE")
                evict_fds.append(int(kev.ident))
            if kev.fflags & getattr(select, "KQ_NOTE_RENAME", 0x20):
                parts.append("RENAME")
                evict_fds.append(int(kev.ident))
            out.append(RawWatchEvent(path=path, mask="|".join(parts) or "CHANGE", ts=now_ts))
        for stale_fd in set(evict_fds):
            stale_path = self._fd_to_path.pop(stale_fd, None)
            if stale_path is not None and self._path_to_fd.get(stale_path) == stale_fd:
                self._path_to_fd.pop(stale_path, None)
            try:
                os.close(stale_fd)
            except OSError:
                pass
        return tuple(out)

    @property
    def watched_fd_count(self) -> int:
        return len(self._fd_to_path)

    def close(self) -> None:
        for fd in list(self._fd_to_path):
            try:
                os.close(fd)
            except OSError:
                pass
        self._fd_to_path.clear()
        self._path_to_fd.clear()
        if self._kq is not None:
            try:
                self._kq.close()
            except OSError:
                pass
            self._kq = None


class InotifyDirectoryWatcher:
    """Linux `inotify` wrapper using direct `ctypes.CDLL` calls (zero callback thunks)."""

    def __init__(self, *, libc: Any | None = None) -> None:
        self._libc = libc
        self._fd: int = -1
        self._wd_to_path: dict[int, str] = {}
        self._path_to_wd: dict[str, int] = {}

    def _ensure_init(self) -> bool:
        if self._fd >= 0:
            return True
        if self._libc is None:
            if not sys.platform.startswith("linux"):
                return False
            try:
                lib = ctypes.CDLL("libc.so.6", use_errno=True)
                lib.inotify_init1.argtypes = [ctypes.c_int]
                lib.inotify_init1.restype = ctypes.c_int
                lib.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
                lib.inotify_add_watch.restype = ctypes.c_int
                lib.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
                lib.inotify_rm_watch.restype = ctypes.c_int
                self._libc = lib
            except OSError:
                return False
        fd = int(self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC))
        if fd < 0:
            return False
        self._fd = fd
        return True

    def register_paths(self, paths: Sequence[Path | str]) -> tuple[int, CheckState, tuple[str, ...]]:
        if not self._ensure_init():
            return 0, CheckState.UNKNOWN, ("INOTIFY_UNAVAILABLE",)
        added = 0
        omitted = 0
        for raw_p in paths:
            resolved = ensure_not_private_path(raw_p)
            key = str(resolved)
            if key in self._path_to_wd:
                continue
            assert self._libc is not None
            wd = int(self._libc.inotify_add_watch(self._fd, key.encode("utf-8"), IN_WATCH_DEFAULT))
            if wd < 0:
                omitted += 1
                continue
            self._wd_to_path[wd] = key
            self._path_to_wd[key] = wd
            added += 1
        return added, (CheckState.UNKNOWN if omitted else CheckState.NOT_OBSERVED), (
            ("INOTIFY_WATCH_PARTIAL",) if omitted else ()
        )

    def poll(self, *, timeout_s: float = 0.0, ts: int = 0) -> tuple[RawWatchEvent, ...]:
        if self._fd < 0:
            return ()
        rlist, _, _ = select.select([self._fd], [], [], max(0.0, timeout_s))
        if not rlist:
            return ()
        try:
            raw = os.read(self._fd, 65536)
        except OSError:
            return ()
        return parse_inotify_events(raw, self._wd_to_path, ts=ts)

    def close(self) -> None:
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1
        self._wd_to_path.clear()
        self._path_to_wd.clear()


# ---------------------------------------------------------------------------
# macOS Self-Calibrating Loopback Canary (`libproc` ABI guard)
# ---------------------------------------------------------------------------

def calibrate_libproc_loopback_canary(
    *,
    libproc_probe: Callable[[int], tuple[RawSocketEntry, ...]],
    pid: int | None = None,
) -> tuple[bool, str]:
    """Open a real `127.0.0.1:0` loopback socket and verify `libproc` maps it to `(pid, port)`.

    On any mismatch or ABI failure, returns `(False, "LIBPROC_ABI_FALLBACK")` so callers
    automatically fall back to `netstat -anv` + `lsof` instead of silently missing sockets.
    """
    my_pid = os.getpid() if pid is None else int(pid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        bound_port = int(sock.getsockname()[1])
        observed = libproc_probe(my_pid)
        for entry in observed:
            if (
                entry.protocol == "TCP"
                and entry.local_port == bound_port
                and entry.local_ip in {"127.0.0.1", "0.0.0.0"}
                and (entry.pid == my_pid or entry.pid == 0)
            ):
                return True, "ok"
        return False, "LIBPROC_ABI_FALLBACK"
    except OSError:
        return False, "LIBPROC_ABI_FALLBACK"
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Linux Host Backend
# ---------------------------------------------------------------------------

class LinuxHostBackend:
    """Linux collector via `/proc`, `NETLINK_SOCK_DIAG`, and `inotify`."""

    platform_name = "linux"

    def __init__(
        self,
        *,
        proc_root: Path | str = "/proc",
        resolv_conf_path: Path | str = "/etc/resolv.conf",
        netlink_collector: Callable[[], tuple[RawSocketEntry, ...]] | None = None,
        command_runner: CommandRunner = default_command_runner,
        signal_sender: Callable[[int, int], None] = os.kill,
        watcher: InotifyDirectoryWatcher | None = None,
        env_getter: Callable[[], dict[str, str]] | None = None,
    ) -> None:
        self._proc_root = Path(proc_root)
        self._resolv_conf_path = Path(resolv_conf_path)
        self._netlink_collector = netlink_collector
        self._runner = command_runner
        self._signal_sender = signal_sender
        self._watcher = watcher or InotifyDirectoryWatcher()
        self._env_getter = env_getter or (lambda: dict(os.environ))
        self._boot_time_s: int | None = None

    def _get_boot_time_s(self) -> int:
        if self._boot_time_s is not None:
            return self._boot_time_s
        stat_path = self._proc_root / "stat"
        try:
            text = stat_path.read_text(encoding="utf-8", errors="replace")
            for line in text.splitlines():
                if line.startswith("btime "):
                    self._boot_time_s = int(line.split()[1])
                    return self._boot_time_s
        except (OSError, ValueError):
            pass
        self._boot_time_s = 0
        return 0

    def _collect_netlink_live(self) -> tuple[RawSocketEntry, ...]:
        if self._netlink_collector is not None:
            return self._netlink_collector()
        if not sys.platform.startswith("linux"):
            return ()
        results: list[RawSocketEntry] = []
        for fam, proto, proto_name in (
            (socket.AF_INET, socket.IPPROTO_TCP, "TCP"),
            (socket.AF_INET6, socket.IPPROTO_TCP, "TCP"),
            (socket.AF_INET, socket.IPPROTO_UDP, "UDP"),
            (socket.AF_INET6, socket.IPPROTO_UDP, "UDP"),
        ):
            s: socket.socket | None = None
            try:
                s = socket.socket(AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG)
                s.settimeout(0.5)
                s.send(build_netlink_sock_diag_request(family=fam, protocol=proto))
                buf = bytearray()
                while len(buf) < 4 * 1024 * 1024:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(chunk) >= 16:
                        _, mtype, _, _, _ = struct.unpack_from("=IHHII", chunk, 0)
                        if mtype in {NLMSG_DONE, NLMSG_ERROR}:
                            break
                results.extend(parse_netlink_sock_diag_response(bytes(buf), protocol=proto_name))
            except OSError:
                return ()
            finally:
                if s is not None:
                    s.close()
        return tuple(results)

    def _build_inode_to_pid(self) -> tuple[dict[int, int], int]:
        inode_map: dict[int, int] = {}
        omitted = 0
        try:
            entries = list(self._proc_root.iterdir())
        except OSError:
            return inode_map, 1
        for child in entries:
            if not child.name.isdigit():
                continue
            pid = int(child.name)
            fd_dir = child / "fd"
            try:
                for fd_link in fd_dir.iterdir():
                    try:
                        target = os.readlink(str(fd_link))
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target.endswith("]"):
                        ino_str = target[8:-1]
                        if ino_str.isdigit():
                            inode_map[int(ino_str)] = pid
            except PermissionError:
                omitted += 1
            except OSError:
                continue
        return inode_map, omitted

    def get_process_info(self, pid: int) -> RawProcessInfo:
        pdir = self._proc_root / str(pid)
        if not pdir.exists():
            return RawProcessInfo(pid=pid, check_state=CheckState.UNKNOWN, limitation_code="PROCESS_EXITED")
        boot_s = self._get_boot_time_s()
        comm = ""
        ppid = 0
        start_ns = 0
        uid = -1
        exe_path = ""
        deleted_or_memfd = False
        argv: tuple[str, ...] = ()
        env_items: list[tuple[str, str]] = []
        open_paths: list[str] = []
        suspicious_maps: list[str] = []
        denied = False

        try:
            stat_txt = (pdir / "stat").read_text(encoding="utf-8", errors="replace")
            _, comm, ppid, _, start_ns = parse_proc_stat(stat_txt, boot_time_s=boot_s)
        except (OSError, ValueError):
            denied = True

        try:
            status_txt = (pdir / "status").read_text(encoding="utf-8", errors="replace")
            for line in status_txt.splitlines():
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        uid = int(parts[1])
                        break
        except OSError:
            pass

        try:
            raw_exe = os.readlink(str(pdir / "exe"))
            if raw_exe.endswith(" (deleted)") or raw_exe.startswith("/memfd:") or "memfd:" in raw_exe:
                deleted_or_memfd = True
                exe_path = raw_exe.replace(" (deleted)", "")
            else:
                exe_path = raw_exe
        except PermissionError:
            denied = True
        except OSError:
            pass

        try:
            raw_cmd = (pdir / "cmdline").read_bytes()[:65536]
            if raw_cmd:
                argv = tuple(part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\x00") if part)
        except OSError:
            pass

        try:
            raw_env = (pdir / "environ").read_bytes()[:131072]
            for item in raw_env.split(b"\x00"):
                if b"=" in item:
                    k_b, v_b = item.split(b"=", 1)
                    k = k_b.decode("utf-8", errors="replace")
                    if k in SECURITY_ENV_KEYS:
                        env_items.append((k, v_b.decode("utf-8", errors="replace")[:512]))
        except OSError:
            pass

        try:
            for fd_entry in (pdir / "fd").iterdir():
                try:
                    t = os.readlink(str(fd_entry))
                except OSError:
                    continue
                if t.startswith("/") and not surface.is_private_path(t):
                    open_paths.append(t)
        except OSError:
            pass

        try:
            maps_txt = (pdir / "maps").read_text(encoding="utf-8", errors="replace")[:262144]
            for line in maps_txt.splitlines():
                parts = line.split(None, 5)
                if len(parts) < 2:
                    continue
                perms = parts[1]
                mapped = parts[5] if len(parts) >= 6 else ""
                if "memfd:" in mapped and "x" in perms:
                    suspicious_maps.append("memfd_exec")
                if "(deleted)" in mapped and ".so" in mapped:
                    suspicious_maps.append("deleted_so")
                if perms.startswith("rwx"):
                    suspicious_maps.append("rwx_page")
        except OSError:
            pass

        _linux_protected_prefixes = ("/usr/lib/systemd/", "/lib/systemd/", "/usr/sbin/", "/sbin/", "/usr/bin/")
        is_protected = pid in {0, 1} or (
            uid == 0
            and comm in {"systemd", "init", "sshd", "dbus-daemon", "systemd-udevd"}
            and bool(exe_path)
            and not deleted_or_memfd
            and exe_path.startswith(_linux_protected_prefixes)
        )
        return RawProcessInfo(
            pid=pid,
            ppid=ppid,
            proc_start_ns=start_ns,
            uid=uid,
            comm=comm,
            exe_path=exe_path,
            exe_deleted_or_memfd=deleted_or_memfd,
            argv=argv,
            env_items=tuple(env_items),
            open_paths=tuple(open_paths[:256]),
            suspicious_maps=tuple(sorted(set(suspicious_maps))),
            is_os_protected=is_protected,
            check_state=CheckState.UNKNOWN if denied else CheckState.NOT_OBSERVED,
            limitation_code="ATTRIBUTION_DENIED_BY_OS_POLICY" if denied else "",
        )

    def collect_sockets_and_processes(self) -> HostCollectionResult:
        limitations: list[str] = []
        fallback_used = ""
        raw_sockets = self._collect_netlink_live()
        if not raw_sockets:
            fallback_used = "PROC_NET_FALLBACK"
            collected: list[RawSocketEntry] = []
            for fname, proto, fam in (
                ("tcp", "TCP", "IPv4"),
                ("tcp6", "TCP", "IPv6"),
                ("udp", "UDP", "IPv4"),
                ("udp6", "UDP", "IPv6"),
            ):
                p = self._proc_root / "net" / fname
                try:
                    collected.extend(
                        parse_proc_net_table(
                            p.read_text(encoding="utf-8", errors="replace"),
                            protocol=proto,
                            family=fam,
                        )
                    )
                except OSError:
                    continue
            raw_sockets = tuple(collected)

        inode_to_pid, omitted = self._build_inode_to_pid()
        if omitted > 0:
            limitations.append("PROC_FD_PERMISSION_PARTIAL")

        mapped_sockets: list[RawSocketEntry] = []
        pids_seen: set[int] = set()
        for entry in raw_sockets:
            pid = entry.pid or inode_to_pid.get(entry.inode, 0)
            if pid > 0:
                pids_seen.add(pid)
            mapped_sockets.append(
                RawSocketEntry(
                    protocol=entry.protocol,
                    family=entry.family,
                    local_ip=entry.local_ip,
                    local_port=entry.local_port,
                    remote_ip=entry.remote_ip,
                    remote_port=entry.remote_port,
                    state=entry.state,
                    pid=pid,
                    inode=entry.inode,
                    bytes_out=entry.bytes_out,
                    bytes_in=entry.bytes_in,
                    source=entry.source,
                )
            )
        processes = {pid: self.get_process_info(pid) for pid in sorted(pids_seen)}
        state = CheckState.UNKNOWN if omitted > 0 else CheckState.NOT_OBSERVED
        return HostCollectionResult(
            sockets=tuple(mapped_sockets),
            processes=processes,
            check_state=state,
            limitations=tuple(limitations),
            omitted_pids=omitted,
            fallback_used=fallback_used,
        )

    def verify_codesign(self, exe_path: str) -> RawCodeSignResult:
        # Linux ELF binaries are generally unsigned unless IMA/ELF-signed; report honestly.
        return RawCodeSignResult(
            signed=False,
            valid_signature=False,
            platform="linux",
            check_state=CheckState.NOT_OBSERVED,
            limitation_code="LINUX_ELF_NO_PLATFORM_CODESIGN",
        )

    def get_proxy_config(self) -> RawProxyConfig:
        env = self._env_getter()
        ports_set: set[int] = set()
        http_host = https_host = socks_host = ""
        http_port = https_port = socks_port = 0
        for key, kind in (
            ("HTTP_PROXY", "http"),
            ("http_proxy", "http"),
            ("HTTPS_PROXY", "https"),
            ("https_proxy", "https"),
            ("ALL_PROXY", "socks"),
            ("all_proxy", "socks"),
        ):
            val = env.get(key, "").strip()
            if not val:
                continue
            cleaned = re.sub(r"^[a-zA-Z0-9+.-]+://", "", val).split("/", 1)[0]
            if "@" in cleaned:
                cleaned = cleaned.rsplit("@", 1)[1]
            h, p = _split_colon_endpoint(cleaned)
            if p > 0:
                ports_set.add(p)
                if kind == "http" and not http_port:
                    http_host, http_port = h, p
                elif kind == "https" and not https_port:
                    https_host, https_port = h, p
                elif kind == "socks" and not socks_port:
                    socks_host, socks_port = h, p
        return RawProxyConfig(
            http_host=http_host,
            http_port=http_port,
            https_host=https_host,
            https_port=https_port,
            socks_host=socks_host,
            socks_port=socks_port,
            configured_ports=frozenset(ports_set),
            raw_source="linux_env",
        )

    def get_dns_config(self) -> RawDnsConfig:
        try:
            text = self._resolv_conf_path.read_text(encoding="utf-8", errors="replace")
            return parse_resolv_conf(text)
        except OSError:
            return RawDnsConfig(source="resolv_conf_unreadable")

    def get_btm_items(self) -> tuple[RawBtmItem, ...]:
        return ()

    def check_file_security(self, path: Path | str) -> FileSecurityCheck:
        return check_posix_file_security(path)

    def enforce_private_acl(self, path: Path | str) -> FileSecurityCheck:
        return enforce_posix_private_acl(path)

    def suspend_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        info = self.get_process_info(pid)
        if info.is_os_protected:
            return False, "CONTAINMENT_REFUSED_PROTECTED_TARGET"
        if expected_start_ns is not None and info.proc_start_ns != expected_start_ns:
            return False, "PID_REUSE_MISMATCH"
        try:
            self._signal_sender(pid, signal.SIGSTOP)
            return True, "SIGSTOP_SENT"
        except OSError as exc:
            return False, f"SIGNAL_FAILED:{exc}"

    def resume_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        if expected_start_ns is not None:
            info = self.get_process_info(pid)
            if info.proc_start_ns != expected_start_ns:
                return False, "PID_REUSE_MISMATCH"
        try:
            self._signal_sender(pid, signal.SIGCONT)
            return True, "SIGCONT_SENT"
        except OSError as exc:
            return False, f"SIGNAL_FAILED:{exc}"

    def query_process_suspend_state(self, pid: int) -> ProcessSuspendState:
        pdir = self._proc_root / str(pid)
        try:
            stat_txt = (pdir / "stat").read_text(encoding="utf-8", errors="replace")
            _, _, _, state_char, _ = parse_proc_stat(stat_txt)
            return ProcessSuspendState(
                pid=pid,
                exists=True,
                is_suspended=(state_char in {"T", "t"}),
                wait_reason=None,
                state_code=state_char,
                check_state=CheckState.NOT_OBSERVED,
            )
        except FileNotFoundError:
            return ProcessSuspendState(pid=pid, exists=False, is_suspended=False, wait_reason=None, state_code="EXITED", check_state=CheckState.NOT_OBSERVED)
        except (OSError, ValueError):
            res = self._runner(["ps", "-o", "state=", "-p", str(pid)], DEFAULT_SUBPROCESS_TIMEOUT_S)
            st = res.stdout.strip()
            if res.returncode != 0 or not st:
                return ProcessSuspendState(pid=pid, exists=False, is_suspended=False, wait_reason=None, state_code="EXITED", check_state=CheckState.NOT_OBSERVED)
            return ProcessSuspendState(
                pid=pid,
                exists=True,
                is_suspended=st.startswith(("T", "t")),
                wait_reason=None,
                state_code=st,
                check_state=CheckState.NOT_OBSERVED,
            )

    def watch_paths(
        self, paths: Sequence[Path | str], *, timeout_s: float = 0.0
    ) -> tuple[tuple[RawWatchEvent, ...], CheckState, tuple[str, ...]]:
        _, state, lims = self._watcher.register_paths(paths)
        return self._watcher.poll(timeout_s=timeout_s), state, lims

    def close(self) -> None:
        self._watcher.close()

    def __enter__(self) -> LinuxHostBackend:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# macOS Host Backend
# ---------------------------------------------------------------------------

class MacOSHostBackend:
    """macOS collector with self-calibrating loopback-canary `libproc`, merged `netstat -anv`,
    `lsof` fallback (`LIBPROC_ABI_FALLBACK`), `codesign` cache, `scutil`, `sfltool dumpbtm`,
    and `kqueue` strictly capped at `<= 96` FDs.
    """

    platform_name = "darwin"

    def __init__(
        self,
        *,
        command_runner: CommandRunner = default_command_runner,
        libproc_probe: Callable[[int], tuple[RawSocketEntry, ...]] | None = None,
        libproc_all_collector: Callable[[], tuple[RawSocketEntry, ...]] | None = None,
        signal_sender: Callable[[int, int], None] = os.kill,
        watcher: KqueueDirectoryWatcher | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self._runner = command_runner
        self._libproc_probe = libproc_probe
        self._libproc_all_collector = libproc_all_collector
        self._signal_sender = signal_sender
        self._watcher = watcher or KqueueDirectoryWatcher(max_fds=MAX_KQUEUE_FDS)
        self._clock = clock or (lambda: int(time.time()))
        self._codesign_cache: dict[tuple[str, int, int], RawCodeSignResult] = {}
        self._libproc_calibrated: bool | None = None
        self._libproc_fallback_reason: str = ""
        self._libsystem: Any | None = None

    def _load_libsystem(self) -> Any | None:
        if self._libsystem is not None:
            return self._libsystem
        if sys.platform != "darwin":
            return None
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.proc_listallpids.restype = ctypes.c_int
            lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            lib.proc_pidpath.restype = ctypes.c_int
            lib.proc_pidinfo.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint64,
                ctypes.c_void_p,
                ctypes.c_int,
            ]
            lib.proc_pidinfo.restype = ctypes.c_int
            lib.proc_pidfdinfo.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_int,
            ]
            lib.proc_pidfdinfo.restype = ctypes.c_int
            self._libsystem = lib
            return lib
        except OSError:
            return None

    def _probe_single_pid_libproc(self, pid: int) -> tuple[RawSocketEntry, ...]:
        if self._libproc_probe is not None:
            return self._libproc_probe(pid)
        lib = self._load_libsystem()
        if lib is None:
            return ()
        # Query FD list for pid using proc_pidinfo(PROC_PIDLISTFDS)
        # struct proc_fdinfo { int32_t proc_fd; uint32_t proc_fdtype; } (8 bytes)
        buf_size = int(lib.proc_pidinfo(pid, PROC_PIDLISTFDS, 0, None, 0))
        if buf_size <= 0:
            return ()
        fd_buf = ctypes.create_string_buffer(buf_size)
        got = int(lib.proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fd_buf, buf_size))
        if got <= 0:
            return ()
        count = got // 8
        entries: list[RawSocketEntry] = []
        # struct socket_fdinfo is ~792 bytes on Darwin; allocate 1024 bytes safely
        sock_buf = ctypes.create_string_buffer(1024)
        for idx in range(count):
            fd_num, fd_type = struct.unpack_from("<iI", fd_buf.raw, idx * 8)
            if fd_type != PROX_FDTYPE_SOCKET:
                continue
            s_got = int(lib.proc_pidfdinfo(pid, fd_num, PROC_PIDFDSOCKETINFO, sock_buf, len(sock_buf)))
            if s_got < 400:
                continue
            # Parse Darwin socket_info at offset 152 (after proc_fileinfo = 152 bytes)
            # soi_family at +152+180=332, soi_kind at +152+184=336, soi_protocol at +152+176=328
            # Because Darwin struct offsets can shift across macOS releases, loopback canary
            # validates this exact layout and falls back cleanly on any mismatch!
            raw = sock_buf.raw[:s_got]
            try:
                soi_proto, soi_family, soi_kind = struct.unpack_from("<iii", raw, 328)
            except struct.error:
                continue
            if soi_kind not in {1, 2}:  # SOCKINFO_IN (1) | SOCKINFO_TCP (2)
                continue
            if soi_family not in {socket.AF_INET, socket.AF_INET6}:
                continue
            # in_sockinfo starts at offset 352 inside socket_fdinfo
            # insi_fport (int32 network order @ +352), insi_lport (int32 network order @ +356)
            try:
                fport_raw, lport_raw = struct.unpack_from("<ii", raw, 352)
                fport = socket.ntohs(fport_raw & 0xFFFF)
                lport = socket.ntohs(lport_raw & 0xFFFF)
                # insi_faddr (16B @ +384), insi_laddr (16B @ +400)
                if soi_family == socket.AF_INET:
                    remote_ip = str(ipaddress.IPv4Address(raw[396:400]))
                    local_ip = str(ipaddress.IPv4Address(raw[412:416]))
                    fam_str = "IPv4"
                else:
                    remote_ip = ipaddress.IPv6Address(raw[384:400]).compressed
                    local_ip = ipaddress.IPv6Address(raw[400:416]).compressed
                    fam_str = "IPv6"
            except (struct.error, ValueError):
                continue
            proto_str = "UDP" if soi_proto == socket.IPPROTO_UDP else "TCP"
            state = "LISTEN" if (fport == 0 and lport > 0) else ("CONNECTED_UDP" if proto_str == "UDP" else "ESTABLISHED")
            entries.append(
                RawSocketEntry(
                    protocol=proto_str,
                    family=fam_str,
                    local_ip=local_ip,
                    local_port=lport,
                    remote_ip=remote_ip,
                    remote_port=fport,
                    state=state,
                    pid=pid,
                    source="libproc",
                )
            )
        return tuple(entries)

    def ensure_libproc_calibrated(self) -> tuple[bool, str]:
        if self._libproc_calibrated is not None:
            return self._libproc_calibrated, self._libproc_fallback_reason or "ok"
        ok, reason = calibrate_libproc_loopback_canary(libproc_probe=self._probe_single_pid_libproc)
        self._libproc_calibrated = ok
        self._libproc_fallback_reason = "" if ok else reason
        return ok, reason

    def _collect_libproc_all(self) -> tuple[RawSocketEntry, ...]:
        if self._libproc_all_collector is not None:
            return self._libproc_all_collector()
        lib = self._load_libsystem()
        if lib is None:
            return ()
        n_bytes = int(lib.proc_listallpids(None, 0))
        if n_bytes <= 0:
            return ()
        buf = (ctypes.c_int * max(256, n_bytes * 2))()
        count = int(lib.proc_listallpids(buf, ctypes.sizeof(buf)))
        if count <= 0:
            return ()
        out: list[RawSocketEntry] = []
        for i in range(count):
            pid = int(buf[i])
            if pid > 0:
                out.extend(self._probe_single_pid_libproc(pid))
        return tuple(out)

    def collect_sockets_and_processes(self) -> HostCollectionResult:
        limitations: list[str] = []
        fallback_used = ""
        calibrated, cal_reason = self.ensure_libproc_calibrated()

        primary_sockets: tuple[RawSocketEntry, ...] = ()
        if calibrated:
            primary_sockets = self._collect_libproc_all()
        else:
            fallback_used = cal_reason or "LIBPROC_ABI_FALLBACK"
            limitations.append(fallback_used)
            lsof_res = self._runner(
                ["lsof", "-nP", "-F", "pcuftPn", "-iTCP", "-iUDP"],
                DEFAULT_SUBPROCESS_TIMEOUT_S,
            )
            if lsof_res.returncode == 0 and lsof_res.stdout:
                primary_sockets = parse_lsof_field_output(lsof_res.stdout)

        # Always merge unprivileged `netstat -anv` so root-owned listeners are never blind in Tier-A!
        netstat_res = self._runner(["netstat", "-anv"], DEFAULT_SUBPROCESS_TIMEOUT_S)
        netstat_sockets = parse_netstat_anv(netstat_res.stdout) if netstat_res.returncode == 0 else ()
        merged = merge_socket_collections(primary_sockets, netstat_sockets)

        pids = sorted({s.pid for s in merged if s.pid > 0})
        processes: dict[int, RawProcessInfo] = {}
        omitted = 0
        for pid in pids:
            pinfo = self.get_process_info(pid)
            processes[pid] = pinfo
            if pinfo.check_state == CheckState.UNKNOWN:
                omitted += 1
        state = CheckState.UNKNOWN if (omitted > 0 or limitations) else CheckState.NOT_OBSERVED
        return HostCollectionResult(
            sockets=merged,
            processes=processes,
            check_state=state,
            limitations=tuple(sorted(set(limitations))),
            omitted_pids=omitted,
            fallback_used=fallback_used,
        )

    def get_process_info(self, pid: int) -> RawProcessInfo:
        exe_path = ""
        lib = self._load_libsystem()
        if lib is not None:
            buf = ctypes.create_string_buffer(4096)
            ret = int(lib.proc_pidpath(pid, buf, len(buf)))
            if ret > 0:
                exe_path = buf.value.decode("utf-8", errors="replace")

        ps_res = self._runner(
            ["ps", "-o", "ppid=,uid=,args=", "-p", str(pid)],
            DEFAULT_SUBPROCESS_TIMEOUT_S,
        )
        if ps_res.returncode != 0 or not ps_res.stdout.strip():
            return RawProcessInfo(
                pid=pid,
                exe_path=exe_path,
                check_state=CheckState.UNKNOWN,
                limitation_code="ATTRIBUTION_DENIED_BY_OS_POLICY" if not exe_path else "PROCESS_EXITED",
            )
        line = ps_res.stdout.strip().splitlines()[0]
        parts = line.split(None, 2)
        ppid = int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0
        uid = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else -1
        args_str = parts[2] if len(parts) > 2 else ""
        if not exe_path:
            comm_res = self._runner(["ps", "-o", "comm=", "-p", str(pid)], DEFAULT_SUBPROCESS_TIMEOUT_S)
            comm_out = (
                comm_res.stdout.strip().splitlines()[0].strip()
                if comm_res.returncode == 0 and comm_res.stdout.strip()
                else ""
            )
            if comm_out.startswith("/"):
                exe_path = comm_out
        if not exe_path and args_str:
            first_tok = args_str.split()[0]
            if first_tok.startswith("/"):
                exe_path = first_tok
        comm = Path(exe_path).name if exe_path else (Path(args_str.split()[0]).name if args_str else "")
        argv = tuple(args_str.split()) if args_str else ((comm,) if comm else ())
        _macos_protected_comms = {
            "launchd",
            "kernel_task",
            "WindowServer",
            "loginwindow",
            "mDNSResponder",
            "sshd",
            "opendirectoryd",
        }
        _macos_sys_prefixes = ("/System/Library/", "/sbin/", "/usr/sbin/", "/usr/libexec/")
        is_protected = (
            pid in {0, 1}
            or exe_path.startswith("/System/Library/")
            or (
                comm in _macos_protected_comms
                and bool(exe_path)
                and exe_path.startswith(_macos_sys_prefixes)
                and uid in {0, 65, 88, 205}
            )
        )
        # Approximate start timestamp deterministically from lstart if unavailable via libproc
        start_ns = 0
        if lib is not None:
            # struct proc_bsdinfo: pbi_start_tvsec (uint64) + pbi_start_tvusec (uint64) near end (offset 120/128)
            bsd_buf = ctypes.create_string_buffer(256)
            got = int(lib.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, bsd_buf, len(bsd_buf)))
            if got >= 136:
                tv_sec, tv_usec = struct.unpack_from("<QQ", bsd_buf.raw, 120)
                if 946684800 < tv_sec < 4102444800:  # sanity check 2000..2100
                    start_ns = tv_sec * 1_000_000_000 + tv_usec * 1_000
        return RawProcessInfo(
            pid=pid,
            ppid=ppid,
            proc_start_ns=start_ns,
            uid=uid,
            comm=comm,
            exe_path=exe_path,
            argv=argv,
            is_os_protected=is_protected,
            check_state=CheckState.NOT_OBSERVED,
        )

    def verify_codesign(self, exe_path: str) -> RawCodeSignResult:
        if not exe_path:
            return RawCodeSignResult(signed=False, valid_signature=False, platform="darwin")
        resolved = ensure_not_private_path(exe_path)
        cache_key: tuple[str, int, int] | None = None
        try:
            st = os.stat(str(resolved))
            cache_key = (str(resolved), st.st_mtime_ns, st.st_size)
            cached = self._codesign_cache.get(cache_key)
            if cached is not None:
                return cached
        except OSError:
            pass

        dv = self._runner(["codesign", "-dv", "--verbose=4", "--", str(resolved)], 1.5)
        ver = self._runner(["codesign", "--verify", "--strict", "--", str(resolved)], 1.5)
        combined = f"{dv.stdout}\n{dv.stderr}"
        result = parse_codesign_output(combined, verify_ok=(ver.returncode == 0))
        if cache_key is not None:
            if len(self._codesign_cache) >= 2048:
                self._codesign_cache.clear()
            self._codesign_cache[cache_key] = result
        return result

    def get_proxy_config(self) -> RawProxyConfig:
        res = self._runner(["scutil", "--proxy"], DEFAULT_SUBPROCESS_TIMEOUT_S)
        if res.returncode != 0:
            return RawProxyConfig(raw_source="scutil_failed")
        return parse_scutil_proxy(res.stdout)

    def get_dns_config(self) -> RawDnsConfig:
        res = self._runner(["scutil", "--dns"], DEFAULT_SUBPROCESS_TIMEOUT_S)
        if res.returncode != 0:
            return RawDnsConfig(source="scutil_failed")
        return parse_scutil_dns(res.stdout)

    def get_btm_items(self) -> tuple[RawBtmItem, ...]:
        res = self._runner(["sfltool", "dumpbtm"], DEFAULT_SUBPROCESS_TIMEOUT_S)
        if res.returncode != 0:
            return ()
        return parse_sfltool_dumpbtm(res.stdout)

    def check_file_security(self, path: Path | str) -> FileSecurityCheck:
        return check_posix_file_security(path)

    def enforce_private_acl(self, path: Path | str) -> FileSecurityCheck:
        return enforce_posix_private_acl(path)

    def suspend_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        info = self.get_process_info(pid)
        if info.is_os_protected:
            return False, "CONTAINMENT_REFUSED_PROTECTED_TARGET"
        if expected_start_ns is not None and info.proc_start_ns != expected_start_ns:
            return False, "PID_REUSE_MISMATCH"
        try:
            self._signal_sender(pid, signal.SIGSTOP)
            return True, "SIGSTOP_SENT"
        except OSError as exc:
            return False, f"SIGNAL_FAILED:{exc}"

    def resume_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        if expected_start_ns is not None:
            info = self.get_process_info(pid)
            if info.proc_start_ns != expected_start_ns:
                return False, "PID_REUSE_MISMATCH"
        try:
            self._signal_sender(pid, signal.SIGCONT)
            return True, "SIGCONT_SENT"
        except OSError as exc:
            return False, f"SIGNAL_FAILED:{exc}"

    def query_process_suspend_state(self, pid: int) -> ProcessSuspendState:
        res = self._runner(["ps", "-o", "state=", "-p", str(pid)], DEFAULT_SUBPROCESS_TIMEOUT_S)
        st = res.stdout.strip()
        if res.returncode != 0 or not st:
            return ProcessSuspendState(
                pid=pid,
                exists=False,
                is_suspended=False,
                wait_reason=None,
                state_code="EXITED",
                check_state=CheckState.NOT_OBSERVED,
            )
        return ProcessSuspendState(
            pid=pid,
            exists=True,
            is_suspended=st.startswith(("T", "t")),
            wait_reason=None,
            state_code=st,
            check_state=CheckState.NOT_OBSERVED,
        )

    def watch_paths(
        self, paths: Sequence[Path | str], *, timeout_s: float = 0.0
    ) -> tuple[tuple[RawWatchEvent, ...], CheckState, tuple[str, ...]]:
        _, state, lims = self._watcher.register_paths(paths)
        return self._watcher.poll(timeout_s=timeout_s), state, lims

    def close(self) -> None:
        self._watcher.close()

    def __enter__(self) -> MacOSHostBackend:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Windows Host Backend (Direct WinDLL argtypes+restype ONLY — ZERO callback thunks!)
# ---------------------------------------------------------------------------

class WindowsApiProtocol(Protocol):
    """Injectable Win32 API surface (all direct calls; zero callback thunks)."""

    def create_toolhelp_process_map(self) -> dict[int, tuple[int, str]]: ...
    def get_process_times_and_path(self, pid: int) -> tuple[int, str, int]: ...
    def get_extended_tcp_udp_tables(self) -> tuple[tuple[RawSocketEntry, ...], int]: ...
    def win_verify_trust(self, exe_path: str) -> tuple[int, str, str]: ...
    def get_file_attributes(self, path: str) -> int: ...
    def nt_suspend_process(self, pid: int) -> int: ...
    def nt_resume_process(self, pid: int) -> int: ...
    def nt_query_system_process_information(self) -> tuple[list[dict[str, Any]], int]: ...
    def read_directory_changes(self, directory: str, *, timeout_ms: int = 0) -> tuple[bytes, int]: ...


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", ctypes.c_uint32),
        ("pcwszFilePath", ctypes.c_wchar_p),
        ("hFile", ctypes.c_void_p),
        ("pgKnownSubject", ctypes.c_void_p),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", ctypes.c_uint32),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", ctypes.c_uint32),
        ("fdwRevocationChecks", ctypes.c_uint32),
        ("dwUnionChoice", ctypes.c_uint32),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", ctypes.c_uint32),
        ("hWVTStateData", ctypes.c_void_p),
        ("pwszURLReference", ctypes.c_wchar_p),
        ("dwProvFlags", ctypes.c_uint32),
        ("dwUIContext", ctypes.c_uint32),
    ]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    ]


def _win_get_last_error() -> int:
    fn = getattr(ctypes, "get_last_error", None)
    return int(fn()) if callable(fn) else 0


def parse_windows_system_process_buffer(
    raw: bytes, *, is_64bit: bool | None = None
) -> list[dict[str, Any]]:
    """Parse raw `NtQuerySystemInformation(SystemProcessInformation)` buffer (x64 & x86).

    Unpacks `(ThreadState, WaitReason)` at `+68/+72` (x64) or `+52/+56` (x86) and emits
    `wait_reason` ONLY when `ThreadState == 5` (Waiting); otherwise emits `-1`.
    """
    arch64 = (ctypes.sizeof(ctypes.c_void_p) == 8) if is_64bit is None else bool(is_64bit)
    if arch64:
        proc_hdr_size, pid_off, pid_fmt, thr_size, state_off = 256, 80, "<Q", 80, 68
    else:
        proc_hdr_size, pid_off, pid_fmt, thr_size, state_off = 184, 68, "<I", 64, 52

    records: list[dict[str, Any]] = []
    off = 0
    total = len(raw)
    while off + proc_hdr_size <= total:
        next_off, num_threads = struct.unpack_from("<II", raw, off)
        pid_val = struct.unpack_from(pid_fmt, raw, off + pid_off)[0]
        threads: list[dict[str, int]] = []
        t_base = off + proc_hdr_size
        for i in range(min(num_threads, 4096)):
            t_off = t_base + i * thr_size
            if t_off + thr_size > total:
                break
            t_state, wait_reason = struct.unpack_from("<II", raw, t_off + state_off)
            threads.append(
                {
                    "thread_state": int(t_state),
                    "wait_reason": int(wait_reason) if int(t_state) == THREAD_STATE_WAITING else -1,
                }
            )
        records.append({"pid": int(pid_val), "threads": threads})
        if next_off == 0 or next_off > total - off:
            break
        off += next_off
    return records


def _extract_authenticode_signer_fallback(exe_path: str) -> tuple[str, str]:
    """Best-effort bounded PowerShell fallback to read Authenticode Subject CN & Thumbprint."""
    if sys.platform != "win32" or not exe_path:
        return "", ""
    try:
        script = (
            "$s = Get-AuthenticodeSignature -LiteralPath $env:KARAK_SIG_PATH; "
            "if ($s -and $s.SignerCertificate) { "
            "Write-Output ($s.SignerCertificate.Subject + '|' + $s.SignerCertificate.Thumbprint) }"
        )
        env = dict(os.environ)
        env["KARAK_SIG_PATH"] = exe_path
        cp = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=DEFAULT_SUBPROCESS_TIMEOUT_S,
            check=False,
            shell=False,
            env=env,
        )
        out = (cp.stdout or "").strip()
        if cp.returncode == 0 and "|" in out:
            subj, thumb = out.split("|", 1)
            m_cn = re.search(r"CN=([^,]+)", subj)
            publisher = m_cn.group(1).strip().strip('"') if m_cn else subj.strip()
            return publisher, thumb.strip().lower()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "", ""


class DirectWinDLLApi:
    """Native Windows API bindings using direct `ctypes.WinDLL` `argtypes`+`restype` ONLY."""

    def __init__(self) -> None:
        self._kernel32: Any | None = None
        self._iphlpapi: Any | None = None
        self._wintrust: Any | None = None
        self._ntdll: Any | None = None

    def _init_dlls(self) -> bool:
        if self._kernel32 is not None:
            return True
        if sys.platform != "win32" or not hasattr(ctypes, "WinDLL"):
            return False
        win_dll_ctor = getattr(ctypes, "WinDLL")
        k32 = win_dll_ctor("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32FirstW.restype = ctypes.c_int
        k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32NextW.restype = ctypes.c_int
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        k32.GetProcessTimes.restype = ctypes.c_int
        k32.QueryFullProcessImageNameW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        k32.QueryFullProcessImageNameW.restype = ctypes.c_int
        k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
        k32.GetFileAttributesW.restype = ctypes.c_uint32
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.ReadDirectoryChangesW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        k32.ReadDirectoryChangesW.restype = ctypes.c_int
        k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
        k32.CreateEventW.restype = ctypes.c_void_p
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.WaitForSingleObject.restype = ctypes.c_uint32
        k32.GetOverlappedResult.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
        ]
        k32.GetOverlappedResult.restype = ctypes.c_int
        k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.CancelIoEx.restype = ctypes.c_int

        iphlp = win_dll_ctor("iphlpapi", use_last_error=True)
        iphlp.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        iphlp.GetExtendedTcpTable.restype = ctypes.c_uint32
        iphlp.GetExtendedUdpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        iphlp.GetExtendedUdpTable.restype = ctypes.c_uint32

        wtrust = win_dll_ctor("wintrust", use_last_error=True)
        wtrust.WinVerifyTrust.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(_WINTRUST_DATA),
        ]
        wtrust.WinVerifyTrust.restype = ctypes.c_long

        nt = win_dll_ctor("ntdll", use_last_error=True)
        nt.NtSuspendProcess.argtypes = [ctypes.c_void_p]
        nt.NtSuspendProcess.restype = ctypes.c_long
        nt.NtResumeProcess.argtypes = [ctypes.c_void_p]
        nt.NtResumeProcess.restype = ctypes.c_long
        nt.NtQuerySystemInformation.argtypes = [
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        nt.NtQuerySystemInformation.restype = ctypes.c_long

        self._kernel32 = k32
        self._iphlpapi = iphlp
        self._wintrust = wtrust
        self._ntdll = nt
        return True

    def create_toolhelp_process_map(self) -> dict[int, tuple[int, str]]:
        if not self._init_dlls():
            return {}
        assert self._kernel32 is not None
        snap = self._kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == ctypes.c_void_p(-1).value:
            return {}
        out: dict[int, tuple[int, str]] = {}
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = self._kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                out[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), str(entry.szExeFile))
                ok = self._kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            self._kernel32.CloseHandle(snap)
        return out

    def get_process_times_and_path(self, pid: int) -> tuple[int, str, int]:
        """Returns `(proc_start_ns, exe_path, win32_error_code)`."""
        if not self._init_dlls():
            return 0, "", 1
        assert self._kernel32 is not None
        handle = self._kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
        if not handle:
            err = _win_get_last_error()
            return 0, "", int(err or ERROR_ACCESS_DENIED)
        try:
            creation, exit_t, kernel_t, user_t = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
            if not self._kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            ):
                err = _win_get_last_error()
                return 0, "", int(err or ERROR_ACCESS_DENIED)
            start_ns = filetime_to_unix_ns(creation.dwLowDateTime, creation.dwHighDateTime)
            buf = ctypes.create_unicode_buffer(1024)
            size = ctypes.c_uint32(1024)
            exe_path = ""
            if self._kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                exe_path = buf.value
            return start_ns, exe_path, 0
        finally:
            self._kernel32.CloseHandle(handle)

    def get_extended_tcp_udp_tables(self) -> tuple[tuple[RawSocketEntry, ...], int]:
        if not self._init_dlls():
            return (), 1
        assert self._iphlpapi is not None
        entries: list[RawSocketEntry] = []
        # IPv4 TCP (MIB_TCPROW_OWNER_PID: 6 x uint32 = 24 bytes)
        size = ctypes.c_uint32(0)
        self._iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), 0, socket.AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if size.value > 4:
            buf = ctypes.create_string_buffer(size.value)
            ret = int(
                self._iphlpapi.GetExtendedTcpTable(
                    buf, ctypes.byref(size), 0, socket.AF_INET, TCP_TABLE_OWNER_PID_ALL, 0
                )
            )
            if ret != 0:
                return (), ret
            num = struct.unpack_from("<I", buf.raw, 0)[0]
            for i in range(num):
                off = 4 + i * 24
                if off + 24 > len(buf.raw):
                    break
                st_code, laddr, lport_n, raddr, rport_n, pid = struct.unpack_from("<IIIIII", buf.raw, off)
                entries.append(
                    RawSocketEntry(
                        protocol="TCP",
                        family="IPv4",
                        local_ip=str(ipaddress.IPv4Address(struct.pack("<I", laddr))),
                        local_port=socket.ntohs(lport_n & 0xFFFF),
                        remote_ip=str(ipaddress.IPv4Address(struct.pack("<I", raddr))),
                        remote_port=socket.ntohs(rport_n & 0xFFFF),
                        state=_WIN_TCP_STATES.get(st_code, f"WIN_{st_code}"),
                        pid=int(pid),
                        source="iphlpapi_tcp4",
                    )
                )
        # IPv6 TCP (MIB_TCP6ROW_OWNER_PID: 16B local + 4B scope + 4B lport + 16B remote + 4B scope + 4B rport + 4B state + 4B pid = 56 bytes)
        size6 = ctypes.c_uint32(0)
        self._iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size6), 0, socket.AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
        if size6.value > 4:
            buf6 = ctypes.create_string_buffer(size6.value)
            ret6 = int(
                self._iphlpapi.GetExtendedTcpTable(
                    buf6, ctypes.byref(size6), 0, socket.AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0
                )
            )
            if ret6 == 0:
                num6 = struct.unpack_from("<I", buf6.raw, 0)[0]
                for i in range(num6):
                    off = 4 + i * 56
                    if off + 56 > len(buf6.raw):
                        break
                    laddr_b = buf6.raw[off : off + 16]
                    _lscope, lport_n = struct.unpack_from("<II", buf6.raw, off + 16)
                    raddr_b = buf6.raw[off + 24 : off + 40]
                    _rscope, rport_n, st_code, pid = struct.unpack_from("<IIII", buf6.raw, off + 40)
                    lip = ipaddress.IPv6Address(laddr_b)
                    rip = ipaddress.IPv6Address(raddr_b)
                    entries.append(
                        RawSocketEntry(
                            protocol="TCP",
                            family="IPv6",
                            local_ip=lip.compressed,
                            local_port=socket.ntohs(lport_n & 0xFFFF),
                            remote_ip=rip.compressed,
                            remote_port=socket.ntohs(rport_n & 0xFFFF),
                            state=_WIN_TCP_STATES.get(st_code, f"WIN_{st_code}"),
                            pid=int(pid),
                            source="iphlpapi_tcp6",
                        )
                    )
        # IPv4 UDP (MIB_UDPROW_OWNER_PID: 3 x uint32 = 12 bytes)
        u_size = ctypes.c_uint32(0)
        self._iphlpapi.GetExtendedUdpTable(None, ctypes.byref(u_size), 0, socket.AF_INET, UDP_TABLE_OWNER_PID, 0)
        if u_size.value > 4:
            ubuf = ctypes.create_string_buffer(u_size.value)
            uret = int(
                self._iphlpapi.GetExtendedUdpTable(
                    ubuf, ctypes.byref(u_size), 0, socket.AF_INET, UDP_TABLE_OWNER_PID, 0
                )
            )
            if uret == 0:
                unum = struct.unpack_from("<I", ubuf.raw, 0)[0]
                for i in range(unum):
                    off = 4 + i * 12
                    if off + 12 > len(ubuf.raw):
                        break
                    laddr, lport_n, pid = struct.unpack_from("<III", ubuf.raw, off)
                    entries.append(
                        RawSocketEntry(
                            protocol="UDP",
                            family="IPv4",
                            local_ip=str(ipaddress.IPv4Address(struct.pack("<I", laddr))),
                            local_port=socket.ntohs(lport_n & 0xFFFF),
                            remote_ip="0.0.0.0",
                            remote_port=0,
                            state="LISTEN",
                            pid=int(pid),
                            source="iphlpapi_udp4",
                        )
                    )
        # IPv6 UDP (MIB_UDP6ROW_OWNER_PID: 16B local + 4B scope + 4B lport + 4B pid = 28 bytes)
        u6_size = ctypes.c_uint32(0)
        self._iphlpapi.GetExtendedUdpTable(None, ctypes.byref(u6_size), 0, socket.AF_INET6, UDP_TABLE_OWNER_PID, 0)
        if u6_size.value > 4:
            u6buf = ctypes.create_string_buffer(u6_size.value)
            u6ret = int(
                self._iphlpapi.GetExtendedUdpTable(
                    u6buf, ctypes.byref(u6_size), 0, socket.AF_INET6, UDP_TABLE_OWNER_PID, 0
                )
            )
            if u6ret == 0:
                u6num = struct.unpack_from("<I", u6buf.raw, 0)[0]
                for i in range(u6num):
                    off = 4 + i * 28
                    if off + 28 > len(u6buf.raw):
                        break
                    laddr_b = u6buf.raw[off : off + 16]
                    _lscope, lport_n, pid = struct.unpack_from("<III", u6buf.raw, off + 16)
                    entries.append(
                        RawSocketEntry(
                            protocol="UDP",
                            family="IPv6",
                            local_ip=ipaddress.IPv6Address(laddr_b).compressed,
                            local_port=socket.ntohs(lport_n & 0xFFFF),
                            remote_ip="::",
                            remote_port=0,
                            state="LISTEN",
                            pid=int(pid),
                            source="iphlpapi_udp6",
                        )
                    )
        return tuple(entries), 0

    def win_verify_trust(self, exe_path: str) -> tuple[int, str, str]:
        """Offline `WinVerifyTrust` call returning `(status_code, publisher, thumbprint)`."""
        if not self._init_dlls():
            return -1, "", ""
        assert self._wintrust is not None
        # WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        action_guid = _GUID(
            0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
        )
        file_info = _WINTRUST_FILE_INFO()
        file_info.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
        file_info.pcwszFilePath = exe_path
        data = _WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
        data.dwUIChoice = WTD_UI_NONE
        data.fdwRevocationChecks = WTD_REVOKE_NONE
        data.dwUnionChoice = WTD_CHOICE_FILE
        data.pFile = ctypes.pointer(file_info)
        data.dwStateAction = WTD_STATEACTION_VERIFY
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
        status = int(self._wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(data)))
        data.dwStateAction = WTD_STATEACTION_CLOSE
        self._wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(data))
        if status == 0:
            publisher, thumbprint = _extract_authenticode_signer_fallback(exe_path)
            return status, publisher, thumbprint
        return status, "", ""

    def get_file_attributes(self, path: str) -> int:
        if not self._init_dlls():
            return INVALID_FILE_ATTRIBUTES
        assert self._kernel32 is not None
        return int(self._kernel32.GetFileAttributesW(path))

    def nt_suspend_process(self, pid: int) -> int:
        if not self._init_dlls():
            return -1
        assert self._kernel32 is not None and self._ntdll is not None
        handle = self._kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, 0, int(pid))
        if not handle:
            return int(_win_get_last_error() or ERROR_ACCESS_DENIED)
        try:
            return int(self._ntdll.NtSuspendProcess(handle))
        finally:
            self._kernel32.CloseHandle(handle)

    def nt_resume_process(self, pid: int) -> int:
        if not self._init_dlls():
            return -1
        assert self._kernel32 is not None and self._ntdll is not None
        handle = self._kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, 0, int(pid))
        if not handle:
            return int(_win_get_last_error() or ERROR_ACCESS_DENIED)
        try:
            return int(self._ntdll.NtResumeProcess(handle))
        finally:
            self._kernel32.CloseHandle(handle)

    def nt_query_system_process_information(self) -> tuple[list[dict[str, Any]], int]:
        if not self._init_dlls():
            return [], -1
        assert self._ntdll is not None
        buf_size = 512 * 1024
        ret_len = ctypes.c_uint32(0)
        buf = ctypes.create_string_buffer(buf_size)
        status = int(
            self._ntdll.NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS, buf, buf_size, ctypes.byref(ret_len)
            )
        )
        if status != 0 and ret_len.value > buf_size:
            buf_size = min(ret_len.value + 65536, 32 * 1024 * 1024)
            buf = ctypes.create_string_buffer(buf_size)
            status = int(
                self._ntdll.NtQuerySystemInformation(
                    SYSTEM_PROCESS_INFORMATION_CLASS, buf, buf_size, ctypes.byref(ret_len)
                )
            )
        if status != 0:
            return [], status
        raw = buf.raw[: ret_len.value or buf_size]
        return parse_windows_system_process_buffer(raw), 0

    def read_directory_changes(self, directory: str, *, timeout_ms: int = 0) -> tuple[bytes, int]:
        if not self._init_dlls():
            return b"", 1
        assert self._kernel32 is not None
        # FILE_LIST_DIRECTORY (1), FILE_SHARE_READ|WRITE|DELETE (7), OPEN_EXISTING (3),
        # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED to prevent watch-loop deadlocks!
        handle = self._kernel32.CreateFileW(
            directory,
            0x0001,
            0x0007,
            None,
            3,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            None,
        )
        if not handle or handle == ctypes.c_void_p(-1).value:
            return b"", int(_win_get_last_error() or ERROR_ACCESS_DENIED)
        h_event = self._kernel32.CreateEventW(None, 1, 0, None)
        if not h_event:
            self._kernel32.CloseHandle(handle)
            return b"", int(_win_get_last_error() or 1)
        try:
            buf = ctypes.create_string_buffer(16384)
            bytes_ret = ctypes.c_uint32(0)
            ov = _OVERLAPPED()
            ov.hEvent = h_event
            notify_filter = (
                FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_ATTRIBUTES
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE
                | FILE_NOTIFY_CHANGE_SECURITY
            )
            ok = self._kernel32.ReadDirectoryChangesW(
                handle, buf, len(buf), 0, notify_filter, ctypes.byref(bytes_ret), ctypes.byref(ov), None
            )
            if not ok:
                err = int(_win_get_last_error() or 1)
                if err != ERROR_IO_PENDING:
                    return b"", err
            wait_res = int(self._kernel32.WaitForSingleObject(h_event, max(0, int(timeout_ms))))
            if wait_res == WAIT_TIMEOUT:
                self._kernel32.CancelIoEx(handle, ctypes.byref(ov))
                self._kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(bytes_ret), 1)
                return b"", 0
            if wait_res != WAIT_OBJECT_0:
                self._kernel32.CancelIoEx(handle, ctypes.byref(ov))
                return b"", int(_win_get_last_error() or 1)
            if not self._kernel32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(bytes_ret), 0):
                return b"", int(_win_get_last_error() or 1)
            return buf.raw[: bytes_ret.value], 0
        finally:
            self._kernel32.CloseHandle(h_event)
            self._kernel32.CloseHandle(handle)


_WINDOWS_PROTECTED_NAMES = frozenset({
    "system",
    "csrss.exe",
    "lsass.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
    "winlogon.exe",
})


class WindowsHostBackend:
    """Windows collector built exclusively on direct `WinDLL` calls (zero callback thunks)."""

    platform_name = "windows"

    def __init__(
        self,
        *,
        win_api: WindowsApiProtocol | None = None,
        command_runner: CommandRunner = default_command_runner,
        proxy_config: RawProxyConfig | None = None,
        dns_config: RawDnsConfig | None = None,
    ) -> None:
        self._api: WindowsApiProtocol = win_api or DirectWinDLLApi()
        self._runner = command_runner
        self._proxy_override = proxy_config
        self._dns_override = dns_config
        self._codesign_cache: dict[tuple[str, int, int], RawCodeSignResult] = {}

    def get_process_info(self, pid: int, *, proc_map: dict[int, tuple[int, str]] | None = None) -> RawProcessInfo:
        pmap = proc_map if proc_map is not None else self._api.create_toolhelp_process_map()
        ppid, comm = pmap.get(pid, (0, ""))
        start_ns, exe_path, err = self._api.get_process_times_and_path(pid)
        exe_norm = exe_path.replace("/", "\\").lower()
        in_sys32 = exe_norm.startswith(("c:\\windows\\system32\\", "\\systemroot\\system32\\"))
        is_protected = pid in {0, 4} or (
            comm.lower() in _WINDOWS_PROTECTED_NAMES
            and (err == ERROR_ACCESS_DENIED or in_sys32)
        )
        if err == ERROR_ACCESS_DENIED:
            # Honest degradation: preserve partial PID/ppid/comm info while marking UNKNOWN!
            return RawProcessInfo(
                pid=pid,
                ppid=ppid,
                proc_start_ns=0,
                uid=-1,
                comm=comm,
                exe_path=exe_path,
                is_os_protected=is_protected,
                check_state=CheckState.UNKNOWN,
                limitation_code="ATTRIBUTION_DENIED_BY_OS_POLICY",
            )
        if err != 0:
            return RawProcessInfo(
                pid=pid,
                ppid=ppid,
                proc_start_ns=0,
                uid=-1,
                comm=comm,
                exe_path=exe_path,
                is_os_protected=is_protected,
                check_state=CheckState.UNKNOWN,
                limitation_code=f"WIN32_ERROR_{err}",
            )
        return RawProcessInfo(
            pid=pid,
            ppid=ppid,
            proc_start_ns=start_ns,
            uid=-1,
            comm=comm or Path(exe_path).name,
            exe_path=exe_path,
            is_os_protected=is_protected,
            check_state=CheckState.NOT_OBSERVED,
        )

    def collect_sockets_and_processes(self) -> HostCollectionResult:
        limitations: list[str] = []
        fallback_used = ""
        sockets, err = self._api.get_extended_tcp_udp_tables()
        if err != 0 or not sockets:
            res = self._runner(["netstat", "-ano"], DEFAULT_SUBPROCESS_TIMEOUT_S)
            if res.returncode == 0 and res.stdout:
                sockets = parse_netstat_ano_windows(res.stdout)
                fallback_used = "WIN_IPHLPAPI_FALLBACK"
                limitations.append(fallback_used)
        proc_map = self._api.create_toolhelp_process_map()
        pids = sorted({s.pid for s in sockets if s.pid > 0})
        processes: dict[int, RawProcessInfo] = {}
        omitted = 0
        for pid in pids:
            info = self.get_process_info(pid, proc_map=proc_map)
            processes[pid] = info
            if info.check_state == CheckState.UNKNOWN:
                omitted += 1
                if info.limitation_code and info.limitation_code not in limitations:
                    limitations.append(info.limitation_code)
        state = CheckState.UNKNOWN if (omitted > 0 or limitations) else CheckState.NOT_OBSERVED
        return HostCollectionResult(
            sockets=sockets,
            processes=processes,
            check_state=state,
            limitations=tuple(sorted(set(limitations))),
            omitted_pids=omitted,
            fallback_used=fallback_used,
        )

    def verify_codesign(self, exe_path: str) -> RawCodeSignResult:
        if not exe_path:
            return RawCodeSignResult(signed=False, valid_signature=False, platform="windows")
        resolved = ensure_not_private_path(exe_path)
        cache_key: tuple[str, int, int] | None = None
        try:
            st = os.stat(str(resolved))
            cache_key = (str(resolved), st.st_mtime_ns, st.st_size)
            cached = self._codesign_cache.get(cache_key)
            if cached is not None:
                return cached
        except OSError:
            pass
        status, publisher, thumbprint = self._api.win_verify_trust(str(resolved))
        ok = status == 0
        res = RawCodeSignResult(
            signed=ok,
            valid_signature=ok,
            team_id=publisher,
            signing_id=publisher,
            cdhash=thumbprint.lower(),
            publisher=publisher,
            apple_or_notarized=bool(ok and "microsoft" in publisher.lower()),
            platform="windows",
            check_state=CheckState.NOT_OBSERVED,
        )
        if cache_key is not None:
            self._codesign_cache[cache_key] = res
        return res

    def get_proxy_config(self) -> RawProxyConfig:
        if self._proxy_override is not None:
            return self._proxy_override
        return RawProxyConfig(raw_source="windows_default")

    def get_dns_config(self) -> RawDnsConfig:
        if self._dns_override is not None:
            return self._dns_override
        return RawDnsConfig(source="windows_default")

    def get_btm_items(self) -> tuple[RawBtmItem, ...]:
        return ()

    def check_file_security(self, path: Path | str) -> FileSecurityCheck:
        if surface.is_private_path(path):
            raise PermissionError("private_path_forbidden")
        raw_str = str(path)
        raw_attrs = self._api.get_file_attributes(raw_str)
        resolved = ensure_not_private_path(path)
        res_attrs = self._api.get_file_attributes(str(resolved)) if str(resolved) != raw_str else raw_attrs
        is_reparse = check_reparse_point_attrs(raw_attrs) or check_reparse_point_attrs(res_attrs)
        is_sym = False
        try:
            is_sym = Path(path).is_symlink()
        except OSError:
            pass
        icacls_res = self._runner(["icacls", str(resolved)], DEFAULT_SUBPROCESS_TIMEOUT_S)
        acl_strict = (not is_reparse) and (not is_sym) and icacls_res.returncode == 0 and parse_icacls_output(icacls_res.stdout)
        return FileSecurityCheck(
            path=str(resolved),
            exists=(raw_attrs != INVALID_FILE_ATTRIBUTES) or (res_attrs != INVALID_FILE_ATTRIBUTES) or Path(path).exists(),
            is_symlink_or_reparse=(is_reparse or is_sym),
            reparse_point=is_reparse,
            mode=0,
            owner_uid=-1,
            acl_strict=acl_strict,
            check_state=CheckState.NOT_OBSERVED if icacls_res.returncode == 0 else CheckState.UNKNOWN,
            limitation_code="" if icacls_res.returncode == 0 else "ICACLS_UNAVAILABLE",
        )

    def enforce_private_acl(self, path: Path | str) -> FileSecurityCheck:
        if surface.is_private_path(path):
            raise PermissionError("private_path_forbidden")
        raw_str = str(path)
        raw_attrs = self._api.get_file_attributes(raw_str)
        if check_reparse_point_attrs(raw_attrs) or Path(path).is_symlink():
            raise PermissionError("reparse_point_or_symlink_forbidden")
        resolved = ensure_not_private_path(path)
        res_attrs = self._api.get_file_attributes(str(resolved)) if str(resolved) != raw_str else raw_attrs
        if check_reparse_point_attrs(res_attrs):
            raise PermissionError("reparse_point_or_symlink_forbidden")
        grants = ["*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]
        current_user = os.environ.get("USERNAME", "").strip()
        if current_user and re.fullmatch(r"[A-Za-z0-9._\\-]{1,128}", current_user):
            grants.append(f"{current_user}:(F)")
        self._runner(
            ["icacls", str(resolved), "/inheritance:r", "/grant:r", *grants],
            DEFAULT_SUBPROCESS_TIMEOUT_S,
        )
        return self.check_file_security(resolved)

    def suspend_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        info = self.get_process_info(pid)
        if info.is_os_protected:
            return False, "CONTAINMENT_REFUSED_PROTECTED_TARGET"
        if info.check_state == CheckState.UNKNOWN:
            return False, info.limitation_code or "ATTRIBUTION_DENIED_BY_OS_POLICY"
        if expected_start_ns is not None and info.proc_start_ns != expected_start_ns:
            return False, "PID_REUSE_MISMATCH"
        status = self._api.nt_suspend_process(pid)
        if status == 0:
            return True, "NT_SUSPEND_PROCESS_OK"
        return False, f"NT_SUSPEND_FAILED:{status}"

    def resume_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        if expected_start_ns is not None:
            info = self.get_process_info(pid)
            if info.proc_start_ns != expected_start_ns:
                return False, "PID_REUSE_MISMATCH"
        status = self._api.nt_resume_process(pid)
        if status == 0:
            return True, "NT_RESUME_PROCESS_OK"
        return False, f"NT_RESUME_FAILED:{status}"

    def query_process_suspend_state(self, pid: int) -> ProcessSuspendState:
        records, status = self._api.nt_query_system_process_information()
        if status != 0:
            return ProcessSuspendState(
                pid=pid,
                exists=False,
                is_suspended=False,
                wait_reason=None,
                state_code="QUERY_FAILED",
                check_state=CheckState.UNKNOWN,
                limitation_code=f"NTQUERY_STATUS_{status}",
            )
        return parse_windows_system_process_info(records, pid)

    def watch_paths(
        self, paths: Sequence[Path | str], *, timeout_s: float = 0.0
    ) -> tuple[tuple[RawWatchEvent, ...], CheckState, tuple[str, ...]]:
        events: list[RawWatchEvent] = []
        lims: list[str] = []
        for raw_p in paths:
            resolved = ensure_not_private_path(raw_p)
            raw_bytes, err = self._api.read_directory_changes(str(resolved), timeout_ms=int(timeout_s * 1000))
            if err != 0:
                if "READ_DIRECTORY_CHANGES_ERROR" not in lims:
                    lims.append("READ_DIRECTORY_CHANGES_ERROR")
                continue
            if raw_bytes:
                events.extend(parse_windows_read_directory_changes(raw_bytes, str(resolved)))
        return tuple(events), (CheckState.UNKNOWN if lims else CheckState.NOT_OBSERVED), tuple(lims)

    def close(self) -> None:
        return None

    def __enter__(self) -> WindowsHostBackend:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Injectable Fake Backend for 100% Offline Cross-OS CI Tests
# ---------------------------------------------------------------------------

class FakeHostOSBackend:
    """In-memory cross-OS `HostOSBackend` test double for offline CI suites."""

    def __init__(
        self,
        *,
        platform_name: str = "darwin",
        sockets: Sequence[RawSocketEntry] = (),
        processes: dict[int, RawProcessInfo] | None = None,
        codesigns: dict[str, RawCodeSignResult] | None = None,
        proxy_config: RawProxyConfig | None = None,
        dns_config: RawDnsConfig | None = None,
        btm_items: Sequence[RawBtmItem] = (),
        watch_events: Sequence[RawWatchEvent] = (),
        file_checks: dict[str, FileSecurityCheck] | None = None,
        suspend_states: dict[int, ProcessSuspendState] | None = None,
        limitations: Sequence[str] = (),
        omitted_pids: int = 0,
        fallback_used: str = "",
    ) -> None:
        self.platform_name = platform_name
        self.sockets = tuple(sockets)
        self.processes: dict[int, RawProcessInfo] = dict(processes or {})
        self.codesigns: dict[str, RawCodeSignResult] = dict(codesigns or {})
        self.proxy_config = proxy_config or RawProxyConfig()
        self.dns_config = dns_config or RawDnsConfig()
        self.btm_items = tuple(btm_items)
        self.watch_events = tuple(watch_events)
        self.file_checks: dict[str, FileSecurityCheck] = dict(file_checks or {})
        self.suspend_states: dict[int, ProcessSuspendState] = dict(suspend_states or {})
        self.limitations = tuple(limitations)
        self.omitted_pids = omitted_pids
        self.fallback_used = fallback_used
        self.suspended_pids: list[int] = []
        self.resumed_pids: list[int] = []

    def collect_sockets_and_processes(self) -> HostCollectionResult:
        unknown_procs = sum(1 for p in self.processes.values() if p.check_state == CheckState.UNKNOWN)
        omitted = max(self.omitted_pids, unknown_procs)
        lims = list(self.limitations)
        for p in self.processes.values():
            if p.limitation_code and p.limitation_code not in lims:
                lims.append(p.limitation_code)
        state = CheckState.UNKNOWN if (omitted > 0 or lims) else CheckState.NOT_OBSERVED
        return HostCollectionResult(
            sockets=self.sockets,
            processes=dict(self.processes),
            check_state=state,
            limitations=tuple(sorted(set(lims))),
            omitted_pids=omitted,
            fallback_used=self.fallback_used,
        )

    def get_process_info(self, pid: int) -> RawProcessInfo:
        if pid in self.processes:
            return self.processes[pid]
        return RawProcessInfo(pid=pid, check_state=CheckState.UNKNOWN, limitation_code="PROCESS_NOT_FOUND")

    def verify_codesign(self, exe_path: str) -> RawCodeSignResult:
        if exe_path:
            ensure_not_private_path(exe_path)
        return self.codesigns.get(
            exe_path,
            RawCodeSignResult(signed=False, valid_signature=False, platform=self.platform_name),
        )

    def get_proxy_config(self) -> RawProxyConfig:
        return self.proxy_config

    def get_dns_config(self) -> RawDnsConfig:
        return self.dns_config

    def get_btm_items(self) -> tuple[RawBtmItem, ...]:
        return self.btm_items

    def check_file_security(self, path: Path | str) -> FileSecurityCheck:
        resolved = ensure_not_private_path(path)
        if str(path) in self.file_checks:
            return self.file_checks[str(path)]
        if str(resolved) in self.file_checks:
            return self.file_checks[str(resolved)]
        return FileSecurityCheck(
            path=str(resolved),
            exists=True,
            is_symlink_or_reparse=False,
            reparse_point=False,
            mode=0o600,
            owner_uid=0,
            acl_strict=True,
            check_state=CheckState.NOT_OBSERVED,
        )

    def enforce_private_acl(self, path: Path | str) -> FileSecurityCheck:
        chk = self.check_file_security(path)
        if chk.is_symlink_or_reparse:
            raise PermissionError("reparse_point_or_symlink_forbidden")
        return chk

    def suspend_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        info = self.get_process_info(pid)
        if info.is_os_protected:
            return False, "CONTAINMENT_REFUSED_PROTECTED_TARGET"
        if info.check_state == CheckState.UNKNOWN:
            return False, info.limitation_code or "ATTRIBUTION_DENIED_BY_OS_POLICY"
        if expected_start_ns is not None and info.proc_start_ns != expected_start_ns:
            return False, "PID_REUSE_MISMATCH"
        self.suspended_pids.append(pid)
        return True, "SUSPENDED"

    def resume_process(self, pid: int, *, expected_start_ns: int | None = None) -> tuple[bool, str]:
        if expected_start_ns is not None:
            info = self.get_process_info(pid)
            if info.proc_start_ns != expected_start_ns:
                return False, "PID_REUSE_MISMATCH"
        self.resumed_pids.append(pid)
        return True, "RESUMED"

    def query_process_suspend_state(self, pid: int) -> ProcessSuspendState:
        if pid in self.suspend_states:
            return self.suspend_states[pid]
        return ProcessSuspendState(
            pid=pid,
            exists=(pid in self.processes),
            is_suspended=(pid in self.suspended_pids and pid not in self.resumed_pids),
            wait_reason=(WAIT_REASON_SUSPENDED if self.platform_name == "windows" and pid in self.suspended_pids else None),
            state_code=("SUSPENDED" if pid in self.suspended_pids else "RUNNING"),
            check_state=CheckState.NOT_OBSERVED,
        )

    def watch_paths(
        self, paths: Sequence[Path | str], *, timeout_s: float = 0.0
    ) -> tuple[tuple[RawWatchEvent, ...], CheckState, tuple[str, ...]]:
        for p in paths:
            ensure_not_private_path(p)
        return self.watch_events, CheckState.NOT_OBSERVED, ()

    def close(self) -> None:
        return None

    def __enter__(self) -> FakeHostOSBackend:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def get_host_os_backend(platform_name: str | None = None) -> HostOSBackend:
    """Factory returning the appropriate `HostOSBackend` for Linux, macOS, or Windows."""
    plat = (platform_name or sys.platform).lower()
    if plat.startswith("darwin") or plat == "macos":
        return MacOSHostBackend()
    if plat.startswith("win"):
        return WindowsHostBackend()
    return LinuxHostBackend()
