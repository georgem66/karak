"""Lawful Perimeter-Only Active Defense (Phase V5-5).

Zero hack-back, zero external scanning, zero `netsh portproxy`, strict shell-free subprocess execution.
Implements:
- `DynamicSafeList` & live safe-list resolution protecting loopback (`127.0.0.0/8`, `::1`),
  default gateways, DNS resolvers, active SSH peers, link-local, multicast/DHCP, CDN/WAF
  edges, `IMMUTABLE_SAFE_IPS`/`CIDRS`, and protected OS/Karak PIDs.
- Bounded TCP-only `TarpitListener` (`max_concurrent=128`, `bytes_out <= 512`, idle timeout)
  dropping connection #129+ immediately without starving legitimate sockets.
- Cross-OS perimeter block & decoy redirect generators/executors:
  * Linux: `nftables` (`inet karak_guard` `drop` + `redirect`/`dnat`)
  * macOS: `pf` (`com.apple/karak` `block drop quick` + `rdr pass`)
  * Windows: `BLOCK_ONLY` (`New-NetFirewallRule` / `netsh advfirewall` WFP `KarakGuard`),
    degrading conditional per-source-IP redirection honestly to `CheckState.UNKNOWN`
    (NEVER `netsh portproxy`).
"""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from karak import hardening, intel_hub, network_guard, surface
from karak.evidence import CheckState

DEFAULT_TARPIT_MAX_CONCURRENT = 128
MAX_TARPIT_CONCURRENT_CAP = 128
MAX_TARPIT_BYTES_OUT = 512
DEFAULT_TARPIT_IDLE_TIMEOUT_S = 10.0

WINDOWS_RDR_UNSUPPORTED_CODE = "WINDOWS_CONDITIONAL_RDR_UNSUPPORTED_BLOCK_ONLY"

PROTECTED_OS_PROCESS_NAMES: frozenset[str] = frozenset({
    "init",
    "systemd",
    "launchd",
    "kernel_task",
    "windowserver",
    "sshd",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
    "system",
    "svchost.exe",
    "karak",
})

_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_TEREDO_NET = ipaddress.ip_network("2001::/32")
_ALWAYS_SAFE_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    _NAT64_LOCAL_NET,
    ipaddress.ip_network("2002::/16"),
    _TEREDO_NET,
    *intel_hub.IMMUTABLE_SAFE_CIDRS,
)

_SAFE_RULE_ID_RE = re.compile(r"[^a-zA-Z0-9._-]")
_NFT_HANDLE_RE = re.compile(r"\bhandle\s+(\d+)\b")
_PF_RDR_ANCHOR_PATH = "/etc/pf.anchors/com.apple.karak.rdr"
_PF_RDR_LOCK = threading.Lock()
_ACTIVE_PF_REDIRECTS: dict[str, str] = {}


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


type CommandRunner = Callable[[Sequence[str]], CommandResult]


def default_command_runner(argv: Sequence[str], *, stdin_text: str | None = None) -> CommandResult:
    """Bounded subprocess execution with shell=False."""
    if not argv:
        raise ValueError("empty_command_argv")
    try:
        proc = subprocess.run(
            list(argv),
            input=stdin_text,
            shell=False,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
    except (OSError, subprocess.SubprocessError) as exc:
        return CommandResult(returncode=127, stdout="", stderr=str(exc))


def _atomic_write_text(path: str, content: str, *, mode: int = 0o600) -> Path:
    raw = Path(path)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink() or raw.parent.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    dest = raw.resolve(strict=False)
    if surface.is_private_path(dest):
        raise PermissionError("private_path_forbidden")
    if dest.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".karak_ad_{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    data = content.encode("utf-8")
    fd = os.open(str(tmp), flags, mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short_write")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp, dest)
    return dest


# ---------------------------------------------------------------------------
# Dynamic Live Safe-List Resolution (IPs + Protected OS/Karak PIDs)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class DynamicSafeList:
    loopback: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    gateways: tuple[str, ...] = ()
    dns_servers: tuple[str, ...] = ()
    active_ssh_peers: tuple[str, ...] = ()
    cdn_waf_cidrs: tuple[str, ...] = ()
    extra_allow_cidrs: tuple[str, ...] = ()
    protected_pids: frozenset[int] = frozenset({0, 1})
    protected_process_names: frozenset[str] = PROTECTED_OS_PROCESS_NAMES


def _unwrap_ip_all(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped, IPv4-compatible, NAT64 (64:ff9b::/96 & 64:ff9b:1::/48), 6to4, and Teredo."""
    unwrapped = network_guard._unwrap_ip(ip_obj)
    if isinstance(unwrapped, ipaddress.IPv6Address):
        if unwrapped in _NAT64_LOCAL_NET:
            return ipaddress.IPv4Address(int(unwrapped) & 0xFFFFFFFF)
        if unwrapped in _TEREDO_NET and unwrapped.teredo is not None:
            return unwrapped.teredo[1]
    return unwrapped


def _parse_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if type(raw) is not str or not raw.strip():
        return None
    clean = raw.strip().strip("[]").split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return None
    return _unwrap_ip_all(ip_obj)


def _parse_net(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if type(raw) is not str or not raw.strip():
        return None
    try:
        return ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        return None


def resolve_dynamic_safelist(
    *,
    gateways: Sequence[str] = (),
    dns_servers: Sequence[str] = (),
    active_ssh_peers: Sequence[str] = (),
    cdn_waf_cidrs: Sequence[str] = (),
    extra_allow_cidrs: Sequence[str] = (),
    protected_pids: Sequence[int] = (),
    include_self_pids: bool = True,
) -> DynamicSafeList:
    """Resolve a live safe-list snapshot protecting core network & OS/Karak infrastructure."""
    clean_gw = tuple(dict.fromkeys(str(ip) for raw in gateways if (ip := _parse_ip(raw)) is not None))
    clean_dns = tuple(dict.fromkeys(str(ip) for raw in dns_servers if (ip := _parse_ip(raw)) is not None))
    clean_peers = tuple(dict.fromkeys(str(ip) for raw in active_ssh_peers if (ip := _parse_ip(raw)) is not None))
    clean_cdn = tuple(dict.fromkeys(str(net) for raw in cdn_waf_cidrs if (net := _parse_net(raw)) is not None))
    clean_extra = tuple(dict.fromkeys(str(net) for raw in extra_allow_cidrs if (net := _parse_net(raw)) is not None))

    pids: set[int] = {0, 1}
    if include_self_pids:
        pids.add(os.getpid())
        ppid = os.getppid()
        if ppid > 0:
            pids.add(ppid)
    for pid in protected_pids:
        if isinstance(pid, int) and not isinstance(pid, bool) and pid >= 0:
            pids.add(pid)

    return DynamicSafeList(
        loopback=("127.0.0.0/8", "::1/128"),
        gateways=clean_gw,
        dns_servers=clean_dns,
        active_ssh_peers=clean_peers,
        cdn_waf_cidrs=clean_cdn,
        extra_allow_cidrs=clean_extra,
        protected_pids=frozenset(pids),
        protected_process_names=PROTECTED_OS_PROCESS_NAMES,
    )


def is_ip_safelisted(ip_str: str, safelist: DynamicSafeList | None = None) -> tuple[bool, str]:
    """Return `(True, reason)` if `ip_str` MUST NEVER be blocked or redirected."""
    if type(ip_str) is not str or not ip_str.strip():
        return True, "invalid_ip_fail_closed"
    clean = ip_str.strip().strip("[]").split("%", 1)[0]
    try:
        raw_obj = ipaddress.ip_address(clean)
    except ValueError:
        return True, "invalid_ip_fail_closed"

    # Reject raw IPv6 transition prefixes (IPv4-mapped, NAT64, 6to4, Teredo) AND check unwrapped target.
    ip_obj = _unwrap_ip_all(raw_obj)
    sl = safelist or resolve_dynamic_safelist()

    for candidate in (raw_obj, ip_obj):
        compressed = candidate.compressed
        if candidate.is_loopback:
            return True, "safelist_loopback"
        if candidate.is_link_local:
            return True, "safelist_link_local"
        if candidate.is_multicast:
            return True, "safelist_multicast"
        if candidate.is_unspecified or candidate.is_private or not candidate.is_global:
            return True, "safelist_non_global"
        if compressed in intel_hub.IMMUTABLE_SAFE_IPS:
            return True, "safelist_immutable_infra"
        for net in _ALWAYS_SAFE_NETS:
            if candidate.version == net.version and candidate in net:
                return True, f"safelist_reserved_cidr:{net}"
        if compressed in sl.gateways:
            return True, "safelist_default_gateway"
        if compressed in sl.dns_servers:
            return True, "safelist_dns_resolver"
        if compressed in sl.active_ssh_peers:
            return True, "safelist_active_ssh_peer"
        for raw_cidr in sl.cdn_waf_cidrs:
            net = _parse_net(raw_cidr)
            if net is not None and candidate.version == net.version and candidate in net:
                return True, f"safelist_cdn_waf:{net}"
        for raw_cidr in sl.extra_allow_cidrs:
            net = _parse_net(raw_cidr)
            if net is not None and candidate.version == net.version and candidate in net:
                return True, f"safelist_extra_allow:{net}"

    return False, ""


def is_pid_protected(
    pid: int,
    *,
    exe_path: str = "",
    comm: str = "",
    is_os_protected: bool = False,
    safelist: DynamicSafeList | None = None,
) -> tuple[bool, str]:
    """Return `(True, reason)` if a PID belongs to Karak or a protected OS process."""
    if type(pid) is not int or isinstance(pid, bool) or pid <= 1:
        return True, "protected_system_pid"
    sl = safelist or resolve_dynamic_safelist()
    if pid in sl.protected_pids:
        return True, "protected_pid_in_safelist"
    if is_os_protected:
        return True, "protected_os_flag"
    base_exe = Path(exe_path).name.lower() if exe_path else ""
    base_comm = comm.strip().lower()
    if base_exe in sl.protected_process_names or base_comm in sl.protected_process_names:
        return True, f"protected_os_process:{base_exe or base_comm}"
    return False, ""


# ---------------------------------------------------------------------------
# Bounded TCP-Only TarpitListener (max_concurrent=128, bytes_out <= 512)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class TarpitStats:
    bind_host: str
    bind_port: int
    max_concurrent: int
    active_connections: int
    total_accepted: int
    dropped_overflow: int
    total_bytes_out: int
    running: bool


class TarpitListener:
    """Strictly TCP-only perimeter tarpit listener with hard concurrency & egress bounds.

    Enforces `max_concurrent <= 128` (default 128) and `max_bytes_out <= 512`:
    connection #129+ is dropped immediately on accept without spawning a worker thread
    and without starving legitimate host sockets.
    """

    def __init__(
        self,
        *,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        max_concurrent: int = DEFAULT_TARPIT_MAX_CONCURRENT,
        idle_timeout_seconds: float = DEFAULT_TARPIT_IDLE_TIMEOUT_S,
        max_bytes_out: int = MAX_TARPIT_BYTES_OUT,
        drip_interval_seconds: float = 0.25,
        banner_chunk: bytes = b"X-Karak-Wait: 1\r\n",
    ) -> None:
        if type(max_concurrent) is not int or not (1 <= max_concurrent <= MAX_TARPIT_CONCURRENT_CAP):
            raise ValueError(f"invalid_tarpit_max_concurrent:{max_concurrent}")
        if type(max_bytes_out) is not int or not (0 <= max_bytes_out <= MAX_TARPIT_BYTES_OUT):
            raise ValueError(f"invalid_tarpit_max_bytes_out:{max_bytes_out}")
        if idle_timeout_seconds <= 0.0 or idle_timeout_seconds > 300.0:
            raise ValueError("invalid_tarpit_idle_timeout")
        if drip_interval_seconds <= 0.0 or drip_interval_seconds > 30.0:
            raise ValueError("invalid_tarpit_drip_interval")
        if not banner_chunk:
            raise ValueError("empty_banner_chunk")

        self.bind_host = bind_host
        self.requested_port = int(bind_port)
        self.max_concurrent = max_concurrent
        self.idle_timeout_seconds = float(idle_timeout_seconds)
        self.max_bytes_out = max_bytes_out
        self.drip_interval_seconds = float(drip_interval_seconds)
        self.banner_chunk = banner_chunk

        self._slots = threading.BoundedSemaphore(max_concurrent)
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._worker_threads: set[threading.Thread] = set()
        self._bound_port: int = 0
        self._active_connections: int = 0
        self._total_accepted: int = 0
        self._dropped_overflow: int = 0
        self._total_bytes_out: int = 0

    @property
    def port(self) -> int:
        return self._bound_port

    def stats(self) -> TarpitStats:
        with self._lock:
            return TarpitStats(
                bind_host=self.bind_host,
                bind_port=self._bound_port,
                max_concurrent=self.max_concurrent,
                active_connections=self._active_connections,
                total_accepted=self._total_accepted,
                dropped_overflow=self._dropped_overflow,
                total_bytes_out=self._total_bytes_out,
                running=self._sock is not None and not self._stop_event.is_set(),
            )

    def start(self) -> int:
        """Bind TCP socket and start accept loop, returning the bound TCP port."""
        with self._lock:
            if self._sock is not None:
                return self._bound_port
            self._stop_event.clear()
            family = socket.AF_INET6 if ":" in self.bind_host else socket.AF_INET
            srv = socket.socket(family, socket.SOCK_STREAM)
            try:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.bind_host, self.requested_port))
                srv.listen(min(256, self.max_concurrent * 2))
                srv.settimeout(0.1)
            except Exception:
                try:
                    srv.close()
                except OSError:
                    pass
                raise
            self._sock = srv
            self._bound_port = int(srv.getsockname()[1])
            t = threading.Thread(target=self._accept_loop, name="karak-tarpit-accept", daemon=True)
            self._accept_thread = t
            t.start()
            return self._bound_port

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            srv = self._sock
            self._sock = None
            t = self._accept_thread
            self._accept_thread = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        with self._lock:
            workers = list(self._worker_threads)
        for wt in workers:
            if wt.is_alive():
                wt.join(timeout=1.0)

    def __enter__(self) -> TarpitListener:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            srv = self._sock
            if srv is None:
                break
            try:
                conn, _addr = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            if not self._slots.acquire(blocking=False):
                with self._lock:
                    self._dropped_overflow += 1
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            worker = threading.Thread(
                target=self._handle_connection,
                args=(conn,),
                name="karak-tarpit-conn",
                daemon=True,
            )
            with self._lock:
                self._active_connections += 1
                self._total_accepted += 1
                self._worker_threads.add(worker)
            try:
                worker.start()
            except RuntimeError:
                with self._lock:
                    self._active_connections = max(0, self._active_connections - 1)
                    self._worker_threads.discard(worker)
                self._slots.release()
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle_connection(self, conn: socket.socket) -> None:
        bytes_sent = 0
        deadline = time.monotonic() + self.idle_timeout_seconds
        try:
            conn.settimeout(min(0.2, self.drip_interval_seconds))
            while not self._stop_event.is_set() and time.monotonic() < deadline:
                if bytes_sent < self.max_bytes_out:
                    remaining = self.max_bytes_out - bytes_sent
                    piece = self.banner_chunk[:remaining]
                    if piece:
                        try:
                            sent = conn.send(piece)
                            if sent <= 0:
                                break
                            bytes_sent += sent
                            with self._lock:
                                self._total_bytes_out += sent
                        except TimeoutError:
                            pass
                        except OSError:
                            break
                # Wait briefly or until stopped
                wait_s = min(self.drip_interval_seconds, max(0.01, deadline - time.monotonic()))
                if self._stop_event.wait(timeout=wait_s):
                    break
        finally:
            try:
                conn.close()
            except OSError:
                pass
            cur = threading.current_thread()
            with self._lock:
                self._active_connections = max(0, self._active_connections - 1)
                self._worker_threads.discard(cur)
            self._slots.release()


# ---------------------------------------------------------------------------
# Cross-OS Perimeter Block & Decoy Redirect Plans/Executors (Zero Hack-Back!)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PerimeterDefenseAction:
    platform: str
    engine: str  # nftables | pf | windows_wfp
    action_kind: str  # block | redirect
    mode: str  # ENFORCE | BLOCK_ONLY | REFUSED_SAFELIST
    target_ip: str
    ttl_seconds: int
    apply_commands: tuple[tuple[str, ...], ...]
    rollback_commands: tuple[tuple[str, ...], ...]
    rule_text: str
    check_state: CheckState
    limitation_code: str = ""
    decoy_port: int | None = None
    target_port: int | None = None
    rule_comment: str = ""
    anchor_file_path: str = ""


def _safe_rule_tag(ip_str: str) -> str:
    return _SAFE_RULE_ID_RE.sub("_", ip_str)[:48]


def build_perimeter_block_action(
    target_ip: str,
    *,
    platform_name: str | None = None,
    ttl_seconds: int = 3600,
    safelist: DynamicSafeList | None = None,
) -> PerimeterDefenseAction:
    """Build a reversible perimeter-only block plan respecting `DynamicSafeList`."""
    plat = hardening.normalize_platform(platform_name)
    ttl = max(60, min(3600, int(ttl_seconds)))

    safe, reason = is_ip_safelisted(target_ip, safelist)
    if safe:
        return PerimeterDefenseAction(
            platform=plat,
            engine="nftables" if plat == "linux" else ("pf" if plat == "macos" else "windows_wfp"),
            action_kind="block",
            mode="REFUSED_SAFELIST",
            target_ip=target_ip,
            ttl_seconds=ttl,
            apply_commands=(),
            rollback_commands=(),
            rule_text="",
            check_state=CheckState.NOT_OBSERVED,
            limitation_code=f"SAFELIST_PROTECTED:{reason}",
        )

    ip_obj = _parse_ip(target_ip)
    assert ip_obj is not None
    ip_norm = ip_obj.compressed
    tag = _safe_rule_tag(ip_norm)

    if plat == "linux":
        set_name = "blocked_v4" if ip_obj.version == 4 else "blocked_v6"
        proto = "ip" if ip_obj.version == 4 else "ip6"
        return PerimeterDefenseAction(
            platform="linux",
            engine="nftables",
            action_kind="block",
            mode="ENFORCE",
            target_ip=ip_norm,
            ttl_seconds=ttl,
            apply_commands=(
                ("nft", "add", "element", "inet", "karak_guard", set_name, "{", ip_norm, "timeout", f"{ttl}s", "}"),
            ),
            rollback_commands=(
                ("nft", "delete", "element", "inet", "karak_guard", set_name, "{", ip_norm, "}"),
            ),
            rule_text=f"{proto} saddr {ip_norm} drop # ttl={ttl}s\n",
            check_state=CheckState.NOT_OBSERVED,
        )

    if plat == "macos":
        return PerimeterDefenseAction(
            platform="macos",
            engine="pf",
            action_kind="block",
            mode="ENFORCE",
            target_ip=ip_norm,
            ttl_seconds=ttl,
            apply_commands=(
                ("pfctl", "-a", "com.apple/karak", "-t", "karak_blocked", "-T", "add", ip_norm),
            ),
            rollback_commands=(
                ("pfctl", "-a", "com.apple/karak", "-t", "karak_blocked", "-T", "delete", ip_norm),
            ),
            rule_text=f"block drop quick from {ip_norm} to any # ttl={ttl}s\n",
            check_state=CheckState.NOT_OBSERVED,
        )

    rule_name = f"KarakGuard-Block-{tag}"
    return PerimeterDefenseAction(
        platform="windows",
        engine="windows_wfp",
        action_kind="block",
        mode="BLOCK_ONLY",
        target_ip=ip_norm,
        ttl_seconds=ttl,
        apply_commands=(
            (
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"New-NetFirewallRule -DisplayName '{rule_name}' -Group 'KarakGuard' "
                f"-Direction Inbound -Action Block -RemoteAddress {ip_norm}",
            ),
        ),
        rollback_commands=(
            (
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"Remove-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue",
            ),
        ),
        rule_text=f"BLOCK_ONLY WFP rule {rule_name} RemoteAddress={ip_norm} ttl={ttl}s\n",
        check_state=CheckState.NOT_OBSERVED,
    )


def build_perimeter_redirect_action(
    target_ip: str,
    *,
    target_port: int,
    decoy_port: int,
    platform_name: str | None = None,
    ttl_seconds: int = 3600,
    safelist: DynamicSafeList | None = None,
    anchor_file_path: str = _PF_RDR_ANCHOR_PATH,
) -> PerimeterDefenseAction:
    """Build a perimeter decoy/tarpit redirect plan (Linux `nftables` redirect/dnat,
    macOS `pf` `rdr pass`, Windows `BLOCK_ONLY` + `CheckState.UNKNOWN` — NEVER `netsh portproxy`).
    """
    plat = hardening.normalize_platform(platform_name)
    t_port = int(target_port)
    d_port = int(decoy_port)
    if not (1 <= t_port <= 65535) or not (1 <= d_port <= 65535):
        raise ValueError("invalid_redirect_port")
    ttl = max(60, min(3600, int(ttl_seconds)))

    safe, reason = is_ip_safelisted(target_ip, safelist)
    if safe:
        return PerimeterDefenseAction(
            platform=plat,
            engine="nftables" if plat == "linux" else ("pf" if plat == "macos" else "windows_wfp"),
            action_kind="redirect",
            mode="REFUSED_SAFELIST",
            target_ip=target_ip,
            ttl_seconds=ttl,
            apply_commands=(),
            rollback_commands=(),
            rule_text="",
            check_state=CheckState.NOT_OBSERVED,
            limitation_code=f"SAFELIST_PROTECTED:{reason}",
            decoy_port=d_port,
            target_port=t_port,
        )

    ip_obj = _parse_ip(target_ip)
    assert ip_obj is not None
    ip_norm = ip_obj.compressed
    tag = _safe_rule_tag(ip_norm)
    comment = f"karak_rdr_{tag}_{t_port}_{d_port}"

    if plat == "linux":
        proto = "ip" if ip_obj.version == 4 else "ip6"
        return PerimeterDefenseAction(
            platform="linux",
            engine="nftables",
            action_kind="redirect",
            mode="ENFORCE",
            target_ip=ip_norm,
            ttl_seconds=ttl,
            apply_commands=(
                (
                    "nft",
                    "--echo",
                    "--handle",
                    "add",
                    "rule",
                    "inet",
                    "karak_guard",
                    "prerouting",
                    proto,
                    "saddr",
                    ip_norm,
                    "tcp",
                    "dport",
                    str(t_port),
                    "redirect",
                    "to",
                    f":{d_port}",
                    "comment",
                    f'"{comment}"',
                ),
            ),
            # Per-lease deletion resolved by nft rule handle at rollback (never global chain flush!).
            rollback_commands=(
                ("nft", "-a", "list", "chain", "inet", "karak_guard", "prerouting"),
            ),
            rule_text=f'{proto} saddr {ip_norm} tcp dport {t_port} redirect to :{d_port} comment "{comment}"\n',
            check_state=CheckState.NOT_OBSERVED,
            decoy_port=d_port,
            target_port=t_port,
            rule_comment=comment,
        )

    if plat == "macos":
        fam = "inet" if ip_obj.version == 4 else "inet6"
        loop = "127.0.0.1" if ip_obj.version == 4 else "::1"
        rule = f"rdr pass {fam} proto tcp from {ip_norm} to any port {t_port} -> {loop} port {d_port} # {comment}\n"
        eff_anchor = anchor_file_path or _PF_RDR_ANCHOR_PATH
        return PerimeterDefenseAction(
            platform="macos",
            engine="pf",
            action_kind="redirect",
            mode="ENFORCE",
            target_ip=ip_norm,
            ttl_seconds=ttl,
            apply_commands=(
                ("pfctl", "-a", "com.apple/karak", "-f", eff_anchor),
            ),
            # Rollback regenerates the anchor file with remaining active redirects (never global -F nat!).
            rollback_commands=(
                ("pfctl", "-a", "com.apple/karak", "-f", eff_anchor),
            ),
            rule_text=rule,
            check_state=CheckState.NOT_OBSERVED,
            decoy_port=d_port,
            target_port=t_port,
            rule_comment=comment,
            anchor_file_path=eff_anchor,
        )

    # Windows: NEVER use `netsh portproxy`! Degrade honestly to BLOCK_ONLY + CheckState.UNKNOWN.
    block_fallback = build_perimeter_block_action(
        ip_norm,
        platform_name="windows",
        ttl_seconds=ttl,
        safelist=safelist,
    )
    return PerimeterDefenseAction(
        platform="windows",
        engine="windows_wfp",
        action_kind="redirect",
        mode="BLOCK_ONLY",
        target_ip=ip_norm,
        ttl_seconds=ttl,
        apply_commands=block_fallback.apply_commands,
        rollback_commands=block_fallback.rollback_commands,
        rule_text=block_fallback.rule_text,
        check_state=CheckState.UNKNOWN,
        limitation_code=WINDOWS_RDR_UNSUPPORTED_CODE,
        decoy_port=d_port,
        target_port=t_port,
    )


def _extract_nft_handles_for_comment(nft_output: str, comment: str) -> list[str]:
    handles: list[str] = []
    if not comment:
        return handles
    for line in nft_output.splitlines():
        if comment in line:
            m = _NFT_HANDLE_RE.search(line)
            if m:
                handles.append(m.group(1))
    return handles


def apply_perimeter_action(
    action: PerimeterDefenseAction,
    *,
    runner: CommandRunner | None = None,
    file_writer: Callable[[str, str], Any] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Execute a pre-built perimeter defense action with bounded `shell=False` commands.

    For macOS `pf` redirects, atomically writes the active redirect anchor file BEFORE invoking `pfctl -f`.
    """
    if action.mode == "REFUSED_SAFELIST":
        return False, (action.limitation_code or "SAFELIST_PROTECTED",)
    cmd_runner = runner or default_command_runner
    writer = file_writer or _atomic_write_text

    if action.platform == "macos" and action.action_kind == "redirect" and action.anchor_file_path:
        with _PF_RDR_LOCK:
            key = action.rule_comment or f"{action.target_ip}:{action.target_port}"
            _ACTIVE_PF_REDIRECTS[key] = action.rule_text
            combined = "".join(_ACTIVE_PF_REDIRECTS.values())
        try:
            writer(action.anchor_file_path, combined)
        except OSError as exc:
            return False, (f"pf_anchor_write_failed:{exc}",)

    errors: list[str] = []
    for cmd in action.apply_commands:
        res = cmd_runner(cmd)
        if res.returncode != 0:
            errors.append(res.stderr.strip() or f"cmd_failed_rc:{res.returncode}")
            break
    return not errors, tuple(errors)


def rollback_perimeter_action(
    action: PerimeterDefenseAction,
    *,
    runner: CommandRunner | None = None,
    file_writer: Callable[[str, str], Any] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Execute per-lease rollback for a perimeter defense action without wiping unrelated rules."""
    cmd_runner = runner or default_command_runner
    writer = file_writer or _atomic_write_text
    errors: list[str] = []

    if action.platform == "linux" and action.action_kind == "redirect" and action.rule_comment:
        listing = cmd_runner(("nft", "-a", "list", "chain", "inet", "karak_guard", "prerouting"))
        if listing.returncode != 0:
            errors.append(listing.stderr.strip() or f"nft_list_failed_rc:{listing.returncode}")
            return False, tuple(errors)
        handles = _extract_nft_handles_for_comment(listing.stdout, action.rule_comment)
        for handle in handles:
            res = cmd_runner(("nft", "delete", "rule", "inet", "karak_guard", "prerouting", "handle", handle))
            if res.returncode != 0:
                errors.append(res.stderr.strip() or f"nft_delete_handle_rc:{res.returncode}")
        return not errors, tuple(errors)

    if action.platform == "macos" and action.action_kind == "redirect" and action.anchor_file_path:
        with _PF_RDR_LOCK:
            key = action.rule_comment or f"{action.target_ip}:{action.target_port}"
            _ACTIVE_PF_REDIRECTS.pop(key, None)
            remaining = "".join(_ACTIVE_PF_REDIRECTS.values())
        try:
            writer(action.anchor_file_path, remaining or "# No active Karak redirects\n")
        except OSError as exc:
            return False, (f"pf_anchor_write_failed:{exc}",)
        res = cmd_runner(("pfctl", "-a", "com.apple/karak", "-f", action.anchor_file_path))
        if res.returncode != 0:
            errors.append(res.stderr.strip() or f"pf_anchor_reload_rc:{res.returncode}")
        return not errors, tuple(errors)

    for cmd in action.rollback_commands:
        res = cmd_runner(cmd)
        if res.returncode != 0:
            errors.append(res.stderr.strip() or f"rollback_cmd_failed_rc:{res.returncode}")
    return not errors, tuple(errors)
