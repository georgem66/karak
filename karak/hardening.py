"""Cross-OS Server & Workstation Hardening Engine (`karak harden` & `--server`).

Supports Linux, macOS, and Windows with injectable OS runners for 100% offline CI testing:
- Deterministic CIS Level 1 / Level 2 posture audit (0..100 score; PASS|FAIL|WARN|UNKNOWN).
- Default-deny firewall generators (`nftables` `inet karak_guard`, `pf` `com.apple/karak`,
  Windows WFP `New-NetFirewallRule`/`netsh advfirewall` `KarakGuard` `BLOCK_ONLY`) preserving
  dynamic safe-lists (loopback, gateways, DNS, active SSH peers, parsed SSH `Port`, and
  `--allow-ssh-from CIDR`).
- SSH anti-lockout invariant keeping `AuthorizedKeysFile` / `administrators_authorized_keys`
  enabled by default unless `--enforce-jit-only` + verified CA test lease + `sshd -t` +
  pre-change snapshot + confirm-or-rollback all succeed.
- macOS `/etc/ssh/sshd_config.d/05-karak.conf` precedence before `100-macos.conf`.
- Non-interactive safety: `--non-interactive` requires `--yes-skip-confirm-rollback` to apply,
  else runs `--dry-run`.
"""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from karak import jit_access, surface
from karak.evidence import CheckState

_VALID_PLATFORMS = frozenset({"linux", "macos", "windows"})
_VALID_PROFILES = frozenset({"server", "workstation"})
_PORT_DIRECTIVE_RE = re.compile(r"^\s*Port\s+(\d+)\s*$", re.IGNORECASE)
_KEYVAL_DIRECTIVE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]+)\s+(.+?)\s*$")
_CIDR_SAFE_RE = re.compile(r"^[0-9a-fA-F.:/]+$")

MACOS_SSHD_DROPIN_PATH = "/etc/ssh/sshd_config.d/05-karak.conf"
LINUX_SSHD_DROPIN_PATH = "/etc/ssh/sshd_config.d/05-karak.conf"
WINDOWS_SSHD_DROPIN_PATH = r"C:\ProgramData\ssh\sshd_config.d\05-karak.conf"


def normalize_platform(platform_name: str | None = None) -> str:
    raw = (platform_name or sys.platform).strip().lower()
    if raw in {"linux", "linux2"}:
        return "linux"
    if raw in {"darwin", "macos", "osx"}:
        return "macos"
    if raw in {"win32", "windows", "nt"}:
        return "windows"
    raise ValueError(f"unsupported_platform:{raw}")


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


type CommandRunner = Callable[[Sequence[str]], CommandResult]
type FileReader = Callable[[str], str | None]
type FileWriter = Callable[[str, str], None]
type ConfirmCallback = Callable[[int], bool]
type SelfCheckCallback = Callable[[SafeListSnapshot], tuple[bool, tuple[str, ...]]]


def default_command_runner(argv: Sequence[str]) -> CommandResult:
    """Bounded subprocess runner with shell=False (never invokes a shell)."""
    if not argv:
        raise ValueError("empty_command_argv")
    try:
        proc = subprocess.run(
            list(argv),
            shell=False,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
    except (OSError, subprocess.SubprocessError) as exc:
        return CommandResult(returncode=127, stdout="", stderr=str(exc))


def default_file_reader(path: str, *, max_bytes: int = 2 * 1024 * 1024) -> str | None:
    raw = Path(path)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink():
        return None
    try:
        resolved = raw.resolve(strict=True)
    except OSError:
        return None
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(str(resolved), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                return None
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def default_file_writer(path: str, content: str) -> None:
    raw = Path(path)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink() or raw.parent.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    for ancestor in raw.parents:
        if ancestor.is_symlink() and str(ancestor) not in {"/var", "/tmp", "/etc"}:
            raise PermissionError("symlink_parent_forbidden")
    dest = raw.resolve(strict=False)
    if surface.is_private_path(dest):
        raise PermissionError("private_path_forbidden")
    if dest.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".karak_harden_{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    payload = content.encode("utf-8")
    fd = os.open(str(tmp), flags, 0o600)
    try:
        view = memoryview(payload)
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


@dataclass(frozen=True)
class SafeListSnapshot:
    loopback: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    gateways: tuple[str, ...] = ()
    dns_servers: tuple[str, ...] = ()
    active_ssh_peers: tuple[str, ...] = ()
    ssh_ports: tuple[int, ...] = (22,)
    allow_ssh_from: tuple[str, ...] = ()


@dataclass(frozen=True)
class CisControlResult:
    control_id: str
    title: str
    cis_level: int
    status: str  # PASS | FAIL | WARN | UNKNOWN
    check_state: CheckState
    detail: str
    remediation: str
    mitre_d3fend: str = ""


@dataclass(frozen=True)
class CisPostureReport:
    platform: str
    cis_level: int
    profile: str
    score: float
    controls: tuple[CisControlResult, ...]
    counts: dict[str, int]
    check_state: CheckState


@dataclass(frozen=True)
class FirewallPlan:
    platform: str
    engine: str  # nftables | pf | windows_wfp
    mode: str  # ENFORCE | BLOCK_ONLY
    table_or_anchor: str
    rules_text: str
    commands: tuple[tuple[str, ...], ...]
    safe_list: SafeListSnapshot
    redirect_check_state: CheckState


@dataclass(frozen=True)
class HardeningConfig:
    platform: str = ""
    profile: str = "server"  # server | workstation
    cis_level: int = 1  # 1 | 2
    apply: bool = False
    non_interactive: bool = False
    yes_skip_confirm_rollback: bool = False
    enforce_jit_only: bool = False
    trusted_user_ca_keys: str = ""
    trusted_user_ca_pubkey_openssh: str = ""
    ca_test_cert_line: str = ""
    ca_test_principal: str = ""
    revoked_keys_path: str = ""
    principals_command: str = ""
    allow_ssh_from: tuple[str, ...] = ()
    confirm_timeout_seconds: int = 90
    gateways: tuple[str, ...] = ()
    dns_servers: tuple[str, ...] = ()
    active_ssh_peers: tuple[str, ...] = ()
    sshd_config_path: str = ""
    sshd_dropin_dir: str = ""
    firewall_config_path: str = ""


@dataclass(frozen=True)
class HardeningResult:
    platform: str
    profile: str
    cis_level: int
    dry_run: bool
    applied: bool
    rolled_back: bool
    reason_code: str
    cis_report: CisPostureReport
    firewall_plan: FirewallPlan
    ssh_config_path: str
    ssh_config_text: str
    authorized_keys_enabled: bool
    snapshot: dict[str, str | None] = field(default_factory=dict)
    errors: tuple[str, ...] = ()


# --- Validation & SSH Config Parsing ---
def _validate_ip(raw: str) -> str:
    return str(ipaddress.ip_address(raw.strip()))


def _validate_cidr(raw: str) -> str:
    val = raw.strip()
    if not val or not _CIDR_SAFE_RE.match(val):
        raise ValueError(f"invalid_cidr:{raw}")
    net = ipaddress.ip_network(val, strict=False)
    return str(net)


def parse_sshd_ports(
    sshd_config_text: str | None,
    dropins: Mapping[str, str] | None = None,
) -> tuple[int, ...]:
    """Parse configured SSH Port directives across sshd_config.d (lexical order) and main sshd_config.

    Respects OpenSSH lexical drop-in precedence (e.g. `05-karak.conf` before `100-macos.conf`).
    Returns `(22,)` when no Port directive is explicitly configured.
    """
    ports: list[int] = []
    sources: list[str] = []
    if dropins:
        for fname in sorted(dropins):
            text = dropins[fname]
            if text:
                sources.append(text)
    if sshd_config_text:
        sources.append(sshd_config_text)

    for text in sources:
        in_match = False
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.lower().startswith("match "):
                in_match = True
                continue
            if in_match:
                continue
            m = _PORT_DIRECTIVE_RE.match(line)
            if m:
                port = int(m.group(1))
                if 1 <= port <= 65535 and port not in ports:
                    ports.append(port)
    return tuple(ports) if ports else (22,)


def _effective_sshd_directives(
    sshd_config_text: str | None,
    dropins: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Evaluate OpenSSH first-match-wins effective directives across drop-ins + main sshd_config."""
    effective: dict[str, str] = {}
    sources: list[str] = []
    if dropins:
        for fname in sorted(dropins):
            if dropins[fname]:
                sources.append(dropins[fname])
    if sshd_config_text:
        sources.append(sshd_config_text)

    for text in sources:
        in_match = False
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.lower().startswith("match "):
                in_match = True
                continue
            if in_match:
                continue
            m = _KEYVAL_DIRECTIVE_RE.match(line)
            if m:
                key = m.group(1).lower()
                if key not in effective:
                    effective[key] = m.group(2).strip()
    return effective


def build_safe_list(
    *,
    gateways: Sequence[str] = (),
    dns_servers: Sequence[str] = (),
    active_ssh_peers: Sequence[str] = (),
    ssh_ports: Sequence[int] = (22,),
    allow_ssh_from: Sequence[str] = (),
) -> SafeListSnapshot:
    clean_gw = tuple(dict.fromkeys(_validate_ip(ip) for ip in gateways if ip.strip()))
    clean_dns = tuple(dict.fromkeys(_validate_ip(ip) for ip in dns_servers if ip.strip()))
    clean_peers = tuple(dict.fromkeys(_validate_ip(ip) for ip in active_ssh_peers if ip.strip()))
    clean_cidrs = tuple(dict.fromkeys(_validate_cidr(c) for c in allow_ssh_from if c.strip()))
    valid_ports: list[int] = []
    for p in ssh_ports:
        pi = int(p)
        if not (1 <= pi <= 65535):
            raise ValueError(f"invalid_ssh_port:{p}")
        if pi not in valid_ports:
            valid_ports.append(pi)
    if not valid_ports:
        valid_ports = [22]
    return SafeListSnapshot(
        loopback=("127.0.0.0/8", "::1/128"),
        gateways=clean_gw,
        dns_servers=clean_dns,
        active_ssh_peers=clean_peers,
        ssh_ports=tuple(valid_ports),
        allow_ssh_from=clean_cidrs,
    )


# --- Cross-OS Default-Deny Firewall Generators ---
def _split_v4_v6(items: Sequence[str], *, as_network: bool = False) -> tuple[list[str], list[str]]:
    v4: list[str] = []
    v6: list[str] = []
    for item in items:
        obj = ipaddress.ip_network(item, strict=False) if as_network else ipaddress.ip_address(item)
        if obj.version == 4:
            v4.append(str(obj))
        else:
            v6.append(str(obj))
    return v4, v6


def render_nftables_rules(
    safe_list: SafeListSnapshot,
    *,
    config_path: str = "/etc/nftables.d/karak_guard.nft",
) -> FirewallPlan:
    """Render Linux `nftables` default-deny table `inet karak_guard` aligned with `active_defense.py`.

    Includes `set blocked_v4`/`blocked_v6`, drop rules, and `chain prerouting` for per-IP decoy redirects
    while preserving loopback, gateways, DNS, active SSH peers, and configured SSH ports.
    """
    ports_set = ", ".join(str(p) for p in safe_list.ssh_ports)
    gw_v4, gw_v6 = _split_v4_v6(safe_list.gateways)
    dns_v4, dns_v6 = _split_v4_v6(safe_list.dns_servers)
    peer_v4, peer_v6 = _split_v4_v6(safe_list.active_ssh_peers)
    allow_v4, allow_v6 = _split_v4_v6(safe_list.allow_ssh_from, as_network=True)

    lines = [
        "# Managed by Karak Cross-OS Hardening Engine (Linux nftables)",
        "table inet karak_guard {",
        "  set blocked_v4 {",
        "    type ipv4_addr;",
        "    flags timeout;",
        "  }",
        "  set blocked_v6 {",
        "    type ipv6_addr;",
        "    flags timeout;",
        "  }",
        "  chain prerouting {",
        "    type nat hook prerouting priority dstnat; policy accept;",
        "  }",
        "  chain input {",
        "    type filter hook input priority 0; policy drop;",
        '    iif "lo" accept',
        "    ct state established,related accept",
        "    ip saddr @blocked_v4 drop",
        "    ip6 saddr @blocked_v6 drop",
        "    ip protocol icmp icmp type { echo-reply, destination-unreachable, time-exceeded } accept",
        "    ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, destination-unreachable } accept",
    ]
    if gw_v4:
        lines.append(f"    ip saddr {{ {', '.join(gw_v4)} }} accept # gateway safe-list")
    if gw_v6:
        lines.append(f"    ip6 saddr {{ {', '.join(gw_v6)} }} accept # gateway safe-list")
    if dns_v4:
        lines.append(f"    ip saddr {{ {', '.join(dns_v4)} }} udp sport 53 accept # dns safe-list")
        lines.append(f"    ip saddr {{ {', '.join(dns_v4)} }} tcp sport 53 accept # dns safe-list")
    if dns_v6:
        lines.append(f"    ip6 saddr {{ {', '.join(dns_v6)} }} udp sport 53 accept # dns safe-list")
        lines.append(f"    ip6 saddr {{ {', '.join(dns_v6)} }} tcp sport 53 accept # dns safe-list")

    # Always preserve active SSH peers on configured SSH ports.
    if peer_v4:
        lines.append(f"    ip saddr {{ {', '.join(peer_v4)} }} tcp dport {{ {ports_set} }} accept # active ssh peers")
    if peer_v6:
        lines.append(f"    ip6 saddr {{ {', '.join(peer_v6)} }} tcp dport {{ {ports_set} }} accept # active ssh peers")

    # Preserve configured SSH port(s) even with 0 active sessions (headless anti-lockout).
    if allow_v4 or allow_v6:
        if allow_v4:
            lines.append(f"    ip saddr {{ {', '.join(allow_v4)} }} tcp dport {{ {ports_set} }} accept # allow-ssh-from")
        if allow_v6:
            lines.append(f"    ip6 saddr {{ {', '.join(allow_v6)} }} tcp dport {{ {ports_set} }} accept # allow-ssh-from")
    else:
        lines.append(f"    tcp dport {{ {ports_set} }} ct state new accept # configured ssh anti-lockout")

    lines.extend(
        [
            "  }",
            "  chain forward {",
            "    type filter hook forward priority 0; policy drop;",
            "  }",
            "  chain output {",
            "    type filter hook output priority 0; policy accept;",
            "  }",
            "}",
            "",
        ]
    )
    rules_text = "\n".join(lines)
    eff_path = config_path or "/etc/nftables.d/karak_guard.nft"
    return FirewallPlan(
        platform="linux",
        engine="nftables",
        mode="ENFORCE",
        table_or_anchor="inet karak_guard",
        rules_text=rules_text,
        commands=(("nft", "-c", "-f", eff_path), ("nft", "-f", eff_path)),
        safe_list=safe_list,
        redirect_check_state=CheckState.NOT_OBSERVED,
    )


def render_pf_anchor_rules(
    safe_list: SafeListSnapshot,
    *,
    config_path: str = "/etc/pf.anchors/com.apple.karak",
) -> FirewallPlan:
    """Render macOS `pf` anchor `com.apple/karak` aligned with `active_defense.py`.

    Declares `<karak_blocked>` persist table + quick drop rule alongside `<karak_safelist>` & SSH ports.
    """
    ports_expr = "{ " + ", ".join(str(p) for p in safe_list.ssh_ports) + " }"
    safelist_entries = list(
        dict.fromkeys([*safe_list.loopback, *safe_list.gateways, *safe_list.dns_servers, *safe_list.active_ssh_peers])
    )
    table_items = ", ".join(safelist_entries)
    lines = [
        "# Managed by Karak Cross-OS Hardening Engine (macOS pf anchor com.apple/karak)",
        "set skip on lo0",
        f"table <karak_safelist> persist {{ {table_items} }}",
        "table <karak_blocked> persist",
        "block drop in all",
        "pass out quick all keep state",
        "pass in quick from <karak_safelist> to any keep state",
        "block drop quick from <karak_blocked> to any",
    ]
    if safe_list.active_ssh_peers:
        peers_expr = "{ " + ", ".join(safe_list.active_ssh_peers) + " }"
        lines.append(f"pass in quick proto tcp from {peers_expr} to any port {ports_expr} flags S/SA keep state")
    if safe_list.allow_ssh_from:
        cidrs_expr = "{ " + ", ".join(safe_list.allow_ssh_from) + " }"
        lines.append(f"pass in quick proto tcp from {cidrs_expr} to any port {ports_expr} flags S/SA keep state")
    else:
        lines.append(f"pass in quick proto tcp from any to any port {ports_expr} flags S/SA keep state")
    lines.append("")
    rules_text = "\n".join(lines)
    eff_path = config_path or "/etc/pf.anchors/com.apple.karak"
    return FirewallPlan(
        platform="macos",
        engine="pf",
        mode="ENFORCE",
        table_or_anchor="com.apple/karak",
        rules_text=rules_text,
        commands=(
            ("pfctl", "-n", "-a", "com.apple/karak", "-f", eff_path),
            ("pfctl", "-a", "com.apple/karak", "-f", eff_path),
        ),
        safe_list=safe_list,
        redirect_check_state=CheckState.NOT_OBSERVED,
    )


def render_windows_firewall_plan(safe_list: SafeListSnapshot) -> FirewallPlan:
    """Render Windows WFP `New-NetFirewallRule`/`netsh advfirewall` `KarakGuard` (`BLOCK_ONLY`).

    Never emits `netsh portproxy`; conditional per-source-IP redirection degrades to `CheckState.UNKNOWN`.
    """
    ports_csv = ",".join(str(p) for p in safe_list.ssh_ports)
    commands: list[tuple[str, ...]] = [
        (
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -DefaultOutboundAction Allow",
        ),
        (
            "netsh",
            "advfirewall",
            "set",
            "allprofiles",
            "firewallpolicy",
            "blockinbound,allowoutbound",
        ),
        (
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "New-NetFirewallRule -DisplayName 'KarakGuard-Allow-Loopback' -Group 'KarakGuard' "
            "-Direction Inbound -Action Allow -RemoteAddress 127.0.0.0/8,::1",
        ),
    ]
    if safe_list.gateways:
        gw_csv = ",".join(safe_list.gateways)
        commands.append(
            (
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"New-NetFirewallRule -DisplayName 'KarakGuard-Allow-Gateways' -Group 'KarakGuard' "
                f"-Direction Inbound -Action Allow -RemoteAddress {gw_csv}",
            )
        )
    if safe_list.dns_servers:
        dns_csv = ",".join(safe_list.dns_servers)
        commands.append(
            (
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"New-NetFirewallRule -DisplayName 'KarakGuard-Allow-DNS' -Group 'KarakGuard' "
                f"-Direction Inbound -Protocol UDP -RemotePort 53 -Action Allow -RemoteAddress {dns_csv}",
            )
        )
    if safe_list.active_ssh_peers:
        peers_csv = ",".join(safe_list.active_ssh_peers)
        commands.append(
            (
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"New-NetFirewallRule -DisplayName 'KarakGuard-Allow-ActiveSSH' -Group 'KarakGuard' "
                f"-Direction Inbound -Protocol TCP -LocalPort {ports_csv} -RemoteAddress {peers_csv} -Action Allow",
            )
        )
    remote_ssh = ",".join(safe_list.allow_ssh_from) if safe_list.allow_ssh_from else "Any"
    commands.append(
        (
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"New-NetFirewallRule -DisplayName 'KarakGuard-Allow-SSH' -Group 'KarakGuard' "
            f"-Direction Inbound -Protocol TCP -LocalPort {ports_csv} -RemoteAddress {remote_ssh} -Action Allow",
        )
    )
    rules_text = "\n".join(" ".join(cmd) for cmd in commands) + "\n"
    return FirewallPlan(
        platform="windows",
        engine="windows_wfp",
        mode="BLOCK_ONLY",
        table_or_anchor="KarakGuard",
        rules_text=rules_text,
        commands=tuple(commands),
        safe_list=safe_list,
        redirect_check_state=CheckState.UNKNOWN,
    )


def generate_firewall_plan(
    platform_name: str,
    safe_list: SafeListSnapshot,
    *,
    config_path: str = "",
) -> FirewallPlan:
    plat = normalize_platform(platform_name)
    if plat == "linux":
        return render_nftables_rules(safe_list, config_path=config_path or "/etc/nftables.d/karak_guard.nft")
    if plat == "macos":
        return render_pf_anchor_rules(safe_list, config_path=config_path or "/etc/pf.anchors/com.apple.karak")
    return render_windows_firewall_plan(safe_list)


# --- Deterministic CIS Level 1 / Level 2 Posture Audit ---
def _finalize_cis_report(
    platform: str,
    cis_level: int,
    profile: str,
    controls: Sequence[CisControlResult],
) -> CisPostureReport:
    counts = {"PASS": 0, "FAIL": 0, "WARN": 0, "UNKNOWN": 0}
    points = 0.0
    for c in controls:
        counts[c.status] = counts.get(c.status, 0) + 1
        if c.status == "PASS":
            points += 1.0
        elif c.status == "WARN":
            points += 0.5
    score = round((points / max(1, len(controls))) * 100.0, 2)
    if counts["FAIL"] > 0:
        state = CheckState.EXPOSED
    elif counts["UNKNOWN"] > 0:
        state = CheckState.UNKNOWN
    else:
        state = CheckState.NOT_OBSERVED
    return CisPostureReport(
        platform=platform,
        cis_level=cis_level,
        profile=profile,
        score=score,
        controls=tuple(controls),
        counts=counts,
        check_state=state,
    )


def _audit_linux_cis(
    cis_level: int,
    profile: str,
    runner: CommandRunner,
    reader: FileReader,
    sshd_dropins: Mapping[str, str] | None,
) -> CisPostureReport:
    controls: list[CisControlResult] = []

    def _sysctl_int(param: str) -> int | None:
        res = runner(["sysctl", "-n", param])
        if res.returncode == 0:
            try:
                return int(res.stdout.strip())
            except ValueError:
                return None
        proc_val = reader(f"/proc/sys/{param.replace('.', '/')}")
        if proc_val is not None:
            try:
                return int(proc_val.strip())
            except ValueError:
                return None
        return None

    # L1: ASLR
    aslr = _sysctl_int("kernel.randomize_va_space")
    if aslr is None:
        controls.append(CisControlResult("CIS-LNX-1.5.1", "ASLR enabled (randomize_va_space=2)", 1, "UNKNOWN", CheckState.UNKNOWN, "sysctl unreadable", "Set kernel.randomize_va_space=2", "D3-SPP"))
    elif aslr == 2:
        controls.append(CisControlResult("CIS-LNX-1.5.1", "ASLR enabled (randomize_va_space=2)", 1, "PASS", CheckState.NOT_OBSERVED, "randomize_va_space=2", "", "D3-SPP"))
    else:
        controls.append(CisControlResult("CIS-LNX-1.5.1", "ASLR enabled (randomize_va_space=2)", 1, "FAIL", CheckState.EXPOSED, f"randomize_va_space={aslr}", "Set kernel.randomize_va_space=2", "D3-SPP"))

    # L1: rp_filter
    rp = _sysctl_int("net.ipv4.conf.all.rp_filter")
    if rp is None:
        controls.append(CisControlResult("CIS-LNX-3.3.7", "Reverse path filtering enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "sysctl unreadable", "Set net.ipv4.conf.all.rp_filter=1", "D3-NI"))
    elif rp == 1:
        controls.append(CisControlResult("CIS-LNX-3.3.7", "Reverse path filtering enabled", 1, "PASS", CheckState.NOT_OBSERVED, "rp_filter=1", "", "D3-NI"))
    else:
        controls.append(CisControlResult("CIS-LNX-3.3.7", "Reverse path filtering enabled", 1, "FAIL", CheckState.EXPOSED, f"rp_filter={rp}", "Set net.ipv4.conf.all.rp_filter=1", "D3-NI"))

    # L1: TCP syncookies
    syn = _sysctl_int("net.ipv4.tcp_syncookies")
    if syn is None:
        controls.append(CisControlResult("CIS-LNX-3.3.8", "TCP SYN cookies enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "sysctl unreadable", "Set net.ipv4.tcp_syncookies=1", "D3-NI"))
    elif syn == 1:
        controls.append(CisControlResult("CIS-LNX-3.3.8", "TCP SYN cookies enabled", 1, "PASS", CheckState.NOT_OBSERVED, "tcp_syncookies=1", "", "D3-NI"))
    else:
        controls.append(CisControlResult("CIS-LNX-3.3.8", "TCP SYN cookies enabled", 1, "FAIL", CheckState.EXPOSED, f"tcp_syncookies={syn}", "Set net.ipv4.tcp_syncookies=1", "D3-NI"))

    # L1: SSH PermitRootLogin & PasswordAuthentication
    sshd_main = reader("/etc/ssh/sshd_config")
    eff_ssh = _effective_sshd_directives(sshd_main, sshd_dropins)
    if not eff_ssh and sshd_main is None:
        controls.append(CisControlResult("CIS-LNX-5.2.10", "SSH root login disabled", 1, "UNKNOWN", CheckState.UNKNOWN, "sshd_config unreadable", "Set PermitRootLogin no", "D3-HBPI"))
        controls.append(CisControlResult("CIS-LNX-5.2.12", "SSH password authentication disabled", 1, "UNKNOWN", CheckState.UNKNOWN, "sshd_config unreadable", "Set PasswordAuthentication no", "D3-MFA"))
    else:
        root_login = eff_ssh.get("permitrootlogin", "").lower()
        if root_login == "no":
            controls.append(CisControlResult("CIS-LNX-5.2.10", "SSH root login disabled", 1, "PASS", CheckState.NOT_OBSERVED, "PermitRootLogin no", "", "D3-HBPI"))
        elif root_login == "prohibit-password":
            controls.append(CisControlResult("CIS-LNX-5.2.10", "SSH root login disabled", 1, "WARN", CheckState.EXPOSED, "PermitRootLogin prohibit-password", "Set PermitRootLogin no", "D3-HBPI"))
        else:
            controls.append(CisControlResult("CIS-LNX-5.2.10", "SSH root login disabled", 1, "FAIL", CheckState.EXPOSED, f"PermitRootLogin={root_login or 'default'}", "Set PermitRootLogin no", "D3-HBPI"))

        pw_auth = eff_ssh.get("passwordauthentication", "").lower()
        if pw_auth == "no":
            controls.append(CisControlResult("CIS-LNX-5.2.12", "SSH password authentication disabled", 1, "PASS", CheckState.NOT_OBSERVED, "PasswordAuthentication no", "", "D3-MFA"))
        else:
            controls.append(CisControlResult("CIS-LNX-5.2.12", "SSH password authentication disabled", 1, "FAIL", CheckState.EXPOSED, f"PasswordAuthentication={pw_auth or 'default'}", "Set PasswordAuthentication no", "D3-MFA"))

    # L1: nftables default-deny active
    nft = runner(["nft", "list", "ruleset"])
    if nft.returncode != 0:
        controls.append(CisControlResult("CIS-LNX-3.5.2", "Host firewall default-deny active", 1, "UNKNOWN", CheckState.UNKNOWN, "nft list ruleset unavailable", "Load inet karak_guard nftables rules", "D3-NI"))
    elif "policy drop" in nft.stdout.lower():
        controls.append(CisControlResult("CIS-LNX-3.5.2", "Host firewall default-deny active", 1, "PASS", CheckState.NOT_OBSERVED, "nftables policy drop active", "", "D3-NI"))
    else:
        controls.append(CisControlResult("CIS-LNX-3.5.2", "Host firewall default-deny active", 1, "FAIL", CheckState.EXPOSED, "no policy drop chain detected", "Apply default-deny inet karak_guard table", "D3-NI"))

    if cis_level >= 2:
        # L2: Yama ptrace_scope >= 1
        ptrace = _sysctl_int("kernel.yama.ptrace_scope")
        if ptrace is None:
            controls.append(CisControlResult("CIS-LNX-1.5.4", "Yama ptrace restriction enabled", 2, "UNKNOWN", CheckState.UNKNOWN, "yama ptrace_scope unreadable", "Set kernel.yama.ptrace_scope=1", "D3-SPP"))
        elif ptrace >= 1:
            controls.append(CisControlResult("CIS-LNX-1.5.4", "Yama ptrace restriction enabled", 2, "PASS", CheckState.NOT_OBSERVED, f"ptrace_scope={ptrace}", "", "D3-SPP"))
        else:
            controls.append(CisControlResult("CIS-LNX-1.5.4", "Yama ptrace restriction enabled", 2, "FAIL", CheckState.EXPOSED, f"ptrace_scope={ptrace}", "Set kernel.yama.ptrace_scope=1", "D3-SPP"))

        # L2: kptr_restrict >= 2
        kptr = _sysctl_int("kernel.kptr_restrict")
        if kptr is None:
            controls.append(CisControlResult("CIS-LNX-1.5.5", "Kernel pointer exposure restricted", 2, "UNKNOWN", CheckState.UNKNOWN, "kptr_restrict unreadable", "Set kernel.kptr_restrict=2", "D3-SPP"))
        elif kptr >= 2:
            controls.append(CisControlResult("CIS-LNX-1.5.5", "Kernel pointer exposure restricted", 2, "PASS", CheckState.NOT_OBSERVED, f"kptr_restrict={kptr}", "", "D3-SPP"))
        else:
            controls.append(CisControlResult("CIS-LNX-1.5.5", "Kernel pointer exposure restricted", 2, "FAIL", CheckState.EXPOSED, f"kptr_restrict={kptr}", "Set kernel.kptr_restrict=2", "D3-SPP"))

        # L2: auditd active
        aud = runner(["systemctl", "is-active", "auditd"])
        if aud.returncode == 0 and aud.stdout.strip().lower() == "active":
            controls.append(CisControlResult("CIS-LNX-4.1.1", "auditd service active", 2, "PASS", CheckState.NOT_OBSERVED, "auditd active", "", "D3-PSA"))
        elif aud.returncode == 127:
            controls.append(CisControlResult("CIS-LNX-4.1.1", "auditd service active", 2, "UNKNOWN", CheckState.UNKNOWN, "systemctl unavailable", "Enable and start auditd", "D3-PSA"))
        else:
            controls.append(CisControlResult("CIS-LNX-4.1.1", "auditd service active", 2, "FAIL", CheckState.EXPOSED, f"auditd state={aud.stdout.strip() or 'inactive'}", "Enable and start auditd", "D3-PSA"))

    return _finalize_cis_report("linux", cis_level, profile, controls)


def _audit_macos_cis(
    cis_level: int,
    profile: str,
    runner: CommandRunner,
    reader: FileReader,
    sshd_dropins: Mapping[str, str] | None,
) -> CisPostureReport:
    controls: list[CisControlResult] = []

    # L1: SIP
    sip = runner(["csrutil", "status"])
    if sip.returncode != 0:
        controls.append(CisControlResult("CIS-MAC-5.1.1", "System Integrity Protection (SIP) enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "csrutil unavailable", "Enable SIP in Recovery OS", "D3-SPP"))
    elif "enabled" in sip.stdout.lower():
        controls.append(CisControlResult("CIS-MAC-5.1.1", "System Integrity Protection (SIP) enabled", 1, "PASS", CheckState.NOT_OBSERVED, sip.stdout.strip(), "", "D3-SPP"))
    else:
        controls.append(CisControlResult("CIS-MAC-5.1.1", "System Integrity Protection (SIP) enabled", 1, "FAIL", CheckState.EXPOSED, sip.stdout.strip(), "Enable SIP", "D3-SPP"))

    # L1: Gatekeeper
    gk = runner(["spctl", "--status"])
    if gk.returncode != 0:
        controls.append(CisControlResult("CIS-MAC-2.6.5", "Gatekeeper assessments enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "spctl unavailable", "Run spctl --master-enable", "D3-CS"))
    elif "assessments enabled" in gk.stdout.lower():
        controls.append(CisControlResult("CIS-MAC-2.6.5", "Gatekeeper assessments enabled", 1, "PASS", CheckState.NOT_OBSERVED, gk.stdout.strip(), "", "D3-CS"))
    else:
        controls.append(CisControlResult("CIS-MAC-2.6.5", "Gatekeeper assessments enabled", 1, "FAIL", CheckState.EXPOSED, gk.stdout.strip(), "Enable Gatekeeper", "D3-CS"))

    # L1: FileVault
    fv = runner(["fdesetup", "status"])
    if fv.returncode != 0:
        controls.append(CisControlResult("CIS-MAC-2.6.1", "FileVault full-disk encryption enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "fdesetup unavailable", "Enable FileVault", "D3-SPP"))
    elif "filevault is on" in fv.stdout.lower():
        controls.append(CisControlResult("CIS-MAC-2.6.1", "FileVault full-disk encryption enabled", 1, "PASS", CheckState.NOT_OBSERVED, fv.stdout.strip(), "", "D3-SPP"))
    else:
        controls.append(CisControlResult("CIS-MAC-2.6.1", "FileVault full-disk encryption enabled", 1, "FAIL", CheckState.EXPOSED, fv.stdout.strip(), "Enable FileVault", "D3-SPP"))

    # L1: PF firewall
    pf = runner(["pfctl", "-s", "info"])
    if pf.returncode != 0:
        controls.append(CisControlResult("CIS-MAC-2.2.1", "PF packet filter enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "pfctl unavailable", "Enable pf with com.apple/karak anchor", "D3-NI"))
    elif "status: enabled" in pf.stdout.lower():
        controls.append(CisControlResult("CIS-MAC-2.2.1", "PF packet filter enabled", 1, "PASS", CheckState.NOT_OBSERVED, "PF enabled", "", "D3-NI"))
    else:
        controls.append(CisControlResult("CIS-MAC-2.2.1", "PF packet filter enabled", 1, "FAIL", CheckState.EXPOSED, "PF disabled", "Enable pf with com.apple/karak anchor", "D3-NI"))

    # L1: SSH password auth (evaluating 05-karak.conf precedence before 100-macos.conf)
    sshd_main = reader("/etc/ssh/sshd_config")
    eff_ssh = _effective_sshd_directives(sshd_main, sshd_dropins)
    if not eff_ssh and sshd_main is None:
        controls.append(CisControlResult("CIS-MAC-2.4.9", "SSH hardened via 05-karak.conf precedence", 1, "UNKNOWN", CheckState.UNKNOWN, "sshd_config unreadable", "Write /etc/ssh/sshd_config.d/05-karak.conf", "D3-MFA"))
    elif eff_ssh.get("passwordauthentication", "").lower() == "no":
        controls.append(CisControlResult("CIS-MAC-2.4.9", "SSH hardened via 05-karak.conf precedence", 1, "PASS", CheckState.NOT_OBSERVED, "PasswordAuthentication no", "", "D3-MFA"))
    else:
        controls.append(CisControlResult("CIS-MAC-2.4.9", "SSH hardened via 05-karak.conf precedence", 1, "FAIL", CheckState.EXPOSED, f"PasswordAuthentication={eff_ssh.get('passwordauthentication', 'default')}", "Write /etc/ssh/sshd_config.d/05-karak.conf", "D3-MFA"))

    if cis_level >= 2:
        stealth = runner(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"])
        if stealth.returncode != 0:
            controls.append(CisControlResult("CIS-MAC-2.2.2", "Application Firewall stealth mode enabled", 2, "UNKNOWN", CheckState.UNKNOWN, "socketfilterfw unavailable", "Enable stealth mode", "D3-NI"))
        elif "enabled" in stealth.stdout.lower():
            controls.append(CisControlResult("CIS-MAC-2.2.2", "Application Firewall stealth mode enabled", 2, "PASS", CheckState.NOT_OBSERVED, stealth.stdout.strip(), "", "D3-NI"))
        else:
            controls.append(CisControlResult("CIS-MAC-2.2.2", "Application Firewall stealth mode enabled", 2, "FAIL", CheckState.EXPOSED, stealth.stdout.strip(), "Enable stealth mode", "D3-NI"))

        ard = runner(["launchctl", "list", "com.apple.RemoteDesktop.agent"])
        if ard.returncode == 127:
            controls.append(CisControlResult("CIS-MAC-2.4.3", "Apple Remote Desktop (ARD) disabled", 2, "UNKNOWN", CheckState.UNKNOWN, "launchctl unavailable", "Disable ARD when unused", "D3-HBPI"))
        elif ard.returncode != 0:
            controls.append(CisControlResult("CIS-MAC-2.4.3", "Apple Remote Desktop (ARD) disabled", 2, "PASS", CheckState.NOT_OBSERVED, "ARD agent not loaded", "", "D3-HBPI"))
        else:
            controls.append(CisControlResult("CIS-MAC-2.4.3", "Apple Remote Desktop (ARD) disabled", 2, "WARN", CheckState.EXPOSED, "ARD agent active", "Disable ARD if not required", "D3-HBPI"))

    return _finalize_cis_report("macos", cis_level, profile, controls)


def _audit_windows_cis(
    cis_level: int,
    profile: str,
    runner: CommandRunner,
    reader: FileReader,
) -> CisPostureReport:
    controls: list[CisControlResult] = []

    # L1: Windows Defender Real-Time Protection
    def_res = runner(["powershell", "-NoProfile", "-Command", "(Get-MpComputerStatus).RealTimeProtectionEnabled"])
    if def_res.returncode != 0:
        controls.append(CisControlResult("CIS-WIN-18.10.43", "Defender Real-Time Protection enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "Get-MpComputerStatus unavailable", "Enable Defender RealTimeProtection", "D3-FA"))
    elif def_res.stdout.strip().lower() == "true":
        controls.append(CisControlResult("CIS-WIN-18.10.43", "Defender Real-Time Protection enabled", 1, "PASS", CheckState.NOT_OBSERVED, "RealTimeProtectionEnabled=True", "", "D3-FA"))
    else:
        controls.append(CisControlResult("CIS-WIN-18.10.43", "Defender Real-Time Protection enabled", 1, "FAIL", CheckState.EXPOSED, f"RealTimeProtectionEnabled={def_res.stdout.strip()}", "Enable Defender RealTimeProtection", "D3-FA"))

    # L1: Windows Firewall default inbound block
    fw_res = runner(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if fw_res.returncode != 0:
        controls.append(CisControlResult("CIS-WIN-9.1", "Windows Defender Firewall enabled on all profiles", 1, "UNKNOWN", CheckState.UNKNOWN, "netsh advfirewall unavailable", "Enable Windows Firewall on all profiles", "D3-NI"))
    elif "off" not in fw_res.stdout.lower() and "on" in fw_res.stdout.lower():
        controls.append(CisControlResult("CIS-WIN-9.1", "Windows Defender Firewall enabled on all profiles", 1, "PASS", CheckState.NOT_OBSERVED, "All firewall profiles ON", "", "D3-NI"))
    else:
        controls.append(CisControlResult("CIS-WIN-9.1", "Windows Defender Firewall enabled on all profiles", 1, "FAIL", CheckState.EXPOSED, "One or more firewall profiles OFF", "Enable all Windows Firewall profiles", "D3-NI"))

    # L1: RDP NLA (UserAuthentication=1)
    nla_res = runner(["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "/v", "UserAuthentication"])
    if nla_res.returncode != 0:
        controls.append(CisControlResult("CIS-WIN-18.10.57", "RDP Network Level Authentication (NLA) enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "RDP registry key unreadable", "Set UserAuthentication=1", "D3-MFA"))
    elif "0x1" in nla_res.stdout.lower():
        controls.append(CisControlResult("CIS-WIN-18.10.57", "RDP Network Level Authentication (NLA) enabled", 1, "PASS", CheckState.NOT_OBSERVED, "UserAuthentication=0x1", "", "D3-MFA"))
    else:
        controls.append(CisControlResult("CIS-WIN-18.10.57", "RDP Network Level Authentication (NLA) enabled", 1, "FAIL", CheckState.EXPOSED, "NLA disabled", "Set UserAuthentication=1", "D3-MFA"))

    # L1: SMBv1 disabled
    smb_res = runner(["powershell", "-NoProfile", "-Command", "(Get-SmbServerConfiguration).EnableSMB1Protocol"])
    if smb_res.returncode != 0:
        controls.append(CisControlResult("CIS-WIN-18.4.1", "SMBv1 protocol disabled", 1, "UNKNOWN", CheckState.UNKNOWN, "Get-SmbServerConfiguration unavailable", "Disable SMBv1", "D3-NI"))
    elif smb_res.stdout.strip().lower() == "false":
        controls.append(CisControlResult("CIS-WIN-18.4.1", "SMBv1 protocol disabled", 1, "PASS", CheckState.NOT_OBSERVED, "EnableSMB1Protocol=False", "", "D3-NI"))
    else:
        controls.append(CisControlResult("CIS-WIN-18.4.1", "SMBv1 protocol disabled", 1, "FAIL", CheckState.EXPOSED, f"EnableSMB1Protocol={smb_res.stdout.strip()}", "Set-SmbServerConfiguration -EnableSMB1Protocol $false", "D3-NI"))

    # L1: WinRM HTTPS-only (AllowUnencrypted=false)
    winrm_res = runner(["powershell", "-NoProfile", "-Command", "(Get-Item WSMan:\\localhost\\Service\\AllowUnencrypted).Value"])
    if winrm_res.returncode != 0:
        controls.append(CisControlResult("CIS-WIN-18.10.92", "WinRM disallows unencrypted traffic", 1, "UNKNOWN", CheckState.UNKNOWN, "WinRM config unavailable", "Set WinRM AllowUnencrypted=false", "D3-NI"))
    elif winrm_res.stdout.strip().lower() == "false":
        controls.append(CisControlResult("CIS-WIN-18.10.92", "WinRM disallows unencrypted traffic", 1, "PASS", CheckState.NOT_OBSERVED, "AllowUnencrypted=false", "", "D3-NI"))
    else:
        controls.append(CisControlResult("CIS-WIN-18.10.92", "WinRM disallows unencrypted traffic", 1, "FAIL", CheckState.EXPOSED, f"AllowUnencrypted={winrm_res.stdout.strip()}", "Disable WinRM unencrypted traffic", "D3-NI"))

    # L1: BitLocker
    bl_res = runner(["powershell", "-NoProfile", "-Command", "(Get-BitLockerVolume -MountPoint C:).ProtectionStatus"])
    if bl_res.returncode != 0:
        controls.append(CisControlResult("CIS-WIN-18.10.9", "BitLocker OS volume protection enabled", 1, "UNKNOWN", CheckState.UNKNOWN, "BitLocker status unavailable", "Enable BitLocker on C:", "D3-SPP"))
    elif bl_res.stdout.strip().lower() in {"on", "1"}:
        controls.append(CisControlResult("CIS-WIN-18.10.9", "BitLocker OS volume protection enabled", 1, "PASS", CheckState.NOT_OBSERVED, "BitLocker ProtectionStatus=On", "", "D3-SPP"))
    else:
        controls.append(CisControlResult("CIS-WIN-18.10.9", "BitLocker OS volume protection enabled", 1, "FAIL", CheckState.EXPOSED, f"ProtectionStatus={bl_res.stdout.strip()}", "Enable BitLocker", "D3-SPP"))

    if cis_level >= 2:
        ppl_res = runner(["reg", "query", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "/v", "RunAsPPL"])
        if ppl_res.returncode != 0:
            controls.append(CisControlResult("CIS-WIN-18.4.4", "LSA Protection (RunAsPPL) enabled", 2, "UNKNOWN", CheckState.UNKNOWN, "LSA registry unreadable", "Set RunAsPPL=1", "D3-SPP"))
        elif "0x1" in ppl_res.stdout.lower() or "0x2" in ppl_res.stdout.lower():
            controls.append(CisControlResult("CIS-WIN-18.4.4", "LSA Protection (RunAsPPL) enabled", 2, "PASS", CheckState.NOT_OBSERVED, "RunAsPPL enabled", "", "D3-SPP"))
        else:
            controls.append(CisControlResult("CIS-WIN-18.4.4", "LSA Protection (RunAsPPL) enabled", 2, "FAIL", CheckState.EXPOSED, "RunAsPPL disabled", "Set RunAsPPL=1", "D3-SPP"))

        sshd_text = reader(r"C:\ProgramData\ssh\sshd_config")
        if sshd_text is None:
            controls.append(CisControlResult("CIS-WIN-SSH-1", "Win32-OpenSSH Match Group administrators configured", 2, "UNKNOWN", CheckState.UNKNOWN, "Win32 sshd_config unreadable", "Configure Match Group administrators", "D3-HBPI"))
        elif "administrators_authorized_keys" in sshd_text.lower() or "authorizedkeysfile none" in sshd_text.lower():
            controls.append(CisControlResult("CIS-WIN-SSH-1", "Win32-OpenSSH Match Group administrators configured", 2, "PASS", CheckState.NOT_OBSERVED, "Win32-OpenSSH admin key handling present", "", "D3-HBPI"))
        else:
            controls.append(CisControlResult("CIS-WIN-SSH-1", "Win32-OpenSSH Match Group administrators configured", 2, "WARN", CheckState.EXPOSED, "administrators_authorized_keys rule absent", "Add Match Group administrators directive", "D3-HBPI"))

    return _finalize_cis_report("windows", cis_level, profile, controls)


def audit_cis_posture(
    *,
    platform_name: str | None = None,
    cis_level: int = 1,
    profile: str = "server",
    runner: CommandRunner | None = None,
    reader: FileReader | None = None,
    sshd_dropins: Mapping[str, str] | None = None,
) -> CisPostureReport:
    """Run deterministic CIS Level 1 or Level 2 posture audit across Linux, macOS, or Windows."""
    plat = normalize_platform(platform_name)
    if cis_level not in {1, 2}:
        raise ValueError(f"invalid_cis_level:{cis_level}")
    if profile not in _VALID_PROFILES:
        raise ValueError(f"invalid_hardening_profile:{profile}")
    cmd_runner = runner or default_command_runner
    file_reader = reader or default_file_reader

    if plat == "linux":
        return _audit_linux_cis(cis_level, profile, cmd_runner, file_reader, sshd_dropins)
    if plat == "macos":
        return _audit_macos_cis(cis_level, profile, cmd_runner, file_reader, sshd_dropins)
    return _audit_windows_cis(cis_level, profile, cmd_runner, file_reader)


# --- SSH Config Generation & Anti-Lockout Hardening Apply ---
def _render_platform_ssh_config(
    plat: str,
    cfg: HardeningConfig,
    *,
    enforce_jit_only: bool,
) -> tuple[str, str]:
    progdata = jit_access.resolve_windows_programdata()
    ca_path = cfg.trusted_user_ca_keys or (
        f"{progdata}/ssh/karak_user_ca.pub" if plat == "windows" else "/etc/ssh/karak_user_ca.pub"
    )
    krl_path = cfg.revoked_keys_path or (
        f"{progdata}/ssh/karak_revoked_keys.krl" if plat == "windows" else "/etc/ssh/karak_revoked_keys.krl"
    )
    if plat == "windows":
        if ca_path.startswith("__PROGRAMDATA__"):
            ca_path = progdata + ca_path[len("__PROGRAMDATA__") :]
        if krl_path.startswith("__PROGRAMDATA__"):
            krl_path = progdata + krl_path[len("__PROGRAMDATA__") :]
    cmd = cfg.principals_command or (
        rf"{progdata.replace('/', '\\')}\Karak\karak-principals.exe %u %k"
        if plat == "windows"
        else "/usr/local/bin/karak-principals %u %k"
    )
    if plat == "macos":
        mapping = jit_access.render_macos_ssh_jit_config(
            trusted_user_ca_keys_path=ca_path,
            revoked_keys_path=krl_path,
            principals_command=cmd,
            enforce_jit_only=enforce_jit_only,
        )
        path = MACOS_SSHD_DROPIN_PATH
        return path, mapping[path]
    if plat == "windows":
        mapping = jit_access.render_windows_ssh_jit_config(
            trusted_user_ca_keys_path=ca_path,
            revoked_keys_path=krl_path,
            principals_command=cmd,
            enforce_jit_only=enforce_jit_only,
        )
        path = WINDOWS_SSHD_DROPIN_PATH
        return path, mapping[path]
    mapping = jit_access.render_linux_ssh_jit_config(
        trusted_user_ca_keys_path=ca_path,
        revoked_keys_path=krl_path,
        principals_command=cmd,
        enforce_jit_only=enforce_jit_only,
    )
    path = LINUX_SSHD_DROPIN_PATH
    return path, mapping[path]


def _verify_jit_only_preconditions(
    cfg: HardeningConfig,
    *,
    verify_ca_test_lease: Callable[[], bool] | None,
    now: int | None,
) -> tuple[bool, tuple[str, ...]]:
    errors: list[str] = []
    if not cfg.trusted_user_ca_keys.strip():
        errors.append("missing_trusted_user_ca_keys")
    if verify_ca_test_lease is not None:
        if not verify_ca_test_lease():
            errors.append("ca_test_lease_verification_failed")
    elif cfg.ca_test_cert_line and cfg.trusted_user_ca_pubkey_openssh:
        try:
            ok, _, cert_errs = jit_access.parse_and_verify_ssh_cert(
                cfg.ca_test_cert_line,
                cfg.trusted_user_ca_pubkey_openssh,
                now=now,
                expected_principal=cfg.ca_test_principal or None,
                expected_type="user",
            )
            if not ok:
                errors.extend(f"ca_test_lease:{e}" for e in cert_errs)
        except ValueError as exc:
            errors.append(f"ca_test_lease_invalid:{exc}")
    else:
        errors.append("missing_verified_ca_test_lease")
    return not errors, tuple(errors)


def _default_self_check(safe_list: SafeListSnapshot) -> tuple[bool, tuple[str, ...]]:
    errs: list[str] = []
    if "127.0.0.0/8" not in safe_list.loopback:
        errs.append("loopback_missing_from_safelist")
    if not safe_list.ssh_ports:
        errs.append("ssh_ports_missing_from_safelist")
    return not errs, tuple(errs)


def run_hardening(
    cfg: HardeningConfig,
    *,
    runner: CommandRunner | None = None,
    reader: FileReader | None = None,
    writer: FileWriter | None = None,
    sshd_dropins: Mapping[str, str] | None = None,
    verify_ca_test_lease: Callable[[], bool] | None = None,
    confirm_callback: ConfirmCallback | None = None,
    self_check_callback: SelfCheckCallback | None = None,
    now: int | None = None,
) -> HardeningResult:
    """Execute cross-OS `karak harden` audit, plan generation, and safe anti-lockout apply/rollback."""
    plat = normalize_platform(cfg.platform or None)
    if cfg.cis_level not in {1, 2}:
        raise ValueError(f"invalid_cis_level:{cfg.cis_level}")
    if cfg.profile not in _VALID_PROFILES:
        raise ValueError(f"invalid_hardening_profile:{cfg.profile}")
    if not (1 <= int(cfg.confirm_timeout_seconds) <= 600):
        raise ValueError("invalid_confirm_timeout_seconds")

    cmd_runner = runner or default_command_runner
    file_reader = reader or default_file_reader
    file_writer = writer or default_file_writer
    self_checker = self_check_callback or _default_self_check

    # 1. Audit CIS posture first.
    cis_report = audit_cis_posture(
        platform_name=plat,
        cis_level=cfg.cis_level,
        profile=cfg.profile,
        runner=cmd_runner,
        reader=file_reader,
        sshd_dropins=sshd_dropins,
    )

    # 2. Parse configured SSH ports & build dynamic safe-list.
    default_sshd = r"C:\ProgramData\ssh\sshd_config" if plat == "windows" else "/etc/ssh/sshd_config"
    sshd_path = cfg.sshd_config_path or default_sshd
    sshd_main_text = file_reader(sshd_path)
    ssh_ports = parse_sshd_ports(sshd_main_text, dropins=sshd_dropins)
    safe_list = build_safe_list(
        gateways=cfg.gateways,
        dns_servers=cfg.dns_servers,
        active_ssh_peers=cfg.active_ssh_peers,
        ssh_ports=ssh_ports,
        allow_ssh_from=cfg.allow_ssh_from,
    )
    fw_path = cfg.firewall_config_path or (
        "/etc/nftables.d/karak_guard.nft"
        if plat == "linux"
        else ("/etc/pf.anchors/com.apple.karak" if plat == "macos" else r"C:\ProgramData\Karak\karak_firewall.ps1")
    )
    fw_plan = generate_firewall_plan(plat, safe_list, config_path=fw_path)

    # 3. Verify --enforce-jit-only anti-lockout preconditions before rendering `AuthorizedKeysFile none`.
    jit_only_allowed = False
    precond_errors: tuple[str, ...] = ()
    if cfg.enforce_jit_only:
        jit_only_allowed, precond_errors = _verify_jit_only_preconditions(
            cfg,
            verify_ca_test_lease=verify_ca_test_lease,
            now=now,
        )
    effective_jit_only = bool(cfg.enforce_jit_only and jit_only_allowed)

    default_ssh_dropin, ssh_text = _render_platform_ssh_config(
        plat,
        cfg,
        enforce_jit_only=effective_jit_only,
    )
    ssh_dropin_path = (
        str(Path(cfg.sshd_dropin_dir) / "05-karak.conf")
        if cfg.sshd_dropin_dir
        else default_ssh_dropin
    )

    # If --enforce-jit-only was requested without preconditions, refuse cleanly without locking out!
    if cfg.enforce_jit_only and not jit_only_allowed:
        return HardeningResult(
            platform=plat,
            profile=cfg.profile,
            cis_level=cfg.cis_level,
            dry_run=True,
            applied=False,
            rolled_back=False,
            reason_code="SSH_JIT_PRECONDITION_FAILED",
            cis_report=cis_report,
            firewall_plan=fw_plan,
            ssh_config_path=ssh_dropin_path,
            ssh_config_text=ssh_text,
            authorized_keys_enabled=True,
            errors=precond_errors,
        )

    # 4. Non-interactive gate: --non-interactive --apply requires --yes-skip-confirm-rollback else dry-run.
    if not cfg.apply:
        return HardeningResult(
            platform=plat,
            profile=cfg.profile,
            cis_level=cfg.cis_level,
            dry_run=True,
            applied=False,
            rolled_back=False,
            reason_code="DRY_RUN",
            cis_report=cis_report,
            firewall_plan=fw_plan,
            ssh_config_path=ssh_dropin_path,
            ssh_config_text=ssh_text,
            authorized_keys_enabled=not effective_jit_only,
        )

    if cfg.non_interactive and not cfg.yes_skip_confirm_rollback:
        return HardeningResult(
            platform=plat,
            profile=cfg.profile,
            cis_level=cfg.cis_level,
            dry_run=True,
            applied=False,
            rolled_back=False,
            reason_code="NON_INTERACTIVE_REQUIRES_YES_SKIP_CONFIRM_ROLLBACK",
            cis_report=cis_report,
            firewall_plan=fw_plan,
            ssh_config_path=ssh_dropin_path,
            ssh_config_text=ssh_text,
            authorized_keys_enabled=not effective_jit_only,
        )

    # 5. Pre-change snapshot (files + live kernel firewall state) for atomic anti-lockout rollback.
    live_fw_snapshot = ""
    if plat == "linux":
        snap_res = cmd_runner(["nft", "list", "table", "inet", "karak_guard"])
        if snap_res.returncode == 0:
            live_fw_snapshot = snap_res.stdout
    elif plat == "macos":
        snap_res = cmd_runner(["pfctl", "-a", "com.apple/karak", "-sr"])
        if snap_res.returncode == 0:
            live_fw_snapshot = snap_res.stdout
    else:
        snap_res = cmd_runner(["netsh", "advfirewall", "show", "allprofiles", "firewallpolicy"])
        if snap_res.returncode == 0:
            live_fw_snapshot = snap_res.stdout

    snapshot: dict[str, str | None] = {
        ssh_dropin_path: file_reader(ssh_dropin_path),
        fw_path: file_reader(fw_path),
        "__live_firewall_state__": live_fw_snapshot,
    }
    firewall_applied = False

    def _rollback_snapshot(*, revert_live_firewall: bool = False) -> None:
        for target_path in (ssh_dropin_path, fw_path):
            prev_content = snapshot.get(target_path)
            if prev_content is not None:
                file_writer(target_path, prev_content)
            else:
                file_writer(target_path, "# Rolled back by Karak hardening engine\n")
        if revert_live_firewall:
            if plat == "linux":
                cmd_runner(["nft", "delete", "table", "inet", "karak_guard"])
                if snapshot.get(fw_path) is not None and live_fw_snapshot.strip():
                    cmd_runner(["nft", "-f", fw_path])
            elif plat == "macos":
                cmd_runner(["pfctl", "-a", "com.apple/karak", "-F", "all"])
                if snapshot.get(fw_path) is not None and live_fw_snapshot.strip():
                    cmd_runner(["pfctl", "-a", "com.apple/karak", "-f", fw_path])
            else:
                cmd_runner(
                    [
                        "powershell",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "Remove-NetFirewallRule -Group 'KarakGuard' -ErrorAction SilentlyContinue",
                    ]
                )
                prior_policy = "allowinbound,allowoutbound"
                if "blockinbound" in live_fw_snapshot.lower():
                    prior_policy = "blockinbound,allowoutbound"
                cmd_runner(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", prior_policy])

    # 6. Write staged SSH drop-in and validate via `sshd -t` BEFORE keeping changes.
    file_writer(ssh_dropin_path, ssh_text)
    sshd_test = cmd_runner(["sshd", "-t"])
    if sshd_test.returncode != 0:
        _rollback_snapshot(revert_live_firewall=False)
        return HardeningResult(
            platform=plat,
            profile=cfg.profile,
            cis_level=cfg.cis_level,
            dry_run=False,
            applied=False,
            rolled_back=True,
            reason_code="SSHD_CONFIG_TEST_FAILED",
            cis_report=cis_report,
            firewall_plan=fw_plan,
            ssh_config_path=ssh_dropin_path,
            ssh_config_text=ssh_text,
            authorized_keys_enabled=True,
            snapshot=snapshot,
            errors=(sshd_test.stderr.strip() or f"sshd -t rc={sshd_test.returncode}",),
        )

    # 7. Write firewall plan and run firewall validation/apply commands.
    file_writer(fw_path, fw_plan.rules_text)
    for fw_cmd in fw_plan.commands:
        res = cmd_runner(fw_cmd)
        if res.returncode != 0:
            _rollback_snapshot(revert_live_firewall=firewall_applied)
            return HardeningResult(
                platform=plat,
                profile=cfg.profile,
                cis_level=cfg.cis_level,
                dry_run=False,
                applied=False,
                rolled_back=True,
                reason_code="FIREWALL_APPLY_FAILED",
                cis_report=cis_report,
                firewall_plan=fw_plan,
                ssh_config_path=ssh_dropin_path,
                ssh_config_text=ssh_text,
                authorized_keys_enabled=True,
                snapshot=snapshot,
                errors=(res.stderr.strip() or f"firewall cmd failed rc={res.returncode}",),
            )
        firewall_applied = True

    # 8. Post-apply loopback / SSH-port / gateway self-check.
    self_ok, self_errs = self_checker(safe_list)
    if not self_ok:
        _rollback_snapshot(revert_live_firewall=True)
        return HardeningResult(
            platform=plat,
            profile=cfg.profile,
            cis_level=cfg.cis_level,
            dry_run=False,
            applied=False,
            rolled_back=True,
            reason_code="POST_APPLY_SELF_CHECK_FAILED",
            cis_report=cis_report,
            firewall_plan=fw_plan,
            ssh_config_path=ssh_dropin_path,
            ssh_config_text=ssh_text,
            authorized_keys_enabled=True,
            snapshot=snapshot,
            errors=self_errs,
        )

    # 9. Interactive confirm-or-rollback unless --non-interactive + --yes-skip-confirm-rollback.
    if not (cfg.non_interactive and cfg.yes_skip_confirm_rollback):
        confirmed = confirm_callback(cfg.confirm_timeout_seconds) if confirm_callback is not None else False
        if not confirmed:
            _rollback_snapshot(revert_live_firewall=True)
            return HardeningResult(
                platform=plat,
                profile=cfg.profile,
                cis_level=cfg.cis_level,
                dry_run=False,
                applied=False,
                rolled_back=True,
                reason_code="CONFIRM_TIMEOUT_ROLLED_BACK",
                cis_report=cis_report,
                firewall_plan=fw_plan,
                ssh_config_path=ssh_dropin_path,
                ssh_config_text=ssh_text,
                authorized_keys_enabled=True,
                snapshot=snapshot,
                errors=("operator_confirmation_not_received",),
            )

    return HardeningResult(
        platform=plat,
        profile=cfg.profile,
        cis_level=cfg.cis_level,
        dry_run=False,
        applied=True,
        rolled_back=False,
        reason_code="APPLIED",
        cis_report=cis_report,
        firewall_plan=fw_plan,
        ssh_config_path=ssh_dropin_path,
        ssh_config_text=ssh_text,
        authorized_keys_enabled=not effective_jit_only,
        snapshot=snapshot,
    )
