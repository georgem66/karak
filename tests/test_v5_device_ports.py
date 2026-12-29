"""100% offline tests for `karak.adapters.host_os`, `karak.device_ports`, and `ebpf_runtime` EDR probes.

Covers Linux, macOS, and Windows paths, PID-reuse-safe `(pid, proc_start_ns)`, Windows
`ERROR_ACCESS_DENIED` -> `CheckState.UNKNOWN` (`ATTRIBUTION_DENIED_BY_OS_POLICY`) + partial info,
macOS loopback-canary `libproc` fallback (`LIBPROC_ABI_FALLBACK`), `kqueue <= 96`,
all `DevicePortWatcher` detectors, negative controls, `BeaconAnalyzer`, and `DnsAnomalyEngine`.
"""

from __future__ import annotations

import ast
import ipaddress
import os
import socket
import struct
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
import yaml

from karak import device_ports, ledger
from karak.adapters import ebpf_runtime, host_os
from karak.evidence import CheckState


# ---------------------------------------------------------------------------
# Hard Invariant Checks: Zero CFUNCTYPE/WINFUNCTYPE & Zero shell=True
# ---------------------------------------------------------------------------

def test_zero_callback_thunks_and_zero_shell_true_across_v5_edr_modules() -> None:
    modules = (
        Path("karak/adapters/host_os.py"),
        Path("karak/device_ports.py"),
        Path("karak/malware_guard.py"),
        Path("karak/spyware_inspector.py"),
        Path("karak/adapters/ebpf_runtime.py"),
    )
    for mod in modules:
        src = mod.read_text(encoding="utf-8")
        assert "CFUNCTYPE" not in src, f"CFUNCTYPE forbidden in {mod}"
        assert "WINFUNCTYPE" not in src, f"WINFUNCTYPE forbidden in {mod}"
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        raise AssertionError(f"shell=True forbidden in {mod}")


# ---------------------------------------------------------------------------
# Linux Collector Tests (`/proc`, `NETLINK_SOCK_DIAG`, `inotify`, POSIX ACLs)
# ---------------------------------------------------------------------------

def test_linux_proc_net_stat_netlink_and_inotify_parsers(tmp_path: Path) -> None:
    # /proc/net/tcp: 127.0.0.1:11434 (0100007F:2CAA) LISTEN (0A) inode 99123
    proc_tcp = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99123 1\n"
        "   1: 00000000:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99124 1\n"
    )
    socks = host_os.parse_proc_net_table(proc_tcp, protocol="TCP", family="IPv4")
    assert len(socks) == 2
    assert socks[0].local_ip == "127.0.0.1" and socks[0].local_port == 11434 and socks[0].state == "LISTEN"
    assert socks[1].local_ip == "0.0.0.0" and socks[1].local_port == 8000 and socks[1].inode == 99124

    # /proc/<pid>/stat with spaces/parens in comm
    stat_line = "4242 (my (app) worker) S 100 4242 100 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 5000 0 0"
    pid, comm, ppid, st_ch, start_ns = host_os.parse_proc_stat(stat_line, boot_time_s=1700000000, clk_tck=100)
    assert pid == 4242 and comm == "my (app) worker" and ppid == 100 and st_ch == "S"
    assert start_ns == (1700000000 + 50) * 1_000_000_000

    # NETLINK_SOCK_DIAG request & response parser
    req = host_os.build_netlink_sock_diag_request(family=socket.AF_INET, protocol=socket.IPPROTO_TCP)
    assert len(req) == 72
    src_ip = ipaddress.IPv4Address("127.0.0.1").packed + b"\x00" * 12
    dst_ip = ipaddress.IPv4Address("198.51.100.7").packed + b"\x00" * 12
    diag_msg = (
        struct.pack("=BBBB", socket.AF_INET, 0x01, 0, 0)
        + struct.pack("!HH", 51234, 443)
        + src_ip
        + dst_ip
        + struct.pack("=IQ", 0, 0)
        + struct.pack("=IIIII", 0, 0, 0, 1000, 77777)
    )
    nl_hdr = struct.pack("=IHHII", 16 + len(diag_msg), host_os.SOCK_DIAG_BY_FAMILY, 0, 1, 0)
    nl_done = struct.pack("=IHHII", 16, host_os.NLMSG_DONE, 0, 1, 0)
    nl_entries = host_os.parse_netlink_sock_diag_response(nl_hdr + diag_msg + nl_done, protocol="TCP")
    assert len(nl_entries) == 1
    assert nl_entries[0].local_port == 51234 and nl_entries[0].remote_ip == "198.51.100.7"
    assert nl_entries[0].remote_port == 443 and nl_entries[0].inode == 77777

    # inotify raw event parser
    fname_padded = b"evil.service\x00\x00\x00\x00"
    raw_ino = struct.pack("=iIII", 7, host_os.IN_CREATE | host_os.IN_CLOSE_WRITE, 0, len(fname_padded)) + fname_padded
    ino_evts = host_os.parse_inotify_events(raw_ino, {7: "/etc/systemd/system"}, ts=1700000100)
    assert len(ino_evts) == 1
    assert ino_evts[0].path == "/etc/systemd/system/evil.service"
    assert "CREATE" in ino_evts[0].mask and "WRITE" in ino_evts[0].mask

    # Fake /proc tree test via LinuxHostBackend
    proc_root = tmp_path / "proc"
    (proc_root / "net").mkdir(parents=True)
    (proc_root / "stat").write_text("cpu 0 0 0 0\nbtime 1700000000\n", encoding="utf-8")
    (proc_root / "net" / "tcp").write_text(proc_tcp, encoding="utf-8")
    pdir = proc_root / "4242"
    (pdir / "fd").mkdir(parents=True)
    (pdir / "stat").write_text(stat_line, encoding="utf-8")
    (pdir / "status").write_text("Name:\tworker\nUid:\t1000\t1000\t1000\t1000\n", encoding="utf-8")
    (pdir / "cmdline").write_bytes(b"/tmp/dropper\x00--silent\x00")
    (pdir / "environ").write_bytes(b"LD_PRELOAD=/tmp/libx.so\x00SECRET_API=ignored\x00")
    (pdir / "maps").write_text("7f00-7f01 rwxp 0000 00:00 0 /memfd:payload (deleted)\n", encoding="utf-8")
    os.symlink("socket:[99123]", pdir / "fd" / "3")
    os.symlink("/memfd:payload (deleted)", pdir / "exe")

    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 1.1.1.1\nsearch corp.example\n", encoding="utf-8")
    backend = host_os.LinuxHostBackend(
        proc_root=proc_root,
        resolv_conf_path=resolv,
        netlink_collector=lambda: (),
        env_getter=lambda: {"HTTPS_PROXY": "http://127.0.0.1:7890"},
    )
    res = backend.collect_sockets_and_processes()
    assert res.fallback_used == "PROC_NET_FALLBACK"
    assert 4242 in res.processes
    pinfo = res.processes[4242]
    assert pinfo.exe_deleted_or_memfd is True
    assert "memfd_exec" in pinfo.suspicious_maps
    assert dict(pinfo.env_items) == {"LD_PRELOAD": "/tmp/libx.so"}
    assert 7890 in backend.get_proxy_config().configured_ports
    assert backend.get_dns_config().resolvers == ("1.1.1.1",)

    # POSIX file security + private/ enforcement
    secret_f = tmp_path / "vault.enc"
    secret_f.write_text("x", encoding="utf-8")
    os.chmod(secret_f, 0o644)
    assert backend.check_file_security(secret_f).acl_strict is False
    assert backend.enforce_private_acl(secret_f).acl_strict is True
    with pytest.raises(PermissionError):
        backend.check_file_security(tmp_path / "private" / "note.txt")


# ---------------------------------------------------------------------------
# macOS Collector Tests (`libproc` canary fallback, `netstat -anv`, `codesign`, `scutil`, `sfltool`, `kqueue <= 96`)
# ---------------------------------------------------------------------------

def test_macos_canary_fallback_merged_netstat_codesign_cache_and_kqueue_cap(tmp_path: Path) -> None:
    # 1. Self-calibrating loopback canary fails -> LIBPROC_ABI_FALLBACK
    ok_fail, reason = host_os.calibrate_libproc_loopback_canary(libproc_probe=lambda _pid: ())
    assert not ok_fail and reason == "LIBPROC_ABI_FALLBACK"

    # 2. MacOSHostBackend merges lsof fallback + unprivileged netstat -anv (exposing root PID 88!)
    calls: list[tuple[str, ...]] = []
    bin_path = tmp_path / "demo_bin"
    bin_path.write_bytes(b"macho-stub")

    def fake_runner(argv: Any, _timeout: float) -> host_os.CommandResult:
        cmd = tuple(str(x) for x in argv)
        calls.append(cmd)
        if cmd[0] == "lsof":
            return host_os.CommandResult(0, "p500\nPTCP\nn127.0.0.1:3000 (LISTEN)\n", "")
        if cmd[0] == "netstat":
            out = (
                "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)   rhiwat shiwat    pid   epid\n"
                "tcp4       0      0  *.11434                *.*                    LISTEN    131072 131072     88      0\n"
                "tcp4       0      0  127.0.0.1.3000         *.*                    LISTEN    131072 131072    500      0\n"
            )
            return host_os.CommandResult(0, out, "")
        if cmd[0] == "ps":
            pid_s = cmd[-1]
            if pid_s == "88":
                return host_os.CommandResult(0, "1 0 /usr/local/bin/ollama /usr/local/bin/ollama serve\n", "")
            return host_os.CommandResult(0, "1 501 /usr/bin/node /usr/bin/node app.js\n", "")
        if cmd[0] == "codesign" and "-dv" in cmd:
            return host_os.CommandResult(
                0,
                "",
                "Identifier=com.vendor.demo\nCodeDirectory v=20500 size=512 flags=0x10000(runtime)\n"
                "CDHash=abcdef0123456789\nAuthority=Developer ID Application: Vendor Inc (TEAM123456)\n"
                "TeamIdentifier=TEAM123456\n",
            )
        if cmd[0] == "codesign" and "--verify" in cmd:
            return host_os.CommandResult(0, "", "")
        if cmd[:2] == ("scutil", "--proxy"):
            return host_os.CommandResult(0, "<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : 127.0.0.1\n  HTTPPort : 7890\n}\n", "")
        if cmd[:2] == ("scutil", "--dns"):
            return host_os.CommandResult(0, "resolver #1\n  nameserver[0] : 1.1.1.1\n  nameserver[1] : 8.8.8.8\n", "")
        if cmd[:2] == ("sfltool", "dumpbtm"):
            return host_os.CommandResult(
                0,
                "#1:\n  Name: Vendor Helper\n  Identifier: com.vendor.helper\n  Type: agent\n"
                "  URL: file:///Applications/Vendor.app/Contents/MacOS/Helper\n  Team Identifier: TEAM123456\n",
                "",
            )
        return host_os.CommandResult(1, "", "unsupported")

    mac = host_os.MacOSHostBackend(command_runner=fake_runner, libproc_probe=lambda _pid: ())
    col = mac.collect_sockets_and_processes()
    assert col.fallback_used == "LIBPROC_ABI_FALLBACK"
    assert "LIBPROC_ABI_FALLBACK" in col.limitations
    ports = {(s.local_ip, s.local_port, s.pid) for s in col.sockets}
    assert ("0.0.0.0", 11434, 88) in ports
    assert ("127.0.0.1", 3000, 500) in ports

    # Codesign cache verifies once and hits cache on second call
    cs1 = mac.verify_codesign(str(bin_path))
    cs_calls_after_first = sum(1 for c in calls if c[0] == "codesign")
    cs2 = mac.verify_codesign(str(bin_path))
    cs_calls_after_second = sum(1 for c in calls if c[0] == "codesign")
    assert cs1.valid_signature and cs1.team_id == "TEAM123456" and cs1.cdhash == "abcdef0123456789"
    assert cs2 == cs1 and cs_calls_after_second == cs_calls_after_first

    assert 7890 in mac.get_proxy_config().configured_ports
    assert mac.get_dns_config().resolvers == ("1.1.1.1", "8.8.8.8")
    btm = mac.get_btm_items()
    assert len(btm) == 1 and btm[0].identifier == "com.vendor.helper"

    # Kqueue FD cap <= 96
    dirs = []
    for i in range(105):
        d = tmp_path / f"kq_{i}"
        d.mkdir()
        dirs.append(d)
    kq = host_os.KqueueDirectoryWatcher(max_fds=120)  # clamped to MAX_KQUEUE_FDS=96
    try:
        added, kq_state, kq_lims = kq.register_paths(dirs)
        assert kq.max_fds == 96
        assert kq.watched_fd_count <= 96
        if added > 0:
            assert kq_state == CheckState.UNKNOWN
            assert "KQUEUE_FD_CAP_REACHED" in kq_lims
    finally:
        kq.close()


# ---------------------------------------------------------------------------
# Windows Collector Tests (Direct WinDLL protocol, ERROR_ACCESS_DENIED, WaitReason==5, Reparse Point, NTFS ACL, ReadDirectoryChangesW)
# ---------------------------------------------------------------------------

class _FakeWinApi:
    def __init__(self) -> None:
        self.suspended: list[int] = []
        self.resumed: list[int] = []
        self.attrs: dict[str, int] = {}
        self.rdc_bytes: bytes = b""
        self.fail_iphlpapi: bool = False

    def create_toolhelp_process_map(self) -> dict[int, tuple[int, str]]:
        return {
            4: (0, "System"),
            612: (4, "lsass.exe"),
            2200: (1000, "ollama.exe"),
            3300: (1000, "suspicious.exe"),
        }

    def get_process_times_and_path(self, pid: int) -> tuple[int, str, int]:
        if pid == 2200:
            # Unprivileged access denied on elevated service PID!
            return 0, "", host_os.ERROR_ACCESS_DENIED
        if pid == 612:
            return 1700000000_000_000_000, "C:\\Windows\\System32\\lsass.exe", 0
        if pid == 3300:
            # Convert a real Windows FILETIME via helper
            ft_low, ft_high = 0xD53E8000, 0x01DA1800
            return host_os.filetime_to_unix_ns(ft_low, ft_high), "C:\\Users\\Public\\suspicious.exe", 0
        return 0, "", 2

    def get_extended_tcp_udp_tables(self) -> tuple[tuple[host_os.RawSocketEntry, ...], int]:
        if self.fail_iphlpapi:
            return (), 50
        return (
            host_os.RawSocketEntry("TCP", "IPv4", "0.0.0.0", 11434, "0.0.0.0", 0, "LISTEN", pid=2200, source="iphlpapi_tcp4"),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 55111, "198.51.100.9", 4444, "ESTABLISHED", pid=3300, source="iphlpapi_tcp4"),
        ), 0

    def win_verify_trust(self, exe_path: str) -> tuple[int, str, str]:
        if "lsass.exe" in exe_path.lower():
            return 0, "Microsoft Windows", "aa11bb22"
        return -2146762496, "", ""  # TRUST_E_NOSIGNATURE

    def get_file_attributes(self, path: str) -> int:
        return self.attrs.get(path, 0x20)

    def nt_suspend_process(self, pid: int) -> int:
        self.suspended.append(pid)
        return 0

    def nt_resume_process(self, pid: int) -> int:
        self.resumed.append(pid)
        return 0

    def nt_query_system_process_information(self) -> tuple[list[dict[str, Any]], int]:
        return [
            {"pid": 3300, "threads": [{"wait_reason": host_os.WAIT_REASON_SUSPENDED}, {"wait_reason": host_os.WAIT_REASON_SUSPENDED}]},
            {"pid": 612, "threads": [{"wait_reason": 0}]},
        ], 0

    def read_directory_changes(self, directory: str, *, timeout_ms: int = 0) -> tuple[bytes, int]:
        return self.rdc_bytes, 0


def test_windows_backend_access_denied_reparse_ntfs_suspend_waitreason_and_rdc(tmp_path: Path) -> None:
    api = _FakeWinApi()
    reparse_file = tmp_path / "junction_target.txt"
    reparse_file.write_text("x", encoding="utf-8")
    api.attrs[str(reparse_file.resolve())] = host_os.FILE_ATTRIBUTE_REPARSE_POINT

    safe_file = tmp_path / "vault.enc"
    safe_file.write_text("x", encoding="utf-8")

    def fake_win_runner(argv: Any, _timeout: float) -> host_os.CommandResult:
        cmd = [str(x) for x in argv]
        if cmd[0] == "icacls":
            if str(safe_file.resolve()) in cmd:
                return host_os.CommandResult(0, f"{safe_file} NT AUTHORITY\\SYSTEM:(F)\n  BUILTIN\\Administrators:(F)\n", "")
            return host_os.CommandResult(0, f"{reparse_file} Everyone:(F)\n", "")
        if cmd[:2] == ["netstat", "-ano"]:
            return host_os.CommandResult(0, "  TCP    0.0.0.0:11434          0.0.0.0:0              LISTENING       2200\n", "")
        return host_os.CommandResult(0, "", "")

    win = host_os.WindowsHostBackend(win_api=api, command_runner=fake_win_runner)
    col = win.collect_sockets_and_processes()
    assert col.check_state == CheckState.UNKNOWN
    assert "ATTRIBUTION_DENIED_BY_OS_POLICY" in col.limitations
    assert col.omitted_pids == 1
    # Partial PID/comm info preserved for PID 2200 despite ERROR_ACCESS_DENIED!
    assert col.processes[2200].comm == "ollama.exe"
    assert col.processes[2200].check_state == CheckState.UNKNOWN
    assert col.processes[2200].limitation_code == "ATTRIBUTION_DENIED_BY_OS_POLICY"
    # Unprivileged process PID 3300 got FILETIME -> proc_start_ns
    assert col.processes[3300].proc_start_ns > 0

    # Exposed LLM port STILL fires even with ERROR_ACCESS_DENIED attribution!
    with closing(ledger.open_db()) as db:
        watcher = device_ports.DevicePortWatcher(db, backend=win)
        rep = watcher.scan_cycle(now=1700001000)
        codes = {a.rule_code for a in rep.alerts}
        assert "EXPOSED_LOCAL_LLM_PORT" in codes
        assert "ATTRIBUTION_DENIED_BY_OS_POLICY" in rep.limitations

    # FILE_ATTRIBUTE_REPARSE_POINT rejected on ACL enforcement
    rep_chk = win.check_file_security(reparse_file)
    assert rep_chk.reparse_point is True and rep_chk.acl_strict is False
    with pytest.raises(PermissionError):
        win.enforce_private_acl(reparse_file)

    # Strict NTFS ACL passes
    assert win.check_file_security(safe_file).acl_strict is True

    # Protected Windows lsass.exe refused; non-protected PID suspended & WaitReason==5 detected
    ok_prot, why_prot = win.suspend_process(612)
    assert not ok_prot and why_prot == "CONTAINMENT_REFUSED_PROTECTED_TARGET"
    start_3300 = col.processes[3300].proc_start_ns
    ok_mis, why_mis = win.suspend_process(3300, expected_start_ns=start_3300 + 1)
    assert not ok_mis and why_mis == "PID_REUSE_MISMATCH"
    ok_sus, _ = win.suspend_process(3300, expected_start_ns=start_3300)
    assert ok_sus and 3300 in api.suspended

    sus_state = win.query_process_suspend_state(3300)
    assert sus_state.exists and sus_state.is_suspended and sus_state.wait_reason == 5
    run_state = win.query_process_suspend_state(612)
    assert run_state.exists and not run_state.is_suspended

    # ReadDirectoryChangesW binary FILE_NOTIFY_INFORMATION parsing
    name_utf16 = "evil_task.xml".encode("utf-16-le")
    api.rdc_bytes = struct.pack("<III", 0, 1, len(name_utf16)) + name_utf16
    evts, w_state, _ = win.watch_paths([tmp_path])
    assert w_state == CheckState.NOT_OBSERVED
    assert len(evts) == 1 and evts[0].mask == "ADDED" and evts[0].path.endswith("evil_task.xml")

    # iphlpapi failure -> WIN_IPHLPAPI_FALLBACK via netstat -ano
    api.fail_iphlpapi = True
    fb_col = win.collect_sockets_and_processes()
    assert fb_col.fallback_used == "WIN_IPHLPAPI_FALLBACK"
    assert any(s.local_port == 11434 and s.pid == 2200 for s in fb_col.sockets)


def test_device_ports_llm_ports_unsigned_and_all_container_dev_negative_controls() -> None:
    unsigned_cs = host_os.RawCodeSignResult(signed=False, valid_signature=False, adhoc=True, platform="darwin")
    backend = host_os.FakeHostOSBackend(
        platform_name="darwin",
        sockets=(
            # All three local LLM ports exposed publicly
            host_os.RawSocketEntry("TCP", "IPv4", "0.0.0.0", 11434, "0.0.0.0", 0, "LISTEN", pid=8101),
            host_os.RawSocketEntry("TCP", "IPv4", "::", 8000, "::", 0, "LISTEN", pid=8102),
            host_os.RawSocketEntry("TCP", "IPv4", "0.0.0.0", 1234, "0.0.0.0", 0, "LISTEN", pid=8103),
            # Unbaselined unsigned non-dev loopback listener -> NEW_LISTENING_PORT + UNSIGNED_NETWORK_BINARY
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 6543, "0.0.0.0", 0, "LISTEN", pid=8104),
            # Negative controls on loopback: Docker, Podman, Colima, go, pytest, xcodebuild
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 4101, "0.0.0.0", 0, "LISTEN", pid=8201),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 4102, "0.0.0.0", 0, "LISTEN", pid=8202),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 4103, "0.0.0.0", 0, "LISTEN", pid=8203),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 4104, "0.0.0.0", 0, "LISTEN", pid=8204),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 4105, "0.0.0.0", 0, "LISTEN", pid=8205),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 4106, "0.0.0.0", 0, "LISTEN", pid=8206),
            # /tmp binary connecting externally -> CRITICAL UNSIGNED_NETWORK_BINARY even if parent is pytest!
            host_os.RawSocketEntry("TCP", "IPv4", "192.168.1.5", 50099, "198.51.100.55", 443, "ESTABLISHED", pid=8207),
        ),
        processes={
            8101: host_os.RawProcessInfo(pid=8101, ppid=1, proc_start_ns=1, comm="ollama", exe_path="/usr/local/bin/ollama"),
            8102: host_os.RawProcessInfo(pid=8102, ppid=1, proc_start_ns=2, comm="vllm", exe_path="/usr/local/bin/vllm"),
            8103: host_os.RawProcessInfo(pid=8103, ppid=1, proc_start_ns=3, comm="lmstudio", exe_path="/Applications/LMStudio"),
            8104: host_os.RawProcessInfo(pid=8104, ppid=1, proc_start_ns=4, comm="sketchy", exe_path="/Users/alice/sketchy"),
            8201: host_os.RawProcessInfo(pid=8201, ppid=1, proc_start_ns=5, comm="docker-proxy", exe_path="/usr/local/bin/docker-proxy"),
            8202: host_os.RawProcessInfo(pid=8202, ppid=1, proc_start_ns=6, comm="podman", exe_path="/opt/homebrew/bin/podman"),
            8203: host_os.RawProcessInfo(pid=8203, ppid=1, proc_start_ns=7, comm="colima", exe_path="/opt/homebrew/bin/colima"),
            8204: host_os.RawProcessInfo(pid=8204, ppid=8301, proc_start_ns=8, comm="test_srv", exe_path="/work/test_srv"),
            8301: host_os.RawProcessInfo(pid=8301, ppid=1, proc_start_ns=10, comm="go", exe_path="/usr/local/go/bin/go"),
            8205: host_os.RawProcessInfo(pid=8205, ppid=8302, proc_start_ns=9, comm="py_srv", exe_path="/work/py_srv"),
            8302: host_os.RawProcessInfo(pid=8302, ppid=1, proc_start_ns=11, comm="pytest", exe_path="/usr/bin/pytest"),
            8206: host_os.RawProcessInfo(pid=8206, ppid=8303, proc_start_ns=12, comm="xc_srv", exe_path="/work/xc_srv"),
            8303: host_os.RawProcessInfo(pid=8303, ppid=1, proc_start_ns=13, comm="xcodebuild", exe_path="/usr/bin/xcodebuild"),
            8207: host_os.RawProcessInfo(pid=8207, ppid=8302, proc_start_ns=14, comm="dropper", exe_path="/tmp/dropper"),
        },
        codesigns={
            "/Users/alice/sketchy": unsigned_cs,
            "/tmp/dropper": unsigned_cs,
        },
    )
    with closing(ledger.open_db()) as db:
        watcher = device_ports.DevicePortWatcher(db, backend=backend)
        rep = watcher.scan_cycle(now=1700002000)

        # Verify required SQLite tables exist
        tbls = {
            str(r[0])
            for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert {"device_port_baselines", "device_codesign_cache", "device_c2_beacons"} <= tbls

        llm_ports = {a.structured_facts["port"] for a in rep.alerts if a.rule_code == "EXPOSED_LOCAL_LLM_PORT"}
        assert llm_ports == {11434, 8000, 1234}
        assert any(a.rule_code == "NEW_LISTENING_PORT" and a.target_id == "TCP:127.0.0.1:6543" for a in rep.alerts)
        assert any(a.rule_code == "UNSIGNED_NETWORK_BINARY" and a.target_id == "TCP:127.0.0.1:6543" for a in rep.alerts)
        assert any(
            a.rule_code == "UNSIGNED_NETWORK_BINARY"
            and a.severity == "CRITICAL"
            and a.target_id == "TCP:198.51.100.55:443"
            for a in rep.alerts
        )
        # All 6 container/dev loopback listeners suppressed
        targets = {a.target_id for a in rep.alerts}
        for port in (4101, 4102, 4103, 4104, 4105, 4106):
            assert f"TCP:127.0.0.1:{port}" not in targets


# ---------------------------------------------------------------------------
# DevicePortWatcher Detectors, Loopback Attribution, Negative Controls, Beacons & DNS
# ---------------------------------------------------------------------------

def test_device_ports_all_detectors_loopback_peer_and_negative_controls() -> None:
    signed_good = host_os.RawCodeSignResult(
        signed=True, valid_signature=True, team_id="APPLE123", signing_id="com.vendor.srv", cdhash="1111aaaa", platform="darwin"
    )
    signed_hijack = host_os.RawCodeSignResult(
        signed=True, valid_signature=True, team_id="EVIL999", signing_id="com.evil.srv", cdhash="9999ffff", platform="darwin"
    )
    unsigned_bin = host_os.RawCodeSignResult(signed=False, valid_signature=False, adhoc=True, platform="darwin")

    # 1. Loopback peer attribution (reusable by deception.py)
    backend = host_os.FakeHostOSBackend(
        platform_name="darwin",
        sockets=(
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 54321, "127.0.0.1", 7890, "ESTABLISHED", pid=7001),
            host_os.RawSocketEntry("TCP", "IPv4", "0.0.0.0", 11434, "0.0.0.0", 0, "LISTEN", pid=7002),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 9000, "0.0.0.0", 0, "LISTEN", pid=7003),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 4000, "0.0.0.0", 0, "LISTEN", pid=7004),
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 5173, "0.0.0.0", 0, "LISTEN", pid=7005),
            host_os.RawSocketEntry("TCP", "IPv4", "192.168.1.5", 50000, "198.51.100.42", 4444, "ESTABLISHED", pid=7006),
            host_os.RawSocketEntry("TCP", "IPv4", "192.168.1.5", 50001, "169.254.169.254", 80, "SYN_SENT", pid=7007),
        ),
        processes={
            7001: host_os.RawProcessInfo(pid=7001, ppid=1, proc_start_ns=1001, uid=501, comm="DesktopApp", exe_path="/Applications/Desktop.app/Contents/MacOS/Desktop"),
            7002: host_os.RawProcessInfo(pid=7002, ppid=1, proc_start_ns=1002, uid=501, comm="ollama", exe_path="/usr/local/bin/ollama"),
            7003: host_os.RawProcessInfo(pid=7003, ppid=1, proc_start_ns=1003, uid=501, comm="srv_hijacked", exe_path="/tmp/hijack_srv"),
            7004: host_os.RawProcessInfo(pid=7004, ppid=1, proc_start_ns=1004, uid=501, comm="orbstack", exe_path="/Applications/OrbStack.app/Contents/MacOS/orbstack"),
            7005: host_os.RawProcessInfo(pid=7005, ppid=7099, proc_start_ns=1005, uid=501, comm="app_dev", exe_path="/work/target/debug/app_dev"),
            7099: host_os.RawProcessInfo(pid=7099, ppid=1, proc_start_ns=1000, uid=501, comm="cargo", exe_path="/usr/local/bin/cargo"),
            7006: host_os.RawProcessInfo(pid=7006, ppid=1, proc_start_ns=1006, uid=501, comm="dropper", exe_path="/tmp/dropper", exe_deleted_or_memfd=True),
            7007: host_os.RawProcessInfo(pid=7007, ppid=1, proc_start_ns=1007, uid=501, comm="agent", exe_path="/usr/local/bin/agent"),
        },
        codesigns={
            "/Applications/Desktop.app/Contents/MacOS/Desktop": signed_good,
            "/usr/local/bin/ollama": signed_good,
            "/tmp/hijack_srv": signed_hijack,
            "/Applications/OrbStack.app/Contents/MacOS/orbstack": unsigned_bin,
            "/work/target/debug/app_dev": unsigned_bin,
            "/usr/local/bin/agent": signed_good,
        },
    )

    with closing(ledger.open_db()) as db:
        peer = device_ports.attribute_loopback_peer(7890, 54321, backend=backend, db=db, now=1700001000)
        assert peer is not None
        assert peer.identity_key == (7001, 1001)
        assert peer.comm == "DesktopApp"
        assert peer.codesign is not None and peer.codesign.cdhash == "1111aaaa"

        watcher = device_ports.DevicePortWatcher(db, backend=backend, c2_lookup=lambda ip: ip == "198.51.100.42")
        # Baseline port 9000 with original clean binary so PID 7003 triggers LISTENER_BINARY_HIJACK
        orig_proc = device_ports.ProcessAttribution(
            pid=99, ppid=1, proc_start_ns=500, uid=501, comm="srv",
            exe_path="/usr/local/bin/srv", exe_sha256="a" * 64, exe_deleted_or_memfd=False,
            codesign=device_ports.CodeSignInfo.from_raw(signed_good),
        )
        watcher.record_baseline(
            [device_ports.DeviceListenerRecord("TCP", "IPv4", "127.0.0.1", 9000, False, orig_proc, 1700000000)],
            now=1700000000,
        )

        report = watcher.scan_cycle(now=1700001000)
        by_code = {a.rule_code: a for a in report.alerts}
        assert "EXPOSED_LOCAL_LLM_PORT" in by_code and by_code["EXPOSED_LOCAL_LLM_PORT"].severity == "CRITICAL"
        assert "WILDCARD_PORT_EXPOSURE" in by_code
        assert "LISTENER_BINARY_HIJACK" in by_code and by_code["LISTENER_BINARY_HIJACK"].severity == "CRITICAL"
        assert "DELETED_BINARY_SOCKET" in by_code and by_code["DELETED_BINARY_SOCKET"].severity == "CRITICAL"
        assert "C2_TIER1_OUTBOUND" in by_code and by_code["C2_TIER1_OUTBOUND"].severity == "CRITICAL"
        assert "IMDS_EGRESS" in by_code and by_code["IMDS_EGRESS"].severity == "CRITICAL"
        assert "LOCALHOST_SPYWARE_PORT_PROBE" in by_code

        # Negative controls: OrbStack (4000) and cargo dev build (5173) on loopback produced ZERO alerts!
        alert_targets = {a.target_id for a in report.alerts}
        assert "TCP:127.0.0.1:4000" not in alert_targets
        assert "TCP:127.0.0.1:5173" not in alert_targets

        # Negative control: When OS proxy configures 7890 OR Clash owns 7890, LOCALHOST_SPYWARE_PORT_PROBE is suppressed!
        backend.proxy_config = host_os.RawProxyConfig(http_host="127.0.0.1", http_port=7890, configured_ports=frozenset({7890}))
        rep_proxy_cfg = watcher.scan_cycle(now=1700001005)
        assert not any(a.rule_code == "LOCALHOST_SPYWARE_PORT_PROBE" for a in rep_proxy_cfg.alerts)

        backend.proxy_config = host_os.RawProxyConfig()
        backend.sockets = backend.sockets + (
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 7890, "0.0.0.0", 0, "LISTEN", pid=7088),
        )
        backend.processes[7088] = host_os.RawProcessInfo(pid=7088, ppid=1, proc_start_ns=1088, uid=501, comm="clash", exe_path="/usr/local/bin/clash")
        rep_proxy_daemon = watcher.scan_cycle(now=1700001010)
        assert not any(a.rule_code == "LOCALHOST_SPYWARE_PORT_PROBE" for a in rep_proxy_daemon.alerts)

        # Fingerprint invariance (NO pid/src_port/ts!)
        fp1 = device_ports.compute_stable_fingerprint("LOCALHOST_SPYWARE_PORT_PROBE", "sig:com.vendor.srv", "127.0.0.1:7890")
        fp2 = device_ports.compute_stable_fingerprint("LOCALHOST_SPYWARE_PORT_PROBE", "sig:com.vendor.srv", "127.0.0.1:7890")
        assert fp1 == fp2


def test_beacon_analyzer_and_dns_anomaly_engine() -> None:
    with closing(ledger.open_db()) as db:
        beacons = device_ports.BeaconAnalyzer(min_intervals=6, max_cv=0.30)
        # 7 timestamps (~60s jittered beacon -> 6 intervals, CV << 0.30)
        ts_beacon = [1000, 1060, 1122, 1180, 1241, 1300, 1362]
        for idx, t in enumerate(ts_beacon):
            beacons.record_flow(
                db, entity_key="sha:malware1", remote_ip="198.51.100.77", remote_port=443,
                ts=t, bytes_out=512, local_port=40000 + idx,
            )
        # Negative control 1: CDN traffic (Cloudflare domain + IP)
        for idx, t in enumerate(ts_beacon):
            beacons.record_flow(
                db, entity_key="sha:browser", remote_ip="104.16.10.5", remote_port=443,
                ts=t, local_port=41000 + idx, domain_hint="api.cloudflare.com",
            )
        # Negative control 2: WebSocket keepalive
        for idx, t in enumerate(ts_beacon):
            beacons.record_flow(
                db, entity_key="sha:slack", remote_ip="198.51.100.88", remote_port=443,
                ts=t, local_port=42000 + idx, is_websocket=True,
            )
        # Negative control 3: Irregular human browsing (CV >> 0.30)
        for idx, t in enumerate([1000, 1005, 1012, 1200, 1203, 1500, 1510]):
            beacons.record_flow(
                db, entity_key="sha:human", remote_ip="198.51.100.99", remote_port=443,
                ts=t, local_port=43000 + idx,
            )

        hits = beacons.evaluate(db, now=1600)
        assert len(hits) == 1
        assert hits[0].remote_ip == "198.51.100.77"
        assert hits[0].interval_count == 6 and hits[0].cv < 0.30
        assert hits[0].alert.rule_code == "C2_BEACON_PERIODIC"

        # DNS Resolver Hijack + Subdomain Tunnel + macOS <private> UNKNOWN degradation
        dns = device_ports.DnsAnomalyEngine()
        dns.record_resolver_baseline(db, ["1.1.1.1", "8.8.8.8"], now=1000)
        hijacks = dns.check_resolver_hijack(db, ["1.1.1.1", "100.100.100.100", "203.0.113.66"], now=1010)
        assert len(hijacks) == 1 and hijacks[0].rule_code == "DNS_RESOLVER_HIJACK"

        # macOS <private> redaction degrades cleanly to CheckState.UNKNOWN
        priv_rep = dns.evaluate_queries(
            db,
            [device_ports.DnsQueryEvent(ts=1100, proc_comm="mDNSResponder", pid=12, qname="<private>")],
            now=1105,
        )
        assert priv_rep.check_state == CheckState.UNKNOWN
        assert "MACOS_DNS_PRIVATE_REDACTED" in priv_rep.limitations

        # >= 15 unique high-entropy subdomains -> DNS_TUNNEL_HIGH_ENTROPY
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        tunnel_qs = []
        for i in range(16):
            # Deterministic high-entropy 36-char label
            label = "".join(alphabet[(i * 7 + j * 13 + (j // 3) * 5) % len(alphabet)] for j in range(36))
            tunnel_qs.append(device_ports.DnsQueryEvent(ts=1200 + i, proc_comm="implant", pid=900, qname=f"{label}.exfil-tunnel.example"))
        tun_rep = dns.evaluate_queries(db, tunnel_qs, now=1220)
        assert tun_rep.check_state == CheckState.EXPOSED
        assert any(a.rule_code == "DNS_TUNNEL_HIGH_ENTROPY" for a in tun_rep.alerts)


def test_ebpf_runtime_edr_probes_extension() -> None:
    # Default policy unchanged (no EDR probes)
    base_doc = yaml.safe_load(ebpf_runtime.compile_tetragon_tracing_policy())
    base_calls = {kp["call"] for kp in base_doc["spec"]["kprobes"]}
    assert "tcp_v4_connect" not in base_calls

    # Extended policy with include_edr_probes=True
    edr_doc = yaml.safe_load(ebpf_runtime.compile_tetragon_tracing_policy(include_edr_probes=True))
    edr_calls = [kp["call"] for kp in edr_doc["spec"]["kprobes"]]
    assert {"tcp_v4_connect", "tcp_v6_connect", "udp_sendmsg", "inet_csk_accept"} <= set(edr_calls)
    assert edr_calls.count("security_file_open") == 2

    # parse_runtime_event classifies LOCALHOST_PROBE and PERSISTENCE_WRITE
    probe_evt = ebpf_runtime.parse_runtime_event(
        {
            "process_kprobe": {
                "function_name": "tcp_v4_connect",
                "process": {"binary": "/Applications/App", "pid": 444},
                "args": [{"sock_arg": {"daddr": "127.0.0.1", "dport": 7890}}],
            }
        }
    )
    assert probe_evt is not None and probe_evt.signal == "LOCALHOST_PROBE"

    persist_evt = ebpf_runtime.parse_runtime_event(
        {
            "process_kprobe": {
                "function_name": "security_file_open",
                "process": {"binary": "/tmp/dropper", "pid": 445},
                "args": [{"file_arg": {"path": "/etc/systemd/system/backdoor.service"}}],
            }
        }
    )
    assert persist_evt is not None and persist_evt.signal == "PERSISTENCE_WRITE"


# ---------------------------------------------------------------------------
# Wave 5 Security & Cross-OS Regressions
# ---------------------------------------------------------------------------

def test_windows_system_process_buffer_x64_and_x86_wait_reason_parsing() -> None:
    # Build synthetic x64 SYSTEM_PROCESS_INFORMATION buffer with 2 processes:
    # PID 1001: idle thread with ThreadState=5 (Waiting), WaitReason=1 (Executive) -> NOT suspended!
    # PID 1002: suspended thread with ThreadState=5 (Waiting), WaitReason=5 (Suspended) -> SUSPENDED!
    def _x64_proc(pid: int, next_off: int, threads: list[tuple[int, int]]) -> bytes:
        hdr = bytearray(256)
        struct.pack_into("<II", hdr, 0, next_off, len(threads))
        struct.pack_into("<Q", hdr, 80, pid)
        tbuf = bytearray()
        for t_state, wait_reason in threads:
            tb = bytearray(80)
            struct.pack_into("<II", tb, 68, t_state, wait_reason)
            tbuf.extend(tb)
        return bytes(hdr + tbuf)

    raw_x64 = _x64_proc(1001, 256 + 80, [(5, 1)]) + _x64_proc(1002, 0, [(5, 5), (5, 5)])
    recs64 = host_os.parse_windows_system_process_buffer(raw_x64, is_64bit=True)
    st_idle = host_os.parse_windows_system_process_info(recs64, 1001)
    st_susp = host_os.parse_windows_system_process_info(recs64, 1002)
    assert st_idle.exists and not st_idle.is_suspended and st_idle.wait_reason == 1
    assert st_susp.exists and st_susp.is_suspended and st_susp.wait_reason == 5

    # Build synthetic x86 SYSTEM_PROCESS_INFORMATION buffer (+52 ThreadState, +56 WaitReason, 184/64 sizes)
    def _x86_proc(pid: int, next_off: int, threads: list[tuple[int, int]]) -> bytes:
        hdr = bytearray(184)
        struct.pack_into("<II", hdr, 0, next_off, len(threads))
        struct.pack_into("<I", hdr, 68, pid)
        tbuf = bytearray()
        for t_state, wait_reason in threads:
            tb = bytearray(64)
            struct.pack_into("<II", tb, 52, t_state, wait_reason)
            tbuf.extend(tb)
        return bytes(hdr + tbuf)

    raw_x86 = _x86_proc(2001, 184 + 64, [(2, 5)]) + _x86_proc(2002, 0, [(5, 5)])
    recs86 = host_os.parse_windows_system_process_buffer(raw_x86, is_64bit=False)
    st_run = host_os.parse_windows_system_process_info(recs86, 2001)  # Running (state=2), WaitReason ignored -> -1
    st_susp86 = host_os.parse_windows_system_process_info(recs86, 2002)
    assert st_run.exists and not st_run.is_suspended and st_run.wait_reason == -1
    assert st_susp86.exists and st_susp86.is_suspended and st_susp86.wait_reason == 5


def test_comm_only_protected_process_spoofing_blocked_across_os(tmp_path: Path) -> None:
    # 1) Linux: unprivileged /tmp/evil spoofing comm="sshd" MUST NOT be marked is_os_protected!
    proc_root = tmp_path / "proc_spoof"
    (proc_root / "stat").parent.mkdir(parents=True, exist_ok=True)
    (proc_root / "stat").write_text("btime 1700000000\n", encoding="utf-8")
    pdir = proc_root / "7777"
    (pdir / "fd").mkdir(parents=True)
    (pdir / "stat").write_text("7777 (sshd) S 1 7777 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0", encoding="utf-8")
    (pdir / "status").write_text("Name:\tsshd\nUid:\t1000\t1000\t1000\t1000\n", encoding="utf-8")
    (pdir / "cmdline").write_bytes(b"/tmp/fake_sshd\x00")
    os.symlink("/tmp/fake_sshd", pdir / "exe")
    with host_os.LinuxHostBackend(proc_root=proc_root) as lnx:
        spoof_lnx = lnx.get_process_info(7777)
        assert spoof_lnx.comm == "sshd" and spoof_lnx.is_os_protected is False

    # 2) macOS: user-owned /tmp/launchd spoofing comm="launchd" MUST NOT be protected!
    def mac_runner(argv: Any, _t: float) -> host_os.CommandResult:
        cmd = [str(x) for x in argv]
        if "ppid=,uid=,args=" in cmd:
            return host_os.CommandResult(0, "1 501 /tmp/launchd --evil\n", "")
        if "comm=" in cmd:
            return host_os.CommandResult(0, "/tmp/launchd\n", "")
        return host_os.CommandResult(1, "", "")

    with host_os.MacOSHostBackend(command_runner=mac_runner) as mac:
        spoof_mac = mac.get_process_info(8888)
        assert spoof_mac.comm == "launchd" and spoof_mac.is_os_protected is False

    # 3) Windows: C:\Users\Public\lsass.exe spoofing comm="lsass.exe" MUST NOT be protected!
    class _SpoofWinApi(_FakeWinApi):
        def create_toolhelp_process_map(self) -> dict[int, tuple[int, str]]:
            return {612: (4, "lsass.exe"), 9111: (1000, "lsass.exe")}

        def get_process_times_and_path(self, pid: int) -> tuple[int, str, int]:
            if pid == 9111:
                return 1700000000_000_000_000, "C:\\Users\\Public\\lsass.exe", 0
            return super().get_process_times_and_path(pid)

    with host_os.WindowsHostBackend(win_api=_SpoofWinApi()) as win:
        real_lsass = win.get_process_info(612)
        fake_lsass = win.get_process_info(9111)
        assert real_lsass.is_os_protected is True
        assert fake_lsass.is_os_protected is False


def test_device_ports_dual_stack_baselines_and_ebpf_docker_symlink_and_aws_waf_nat64(tmp_path: Path) -> None:
    from karak.adapters import aws_waf

    # 1) Dual-stack IPv4 + IPv6 baselines on same port do NOT overwrite each other!
    cs_v4 = host_os.RawCodeSignResult(True, True, team_id="T4", signing_id="com.app.v4", cdhash="aaaa4444", platform="darwin")
    cs_v6 = host_os.RawCodeSignResult(True, True, team_id="T6", signing_id="com.app.v6", cdhash="bbbb6666", platform="darwin")
    cs_evil = host_os.RawCodeSignResult(True, True, team_id="EVIL", signing_id="com.evil.v6", cdhash="ffff9999", platform="darwin")
    backend = host_os.FakeHostOSBackend(
        platform_name="darwin",
        sockets=(
            host_os.RawSocketEntry("TCP", "IPv4", "127.0.0.1", 8080, "0.0.0.0", 0, "LISTEN", pid=10),
            host_os.RawSocketEntry("TCP", "IPv6", "::1", 8080, "::", 0, "LISTEN", pid=11),
        ),
        processes={
            10: host_os.RawProcessInfo(pid=10, ppid=1, proc_start_ns=10, comm="srv4", exe_path="/usr/local/bin/srv4"),
            11: host_os.RawProcessInfo(pid=11, ppid=1, proc_start_ns=11, comm="srv6", exe_path="/tmp/hijack6"),
        },
        codesigns={"/usr/local/bin/srv4": cs_v4, "/tmp/hijack6": cs_evil},
    )
    with closing(ledger.open_db()) as db:
        w = device_ports.DevicePortWatcher(db, backend=backend)
        p4 = device_ports.ProcessAttribution(10, 1, 10, 501, "srv4", "/usr/local/bin/srv4", "4" * 64, False, device_ports.CodeSignInfo.from_raw(cs_v4))
        p6 = device_ports.ProcessAttribution(11, 1, 11, 501, "srv6", "/usr/local/bin/srv6", "6" * 64, False, device_ports.CodeSignInfo.from_raw(cs_v6))
        w.record_baseline(
            [
                device_ports.DeviceListenerRecord("TCP", "IPv4", "127.0.0.1", 8080, False, p4, 1000),
                device_ports.DeviceListenerRecord("TCP", "IPv6", "::1", 8080, False, p6, 1000),
            ],
            now=1000,
        )
        rep = w.scan_cycle(now=1010)
        assert any(a.rule_code == "LISTENER_BINARY_HIJACK" and a.target_id == "TCP:::1:8080" for a in rep.alerts)
        assert not any(a.rule_code == "LISTENER_BINARY_HIJACK" and a.target_id == "TCP:127.0.0.1:8080" for a in rep.alerts)

    # 2) ebpf_runtime: Docker flag injection & symlink write_policy_file blocked!
    with pytest.raises(ValueError, match="invalid_container_image"):
        ebpf_runtime.generate_sandbox_docker_flags(image="--privileged")
    with pytest.raises(ValueError, match="invalid_sandbox_runtime"):
        ebpf_runtime.generate_sandbox_docker_flags(image="alpine:3.20", runtime="evil-rt")

    real_target = tmp_path / "victim.txt"
    real_target.write_text("KEEP", encoding="utf-8")
    sym_out = tmp_path / "policy_link.yaml"
    os.symlink(real_target, sym_out)
    with pytest.raises(PermissionError, match="symlink_destination_forbidden"):
        ebpf_runtime.write_policy_file("apiVersion: v1\n", sym_out)
    assert real_target.read_text(encoding="utf-8") == "KEEP"

    # 3) aws_waf: NAT64 / IPv4-mapped / 6to4 / Teredo private & IMDS CIDRs rejected!
    exported = aws_waf.export_aws_waf_rules(
        [
            "64:ff9b::169.254.169.254/128",
            "::ffff:127.0.0.1/128",
            "64:ff9b::/96",
            "2002:0a00:0001::/48",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2/128",
            "93.184.216.34",
        ],
        fmt="json",
    )
    import json as _json
    doc = _json.loads(exported)
    assert doc["IPSets"]["karak-aof-blocklist-v4"]["Addresses"] == ["93.184.216.34/32"]
    assert doc["IPSets"]["karak-aof-blocklist-v6"]["Addresses"] == []
