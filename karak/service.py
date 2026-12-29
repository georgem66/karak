"""Hardened OS service manifest generator & installer for Karak Always-Idle Guard & Patrol.

Generates least-privilege systemd (Linux), launchd (macOS), and Task Scheduler XML
(Windows, zero pywin32 dependency) definitions for running `karak guard --watch` or
`karak patrol --watch` continuously on boot with 0 idle model calls.
"""

from __future__ import annotations

import math
import os
import re
import secrets
import site
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from karak import surface

_SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
_FORBIDDEN_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_PRIVILEGE_PROFILES = frozenset({"unprivileged", "system_enforcer"})
_SERVICE_MODES = frozenset({"guard", "patrol"})

SYSTEM_ENFORCER_CAPABILITIES = "CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_KILL"
SYSTEM_ENFORCER_DEFAULT_RW_PATHS: tuple[str, ...] = (
    "/etc/nftables.d",
    "/etc/ssh/sshd_config.d",
    "/etc/sysctl.d",
    "/var/lib/karak",
)


@dataclass(frozen=True)
class ServiceConfig:
    service_name: str = "karak-guard"
    python_executable: str = ""
    targets: tuple[str, ...] = ()
    db_path: str = "/var/lib/karak/guard.sqlite"
    interval_seconds: float = 5.0
    auto_patch: bool = False
    user: str = "karak"
    working_directory: str = "/var/lib/karak"
    privilege_profile: str = "unprivileged"
    mode: str = "guard"
    server_mode: bool = False
    extra_read_write_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class SystemInstallPreflightResult:
    ok: bool
    reasons: tuple[str, ...]
    python_executable: str
    module_path: str


def _validate_clean_value(value: str, field_name: str) -> str:
    if not value or _FORBIDDEN_CONTROL_RE.search(value):
        raise ValueError(f"invalid_control_or_empty:{field_name}")
    if surface.is_private_path(value):
        raise PermissionError("private_path_forbidden")
    return value


def _validate_config(cfg: ServiceConfig) -> tuple[str, tuple[str, ...], str, str, float, str]:
    if not _SERVICE_NAME_RE.match(cfg.service_name):
        raise ValueError("invalid_service_name")
    if cfg.privilege_profile not in _PRIVILEGE_PROFILES:
        raise ValueError(f"invalid_privilege_profile:{cfg.privilege_profile}")
    if cfg.mode not in _SERVICE_MODES:
        raise ValueError(f"invalid_service_mode:{cfg.mode}")
    py = _validate_clean_value(cfg.python_executable or sys.executable, "python_executable")
    db = _validate_clean_value(cfg.db_path, "db_path")
    wd = _validate_clean_value(cfg.working_directory, "working_directory")
    user = _validate_clean_value(cfg.user, "user")
    if not re.match(r"^[a-zA-Z0-9._\\-]{1,64}$", user):
        raise ValueError("invalid_service_user")
    if not math.isfinite(cfg.interval_seconds) or cfg.interval_seconds < 0.5 or cfg.interval_seconds > 3600.0:
        raise ValueError("invalid_interval_seconds")
    clean_targets: list[str] = []
    for t in cfg.targets:
        clean_targets.append(_validate_clean_value(str(t), "target"))
    for p in cfg.extra_read_write_paths:
        _validate_clean_value(str(p), "extra_read_write_path")
    return py, tuple(clean_targets), db, wd, float(cfg.interval_seconds), user


def _is_under_path(candidate: str, ancestor: str) -> bool:
    if not candidate or not ancestor:
        return False
    norm_cand = os.path.normcase(os.path.normpath(candidate))
    norm_anc = os.path.normcase(os.path.normpath(ancestor))
    if norm_cand == norm_anc:
        return True
    sep = os.sep
    if not norm_anc.endswith(sep):
        norm_anc += sep
    return norm_cand.startswith(norm_anc)


def _looks_like_user_install_path(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    markers = (
        "/.local/",
        "/appdata/roaming/python/",
        "/appdata/local/programs/python/",
        "/library/python/",
    )
    if any(m in norm for m in markers):
        return True
    if norm.startswith("/users/") or norm.startswith("/home/"):
        return True
    return bool(re.match(r"^[a-z]:/users/", norm))


def _looks_like_temp_path(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    if norm.startswith(("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/", "/dev/shm/")):
        return True
    if norm in {"/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/dev/shm"}:
        return True
    return "/appdata/local/temp/" in norm or norm.startswith("c:/windows/temp/")


def _check_system_posix_trust(path_str: str, label: str, reasons: list[str]) -> None:
    p = Path(path_str)
    if p.is_symlink():
        reasons.append(f"symlink_{label}_forbidden_for_system_install")
    if not p.exists():
        return
    try:
        resolved = p.resolve(strict=True)
    except OSError:
        reasons.append(f"unresolvable_{label}_for_system_install")
        return
    if _looks_like_temp_path(str(resolved)):
        reasons.append(f"temp_dir_{label}_forbidden_for_system_install")
    if _looks_like_user_install_path(str(resolved)):
        reasons.append(f"user_owned_{label}_forbidden_for_system_install")
    if os.name == "posix":
        for entry in (resolved, *resolved.parents):
            try:
                st = os.stat(entry)
            except OSError:
                reasons.append(f"stat_failed_{label}_for_system_install")
                break
            mode = stat.S_IMODE(st.st_mode)
            if (mode & 0o022) != 0:
                reasons.append(f"writable_{label}_path_forbidden_for_system_install")
                break
            if st.st_uid != 0:
                reasons.append(f"non_root_owner_{label}_forbidden_for_system_install")
                break


def validate_system_install_preflight(
    python_executable: str = "",
    *,
    env: Mapping[str, str] | None = None,
    module_file: str | None = None,
    user_site: str | None = None,
    check_filesystem: bool = True,
) -> SystemInstallPreflightResult:
    """Validate that a --system / system_enforcer install does not rely on --user, PYTHONUSERBASE,
    temp directories, symlinks, or non-root/writable binaries."""
    py = _validate_clean_value(python_executable or sys.executable, "python_executable")
    mod_path = module_file if module_file is not None else str(Path(__file__).resolve())
    if mod_path:
        _validate_clean_value(mod_path, "module_file")
    env_map = os.environ if env is None else env
    reasons: list[str] = []

    py_user_base = str(env_map.get("PYTHONUSERBASE", "")).strip()
    if py_user_base:
        reasons.append("pythonuserbase_forbidden_for_system_install")

    if user_site is None:
        try:
            detected_user_site = site.getusersitepackages()
        except Exception:
            detected_user_site = ""
    else:
        detected_user_site = user_site

    if detected_user_site and (
        _is_under_path(mod_path, detected_user_site) or _is_under_path(py, detected_user_site)
    ):
        reasons.append("user_site_install_forbidden_for_system_install")

    if _looks_like_user_install_path(py):
        reasons.append("user_owned_python_forbidden_for_system_install")
    if mod_path and _looks_like_user_install_path(mod_path):
        reasons.append("user_owned_module_forbidden_for_system_install")
    if _looks_like_temp_path(py):
        reasons.append("temp_dir_python_forbidden_for_system_install")
    if mod_path and _looks_like_temp_path(mod_path):
        reasons.append("temp_dir_module_forbidden_for_system_install")

    if check_filesystem:
        _check_system_posix_trust(py, "python", reasons)
        if mod_path:
            _check_system_posix_trust(mod_path, "module", reasons)

    # Preserve order while deduplicating.
    deduped = tuple(dict.fromkeys(reasons))
    return SystemInstallPreflightResult(
        ok=not deduped,
        reasons=deduped,
        python_executable=py,
        module_path=mod_path,
    )


def assert_system_install_preflight(
    python_executable: str = "",
    *,
    env: Mapping[str, str] | None = None,
    module_file: str | None = None,
    user_site: str | None = None,
) -> SystemInstallPreflightResult:
    """Enforce --system preflight, raising PermissionError on --user / PYTHONUSERBASE installs."""
    res = validate_system_install_preflight(
        python_executable,
        env=env,
        module_file=module_file,
        user_site=user_site,
    )
    if not res.ok:
        raise PermissionError(f"system_install_preflight_failed:{','.join(res.reasons)}")
    return res


def _systemd_quote(arg: str) -> str:
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def _windows_quote_arg(arg: str) -> str:
    if not arg:
        return '""'
    if not any(ch in arg for ch in (' ', '\t', '"')):
        return arg
    # Standard Microsoft C runtime argv escaping rules.
    out: list[str] = ['"']
    backslashes = 0
    for ch in arg:
        if ch == "\\":
            backslashes += 1
        elif ch == '"':
            out.append("\\" * (backslashes * 2 + 1))
            out.append('"')
            backslashes = 0
        else:
            if backslashes:
                out.append("\\" * backslashes)
                backslashes = 0
            out.append(ch)
    if backslashes:
        out.append("\\" * (backslashes * 2))
    out.append('"')
    return "".join(out)


def build_guard_argv(cfg: ServiceConfig) -> tuple[str, ...]:
    """Build deterministic argv for the always-idle guard or patrol daemon."""
    py, targets, db, wd, interval, _ = _validate_config(cfg)
    if cfg.mode == "patrol":
        argv = [
            py,
            "-I",
            "-B",
            "-m",
            "karak.cli",
            "patrol",
            "--watch",
            "--interval",
            f"{interval:g}",
            "--state-dir",
            wd,
            "--db",
            db,
        ]
        for t in targets:
            argv.extend(["--target", t])
        if cfg.server_mode:
            argv.append("--server")
        return tuple(argv)
    argv = [py, "-I", "-B", "-m", "karak.cli", "guard", "--watch", "--interval", f"{interval:g}", "--db", db]
    for t in targets:
        argv.extend(["--target", t])
    if cfg.auto_patch:
        argv.append("--auto-patch")
    return tuple(argv)


def _require_systemd_abs_path(path_str: str, field_name: str) -> str:
    if not path_str.startswith("/"):
        raise ValueError(f"systemd_path_must_be_absolute:{field_name}")
    return path_str


def _scoped_rw_paths(state_dir: str, cfg: ServiceConfig) -> str:
    paths: list[str] = [_require_systemd_abs_path(state_dir, "state_dir")]
    if cfg.privilege_profile == "system_enforcer":
        paths.extend(SYSTEM_ENFORCER_DEFAULT_RW_PATHS)
    for p in cfg.extra_read_write_paths:
        paths.append(_require_systemd_abs_path(p, "extra_read_write_path"))
    deduped = list(dict.fromkeys(paths))
    return " ".join(_systemd_quote(p) for p in deduped)


def render_systemd_unit(cfg: ServiceConfig) -> str:
    """Render a hardened Linux systemd service unit for Karak."""
    _, _, db, wd, _, user = _validate_config(cfg)
    _require_systemd_abs_path(wd, "working_directory")
    argv = build_guard_argv(cfg)
    exec_start = " ".join(_systemd_quote(a) for a in argv)
    state_dir = str(Path(db).parent)
    rw_paths = _scoped_rw_paths(state_dir, cfg)
    quoted_wd = _systemd_quote(wd)

    if cfg.privilege_profile == "system_enforcer":
        sandbox_lines = [
            "# System enforcer profile: scoped kernel/firewall/process enforcement",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "PrivateTmp=no",
            "PrivateDevices=yes",
            "ProtectKernelTunables=no",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "RestrictSUIDSGID=yes",
            "LockPersonality=yes",
            "MemoryDenyWriteExecute=yes",
            f"CapabilityBoundingSet={SYSTEM_ENFORCER_CAPABILITIES}",
            f"AmbientCapabilities={SYSTEM_ENFORCER_CAPABILITIES}",
            f"ReadWritePaths={rw_paths}",
        ]
    else:
        sandbox_lines = [
            "# Defense-in-depth systemd sandboxing",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "RestrictSUIDSGID=yes",
            "LockPersonality=yes",
            "MemoryDenyWriteExecute=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            f"ReadWritePaths={rw_paths}",
        ]

    return "\n".join(
        [
            "[Unit]",
            f"Description=Karak Always-Idle Zero-Trust Security Guard ({cfg.service_name})",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"User={user}",
            f"WorkingDirectory={quoted_wd}",
            f"ExecStart={exec_start}",
            "Restart=on-failure",
            "RestartSec=5",
            "Environment=PYTHONDONTWRITEBYTECODE=1",
            "Environment=PYTHONUNBUFFERED=1",
            *sandbox_lines,
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def render_launchd_plist(cfg: ServiceConfig) -> str:
    """Render a hardened macOS launchd plist for Karak."""
    _, _, db, wd, _, user = _validate_config(cfg)
    argv = build_guard_argv(cfg)
    label = f"com.enternovate.{cfg.service_name}"
    state_dir = str(Path(db).parent)
    args_xml = "\n".join(f"        <string>{xml_escape(a)}</string>" for a in argv)
    user_xml: list[str] = []
    if cfg.privilege_profile == "system_enforcer":
        effective_user = "root" if user == "karak" else user
        user_xml = [
            "    <key>UserName</key>",
            f"    <string>{xml_escape(effective_user)}</string>",
        ]
    return "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
            '<plist version="1.0">',
            "<dict>",
            "    <key>Label</key>",
            f"    <string>{xml_escape(label)}</string>",
            *user_xml,
            "    <key>ProgramArguments</key>",
            "    <array>",
            args_xml,
            "    </array>",
            "    <key>WorkingDirectory</key>",
            f"    <string>{xml_escape(wd)}</string>",
            "    <key>EnvironmentVariables</key>",
            "    <dict>",
            "        <key>PYTHONDONTWRITEBYTECODE</key>",
            "        <string>1</string>",
            "        <key>PYTHONUNBUFFERED</key>",
            "        <string>1</string>",
            "    </dict>",
            "    <key>RunAtLoad</key>",
            "    <true/>",
            "    <key>KeepAlive</key>",
            "    <dict>",
            "        <key>SuccessfulExit</key>",
            "        <false/>",
            "    </dict>",
            "    <key>ProcessType</key>",
            "    <string>Background</string>",
            "    <key>StandardOutPath</key>",
            f"    <string>{xml_escape(state_dir)}/karak-guard.stdout.log</string>",
            "    <key>StandardErrorPath</key>",
            f"    <string>{xml_escape(state_dir)}/karak-guard.stderr.log</string>",
            "</dict>",
            "</plist>",
            "",
        ]
    )


def render_windows_task_xml(cfg: ServiceConfig) -> str:
    """Render a pure-Python Windows Task Scheduler XML (zero pywin32 dependency).

    Supports `system_enforcer` (`NT AUTHORITY\\SYSTEM`, `HighestAvailable`, `AtStartup` BootTrigger)
    and `unprivileged` (`LeastPrivilege`) profiles with strict XML escaping.
    """
    _, _, _, wd, _, user = _validate_config(cfg)
    argv = build_guard_argv(cfg)
    command = argv[0]
    arguments = " ".join(_windows_quote_arg(a) for a in argv[1:])

    if cfg.privilege_profile == "system_enforcer":
        principal_user = r"NT AUTHORITY\SYSTEM"
        logon_type = "ServiceAccount"
        run_level = "HighestAvailable"
        trigger_xml = [
            "    <BootTrigger>",
            "      <Enabled>true</Enabled>",
            "    </BootTrigger>",
        ]
    else:
        principal_user = user
        logon_type = "S4U"
        run_level = "LeastPrivilege"
        trigger_xml = [
            "    <BootTrigger>",
            "      <Enabled>true</Enabled>",
            "    </BootTrigger>",
        ]

    description = f"Karak Always-Idle Zero-Trust Security Guard ({cfg.service_name}, profile={cfg.privilege_profile})"
    return "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
            "  <RegistrationInfo>",
            f"    <URI>\\Karak\\{xml_escape(cfg.service_name)}</URI>",
            f"    <Description>{xml_escape(description)}</Description>",
            "  </RegistrationInfo>",
            "  <Triggers>",
            *trigger_xml,
            "  </Triggers>",
            "  <Principals>",
            '    <Principal id="Author">',
            f"      <UserId>{xml_escape(principal_user)}</UserId>",
            f"      <LogonType>{logon_type}</LogonType>",
            f"      <RunLevel>{run_level}</RunLevel>",
            "    </Principal>",
            "  </Principals>",
            "  <Settings>",
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
            "    <AllowHardTerminate>true</AllowHardTerminate>",
            "    <StartWhenAvailable>true</StartWhenAvailable>",
            "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>",
            "    <AllowStartOnDemand>true</AllowStartOnDemand>",
            "    <Enabled>true</Enabled>",
            "    <Hidden>false</Hidden>",
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
            "    <RestartOnFailure>",
            "      <Interval>PT1M</Interval>",
            "      <Count>999</Count>",
            "    </RestartOnFailure>",
            "  </Settings>",
            '  <Actions Context="Author">',
            "    <Exec>",
            f"      <Command>{xml_escape(command)}</Command>",
            f"      <Arguments>{xml_escape(arguments)}</Arguments>",
            f"      <WorkingDirectory>{xml_escape(wd)}</WorkingDirectory>",
            "    </Exec>",
            "  </Actions>",
            "</Task>",
            "",
        ]
    )


def install_service_unit(
    cfg: ServiceConfig,
    *,
    platform_name: str,
    target_dir: Path | str,
    system_install: bool = False,
    preflight_env: Mapping[str, str] | None = None,
    preflight_module_file: str | None = None,
    preflight_user_site: str | None = None,
) -> Path:
    """Write a systemd unit, launchd plist, or Windows Task XML atomically into target_dir (0600)."""
    raw_target = Path(target_dir)
    if surface.is_private_path(raw_target):
        raise PermissionError("private_path_forbidden")
    if raw_target.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    out_dir = raw_target.resolve(strict=False)
    if surface.is_private_path(out_dir):
        raise PermissionError("private_path_forbidden")
    if system_install:
        assert_system_install_preflight(
            cfg.python_executable,
            env=preflight_env,
            module_file=preflight_module_file,
            user_site=preflight_user_site,
        )
    plat = platform_name.strip().lower()
    if plat in {"linux", "systemd"}:
        content = render_systemd_unit(cfg)
        filename = f"{cfg.service_name}.service"
    elif plat in {"darwin", "macos", "launchd"}:
        content = render_launchd_plist(cfg)
        filename = f"com.enternovate.{cfg.service_name}.plist"
    elif plat in {"windows", "win32", "task_scheduler"}:
        content = render_windows_task_xml(cfg)
        filename = f"{cfg.service_name}.xml"
    else:
        raise ValueError(f"unsupported_service_platform:{platform_name}")

    out_dir.mkdir(parents=True, exist_ok=True)
    dest = out_dir / filename
    if dest.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    tmp = out_dir / f".karak_svc_{secrets.token_hex(8)}.tmp"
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
    return dest


def uninstall_service_unit(
    service_name: str,
    *,
    platform_name: str,
    target_dir: Path | str,
) -> bool:
    """Safely remove a Karak service unit file from target_dir."""
    if not _SERVICE_NAME_RE.match(service_name):
        raise ValueError("invalid_service_name")
    if surface.is_private_path(target_dir):
        raise PermissionError("private_path_forbidden")
    out_dir = Path(target_dir).resolve(strict=False)
    if surface.is_private_path(out_dir):
        raise PermissionError("private_path_forbidden")
    plat = platform_name.strip().lower()
    if plat in {"linux", "systemd"}:
        filename = f"{service_name}.service"
    elif plat in {"darwin", "macos", "launchd"}:
        filename = f"com.enternovate.{service_name}.plist"
    elif plat in {"windows", "win32", "task_scheduler"}:
        filename = f"{service_name}.xml"
    else:
        raise ValueError(f"unsupported_service_platform:{platform_name}")
    dest = out_dir / filename
    if not dest.exists() or dest.is_symlink():
        return False
    dest.unlink()
    return True
