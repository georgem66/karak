"""Zero-Prompt Turnkey Setup & Onboarding (`karak init`, Phase V5-1).

Provisions a production-ready Karak autonomous patrol workspace in one command:
- Creates unified AES-256-GCM `vault.enc` (`KeyVault`), optionally importing BYO AI keys
  from environment variables (`--import-env`) without ever writing plaintext keys to config.
- Captures a clean initial host/server baseline (`baseline.json`: local listening sockets,
  platform profile, `/etc/hosts` SHA-256).
- Writes `patrol.json` configuring `--local-first`, `--server`, budget caps (`$2/day`,
  `$20/month`), and `verify_pubkey_path` pointing ONLY to `baseline_verify.pub`.
- Generates an asymmetric Ed25519 keypair, seals `karak/*.py` + `patrol.json` +
  `baseline.json` into `baseline_seal.json`, stores `baseline_verify.pub` for the daemon,
  places the operator private signing key in `operator_keys/` (`0600`) for offline custody,
  initializes `guard.sqlite` + detached Ed25519 `audit_anchor.json`, and self-verifies.
- Optionally qualifies configured BYO / local models via `model_assurance.qualify_model()`.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import secrets
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from karak import (
    deception,
    device_ports,
    hardening,
    ledger,
    malware_guard,
    model_assurance,
    network_guard,
    oss_orchestrator,
    patrol,
    providers,
    self_defense,
    service,
    surface,
)
from karak.adapters import host_os


@dataclass(frozen=True)
class InitOptions:
    state_dir: Path | None = None
    integrity_root: Path | None = None
    non_interactive: bool = True
    import_env: bool = False
    local_first: bool = False
    server: bool = False
    harden: bool = False
    harden_apply: bool = False
    yes_skip_confirm_rollback: bool = False
    qualify_models: bool = False
    pin_oss_tools: bool = True
    init_deception: bool = False
    install_service: bool = False
    service_platform: str | None = None
    service_target_dir: Path | None = None
    passphrase: str | None = None
    vault_master_key: bytes | None = None
    preferred_kdf: str | None = None
    use_os_keyring: bool = True
    seed_host_baselines: bool = True
    persistence_paths: tuple[Path, ...] = ()
    os_backend: host_os.HostOSBackend | None = None
    env: Mapping[str, str] | None = None
    listener_collector: Callable[[], Iterable[network_guard.ListenerSnapshot]] | None = None
    provider_transport: httpx.BaseTransport | None = None
    vault_backends: providers.KekBackends | None = None
    oss_which_fn: Callable[[str], str | None] | None = None
    hardening_runner: hardening.CommandRunner | None = None
    now: int | None = None


@dataclass(frozen=True)
class InitReport:
    state_dir: Path
    vault_path: Path
    vault_state: str
    patrol_config_path: Path
    baseline_path: Path
    seal_path: Path
    verify_pubkey_path: Path
    operator_privkey_path: Path
    audit_anchor_path: Path
    db_path: Path
    imported_providers: tuple[str, ...]
    qualified_models: dict[str, bool]
    recommended_mode: str
    server_profile: bool
    harden_status: str
    seal_valid: bool
    oss_tools_pinned: tuple[str, ...] = ()
    deception_honeyfiles: tuple[str, ...] = ()
    service_unit_path: str = ""
    cis_score: float | None = None


def _atomic_write_json(path: Path, data: dict[str, Any], *, mode: int = 0o600) -> Path:
    if surface.is_private_path(path):
        raise PermissionError("private_path_forbidden")
    if path.is_symlink() or path.parent.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    resolved = path.resolve(strict=False)
    if surface.is_private_path(resolved):
        raise PermissionError("private_path_forbidden")
    if resolved.exists() and resolved.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    raw = (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    fd = os.open(str(tmp), flags, mode)
    try:
        view = memoryview(raw)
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
    if os.name == "posix":
        os.chmod(tmp, mode)
    os.replace(tmp, path)
    return path


def _default_state_dir(server: bool) -> Path:
    if server and os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
        return Path("/var/lib/karak")
    return Path.home() / ".karak"


def _sha256_if_readable(path: Path) -> str:
    try:
        if not path.exists() or path.is_symlink():
            return ""
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _capture_clean_baseline(
    *,
    now: int,
    server: bool,
    listener_collector: Callable[[], Iterable[network_guard.ListenerSnapshot]] | None,
) -> dict[str, Any]:
    listeners: list[dict[str, Any]] = []
    listener_error = ""
    try:
        snaps = network_guard.HostNetworkWatch.collect_local_listeners(
            timeout_seconds=1.5,
            collector=listener_collector,
        )
        listeners = [
            {
                "protocol": s.protocol,
                "family": s.family,
                "interface": s.interface,
                "port": s.port,
                "process": s.process,
            }
            for s in snaps
        ]
    except Exception as exc:  # noqa: BLE001
        listener_error = f"{type(exc).__name__}"

    hosts_path = Path("/etc/hosts") if os.name == "posix" else Path(r"C:\Windows\System32\drivers\etc\hosts")
    return {
        "version": 1,
        "captured_at": now,
        "profile": "server" if server else "workstation",
        "platform": sys.platform,
        "machine": platform.machine(),
        "listeners": listeners,
        "listener_collection_error": listener_error,
        "etc_hosts_sha256": _sha256_if_readable(hosts_path),
    }


def _import_env_providers(
    vault: providers.KeyVault,
    env: Mapping[str, str],
    *,
    now: int,
) -> tuple[str, ...]:
    if vault.is_locked:
        return ()
    imported: list[str] = []
    for prov_name, spec in sorted(providers.PROVIDER_SPECS.items()):
        if spec.local_only:
            continue
        val = (env.get(spec.env_var) or "").strip()
        if val:
            vault.set_provider_key(prov_name, val, now=now)
            imported.append(prov_name)
    return tuple(imported)


def _qualify_configured_models(
    vault: providers.KeyVault,
    *,
    local_first: bool,
    transport: httpx.BaseTransport | None,
    now: int,
) -> dict[str, bool]:
    results: dict[str, bool] = {}
    candidate_providers: list[str] = []
    if local_first:
        candidate_providers.append("ollama")
    if not vault.is_locked:
        for prov in vault.list_providers():
            if prov not in candidate_providers:
                candidate_providers.append(prov)
    for prov in candidate_providers:
        key_box = None if prov == "ollama" else vault.get_provider_key(prov)
        if prov != "ollama" and key_box is None:
            continue
        adapter = providers.ProviderHTTPAdapter(
            provider=prov,
            api_key=key_box,
            transport=transport,
        )
        profile = adapter.to_model_profile()
        rep = model_assurance.qualify_model(profile, now=now)
        results[profile.profile_id] = rep.passed
    return results


def run_init(options: InitOptions | None = None) -> InitReport:
    """Execute zero-prompt turnkey Karak v5 onboarding and self-verify Ed25519 BaselineSeal."""
    opts = options if options is not None else InitOptions()
    ts = int(time.time()) if opts.now is None else int(opts.now)
    state_dir = opts.state_dir if opts.state_dir is not None else _default_state_dir(opts.server)
    if surface.is_private_path(state_dir):
        raise PermissionError("private_path_forbidden")
    resolved_state = state_dir.resolve(strict=False)
    if surface.is_private_path(resolved_state):
        raise PermissionError("private_path_forbidden")

    resolved_state.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(resolved_state, 0o700)
        except OSError:
            pass

    integrity_root = (
        Path(opts.integrity_root).resolve(strict=True)
        if opts.integrity_root is not None
        else Path(__file__).resolve().parent
    )
    if surface.is_private_path(integrity_root):
        raise PermissionError("private_path_forbidden")

    env_map = opts.env if opts.env is not None else os.environ

    # 1. Provision single AEAD vault.enc (never blocks on TTY when non_interactive=True).
    #    Uses OS keychain / systemd-creds / DPAPI when use_os_keyring=True and available,
    #    falling back gracefully to 0600 machine-keyfile in headless/CI environments.
    vault_path = resolved_state / "vault.enc"
    vault = providers.KeyVault(
        vault_path,
        master_key=opts.vault_master_key,
        passphrase=opts.passphrase,
        preferred_kdf=opts.preferred_kdf,
        interactive=(not opts.non_interactive),
        env=env_map,
        backends=opts.vault_backends,
        use_os_keyring=bool(opts.use_os_keyring),
    )
    if not vault.is_locked and not vault_path.exists():
        vault.save()
    if not vault.is_locked and vault.get_secret("patrol.heartbeat_hmac_key") is None:
        vault.set_secret(
            "patrol.heartbeat_hmac_key",
            secrets.token_hex(32),
            category="self_defense",
            now=ts,
        )

    imported_providers: tuple[str, ...] = ()
    if opts.import_env and not vault.is_locked:
        imported_providers = _import_env_providers(vault, env_map, now=ts)

    # 2. Optional model qualification drill.
    qualified: dict[str, bool] = {}
    if opts.qualify_models:
        qualified = _qualify_configured_models(
            vault,
            local_first=opts.local_first,
            transport=opts.provider_transport,
            now=ts,
        )

    # 3. Determine recommended autonomous patrol mode.
    if vault.is_locked:
        recommended_mode = patrol.PatrolMode.DETERMINISTIC_SENTINEL_MODE.value
    elif opts.local_first:
        recommended_mode = patrol.PatrolMode.LOCAL_LLM_FALLBACK.value
    elif imported_providers or (not vault.is_locked and vault.list_providers()):
        recommended_mode = patrol.PatrolMode.FULL_AUTONOMOUS.value
    else:
        recommended_mode = patrol.PatrolMode.DETERMINISTIC_SENTINEL_MODE.value

    # 4. Capture clean initial baseline.json.
    baseline_path = resolved_state / "baseline.json"
    baseline_doc = _capture_clean_baseline(
        now=ts,
        server=opts.server,
        listener_collector=opts.listener_collector,
    )
    _atomic_write_json(baseline_path, baseline_doc, mode=0o600)

    # 5. Generate asymmetric Ed25519 signing keypair:
    #    - Daemon receives ONLY `baseline_verify.pub`
    #    - Operator private signing key stored separately under `operator_keys/` (0600)
    verify_pubkey_path = resolved_state / "baseline_verify.pub"
    operator_dir = resolved_state / "operator_keys"
    operator_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(operator_dir, 0o700)
        except OSError:
            pass
    operator_privkey_path = operator_dir / "baseline_sign.key"

    if operator_privkey_path.exists() and verify_pubkey_path.exists():
        priv_key = self_defense.load_private_key(operator_privkey_path)
        pub_key = self_defense.load_public_key(verify_pubkey_path)
    else:
        priv_key, pub_key = self_defense.generate_signing_keypair()
        self_defense.save_private_key(priv_key, operator_privkey_path)
        self_defense.save_public_key(pub_key, verify_pubkey_path)

    # 6. Write patrol.json (zero secrets, verify pubkey path only).
    harden_status = "not_requested"
    cis_score: float | None = None
    if opts.harden:
        h_cfg = hardening.HardeningConfig(
            profile="server" if opts.server else "workstation",
            cis_level=1,
            apply=bool(opts.harden_apply),
            non_interactive=bool(opts.non_interactive),
            yes_skip_confirm_rollback=bool(opts.yes_skip_confirm_rollback),
        )
        h_res = hardening.run_hardening(h_cfg, runner=opts.hardening_runner, now=ts)
        harden_status = h_res.reason_code
        cis_score = h_res.cis_report.score

    patrol_config_path = resolved_state / "patrol.json"
    patrol_cfg: dict[str, Any] = {
        "version": 1,
        "created_at": ts,
        "mode": recommended_mode,
        "local_first": bool(opts.local_first),
        "server": bool(opts.server),
        "harden_requested": bool(opts.harden),
        "harden_status": harden_status,
        "vault_path": str(vault_path),
        "verify_pubkey_path": str(verify_pubkey_path),
        "baseline_path": str(baseline_path),
        "cadences": {
            "fast_seconds": 5,
            "medium_seconds": 30,
            "slow_seconds": 300 if not opts.server else 180,
        },
        "budget": {
            "daily_max_usd": 2.00,
            "monthly_max_usd": 20.00,
            "max_usd_per_minute": 0.20,
        },
        "providers_configured": list(vault.list_providers()) if not vault.is_locked else [],
    }
    _atomic_write_json(patrol_config_path, patrol_cfg, mode=0o600)

    # 7. Seal code + patrol.json + baseline.json with Ed25519 private key & verify via pubkey ONLY.
    seal_path = resolved_state / "baseline_seal.json"
    seal = self_defense.BaselineSeal.create(
        integrity_root=integrity_root,
        private_key=priv_key,
        patrol_config_path=patrol_config_path,
        baseline_files={"host_baseline": baseline_path},
        now=ts,
    )
    seal.save(seal_path)
    verify_res = seal.verify(
        public_key=pub_key,
        integrity_root=integrity_root,
        patrol_config_path=patrol_config_path,
        baseline_files={"host_baseline": baseline_path},
    )

    # 8. Initialize guard.sqlite, seed live port & persistence baselines, optional OSS TOFU pins,
    #    optional deception decoys, & detached AuditAnchor.
    db_path = resolved_state / "guard.sqlite"
    audit_anchor_path = resolved_state / "audit_anchor.json"
    oss_pinned: list[str] = []
    honeyfiles: list[str] = []
    with closing(ledger.open_db(db_path)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            patrol.init_patrol_tables(db)
        if opts.seed_host_baselines:
            # Seed device_port_baselines from live DevicePortWatcher (matching real exe_path/sha256/codesign)
            # or injected listener_collector snapshots so `_ports_tick` is immediately live without false hijack drift.
            try:
                device_ports.ensure_device_ports_tables(db)
                seeded_ports = 0
                if opts.listener_collector is None or opts.os_backend is not None:
                    watcher = device_ports.DevicePortWatcher(db, backend=opts.os_backend)
                    scan_rep = watcher.scan_cycle(now=ts)
                    if scan_rep.listeners:
                        seeded_ports = watcher.record_baseline(
                            scan_rep.listeners, approved_by="karak.init", now=ts
                        )
                if seeded_ports == 0:
                    raw_listeners = baseline_doc.get("listeners") or []
                    if raw_listeners:
                        with db:
                            db.execute("BEGIN IMMEDIATE")
                            for entry in raw_listeners:
                                if not isinstance(entry, dict):
                                    continue
                                proto = str(entry.get("protocol") or "TCP").upper()
                                fam = str(entry.get("family") or "IPv4")
                                iface = str(entry.get("interface") or "127.0.0.1")
                                port_num = int(entry.get("port") or 0)
                                if port_num <= 0:
                                    continue
                                scope = "loopback" if device_ports.is_loopback_ip(iface) else "public"
                                bkey = f"{proto}:{fam}:{port_num}:{scope}"
                                db.execute(
                                    """INSERT OR REPLACE INTO device_port_baselines(
                                        baseline_key, protocol, family, interface_scope, port,
                                        exe_path, exe_sha256, signing_id, team_id, cdhash, publisher, approved_by, created_at
                                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                                    (
                                        bkey,
                                        proto,
                                        fam,
                                        scope,
                                        port_num,
                                        str(entry.get("process") or ""),
                                        "",
                                        "",
                                        "",
                                        "",
                                        "",
                                        "karak.init",
                                        ts,
                                    ),
                                )
                                seeded_ports += 1
            except Exception:  # noqa: BLE001
                pass

            # Seed persistence FIM baseline into guard.sqlite so `_malware_tick` detects drift immediately.
            try:
                pmon = malware_guard.PersistenceMonitor(db, backend=opts.os_backend)
                p_paths = opts.persistence_paths or patrol._default_os_persistence_paths()
                if p_paths:
                    entries, _ = pmon.scan_filesystem_paths(p_paths, kind="persistence")
                    if entries:
                        pmon.record_baseline(entries, now=ts)
            except Exception:  # noqa: BLE001
                pass

        if opts.pin_oss_tools:
            caps = oss_orchestrator.discover_oss_capabilities(
                db, auto_pin=True, now=ts, which_fn=opts.oss_which_fn
            )
            oss_pinned = sorted(name for name, cap in caps.items() if cap.status == "PINNED")
        if opts.init_deception:
            decoy_dir = resolved_state / "decoys"
            hm = deception.HoneyfileManager(db)
            recs = hm.deploy_default_decoys(decoy_dir, now=ts)
            honeyfiles = sorted(r.path for r in recs)
        self_defense.AuditAnchor.update(db, audit_anchor_path, private_key=priv_key, now=ts)

    # 9. Optional OS daemon unit installation.
    service_unit_path = ""
    if opts.install_service:
        plat = opts.service_platform or (
            "windows" if sys.platform.startswith("win") else ("launchd" if sys.platform == "darwin" else "systemd")
        )
        svc_dir = opts.service_target_dir if opts.service_target_dir is not None else (resolved_state / "service")
        svc_cfg = service.ServiceConfig(
            service_name="karak-patrol",
            db_path=str(db_path),
            working_directory=str(resolved_state),
            privilege_profile="system_enforcer" if opts.server else "unprivileged",
            mode="patrol",
            server_mode=bool(opts.server),
        )
        installed = service.install_service_unit(
            svc_cfg,
            platform_name=plat,
            target_dir=svc_dir,
            system_install=bool(opts.server),
        )
        service_unit_path = str(installed)

    return InitReport(
        state_dir=resolved_state,
        vault_path=vault_path,
        vault_state=vault.state.value,
        patrol_config_path=patrol_config_path,
        baseline_path=baseline_path,
        seal_path=seal_path,
        verify_pubkey_path=verify_pubkey_path,
        operator_privkey_path=operator_privkey_path,
        audit_anchor_path=audit_anchor_path,
        db_path=db_path,
        imported_providers=imported_providers,
        qualified_models=qualified,
        recommended_mode=recommended_mode,
        server_profile=bool(opts.server),
        harden_status=harden_status,
        seal_valid=verify_res.valid,
        oss_tools_pinned=tuple(oss_pinned),
        deception_honeyfiles=tuple(honeyfiles),
        service_unit_path=service_unit_path,
        cis_score=cis_score,
    )
