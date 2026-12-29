"""Phase 5 — Kernel Runtime Enforcement Bridge (Cilium Tetragon / Falco) & Sandbox Profiles.

Bridges L7 AI intent with ground-truth Linux kernel syscalls that an escaped agent or
stdio MCP server cannot lie to or bypass:
  - Compiles Cilium Tetragon `TracingPolicy` YAML manifests (Sigkill on shell spawns,
    sensitive credential reads, and IMDS/CGNAT egress).
  - Ingests Tetragon & Falco JSON runtime alerts (file/stream/HMAC webhook), correlates
    container/PID to active AI/MCP sessions, synchronously triggers HOLD, revokes job-family
    tokens, and records tamper-evident audit + KG MTTD entries.
  - Generates hardened default-deny seccomp-bpf profiles, gVisor/Docker sandbox flags, and
    Firecracker microVM isolation manifests.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from karak import a2a_nhi_guard, audit, ledger, rag_guard, surface, watch

_DEFAULT_BLOCKED_BINARIES = (
    "/bin/sh",
    "/bin/bash",
    "/bin/dash",
    "/usr/bin/curl",
    "/usr/bin/wget",
    "/usr/bin/nc",
    "/usr/bin/ncat",
    "/usr/bin/socat",
)
_DEFAULT_SENSITIVE_PATHS = (
    "/etc/shadow",
    "/etc/sudoers",
    "/root/.ssh",
    "/.aws/credentials",
    "/proc/1/environ",
)
_DEFAULT_PERSISTENCE_PATHS = (
    "/etc/systemd/system",
    "/etc/cron.d",
    "/etc/crontab",
    "/etc/ld.so.preload",
    "/etc/hosts",
    "/.ssh/authorized_keys",
    "/etc/profile.d",
)
_SPYWARE_PROBE_PORTS = frozenset({7890, 1080, 8888, 9090, 9222, 27042})
_LOOPBACK_IPS = frozenset({"127.0.0.1", "::1"})
_SHELL_BASENAMES = frozenset({"sh", "bash", "dash", "zsh", "curl", "wget", "nc", "ncat", "socat"})
_SENSITIVE_PATH_TOKENS = ("/etc/shadow", "/etc/sudoers", ".ssh/id_", ".aws/credentials", "/proc/1/environ")
_IMDS_IPS = frozenset({"169.254.169.254", "fd00:ec2::254", "100.100.100.200"})
_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def _ensure_ebpf_tables(db: ledger.DB) -> None:
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS ebpf_session_bindings (
            workload_key TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            job_family_id TEXT NOT NULL,
            bound_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS ebpf_runtime_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            source TEXT NOT NULL,
            workload_key TEXT NOT NULL,
            signal TEXT NOT NULL,
            severity TEXT NOT NULL,
            action_taken TEXT NOT NULL,
            summary TEXT NOT NULL
        )
        """
    )


def register_workload_session(
    db: ledger.DB,
    *,
    workload_key: str,
    tenant_id: str,
    session_id: str,
    job_family_id: str,
    now: int,
) -> None:
    """Bind a container ID, pod name, or PID key to an active Karak AI/MCP session."""
    if not workload_key.strip():
        raise ValueError("workload_key_required")
    _ensure_ebpf_tables(db)
    db.execute(
        """
        INSERT INTO ebpf_session_bindings(workload_key, tenant_id, session_id, job_family_id, bound_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(workload_key) DO UPDATE SET
            tenant_id = excluded.tenant_id,
            session_id = excluded.session_id,
            job_family_id = excluded.job_family_id,
            bound_at = excluded.bound_at
        """,
        (workload_key.strip(), tenant_id, session_id, job_family_id, int(now)),
    )
    db.commit()


# ---------------------------------------------------------------------------
# 1. Cilium Tetragon TracingPolicy Compiler
# ---------------------------------------------------------------------------

def compile_tetragon_tracing_policy(
    *,
    policy_name: str = "karak-ai-agent-zero-trust",
    namespace: str = "ai-agents",
    blocked_binaries: tuple[str, ...] = _DEFAULT_BLOCKED_BINARIES,
    sensitive_paths: tuple[str, ...] = _DEFAULT_SENSITIVE_PATHS,
    enforce_sigkill: bool = True,
    include_edr_probes: bool = False,
    persistence_paths: tuple[str, ...] = _DEFAULT_PERSISTENCE_PATHS,
) -> str:
    """Compile a Cilium Tetragon TracingPolicy YAML restricting shell exec and secret reads.

    When `include_edr_probes=True`, additionally emits host EDR kprobes for `tcp_v4_connect`,
    `tcp_v6_connect`, `udp_sendmsg`, `inet_csk_accept`, and persistence `security_file_open`.
    """
    if not _SAFE_NAME_RE.match(policy_name) or not _SAFE_NAME_RE.match(namespace):
        raise ValueError("invalid_policy_or_namespace")
    checked_paths = (*blocked_binaries, *sensitive_paths, *(persistence_paths if include_edr_probes else ()))
    for p in checked_paths:
        if surface.is_private_path(p):
            raise PermissionError("private_path_forbidden")

    exec_actions = [{"action": "Sigkill"}] if enforce_sigkill else [{"action": "Post"}]
    file_actions = [{"action": "Override", "argError": -13}] if enforce_sigkill else [{"action": "Post"}]

    kprobes: list[dict[str, Any]] = [
        {
            "call": "sys_execve",
            "syscall": True,
            "args": [{"index": 0, "type": "string"}],
            "selectors": [
                {
                    "matchArgs": [
                        {"index": 0, "operator": "Equal", "values": list(blocked_binaries)}
                    ],
                    "matchActions": exec_actions,
                }
            ],
        },
        {
            "call": "security_file_open",
            "syscall": False,
            "args": [{"index": 0, "type": "file"}],
            "selectors": [
                {
                    "matchArgs": [
                        {"index": 0, "operator": "Prefix", "values": list(sensitive_paths)}
                    ],
                    "matchActions": file_actions,
                }
            ],
        },
        {
            "call": "tcp_connect",
            "syscall": False,
            "args": [{"index": 0, "type": "sock"}],
            "selectors": [
                {
                    "matchArgs": [
                        {
                            "index": 0,
                            "operator": "DAddr",
                            "values": ["169.254.169.254/32", "100.64.0.0/10"],
                        }
                    ],
                    "matchActions": exec_actions,
                }
            ],
        },
    ]

    if include_edr_probes:
        edr_sock_kprobes = (
            "tcp_v4_connect",
            "tcp_v6_connect",
            "udp_sendmsg",
            "inet_csk_accept",
        )
        for call_name in edr_sock_kprobes:
            kprobes.append(
                {
                    "call": call_name,
                    "syscall": False,
                    "args": [{"index": 0, "type": "sock"}],
                    "selectors": [{"matchActions": [{"action": "Post"}]}],
                }
            )
        kprobes.append(
            {
                "call": "security_file_open",
                "syscall": False,
                "args": [{"index": 0, "type": "file"}],
                "selectors": [
                    {
                        "matchArgs": [
                            {"index": 0, "operator": "Prefix", "values": list(persistence_paths)}
                        ],
                        "matchActions": [{"action": "Post"}],
                    }
                ],
            }
        )

    doc: dict[str, Any] = {
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicyNamespaced",
        "metadata": {
            "name": policy_name,
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "karak"},
        },
        "spec": {
            "kprobes": kprobes,
        },
    }
    return yaml.safe_dump(doc, sort_keys=False)


# ---------------------------------------------------------------------------
# 2. Tetragon & Falco Runtime Event Ingestion & Session Correlation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RuntimeKernelEvent:
    source: str  # tetragon | falco
    workload_key: str
    binary: str
    target_path: str
    dest_ip: str
    signal: str  # SHELL_SPAWN | SENSITIVE_FILE_READ | IMDS_CONNECT | SIGKILL_ENFORCED | RUNTIME_ALERT
    severity: str  # critical | high | medium | info
    summary: str


@dataclass(frozen=True)
class RuntimeIngestionResult:
    ok: bool
    hold_triggered: bool
    family_revoked: bool
    correlated_session: str
    signal: str
    reason: str


def verify_runtime_webhook(
    body_bytes: bytes,
    *,
    signature_hex: str,
    timestamp_header: str,
    secret_key: bytes,
    now: int,
    max_skew_seconds: int = 300,
) -> tuple[bool, str]:
    """HMAC-SHA256 + timestamp anti-replay verifier for Tetragon/Falco webhook delivery."""
    try:
        ts = int(timestamp_header)
    except ValueError:
        return False, "invalid_webhook_timestamp"
    if abs(int(now) - ts) > max_skew_seconds:
        return False, "webhook_replay_window_exceeded"
    mac = hmac.new(secret_key, f"{ts}.".encode("ascii") + body_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, signature_hex.strip().lower()):
        return False, "invalid_webhook_signature"
    return True, "ok"


def parse_runtime_event(raw: dict[str, Any]) -> RuntimeKernelEvent | None:
    """Parse a Tetragon or Falco JSON runtime alert into a normalized RuntimeKernelEvent."""
    if not isinstance(raw, dict):
        return None

    # Tetragon format
    if "process_exec" in raw or "process_kprobe" in raw:
        body = raw.get("process_kprobe") or raw.get("process_exec")
        if not isinstance(body, dict):
            return None
        proc = body.get("process", {}) if isinstance(body.get("process"), dict) else {}
        binary = str(proc.get("binary", ""))
        pod = proc.get("pod", {}) if isinstance(proc.get("pod"), dict) else {}
        workload = str(pod.get("name") or proc.get("docker") or proc.get("pid") or "").strip()
        if not workload:
            return None
        action = str(body.get("action", ""))
        args = body.get("args", []) if isinstance(body.get("args"), list) else []
        func_name = str(body.get("function_name", ""))
        target_path = ""
        dest_ip = ""
        dest_port = 0
        for a in args:
            if not isinstance(a, dict):
                continue
            if isinstance(a.get("file_arg"), dict):
                target_path = str(a["file_arg"].get("path", ""))
            elif isinstance(a.get("string_arg"), str) and not target_path:
                target_path = a["string_arg"]
            elif isinstance(a.get("sock_arg"), dict):
                dest_ip = str(a["sock_arg"].get("daddr", ""))
                try:
                    dest_port = int(a["sock_arg"].get("dport", 0) or 0)
                except (TypeError, ValueError):
                    dest_port = 0

        base_bin = Path(binary).name.lower() if binary else ""
        if dest_ip in _IMDS_IPS:
            sig, sev = "IMDS_CONNECT", "critical"
        elif any(tok in target_path for tok in _SENSITIVE_PATH_TOKENS):
            sig, sev = "SENSITIVE_FILE_READ", "critical"
        elif base_bin in _SHELL_BASENAMES:
            sig, sev = "SHELL_SPAWN", "critical"
        elif action.upper() in {"KPROBE_ACTION_SIGKILL", "SIGKILL"}:
            sig, sev = "SIGKILL_ENFORCED", "high"
        elif func_name == "security_file_open" and any(
            target_path.startswith(pref) or pref in target_path for pref in _DEFAULT_PERSISTENCE_PATHS
        ):
            sig, sev = "PERSISTENCE_WRITE", "high"
        elif func_name in {"tcp_v4_connect", "tcp_v6_connect", "udp_sendmsg", "inet_csk_accept"}:
            if dest_ip in _LOOPBACK_IPS and dest_port in _SPYWARE_PROBE_PORTS:
                sig, sev = "LOCALHOST_PROBE", "high"
            else:
                sig, sev = "SHORT_LIVED_OUTBOUND", "medium"
        else:
            sig, sev = "RUNTIME_ALERT", "medium"

        clean_summary = rag_guard.redact_pii_and_secrets(
            f"tetragon:{sig} workload={workload} bin={binary} path={target_path} dst={dest_ip}"
        ).text
        return RuntimeKernelEvent("tetragon", workload, binary, target_path, dest_ip, sig, sev, clean_summary)

    # Falco JSON alert format
    if "rule" in raw and "priority" in raw:
        rule_name = str(raw.get("rule", ""))
        priority = str(raw.get("priority", "")).lower()
        fields = raw.get("output_fields", {}) if isinstance(raw.get("output_fields"), dict) else {}
        workload = str(
            fields.get("k8s.pod.name") or fields.get("container.id") or fields.get("proc.pid") or ""
        ).strip()
        if not workload:
            return None
        binary = str(fields.get("proc.exepath") or fields.get("proc.name") or "")
        target_path = str(fields.get("fd.name") or "")
        dest_ip = str(fields.get("fd.rip") or "")
        rl = rule_name.lower()
        if dest_ip in _IMDS_IPS or "metadata" in rl:
            sig, sev = "IMDS_CONNECT", "critical"
        elif any(tok in target_path for tok in _SENSITIVE_PATH_TOKENS) or "sensitive file" in rl:
            sig, sev = "SENSITIVE_FILE_READ", "critical"
        elif "shell" in rl or (Path(binary).name.lower() in _SHELL_BASENAMES if binary else False):
            sig, sev = "SHELL_SPAWN", "critical"
        else:
            sig = "RUNTIME_ALERT"
            sev = "critical" if priority in {"emergency", "alert", "critical"} else ("high" if priority == "error" else "medium")
        clean_summary = rag_guard.redact_pii_and_secrets(
            f"falco:{rule_name} workload={workload} bin={binary} path={target_path}"
        ).text
        return RuntimeKernelEvent("falco", workload, binary, target_path, dest_ip, sig, sev, clean_summary)

    return None


def ingest_runtime_event(
    db: ledger.DB,
    raw_event: dict[str, Any],
    *,
    now: int,
) -> RuntimeIngestionResult:
    """Ingest a Tetragon/Falco event, correlate active AI/MCP session, and synchronously HOLD + revoke."""
    evt = parse_runtime_event(raw_event)
    if evt is None:
        return RuntimeIngestionResult(False, False, False, "", "", "invalid_runtime_event")

    _ensure_ebpf_tables(db)
    binding = db.execute(
        "SELECT tenant_id, session_id, job_family_id FROM ebpf_session_bindings WHERE workload_key = ?",
        (evt.workload_key,),
    ).fetchone()

    tenant_id = str(binding["tenant_id"]) if binding else "runtime"
    session_id = str(binding["session_id"]) if binding else f"workload:{evt.workload_key}"
    job_family_id = str(binding["job_family_id"]) if binding else ""

    severe = evt.severity in {"critical", "high"}
    action_taken = "HOLD_AND_REVOKE" if severe else "LOGGED"
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """
            INSERT INTO ebpf_runtime_events(ts, source, workload_key, signal, severity, action_taken, summary)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (int(now), evt.source, evt.workload_key, evt.signal, evt.severity, action_taken, evt.summary[:256]),
        )
        # Bound table growth in long-running daemons (retain latest 30 days & <= 10,000 rows).
        db.execute("DELETE FROM ebpf_runtime_events WHERE ts < ?", (int(now) - 30 * 86400,))
        db.execute(
            "DELETE FROM ebpf_runtime_events WHERE seq NOT IN (SELECT seq FROM ebpf_runtime_events ORDER BY seq DESC LIMIT 10000)"
        )

    family_revoked = False
    if severe:
        watch.intercept(
            db,
            (tenant_id, session_id),
            f"EBPF_{evt.signal}",
            False,
            frozenset(),
            uuid4().hex,
            int(now),
            lambda _a: None,
            lambda _al: None,
        )
        if job_family_id:
            a2a_nhi_guard.revoke_job_family(db, job_family_id, f"EBPF_{evt.signal}", now)
            audit.revoke_job_family(db, job_family_id, now=now)
            family_revoked = True
        audit.log_tool_call(
            db,
            ts=int(now),
            tenant_id=tenant_id,
            user_id="karak.ebpf",
            session_id=session_id,
            job_id=job_family_id or session_id,
            retrieved_doc_ids=(),
            tool_name=f"ebpf.{evt.source}",
            validated_args={"workload": evt.workload_key, "signal": evt.signal, "binary": evt.binary},
            policy_verdict="HOLD",
            policy_reason=f"EBPF_{evt.signal}",
            policy_rev=1,
        )
    return RuntimeIngestionResult(True, severe, family_revoked, session_id, evt.signal, "ingested")


# ---------------------------------------------------------------------------
# 3. Hardened Sandbox Profile Generators (seccomp-bpf, Docker/gVisor, Firecracker)
# ---------------------------------------------------------------------------

def generate_seccomp_profile() -> dict[str, Any]:
    """Generate a default-deny seccomp-bpf JSON profile blocking container escape syscalls."""
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
        "syscalls": [
            {
                "names": [
                    "read", "write", "openat", "close", "fstat", "lseek", "mmap", "mprotect",
                    "munmap", "brk", "rt_sigaction", "rt_sigprocmask", "futex", "clock_gettime",
                    "exit", "exit_group", "getpid", "getuid", "getgid", "epoll_wait",
                ],
                "action": "SCMP_ACT_ALLOW",
            },
            {
                "names": [
                    "ptrace", "mount", "umount2", "unshare", "setns", "bpf",
                    "kexec_load", "init_module", "finit_module", "reboot", "chroot",
                ],
                "action": "SCMP_ACT_KILL_PROCESS",
            },
        ],
    }


ALLOWED_SANDBOX_RUNTIMES = frozenset({"", "runsc", "kata", "kata-runtime", "runc", "sysbox-runc"})


def generate_sandbox_docker_flags(
    *,
    image: str,
    runtime: str = "runsc",
    seccomp_path: str = "/etc/karak/seccomp-agent.json",
    allow_network: bool = False,
) -> tuple[str, ...]:
    """Return hardened Docker/gVisor CLI flags for isolating untrusted AI agents & stdio MCP tools."""
    clean_img = image.strip()
    if (
        not clean_img
        or clean_img.startswith("-")
        or any(ord(c) < 0x20 or c.isspace() for c in clean_img)
    ):
        raise ValueError("invalid_container_image")
    clean_rt = runtime.strip()
    if clean_rt not in ALLOWED_SANDBOX_RUNTIMES:
        raise ValueError("invalid_sandbox_runtime")
    clean_seccomp = seccomp_path.strip()
    if (
        not clean_seccomp
        or clean_seccomp.startswith("-")
        or any(ord(c) < 0x20 or c in {",", " ", "\t"} for c in clean_seccomp)
    ):
        raise ValueError("invalid_seccomp_path")
    if surface.is_private_path(clean_seccomp) or surface.is_private_path(Path(clean_seccomp).resolve(strict=False)):
        raise PermissionError("private_path_forbidden")
    flags = [
        "docker", "run", "--rm",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--security-opt=seccomp={clean_seccomp}",
        "--pids-limit=128",
        "--memory=512m",
        "--cpus=1.0",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m",
    ]
    if clean_rt:
        flags.append(f"--runtime={clean_rt}")
    if not allow_network:
        flags.append("--network=none")
    flags.append(clean_img)
    return tuple(flags)


_MACOS_SYSTEM_ROOT_SYMLINKS = frozenset({"/tmp", "/var", "/etc"})


def _is_macos_system_root_symlink(p: Path) -> bool:
    if str(p) not in _MACOS_SYSTEM_ROOT_SYMLINKS:
        return False
    try:
        target = os.readlink(str(p))
        return target in {f"private/{p.name}", f"/private/{p.name}"}
    except OSError:
        return False


def write_policy_file(content: str, out_path: Path | str) -> Path:
    """Safely write a compiled Tetragon/seccomp policy rejecting private paths and symlinks."""
    raw = Path(out_path)
    if surface.is_private_path(raw):
        raise PermissionError("private_path_forbidden")
    if raw.is_symlink():
        raise PermissionError("symlink_destination_forbidden")
    for ancestor in raw.parents:
        if ancestor.is_symlink() and not _is_macos_system_root_symlink(ancestor):
            raise PermissionError("symlink_destination_forbidden")
    dest = raw.resolve(strict=False)
    if surface.is_private_path(dest):
        raise PermissionError("private_path_forbidden")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".karak_ebpf_{uuid4().hex[:12]}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(str(tmp), flags, 0o600)
    try:
        payload = content.encode("utf-8")
        view = memoryview(payload)
        written = 0
        while written < len(payload):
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
