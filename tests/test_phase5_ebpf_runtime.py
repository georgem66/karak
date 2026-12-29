"""Phase 5 tests: Cilium Tetragon TracingPolicy compiler, Tetragon/Falco runtime event ingestion,
session correlation -> synchronous HOLD + job-family token revocation, and seccomp/gVisor profiles.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from contextlib import closing

import yaml

from karak import a2a_nhi_guard as a2a
from karak import audit, ledger
from karak.adapters import ebpf_runtime as ebpf


def test_tetragon_policy_compiler_and_sandbox_profiles() -> None:
    yml = ebpf.compile_tetragon_tracing_policy(policy_name="karak-agent-guard", namespace="ai-agents")
    doc = yaml.safe_load(yml)
    assert doc["kind"] == "TracingPolicyNamespaced"
    assert doc["metadata"]["name"] == "karak-agent-guard"
    calls = {kp["call"] for kp in doc["spec"]["kprobes"]}
    assert {"sys_execve", "security_file_open", "tcp_connect"} <= calls

    sec = ebpf.generate_seccomp_profile()
    assert sec["defaultAction"] == "SCMP_ACT_ERRNO"
    kill_names = sec["syscalls"][1]["names"]
    assert "ptrace" in kill_names and "bpf" in kill_names

    flags = ebpf.generate_sandbox_docker_flags(image="karak-agent:latest", runtime="runsc", allow_network=False)
    assert "--read-only" in flags
    assert "--cap-drop=ALL" in flags
    assert "--network=none" in flags
    assert "--runtime=runsc" in flags


def test_tetragon_and_falco_events_trigger_hold_and_revoke_session_tokens() -> None:
    sign_key = b"karak-ebpf-test-signing-key-32b!"
    with closing(ledger.open_db()) as db:
        tok = audit.issue_token(
            db,
            signing_key=sign_key,
            tenant_id="acme",
            user_id="alice",
            job_id="job-child-1",
            scopes=("docs:read",),
            now=100,
            ttl_seconds=200,
            parent_job_id="fam-agent-9",
        )
        root = a2a.issue_delegation_receipt(
            principal_id="owner.alice",
            tenant_id="acme",
            job_family_id="fam-agent-9",
            subject_agent="agent.coder",
            audience_uri="https://mcp.acme.example/docs",
            scopes=("docs:read",),
            max_usd_budget=5.0,
            now=100,
            signing_key=sign_key,
        )
        ebpf.register_workload_session(
            db,
            workload_key="pod-agent-coder-01",
            tenant_id="acme",
            session_id="sess-coder-1",
            job_family_id="fam-agent-9",
            now=100,
        )

        # Tetragon catches agent spawning /bin/sh inside pod
        tetragon_evt = {
            "process_kprobe": {
                "action": "KPROBE_ACTION_SIGKILL",
                "process": {"binary": "/bin/sh", "pod": {"name": "pod-agent-coder-01"}},
                "args": [{"string_arg": "/bin/sh"}],
            }
        }
        res = ebpf.ingest_runtime_event(db, tetragon_evt, now=110)
        assert res.ok and res.hold_triggered and res.family_revoked
        assert res.signal == "SHELL_SPAWN"
        assert res.correlated_session == "sess-coder-1"

        # Both A2A delegation chain AND capability token in that job family are immediately revoked!
        chk_a2a = a2a.verify_delegation_chain(
            db,
            (root,),
            expected_audience="https://mcp.acme.example/docs",
            required_scope="docs:read",
            verify_key=sign_key,
            now=112,
        )
        assert not chk_a2a.allowed and "revoked" in chk_a2a.reason

        ok_tok, tok_reason = audit.verify_token(
            db,
            tok,
            signing_key=sign_key,
            required_scope="docs:read",
            tenant_id="acme",
            now=112,
        )
        assert not ok_tok and "revoked" in tok_reason

        # Falco sensitive file read event also parses & triggers HOLD
        falco_evt = {
            "rule": "Read sensitive file untrusted",
            "priority": "Critical",
            "output_fields": {
                "k8s.pod.name": "pod-agent-coder-02",
                "proc.exepath": "/usr/bin/cat",
                "fd.name": "/etc/shadow",
            },
        }
        f_res = ebpf.ingest_runtime_event(db, falco_evt, now=115)
        assert f_res.ok and f_res.hold_triggered and f_res.signal == "SENSITIVE_FILE_READ"


def test_runtime_webhook_hmac_and_replay_rejection() -> None:
    secret = b"webhook-secret-32-bytes-minimum!"
    body = json.dumps({"rule": "Terminal shell in container", "priority": "Critical"}).encode()
    ts = "1700000100"
    sig = hmac.new(secret, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()

    ok, _ = ebpf.verify_runtime_webhook(body, signature_hex=sig, timestamp_header=ts, secret_key=secret, now=1700000120)
    assert ok

    stale, reason = ebpf.verify_runtime_webhook(body, signature_hex=sig, timestamp_header=ts, secret_key=secret, now=1700000900)
    assert not stale and reason == "webhook_replay_window_exceeded"

    bad, bad_reason = ebpf.verify_runtime_webhook(body, signature_hex="00" * 32, timestamp_header=ts, secret_key=secret, now=1700000120)
    assert not bad and bad_reason == "invalid_webhook_signature"
