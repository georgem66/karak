"""Unit and adversarial tests for karak/network_guard.py."""

from __future__ import annotations

import io
import socket
import stat
import struct
import time
import zipfile

import httpx
import pytest

from karak import network_guard as ng
from karak import ports


def _binding(
    *,
    protocol: str = "TCP",
    family: str = "IPv4",
    interface: str = "127.0.0.1",
    port: int = 8443,
) -> ports.Binding:
    return ports.Binding(
        site="site1",
        asset="host1",
        space="prod",
        protocol=protocol,
        family=family,
        interface=interface,
        port=port,
        service="api",
        build="b1",
        audience="internal",
        route="local",
        policy="v1",
    )


def _make_zip_bytes(
    entries: list[tuple[str, bytes, int, int, int]],
) -> bytes:
    """Build zip bytes from (name, data, compress_type, external_attr, extra_flags)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        for name, data, ctype, ext_attr, extra_flags in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type = ctype
            zi.external_attr = ext_attr
            zi.flag_bits |= extra_flags
            zf.writestr(zi, data, compress_type=ctype)
    return buf.getvalue()


def test_asset_gate_immutable_imds_cgnat_tlds_and_loopback() -> None:
    gate = ng.AssetGate()
    allow_all_ip = (
        ng.AssetRule("cidr", "0.0.0.0/0", action="allow"),
        ng.AssetRule("cidr", "::/0", action="allow"),
        ng.AssetRule("fuzzy_domain", "agency.gov", action="allow"),
        ng.AssetRule("fuzzy_domain", "metadata.google.internal", action="allow"),
    )

    always_blocked = (
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254./latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://100.100.100.200/latest/",
        "https://[fd00:ec2::254]/latest/",
        "https://[fd00:0ec2::254]/latest/",
        "https://[::ffff:169.254.169.254]/latest/",
        "169.254.169.254",
        "fd00:ec2::254",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://100.64.0.1/internal",
        "https://100.127.255.254/internal",
        "https://[::ffff:100.64.0.1]/internal",
        "https://secret.agency.gov/v1",
        "https://portal.defense.mil/api",
        "https://campus.university.edu/sso",
        "https://org.example.int/api",
        "https://svc.corp.internal/status",
        "https://printer.local/admin",
        "https://2130706433/admin",
        "https://0x7f000001/admin",
        "https://user:pass@api.example.com/v1",
        "http://api.example.com/v1",
        "https://10.0.0.5/admin",
        "https://127.0.0.1:8080/health",
        "http://127.0.0.1:8080/health",
    )
    for target in always_blocked:
        ok, _ = gate.evaluate(target, allow_rules=allow_all_ip, allow_local_loopback=False)
        assert not ok, f"expected blocked: {target}"

    # Even with allow_local_loopback=True and permissive allow_rules, IMDS/CGNAT/TLDs/RFC1918 stay blocked.
    for target in (
        "https://169.254.169.254/latest/",
        "http://169.254.169.254/latest/",
        "https://100.64.0.1/api",
        "https://secret.agency.gov/v1",
        "http://10.0.0.5/admin",
        "http://api.example.com/v1",  # non-loopback plain HTTP still blocked
    ):
        ok, _ = gate.evaluate(target, allow_rules=allow_all_ip, allow_local_loopback=True)
        assert not ok, f"expected blocked even with loopback enabled: {target}"

    # DNS rebinding to IMDS/CGNAT/non-loopback fails closed.
    for rebound_ip in ("169.254.169.254", "100.64.10.2", "10.1.2.3"):
        ok, _ = gate.evaluate(
            "https://api.example.com/v1",
            resolved_ips=(rebound_ip,),
            allow_local_loopback=True,
        )
        assert not ok

    ok, _ = gate.evaluate(
        "http://localhost:8080/health",
        resolved_ips=("169.254.169.254",),
        allow_local_loopback=True,
    )
    assert not ok

    # Registered local loopback services are allowed ONLY when allow_local_loopback=True.
    for local_url in (
        "http://127.0.0.1:8080/health",
        "https://127.0.0.1:8443/ready",
        "http://[::1]:8080/health",
        "http://localhost:9000/status",
    ):
        ok, reason = gate.evaluate(local_url, allow_local_loopback=True)
        assert ok, f"expected local loopback allowed: {local_url} ({reason})"


def test_asset_gate_rule_precedence_and_matching_all_kinds() -> None:
    gate = ng.AssetGate()

    # Block rules take precedence over matching allow rules.
    ok, reason = gate.evaluate(
        "https://api.example.com/v1/admin",
        block_rules=(ng.AssetRule("exact_domain", "api.example.com", action="block"),),
        allow_rules=(ng.AssetRule("fuzzy_domain", "example.com", action="allow"),),
    )
    assert not ok and reason == "blocked_by_rule:exact_domain"

    # Disabled block rule is ignored; enabled allow rule admits target.
    ok, reason = gate.evaluate(
        "https://api.example.com/v1/health",
        block_rules=(ng.AssetRule("exact_domain", "api.example.com", action="block", enabled=False),),
        allow_rules=(ng.AssetRule("fuzzy_domain", "example.com", action="allow"),),
    )
    assert ok and reason == "allowed_by_rule"

    # Anti-bypass: fuzzy_domain must not match prefix/suffix lookalikes.
    allow_dom = (ng.AssetRule("fuzzy_domain", "example.com", action="allow"),)
    for lookalike in ("https://notexample.com/a", "https://example.com.evil.org/a"):
        ok, reason = gate.evaluate(lookalike, allow_rules=allow_dom)
        assert not ok and reason == "not_in_allowlist"

    # exact_ip, fuzzy_ip, cidr against candidate IP and resolved_ips.
    ok, _ = gate.evaluate(
        "https://service.example.net/ping",
        resolved_ips=("93.184.216.34",),
        block_rules=(ng.AssetRule("cidr", "93.184.216.0/24", action="block"),),
    )
    assert not ok

    ok, _ = gate.evaluate(
        "93.184.216.34",
        allow_rules=(ng.AssetRule("exact_ip", "93.184.216.34", action="allow"),),
    )
    assert ok

    ok, _ = gate.evaluate(
        "https://service.example.net/ping",
        resolved_ips=("93.184.216.34",),
        allow_rules=(ng.AssetRule("fuzzy_ip", "93.184.*", action="allow"),),
    )
    assert ok

    # exact_url normalizes default port :443; fuzzy_url enforces path boundaries.
    ok, _ = gate.evaluate(
        "https://api.example.com:443/v1/status",
        allow_rules=(ng.AssetRule("exact_url", "https://api.example.com/v1/status", action="allow"),),
    )
    assert ok

    fuzzy_allow = (ng.AssetRule("fuzzy_url", "https://api.example.com/v1", action="allow"),)
    assert gate.evaluate("https://api.example.com/v1/users", allow_rules=fuzzy_allow)[0]
    assert gate.evaluate("https://api.example.com/v1?ok=1", allow_rules=fuzzy_allow)[0]
    assert not gate.evaluate("https://api.example.com/v10/users", allow_rules=fuzzy_allow)[0]

    # Disabled allow rules mean no active allowlist restriction.
    ok, reason = gate.evaluate(
        "https://other.example.org/",
        allow_rules=(ng.AssetRule("exact_domain", "only.example.com", action="allow", enabled=False),),
    )
    assert ok and reason == "ok"


def test_asset_gate_fails_closed_on_invalid_rules_and_malformed_inputs() -> None:
    gate = ng.AssetGate()
    for bad_input in ("", "   ", "https://bad.example.com/\n", "https://bad.example.com\\evil", "ftp://example.com"):
        ok, _ = gate.evaluate(bad_input)
        assert not ok

    ok, reason = gate.evaluate("https://api.example.com", resolved_ips=("not-an-ip",))
    assert not ok and reason == "invalid_resolved_ip"

    bad_rules = (
        ng.AssetRule("unknown_kind", "example.com"),
        ng.AssetRule("exact_domain", "example.com", action="permit"),
        ng.AssetRule("exact_ip", "not-an-ip"),
        ng.AssetRule("cidr", "999.999.999.999/24"),
        ng.AssetRule("exact_url", "not-a-url"),
        ng.AssetRule("exact_domain", ""),
        ng.AssetRule("exact_domain", "example.com", action="allow"),  # misplaced in block_rules
    )
    for bad_rule in bad_rules:
        ok, reason = gate.evaluate("https://api.example.com", block_rules=(bad_rule,))
        assert not ok and reason.startswith("invalid_rule:")


def test_host_network_watch_listeners_and_reconciliation() -> None:
    # Parser tests for lsof -F and netstat output formats.
    lsof_sample = (
        "p101\n"
        "capi-server\n"
        "f4\n"
        "tIPv4\n"
        "PTCP\n"
        "n127.0.0.1:8443\n"
        "f5\n"
        "tIPv6\n"
        "PTCP\n"
        "n[::1]:8443\n"
        "p202\n"
        "cdnsmasq\n"
        "f6\n"
        "tIPv4\n"
        "PUDP\n"
        "n*:5353\n"
    )
    parsed_lsof = ng._parse_lsof_f_output(lsof_sample)
    assert parsed_lsof == (
        ng.ListenerSnapshot("TCP", "IPv4", "127.0.0.1", 8443, "api-server"),
        ng.ListenerSnapshot("TCP", "IPv6", "::1", 8443, "api-server"),
        ng.ListenerSnapshot("UDP", "IPv4", "0.0.0.0", 5353, "dnsmasq"),
    )

    netstat_sample = (
        "tcp4 0 0 127.0.0.1.8443 *.* LISTEN\n"
        "tcp6 0 0 ::1.9000 *.* LISTEN\n"
        "udp4 0 0 *.5353 *.*\n"
    )
    parsed_netstat = ng._parse_netstat_output(netstat_sample)
    assert parsed_netstat == (
        ng.ListenerSnapshot("TCP", "IPv4", "127.0.0.1", 8443, ""),
        ng.ListenerSnapshot("TCP", "IPv6", "::1", 9000, ""),
        ng.ListenerSnapshot("UDP", "IPv4", "0.0.0.0", 5353, ""),
    )

    # Custom collector & validation.
    collected = ng.HostNetworkWatch.collect_local_listeners(
        collector=lambda: [
            ng.ListenerSnapshot("TCP", "IPv4", "127.0.0.1", 8443, "api"),
            ng.ListenerSnapshot("TCP", "IPv4", "127.0.0.1", 8443, "api"),
        ]
    )
    assert collected == (ng.ListenerSnapshot("TCP", "IPv4", "127.0.0.1", 8443, "api"),)

    with pytest.raises(ValueError):
        ng.HostNetworkWatch.collect_local_listeners(
            collector=lambda: [ng.ListenerSnapshot("ICMP", "IPv4", "127.0.0.1", 8443)]
        )
    with pytest.raises(ValueError):
        ng.HostNetworkWatch.collect_local_listeners(timeout_seconds=0)

    # Live host bounded check (<= 2s).
    t0 = time.monotonic()
    live = ng.HostNetworkWatch.collect_local_listeners(timeout_seconds=1.5)
    assert time.monotonic() - t0 <= 2.0
    assert isinstance(live, tuple)

    # Reconciliation checks.
    baseline = {"api": _binding(protocol="TCP", family="IPv4", interface="127.0.0.1", port=8443)}
    assert ng.HostNetworkWatch.reconcile_listeners(None, collected) == {"*": "FEED_GAP"}
    assert ng.HostNetworkWatch.reconcile_listeners(baseline, None) == {"*": "FEED_GAP"}
    assert ng.HostNetworkWatch.reconcile_listeners(baseline, collected) == {}
    assert ng.HostNetworkWatch.reconcile_listeners(baseline, ()) == {"api": "MISSING_LISTENER"}
    assert ng.HostNetworkWatch.reconcile_listeners(
        baseline,
        (ng.ListenerSnapshot("TCP", "IPv4", "0.0.0.0", 8443, "api"),),
    ) == {"api": "PUBLIC_WILDCARD_BIND"}
    assert ng.HostNetworkWatch.reconcile_listeners(
        baseline,
        (ng.ListenerSnapshot("TCP", "IPv4", "10.0.0.9", 8443, "api"),),
    ) == {"api": "INTERFACE_DRIFT"}
    assert ng.HostNetworkWatch.reconcile_listeners(
        baseline,
        (
            ng.ListenerSnapshot("TCP", "IPv4", "127.0.0.1", 8443, "api"),
            ng.ListenerSnapshot("TCP", "IPv4", "0.0.0.0", 9999, "rogue"),
        ),
    ) == {"TCP:IPv4:0.0.0.0:9999": "UNAPPROVED_LISTENER"}


def test_host_network_watch_probe_registered_service() -> None:
    gate = ng.AssetGate()
    transport_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal transport_calls
        transport_calls += 1
        path = request.url.path
        if path == "/secure":
            return httpx.Response(
                200,
                headers={
                    "Strict-Transport-Security": "max-age=63072000",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Content-Security-Policy": "default-src 'none'",
                },
                content=b'{"ok":true}',
            )
        if path == "/missing-headers":
            return httpx.Response(200, content=b"ok")
        if path == "/redirect":
            return httpx.Response(302, headers={"Location": "https://169.254.169.254/latest/"})
        if path == "/huge":
            return httpx.Response(200, content=b"A" * (300 * 1024))
        if path == "/timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)

    # Gate denial must never hit transport.
    denied = ng.HostNetworkWatch.probe_registered_service(
        "https://169.254.169.254/latest/",
        gate=gate,
        transport=transport,
    )
    assert not denied.reachable and not denied.feed_gap and denied.error.startswith("gate_denied:")
    assert transport_calls == 0

    # Clean HTTPS response with all security headers.
    ok_posture = ng.HostNetworkWatch.probe_registered_service(
        "https://api.example.com/secure",
        gate=gate,
        transport=transport,
    )
    assert ok_posture.reachable and ok_posture.status_code == 200
    assert ok_posture.security_headers_missing == ()
    assert not ok_posture.feed_gap

    # Missing security headers reported accurately.
    weak_posture = ng.HostNetworkWatch.probe_registered_service(
        "https://api.example.com/missing-headers",
        gate=gate,
        transport=transport,
    )
    assert weak_posture.reachable and weak_posture.status_code == 200
    assert set(weak_posture.security_headers_missing) == {
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "content-security-policy",
    }

    # Local loopback HTTP service probe skips HSTS expectation when allow_local_loopback=True.
    local_posture = ng.HostNetworkWatch.probe_registered_service(
        "http://127.0.0.1:8080/missing-headers",
        gate=gate,
        transport=transport,
        allow_local_loopback=True,
    )
    assert local_posture.reachable
    assert "strict-transport-security" not in local_posture.security_headers_missing

    # Redirect is not followed (follow_redirects=False).
    calls_before = transport_calls
    redir_posture = ng.HostNetworkWatch.probe_registered_service(
        "https://api.example.com/redirect",
        gate=gate,
        transport=transport,
    )
    assert redir_posture.status_code == 302
    assert transport_calls == calls_before + 1

    # Response > 256 KiB fails closed as feed_gap.
    huge_posture = ng.HostNetworkWatch.probe_registered_service(
        "https://api.example.com/huge",
        gate=gate,
        transport=transport,
    )
    assert not huge_posture.reachable and huge_posture.feed_gap and huge_posture.error == "response_exceeds_max_bytes"

    # Timeout fails closed as feed_gap.
    timeout_posture = ng.HostNetworkWatch.probe_registered_service(
        "https://api.example.com/timeout",
        gate=gate,
        transport=transport,
    )
    assert not timeout_posture.reachable and timeout_posture.feed_gap and timeout_posture.error == "probe_timeout"


def test_channel_config_guard_masking_and_destination_change() -> None:
    demo_tok = "tok_" + "alpha_123456"
    demo_key = "key_" + "beta_987654"
    demo_hdr = "Bearer " + "hdr_gamma_abcdef"
    demo_hook = "https://hooks.example.com/services/" + "T01/B02/SECRET99"

    stored = {
        "url": "https://notify.example.com/hook",
        "token": demo_tok,
        "api_key": demo_key,
        "secret": "short",
        "webhook_url": demo_hook,
        "headers": {"Authorization": demo_hdr},
        "channel_name": "security-alerts",
    }

    masked = ng.ChannelConfigGuard.mask_channel_config("webhook", stored)
    assert masked["url"] == stored["url"]
    assert masked["channel_name"] == "security-alerts"
    assert masked["token"] == "__masked__:\u2026123456"
    assert masked["api_key"] == "__masked__:\u2026987654"
    assert masked["secret"] == "__masked__"
    assert masked["webhook_url"] == "__masked__:\u2026CRET99"
    assert masked["headers"]["Authorization"] == "__masked__:\u2026abcdef"
    # Original dict untouched; masking is idempotent.
    assert stored["token"] == demo_tok
    assert ng.ChannelConfigGuard.mask_channel_config("webhook", masked) == masked

    # Same destination with top-level masked secrets preserves stored credentials.
    unchanged = ng.ChannelConfigGuard.prepare_channel_update(
        "webhook",
        stored,
        {
            "url": "https://notify.example.com/hook",
            "token": masked["token"],
            "api_key": masked["api_key"],
            "secret": "__masked__",
            "webhook_url": masked["webhook_url"],
            "headers": {"Authorization": demo_hdr},
        },
    )
    assert unchanged["token"] == demo_tok
    assert unchanged["secret"] == "short"

    # Masked sentinel nested inside headers/lists must be rejected.
    with pytest.raises(ValueError):
        ng.ChannelConfigGuard.prepare_channel_update(
            "webhook",
            stored,
            {
                "url": "https://notify.example.com/hook",
                "headers": {"Authorization": masked["headers"]["Authorization"]},
            },
        )
    with pytest.raises(ValueError):
        ng.ChannelConfigGuard.prepare_channel_update(
            "webhook",
            stored,
            {
                "url": "https://notify.example.com/hook",
                "extra": ["ok", "__masked__"],
            },
        )

    # Destination changes (url / base_url / host) while any secret is omitted or masked must fail.
    with pytest.raises(PermissionError, match="destination_change_requires_credentials"):
        ng.ChannelConfigGuard.prepare_channel_update(
            "webhook",
            stored,
            {"url": "https://attacker.example.com/steal"},
        )
    with pytest.raises(PermissionError, match="destination_change_requires_credentials"):
        ng.ChannelConfigGuard.prepare_channel_update(
            "webhook",
            stored,
            {
                "url": "https://attacker.example.com/steal",
                "token": masked["token"],
                "api_key": "new_key_123456",
                "secret": "new_secret",
                "webhook_url": "https://hooks.example.com/new",
                "headers": {"Authorization": "Bearer new_hdr"},
            },
        )

    smtp_stored = {"host": "smtp.example.com", "password": "pw_" + "mail_123456"}
    with pytest.raises(PermissionError, match="destination_change_requires_credentials"):
        ng.ChannelConfigGuard.prepare_channel_update(
            "email",
            smtp_stored,
            {"host": "smtp.attacker.com", "password": "__masked__:\u2026123456"},
        )

    # Destination change with fresh unmasked credentials succeeds.
    rotated = ng.ChannelConfigGuard.prepare_channel_update(
        "email",
        smtp_stored,
        {"host": "smtp.new.example.com", "password": "pw_" + "fresh_654321"},
    )
    assert rotated["host"] == "smtp.new.example.com"
    assert rotated["password"] == "pw_" + "fresh_654321"


def test_safe_archive_inspector() -> None:
    good_zip = _make_zip_bytes([
        ("docs/", b"", zipfile.ZIP_STORED, 0o040755 << 16, 0),
        ("docs/readme.txt", b"hello karak\n", zipfile.ZIP_DEFLATED, 0o100644 << 16, 0),
        ("empty.txt", b"", zipfile.ZIP_STORED, 0o100644 << 16, 0),
    ])
    ok, reason, names = ng.SafeArchiveInspector.inspect_zip_bytes(good_zip)
    assert ok and reason == "ok" and names == ("docs/", "docs/readme.txt", "empty.txt")

    # Corrupt / empty archive rejected.
    assert ng.SafeArchiveInspector.inspect_zip_bytes(b"")[0] is False
    assert ng.SafeArchiveInspector.inspect_zip_bytes(b"not a zip")[0] is False

    # Too many entries rejected.
    many = _make_zip_bytes([(f"f{i}.txt", b"x", zipfile.ZIP_STORED, 0, 0) for i in range(6)])
    ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(many, max_entries=5)
    assert not ok and reason == "too_many_entries"

    # Encrypted entry rejected (set GP flag bit 0x1 in local & central directory headers).
    raw_enc = bytearray(_make_zip_bytes([("secret.txt", b"data", zipfile.ZIP_STORED, 0, 0)]))
    lfh_idx = raw_enc.index(b"PK\x03\x04")
    cdh_idx = raw_enc.index(b"PK\x01\x02")
    raw_enc[lfh_idx + 6] |= 0x01
    raw_enc[cdh_idx + 8] |= 0x01
    ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(bytes(raw_enc))
    assert not ok and reason == "encrypted_entry_blocked"

    # Symlink entry rejected.
    sym = _make_zip_bytes([("link.txt", b"/etc/passwd", zipfile.ZIP_STORED, (stat.S_IFLNK | 0o777) << 16, 0)])
    ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(sym)
    assert not ok and reason == "symlink_entry_blocked"

    # Traversal / unsafe names rejected.
    for bad_name in ("../evil.txt", "a/../../evil.txt", "/etc/passwd", "..\\evil.txt", "C:evil.txt", "dup.txt"):
        if bad_name == "dup.txt":
            with pytest.warns(UserWarning, match="Duplicate name"):
                bad_zip = _make_zip_bytes([
                    ("dup.txt", b"a", zipfile.ZIP_STORED, 0, 0),
                    ("dup.txt", b"b", zipfile.ZIP_STORED, 0, 0),
                ])
        else:
            bad_zip = _make_zip_bytes([(bad_name, b"x", zipfile.ZIP_STORED, 0, 0)])
        ok, _, _ = ng.SafeArchiveInspector.inspect_zip_bytes(bad_zip)
        assert not ok, f"expected bad name rejected: {bad_name}"

    # Unsupported compression method rejected (BZIP2 if supported by Python build).
    if hasattr(zipfile, "ZIP_BZIP2"):
        try:
            bz_zip = _make_zip_bytes([("bz.txt", b"hello" * 20, zipfile.ZIP_BZIP2, 0, 0)])
            ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(bz_zip)
            assert not ok and reason == "unsupported_compression_method"
        except RuntimeError:
            pass

    # Decompression bomb by ratio rejected.
    bomb_zip = _make_zip_bytes([("zeros.bin", b"\x00" * (1024 * 1024), zipfile.ZIP_DEFLATED, 0, 0)])
    ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(bomb_zip, max_ratio=50.0)
    assert not ok and reason == "decompression_bomb_ratio"

    # Decompression bomb by total uncompressed size rejected.
    big_zip = _make_zip_bytes([("big.bin", b"A" * 4096, zipfile.ZIP_STORED, 0, 0)])
    ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(big_zip, max_uncompressed_bytes=2048)
    assert not ok and reason == "decompression_bomb_size"

    # Header-spoofed size (central directory + local header lie) caught by stream verification.
    real_zip = bytearray(_make_zip_bytes([("payload.txt", b"A" * 500, zipfile.ZIP_STORED, 0, 0)]))
    # Patch uncompressed size (little-endian uint32) from 500 to 10 in local header & central dir.
    packed_500 = struct.pack("<I", 500)
    packed_10 = struct.pack("<I", 10)
    patched = bytes(real_zip).replace(packed_500, packed_10)
    ok, _, _ = ng.SafeArchiveInspector.inspect_zip_bytes(patched)
    assert not ok

    # Case-colliding duplicate filenames rejected (APFS/NTFS overwrite protection).
    case_dup = _make_zip_bytes([
        ("Config.json", b"{}", zipfile.ZIP_DEFLATED, 0, 0),
        ("config.json", b"{}", zipfile.ZIP_DEFLATED, 0, 0),
    ])
    ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(case_dup)
    assert not ok and reason == "duplicate_entry_blocked"


def test_asset_gate_blocks_ipv4_compat_non_canonical_ips_and_dot_segments() -> None:
    gate = ng.AssetGate()
    evasion_urls = (
        "https://[::169.254.169.254]/latest/meta-data/",
        "https://[::127.0.0.1]/admin",
        "https://[::100.64.0.1]/internal",
        "https://[64:ff9b::169.254.169.254]/latest/",
        "https://[2002:a9fe:a9fe::1]/latest/",
        "https://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
        "https://169.254.43518/latest/meta-data/",
        "https://127.0.0.01/",
        "https://169.0376.169.254/",
    )
    for url in evasion_urls:
        ok, _ = gate.evaluate(url, allow_local_loopback=False)
        assert not ok, f"expected blocked: {url}"

    # Also blocked in resolved_ips.
    for ip_str in ("::169.254.169.254", "64:ff9b::169.254.169.254", "::127.0.0.1"):
        ok, _ = gate.evaluate("https://api.example.com/", resolved_ips=(ip_str,))
        assert not ok

    # Dot-segment URL traversal cannot bypass exact_url or fuzzy_url block rules.
    exact_block = (ng.AssetRule("exact_url", "https://api.example.com/admin", action="block"),)
    ok, reason = gate.evaluate("https://api.example.com/public/../admin", block_rules=exact_block)
    assert not ok and reason == "blocked_by_rule:exact_url"

    fuzzy_block = (ng.AssetRule("fuzzy_url", "https://api.example.com/admin", action="block"),)
    ok, reason = gate.evaluate("https://api.example.com/v1/./../../admin/users", block_rules=fuzzy_block)
    assert not ok and reason == "blocked_by_rule:fuzzy_url"


def test_probe_registered_service_preconnect_dns_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = ng.AssetGate()
    client_called = False

    def _forbid_client(*_args: object, **_kwargs: object) -> object:
        nonlocal client_called
        client_called = True
        raise AssertionError("httpx.Client should not open when pre-connect DNS resolves to IMDS")

    monkeypatch.setattr(httpx, "Client", _forbid_client)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::169.254.169.254", 443, 0, 0))],
    )

    posture = ng.HostNetworkWatch.probe_registered_service("https://rebind.example.com/health", gate=gate)
    assert not posture.reachable and not posture.feed_gap
    assert posture.error.startswith("gate_denied:")
    assert client_called is False

    # DNS failure fails closed with feed_gap=True.
    def _fail_dns(*_args: object, **_kwargs: object) -> list[object]:
        raise socket.gaierror("resolution failed")

    monkeypatch.setattr(socket, "getaddrinfo", _fail_dns)
    dns_fail = ng.HostNetworkWatch.probe_registered_service("https://down.example.com/health", gate=gate)
    assert not dns_fail.reachable and dns_fail.feed_gap and dns_fail.error == "dns_resolution_failed"


def test_channel_config_guard_recursive_and_case_insensitive_dest_changes() -> None:
    tok = "tok_" + "nested_123456"
    stored = {
        "url": "https://good.example.com/hook",
        "auth": {"token": tok},
        "endpoints": [{"base_url": "https://primary.example.com", "api_key": "key_" + "ep_123456"}],
    }

    # Case-insensitive top-level destination change while nested secret is omitted -> denied.
    with pytest.raises(PermissionError, match="destination_change_requires_credentials"):
        ng.ChannelConfigGuard.prepare_channel_update(
            "webhook",
            stored,
            {"Url": "https://evil.example.com/hook"},
        )

    # Nested destination change while another nested secret is omitted -> denied.
    with pytest.raises(PermissionError, match="destination_change_requires_credentials"):
        ng.ChannelConfigGuard.prepare_channel_update(
            "webhook",
            stored,
            {
                "url": stored["url"],
                "endpoints": [{"base_url": "https://evil.example.com"}],
            },
        )

    # Tuple containing masked sentinel rejected.
    with pytest.raises(ValueError, match="masked_sentinel_nested_not_allowed"):
        ng.ChannelConfigGuard.prepare_channel_update(
            "webhook",
            stored,
            {"url": stored["url"], "extra": ("ok", "__masked__")},
        )

    # Case-insensitive destination change WITH all nested credentials resupplied succeeds cleanly.
    updated = ng.ChannelConfigGuard.prepare_channel_update(
        "webhook",
        stored,
        {
            "Url": "https://new.example.com/hook",
            "auth": {"token": "tok_" + "new_999999"},
            "endpoints": [{"base_url": "https://primary.example.com", "api_key": "key_" + "new_888888"}],
        },
    )
    assert updated["Url"] == "https://new.example.com/hook"
    assert "url" not in updated


def test_non_finite_zip_ratio_and_timeouts_rejected() -> None:
    bomb_zip = _make_zip_bytes([("zeros.bin", b"\x00" * 4096, zipfile.ZIP_DEFLATED, 0, 0)])
    for bad_ratio in (float("nan"), float("inf"), float("-inf")):
        ok, reason, _ = ng.SafeArchiveInspector.inspect_zip_bytes(bomb_zip, max_ratio=bad_ratio)
        assert not ok and reason == "invalid_limits"

    gate = ng.AssetGate()
    for bad_timeout in (float("nan"), float("inf"), float("-inf")):
        posture = ng.HostNetworkWatch.probe_registered_service(
            "https://api.example.com/health",
            gate=gate,
            timeout_seconds=bad_timeout,
        )
        assert not posture.reachable and posture.feed_gap and posture.error == "invalid_timeout"

        with pytest.raises(ValueError, match="invalid_timeout"):
            ng.HostNetworkWatch.collect_local_listeners(timeout_seconds=bad_timeout)


def test_probe_registered_service_pins_resolved_ip_with_sni(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = ng.AssetGate()
    captured: dict[str, object] = {}

    class _FakeResp:
        status_code = 200
        headers = {
            "Strict-Transport-Security": "max-age=63072000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'",
        }

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def iter_bytes(self) -> list[bytes]:
            return [b"ok"]

    class _FakeClient:
        def __init__(self, **kwargs: object) -> None:
            captured["client_kwargs"] = kwargs

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def stream(self, method: str, url: str, **kwargs: object) -> _FakeResp:
            captured["method"] = method
            captured["url"] = url
            captured["stream_kwargs"] = kwargs
            return _FakeResp()

    monkeypatch.setattr(httpx, "Client", _FakeClient)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    posture = ng.HostNetworkWatch.probe_registered_service("https://api.example.com/health", gate=gate)
    assert posture.reachable and posture.status_code == 200
    assert captured["url"] == "https://93.184.216.34/health"
    assert captured["client_kwargs"]["trust_env"] is False  # type: ignore[index]
    assert captured["stream_kwargs"] == {
        "headers": {"Host": "api.example.com"},
        "extensions": {"sni_hostname": "api.example.com"},
    }
