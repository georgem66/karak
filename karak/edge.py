import ipaddress
import math
import re
import sqlite3
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from karak import boundary, network_guard
from karak import ledger as log

UNIFORM_ERROR_CODES = frozenset({401, 403, 404, 422})
UNIFORM_ERROR_BODY = b'{"error":"request_denied"}'
UNIFORM_ERROR_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Type", "application/json"),
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
)
MAX_ERROR_FLOOR_MS = 250.0

_STATUS_LINES: dict[int, str] = {
    200: "200 OK",
    401: "401 Unauthorized",
    403: "403 Forbidden",
    404: "404 Not Found",
    422: "422 Unprocessable Entity",
    429: "429 Too Many Requests",
}
_FORWARDED_FOR_RE = re.compile(r'(?:^|[,;\s])for\s*=\s*(?:"([^"]+)"|([^,;\s]+))', re.IGNORECASE)


@dataclass(frozen=True)
class Call:
    actor: str | None
    method: str
    path: str
    query: str = ""
    size: int = 0


def permit(req: Call) -> bool:
    return (type(req.size) is int and req == Call("reader", "GET", "/summary"))


def protect(db: log.DB, req: Call, now: int, summary: Callable[[], None],
            alarm: Callable[[str], None]) -> int:
    if permit(req):
        summary()
        return 200
    tag = "export" if (req.method, req.path) == ("POST", "/export") else "denial"
    try:
        log.notice(db, "reports", tag, uuid4().hex, now)
    except sqlite3.Error:
        alarm("LOCAL_STORE_DOWN")
    return 403


def _wsgi_headers(env: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    hdrs: list[tuple[str, str]] = []
    for k, v in env.items():
        if type(k) is str and k.startswith("HTTP_") and type(v) is str:
            name = k[5:].replace("_", "-").lower()
            hdrs.append((name, v))
    return tuple(hdrs)


def _parse_trusted_networks(
    trusted_proxy_cidrs: tuple[str, ...],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for cidr in trusted_proxy_cidrs:
        if type(cidr) is not str or not cidr.strip():
            continue
        try:
            nets.append(ipaddress.ip_network(cidr.strip(), strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _ip_in_networks(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    for net in nets:
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


def _parse_forwarded_hop_ip(raw_token: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    token = raw_token.strip().strip('"').strip()
    if not token or token.lower() == "unknown" or token.startswith("_"):
        return None
    if token.startswith("["):
        end_bracket = token.find("]")
        if end_bracket <= 1:
            return None
        token = token[1:end_bracket]
    elif token.count(":") == 1:
        host_part, port_part = token.rsplit(":", 1)
        if port_part.isdigit():
            token = host_part
    return network_guard._parse_ip_safe(token)


def extract_client_ip(
    headers: Iterable[tuple[str, str]] | dict[str, str],
    *,
    peer_ip: str,
    trusted_proxy_cidrs: tuple[str, ...] = (),
) -> str:
    """Safely extract client IP from X-Forwarded-For or RFC 7239 Forwarded headers.

    - When REMOTE_ADDR (`peer_ip`) is NOT inside `trusted_proxy_cidrs`, forwarding
      headers are completely ignored (preventing 127.0.0.1 safe-list spoofing and
      proxy-IP poisoning).
    - When `peer_ip` IS inside `trusted_proxy_cidrs`, walks the forwarding chain from
      right to left and returns the rightmost hop outside `trusted_proxy_cidrs`.
    """
    peer_obj = network_guard._parse_ip_safe(peer_ip) if type(peer_ip) is str else None
    fallback = peer_obj.compressed if peer_obj is not None else (peer_ip.strip() or "127.0.0.1")
    if peer_obj is None or not trusted_proxy_cidrs:
        return fallback

    trusted_nets = _parse_trusted_networks(trusted_proxy_cidrs)
    if not trusted_nets or not _ip_in_networks(peer_obj, trusted_nets):
        return fallback

    hdr_items = list(headers.items()) if isinstance(headers, dict) else list(headers)
    xff_values: list[str] = []
    forwarded_values: list[str] = []
    for k, v in hdr_items:
        kl = str(k).strip().lower()
        if kl == "x-forwarded-for" and str(v).strip():
            xff_values.append(str(v))
        elif kl == "forwarded" and str(v).strip():
            forwarded_values.append(str(v))

    hops: list[str] = []
    if xff_values:
        for raw_xff in xff_values:
            hops.extend(part.strip() for part in raw_xff.split(",") if part.strip())
    elif forwarded_values:
        for raw_fwd in forwarded_values:
            for match in _FORWARDED_FOR_RE.finditer(raw_fwd):
                val = match.group(1) or match.group(2) or ""
                if val.strip():
                    hops.append(val.strip())

    if not hops:
        return fallback

    leftmost_valid: str | None = None
    for raw_hop in reversed(hops):
        hop_ip = _parse_forwarded_hop_ip(raw_hop)
        if hop_ip is None:
            return fallback
        leftmost_valid = hop_ip.compressed
        if not _ip_in_networks(hop_ip, trusted_nets):
            return hop_ip.compressed

    return leftmost_valid or fallback


def render_uniform_error_response(
    status_code: int,
    *,
    start_monotonic: float | None = None,
    floor_ms: float = 15.0,
    monotonic_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> tuple[str, list[tuple[str, str]], list[bytes]]:
    """Emit identical JSON body, constant headers, and bounded constant-floor timing across 401/403/404/422."""
    m_fn = monotonic_fn if monotonic_fn is not None else time.monotonic
    s_fn = sleep_fn if sleep_fn is not None else time.sleep
    bounded_ms = 0.0
    if type(floor_ms) in (int, float) and not isinstance(floor_ms, bool) and math.isfinite(float(floor_ms)):
        bounded_ms = min(max(0.0, float(floor_ms)), MAX_ERROR_FLOOR_MS)
    if bounded_ms > 0.0:
        elapsed = max(0.0, m_fn() - start_monotonic) if start_monotonic is not None else 0.0
        remaining = (bounded_ms / 1000.0) - elapsed
        if remaining > 0.0:
            s_fn(remaining)
    status_line = _STATUS_LINES.get(status_code, "403 Forbidden")
    return status_line, list(UNIFORM_ERROR_HEADERS), [UNIFORM_ERROR_BODY]


def wsgi(
    db: log.DB,
    summary: Callable[[], None],
    alarm: Callable[[str], None],
    *,
    aof_policy: Any | None = None,
    trusted_proxy_cidrs: tuple[str, ...] = (),
    now_fn: Callable[[], int] | None = None,
    uniform_error_envelope: bool = False,
    uniform_errors: bool = False,
    error_floor_ms: float = 15.0,
    monotonic_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    waf_header_hmac_key: bytes | None = None,
    trust_aws_waf_headers: bool = False,
) -> Callable:
    use_uniform = bool(
        uniform_error_envelope
        or uniform_errors
        or getattr(aof_policy, "uniform_error_envelope", False)
    )
    m_fn = monotonic_fn if monotonic_fn is not None else time.monotonic

    def app(env: dict, start: Callable) -> list[bytes]:
        req_start = m_fn()
        empty = (env.get("CONTENT_LENGTH", "") in ("", "0")
                 and "HTTP_TRANSFER_ENCODING" not in env and not env.get("SCRIPT_NAME"))
        req = Call(env.get("guard.actor"), env.get("REQUEST_METHOD", ""),
                   env.get("PATH_INFO", ""), env.get("QUERY_STRING", ""), 0 if empty else 1)
        now = now_fn() if now_fn is not None else int(time.time())
        aof_event = None
        aof_lease_id: str | None = None

        if aof_policy is not None:
            from karak import aof_guard
            from karak.adapters import aws_waf

            peer_ip = str(env.get("REMOTE_ADDR") or "127.0.0.1")
            hdrs = _wsgi_headers(env)
            waf_hmac_hdr = (
                str(env.get("HTTP_X_KARAK_WAF_HMAC") or env.get("HTTP_X_AMZN_WAF_HMAC") or "").strip()
                or None
            )
            waf_parse_hdrs = [
                (k, v) for k, v in hdrs if k.lower() != "x-amzn-waf-hmac"
            ]
            waf_sig, _spoofed = aws_waf.parse_trusted_proxy_waf_headers(
                waf_parse_hdrs,
                peer_ip=peer_ip,
                now=now,
                trusted_proxy_cidrs=trusted_proxy_cidrs,
                header_hmac=waf_hmac_hdr if waf_header_hmac_key is not None else None,
                hmac_key=waf_header_hmac_key,
            )
            extracted_ip = extract_client_ip(
                hdrs,
                peer_ip=peer_ip,
                trusted_proxy_cidrs=trusted_proxy_cidrs,
            )
            # NEVER let an unauthenticated x-amzn-waf-client-ip override extracted_ip!
            # Only trust WAF client-ip override when cryptographic HMAC or explicit AWS WAF trust is enabled.
            allow_waf_ip_override = bool(waf_header_hmac_key is not None or trust_aws_waf_headers)
            client_ip = (
                waf_sig.client_ip
                if (allow_waf_ip_override and waf_sig is not None and not _spoofed)
                else extracted_ip
            )
            aof_event = aof_guard.AofRequestEvent(
                ts=now,
                source_ip=client_ip,
                actor=req.actor,
                session_id=str(env.get("guard.session_id") or ""),
                tenant_id=str(env.get("guard.tenant_id") or ""),
                method=req.method or "GET",
                path=req.path or "/",
                query=req.query or "",
                user_agent=str(env.get("HTTP_USER_AGENT") or ""),
                headers=hdrs,
                ja3=str(env.get("guard.ja3") or ""),
                ja4=str(env.get("guard.ja4") or ""),
                waf_signals=(waf_sig,) if waf_sig is not None else (),
            )
            assessment = aof_guard.evaluate_request(db, aof_event, policy=aof_policy, alarm=alarm)
            if assessment.blocked:
                code = 429 if assessment.verdict == aof_guard.AofVerdict.RATE_LIMIT else 403
                if code == 429:
                    resp_headers: list[tuple[str, str]] = [("Content-Type", "text/plain")]
                    if assessment.retry_after_seconds > 0:
                        resp_headers.append(("Retry-After", str(assessment.retry_after_seconds)))
                    start("429 Too Many Requests", resp_headers)
                    return [b"rate_limited"]
                if use_uniform and code in UNIFORM_ERROR_CODES:
                    status_line, resp_headers, body = render_uniform_error_response(
                        code,
                        start_monotonic=req_start,
                        floor_ms=error_floor_ms,
                        monotonic_fn=m_fn,
                        sleep_fn=sleep_fn,
                    )
                    start(status_line, resp_headers)
                    return body
                start("403 Forbidden", [("Content-Type", "text/plain")])
                return [b"denied"]
            aof_lease_id = assessment.lease_id

        out: list[bytes] = []
        if permit(req):
            if not boundary.egress("service", "status", out.append):
                alarm("OUTPUT_DENIED")
                code = 403
            else:
                code = protect(db, req, now, summary, alarm)
        else:
            code = protect(db, req, now, summary, alarm)
            override_code = env.get("guard.error_code")
            if use_uniform and type(override_code) is int and override_code in UNIFORM_ERROR_CODES:
                code = override_code

        if aof_policy is not None and aof_event is not None:
            from karak import aof_guard

            aof_guard.record_response_feedback(
                db, aof_event, code, policy=aof_policy, lease_id=aof_lease_id, alarm=alarm
            )

        if use_uniform and code in UNIFORM_ERROR_CODES:
            status_line, resp_headers, body = render_uniform_error_response(
                code,
                start_monotonic=req_start,
                floor_ms=error_floor_ms,
                monotonic_fn=m_fn,
                sleep_fn=sleep_fn,
            )
            start(status_line, resp_headers)
            return body

        status_line = _STATUS_LINES.get(code, "403 Forbidden")
        start(status_line, [("Content-Type", "text/plain")])
        return out if code == 200 else [b"denied"]
    return app
