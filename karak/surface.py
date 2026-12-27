"""Attack-surface intelligence: TOCTOU-hardened read-only snapshots, zero-LLM multi-framework
static route extraction, 3-way Static/Declared/Observed endpoint diff, and release exposure audit.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from karak.evidence import CheckState, degrade_check_state

_IGNORED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".ssh", ".aws", "node_modules", "__pycache__",
    ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build",
    "private", ".karak_backups",
})
_IGNORED_DIRS_LOWER = frozenset(d.lower() for d in _IGNORED_DIRS)
_SECRET_FILE_RE = re.compile(
    r"(?:^\.env(?:\..+)?$|\.(?:pem|key|p12|pfx|jks|keystore)$|^id_(?:rsa|ed25519|ecdsa)$)",
    re.IGNORECASE,
)

MAX_SNAPSHOT_FILES = 5000
MAX_FILE_BYTES = 262_144
MAX_TOTAL_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class RepoSnapshot:
    root: Path
    source_hash: str
    files: dict[str, str]
    omitted_files: int
    omitted_reasons: tuple[str, ...]


@dataclass(frozen=True)
class DiscoveredRoute:
    method: str
    path: str
    file: str
    line: int
    framework: str
    auth_hint: bool


@dataclass(frozen=True)
class EndpointDiff:
    shadow_undocumented: tuple[tuple[str, str], ...]
    unprotected_observed: tuple[tuple[str, str], ...]
    dead_declared: tuple[tuple[str, str], ...]
    unobserved_static: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ReleaseExposureReport:
    checks: dict[str, CheckState]
    findings: tuple[dict[str, Any], ...]
    omitted_files: int


_KARAK_PRIVATE_DIR = (Path(__file__).resolve().parent.parent / "private").resolve(strict=False)
_MACOS_SYSTEM_PRIVATE_SUBDIRS = frozenset({"var", "tmp", "etc"})


def _has_non_system_private_part(candidate: Path) -> bool:
    parts = candidate.parts
    if (
        len(parts) >= 3
        and parts[0] == "/"
        and parts[1].lower() == "private"
        and parts[2].lower() in _MACOS_SYSTEM_PRIVATE_SUBDIRS
    ):
        parts = parts[3:]
    return any(part.lower() == "private" for part in parts)


def is_private_path(path: Path | str) -> bool:
    """Return True if any path component is 'private' (case-insensitive) or resolves inside private/."""
    if isinstance(path, str):
        if "\x00" in path:
            return True
        if not path:
            try:
                candidate = Path.cwd()
            except (OSError, ValueError):
                return True
        else:
            candidate = Path(path)
    elif isinstance(path, Path):
        if "\x00" in str(path):
            return True
        candidate = path
    else:
        return True
    if _has_non_system_private_part(candidate):
        return True
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, ValueError):
        return True
    if resolved == _KARAK_PRIVATE_DIR or _KARAK_PRIVATE_DIR in resolved.parents:
        return True
    return _has_non_system_private_part(resolved)


def _safe_read_utf8(path: Path, root: Path, max_bytes: int) -> tuple[str | None, str]:
    """TOCTOU-hardened O_RDONLY|O_NOFOLLOW read with realpath containment & stat stability."""
    if is_private_path(path):
        return None, "private_path_forbidden"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return None, "unresolvable"
    if is_private_path(resolved):
        return None, "private_path_forbidden"
    if resolved != root and root not in resolved.parents:
        return None, "outside_root"
    fd = -1
    try:
        fd = os.open(str(path), flags)
        st1 = os.fstat(fd)
        if not stat.S_ISREG(st1.st_mode):
            return None, "not_regular_file"
        if st1.st_size > max_bytes:
            return None, "oversize"
        raw = os.read(fd, max_bytes + 1)
        st2 = os.fstat(fd)
        if (st1.st_dev, st1.st_ino, st1.st_size, st1.st_mtime_ns) != (
            st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns
        ):
            return None, "toctou_changed"
        if len(raw) > max_bytes:
            return None, "oversize"
        if b"\x00" in raw:
            return None, "binary"
        return raw.decode("utf-8"), "ok"
    except UnicodeDecodeError:
        return None, "non_utf8"
    except OSError:
        return None, "unreadable"
    finally:
        if fd >= 0:
            os.close(fd)


def create_snapshot(
    root: Path | str,
    *,
    max_files: int = MAX_SNAPSHOT_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    include_secret_files: bool = False,
) -> RepoSnapshot:
    """Capture an immutable, TOCTOU-hardened read-only in-memory snapshot with SHA-256 source_hash."""
    if is_private_path(root):
        raise PermissionError("private_path_forbidden")
    root_path = Path(root).resolve(strict=True)
    if is_private_path(root_path):
        raise PermissionError("private_path_forbidden")
    if not root_path.is_dir():
        raise ValueError("snapshot root must be directory")

    files: dict[str, str] = {}
    omitted = 0
    reasons: set[str] = set()
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d.lower() not in _IGNORED_DIRS_LOWER
        )
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            full = cur_dir / fname
            if full.is_symlink():
                omitted += 1
                reasons.add("symlink_skipped")
                continue
            rel = full.relative_to(root_path).as_posix()
            if not include_secret_files and _SECRET_FILE_RE.search(fname):
                omitted += 1
                reasons.add("secret_file_excluded")
                continue
            if len(files) >= max_files:
                omitted += 1
                reasons.add("max_files_cap")
                continue
            text, status = _safe_read_utf8(full, root_path, max_file_bytes)
            if text is None:
                omitted += 1
                reasons.add(status)
                continue
            size = len(text.encode("utf-8"))
            if total_bytes + size > max_total_bytes:
                omitted += 1
                reasons.add("max_total_bytes_cap")
                continue
            files[rel] = text
            total_bytes += size

    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(files[rel].encode("utf-8"))
        h.update(b"\x00")
    return RepoSnapshot(
        root=root_path,
        source_hash=h.hexdigest(),
        files=files,
        omitted_files=omitted,
        omitted_reasons=tuple(sorted(reasons)),
    )


def normalize_route_path(path: str) -> str:
    """Normalize parameter placeholders across frameworks (:id, <int:id>, [id], {id}) -> {param}."""
    clean = path.strip()
    if not clean.startswith("/"):
        clean = "/" + clean
    clean = re.sub(r"/{2,}", "/", clean)
    clean = re.sub(r"<[^>]+>", "{param}", clean)
    clean = re.sub(r"\[[^\]]+\]", "{param}", clean)
    clean = re.sub(r"\{[^}]+\}", "{param}", clean)
    clean = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", "{param}", clean)
    if len(clean) > 1 and clean.endswith("/"):
        clean = clean[:-1]
    return clean


_PY_ROUTE_RE = re.compile(
    r"@\s*[A-Za-z_][A-Za-z0-9_]*\.(get|post|put|patch|delete|route)\(\s*['\"]([^'\"]+)['\"]([^)]*)\)",
    re.IGNORECASE,
)
_JS_ROUTE_RE = re.compile(
    r"\b(?:app|router|fastify)\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_NEXT_EXPORT_RE = re.compile(
    r"\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b"
)
_GO_ROUTE_RE = re.compile(
    r"\.(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\(\s*\"([^\"]+)\""
)
_AUTH_HINT_RE = re.compile(
    r"\b(?:Depends\([^)]*auth|login_required|require_auth|authenticate|verify_jwt|"
    r"get_current_user|check_permission|owner_id|guard\.actor|edge\.protect)\b",
    re.IGNORECASE,
)


def extract_routes(snapshot: RepoSnapshot) -> list[DiscoveredRoute]:
    """Zero-LLM multi-framework static route extractor (Python, Express, Next.js, Go)."""
    routes: list[DiscoveredRoute] = []
    for rel, content in sorted(snapshot.files.items()):
        lines = content.splitlines()
        ext = Path(rel).suffix.lower()

        # Next.js App Router: app/**/route.{ts,tsx,js,mjs}
        if re.search(r"(?:^|/)app/.+/route\.(?:[cm]?[jt]sx?)$", rel):
            route_path = "/" + re.sub(r"^(?:.*/)?app/", "", rel)
            route_path = re.sub(r"/route\.[^/]+$", "", route_path) or "/"
            norm = normalize_route_path(route_path)
            for idx, line in enumerate(lines, start=1):
                m = _NEXT_EXPORT_RE.search(line)
                if m:
                    window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 12)])
                    routes.append(
                        DiscoveredRoute(
                            method=m.group(1).upper(),
                            path=norm,
                            file=rel,
                            line=idx,
                            framework="nextjs",
                            auth_hint=bool(_AUTH_HINT_RE.search(window)),
                        )
                    )
            continue

        if ext == ".py":
            for idx, line in enumerate(lines, start=1):
                m = _PY_ROUTE_RE.search(line)
                if not m:
                    continue
                verb, raw_path, extra = m.group(1).lower(), m.group(2), m.group(3)
                methods = [verb.upper()]
                if verb == "route":
                    found = re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]", extra, re.I)
                    methods = [x.upper() for x in found] or ["GET"]
                window = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 15)])
                has_auth = bool(_AUTH_HINT_RE.search(window))
                for method in methods:
                    routes.append(
                        DiscoveredRoute(
                            method=method,
                            path=normalize_route_path(raw_path),
                            file=rel,
                            line=idx,
                            framework="python",
                            auth_hint=has_auth,
                        )
                    )
        elif ext in {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}:
            for idx, line in enumerate(lines, start=1):
                m = _JS_ROUTE_RE.search(line)
                if m:
                    window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 12)])
                    routes.append(
                        DiscoveredRoute(
                            method=m.group(1).upper(),
                            path=normalize_route_path(m.group(2)),
                            file=rel,
                            line=idx,
                            framework="js_router",
                            auth_hint=bool(_AUTH_HINT_RE.search(window)),
                        )
                    )
        elif ext == ".go":
            for idx, line in enumerate(lines, start=1):
                m = _GO_ROUTE_RE.search(line)
                if m:
                    raw_path = m.group(1)
                    parts = raw_path.split()
                    if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                        method, path_part = parts[0].upper(), parts[1]
                    else:
                        method_match = re.search(r"\.(GET|POST|PUT|PATCH|DELETE)\(", line)
                        method = method_match.group(1) if method_match else "ANY"
                        path_part = raw_path
                    window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 12)])
                    routes.append(
                        DiscoveredRoute(
                            method=method,
                            path=normalize_route_path(path_part),
                            file=rel,
                            line=idx,
                            framework="go",
                            auth_hint=bool(_AUTH_HINT_RE.search(window)),
                        )
                    )
    return routes


def extract_openapi_routes(spec_json_text: str) -> set[tuple[str, str]]:
    """Parse an OpenAPI JSON specification into normalized (METHOD, path) pairs."""
    data = json.loads(spec_json_text)
    paths = data.get("paths", {})
    if not isinstance(paths, dict):
        return set()
    out: set[tuple[str, str]] = set()
    for raw_path, methods in paths.items():
        if not isinstance(raw_path, str) or not isinstance(methods, dict):
            continue
        norm = normalize_route_path(raw_path)
        for verb in methods:
            if isinstance(verb, str) and verb.lower() in {"get", "post", "put", "patch", "delete"}:
                out.add((verb.upper(), norm))
    return out


def reconcile_endpoints(
    *,
    declared: set[tuple[str, str]],
    static_routes: list[DiscoveredRoute],
    observed: set[tuple[str, str]],
) -> EndpointDiff:
    """3-way Static vs Declared vs Observed endpoint reconciliation (adapted from REA)."""
    decl_norm = {(m.upper(), normalize_route_path(p)) for m, p in declared}
    stat_norm = {(r.method.upper(), normalize_route_path(r.path)) for r in static_routes}
    obs_norm = {(m.upper(), normalize_route_path(p)) for m, p in observed}

    shadow = sorted((stat_norm | obs_norm) - decl_norm)
    unprotected_obs = sorted(obs_norm - stat_norm)
    dead_decl = sorted(decl_norm - (stat_norm | obs_norm))
    unobs_static = sorted(stat_norm - obs_norm)
    return EndpointDiff(
        shadow_undocumented=tuple(shadow),
        unprotected_observed=tuple(unprotected_obs),
        dead_declared=tuple(dead_decl),
        unobserved_static=tuple(unobs_static),
    )


_EXPOSED_SECRET_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----")),
    ("supabase_service_role", re.compile(r"(?i)service_role.{0,40}eyJ[A-Za-z0-9_-]{10,}")),
)


def audit_release_exposure(root: Path | str) -> ReleaseExposureReport:
    """Audit a build/release tree using 4-state check algebra (never echoes secret values!)."""
    if is_private_path(root):
        raise PermissionError("private_path_forbidden")
    root_path = Path(root).resolve(strict=True)
    if is_private_path(root_path):
        raise PermissionError("private_path_forbidden")
    if not root_path.is_dir():
        raise ValueError("audit root must be directory")
    findings: list[dict[str, Any]] = []
    omitted = 0

    checks: dict[str, CheckState] = {
        "source_maps_with_sources": CheckState.NOT_OBSERVED,
        "dotenv_or_private_key_files": CheckState.NOT_OBSERVED,
        "embedded_secret_markers": CheckState.NOT_OBSERVED,
        "debug_mode_enabled": CheckState.NOT_OBSERVED,
    }

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d.lower() not in _IGNORED_DIRS_LOWER
        )
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            full = cur_dir / fname
            if full.is_symlink():
                omitted += 1
                continue
            rel = full.relative_to(root_path).as_posix()
            if _SECRET_FILE_RE.search(fname):
                checks["dotenv_or_private_key_files"] = CheckState.EXPOSED
                findings.append({"rule": "dotenv_or_private_key_files", "file": rel, "line": 1})
                continue

            text, status = _safe_read_utf8(full, root_path, MAX_FILE_BYTES)
            if text is None:
                if status in {"oversize", "toctou_changed", "unreadable"}:
                    omitted += 1
                continue

            if fname.endswith(".map") and '"sourcesContent"' in text:
                checks["source_maps_with_sources"] = CheckState.EXPOSED
                findings.append({"rule": "source_maps_with_sources", "file": rel, "line": 1})

            for line_no, line in enumerate(text.splitlines(), start=1):
                for rule_id, pattern in _EXPOSED_SECRET_MARKERS:
                    if pattern.search(line):
                        checks["embedded_secret_markers"] = CheckState.EXPOSED
                        # Report ONLY rule + file + line (NEVER echo raw secret text!)
                        findings.append({"rule": rule_id, "file": rel, "line": line_no})
                if re.search(r"\bDEBUG\s*=\s*True\b|debug\s*:\s*true", line):
                    checks["debug_mode_enabled"] = CheckState.EXPOSED
                    findings.append({"rule": "debug_mode_enabled", "file": rel, "line": line_no})

    # Apply REA budget-induced degradation: omitted > 0 degrades NOT_OBSERVED -> UNKNOWN!
    degraded = {k: degrade_check_state(v, omitted=omitted) for k, v in checks.items()}
    return ReleaseExposureReport(checks=degraded, findings=tuple(findings), omitted_files=omitted)
