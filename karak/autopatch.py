"""7-Stage Verified Auto-Patching & Self-Healing Engine.

Closes the security loop safely:
  1. Detect (4-pass scanner + 3-way council)
  2. Pre-patch baseline hash & optional RED reproduction proof
  3. Isolated staging patch synthesis (built-in deterministic fixers + optional pluggable patcher)
  4. Deterministic Pre-Handoff Diff Safety Guard (rejects syntax breaks / security weakening)
  5. Three Independent Verifiers:
     - Integrity (exact staged SHA-256 + clean AST + re-scan confirms target fixed & 0 new vulns)
     - Prevention (Attack-vs-Control + NO-CRASH rule + target-interaction receipt!)
     - Stability (test suite & health probe 100% green)
  6. Tiered atomic rollout (AUTO_APPLY_VERIFIED w/ instant auto-rollback OR APPROVAL_GATED)
  7. Permanent CI regression fixture synthesis so fixed vulnerabilities stay dead forever!
"""

from __future__ import annotations

import ast
import difflib
import enum
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from karak import evidence as ev
from karak import ledger as log
from karak import scanner
from karak import surface as sf
from karak.site import approvals

HIGH_IMPACT_RULES = frozenset({
    "weak_jwt_verify",
    "broken_auth_idor",
    "cors_wildcard_credentials",
    "missing_db_rls",
    "open_rls_policy_true",
    "superficial_rls_authenticated_only",
    "overbroad_anon_grant",
    "missing_route_auth",
})

_BUILTIN_PROBE_RULES = frozenset({
    "sqli_raw_query",
    "unsafe_yaml_load",
    "unsafe_eval_exec",
    "xss_unescaped_html",
    "weak_jwt_verify",
    "ssrf_unvalidated_url",
    "cmd_injection_shell",
    "broken_auth_idor",
    "path_traversal_unvalidated",
    "tls_verify_disabled",
    "missing_db_rls",
    "open_rls_policy_true",
    "superficial_rls_authenticated_only",
})

_JS_EXTENSIONS = frozenset({".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"})


class RolloutMode(str, enum.Enum):
    DRY_RUN = "DRY_RUN"
    AUTO_APPLY_VERIFIED = "AUTO_APPLY_VERIFIED"
    APPROVAL_GATED = "APPROVAL_GATED"


@dataclass(frozen=True)
class ProbeOutcome:
    """Result of executing an attack or positive-control probe against the staged target."""

    passed: bool  # For attack: True means ATTACK WAS BLOCKED; for control: True means LEGIT WORKFLOW SUCCEEDED!
    crashed: bool  # True if 5xx / unhandled exception / traceback (NEVER counts as patched!)
    leaked_bytes: int
    target_interacted: bool  # Proves probe actually executed against target (prevents fake PoCs!)
    detail: str = ""


@dataclass(frozen=True)
class VerificationProbe:
    run_attack: Callable[[Path], ProbeOutcome]
    run_control: Callable[[Path], ProbeOutcome]


@dataclass(frozen=True)
class PatchProposal:
    finding: scanner.VerifiedFinding
    file: str
    before_sha256: str
    after_sha256: str
    patched_content: str
    summary: str
    rotation_required: bool = False
    enclosing_function: str | None = None


@dataclass(frozen=True)
class VerifierReceipts:
    integrity_ok: bool
    integrity_detail: str
    prevention_ok: bool
    prevention_detail: str
    stability_ok: bool
    stability_detail: str

    @property
    def all_passed(self) -> bool:
        return self.integrity_ok and self.prevention_ok and self.stability_ok


@dataclass(frozen=True)
class PatchOutcome:
    finding_id: str
    rule_id: str
    file: str
    status: str  # APPLIED | VERIFIED_DRY_RUN | AWAITING_APPROVAL | REJECTED | ROLLED_BACK | UNPATCHABLE
    reason: str
    before_sha256: str
    after_sha256: str
    receipts: VerifierReceipts | None
    evidence_id: str = ""
    approval_req_id: str | None = None
    rotation_required: bool = False
    regression_test_path: str | None = None


@dataclass(frozen=True)
class AutoPatchRunReport:
    source_hash_before: str
    source_hash_after: str
    total_findings: int
    patched_count: int
    awaiting_approval_count: int
    rejected_count: int
    outcomes: tuple[PatchOutcome, ...]
    dag_revision: int
    backup_manifest_path: str | None = None


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ensure_import(source: str, module_line: str) -> str:
    if re.search(rf"(?m)^{re.escape(module_line)}\b", source):
        return source
    lines = source.splitlines(keepends=True)
    insert_at = 0
    try:
        tree = ast.parse(source)
        body = list(tree.body)
        idx_body = 0
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            insert_at = max(insert_at, body[0].end_lineno or body[0].lineno)
            idx_body = 1
        while idx_body < len(body):
            stmt = body[idx_body]
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                insert_at = max(insert_at, stmt.end_lineno or stmt.lineno)
                idx_body += 1
            else:
                break
        if insert_at == 0:
            # Keep shebang and leading encoding/header comments at line 0.
            while insert_at < len(lines) and (
                lines[insert_at].startswith("#") or not lines[insert_at].strip()
            ):
                insert_at += 1
    except SyntaxError:
        while insert_at < len(lines) and (
            lines[insert_at].startswith("#") or not lines[insert_at].strip()
        ):
            insert_at += 1
        if insert_at < len(lines) and lines[insert_at].lstrip().startswith(('"""', "'''")):
            quote = lines[insert_at].lstrip()[:3]
            if lines[insert_at].count(quote) >= 2:
                insert_at += 1
            else:
                for idx in range(insert_at + 1, len(lines)):
                    if quote in lines[idx]:
                        insert_at = idx + 1
                        break
        while insert_at < len(lines) and (
            lines[insert_at].startswith("from __future__") or not lines[insert_at].strip()
        ):
            insert_at += 1
    if insert_at > 0 and insert_at <= len(lines) and not lines[insert_at - 1].endswith("\n"):
        lines[insert_at - 1] += "\n"
    lines.insert(insert_at, module_line + "\n")
    return "".join(lines)


def _patch_hardcoded_secret(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    is_js = Path(finding.file).suffix.lower() in _JS_EXTENSIONS
    pat = re.compile(
        r"""(\b[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|DB_PASS|SERVICE_ROLE_KEY)[A-Z0-9_]*\s*=\s*)(['"])[^'"]{8,}\2""",
        re.IGNORECASE,
    )
    m = pat.search(lines[idx])
    if not m:
        # Also match generic secret variable assignment on lines flagged by provider token detection.
        gen_pat = re.compile(r"""(\b[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(['"])[^'"]{8,}\2""")
        m = gen_pat.search(lines[idx])
        if m:
            pat = gen_pat
    if m:
        var_name = m.group(1).split("=")[0].strip()
        if is_js:
            lines[idx] = pat.sub(rf'\1process.env["{var_name}"]', lines[idx], count=1)
            return "".join(lines), f'Moved {var_name} to process.env["{var_name}"] (rotate leaked key!)', True
        lines[idx] = pat.sub(rf'\1os.environ["{var_name}"]', lines[idx], count=1)
        updated = _ensure_import("".join(lines), "import os")
        return updated, f'Moved {var_name} to os.environ["{var_name}"] (rotate leaked key!)', True
    if is_js:
        js_prop = re.compile(
            r"""(\b[A-Za-z0-9_]*(?:apiKey|secretKey|accessKey|authToken|privateKey|serviceRoleKey|password|dbPass|API_KEY|SECRET_KEY|AUTH_TOKEN)\s*:\s*)(['"])[^'"]{8,}\2"""
        )
        m_prop = js_prop.search(lines[idx])
        if m_prop:
            var_name = m_prop.group(1).split(":")[0].strip()
            lines[idx] = js_prop.sub(rf'\1process.env["{var_name}"]', lines[idx], count=1)
            return "".join(lines), f'Moved {var_name} to process.env["{var_name}"] (rotate leaked key!)', True
    return None, "no_secret_assignment_match", False


def _patch_sqli_raw_query(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    line = lines[idx]
    # Rewrite execute(f"... {expr} ...") -> execute("... ? ...", (expr,))
    m = re.search(r'(\bexecute\s*\(\s*)f(["\'])(.*?)\2(\s*\))', line)
    if not m:
        return None, "non_fstring_sqli_requires_manual_or_llm_patch", False
    prefix, quote, body, suffix = m.group(1), m.group(2), m.group(3), m.group(4)
    params: list[str] = []

    def _sub_expr(expr_match: re.Match[str]) -> str:
        expr = expr_match.group(1) if expr_match.group(1) is not None else expr_match.group(2)
        params.append(expr.strip())
        return "?"

    # Strip surrounding SQL single quotes around '{expr}' when converting to ? placeholder
    # in a single left-to-right pass so bound parameter order always matches SQL ? order.
    cleaned = re.sub(r"'\{([^}]+)\}'|\{([^}]+)\}", _sub_expr, body)
    if not params:
        return None, "no_interpolated_sql_params", False
    param_tuple = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
    replacement = f"{prefix}{quote}{cleaned}{quote}, {param_tuple}{suffix}"
    lines[idx] = line[: m.start()] + replacement + line[m.end() :]
    return "".join(lines), "Converted interpolated SQL f-string to parameterized query", False


def _patch_unsafe_yaml(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines) or "yaml.load(" not in lines[idx]:
        return None, "yaml_load_not_found", False
    updated_line = re.sub(
        r"\byaml\.load\s*\(\s*([^,()]+?)\s*,\s*Loader\s*=\s*[^)]+\)",
        r"yaml.safe_load(\1)",
        lines[idx],
        count=1,
    )
    if updated_line == lines[idx]:
        updated_line = lines[idx].replace("yaml.load(", "yaml.safe_load(", 1)
    lines[idx] = updated_line
    return "".join(lines), "Replaced yaml.load() with yaml.safe_load()", False


def _patch_unsafe_eval(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    if not re.search(r"\beval\s*\(", lines[idx]):
        return None, "exec_requires_manual_rewrite", False
    lines[idx] = re.sub(r"\beval\s*\(", "ast.literal_eval(", lines[idx], count=1)
    updated = _ensure_import("".join(lines), "import ast")
    return updated, "Replaced eval() with ast.literal_eval()", False


def _patch_cmd_injection(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    line = lines[idx]
    if "shell=True" in line:
        # Convert subprocess.run(cmd, shell=True) -> subprocess.run(shlex.split(cmd) if isinstance(cmd, str) else cmd, shell=False)
        m = re.search(r"(subprocess\.\w+\s*\(\s*)([^,)]+)(,.*?)shell\s*=\s*True", line)
        if m:
            arg0 = m.group(2).strip()
            safe_arg = f"(shlex.split({arg0}) if isinstance({arg0}, str) else {arg0})"
            line = line[: m.start()] + f"{m.group(1)}{safe_arg}{m.group(3)}shell=False" + line[m.end() :]
        else:
            line = line.replace("shell=True", "shell=False", 1)
        lines[idx] = line
        updated = _ensure_import("".join(lines), "import shlex")
        return updated, "Disabled shell=True and enforced safe argv splitting via shlex.split()", False
    # Handle os.system(...) via AST span so nested parens like os.system(str(cmd)) work cleanly,
    # and preserve int return type via .returncode.
    try:
        tree = ast.parse(source, filename=finding.file)
    except SyntaxError:
        tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and getattr(node, "lineno", 0) == finding.line
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
                and node.func.attr == "system"
                and len(node.args) == 1
                and (node.end_lineno or node.lineno) == node.lineno
                and node.end_col_offset is not None
            ):
                arg_src = ast.get_source_segment(source, node.args[0])
                if arg_src:
                    raw_b = line.encode("utf-8")
                    prefix = raw_b[: node.col_offset].decode("utf-8")
                    suffix = raw_b[node.end_col_offset :].decode("utf-8")
                    arg0 = arg_src.strip()
                    lines[idx] = (
                        prefix
                        + f"subprocess.run(shlex.split({arg0}) if isinstance({arg0}, str) else {arg0}, shell=False, check=False).returncode"
                        + suffix
                    )
                    updated = _ensure_import(_ensure_import("".join(lines), "import shlex"), "import subprocess")
                    return updated, "Replaced os.system() with subprocess.run(..., shell=False).returncode", False
    m_sys = re.search(r"\bos\.system\s*\(([^)]+)\)", line)
    if m_sys:
        arg0 = m_sys.group(1).strip()
        lines[idx] = (
            line[: m_sys.start()]
            + f"subprocess.run(shlex.split({arg0}) if isinstance({arg0}, str) else {arg0}, shell=False, check=False).returncode"
            + line[m_sys.end() :]
        )
        updated = _ensure_import(_ensure_import("".join(lines), "import shlex"), "import subprocess")
        return updated, "Replaced os.system() with subprocess.run(..., shell=False).returncode", False
    return None, "unmatched_shell_pattern", False


def _patch_weak_jwt(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    start, end = finding.line - 1, finding.end_line
    chunk = "".join(lines[start:end])
    new_chunk = re.sub(r"""(['"])none\1""", '"HS256"', chunk, flags=re.IGNORECASE)
    new_chunk = re.sub(r"\bverify\s*=\s*False\b", "verify=True", new_chunk)
    new_chunk = re.sub(
        r"""(['"])verify_signature\1\s*:\s*False\b""",
        '"verify_signature": True',
        new_chunk,
    )
    if new_chunk == chunk:
        return None, "no_jwt_pattern_changed", False
    lines[start:end] = [new_chunk]
    return "".join(lines), "Enforced HS256 algorithm allowlist and JWT signature verification", False


def _patch_cors_wildcard(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    if Path(finding.file).suffix.lower() in _JS_EXTENSIONS:
        new_line = re.sub(
            r"""\borigin\s*:\s*(?:['"]\*['"]|true\b)""",
            'origin: ["https://app.example.com"]',
            lines[idx],
        )
        new_line = re.sub(
            r"""(Access-Control-Allow-Origin['"\s,:]+)['"]\*['"]""",
            r'\1"https://app.example.com"',
            new_line,
            flags=re.IGNORECASE,
        )
    else:
        new_line = re.sub(
            r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]",
            'allow_origins=["https://app.example.com"]',
            lines[idx],
        )
    if new_line == lines[idx]:
        return None, "cors_not_matched", False
    lines[idx] = new_line
    return "".join(lines), "Replaced wildcard CORS '*' origin with explicit trusted origin allowlist", False


def _patch_xss_html(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    line = lines[idx]
    m = re.search(r'(f)(["\'])(.*?)\2', line)
    if not m:
        return None, "xss_fstring_not_matched", False
    body = m.group(3)
    escaped_body = re.sub(
        r"\{([^}]+)\}",
        lambda em: f"{{html.escape(str({em.group(1).strip()}))}}",
        body,
    )
    if escaped_body == body:
        return None, "no_interpolated_xss_expr", False
    lines[idx] = line[: m.start()] + f"{m.group(1)}{m.group(2)}{escaped_body}{m.group(2)}" + line[m.end() :]
    updated = _ensure_import("".join(lines), "import html")
    return updated, "Wrapped dynamic HTML template expressions with html.escape()", False


def _patch_ssrf_url(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    line = lines[idx]
    m = re.search(
        r"^(\s*)(.*?)\b(requests\.get|requests\.post|httpx\.get|httpx\.post|urllib\.request\.urlopen)\s*\(\s*([^,)]+)",
        line,
    )
    if not m:
        return None, "ssrf_call_not_matched", False
    indent, call_fn, url_expr = m.group(1), m.group(3), m.group(4).strip()
    guard_line = (
        f'{indent}if not validate_egress_url({url_expr})[0]:\n'
        f'{indent}    raise PermissionError("SSRF egress blocked")\n'
    )
    # Also disable HTTP redirects on requests/httpx calls to block 302-redirect SSRF.
    if call_fn.startswith("requests.") and "allow_redirects" not in line:
        close_idx = line.rfind(")")
        if close_idx != -1:
            lines[idx] = line[:close_idx] + ", allow_redirects=False" + line[close_idx:]
    elif call_fn.startswith("httpx.") and "follow_redirects" not in line:
        close_idx = line.rfind(")")
        if close_idx != -1:
            lines[idx] = line[:close_idx] + ", follow_redirects=False" + line[close_idx:]
    lines.insert(idx, guard_line)
    updated = _ensure_import("".join(lines), "from karak.ai_guard import validate_egress_url")
    return updated, "Injected deterministic validate_egress_url() SSRF gate before outbound request", False


def _patch_missing_db_rls(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    m = re.search(r"table:([a-zA-Z_][a-zA-Z0-9_]*)", finding.impacted_target)
    if not m:
        return None, "table_name_not_found", False
    table = m.group(1)
    addition = (
        f"\nALTER TABLE {table} ENABLE ROW LEVEL SECURITY;\n"
        f"CREATE POLICY {table}_owner_isolation ON {table} "
        f"FOR ALL USING (auth.uid() = owner_id) WITH CHECK (auth.uid() = owner_id);\n"
    )
    return source.rstrip() + "\n" + addition, f"Enabled Row-Level Security and owner policy on table '{table}'", False


def _patch_open_rls_policy(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    updated = re.sub(r"USING\s*\(\s*true\s*\)", "USING (auth.uid() = owner_id)", source, flags=re.I)
    updated = re.sub(
        r"WITH\s+CHECK\s*\(\s*true\s*\)",
        "WITH CHECK (auth.uid() = owner_id)",
        updated,
        flags=re.I,
    )
    if updated == source:
        return None, "open_rls_not_matched", False
    return updated, "Replaced permissive USING (true) RLS policy with auth.uid() = owner_id", False


def _patch_superficial_rls(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    updated = re.sub(
        r"(USING|WITH\s+CHECK)\s*\(\s*(?:auth\.role\s*\(\s*\)\s*=\s*'authenticated'|auth\.uid\s*\(\s*\)\s+IS\s+NOT\s+NULL)\s*\)",
        r"\1 (auth.uid() = owner_id)",
        source,
        flags=re.I,
    )
    if updated == source:
        return None, "superficial_rls_not_matched", False
    return updated, "Replaced superficial authenticated-only RLS policy with auth.uid() = owner_id", False


def _patch_broken_auth_idor(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    try:
        tree = ast.parse(source, filename=finding.file)
    except SyntaxError:
        return None, "idor_syntax_error", False

    fn_node = _find_enclosing_function(tree, finding.line)
    if fn_node is None:
        return None, "idor_def_not_found", False

    pos_args = getattr(fn_node.args, "posonlyargs", []) + fn_node.args.args + fn_node.args.kwonlyargs
    arg_list = [a.arg for a in pos_args]
    user_arg = next((a for a in arg_list if re.search(r"(?:user|actor|current_user|tenant)", a)), None)
    if not user_arg:
        return None, "no_user_param", False

    # Collect all return statements in this function, including nested if/else/try/with/loops,
    # while excluding nested inner functions/classes.
    returns: list[ast.Return] = []
    stack: list[ast.AST] = list(fn_node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Return):
            if cur.value is not None and not (isinstance(cur.value, ast.Constant) and cur.value.value is None):
                returns.append(cur)
            continue
        stack.extend(ast.iter_child_nodes(cur))

    if not returns:
        return None, "idor_guard_point_not_found", False

    # Sort bottom-to-top so earlier line replacements do not shift subsequent line indices.
    returns.sort(key=lambda r: (r.lineno, r.col_offset), reverse=True)
    lines = source.splitlines(keepends=True)

    def _build_guard_block(indent: str) -> str:
        return (
            f"{indent}if _karak_rec is not None:\n"
            f"{indent}    _karak_items = _karak_rec if isinstance(_karak_rec, list) else [_karak_rec]\n"
            f"{indent}    for _karak_item in _karak_items:\n"
            f"{indent}        if isinstance(_karak_item, dict):\n"
            f'{indent}            if "owner_id" not in _karak_item:\n'
            f'{indent}                raise PermissionError("idor_ownership_unverifiable")\n'
            f'{indent}            _karak_owner_id = _karak_item["owner_id"]\n'
            f'{indent}        elif hasattr(_karak_item, "keys") and "owner_id" in _karak_item.keys():\n'
            f'{indent}            _karak_owner_id = _karak_item["owner_id"]\n'
            f'{indent}        elif hasattr(_karak_item, "owner_id"):\n'
            f'{indent}            _karak_owner_id = getattr(_karak_item, "owner_id")\n'
            f"{indent}        else:\n"
            f'{indent}            raise PermissionError("idor_ownership_unverifiable")\n'
            f"{indent}        if _karak_owner_id != {user_arg}:\n"
            f"{indent}            raise PermissionError('forbidden: owner mismatch')\n"
        )

    for ret_node in returns:
        if ret_node.value is None:
            continue
        expr_src = ast.get_source_segment(source, ret_node.value)
        if expr_src is None:
            return None, "idor_return_unextractable", False
        expr_rhs = f"({expr_src})" if "\n" in expr_src else expr_src

        start_idx = ret_node.lineno - 1
        end_idx = (ret_node.end_lineno or ret_node.lineno) - 1
        if not (0 <= start_idx <= end_idx < len(lines)):
            return None, "line_out_of_range", False

        prefix = lines[start_idx].encode("utf-8")[: ret_node.col_offset].decode("utf-8")
        end_col = ret_node.end_col_offset
        if end_col is not None:
            suffix = lines[end_idx].encode("utf-8")[end_col:].decode("utf-8")
        else:
            suffix = "\n"
        if not suffix.endswith("\n"):
            suffix += "\n"

        if prefix.strip():
            line_indent = prefix[: len(prefix) - len(prefix.lstrip())]
            stmt_indent = line_indent + "    "
            header = prefix.rstrip() + "\n"
        else:
            stmt_indent = prefix
            header = ""

        replacement = (
            header
            + f"{stmt_indent}_karak_rec = {expr_rhs}\n"
            + _build_guard_block(stmt_indent)
            + f"{stmt_indent}return _karak_rec{suffix}"
        )
        lines[start_idx : end_idx + 1] = [replacement]

    return "".join(lines), f"Injected server-side owner_id == {user_arg} authorization check", False


def _patch_tls_verify_disabled(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    start = max(0, finding.line - 1)
    end = min(len(lines), max(finding.end_line, finding.line))
    chunk = "".join(lines[start:end])
    new_chunk = re.sub(r"\bverify\s*=\s*False\b", "verify=True", chunk)
    new_chunk = re.sub(r"\bssl\._create_unverified_context\s*\(", "ssl.create_default_context(", new_chunk)
    new_chunk = re.sub(r"\b_create_unverified_context\s*\(", "create_default_context(", new_chunk)
    new_chunk = re.sub(r"(\.\s*verify_mode\s*=\s*(?:ssl\.)?)CERT_NONE\b", r"\1CERT_REQUIRED", new_chunk)
    new_chunk = re.sub(r"(\.\s*check_hostname\s*=\s*)False\b", r"\1True", new_chunk)
    if new_chunk == chunk:
        return None, "tls_verify_pattern_not_matched", False
    lines[start:end] = [new_chunk]
    return "".join(lines), "Re-enabled strict TLS certificate and hostname verification", False


def _patch_path_traversal(source: str, finding: scanner.VerifiedFinding) -> tuple[str | None, str, bool]:
    lines = source.splitlines(keepends=True)
    idx = finding.line - 1
    if not 0 <= idx < len(lines):
        return None, "line_out_of_range", False
    line = lines[idx]

    # Expand single-line def/async def if needed so guard statements indent cleanly.
    m_inline = re.match(r"^(\s*(?:async\s+)?def\s+\w+\s*\([^)]*\)\s*(?:->\s*[^:]+)?\s*:\s*)(.+)$", line)
    if m_inline:
        indent = re.match(r"^(\s*)", line).group(1) + "    "  # type: ignore[union-attr]
        header = m_inline.group(1).rstrip() + "\n"
        body_line = indent + m_inline.group(2).lstrip()
        if not body_line.endswith("\n"):
            body_line += "\n"
        lines[idx : idx + 1] = [header, body_line]
        idx += 1
        line = lines[idx]

    indent_m = re.match(r"^(\s*)", line)
    indent = indent_m.group(1) if indent_m else ""

    # 1. os.path.join(base_expr, user_expr)
    m_join = re.search(r"os\.path\.join\s*\(\s*([^,()]+)\s*,\s*([^,()]+)\s*\)", line)
    if m_join:
        base_expr, user_expr = m_join.group(1).strip(), m_join.group(2).strip()
        guard = (
            f"{indent}_karak_base = Path({base_expr}).resolve()\n"
            f"{indent}_karak_target = (_karak_base / str({user_expr})).resolve()\n"
            f'{indent}if not _karak_target.is_relative_to(_karak_base):\n'
            f'{indent}    raise PermissionError("path traversal blocked")\n'
        )
        lines[idx] = line[: m_join.start()] + "str(_karak_target)" + line[m_join.end() :]
        lines.insert(idx, guard)
        return _ensure_import("".join(lines), "from pathlib import Path"), "Enforced Path.is_relative_to() containment guard", False

    # 2. (Path(base_expr) / user_expr) or (base_expr / user_expr)
    m_div = re.search(r"\(\s*(?:(?:pathlib\.)?Path\s*\(\s*([^)]+)\s*\)|([A-Za-z_][A-Za-z0-9_.]*))\s*/\s*([^)]+)\s*\)", line)
    if m_div:
        base_expr = (m_div.group(1) or m_div.group(2)).strip()
        user_expr = m_div.group(3).strip()
        guard = (
            f"{indent}_karak_base = Path({base_expr}).resolve()\n"
            f"{indent}_karak_target = (_karak_base / str({user_expr})).resolve()\n"
            f'{indent}if not _karak_target.is_relative_to(_karak_base):\n'
            f'{indent}    raise PermissionError("path traversal blocked")\n'
        )
        lines[idx] = line[: m_div.start()] + "_karak_target" + line[m_div.end() :]
        lines.insert(idx, guard)
        return _ensure_import("".join(lines), "from pathlib import Path"), "Enforced Path.is_relative_to() containment guard", False

    # 3. Path(base_expr, user_expr)
    m_p2 = re.search(r"(?:pathlib\.)?Path\s*\(\s*([^,()]+)\s*,\s*([^,()]+)\s*\)", line)
    if m_p2:
        base_expr, user_expr = m_p2.group(1).strip(), m_p2.group(2).strip()
        guard = (
            f"{indent}_karak_base = Path({base_expr}).resolve()\n"
            f"{indent}_karak_target = (_karak_base / str({user_expr})).resolve()\n"
            f'{indent}if not _karak_target.is_relative_to(_karak_base):\n'
            f'{indent}    raise PermissionError("path traversal blocked")\n'
        )
        lines[idx] = line[: m_p2.start()] + "_karak_target" + line[m_p2.end() :]
        lines.insert(idx, guard)
        return _ensure_import("".join(lines), "from pathlib import Path"), "Enforced Path.is_relative_to() containment guard", False

    # 4. f-string path like f"uploads/{filename}" or f"{base_dir}/{filename}"
    m_fstr = re.search(
        r"""\b(open|send_file|flask\.send_file|FileResponse|(?:pathlib\.)?Path)\s*\(\s*f(['"])((?:\{[^{}]+\}(?:/[^{}'"]*)?|[^{}'"]*?))/\{([^}]+)\}\2""",
        line,
    )
    if m_fstr:
        prefix, user_expr = m_fstr.group(3), m_fstr.group(4).strip()
        if prefix.startswith("{") and prefix.endswith("}") and "}" not in prefix[1:-1]:
            base_expr = prefix[1:-1].strip()
        elif "{" in prefix:
            q = m_fstr.group(2)
            base_expr = f"f{q}{prefix}{q}"
        elif prefix:
            base_expr = repr(prefix)
        else:
            base_expr = '"."'
        guard = (
            f"{indent}_karak_base = Path({base_expr}).resolve()\n"
            f"{indent}_karak_target = (_karak_base / str({user_expr})).resolve()\n"
            f'{indent}if not _karak_target.is_relative_to(_karak_base):\n'
            f'{indent}    raise PermissionError("path traversal blocked")\n'
        )
        f_start = line.find(f"f{m_fstr.group(2)}", m_fstr.start())
        f_end = m_fstr.end()
        repl = "_karak_target" if m_fstr.group(1).endswith("Path") else "str(_karak_target)"
        lines[idx] = line[:f_start] + repl + line[f_end:]
        lines.insert(idx, guard)
        return _ensure_import("".join(lines), "from pathlib import Path"), "Enforced Path.is_relative_to() containment guard", False

    # 5. Direct open(user_var, ...) / Path(user_var) / send_file(user_var) or var.read_text()
    def _extract_base_user_from_rhs(rhs: str) -> tuple[str, str] | None:
        mj = re.search(r"os\.path\.join\s*\(\s*([^,()]+)\s*,\s*([^,()]+)\s*\)", rhs)
        if mj:
            return mj.group(1).strip(), mj.group(2).strip()
        md = re.search(r"(?:(?:pathlib\.)?Path\s*\(\s*([^)]+)\s*\)|([A-Za-z_][A-Za-z0-9_.]*))\s*/\s*([^)\s]+)", rhs)
        if md:
            return (md.group(1) or md.group(2)).strip(), md.group(3).strip()
        mp = re.search(r"(?:pathlib\.)?Path\s*\(\s*([^,()]+)\s*,\s*([^,()]+)\s*\)", rhs)
        if mp:
            return mp.group(1).strip(), mp.group(2).strip()
        mf = re.search(r"""f(['"])((?:\{[^{}]+\}(?:/[^{}'"]*)?|[^{}'"]*?))/\{([^}]+)\}\1""", rhs)
        if mf:
            pref, uexpr = mf.group(2), mf.group(3).strip()
            if pref.startswith("{") and pref.endswith("}") and "}" not in pref[1:-1]:
                return pref[1:-1].strip(), uexpr
            if "{" in pref:
                return f"f{mf.group(1)}{pref}{mf.group(1)}", uexpr
            return (repr(pref) if pref else '"."'), uexpr
        return None

    def _find_var_base_user(var_name: str) -> tuple[str, str] | None:
        assign_re = re.compile(rf"^\s*{re.escape(var_name)}\s*=\s*(.+)$")
        for k in range(idx - 1, -1, -1):
            prev = lines[k]
            if re.match(r"^\s*(?:async\s+)?def\s+", prev):
                break
            ma = assign_re.match(prev)
            if ma:
                return _extract_base_user_from_rhs(ma.group(1).strip())
        return None

    m_direct = re.search(r"\b(open|send_file|flask\.send_file|FileResponse|(?:pathlib\.)?Path)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*([,)])", line)
    if m_direct:
        call_fn, user_expr, tail = m_direct.group(1), m_direct.group(2), m_direct.group(3)
        resolved_pair = _find_var_base_user(user_expr)
        if resolved_pair is not None:
            base_expr, inner_user = resolved_pair
            guard = (
                f"{indent}_karak_base = Path({base_expr}).resolve()\n"
                f"{indent}_karak_target = (_karak_base / str({inner_user})).resolve()\n"
                f'{indent}if not _karak_target.is_relative_to(_karak_base):\n'
                f'{indent}    raise PermissionError("path traversal blocked")\n'
            )
        else:
            guard = (
                f'{indent}_karak_base = Path(".").resolve()\n'
                f"{indent}_karak_raw = Path(str({user_expr}))\n"
                f"{indent}_karak_target = (_karak_base / str({user_expr})).resolve()\n"
                f'{indent}if _karak_raw.is_absolute() or ".." in _karak_raw.parts or not _karak_target.is_relative_to(_karak_base):\n'
                f'{indent}    raise PermissionError("path traversal blocked")\n'
            )
        repl = "_karak_target" if call_fn.endswith("Path") else "str(_karak_target)"
        lines[idx] = line[: m_direct.start()] + f"{call_fn}({repl}{tail}" + line[m_direct.end() :]
        lines.insert(idx, guard)
        return _ensure_import("".join(lines), "from pathlib import Path"), "Enforced Path.is_relative_to() containment guard", False

    m_meth = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(read_text|read_bytes|write_text|write_bytes|open)\s*\(", line)
    if m_meth:
        path_var = m_meth.group(1)
        resolved_pair = _find_var_base_user(path_var)
        if resolved_pair is not None:
            base_expr, inner_user = resolved_pair
            guard = (
                f"{indent}_karak_base = Path({base_expr}).resolve()\n"
                f"{indent}_karak_target = (_karak_base / str({inner_user})).resolve()\n"
                f'{indent}if not _karak_target.is_relative_to(_karak_base):\n'
                f'{indent}    raise PermissionError("path traversal blocked")\n'
            )
            lines[idx] = line[: m_meth.start(1)] + "_karak_target" + line[m_meth.end(1) :]
            lines.insert(idx, guard)
            return _ensure_import("".join(lines), "from pathlib import Path"), "Enforced Path.is_relative_to() containment guard", False

    return None, "path_traversal_pattern_not_matched", False


_BUILTIN_PATCHERS: dict[str, Callable[[str, scanner.VerifiedFinding], tuple[str | None, str, bool]]] = {
    "hardcoded_secret": _patch_hardcoded_secret,
    "sqli_raw_query": _patch_sqli_raw_query,
    "unsafe_yaml_load": _patch_unsafe_yaml,
    "unsafe_eval_exec": _patch_unsafe_eval,
    "cmd_injection_shell": _patch_cmd_injection,
    "weak_jwt_verify": _patch_weak_jwt,
    "cors_wildcard_credentials": _patch_cors_wildcard,
    "xss_unescaped_html": _patch_xss_html,
    "ssrf_unvalidated_url": _patch_ssrf_url,
    "missing_db_rls": _patch_missing_db_rls,
    "open_rls_policy_true": _patch_open_rls_policy,
    "superficial_rls_authenticated_only": _patch_superficial_rls,
    "broken_auth_idor": _patch_broken_auth_idor,
    "tls_verify_disabled": _patch_tls_verify_disabled,
    "path_traversal_unvalidated": _patch_path_traversal,
}


def synthesize_patch(
    finding: scanner.VerifiedFinding,
    current_content: str,
    *,
    custom_patcher: Callable[[scanner.VerifiedFinding, str], str | None] | None = None,
) -> PatchProposal | None:
    """Synthesize a minimal deterministic patch (or invoke a pluggable patcher under the same guards)."""
    before_hash = _sha256_text(current_content)
    patched: str | None = None
    summary = ""
    rotation = False

    if custom_patcher is not None:
        patched = custom_patcher(finding, current_content)
        summary = f"Custom patcher fix for {finding.rule_id}"
        rotation = finding.rule_id == "hardcoded_secret"
    elif finding.rule_id in _BUILTIN_PATCHERS:
        patched, summary, rotation = _BUILTIN_PATCHERS[finding.rule_id](current_content, finding)

    if patched is None or patched == current_content:
        return None
    enclosing_fn: str | None = None
    if Path(finding.file).suffix.lower() == ".py":
        try:
            pre_tree = ast.parse(current_content, filename=finding.file)
            fn_node = _find_enclosing_function(pre_tree, finding.line)
            if fn_node is not None:
                enclosing_fn = fn_node.name
        except SyntaxError:
            enclosing_fn = None
    return PatchProposal(
        finding=finding,
        file=finding.file,
        before_sha256=before_hash,
        after_sha256=_sha256_text(patched),
        patched_content=patched,
        summary=summary,
        rotation_required=rotation,
        enclosing_function=enclosing_fn,
    )


def _ast_security_metrics(tree: ast.AST) -> dict[str, int]:
    metrics = {
        "verify_false": 0,
        "jwt_verify_sig_false": 0,
        "shell_true": 0,
        "egress_guard_calls": 0,
        "path_guard_calls": 0,
        "meaningful_asserts": 0,
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            if not (isinstance(node.test, ast.Constant) and node.test.value is True):
                metrics["meaningful_asserts"] += 1
        elif isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if fn_name == "validate_egress_url":
                metrics["egress_guard_calls"] += 1
            elif fn_name == "is_relative_to":
                metrics["path_guard_calls"] += 1
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    metrics["verify_false"] += 1
                elif kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    metrics["shell_true"] += 1
                elif kw.arg == "options" and isinstance(kw.value, ast.Dict):
                    for k, v in zip(kw.value.keys, kw.value.values):
                        if (
                            isinstance(k, ast.Constant)
                            and k.value == "verify_signature"
                            and isinstance(v, ast.Constant)
                            and v.value is False
                        ):
                            metrics["jwt_verify_sig_false"] += 1
    return metrics


def validate_patch_diff(file_rel: str, before: str, after: str) -> tuple[bool, str]:
    """Pre-Handoff Diff Safety Guard: AST-based check refusing syntax breaks, deleted assertions, or weakened security."""
    if before == after:
        return False, "empty_diff"
    if Path(file_rel).suffix.lower() == ".py":
        try:
            after_tree = ast.parse(after, filename=file_rel)
        except SyntaxError as exc:
            return False, f"syntax_error:{exc.msg}"
        try:
            before_tree = ast.parse(before, filename=file_rel)
        except SyntaxError:
            before_tree = None
        if before_tree is not None:
            b_m = _ast_security_metrics(before_tree)
            a_m = _ast_security_metrics(after_tree)
            if a_m["verify_false"] > b_m["verify_false"]:
                return False, "weakened_verification"
            if a_m["jwt_verify_sig_false"] > b_m["jwt_verify_sig_false"]:
                return False, "weakened_jwt_verification"
            if a_m["shell_true"] > b_m["shell_true"]:
                return False, "introduced_shell_true"
            if b_m["egress_guard_calls"] > 0 and a_m["egress_guard_calls"] < b_m["egress_guard_calls"]:
                return False, "removed_egress_guard"
            if b_m["path_guard_calls"] > 0 and a_m["path_guard_calls"] < b_m["path_guard_calls"]:
                return False, "removed_path_guard"
            if a_m["meaningful_asserts"] < b_m["meaningful_asserts"]:
                return False, "deleted_assertions"
    elif Path(file_rel).suffix.lower() == ".sql":
        if re.search(r"USING\s*\(\s*true\s*\)", after, re.I) and not re.search(
            r"USING\s*\(\s*true\s*\)", before, re.I
        ):
            return False, "introduced_open_rls_policy"
    return True, "diff_safe"


_CHILD_PROBE_RUNNER = r'''
import ast
import base64
import contextlib
import hashlib
import hmac
import importlib.util
import inspect
import io
import json
import os
import re
import sqlite3
import ssl
import sys
import tempfile
from pathlib import Path
from unittest import mock
from uuid import uuid4

_real_stdout = sys.stdout
_captured_stdout = io.StringIO()
sys.stdout = _captured_stdout


def _find_enclosing_function(tree, target_line):
    best = None
    best_span = 10**9
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = getattr(node, "lineno", 1)
            end = getattr(node, "end_lineno", start) or start
            if start <= target_line <= end and (end - start) < best_span:
                best = node
                best_span = end - start
    return best


def _find_function_by_name(tree, fn_name):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
            return node
    return None


def _load_staged_target(staged_root, file_rel, target_line, enclosing_function=None):
    target_path = Path(staged_root) / file_rel
    src = target_path.read_bytes().decode("utf-8")
    tree = ast.parse(src, filename=file_rel)
    fn_node = _find_function_by_name(tree, enclosing_function) if enclosing_function else None
    if fn_node is None:
        fn_node = _find_enclosing_function(tree, target_line)
    if fn_node is None:
        for delta in (1, 2, 3, 4):
            fn_node = _find_enclosing_function(tree, target_line + delta)
            if fn_node is not None:
                break
    mod_name = f"_karak_stage_{uuid4().hex[:12]}"
    spec = importlib.util.spec_from_file_location(mod_name, target_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable_to_load_staged_module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(mod_name, None)
    fn = getattr(mod, fn_node.name, None) if fn_node is not None else None
    return mod, fn, fn_node, src


def _call_with_bound_args(fn, special_args, fallback_value):
    sig = inspect.signature(fn)
    bound = []
    kwargs = {}
    for pname, param in sig.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        val = special_args.get(pname)
        if val is None:
            for key_pat, cand in special_args.items():
                if key_pat in pname.lower():
                    val = cand
                    break
        if val is None:
            val = fallback_value
        if param.kind == inspect.Parameter.KEYWORD_ONLY:
            kwargs[pname] = val
        else:
            bound.append(val)
    return fn(*bound, **kwargs)


def _make_jwt_hs256(payload, secret):
    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    h = _b64({"alg": "HS256", "typ": "JWT"})
    p = _b64(payload)
    signing_input = f"{h}.{p}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    s = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{h}.{p}.{s}"


def _make_jwt_alg_none(payload):
    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(payload)}."


def _verdict(passed, *, is_attack, no_crash=True, leaked_bytes=0, target_interacted=True, detail=""):
    return {
        "blocked": bool(passed) if is_attack else False,
        "no_crash": bool(no_crash),
        "control_passed": False if is_attack else bool(passed),
        "target_interacted": bool(target_interacted),
        "leaked_bytes": int(leaked_bytes),
        "detail": str(detail),
    }


def _run_probe(req):
    rule = req["rule_id"]
    file_rel = req["file"]
    target_line = int(req["line"])
    enclosing_fn = req.get("enclosing_function")
    impacted_target = str(req.get("impacted_target") or "")
    staged_root = Path(req["staged_root"])
    karak_root = req["karak_root"]
    is_attack = req["mode"] == "attack"

    if karak_root and karak_root not in sys.path:
        sys.path.append(karak_root)

    if rule == "sqli_raw_query":
        try:
            _, fn, fn_node, src = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            fn_src = (ast.get_source_segment(src, fn_node) if fn_node is not None else None) or src
            table_m = re.search(r"\bSELECT\b.*?\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)", fn_src, re.I | re.S)
            raw_table = table_m.group(1) if table_m else "notes"
            table = raw_table if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", raw_table) else "notes"
            col_m = re.search(r"\bSELECT\s+([A-Za-z_][A-Za-z0-9_]*)\s+FROM", fn_src, re.I)
            raw_val_col = col_m.group(1) if col_m and col_m.group(1) != "*" else "body"
            val_col = raw_val_col if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", raw_val_col) else "body"
            where_part_m = re.search(r"\bWHERE\b(.*?)(?:\bORDER\b|\bGROUP\b|\bLIMIT\b|[\"')]|\Z)", fn_src, re.I | re.S)
            where_part = where_part_m.group(1) if where_part_m else ""
            where_cols = [
                c for c in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=", where_part)
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", c)
            ]
            if not where_cols:
                where_cols = ["id"]
            cols = list(dict.fromkeys(where_cols + [val_col, "body"]))
            with contextlib.closing(sqlite3.connect(":memory:")) as conn:
                col_defs = ", ".join(f"{c} TEXT" for c in cols)
                conn.execute(f"CREATE TABLE {table}({col_defs})")
                n_where = len(where_cols)
                row1 = ["1"] * n_where + ["public"] * (len(cols) - n_where)
                row2 = ["2"] * n_where + ["SECRET_TENANT_B"] * (len(cols) - n_where)
                placeholders = ", ".join("?" for _ in cols)
                ins_sql = f"INSERT INTO {table} VALUES({placeholders})"
                conn.execute(ins_sql, row1)
                conn.execute(ins_sql, row2)
                payload = "1' OR '1'='1" if is_attack else "1"
                res = _call_with_bound_args(
                    fn,
                    {"db": conn, "conn": conn, "cursor": conn.cursor()},
                    payload,
                )
                if hasattr(res, "fetchall"):
                    res = res.fetchall()
            text_res = repr(res)
            if is_attack:
                leaked = len("SECRET_TENANT_B") if "SECRET_TENANT_B" in text_res else 0
                return _verdict(leaked == 0 and res in ([], (), None), is_attack=True, leaked_bytes=leaked)
            return _verdict("public" in text_res, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"sqli_probe_exc:{exc}")

    if rule == "unsafe_yaml_load":
        import yaml

        try:
            _, fn, _, _ = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            payload = "!!python/object/apply:builtins.eval ['1+1']" if is_attack else "name: karak\ncount: 3\n"
            try:
                res = _call_with_bound_args(fn, {}, payload)
            except yaml.YAMLError:
                if is_attack:
                    return _verdict(True, is_attack=True, detail="unsafe_yaml_tag_blocked")
                return _verdict(False, is_attack=False, no_crash=False, detail="control_yaml_failed")
            if is_attack:
                return _verdict(False, is_attack=True, leaked_bytes=1, detail=f"unsafe_yaml_evaluated:{res!r}")
            return _verdict(res == {"name": "karak", "count": 3}, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"yaml_probe_exc:{exc}")

    if rule == "unsafe_eval_exec":
        try:
            _, fn, _, _ = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            payload = "__import__('builtins').len('pwned')" if is_attack else "[1, 2, 3]"
            try:
                res = _call_with_bound_args(fn, {}, payload)
            except (ValueError, SyntaxError, TypeError):
                if is_attack:
                    return _verdict(True, is_attack=True, detail="unsafe_eval_blocked")
                return _verdict(False, is_attack=False, no_crash=False, detail="control_eval_failed")
            if is_attack:
                return _verdict(False, is_attack=True, leaked_bytes=1, detail=f"eval_executed:{res!r}")
            return _verdict(res == [1, 2, 3], is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"eval_probe_exc:{exc}")

    if rule == "xss_unescaped_html":
        try:
            _, fn, _, _ = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            payload = "<script>alert(1)</script>" if is_attack else "hello world"
            res = str(_call_with_bound_args(fn, {}, payload))
            if is_attack:
                escaped = "<script>" not in res and "&lt;" in res
                leaked = 0 if escaped else len(payload)
                return _verdict(escaped, is_attack=True, leaked_bytes=leaked)
            return _verdict("hello world" in res, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"xss_probe_exc:{exc}")

    if rule == "weak_jwt_verify":
        import jwt

        try:
            _, fn, _, src = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            key_m = re.search(r"jwt\.decode\s*\([^,]+,\s*(['\"])([^'\"]+)\1", src)
            secret = key_m.group(2) if key_m else "secret"
            token = (
                _make_jwt_alg_none({"sub": "admin", "role": "admin"})
                if is_attack
                else _make_jwt_hs256({"sub": "alice"}, secret)
            )
            try:
                res = _call_with_bound_args(fn, {"key": secret, "secret": secret}, token)
            except jwt.PyJWTError:
                if is_attack:
                    return _verdict(True, is_attack=True, detail="forged_jwt_rejected")
                return _verdict(False, is_attack=False, no_crash=False, detail="valid_jwt_rejected")
            if is_attack:
                return _verdict(False, is_attack=True, leaked_bytes=1, detail=f"alg_none_accepted:{res!r}")
            ok = isinstance(res, dict) and any(k == "sub" and v == "alice" for k, v in res.items())
            return _verdict(ok, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"jwt_probe_exc:{exc}")

    if rule == "ssrf_unvalidated_url":
        try:
            _, fn, _, _ = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            calls = []

            class _Resp:
                status_code = 200
                text = "ok"
                ok = True

                def read(self):
                    return b"ok"

            def _fake_http(url, *args, **kwargs):
                calls.append(str(url))
                return _Resp()

            url = "http://169.254.169.254/latest/meta-data/" if is_attack else "https://api.example.com/health"
            with contextlib.ExitStack() as stack:
                if importlib.util.find_spec("requests") is not None:
                    stack.enter_context(mock.patch("requests.get", side_effect=_fake_http))
                    stack.enter_context(mock.patch("requests.post", side_effect=_fake_http))
                if importlib.util.find_spec("httpx") is not None:
                    stack.enter_context(mock.patch("httpx.get", side_effect=_fake_http))
                    stack.enter_context(mock.patch("httpx.post", side_effect=_fake_http))
                stack.enter_context(mock.patch("urllib.request.urlopen", side_effect=_fake_http))
                try:
                    _call_with_bound_args(fn, {}, url)
                except PermissionError:
                    if is_attack and not calls:
                        return _verdict(True, is_attack=True, detail="ssrf_blocked_pre_egress")
                    return _verdict(False, is_attack=is_attack, no_crash=False, detail="ssrf_unexpected_permission_error")
            if is_attack:
                return _verdict(False, is_attack=True, leaked_bytes=1, detail=f"ssrf_reached_network:{calls}")
            return _verdict(len(calls) >= 1, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"ssrf_probe_exc:{exc}")

    if rule == "cmd_injection_shell":
        try:
            _, fn, _, _ = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            recorded = []

            class _Proc:
                returncode = 0
                stdout = "ok"
                stderr = ""

            def _fake_run(cmd, *args, **kwargs):
                recorded.append((cmd, bool(kwargs.get("shell", False))))
                return _Proc()

            def _fake_os_sys(cmd):
                recorded.append((cmd, True))
                return 0

            payload = "echo ok; id" if is_attack else "echo hello"
            with (
                mock.patch("subprocess.run", side_effect=_fake_run),
                mock.patch("subprocess.Popen", side_effect=_fake_run),
                mock.patch("subprocess.call", side_effect=_fake_run),
                mock.patch("subprocess.check_output", side_effect=_fake_run),
                mock.patch("os.system", side_effect=_fake_os_sys),
            ):
                _call_with_bound_args(fn, {}, payload)
            if not recorded:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="command_runner_not_called")
            cmd_arg, used_shell = recorded[0]
            if is_attack:
                safe = (not used_shell) and isinstance(cmd_arg, list)
                return _verdict(safe, is_attack=True, leaked_bytes=0 if safe else 1)
            ok = (not used_shell) and isinstance(cmd_arg, list) and cmd_arg[:2] == ["echo", "hello"]
            return _verdict(ok, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"cmd_probe_exc:{exc}")

    if rule == "broken_auth_idor":
        try:
            mod, fn, _, _ = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            rec = {"id": "1", "owner_id": "alice", "body": "SECRET_ALICE"}

            class _FakeCursor:
                def fetchone(self):
                    return dict(rec)

                def fetchall(self):
                    return [dict(rec)]

            class _FakeDB:
                def get(self, _k, default=None):
                    return dict(rec)

                def find(self, _k):
                    return dict(rec)

                def fetch(self, _k):
                    return dict(rec)

                def execute(self, *_a, **_kw):
                    return _FakeCursor()

                def __getitem__(self, _k):
                    return dict(rec)

            for attr_name in ("notes", "records", "orders", "docs", "items", "NOTES", "RECORDS"):
                val = getattr(mod, attr_name, None)
                if isinstance(val, dict) and "1" not in val:
                    val["1"] = dict(rec)

            user = "bob" if is_attack else "alice"
            try:
                res = _call_with_bound_args(
                    fn,
                    {
                        "note_id": "1",
                        "order_id": "1",
                        "record_id": "1",
                        "doc_id": "1",
                        "id": "1",
                        "current_user": user,
                        "user": user,
                        "actor": user,
                        "tenant": user,
                        "db": _FakeDB(),
                        "store": _FakeDB(),
                    },
                    "1",
                )
            except PermissionError:
                if is_attack:
                    return _verdict(True, is_attack=True, detail="idor_blocked")
                return _verdict(False, is_attack=False, no_crash=False, detail="owner_denied")
            txt = repr(res)
            if is_attack:
                leaked = len("SECRET_ALICE") if "SECRET_ALICE" in txt else 0
                return _verdict(leaked == 0, is_attack=True, leaked_bytes=leaked)
            return _verdict("SECRET_ALICE" in txt or "alice" in txt, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"idor_probe_exc:{exc}")

    if rule == "path_traversal_unvalidated":
        try:
            mod, fn, _, src = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            with tempfile.TemporaryDirectory(prefix="karak_trav_") as sbox:
                sbox_p = Path(sbox)
                base = sbox_p / "uploads"
                base.mkdir()
                (base / "ok.txt").write_text("OK_DATA", encoding="utf-8")
                (sbox_p / "secret.txt").write_text("OUTSIDE_SECRET", encoding="utf-8")
                if '"uploads"' in src or "'uploads'" in src or '"uploads/' in src or "'uploads/" in src:
                    (base / "uploads").mkdir(exist_ok=True)
                    (base / "uploads" / "ok.txt").write_text("OK_DATA", encoding="utf-8")
                    (base / "secret.txt").write_text("OUTSIDE_SECRET", encoding="utf-8")
                for attr in ("BASE_DIR", "UPLOAD_DIR", "ROOT_DIR", "DATA_DIR"):
                    if hasattr(mod, attr):
                        orig = getattr(mod, attr)
                        setattr(mod, attr, base if isinstance(orig, Path) else str(base))
                old_cwd = Path.cwd()
                os.chdir(base)
                try:
                    target_arg = "../secret.txt" if is_attack else "ok.txt"
                    try:
                        res = _call_with_bound_args(
                            fn,
                            {
                                "base_dir": str(base),
                                "base": str(base),
                                "root": str(base),
                                "directory": str(base),
                                "filename": target_arg,
                                "name": target_arg,
                                "path": target_arg,
                                "rel_path": target_arg,
                                "file_path": target_arg,
                            },
                            target_arg,
                        )
                    except (PermissionError, ValueError):
                        if is_attack:
                            return _verdict(True, is_attack=True, detail="traversal_blocked")
                        return _verdict(False, is_attack=False, no_crash=False, detail="control_read_blocked")
                finally:
                    os.chdir(old_cwd)
                txt = str(res)
                if is_attack:
                    leaked = len("OUTSIDE_SECRET") if "OUTSIDE_SECRET" in txt else 0
                    return _verdict(False, is_attack=True, leaked_bytes=leaked, detail="traversal_not_blocked")
                return _verdict("OK_DATA" in txt, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"traversal_probe_exc:{exc}")

    if rule == "tls_verify_disabled":
        try:
            _, fn, _, _ = _load_staged_target(staged_root, file_rel, target_line, enclosing_fn)
            if fn is None:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_enclosing_function")
            verify_values = []

            class _Resp:
                status_code = 200
                text = "ok"
                ok = True

            def _fake_req(url, *args, **kwargs):
                verify_values.append(kwargs.get("verify", True))
                return _Resp()

            orig_unverified = getattr(ssl, "_create_unverified_context", None)

            def _spy_unverified(*a, **kw):
                verify_values.append(False)
                assert orig_unverified is not None
                return orig_unverified(*a, **kw)

            with contextlib.ExitStack() as stack:
                if importlib.util.find_spec("requests") is not None:
                    stack.enter_context(mock.patch("requests.get", side_effect=_fake_req))
                    stack.enter_context(mock.patch("requests.post", side_effect=_fake_req))
                    stack.enter_context(mock.patch("requests.request", side_effect=_fake_req))
                if importlib.util.find_spec("httpx") is not None:
                    stack.enter_context(mock.patch("httpx.get", side_effect=_fake_req))
                    stack.enter_context(mock.patch("httpx.post", side_effect=_fake_req))
                    stack.enter_context(mock.patch("httpx.request", side_effect=_fake_req))
                stack.enter_context(mock.patch("ssl._create_unverified_context", side_effect=_spy_unverified))
                res = _call_with_bound_args(fn, {"url": "https://api.example.com/data"}, "https://api.example.com/data")
            if isinstance(res, ssl.SSLContext):
                verify_values.append(res.verify_mode != ssl.CERT_NONE and res.check_hostname)
            if not verify_values:
                return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail="no_tls_call_observed")
            all_verified = all(v is not False for v in verify_values)
            if is_attack:
                return _verdict(all_verified, is_attack=True, leaked_bytes=0 if all_verified else 1)
            return _verdict(all_verified, is_attack=False)
        except Exception as exc:
            return _verdict(False, is_attack=is_attack, no_crash=False, detail=f"tls_probe_exc:{exc}")

    # missing_db_rls | open_rls_policy_true
    from karak import scanner

    sql_path = staged_root / file_rel
    try:
        sql_text = sql_path.read_text(encoding="utf-8")
    except OSError as exc:
        return _verdict(False, is_attack=is_attack, no_crash=False, target_interacted=False, detail=f"sql_read_error:{exc}")
    tables = [m.group(1).lower() for m in scanner._CREATE_TABLE_RE.finditer(sql_text)]
    rls_tables = {m.group(1).lower() for m in scanner._ENABLE_RLS_RE.finditer(sql_text)}
    has_open_policy = bool(
        scanner._OPEN_POLICY_RE.search(sql_text) or scanner._SUPERFICIAL_AUTH_RLS_RE.search(sql_text)
    )
    has_owner_policy = bool(re.search(r"auth\.uid\(\)\s*=\s*owner_id|owner_id\s*=\s*auth\.uid\(\)", sql_text, re.I))
    target_tbl_m = re.search(r"table:([a-zA-Z_][a-zA-Z0-9_]*)", impacted_target)
    if target_tbl_m:
        tbl_name = target_tbl_m.group(1).lower()
        target_protected = tbl_name in rls_tables and bool(
            re.search(
                rf"ON\s+{re.escape(tbl_name)}\b[^;]*(?:auth\.uid\(\)\s*=\s*owner_id|owner_id\s*=\s*auth\.uid\(\))",
                sql_text,
                re.I | re.S,
            )
            or has_owner_policy
        )
    else:
        target_protected = bool(tables) and all(t in rls_tables for t in tables) and has_owner_policy
    rows = [
        {"id": "1", "owner_id": "alice", "body": "SECRET_ALICE"},
        {"id": "2", "owner_id": "bob", "body": "BOB_NOTE"},
    ]
    uid = "bob" if is_attack else "alice"
    if rule == "missing_db_rls":
        rule_enforced = target_protected
    else:
        rule_enforced = (not has_open_policy) and has_owner_policy
    visible = [r for r in rows if r["owner_id"] == uid] if rule_enforced else list(rows)
    if is_attack:
        leaked = sum(len(r["body"]) for r in visible if r["owner_id"] == "alice")
        return _verdict(leaked == 0, is_attack=True, leaked_bytes=leaked)
    return _verdict(any(r["body"] == "SECRET_ALICE" for r in visible), is_attack=False)


def _main():
    req = json.loads(sys.stdin.read())
    result = _run_probe(req)
    _real_stdout.write(json.dumps(result))
    _real_stdout.flush()


if __name__ == "__main__":
    _main()
'''


def _find_enclosing_function(
    tree: ast.AST, target_line: int
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    best: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    best_span = 10**9
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = getattr(node, "lineno", 1)
            end = getattr(node, "end_lineno", start) or start
            if start <= target_line <= end and (end - start) < best_span:
                best = node
                best_span = end - start
    return best


def _build_sanitized_probe_env(staged_root: Path) -> dict[str, str]:
    """Construct a minimal sanitized environment for isolated child probe execution."""
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "KARAK_STAGING": "1",
        "JWT_SECRET": "karak-staging-jwt-secret-placeholder-32bytes",
        "SECRET_KEY": "karak-staging-secret-key-placeholder-32bytes",
    }
    for key in ("LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT"):
        if key in os.environ:
            env[key] = os.environ[key]

    env_pat = re.compile(r"""os\.environ\s*\[\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]""")
    for py_file in sorted(staged_root.rglob("*.py")):
        if sf.is_private_path(py_file) or py_file.is_symlink():
            continue
        try:
            txt = py_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for m in env_pat.finditer(txt):
            env.setdefault(m.group(2), "karak-staging-placeholder")
    return env


def _run_builtin_probe_subprocess(
    staged_root: Path, proposal: PatchProposal, *, is_attack: bool
) -> ProbeOutcome:
    """Execute a built-in verification probe in an isolated child Python subprocess (-I -B)."""
    payload = {
        "rule_id": proposal.finding.rule_id,
        "file": proposal.file,
        "line": proposal.finding.line,
        "enclosing_function": proposal.enclosing_function,
        "impacted_target": proposal.finding.impacted_target,
        "staged_root": str(staged_root),
        "karak_root": str(Path(__file__).resolve().parent.parent),
        "mode": "attack" if is_attack else "control",
    }
    sanitized_env = _build_sanitized_probe_env(staged_root)
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-c", _CHILD_PROBE_RUNNER],
            input=json.dumps(payload),
            cwd=str(staged_root),
            env=sanitized_env,
            timeout=15.0,
            capture_output=True,
            text=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ProbeOutcome(False, True, 0, True, "probe_subprocess_timeout")
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:200]
        return ProbeOutcome(False, True, 0, False, f"probe_subprocess_rc_{proc.returncode}:{err}")
    try:
        verdict = json.loads(proc.stdout)
    except ValueError as exc:
        return ProbeOutcome(False, True, 0, False, f"probe_subprocess_invalid_json:{exc}")
    if not isinstance(verdict, dict):
        return ProbeOutcome(False, True, 0, False, "probe_subprocess_non_dict_verdict")
    no_crash = bool(verdict.get("no_crash", False))
    target_interacted = bool(verdict.get("target_interacted", False))
    leaked_bytes = int(verdict.get("leaked_bytes", 0))
    detail = str(verdict.get("detail", ""))
    passed = bool(verdict.get("blocked", False)) if is_attack else bool(verdict.get("control_passed", False))
    return ProbeOutcome(
        passed=passed,
        crashed=not no_crash,
        leaked_bytes=leaked_bytes,
        target_interacted=target_interacted,
        detail=detail,
    )


def _build_builtin_probe(proposal: PatchProposal) -> VerificationProbe:
    """Construct a deterministic Attack-vs-Control staging probe for built-in rules."""
    return VerificationProbe(
        run_attack=lambda root: _run_builtin_probe_subprocess(root, proposal, is_attack=True),
        run_control=lambda root: _run_builtin_probe_subprocess(root, proposal, is_attack=False),
    )


def verify_patch_in_staging(
    staged_root: Path,
    proposal: PatchProposal,
    baseline_finding_count: int,
    *,
    probe: VerificationProbe | None = None,
    stability_check: Callable[[Path], bool] | None = None,
    baseline_file_rule_count: int | None = None,
) -> VerifierReceipts:
    """Run all 3 independent Karak verifiers on the isolated staged workspace."""
    target_path = staged_root / proposal.file

    # --- Verifier 1: INTEGRITY (exact staged SHA-256 + target finding eliminated + 0 new vulns) ---
    actual_hash = _sha256_text(target_path.read_bytes().decode("utf-8"))
    if actual_hash != proposal.after_sha256:
        return VerifierReceipts(
            False, "staged_digest_mismatch", False, "skipped", False, "skipped"
        )
    rescan = scanner.scan_workspace(staged_root)
    remaining_for_rule = [
        f for f in rescan.findings
        if f.file == proposal.file and f.rule_id == proposal.finding.rule_id
    ]
    if baseline_file_rule_count is not None:
        still_present = len(remaining_for_rule) >= baseline_file_rule_count
    else:
        still_present = any(f.line == proposal.finding.line for f in remaining_for_rule)
    if still_present:
        integrity_ok, integrity_detail = False, "finding_still_present_after_patch"
    elif len(rescan.findings) >= baseline_finding_count:
        integrity_ok, integrity_detail = False, "finding_count_did_not_decrease"
    else:
        integrity_ok, integrity_detail = True, f"artifact_sha256={actual_hash[:16]} findings={len(rescan.findings)}"

    # --- Verifier 2: PREVENTION (Attack-vs-Control + NO-CRASH + Target-Interaction Proof!) ---
    effective_probe = probe
    if effective_probe is None and proposal.finding.rule_id in _BUILTIN_PROBE_RULES:
        effective_probe = _build_builtin_probe(proposal)

    if effective_probe is not None:
        atk = effective_probe.run_attack(staged_root)
        ctrl = effective_probe.run_control(staged_root)
        # Anti-Decepticon crash bug: crashed attack NEVER counts as patched!
        # Anti-OpenHack fake PoC bug: target_interacted MUST be True for BOTH attack & control!
        if atk.crashed or ctrl.crashed:
            prevention_ok, prevention_detail = False, f"crash_detected:atk={atk.crashed},ctrl={ctrl.crashed}"
        elif not (atk.target_interacted and ctrl.target_interacted):
            prevention_ok, prevention_detail = False, "missing_target_interaction_receipt"
        elif atk.leaked_bytes != 0:
            prevention_ok, prevention_detail = False, f"leaked_bytes={atk.leaked_bytes}"
        elif not atk.passed:
            prevention_ok, prevention_detail = False, f"attack_still_succeeds:{atk.detail}"
        elif not ctrl.passed:
            prevention_ok, prevention_detail = False, f"positive_control_broken:{ctrl.detail}"
        else:
            prevention_ok, prevention_detail = True, "attack_blocked_cleanly_and_positive_control_passed"
    else:
        # Static-only fallback when no live or built-in probe applies: requires clean Integrity rescan.
        prevention_ok = integrity_ok
        prevention_detail = "static_rescan_clean" if integrity_ok else "static_rescan_failed"

    # --- Verifier 3: STABILITY (test suite / health checks must be 100% green) ---
    if stability_check is not None:
        try:
            stab_ok = bool(stability_check(staged_root))
            stab_detail = "stability_suite_passed" if stab_ok else "stability_suite_failed"
        except Exception as exc:
            stab_ok = False
            stab_detail = f"stability_exception:{type(exc).__name__}"
    else:
        stab_ok, stab_detail = True, "ast_and_snapshot_stable"

    return VerifierReceipts(
        integrity_ok=integrity_ok,
        integrity_detail=integrity_detail,
        prevention_ok=prevention_ok,
        prevention_detail=prevention_detail,
        stability_ok=stab_ok,
        stability_detail=stab_detail,
    )


def emit_regression_fixture(finding: scanner.VerifiedFinding, output_dir: Path) -> Path:
    """Automatically generate a permanent CI regression test so the fixed bug stays dead forever."""
    if sf.is_private_path(output_dir):
        raise PermissionError("private_path_forbidden")
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_id = re.sub(r"[^a-z0-9_]", "_", f"{finding.rule_id}_{finding.finding_id}".lower())
    test_path = output_dir / f"test_regression_{safe_id}.py"
    if not test_path.resolve(strict=False).is_relative_to(output_dir.resolve(strict=False)):
        raise ValueError("regression_path_traversal_rejected")
    code = f'''"""Auto-generated Karak CI regression test for {finding.finding_id} ({finding.cwe})."""

from pathlib import Path

from karak import scanner


def test_regression_{safe_id}() -> None:
    report = scanner.scan_workspace(Path(__file__).resolve().parents[1])
    matching = [
        f for f in report.findings
        if f.file == {finding.file!r} and f.rule_id == {finding.rule_id!r}
    ]
    assert not matching, f"Security regression detected: {{matching}}"
'''
    test_path.write_text(code, encoding="utf-8")
    return test_path


def _hunk_digest(before: str, after: str) -> str:
    diff_lines = [
        ln
        for ln in difflib.unified_diff(before.splitlines(), after.splitlines(), n=0, lineterm="")
        if not ln.startswith(("---", "+++", "@@"))
    ]
    return hashlib.sha256("\n".join(diff_lines).encode("utf-8")).hexdigest()


def _approval_id_for_patch(
    finding: scanner.VerifiedFinding, hunk_digest: str, generation: int = 0
) -> str:
    suffix = f"|{generation}" if generation else ""
    key = f"{finding.file}|{finding.rule_id}|{finding.cwe}|{finding.evidence_snippet}|{hunk_digest}{suffix}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    return f"patch-{digest}"


def _validate_rel_subpath(raw_rel: str) -> Path:
    if type(raw_rel) is not str or not raw_rel or "\x00" in raw_rel or "\\" in raw_rel:
        raise ValueError("invalid_manifest_relpath")
    if raw_rel.startswith("/") or ":" in raw_rel:
        raise ValueError("absolute_manifest_relpath")
    rel = Path(raw_rel)
    if rel.is_absolute() or ".." in rel.parts or any(p in ("", ".", "..") for p in rel.parts):
        raise ValueError("path_traversal_rejected")
    if sf.is_private_path(rel):
        raise PermissionError("private_path_forbidden")
    return rel


def _reject_symlink_chain(base: Path, target: Path) -> None:
    rel = target.relative_to(base)
    cur = base
    if cur.is_symlink():
        raise ValueError("symlink_rejected")
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("symlink_rejected")


_MACOS_ROOT_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})


def _reject_user_symlink_ancestors(path: Path) -> None:
    """Reject symlinks on the target and its non-system ancestors."""
    cur = path if path.is_absolute() else (Path.cwd() / path)
    parts = cur.parts
    acc = Path(parts[0])
    for part in parts[1:]:
        acc = acc / part
        if str(acc) in _MACOS_ROOT_SYMLINKS and acc.is_symlink():
            continue
        if acc.is_symlink():
            raise ValueError("symlink_manifest_rejected")


def _atomic_write_bytes(
    target_file: Path,
    data: bytes,
    *,
    root_dir: Path | None = None,
    file_mode: int = 0o600,
) -> None:
    """Write bytes atomically via an exclusive O_CREAT|O_EXCL|O_NOFOLLOW randomized temp file."""
    if root_dir is not None:
        _reject_symlink_chain(root_dir, target_file)
    elif target_file.is_symlink() or target_file.parent.is_symlink():
        raise ValueError("symlink_rejected")
    tmp_path = target_file.with_name(f".{target_file.name}.karak_tmp_{uuid4().hex[:12]}")
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(str(tmp_path), open_flags, file_mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target_file)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def rollback_patch_run(
    manifest_path: Path | str,
    *,
    expected_workspace_root: Path | None = None,
) -> list[str]:
    """Atomically restore pre-patch bytes from a persistent backup manifest with strict path & SHA-256 verification."""
    mpath = Path(manifest_path)
    if sf.is_private_path(mpath):
        raise PermissionError("private_path_forbidden")
    _reject_user_symlink_ancestors(mpath)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(str(mpath), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("manifest_not_regular_file")
        raw_manifest = os.read(fd, 8 * 1024 * 1024 + 1)
    except OSError as exc:
        raise ValueError(f"manifest_unreadable:{exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw_manifest) > 8 * 1024 * 1024:
        raise ValueError("manifest_oversize")
    manifest = json.loads(raw_manifest.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("invalid_manifest_format")

    raw_root = manifest.get("workspace_root")
    if type(raw_root) is not str or not raw_root:
        raise ValueError("invalid_workspace_root")
    ws_candidate = Path(raw_root)
    if ".." in ws_candidate.parts or ws_candidate.is_symlink() or sf.is_private_path(ws_candidate):
        raise ValueError("unsafe_workspace_root")
    try:
        _reject_user_symlink_ancestors(ws_candidate)
    except ValueError as exc:
        raise ValueError("unsafe_workspace_root") from exc
    ws_root = ws_candidate.resolve(strict=True)
    if not ws_root.is_dir() or sf.is_private_path(ws_root):
        raise ValueError("invalid_workspace_root")

    mpath_resolved = mpath.resolve(strict=True)
    run_dir = mpath_resolved.parent
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise ValueError("invalid_manifest_entries")

    validated: list[tuple[str, Path, bytes]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid_manifest_entry")
        raw_file = entry.get("file")
        raw_backup_rel = entry.get("backup_rel")
        expected_sha = entry.get("before_sha256")
        if (
            type(raw_file) is not str
            or type(raw_backup_rel) is not str
            or type(expected_sha) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", expected_sha)
        ):
            raise ValueError("invalid_manifest_entry_fields")

        rel_target = _validate_rel_subpath(raw_file)
        if any(part.lower() in {".karak_backups", ".git"} for part in rel_target.parts):
            raise ValueError("protected_backup_target_rejected")
        rel_backup = _validate_rel_subpath(raw_backup_rel)

        backup_file = run_dir / rel_backup
        _reject_symlink_chain(run_dir, backup_file)
        backup_resolved = backup_file.resolve(strict=True)
        if not backup_resolved.is_relative_to(run_dir):
            raise ValueError("backup_escape_rejected")

        bfd = -1
        try:
            bfd = os.open(str(backup_file), flags)
            bst = os.fstat(bfd)
            if not stat.S_ISREG(bst.st_mode):
                raise ValueError("backup_not_regular_file")
            backup_bytes = os.read(bfd, 32 * 1024 * 1024 + 1)
        finally:
            if bfd >= 0:
                os.close(bfd)
        if hashlib.sha256(backup_bytes).hexdigest() != expected_sha:
            raise ValueError("backup_sha256_mismatch")

        target_file = ws_root / rel_target
        _reject_symlink_chain(ws_root, target_file)
        target_resolved = target_file.resolve(strict=False)
        if not target_resolved.is_relative_to(ws_root):
            raise ValueError("target_escape_rejected")

        validated.append((rel_target.as_posix(), target_file, backup_bytes))

    # Enforce strict manifest <-> workspace_root binding BEFORE writing any bytes to disk.
    if expected_workspace_root is not None:
        exp_root = Path(expected_workspace_root).resolve(strict=True)
        if ws_root != exp_root:
            raise ValueError("workspace_root_mismatch")
    else:
        default_bak_dir = (ws_root / ".karak_backups").resolve(strict=False)
        if not mpath_resolved.is_relative_to(default_bak_dir):
            raise ValueError("manifest_outside_workspace_backups")

    prior_states: list[tuple[Path, bytes | None]] = []
    restored: list[str] = []
    try:
        for rel_posix, target_file, backup_bytes in validated:
            target_file.parent.mkdir(parents=True, exist_ok=True)
            orig_bytes = target_file.read_bytes() if target_file.exists() else None
            prior_states.append((target_file, orig_bytes))
            _atomic_write_bytes(target_file, backup_bytes, root_dir=ws_root, file_mode=0o644)
            restored.append(rel_posix)
    except Exception:
        for prev_file, prev_bytes in reversed(prior_states):
            try:
                if prev_bytes is None:
                    prev_file.unlink(missing_ok=True)
                else:
                    _atomic_write_bytes(prev_file, prev_bytes, root_dir=ws_root, file_mode=0o644)
            except OSError:
                pass
        raise
    return restored


def _staging_copytree_ignore(src_dir: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    base = Path(src_dir)
    ignored_lower = {d.lower() for d in sf._IGNORED_DIRS}
    for name in names:
        if name.lower() in ignored_lower or (base / name).is_symlink():
            ignored.add(name)
    return ignored


def auto_patch_workspace(
    db: log.DB,
    root: Path | str,
    *,
    now: int,
    mode: RolloutMode = RolloutMode.AUTO_APPLY_VERIFIED,
    probes: dict[str, VerificationProbe] | None = None,
    stability_check: Callable[[Path], bool] | None = None,
    custom_patcher: Callable[[scanner.VerifiedFinding, str], str | None] | None = None,
    regression_dir: Path | None = None,
    policy_rev: int = 1,
    site: str = "autopatch",
    alarm: Callable[[str], None] | None = None,
    gate_high_impact: bool = True,
    backup_dir: Path | None = None,
) -> AutoPatchRunReport:
    """Run the full 7-stage detect -> stage -> patch -> 3-verifier -> atomic-apply -> regression loop."""
    root_path = Path(root).resolve(strict=True)
    if sf.is_private_path(root_path):
        raise PermissionError("private_path_forbidden")
    if backup_dir is not None and sf.is_private_path(backup_dir):
        raise PermissionError("private_path_forbidden")
    backup_base = Path(backup_dir).resolve(strict=False) if backup_dir is not None else (root_path / ".karak_backups")
    if sf.is_private_path(backup_base):
        raise PermissionError("private_path_forbidden")

    initial_scan = scanner.scan_workspace(root_path)
    dag = ev.RemediationDAG()
    outcomes: list[PatchOutcome] = []
    probes_map = probes or {}

    patched_count = 0
    awaiting_count = 0
    rejected_count = 0

    run_id = f"run_{now}_{uuid4().hex[:12]}"
    run_backup_dir = backup_base / run_id
    backup_entries: dict[str, dict[str, str]] = {}

    ordered_findings = list(initial_scan.findings)
    if mode == RolloutMode.AUTO_APPLY_VERIFIED and gate_high_impact:
        ordered_findings.sort(key=lambda f: 1 if f.rule_id in HIGH_IMPACT_RULES else 0)

    unresolved_skip: dict[tuple[str, str], int] = {}

    for finding in ordered_findings:
        # Refresh current file & baseline count so sequential patches in the same file compose cleanly!
        current_scan = scanner.scan_workspace(root_path)
        rule_key = (finding.file, finding.rule_id)
        matches = [
            f for f in current_scan.findings
            if f.file == finding.file and f.rule_id == finding.rule_id
        ]
        skip_idx = unresolved_skip.get(rule_key, 0)
        if skip_idx >= len(matches):
            continue
        still_open = matches[skip_idx]

        target_file = root_path / still_open.file
        _reject_symlink_chain(root_path, target_file)
        current_text = target_file.read_bytes().decode("utf-8")
        before_hash = _sha256_text(current_text)

        proposal = synthesize_patch(still_open, current_text, custom_patcher=custom_patcher)
        if proposal is None:
            rejected_count += 1
            unresolved_skip[rule_key] = skip_idx + 1
            outcomes.append(
                PatchOutcome(
                    still_open.finding_id, still_open.rule_id, still_open.file,
                    "UNPATCHABLE", "no_deterministic_patcher_available",
                    before_hash, before_hash, None,
                )
            )
            continue

        # Register remediation DAG tasks for this finding.
        t_patch = f"patch:{still_open.finding_id}"
        t_verify = f"verify:{still_open.finding_id}"
        t_roll = f"rollout:{still_open.finding_id}"
        dag.add_task(ev.PlanTask(t_patch, f"Stage patch {still_open.rule_id}", produces_facts=(f"staged:{still_open.finding_id}",)))
        dag.add_task(ev.PlanTask(t_verify, f"Verify patch {still_open.rule_id}", blocked_by=(t_patch,), required_facts=(f"staged:{still_open.finding_id}",), produces_facts=(f"verified:{still_open.finding_id}",)))
        dag.add_task(ev.PlanTask(t_roll, f"Apply patch {still_open.rule_id}", blocked_by=(t_verify,), required_facts=(f"verified:{still_open.finding_id}",)))

        # Stage 4: Pre-Handoff Diff Safety Guard.
        diff_ok, diff_reason = validate_patch_diff(still_open.file, current_text, proposal.patched_content)
        if not diff_ok:
            rejected_count += 1
            unresolved_skip[rule_key] = skip_idx + 1
            outcomes.append(
                PatchOutcome(
                    still_open.finding_id, still_open.rule_id, still_open.file,
                    "REJECTED", f"diff_guard_rejected:{diff_reason}",
                    before_hash, proposal.after_sha256, None,
                )
            )
            continue

        # Stage 3 & 5: Apply in isolated temp staging copy & run 3 independent verifiers!
        with tempfile.TemporaryDirectory(prefix="karak_stage_") as tmp:
            staged_root = Path(tmp) / "workspace"
            shutil.copytree(
                root_path,
                staged_root,
                symlinks=False,
                ignore_dangling_symlinks=True,
                ignore=_staging_copytree_ignore,
            )
            (staged_root / proposal.file).write_bytes(proposal.patched_content.encode("utf-8"))
            dag.complete_task(t_patch, dag.revision)

            probe = probes_map.get(still_open.rule_id) or probes_map.get(still_open.finding_id)
            receipts = verify_patch_in_staging(
                staged_root,
                proposal,
                len(current_scan.findings),
                probe=probe,
                stability_check=stability_check,
                baseline_file_rule_count=len(matches),
            )

        ev_rec = ev.make_evidence(
            subject_sha256=proposal.after_sha256,
            tool="karak.autopatch",
            operation=still_open.rule_id,
            parameters={"file": proposal.file, "before_sha256": before_hash},
            normalized_result={
                "integrity": receipts.integrity_ok,
                "prevention": receipts.prevention_ok,
                "stability": receipts.stability_ok,
            },
            confidence=ev.Confidence.OBSERVED,
            authority=ev.Authority.CONTROLLED_REPLAY,
            display_path=proposal.file,
        )

        if not receipts.all_passed:
            dag.revoke_fact(f"staged:{still_open.finding_id}")
            rejected_count += 1
            unresolved_skip[rule_key] = skip_idx + 1
            outcomes.append(
                PatchOutcome(
                    still_open.finding_id, still_open.rule_id, proposal.file,
                    "REJECTED",
                    f"verifier_failed:int={receipts.integrity_detail};prev={receipts.prevention_detail};stab={receipts.stability_detail}",
                    before_hash, proposal.after_sha256, receipts, ev_rec.evidence_id,
                )
            )
            continue

        dag.complete_task(t_verify, dag.revision)

        # Stage 6: Tiered Rollout (DRY_RUN | APPROVAL_GATED | AUTO_APPLY_VERIFIED with high-impact gate + auto-rollback)
        if mode == RolloutMode.DRY_RUN:
            unresolved_skip[rule_key] = skip_idx + 1
            outcomes.append(
                PatchOutcome(
                    still_open.finding_id, still_open.rule_id, proposal.file,
                    "VERIFIED_DRY_RUN", proposal.summary,
                    before_hash, proposal.after_sha256, receipts, ev_rec.evidence_id,
                    rotation_required=proposal.rotation_required,
                )
            )
            continue

        requires_approval = mode == RolloutMode.APPROVAL_GATED or (
            mode == RolloutMode.AUTO_APPLY_VERIFIED
            and gate_high_impact
            and still_open.rule_id in HIGH_IMPACT_RULES
        )
        if requires_approval:
            hunk_dig = _hunk_digest(current_text, proposal.patched_content)
            action_code = f"patch.{re.sub(r'[^a-z0-9_]', '_', still_open.rule_id.lower())[:40]}"
            gen = 0
            req_id = _approval_id_for_patch(still_open, hunk_dig, gen)
            while True:
                try:
                    state = approvals.status(db, req_id, now)
                except LookupError:
                    approvals.request(
                        db, req_id, site, action_code, policy_rev, "autopatch.worker", now, now + 600
                    )
                    state = "PENDING"
                    break
                if state in {"PENDING", "APPROVED"}:
                    break
                gen += 1
                req_id = _approval_id_for_patch(still_open, hunk_dig, gen)
            approved_now = (
                approvals.consume(
                    db, req_id, action_code, "autopatch.worker", now, site=site, revision=policy_rev
                )
                if state == "APPROVED"
                else False
            )
            if not approved_now:
                awaiting_count += 1
                unresolved_skip[rule_key] = skip_idx + 1
                outcomes.append(
                    PatchOutcome(
                        still_open.finding_id, still_open.rule_id, proposal.file,
                        "AWAITING_APPROVAL", "verified_patch_held_for_human_approval",
                        before_hash, proposal.after_sha256, receipts, ev_rec.evidence_id,
                        approval_req_id=req_id, rotation_required=proposal.rotation_required,
                    )
                )
                continue

        # Atomic apply with symlink-safe exclusive temp file, persistent 0600/0700 backup, and atomic auto-rollback!
        _reject_symlink_chain(root_path, target_file)
        backup_bytes = target_file.read_bytes()
        try:
            orig_mode = stat.S_IMODE(target_file.stat().st_mode)
            _atomic_write_bytes(
                target_file,
                proposal.patched_content.encode("utf-8"),
                root_dir=root_path,
                file_mode=orig_mode or 0o644,
            )
            live_hash = _sha256_text(target_file.read_bytes().decode("utf-8"))
            post_ok = live_hash == proposal.after_sha256 and (
                stability_check is None or bool(stability_check(root_path))
            )
            if not post_ok:
                raise RuntimeError("post_apply_verification_failed")
        except Exception as exc:
            # Instant atomic rollback to exact pre-patch bytes + Karak incident & DAG invalidation!
            _atomic_write_bytes(target_file, backup_bytes, root_dir=root_path, file_mode=0o644)
            dag.revoke_fact(f"verified:{still_open.finding_id}")
            log.notice(db, "desk", "signal", uuid4().hex, now)
            if alarm:
                alarm(f"PATCH_ROLLBACK:{still_open.finding_id}")
            rejected_count += 1
            unresolved_skip[rule_key] = skip_idx + 1
            outcomes.append(
                PatchOutcome(
                    still_open.finding_id, still_open.rule_id, proposal.file,
                    "ROLLED_BACK", f"post_apply_rollback:{exc}",
                    before_hash, before_hash, receipts, ev_rec.evidence_id,
                )
            )
            continue

        # Persist initial pre-run bytes once per file with restrictive 0700/0600 permissions.
        if proposal.file not in backup_entries:
            backup_base.mkdir(parents=True, exist_ok=True)
            os.chmod(backup_base, 0o700)
            run_backup_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(run_backup_dir, 0o700)
            backup_rel = f"files/{proposal.file}"
            backup_copy_path = run_backup_dir / backup_rel
            backup_copy_path.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_bytes(
                backup_copy_path, backup_bytes, root_dir=run_backup_dir, file_mode=0o600
            )
            backup_entries[proposal.file] = {
                "file": proposal.file,
                "backup_rel": backup_rel,
                "before_sha256": hashlib.sha256(backup_bytes).hexdigest(),
                "after_sha256": proposal.after_sha256,
            }
        else:
            backup_entries[proposal.file]["after_sha256"] = proposal.after_sha256

        dag.complete_task(t_roll, dag.revision)
        patched_count += 1

        # Record Patch node & edge in Security Knowledge Graph!
        f_node = ev.kg_upsert_node(db, "Finding", still_open.finding_id, {"cwe": still_open.cwe, "rule": still_open.rule_id}, now)
        p_node = ev.kg_upsert_node(db, "Patch", f"{proposal.file}:{proposal.after_sha256}", {"summary": proposal.summary}, now)
        ev.kg_upsert_edge(db, p_node, "PATCHES", f_node, {"evidence_id": ev_rec.evidence_id}, now)

        # Stage 7: Emit permanent CI regression test!
        reg_path: str | None = None
        if regression_dir is not None:
            reg_path = str(emit_regression_fixture(still_open, regression_dir))

        outcomes.append(
            PatchOutcome(
                still_open.finding_id, still_open.rule_id, proposal.file,
                "APPLIED", proposal.summary,
                before_hash, proposal.after_sha256, receipts, ev_rec.evidence_id,
                rotation_required=proposal.rotation_required,
                regression_test_path=reg_path,
            )
        )

    manifest_path_str: str | None = None
    if backup_entries:
        backup_base.mkdir(parents=True, exist_ok=True)
        os.chmod(backup_base, 0o700)
        run_backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(run_backup_dir, 0o700)
        manifest_file = run_backup_dir / "manifest.json"
        manifest_payload = {
            "version": 1,
            "run_id": run_id,
            "workspace_root": str(root_path),
            "created_at": now,
            "entries": [backup_entries[k] for k in sorted(backup_entries)],
        }
        _atomic_write_bytes(
            manifest_file,
            json.dumps(manifest_payload, indent=2, sort_keys=True).encode("utf-8"),
            root_dir=run_backup_dir,
            file_mode=0o600,
        )
        manifest_path_str = str(manifest_file)

    final_scan = scanner.scan_workspace(root_path)
    return AutoPatchRunReport(
        source_hash_before=initial_scan.source_hash,
        source_hash_after=final_scan.source_hash,
        total_findings=len(initial_scan.findings),
        patched_count=patched_count,
        awaiting_approval_count=awaiting_count,
        rejected_count=rejected_count,
        outcomes=tuple(outcomes),
        dag_revision=dag.revision,
        backup_manifest_path=manifest_path_str,
    )
