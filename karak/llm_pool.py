"""Multi-profile backing-model pool, circuit-breaker health registry, unified PII-free
token usage metering, and strictly read-only side-query guard.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from karak import ai_guard
from karak import ledger as log
from karak import rag_guard

COOLDOWN_LADDER: tuple[int, ...] = (60, 300, 1800)
DEFAULT_SOFT_TRIP_AFTER = 3
DEFAULT_TOKEN_BUDGET = 10_000_000.0
DEFAULT_BUDGET_WINDOW_SECONDS = 300

LLM_USAGE_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS llm_usage(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 session_id TEXT NOT NULL,
 profile_id TEXT NOT NULL,
 model TEXT NOT NULL,
 lane TEXT NOT NULL,
 latency_ms INTEGER NOT NULL,
 input_tokens INTEGER NOT NULL,
 output_tokens INTEGER NOT NULL,
 status TEXT NOT NULL
)""",
    """CREATE INDEX IF NOT EXISTS idx_llm_usage_session_ts
 ON llm_usage(session_id, ts)""",
)

_FORBIDDEN_SIDE_QUERY_KEYS = frozenset({
    "tool_calls",
    "tool_call",
    "function_call",
    "tool_use",
    "tools",
    "state_writes",
    "state_write",
    "mutations",
    "mutation",
    "db_write",
    "sql_write",
    "file_write",
    "execute",
    "shell",
    "approve",
    "approval",
})

_SIDE_QUERY_TEXT_DIRECTIVE_RE = re.compile(
    r"(?:<tool_call\b|<function_call\b|\"tool_calls?\"\s*:|\"function_call\"\s*:|'tool_calls?'\s*:|"
    r"\bSYSTEM[_ ]DIRECTIVE\b|"
    r"\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE)\b|"
    r"\b(?:write_file|execute_shell|run_command|apply_patch)\s*\()",
    re.IGNORECASE,
)


class HardProfileError(RuntimeError):
    """Deterministic auth, policy, billing, or qualification failure that trips immediately."""


class TransientProfileError(RuntimeError):
    """Transient provider failure (429/5xx/network) eligible for 3-strike circuit breaking."""


class PoolExhaustedError(RuntimeError):
    """Raised when no eligible healthy profile succeeded."""


class PreOutputOnlyError(RuntimeError):
    """Raised when a failure occurs after partial output was already emitted to the caller."""


@dataclass(frozen=True)
class ModelProfile:
    profile_id: str
    name: str
    model: str
    priority: int
    window_tokens: int
    provider_fn: Callable[[dict[str, Any]], dict[str, Any]]
    uncensored: bool = False

    def __post_init__(self) -> None:
        if type(self.profile_id) is not str or not self.profile_id.strip():
            raise ValueError("invalid profile_id")
        if type(self.name) is not str or not self.name.strip():
            raise ValueError("invalid name")
        if type(self.model) is not str or not self.model.strip():
            raise ValueError("invalid model")
        if type(self.priority) is not int or self.priority < 0:
            raise ValueError("invalid priority")
        if type(self.window_tokens) is not int or self.window_tokens <= 0:
            raise ValueError("invalid window_tokens")
        if not callable(self.provider_fn):
            raise ValueError("provider_fn must be callable")
        if type(self.uncensored) is not bool:
            raise ValueError("uncensored must be bool")


@dataclass(frozen=True)
class ProfileHealth:
    fails: int = 0
    trips: int = 0
    open_until: int = 0
    last_reason: str = ""
    disqualified: bool = False


class HealthRegistry:
    """Thread-safe per-profile circuit-breaker registry with escalating cooldown ladder
    and sticky qualification disqualification that cannot be cleared by transient successes.
    """

    def __init__(
        self,
        *,
        soft_trip_after: int = DEFAULT_SOFT_TRIP_AFTER,
        cooldown_ladder: tuple[int, ...] = COOLDOWN_LADDER,
    ) -> None:
        if type(soft_trip_after) is not int or soft_trip_after <= 0:
            raise ValueError("invalid soft_trip_after")
        if not cooldown_ladder or any(type(c) is not int or c <= 0 for c in cooldown_ladder):
            raise ValueError("invalid cooldown_ladder")
        self.soft_trip_after = soft_trip_after
        self.cooldown_ladder = cooldown_ladder
        self._lock = threading.Lock()
        self._states: dict[str, ProfileHealth] = {}

    def get(self, profile_id: str) -> ProfileHealth:
        with self._lock:
            return self._states.get(profile_id, ProfileHealth())

    def is_open(self, profile_id: str, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else now
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid clock")
        with self._lock:
            state = self._states.get(profile_id)
            if state is None:
                return False
            return state.disqualified or ts < state.open_until

    def disqualify(
        self,
        profile_id: str,
        *,
        now: int | None = None,
        reason: str = "disqualified",
    ) -> ProfileHealth:
        ts = int(time.time()) if now is None else now
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid clock")
        clean_reason = rag_guard.sanitize_for_model_context(str(reason))[:128]
        with self._lock:
            cur = self._states.get(profile_id, ProfileHealth())
            trips = cur.trips + 1
            cooldown = self.cooldown_ladder[min(trips - 1, len(self.cooldown_ladder) - 1)]
            updated = ProfileHealth(
                fails=cur.fails + 1,
                trips=trips,
                open_until=max(cur.open_until, ts + cooldown),
                last_reason=clean_reason,
                disqualified=True,
            )
            self._states[profile_id] = updated
            return updated

    def clear_disqualification(self, profile_id: str) -> ProfileHealth:
        with self._lock:
            clean = ProfileHealth()
            self._states[profile_id] = clean
            return clean

    def record_success(self, profile_id: str) -> ProfileHealth:
        with self._lock:
            cur = self._states.get(profile_id)
            if cur is not None and cur.disqualified:
                return cur
            clean = ProfileHealth()
            self._states[profile_id] = clean
            return clean

    def record_failure(
        self,
        profile_id: str,
        *,
        hard: bool = False,
        now: int | None = None,
        reason: str = "",
    ) -> ProfileHealth:
        ts = int(time.time()) if now is None else now
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid clock")
        clean_reason = rag_guard.sanitize_for_model_context(str(reason))[:128]
        with self._lock:
            cur = self._states.get(profile_id, ProfileHealth())
            fails = cur.fails + 1
            trips = cur.trips
            open_until = cur.open_until
            should_trip = hard or (fails % self.soft_trip_after == 0)
            if should_trip:
                trips += 1
                cooldown = self.cooldown_ladder[min(trips - 1, len(self.cooldown_ladder) - 1)]
                open_until = ts + cooldown
            updated = ProfileHealth(
                fails=fails,
                trips=trips,
                open_until=open_until,
                last_reason=clean_reason,
                disqualified=cur.disqualified,
            )
            self._states[profile_id] = updated
            return updated


def init_llm_tables(db: log.DB) -> None:
    """Initialize llm_usage DDL safely without committing an outer transaction."""
    for stmt in LLM_USAGE_SCHEMA:
        db.execute(stmt)


def _current_session_tokens(
    db: log.DB | None,
    *,
    session_id: str,
    window_seconds: int,
    now: int,
) -> float:
    if db is None:
        return 0.0
    clean_session = rag_guard.sanitize_for_model_context(session_id)[:128] or "default"
    cutoff = now - window_seconds
    window_used = 0.0
    llm_used = 0.0
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_window_usage'"
    ).fetchone():
        window_used = float(
            db.execute(
                "SELECT COALESCE(SUM(amount), 0.0) FROM ai_window_usage "
                "WHERE scope_key=? AND metric='tokens' AND ts>?",
                (clean_session, cutoff),
            ).fetchone()[0]
        )
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='llm_usage'"
    ).fetchone():
        llm_used = float(
            db.execute(
                "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM llm_usage "
                "WHERE session_id=? AND ts>?",
                (clean_session, cutoff),
            ).fetchone()[0]
        )
    return max(window_used, llm_used)


def _record_usage(
    db: log.DB,
    *,
    ts: int,
    session_id: str,
    profile: ModelProfile,
    lane: str,
    latency_ms: int,
    input_tokens: int,
    output_tokens: int,
    status: str,
    budget_limit: float,
    budget_window_seconds: int,
    enforce_budget: bool,
) -> None:
    clean_session = rag_guard.sanitize_for_model_context(session_id)[:128] or "default"
    clean_lane = re.sub(r"[^a-zA-Z0-9_.-]", "_", lane)[:64] or "default"
    clean_status = re.sub(r"[^a-zA-Z0-9_.-]", "_", status)[:64] or "ok"
    in_tok = max(0, int(input_tokens))
    out_tok = max(0, int(output_tokens))
    lat = max(0, int(latency_ms))
    with db:
        db.execute("BEGIN IMMEDIATE")
        init_llm_tables(db)
        db.execute(
            "INSERT INTO llm_usage(ts, session_id, profile_id, model, lane, "
            "latency_ms, input_tokens, output_tokens, status) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                ts,
                clean_session,
                profile.profile_id,
                profile.model,
                clean_lane,
                lat,
                in_tok,
                out_tok,
                clean_status,
            ),
        )
    total_tokens = in_tok + out_tok
    if total_tokens > 0:
        ok = ai_guard.consume_window_budget(
            db,
            scope_key=clean_session,
            metric="tokens",
            amount=float(total_tokens),
            limit=float(budget_limit),
            window_seconds=budget_window_seconds,
            now=ts,
        )
        if enforce_budget and not ok:
            raise PermissionError("token_budget_exceeded")


def estimate_tokens(request: dict[str, Any]) -> int:
    """Deterministically estimate request token size for context-window pre-filtering."""
    if type(request) is not dict:
        raise ValueError("request must be dict")
    explicit = request.get("estimated_tokens")
    if type(explicit) is int and explicit >= 0:
        return explicit
    serialized = json.dumps(request, sort_keys=True, separators=(",", ":"), default=str)
    return max(1, (len(serialized) + 3) // 4)


def _is_hard_error(exc: Exception) -> bool:
    if isinstance(exc, (HardProfileError, PermissionError)):
        return True
    if getattr(exc, "hard", False) is True:
        return True
    status_code = getattr(exc, "status_code", None)
    return status_code in {401, 402, 403, 404}


def _is_finite_real(val: Any) -> bool:
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


class ModelPool:
    """Priority-ordered backing-model pool with round-robin equal-priority rotation,
    context-window pre-filtering, circuit-breaker skipping, safe pre-output failover,
    and unified PII-free usage metering.
    """

    def __init__(
        self,
        profiles: Iterable[ModelProfile],
        *,
        health: HealthRegistry | None = None,
        default_token_budget: float = DEFAULT_TOKEN_BUDGET,
        budget_window_seconds: int = DEFAULT_BUDGET_WINDOW_SECONDS,
    ) -> None:
        profile_list = list(profiles)
        if not profile_list:
            raise ValueError("at least one ModelProfile required")
        seen_ids: set[str] = set()
        for prof in profile_list:
            if prof.profile_id in seen_ids:
                raise ValueError(f"duplicate profile_id: {prof.profile_id}")
            seen_ids.add(prof.profile_id)
        self._profiles = tuple(profile_list)
        self.health = health if health is not None else HealthRegistry()
        if not _is_finite_real(default_token_budget) or float(default_token_budget) <= 0:
            raise ValueError("invalid default_token_budget")
        self.default_token_budget = float(default_token_budget)
        self.budget_window_seconds = int(budget_window_seconds)
        self._lock = threading.Lock()
        self._rr_cursors: dict[int, int] = {}

    @property
    def profiles(self) -> tuple[ModelProfile, ...]:
        return self._profiles

    def select_candidates(self, *, estimated_tokens: int, now: int) -> list[ModelProfile]:
        """Return healthy, window-compatible profiles ordered by priority with round-robin rotation."""
        if type(estimated_tokens) is not int or estimated_tokens < 0:
            raise ValueError("invalid estimated_tokens")
        if type(now) is not int or now < 0:
            raise ValueError("invalid clock")
        by_priority: dict[int, list[ModelProfile]] = {}
        for prof in self._profiles:
            if estimated_tokens > prof.window_tokens:
                continue
            if self.health.is_open(prof.profile_id, now):
                continue
            by_priority.setdefault(prof.priority, []).append(prof)

        ordered: list[ModelProfile] = []
        with self._lock:
            for prio in sorted(by_priority):
                group = by_priority[prio]
                cursor = self._rr_cursors.get(prio, 0) % len(group)
                ordered.extend(group[cursor:] + group[:cursor])
                self._rr_cursors[prio] = (cursor + 1) % len(group)
        return ordered

    def invoke(
        self,
        request: dict[str, Any],
        *,
        db: log.DB | None = None,
        session_id: str = "default",
        lane: str = "default",
        now: int | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        token_budget_limit: float | None = None,
        budget_window_seconds: int | None = None,
        attempted_profiles: list[str] | None = None,
    ) -> dict[str, Any]:
        """Invoke an eligible profile with safe pre-output-only failover and usage metering."""
        if type(request) is not dict:
            raise ValueError("request must be dict")
        ts = int(time.time()) if now is None else now
        if type(ts) is not int or ts < 0:
            raise ValueError("invalid clock")

        est_tokens = estimate_tokens(request)
        if not _is_finite_real(est_tokens) or est_tokens < 0:
            raise PermissionError("token_budget_exceeded")
        enforce_budget = token_budget_limit is not None
        if token_budget_limit is not None:
            if (
                not _is_finite_real(token_budget_limit)
                or float(token_budget_limit) <= 0
                or type(budget_window_seconds) not in (int, type(None))
                or (budget_window_seconds is not None and budget_window_seconds <= 0)
            ):
                raise PermissionError("token_budget_exceeded")
        budget_lim = (
            float(token_budget_limit)
            if token_budget_limit is not None
            else self.default_token_budget
        )
        budget_win = (
            int(budget_window_seconds)
            if budget_window_seconds is not None
            else self.budget_window_seconds
        )
        if enforce_budget:
            used_tokens = _current_session_tokens(
                db, session_id=session_id, window_seconds=budget_win, now=ts
            )
            if used_tokens + float(est_tokens) > float(budget_lim) + 1e-12:
                raise PermissionError("token_budget_exceeded")

        candidates = self.select_candidates(estimated_tokens=est_tokens, now=ts)
        if not candidates:
            raise PoolExhaustedError("no healthy model profile fits request")

        last_exc: Exception | None = None
        for profile in candidates:
            if attempted_profiles is not None:
                attempted_profiles.append(profile.profile_id)
            emitted = False
            started = time.monotonic()

            def _emit(event: dict[str, Any]) -> None:
                nonlocal emitted
                emitted = True
                if on_event is not None:
                    on_event(event)

            call_payload = dict(request)
            if on_event is not None:
                call_payload["emit"] = _emit

            try:
                raw_result = profile.provider_fn(call_payload)
                if isinstance(raw_result, Iterator) and not isinstance(raw_result, dict):
                    merged: dict[str, Any] = {}
                    chunks: list[str] = []
                    for chunk in raw_result:
                        emitted = True
                        if isinstance(chunk, dict):
                            if on_event is not None:
                                on_event(chunk)
                            if "text" in chunk and isinstance(chunk["text"], str):
                                chunks.append(chunk["text"])
                            merged.update(chunk)
                        else:
                            text_piece = str(chunk)
                            chunks.append(text_piece)
                            if on_event is not None:
                                on_event({"text": text_piece})
                    if chunks:
                        merged["text"] = "".join(chunks)
                    result = merged
                elif isinstance(raw_result, dict):
                    result = dict(raw_result)
                else:
                    raise HardProfileError("provider_fn must return dict or iterator")
            except (TimeoutError, asyncio.CancelledError) as exc:
                elapsed_ms = int((time.monotonic() - started) * 1000)
                if db is not None:
                    _record_usage(
                        db,
                        ts=ts,
                        session_id=session_id,
                        profile=profile,
                        lane=lane,
                        latency_ms=elapsed_ms,
                        input_tokens=est_tokens,
                        output_tokens=0,
                        status="timeout" if isinstance(exc, TimeoutError) else "cancelled",
                        budget_limit=budget_lim,
                        budget_window_seconds=budget_win,
                        enforce_budget=False,
                    )
                raise
            except ValueError:
                elapsed_ms = int((time.monotonic() - started) * 1000)
                if db is not None:
                    _record_usage(
                        db,
                        ts=ts,
                        session_id=session_id,
                        profile=profile,
                        lane=lane,
                        latency_ms=elapsed_ms,
                        input_tokens=est_tokens,
                        output_tokens=0,
                        status="invalid_request",
                        budget_limit=budget_lim,
                        budget_window_seconds=budget_win,
                        enforce_budget=False,
                    )
                raise
            except Exception as exc:
                elapsed_ms = int((time.monotonic() - started) * 1000)
                hard = _is_hard_error(exc)
                self.health.record_failure(
                    profile.profile_id, hard=hard, now=ts, reason=str(exc)
                )
                if db is not None:
                    _record_usage(
                        db,
                        ts=ts,
                        session_id=session_id,
                        profile=profile,
                        lane=lane,
                        latency_ms=elapsed_ms,
                        input_tokens=est_tokens,
                        output_tokens=0,
                        status="error_hard" if hard else "error_transient",
                        budget_limit=budget_lim,
                        budget_window_seconds=budget_win,
                        enforce_budget=False,
                    )
                if emitted or getattr(exc, "emitted", False) is True:
                    raise PreOutputOnlyError("failover forbidden after partial output") from exc
                last_exc = exc
                continue

            elapsed_ms = int((time.monotonic() - started) * 1000)
            self.health.record_success(profile.profile_id)
            reported_in = result.get("input_tokens", est_tokens)
            reported_out = result.get("output_tokens", 0)
            if type(reported_in) is not int or reported_in < 0:
                reported_in = est_tokens
            if type(reported_out) is not int or reported_out < 0:
                reported_out = 0
            out_body = {
                k: v
                for k, v in result.items()
                if k not in {"input_tokens", "output_tokens", "latency_ms", "profile_id", "model"}
            }
            est_out = estimate_tokens({"out": out_body}) if out_body else 0
            in_tokens = max(reported_in, est_tokens)
            out_tokens = max(reported_out, est_out)
            lat_ms = result.get("latency_ms", elapsed_ms)
            if type(lat_ms) is not int or lat_ms < 0:
                lat_ms = elapsed_ms

            if db is not None:
                _record_usage(
                    db,
                    ts=ts,
                    session_id=session_id,
                    profile=profile,
                    lane=lane,
                    latency_ms=lat_ms,
                    input_tokens=in_tokens,
                    output_tokens=out_tokens,
                    status="ok",
                    budget_limit=budget_lim,
                    budget_window_seconds=budget_win,
                    enforce_budget=enforce_budget,
                )
            # Always bind authoritative pool provenance & floored token counts (never trust model spoofing).
            result["profile_id"] = profile.profile_id
            result["model"] = profile.model
            result["input_tokens"] = in_tokens
            result["output_tokens"] = out_tokens
            return result

        raise PoolExhaustedError(f"all profiles failed: {last_exc}") from last_exc


def _find_forbidden_side_query_key(obj: Any, *, max_depth: int = 12) -> str | None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            return "nesting_depth_exceeded"
        if isinstance(cur, dict):
            for key, val in cur.items():
                key_lower = str(key).lower()
                if key_lower in _FORBIDDEN_SIDE_QUERY_KEYS and bool(val):
                    return key_lower
                if isinstance(val, (dict, list, tuple)):
                    stack.append((val, depth + 1))
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                if isinstance(item, (dict, list, tuple)):
                    stack.append((item, depth + 1))
    return None


@dataclass(frozen=True)
class SideQueryResult:
    answer: str
    ordinal: int
    tokens_used: int
    profile_id: str
    refused: bool = False
    refusal_reason: str = ""


class SideQueryGuard:
    """Strictly read-only side-channel Q&A wrapper (tools_allowed=False) with monotonic
    ordinal cursor replay and cumulative token ceiling.
    """

    def __init__(
        self,
        pool: ModelPool,
        *,
        max_tokens: int = 8192,
        tools_allowed: bool = False,
    ) -> None:
        if tools_allowed:
            raise ValueError("SideQueryGuard is strictly read-only (tools_allowed=False)")
        if type(max_tokens) is not int or max_tokens <= 0:
            raise ValueError("invalid max_tokens")
        self.pool = pool
        self.max_tokens = max_tokens
        self.tools_allowed = False
        self._lock = threading.Lock()
        self._last_ordinal = 0
        self._tokens_used = 0

    @property
    def last_ordinal(self) -> int:
        return self._last_ordinal

    @property
    def tokens_used(self) -> int:
        return self._tokens_used

    def ask(
        self,
        *,
        query: str,
        ordinal: int,
        context_snapshot: str = "",
        db: log.DB | None = None,
        session_id: str = "sidequery",
        now: int | None = None,
    ) -> SideQueryResult:
        if type(query) is not str or not query.strip():
            raise ValueError("query must be non-empty str")
        if type(ordinal) is not int or ordinal <= 0:
            raise ValueError("ordinal must be positive int")
        ts = int(time.time()) if now is None else now

        with self._lock:
            if ordinal <= self._last_ordinal:
                raise ValueError("non_monotonic_ordinal_cursor")
            safe_query = rag_guard.sanitize_for_model_context(query)
            safe_ctx = rag_guard.sanitize_for_model_context(context_snapshot)
            request_payload: dict[str, Any] = {
                "mode": "side_query",
                "tools_allowed": False,
                "tools": [],
                "ordinal": ordinal,
                "query": safe_query,
                "context": safe_ctx,
            }
            est = estimate_tokens(request_payload)
            if self._tokens_used + est > self.max_tokens:
                self._last_ordinal = ordinal
                return SideQueryResult(
                    answer="",
                    ordinal=ordinal,
                    tokens_used=self._tokens_used,
                    profile_id="",
                    refused=True,
                    refusal_reason="token_budget_exceeded",
                )

            resp = self.pool.invoke(
                request_payload,
                db=db,
                session_id=session_id,
                lane="side_query",
                now=ts,
            )
            self._last_ordinal = ordinal
            in_tok = resp.get("input_tokens", est)
            out_tok = resp.get("output_tokens", 0)
            call_tokens = (in_tok if type(in_tok) is int and in_tok >= 0 else est) + (
                out_tok if type(out_tok) is int and out_tok >= 0 else 0
            )
            self._tokens_used += call_tokens
            profile_id = str(resp.get("profile_id", ""))

            if self._tokens_used > self.max_tokens:
                return SideQueryResult(
                    answer="",
                    ordinal=ordinal,
                    tokens_used=self._tokens_used,
                    profile_id=profile_id,
                    refused=True,
                    refusal_reason="token_budget_exceeded",
                )

            forbidden_key = _find_forbidden_side_query_key(resp)
            if forbidden_key is not None:
                return SideQueryResult(
                    answer="",
                    ordinal=ordinal,
                    tokens_used=self._tokens_used,
                    profile_id=profile_id,
                    refused=True,
                    refusal_reason=f"tool_or_write_forbidden:{forbidden_key}",
                )

            raw_answer = str(resp.get("answer") or resp.get("text") or "")
            stripped_answer, _ = ai_guard._strip_invisible_cf(raw_answer)
            normalized_answer = unicodedata.normalize("NFKC", stripped_answer).translate(
                ai_guard._CONFUSABLE_MAP
            )
            sanitized_answer = rag_guard.sanitize_for_model_context(raw_answer)
            if (
                _SIDE_QUERY_TEXT_DIRECTIVE_RE.search(raw_answer)
                or _SIDE_QUERY_TEXT_DIRECTIVE_RE.search(normalized_answer)
                or _SIDE_QUERY_TEXT_DIRECTIVE_RE.search(sanitized_answer)
            ):
                return SideQueryResult(
                    answer="",
                    ordinal=ordinal,
                    tokens_used=self._tokens_used,
                    profile_id=profile_id,
                    refused=True,
                    refusal_reason="tool_or_write_directive_in_answer",
                )
            return SideQueryResult(
                answer=sanitized_answer,
                ordinal=ordinal,
                tokens_used=self._tokens_used,
                profile_id=profile_id,
                refused=False,
                refusal_reason="",
            )
