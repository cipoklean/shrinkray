"""Read OpenMinion's durable policy telemetry (policy.db) and argument traces.

OpenMinion 0.1.26 persists every policy decision in SQLite at
``<data_root>/policy/policy.db`` (table ``policy_decisions``). The rows carry
the tool name, method, decision, reason code and the exact ``risk_spec_json``
the runtime computed -- but not the tool arguments (only an
``invocation_hash``). shrinkray therefore pairs the authoritative decision
ledger with an optional argument-level JSONL trace captured by its recorder.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class DecisionRecord:
    """One row of OpenMinion's ``policy_decisions`` table."""

    decision_id: str
    tool: str
    method: str
    decision: str
    reason_code: str
    risk_spec: dict[str, Any]
    session_id: str
    agent_id: str
    invocation_id: str
    invocation_hash: str
    created_at: str


@dataclass
class ObservedInvocation:
    """Aggregated view of one tool as actually exercised in a workflow run."""

    tool: str
    method: str = "default"
    count: int = 0
    risk_class: str = "read"
    risk_spec: dict[str, Any] = field(default_factory=dict)
    decisions: list[str] = field(default_factory=list)
    reason_codes: list[str] = field(default_factory=list)
    args_samples: list[dict[str, Any]] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.tool if self.method in ("", "default") else f"{self.tool}.{self.method}"


def _row_factory(cursor: sqlite3.Cursor, row: tuple) -> dict[str, Any]:
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


def read_policy_db(
    db_path: str | Path,
    *,
    session_id: str | None = None,
    agent_id: str | None = None,
) -> list[DecisionRecord]:
    """Read ``policy_decisions`` rows, newest-first, tolerating empty stores."""
    path = Path(db_path)
    if not path.exists():
        return []
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = _row_factory
    try:
        table_exists = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='policy_decisions'"
        ).fetchone()
        if not table_exists:
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = conn.execute(
            f"""
            SELECT decision_id, tool, method, decision, reason_code, risk_spec_json,
                   session_id, agent_id, invocation_id, invocation_hash, created_at
            FROM policy_decisions
            {where}
            ORDER BY created_at ASC
            """,
            params,
        ).fetchall()
    finally:
        conn.close()

    records: list[DecisionRecord] = []
    for row in rows:
        raw_spec = row.get("risk_spec_json") or "{}"
        try:
            risk_spec = json.loads(raw_spec)
        except (json.JSONDecodeError, TypeError):
            risk_spec = {}
        records.append(
            DecisionRecord(
                decision_id=str(row.get("decision_id") or ""),
                tool=str(row.get("tool") or ""),
                method=str(row.get("method") or "default"),
                decision=str(row.get("decision") or ""),
                reason_code=str(row.get("reason_code") or ""),
                risk_spec=risk_spec if isinstance(risk_spec, dict) else {},
                session_id=str(row.get("session_id") or ""),
                agent_id=str(row.get("agent_id") or ""),
                invocation_id=str(row.get("invocation_id") or ""),
                invocation_hash=str(row.get("invocation_hash") or ""),
                created_at=str(row.get("created_at") or ""),
            )
        )
    return records


def read_trace_jsonl(path: str | Path) -> dict[str, dict[str, Any]]:
    """Read shrinkray's argument-level trace, keyed by invocation id."""
    trace_path = Path(path)
    if not trace_path.exists():
        return {}
    entries: dict[str, dict[str, Any]] = {}
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and payload.get("invocation_id"):
            entries[str(payload["invocation_id"])] = payload
    return entries


def aggregate_observations(
    records: list[DecisionRecord],
    *,
    args_trace: dict[str, dict[str, Any]] | None = None,
) -> list[ObservedInvocation]:
    """Collapse decision rows into one observation per distinct tool.

    OpenMinion logs a human-approved invocation as TWO rows sharing one
    ``invocation_id`` (``require_confirm`` then ``allow``); counts dedupe on
    ``invocation_id`` so budgets reflect logical invocations, not ledger rows.
    """
    args_trace = args_trace or {}
    by_key: dict[str, ObservedInvocation] = {}
    seen_invocations: set[tuple[str, str]] = set()
    for record in records:
        if not record.tool:
            continue
        probe = ObservedInvocation(tool=record.tool, method=record.method or "default")
        key = probe.key
        obs = by_key.setdefault(key, probe)
        dedupe_key = (key, record.invocation_id)
        if record.invocation_id and dedupe_key in seen_invocations:
            continue_counted = False
        else:
            seen_invocations.add(dedupe_key)
            continue_counted = True
        if continue_counted:
            obs.count += 1
        risk_class = str(record.risk_spec.get("risk_class") or "").strip()
        if risk_class:
            obs.risk_class = risk_class
            obs.risk_spec = dict(record.risk_spec)
        if record.decision:
            obs.decisions.append(record.decision)
        if record.reason_code:
            obs.reason_codes.append(record.reason_code)
        sample = args_trace.get(record.invocation_id)
        if sample and isinstance(sample.get("args"), dict):
            obs.args_samples.append(sample["args"])
    return sorted(by_key.values(), key=lambda item: item.key)


def count_calls_per_tool(records: list[DecisionRecord]) -> dict[str, int]:
    """Count invocations per canonical tool key."""
    counts: dict[str, int] = {}
    for record in records:
        if not record.tool:
            continue
        method = record.method or "default"
        key = record.tool if method == "default" else f"{record.tool}.{method}"
        counts[key] = counts.get(key, 0) + 1
    return counts
