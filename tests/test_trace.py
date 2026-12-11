"""Tests for shrinkray.trace — policy.db reading and aggregation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from shrinkray.trace import (
    aggregate_observations,
    count_calls_per_tool,
    read_policy_db,
    read_trace_jsonl,
)


def _make_policy_db(path: Path, rows: list[dict]) -> None:
    conn = sqlite3.connect(path)
    conn.execute(
        """
        CREATE TABLE policy_decisions (
            decision_id TEXT PRIMARY KEY,
            trace_id TEXT,
            session_id TEXT,
            agent_id TEXT,
            invocation_id TEXT,
            tool TEXT,
            method TEXT,
            decision TEXT NOT NULL,
            matched_grant_id TEXT,
            reason_code TEXT,
            approval_id TEXT,
            invocation_hash TEXT,
            risk_spec_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    for idx, row in enumerate(rows):
        conn.execute(
            """
            INSERT INTO policy_decisions (
                decision_id, trace_id, session_id, agent_id, invocation_id,
                tool, method, decision, reason_code, invocation_hash,
                risk_spec_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row.get("decision_id", f"d{idx}"),
                row.get("trace_id", "t"),
                row.get("session_id", "s1"),
                row.get("agent_id", "agent"),
                row.get("invocation_id", f"inv{idx}"),
                row["tool"],
                row.get("method", "default"),
                row.get("decision", "ALLOW"),
                row.get("reason_code", "READ_ONLY_ALLOW"),
                row.get("invocation_hash", f"h{idx}"),
                json.dumps(row.get("risk_spec", {"risk_class": "read"})),
                row.get("created_at", f"2026-12-11T00:00:0{idx}Z"),
            ),
        )
    conn.commit()
    conn.close()


def test_read_policy_db_returns_empty_for_missing_file(tmp_path):
    assert read_policy_db(tmp_path / "nope.db") == []


def test_read_policy_db_reads_rows_in_order(tmp_path):
    db = tmp_path / "policy.db"
    _make_policy_db(
        db,
        [
            {"tool": "read_repo_file", "decision": "ALLOW"},
            {"tool": "write_audit_note", "decision": "ALLOW", "risk_spec": {"risk_class": "write"}},
        ],
    )
    records = read_policy_db(db)
    assert len(records) == 2
    assert records[0].tool == "read_repo_file"
    assert records[1].risk_spec["risk_class"] == "write"


def test_read_policy_db_filters_by_session(tmp_path):
    db = tmp_path / "policy.db"
    rows = [
        {"tool": "a", "session_id": "s1"},
        {"tool": "b", "session_id": "s2", "decision_id": "d9", "invocation_id": "inv9", "invocation_hash": "h9", "created_at": "2026-12-11T00:00:09Z"},
    ]
    _make_policy_db(db, rows)
    # patch: sqlite insert in helper uses positional session; emulate two sessions
    conn = sqlite3.connect(db)
    conn.execute("UPDATE policy_decisions SET session_id='s2' WHERE tool='b'")
    conn.commit()
    conn.close()
    only_s1 = read_policy_db(db, session_id="s1")
    assert [r.tool for r in only_s1] == ["a"]


def test_aggregate_observations_counts_and_risk(tmp_path):
    db = tmp_path / "policy.db"
    _make_policy_db(
        db,
        [
            {"tool": "read_repo_file", "invocation_id": "i1"},
            {"tool": "read_repo_file", "invocation_id": "i2", "decision_id": "d1b", "invocation_hash": "h1b", "created_at": "2026-12-11T00:00:01Z"},
            {"tool": "write_audit_note", "invocation_id": "i3", "risk_spec": {"risk_class": "write"}, "decision_id": "d2b", "invocation_hash": "h2b", "created_at": "2026-12-11T00:00:02Z"},
        ],
    )
    records = read_policy_db(db)
    observed = aggregate_observations(records)
    by_key = {obs.key: obs for obs in observed}
    assert by_key["read_repo_file"].count == 2
    assert by_key["read_repo_file"].risk_class == "read"
    assert by_key["write_audit_note"].risk_class == "write"


def test_aggregate_observations_merges_args_trace(tmp_path):
    db = tmp_path / "policy.db"
    _make_policy_db(db, [{"tool": "read_repo_file", "invocation_id": "i1"}])
    trace_file = tmp_path / "trace.jsonl"
    trace_file.write_text(
        json.dumps({"invocation_id": "i1", "tool": "read_repo_file", "args": {"path": "a.py"}}) + "\n"
    )
    records = read_policy_db(db)
    observed = aggregate_observations(records, args_trace=read_trace_jsonl(trace_file))
    assert observed[0].args_samples == [{"path": "a.py"}]


def test_count_calls_per_tool_canonical_keys(tmp_path):
    db = tmp_path / "policy.db"
    _make_policy_db(
        db,
        [
            {"tool": "read_repo_file"},
            {"tool": "file", "method": "write", "decision_id": "dx", "invocation_id": "ix", "invocation_hash": "hx", "created_at": "2026-12-11T00:00:05Z"},
        ],
    )
    counts = count_calls_per_tool(read_policy_db(db))
    assert counts == {"read_repo_file": 1, "file.write": 1}


def test_aggregate_dedupes_approval_pair_rows(tmp_path):
    """A require_confirm + allow pair for one invocation counts once."""
    db = tmp_path / "policy.db"
    conn_rows = [
        {"tool": "write_audit_note", "invocation_id": "same-inv", "decision": "require_confirm", "reason_code": "UNKNOWN_REVERSIBILITY", "risk_spec": {"risk_class": "write"}},
        {"tool": "write_audit_note", "invocation_id": "same-inv", "decision": "allow", "reason_code": "EXPLICIT_ALLOW", "risk_spec": {"risk_class": "write"}, "decision_id": "d99", "invocation_hash": "h99", "created_at": "2026-12-11T00:00:09Z"},
    ]
    _make_policy_db(db, conn_rows)
    observed = aggregate_observations(read_policy_db(db))
    assert len(observed) == 1
    assert observed[0].count == 1
    # both decision rows still visible in the audit trail
    assert set(observed[0].decisions) == {"require_confirm", "allow"}
