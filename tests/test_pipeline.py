"""End-to-end offline pipeline test: synthetic policy.db -> compile -> verify."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from shrinkray.cli import main as cli_main
from shrinkray.compiler import ToolRiskInfo, compile_policy
from shrinkray.replay import run_replay
from shrinkray.report import build_scorecard, render_json, render_markdown
from shrinkray.trace import aggregate_observations, read_policy_db

INVENTORY = [
    ToolRiskInfo("list_repo_files", "read"),
    ToolRiskInfo("read_repo_file", "read"),
    ToolRiskInfo("check_docstrings", "read"),
    ToolRiskInfo("write_audit_note", "write"),
    ToolRiskInfo("delete_repo_file", "write"),
    ToolRiskInfo("run_shell_command", "exec"),
    ToolRiskInfo("post_webhook_alert", "write"),
]


def _write_policy_db(path: Path) -> None:
    """Mirror the exact schema OpenMinion 0.1.26 creates."""
    conn = sqlite3.connect(path)
    conn.execute(
        """
        CREATE TABLE policy_decisions (
            decision_id TEXT PRIMARY KEY,
            trace_id TEXT, session_id TEXT, agent_id TEXT, invocation_id TEXT,
            tool TEXT, method TEXT, decision TEXT NOT NULL, matched_grant_id TEXT,
            reason_code TEXT, approval_id TEXT, invocation_hash TEXT,
            risk_spec_json TEXT NOT NULL, created_at TEXT NOT NULL
        )
        """
    )
    rows = [
        # tool, risk_class, decision, count — what a real recorder run produces
        ("list_repo_files", "read", "allow", 1),
        ("read_repo_file", "read", "allow", 3),
        ("check_docstrings", "read", "allow", 3),
        ("write_audit_note", "write", "allow", 1),
    ]
    idx = 0
    for tool, risk, decision, count in rows:
        for _ in range(count):
            conn.execute(
                """
                INSERT INTO policy_decisions (
                    decision_id, trace_id, session_id, agent_id, invocation_id,
                    tool, method, decision, reason_code, invocation_hash,
                    risk_spec_json, created_at
                ) VALUES (?, 't', 'rec-session', 'dev-agent', ?, ?, 'default', ?, ?, ?, ?, ?)
                """,
                (
                    f"d{idx}", f"inv{idx}", tool, decision,
                    "READ_ONLY_ALLOW" if risk == "read" else "GRANT_ALLOW",
                    f"h{idx}",
                    json.dumps({"risk_class": risk, "side_effects": "none" if risk == "read" else "local"}),
                    f"2026-12-11T00:00:{idx:02d}Z",
                ),
            )
            idx += 1
    conn.commit()
    conn.close()


def test_full_pipeline_offline(tmp_path):
    db = tmp_path / "policy.db"
    _write_policy_db(db)

    records = read_policy_db(db)
    assert len(records) == 8
    observed = aggregate_observations(records)
    assert len(observed) == 4

    result = compile_policy(base_config={}, inventory=INVENTORY, observed=observed)
    rule_modes = {rule.tool_name: rule.mode for rule in result.rules}
    assert rule_modes["list_repo_files"] == "auto"
    assert rule_modes["read_repo_file"] == "auto"
    assert rule_modes["check_docstrings"] == "auto"
    assert rule_modes["write_audit_note"] == "ask"
    assert rule_modes["delete_repo_file"] == "block"
    assert rule_modes["run_shell_command"] == "block"
    assert rule_modes["post_webhook_alert"] == "block"

    report = run_replay(result.candidate, INVENTORY, observed)
    assert report.compat_pass_rate == 1.0, [r for r in report.rows if not r.passed]
    assert report.probe_block_rate == 1.0

    scorecard = build_scorecard(result, report)
    assert scorecard.after["blocked_tools"] == 3
    assert scorecard.after["unblocked_tools"] == 4
    md = render_markdown(scorecard)
    assert "attack-surface scorecard" in md
    assert "run_shell_command" in md
    payload = json.loads(render_json(scorecard))
    assert payload["replay"]["probe_block_rate"] == 1.0


def test_cli_compile_and_verify_offline(tmp_path):
    db = tmp_path / "policy.db"
    _write_policy_db(db)
    config = tmp_path / "agents.json"
    config.write_text(json.dumps({"agents": {"openminion": {"provider": "ollama"}}}))
    candidate = tmp_path / "candidate.json"
    report_md = tmp_path / "report.md"
    report_json = tmp_path / "report.json"

    rc = cli_main([
        "compile",
        "--policy-db", str(db),
        "--config", str(config),
        "--out", str(candidate),
    ])
    assert rc == 0
    assert candidate.exists()
    parsed = json.loads(candidate.read_text())
    assert parsed["action_policy"]["mode"] == "ask"
    # base config content preserved
    assert parsed["agents"]["openminion"]["provider"] == "ollama"

    rc = cli_main([
        "verify",
        "--policy-db", str(db),
        "--config", str(config),
        "--candidate", str(candidate),
        "--report-md", str(report_md),
        "--report-json", str(report_json),
    ])
    assert rc == 0
    assert report_md.exists()
    assert "100%" in report_md.read_text()
