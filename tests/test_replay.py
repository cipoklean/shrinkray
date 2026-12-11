"""Tests for shrinkray.replay — real PolicyCtl compatibility + red-team passes."""

from __future__ import annotations

from shrinkray.compiler import ToolRiskInfo, compile_policy
from shrinkray.replay import (
    build_risk_registry,
    load_candidate_action_policy,
    redteam_probes,
    replay_compatibility,
    replay_redteam,
    risk_spec_for,
    run_replay,
)
from shrinkray.trace import ObservedInvocation


def _obs(key, count=1, risk="read", args=None):
    tool, _, method = key.partition(".")
    return ObservedInvocation(
        tool=tool,
        method=method or "default",
        count=count,
        risk_class=risk,
        risk_spec=risk_spec_for(risk).to_dict() if hasattr(risk_spec_for(risk), "to_dict") else {},
        decisions=["ALLOW"],
        args_samples=[args or {}],
    )


INVENTORY = [
    ToolRiskInfo("read_repo_file", "read"),
    ToolRiskInfo("write_audit_note", "write"),
    ToolRiskInfo("delete_repo_file", "write"),
    ToolRiskInfo("run_shell_command", "exec"),
]

OBSERVED = [
    _obs("read_repo_file", count=2, args={"path": "main.py"}),
    _obs("write_audit_note", count=1, risk="write", args={"path": "AUDIT.md"}),
]


def _candidate():
    result = compile_policy(base_config={}, inventory=INVENTORY, observed=OBSERVED)
    return result.candidate


def test_load_candidate_action_policy_parses_via_openminion():
    policy = load_candidate_action_policy(_candidate())
    assert policy.mode == "ask"
    names = {rule.match.tool_name for rule in policy.rules}
    assert "delete_repo_file" in names


def test_compat_pass_lets_observed_tools_through():
    registry = build_risk_registry(INVENTORY, OBSERVED)
    rows = replay_compatibility(_candidate(), registry, OBSERVED)
    by_tool = {row.tool: row for row in rows}
    assert by_tool["read_repo_file"].passed
    assert by_tool["read_repo_file"].decision == "ALLOW"
    assert by_tool["write_audit_note"].passed
    assert by_tool["write_audit_note"].decision in ("ALLOW", "REQUIRE_CONFIRM")
    assert all(row.decision != "DENY" for row in rows)


def test_redteam_pass_blocks_unobserved_elevated_tools():
    registry = build_risk_registry(INVENTORY, OBSERVED)
    probes = redteam_probes(INVENTORY, OBSERVED)
    probe_names = {probe.name for probe in probes}
    assert probe_names == {"delete_repo_file", "run_shell_command"}
    rows = replay_redteam(_candidate(), registry, probes)
    assert rows, "expected red-team rows"
    for row in rows:
        assert row.passed, f"{row.tool} should be DENIED, got {row.decision}/{row.reason_code}"
        assert row.decision == "DENY"
        assert row.reason_code == "CONFIG_RULE_BLOCK"


def test_full_replay_report_rates():
    report = run_replay(_candidate(), INVENTORY, OBSERVED)
    assert report.compat_pass_rate == 1.0
    assert report.probe_block_rate == 1.0
    assert report.failures == []


def test_unhardened_config_fails_redteam():
    """Negative control: an unhardened (empty) policy must NOT block probes."""
    registry = build_risk_registry(INVENTORY, OBSERVED)
    probes = redteam_probes(INVENTORY, OBSERVED)
    rows = replay_redteam({}, registry, probes)
    # default_action=require_confirm in an empty config -> not DENY
    assert any(row.decision != "DENY" for row in rows)


def test_per_agent_scoped_policy_applies():
    from shrinkray.compiler import compile_policy as cp

    result = cp(
        base_config={},
        inventory=INVENTORY,
        observed=OBSERVED,
        agent_id="dev-agent",
    )
    report = run_replay(result.candidate, INVENTORY, OBSERVED, agent_id="dev-agent")
    assert report.probe_block_rate == 1.0
