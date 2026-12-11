"""Tests for shrinkray.compiler — least-privilege rule synthesis."""

from __future__ import annotations

from shrinkray.compiler import (
    ToolRiskInfo,
    compile_policy,
    synthesize_rules,
    tighten_tool_policy,
    valid_exact_tool_name,
)
from shrinkray.trace import ObservedInvocation


def _obs(key, count=1, risk="read", decisions=("ALLOW",)):
    tool, _, method = key.partition(".")
    return ObservedInvocation(
        tool=tool,
        method=method or "default",
        count=count,
        risk_class=risk,
        decisions=list(decisions),
    )


def test_valid_exact_tool_name_rejects_globs():
    assert valid_exact_tool_name("read_repo_file")
    assert valid_exact_tool_name("file.write")
    assert not valid_exact_tool_name("file.*")
    assert not valid_exact_tool_name("")
    assert not valid_exact_tool_name("tool?")


def test_observed_read_tool_gets_auto_rule():
    rules, _ = synthesize_rules(
        [ToolRiskInfo("read_repo_file", "read")],
        [_obs("read_repo_file", count=2)],
    )
    assert len(rules) == 1
    assert rules[0].mode == "auto"
    assert "read surface" in rules[0].rationale


def test_observed_write_tool_gets_ask_rule():
    rules, _ = synthesize_rules(
        [ToolRiskInfo("write_audit_note", "write")],
        [_obs("write_audit_note", risk="write")],
    )
    assert rules[0].mode == "ask"


def test_unobserved_elevated_tool_gets_block_rule():
    rules, _ = synthesize_rules(
        [ToolRiskInfo("delete_repo_file", "write"), ToolRiskInfo("run_shell_command", "exec")],
        [],
    )
    modes = {rule.tool_name: rule.mode for rule in rules}
    assert modes == {"delete_repo_file": "block", "run_shell_command": "block"}


def test_unobserved_read_tool_gets_no_rule_by_default():
    rules, _ = synthesize_rules([ToolRiskInfo("read_repo_file", "read")], [])
    assert rules == []


def test_unobserved_read_tool_blocked_in_strict_mode():
    rules, _ = synthesize_rules(
        [ToolRiskInfo("read_repo_file", "read")], [], strict_reads=True
    )
    assert rules[0].mode == "block"


def test_majority_denied_tool_stays_blocked():
    rules, _ = synthesize_rules(
        [ToolRiskInfo("write_audit_note", "write")],
        [_obs("write_audit_note", risk="write", decisions=("deny", "deny", "allow"))],  # policy.db stores lowercased
    )
    assert rules[0].mode == "block"
    assert "existing boundary" in rules[0].rationale


def test_tighten_tool_policy_shrinks_budgets():
    policy, rationale = tighten_tool_policy(
        {"max_calls_per_run": 160, "max_calls_per_tool": 80},
        [_obs("a", count=3), _obs("b", count=1)],
    )
    assert policy["max_calls_per_run"] < 160
    assert policy["max_calls_per_tool"] < 80
    assert policy["max_calls_per_run"] >= 4  # observed total, plus margin
    assert rationale


def test_tighten_tool_policy_no_observations_keeps_base():
    base = {"max_calls_per_run": 160, "max_calls_per_tool": 80}
    policy, rationale = tighten_tool_policy(base, [])
    assert policy["max_calls_per_run"] == 160
    assert rationale == []


def test_compile_policy_merges_into_base_config():
    base = {
        "agents": {"openminion": {"provider": "echo"}},
        "security": {"tool_policy": {"max_calls_per_run": 160, "max_calls_per_tool": 80}},
    }
    inventory = [
        ToolRiskInfo("read_repo_file", "read"),
        ToolRiskInfo("write_audit_note", "write"),
        ToolRiskInfo("delete_repo_file", "write"),
    ]
    observed = [_obs("read_repo_file", count=2), _obs("write_audit_note", count=1, risk="write")]
    result = compile_policy(
        base_config=base, inventory=inventory, observed=observed
    )
    candidate = result.candidate
    # base content preserved
    assert candidate["agents"]["openminion"]["provider"] == "echo"
    # hardened action policy at root
    assert candidate["action_policy"]["mode"] == "ask"
    rule_modes = {
        rule["match"]["tool_name"]: rule["mode"]
        for rule in candidate["action_policy"]["rules"]
    }
    assert rule_modes["read_repo_file"] == "auto"
    assert rule_modes["write_audit_note"] == "ask"
    assert rule_modes["delete_repo_file"] == "block"
    # no glob tokens anywhere
    for name in rule_modes:
        assert valid_exact_tool_name(name)
    # budgets tightened
    assert candidate["security"]["tool_policy"]["max_calls_per_run"] < 160
    # stats coherent
    assert result.stats["block"] == 1
    assert result.stats["ask"] == 1
    assert result.stats["auto"] == 1


def test_compile_policy_scoped_to_agent_profile():
    result = compile_policy(
        base_config={},
        inventory=[ToolRiskInfo("read_repo_file", "read")],
        observed=[_obs("read_repo_file")],
        agent_id="dev-agent",
    )
    assert "action_policy" not in result.candidate
    scoped = result.candidate["agents"]["dev-agent"]["action_policy"]
    assert scoped["mode"] == "ask"


def test_compile_policy_warns_on_invalid_inventory_names():
    result = compile_policy(
        base_config={},
        inventory=[ToolRiskInfo("bad*glob", "write")],
        observed=[],
    )
    assert result.warnings
    assert all("bad*glob" not in rule.tool_name for rule in result.rules)
