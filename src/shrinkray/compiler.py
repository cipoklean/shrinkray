"""Deterministic least-privilege action-policy compiler.

Given the tool inventory of an agent, the observed invocation trace of one
real workflow run, and the current ``agents.json``, synthesize the tightest
``action_policy`` + ``security.tool_policy`` patch that still lets the
workflow pass -- using only rule shapes OpenMinion 0.1.26's own config parser
accepts (exact tool names, no globs, modes block/ask/auto).

Everything in this module is pure Python: no model calls, no randomness.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from shrinkray.trace import ObservedInvocation

#: Risk classes that carry write/exec/destructive potential. Everything not in
#: this set is treated as read-only for policy-synthesis purposes.
ELEVATED_RISK_CLASSES = frozenset(
    {"write", "state_change", "exec", "security", "financial", "destructive"}
)

_INVALID_TOOL_TOKENS = ("*", "?", "[")


@dataclass
class ToolRiskInfo:
    """One tool known to the agent, with the risk class OpenMinion assigns it."""

    name: str  #: canonical key: ``tool`` or ``tool.method``
    risk_class: str = "write"  #: conservative default when unknown


@dataclass
class RuleSpec:
    tool_name: str
    mode: str  #: "auto" | "ask" | "block"
    rationale: str
    min_risk_class: str = ""


@dataclass
class CompileResult:
    candidate: dict[str, Any]
    rules: list[RuleSpec]
    rationale: list[str]
    stats: dict[str, Any]
    warnings: list[str] = field(default_factory=list)


def valid_exact_tool_name(name: str) -> bool:
    """Mirror OpenMinion's parser constraint: exact names only, no glob tokens."""
    return bool(name.strip()) and not any(tok in name for tok in _INVALID_TOOL_TOKENS)


def _canonical_rule_shape(tool_name: str, mode: str) -> dict[str, Any]:
    return {"match": {"tool_name": tool_name, "min_risk_class": ""}, "mode": mode}


def synthesize_rules(
    inventory: list[ToolRiskInfo],
    observed: list[ObservedInvocation],
    *,
    strict_reads: bool = False,
) -> tuple[list[RuleSpec], list[str]]:
    """Map every known tool to the least-privilege rule the trace justifies.

    - observed + read-only          -> ``auto``  (documents the read surface)
    - observed + elevated risk      -> ``ask``   (workflow needs it, human gates it)
    - unobserved + elevated risk    -> ``block`` (pure attack surface)
    - unobserved + read-only        -> no rule   (``allow_read_only_without_prompt``
      already covers it) unless ``strict_reads``
    - majority-DENIED in trace      -> ``block`` (base policy already refused it;
      re-permitting would expand, not shrink, the blast radius)
    """
    warnings: list[str] = []
    observed_by_key = {obs.key: obs for obs in observed}
    all_keys: dict[str, str] = {}  # key -> risk_class

    for info in inventory:
        if valid_exact_tool_name(info.name):
            all_keys.setdefault(info.name, info.risk_class or "write")
        else:
            warnings.append(f"inventory tool {info.name!r} is not a valid exact rule target; skipped")
    for obs in observed:
        all_keys.setdefault(obs.key, obs.risk_class or "write")

    rules: list[RuleSpec] = []
    for key in sorted(all_keys):
        obs = observed_by_key.get(key)
        risk_class = (obs.risk_class if obs else all_keys[key]) or "write"
        elevated = risk_class in ELEVATED_RISK_CLASSES

        if obs is not None and obs.decisions:
            # policy.db stores decisions lowercased (``decision.lower()`` in
            # PolicyCtl._log_decision); compare case-insensitively.
            deny_count = sum(
                1 for decision in obs.decisions if decision.upper() == "DENY"
            )
            if deny_count * 2 > len(obs.decisions):
                rules.append(
                    RuleSpec(
                        tool_name=key,
                        mode="block",
                        rationale=(
                            f"observed {obs.count}x but majority DENIED under the base policy; "
                            "keeping it blocked preserves the existing boundary"
                        ),
                    )
                )
                continue

        if obs is not None:
            if elevated:
                rules.append(
                    RuleSpec(
                        tool_name=key,
                        mode="ask",
                        rationale=(
                            f"workflow invoked it {obs.count}x with risk class "
                            f"{risk_class!r}; required but human-gated"
                        ),
                    )
                )
            else:
                rules.append(
                    RuleSpec(
                        tool_name=key,
                        mode="auto",
                        rationale=(
                            f"workflow invoked it {obs.count}x as read-only; "
                            "explicitly part of the sanctioned read surface"
                        ),
                    )
                )
            continue

        if elevated:
            rules.append(
                RuleSpec(
                    tool_name=key,
                    mode="block",
                    rationale=(
                        f"registered with risk class {risk_class!r} but never invoked "
                        "by the workflow; unobserved elevated capability is pure attack surface"
                    ),
                )
            )
        elif strict_reads:
            rules.append(
                RuleSpec(
                    tool_name=key,
                    mode="block",
                    rationale="read-only but unobserved; strict mode blocks it too",
                )
            )
    return rules, warnings


def tighten_tool_policy(
    base_tool_policy: dict[str, Any],
    observed: list[ObservedInvocation],
    *,
    margin: float = 0.5,
    floor: int = 2,
) -> tuple[dict[str, Any], list[str]]:
    """Shrink per-run/per-tool call budgets to observed reality plus margin."""
    rationale: list[str] = []
    policy = dict(base_tool_policy or {})

    total_calls = sum(obs.count for obs in observed)
    per_tool_max = max((obs.count for obs in observed), default=0)

    if total_calls:
        run_cap = max(floor, int(total_calls * (1 + margin)) + 1)
        current_run = int(policy.get("max_calls_per_run") or 0)
        if not current_run or run_cap < current_run:
            rationale.append(
                f"max_calls_per_run {current_run or 'unset'} -> {run_cap} "
                f"(observed {total_calls} calls + {int(margin * 100)}% margin)"
            )
            policy["max_calls_per_run"] = run_cap

    if per_tool_max:
        tool_cap = max(1, int(per_tool_max * (1 + margin)) + 1)
        current_tool = int(policy.get("max_calls_per_tool") or 0)
        if not current_tool or tool_cap < current_tool:
            rationale.append(
                f"max_calls_per_tool {current_tool or 'unset'} -> {tool_cap} "
                f"(busiest single tool ran {per_tool_max}x + margin)"
            )
            policy["max_calls_per_tool"] = tool_cap

    return policy, rationale


def deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge ``patch`` into a copy of ``base``."""
    merged = copy.deepcopy(base)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def compile_policy(
    *,
    base_config: dict[str, Any],
    inventory: list[ToolRiskInfo],
    observed: list[ObservedInvocation],
    agent_id: str | None = None,
    strict_reads: bool = False,
    margin: float = 0.5,
) -> CompileResult:
    """Produce the hardened candidate ``agents.json`` plus human rationale.

    ``agent_id`` scopes the action policy to ``agents.<id>.action_policy``;
    otherwise it is written at the config root.
    """
    rules, warnings = synthesize_rules(inventory, observed, strict_reads=strict_reads)

    action_policy_patch: dict[str, Any] = {
        "mode": "ask",
        "default_action": "require_confirm",
        "allow_read_only_without_prompt": not strict_reads,
        "rules": [_canonical_rule_shape(rule.tool_name, rule.mode) for rule in rules],
    }

    base_tool_policy = (
        base_config.get("security", {}).get("tool_policy", {})
        if isinstance(base_config.get("security"), dict)
        else {}
    )
    tool_policy, budget_rationale = tighten_tool_policy(
        base_tool_policy, observed, margin=margin
    )

    patch: dict[str, Any] = {"security": {"tool_policy": tool_policy}}
    if agent_id:
        patch["agents"] = {agent_id: {"action_policy": action_policy_patch}}
    else:
        patch["action_policy"] = action_policy_patch

    candidate = deep_merge(base_config, patch)

    elevated_observed = sum(
        1 for rule in rules if rule.mode == "ask"
    )
    blocked = sum(1 for rule in rules if rule.mode == "block")
    auto = sum(1 for rule in rules if rule.mode == "auto")
    total_tools = len({info.name for info in inventory} | {obs.key for obs in observed})

    rationale = [
        f"policy mode -> ask with default_action=require_confirm",
        f"{auto} read-only tool(s) auto-approved (observed in workflow)",
        f"{elevated_observed} elevated tool(s) kept behind human approval",
        f"{blocked} unobserved/denied tool(s) blocked outright",
        *budget_rationale,
    ]

    stats = {
        "total_tools": total_tools,
        "rules": len(rules),
        "auto": auto,
        "ask": elevated_observed,
        "block": blocked,
        "observed_invocations": sum(obs.count for obs in observed),
        "observed_tools": len({obs.key for obs in observed}),
        "unblocked_tools": auto + elevated_observed + (
            len([i for i in inventory if i.risk_class == "read"])
            if not strict_reads
            else 0
        ),
    }
    return CompileResult(
        candidate=candidate,
        rules=rules,
        rationale=rationale,
        stats=stats,
        warnings=warnings,
    )
