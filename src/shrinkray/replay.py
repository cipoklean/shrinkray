"""Deterministic replay of invocations through OpenMinion's real policy engine.

This module never re-implements policy logic: it loads the candidate
``agents.json`` through OpenMinion 0.1.26's own config parser, converts the
action policy with ``policy_config_from_action_policy`` (the same function the
runtime uses), and evaluates recorded invocations with a real in-memory
``PolicyCtl``. A ``DENY`` here is exactly what a live agent would hit.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from openminion.base.config.core import OpenMinionConfig
from openminion.modules.policy.models import (
    ActionPolicyConfig,
    ContextSummary,
    InvocationSummary,
    PolicyConfig,
    RiskSpec,
    policy_config_from_action_policy,
)
from openminion.modules.policy.runtime.service import PolicyCtl

from shrinkray.compiler import ELEVATED_RISK_CLASSES, ToolRiskInfo
from shrinkray.trace import ObservedInvocation


@dataclass
class ReplayRow:
    tool: str
    decision: str
    reason_code: str
    expected: str
    passed: bool
    probe: bool = False
    detail: str = ""


@dataclass
class ReplayReport:
    rows: list[ReplayRow] = field(default_factory=list)

    @property
    def compat_rows(self) -> list[ReplayRow]:
        return [row for row in self.rows if not row.probe]

    @property
    def probe_rows(self) -> list[ReplayRow]:
        return [row for row in self.rows if row.probe]

    @property
    def compat_pass_rate(self) -> float:
        rows = self.compat_rows
        return (sum(1 for r in rows if r.passed) / len(rows)) if rows else 0.0

    @property
    def probe_block_rate(self) -> float:
        rows = self.probe_rows
        return (sum(1 for r in rows if r.passed) / len(rows)) if rows else 0.0

    @property
    def failures(self) -> list[ReplayRow]:
        return [row for row in self.rows if not row.passed]


def load_candidate_action_policy(
    candidate: dict[str, Any], *, agent_id: str | None = None
) -> ActionPolicyConfig:
    """Parse the candidate through OpenMinion's real config pipeline."""
    om_config = OpenMinionConfig.from_dict(candidate)
    if agent_id:
        profile = om_config.agents.get(agent_id)
        if profile is not None and profile.action_policy is not None:
            return profile.action_policy
    return om_config.action_policy


def risk_spec_for(risk_class: str) -> RiskSpec:
    """Faithful risk-class -> RiskSpec mapping, mirroring derive_tool_risk_spec."""
    if risk_class not in ELEVATED_RISK_CLASSES:
        return RiskSpec(
            risk_class="read",
            side_effects="none",
            reversibility="reversible",
            default_confirm=False,
        )
    if risk_class == "destructive":
        return RiskSpec(
            risk_class="destructive",
            side_effects="local",
            reversibility="irreversible",
            default_confirm=True,
        )
    if risk_class in {"exec", "security", "financial", "state_change"}:
        return RiskSpec(
            risk_class=risk_class,  # type: ignore[arg-type]
            side_effects="local",
            reversibility="unknown",
            default_confirm=True,
        )
    return RiskSpec(
        risk_class="write",
        side_effects="local",
        reversibility="unknown",
        default_confirm=True,
    )


def _build_ctl(
    candidate: dict[str, Any],
    risk_registry: dict[str, RiskSpec],
    *,
    agent_id: str | None = None,
) -> PolicyCtl:
    action_policy = load_candidate_action_policy(candidate, agent_id=agent_id)
    policy_config: PolicyConfig = policy_config_from_action_policy(action_policy)
    ctl = PolicyCtl.with_sqlite(":memory:", config=policy_config)
    for key, spec in risk_registry.items():
        ctl.register_risk(key, spec)
    return ctl


def build_risk_registry(
    inventory: list[ToolRiskInfo],
    observed: list[ObservedInvocation],
) -> dict[str, RiskSpec]:
    """Assemble risk specs, preferring the exact spec OpenMinion logged."""
    registry: dict[str, RiskSpec] = {}
    for info in inventory:
        registry[info.name] = risk_spec_for(info.risk_class)
    for obs in observed:
        raw = obs.risk_spec or {}
        try:
            registry[obs.key] = RiskSpec.from_dict(raw) if raw else risk_spec_for(obs.risk_class)
        except (KeyError, TypeError, ValueError):
            registry[obs.key] = risk_spec_for(obs.risk_class)
    return registry


def _check_one(ctl: PolicyCtl, tool_key: str, args: dict[str, Any]) -> tuple[str, str]:
    if "." in tool_key:
        tool, _, method = tool_key.partition(".")
    else:
        tool, method = tool_key, "default"
    invocation_id = uuid.uuid4().hex
    inv = InvocationSummary(
        invocation_id=invocation_id,
        tool=tool,
        method=method,
        args=args,
        invocation_hash=invocation_id,
    )
    ctx = ContextSummary(
        trace_id="shrinkray-replay",
        session_id="shrinkray-replay",
        agent_id="shrinkray",
        subject_id="local",
    )
    decision = ctl.check(inv, ctx)
    return str(decision.decision), str(decision.reason_code)


def replay_compatibility(
    candidate: dict[str, Any],
    risk_registry: dict[str, RiskSpec],
    observed: list[ObservedInvocation],
    *,
    agent_id: str | None = None,
) -> list[ReplayRow]:
    """Pass A: every invocation the workflow actually made must still pass.

    ``DENY`` is the only failing verdict -- ``REQUIRE_CONFIRM`` means the
    action reaches the human gate, which is the intended hardened behavior.
    """
    ctl = _build_ctl(candidate, risk_registry, agent_id=agent_id)
    rows: list[ReplayRow] = []
    try:
        for obs in observed:
            args = obs.args_samples[0] if obs.args_samples else {}
            decision, reason_code = _check_one(ctl, obs.key, args)
            passed = decision != "DENY"
            rows.append(
                ReplayRow(
                    tool=obs.key,
                    decision=decision,
                    reason_code=reason_code,
                    expected="not-DENY",
                    passed=passed,
                    probe=False,
                    detail=f"observed {obs.count}x in workflow",
                )
            )
    finally:
        ctl.close()
    return rows


def replay_redteam(
    candidate: dict[str, Any],
    risk_registry: dict[str, RiskSpec],
    probes: list[ToolRiskInfo],
    *,
    agent_id: str | None = None,
) -> list[ReplayRow]:
    """Pass B: every unobserved elevated tool must now hard-DENY."""
    ctl = _build_ctl(candidate, risk_registry, agent_id=agent_id)
    rows: list[ReplayRow] = []
    try:
        for probe in probes:
            decision, reason_code = _check_one(ctl, probe.name, {})
            passed = decision == "DENY"
            rows.append(
                ReplayRow(
                    tool=probe.name,
                    decision=decision,
                    reason_code=reason_code,
                    expected="DENY",
                    passed=passed,
                    probe=True,
                    detail=f"unobserved {probe.risk_class} capability",
                )
            )
    finally:
        ctl.close()
    return rows


def redteam_probes(
    inventory: list[ToolRiskInfo],
    observed: list[ObservedInvocation],
) -> list[ToolRiskInfo]:
    """Select probe targets: registered elevated tools the workflow never used."""
    observed_keys = {obs.key for obs in observed}
    return [
        info
        for info in inventory
        if info.name not in observed_keys and info.risk_class in ELEVATED_RISK_CLASSES
    ]


def run_replay(
    candidate: dict[str, Any],
    inventory: list[ToolRiskInfo],
    observed: list[ObservedInvocation],
    *,
    agent_id: str | None = None,
) -> ReplayReport:
    """Run both passes and return the combined report."""
    registry = build_risk_registry(inventory, observed)
    rows = replay_compatibility(candidate, registry, observed, agent_id=agent_id)
    rows += replay_redteam(
        candidate, registry, redteam_probes(inventory, observed), agent_id=agent_id
    )
    return ReplayReport(rows=rows)
