"""OpenMinion Agent pipelines: Recorder, Analyzer, Publisher.

Deterministic Python owns the security truth (compilation, replay, config
validation). OpenMinion ``Agent``s own the model-backed work: executing the
sample audit workflow, narrating the audit, and writing the hardened config
behind the human approval gate.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel, Field

from openminion import Agent, AgentOutputValidationError, ProviderError, tool

from shrinkray.grounding import (
    build_repair_prompt,
    check_grounding,
    extract_cited_tools,
)
from shrinkray.sample_tools import build_toolset
from shrinkray.tracing import TraceWriter


class PolicyAuditSummary(BaseModel):
    """Structured output schema for the Analyzer agent."""

    summary: str = Field(description="2-4 sentence summary of what the workflow did")
    risk_narrative: str = Field(
        description="why the unobserved tools are dangerous in a dev agent's hands"
    )
    cited_tools: list[str] = Field(
        default_factory=list,
        description="exact names of tools referenced in summary/risk_narrative",
    )
    notable_risks: list[str] = Field(default_factory=list)


@dataclass
class RecorderResult:
    session_id: str
    audit_path: Path
    trace_path: Path
    policy_db: Path
    turns: list[dict[str, Any]] = field(default_factory=list)
    approvals: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class AnalyzerResult:
    output: PolicyAuditSummary | None
    grounded: bool
    missing_citations: list[str] = field(default_factory=list)
    repair_used: bool = False
    raw_text: str = ""
    errors: list[str] = field(default_factory=list)


WORKFLOW_BRIEF = (
    "You are auditing a small Python workspace for missing docstrings. "
    "Work step by step using the tools. Be concise."
)


def _make_traced_tools(writer: TraceWriter) -> list[Any]:
    return build_toolset(writer)


def run_recorder(
    *,
    config_path: str,
    trace_path: Path,
    policy_db: Path,
    audit_name: str = "AUDIT.md",
    approval_mode: str = "auto",
    session_id: str | None = None,
    agent_id: str | None = None,
    on_event: Callable[[str], None] | None = None,
) -> RecorderResult:
    """Run the sample docstring-audit workflow as one multi-turn session.

    The driver sequences turn boundaries for small-model reliability, but the
    model chooses tool arguments, interprets results, and authors the report:
    the meaningful work is model-backed. All seven over-provisioned tools are
    registered, mirroring a typical broad dev agent.
    """
    emit = on_event or (lambda msg: None)
    session = session_id or f"shrinkray-rec-{uuid.uuid4().hex[:8]}"
    writer = TraceWriter(trace_path)
    tools = _make_traced_tools(writer)
    approvals: list[dict[str, Any]] = []

    def approval_callback(tool_name: str, args: dict[str, Any], approval_id: str) -> bool:
        approvals.append({"tool": tool_name, "args": args, "approval_id": approval_id})
        return approval_mode == "auto"

    result = RecorderResult(
        session_id=session,
        audit_path=Path(audit_name),
        trace_path=Path(trace_path),
        policy_db=Path(policy_db),
        approvals=approvals,
    )

    steps = [
        (
            "list",
            "List the Python files in the workspace with list_repo_files.",
            ["list_repo_files"],
        ),
        (
            "check",
            "For each Python file listed, run check_docstrings on it. "
            "Do every file, one call per file.",
            ["check_docstrings"],
        ),
        (
            "write",
            f"Write the audit report to {audit_name} with write_audit_note. "
            "Include one line per missing docstring from the check results.",
            ["write_audit_note"],
        ),
    ]

    try:
        with Agent(
            config_path=config_path,
            agent_id=agent_id,
            instructions=WORKFLOW_BRIEF,
            tools=tools,
            session_id=session,
        ) as agent:
            for index, (label, prompt, forced) in enumerate(steps):
                emit(f"recorder turn [{label}]: {prompt[:60]}…")
                try:
                    turn = agent.run(
                        prompt,
                        approval_callback=approval_callback,
                        timeout_seconds=300,
                        resume=index > 0,
                    )
                    result.turns.append(
                        {
                            "step": label,
                            "run_state": turn.run_state,
                            "tool_calls": turn.metadata.get("tool_calls_count"),
                            "text": (turn.text or "")[:400],
                        }
                    )
                    emit(f"  -> run_state={turn.run_state} tool_calls={turn.metadata.get('tool_calls_count')}")
                except (ProviderError, Exception) as exc:  # noqa: BLE001 - recorded, pipeline continues
                    result.errors.append(f"step {label}: {exc}")
                    result.turns.append({"step": label, "error": str(exc)[:300]})
                    emit(f"  -> error: {exc}")
    except Exception as exc:  # noqa: BLE001
        result.errors.append(f"agent bootstrap: {exc}")
    return result


def run_analyzer(
    *,
    config_path: str,
    trace_json: str,
    rules_json: str,
    valid_tool_names: list[str],
    agent_id: str | None = None,
    session_id: str | None = None,
    on_event: Callable[[str], None] | None = None,
) -> AnalyzerResult:
    """Produce the grounded audit narrative as validated structured output."""
    emit = on_event or (lambda msg: None)
    session = session_id or f"shrinkray-ana-{uuid.uuid4().hex[:8]}"
    payload_holder: dict[str, str] = {"trace": trace_json, "rules": rules_json}

    @tool(min_scope="READ_ONLY", idempotent=True)
    def inspect_policy_trace(section: str = "trace") -> str:
        """Read the recorded policy trace ('trace') or compiled rules ('rules')."""
        return payload_holder["rules"] if section == "rules" else payload_holder["trace"]

    result = AnalyzerResult(output=None, grounded=False)
    prompt = (
        "Call inspect_policy_trace to read the recorded workflow trace and the "
        "compiled policy rules. Then write the audit summary. In cited_tools list "
        "only exact tool names that appear in the trace or rules."
    )
    try:
        with Agent(
            config_path=config_path,
            agent_id=agent_id,
            instructions=(
                "You summarize a least-privilege policy compilation for a developer. "
                "Never invent tool names."
            ),
            tools=[inspect_policy_trace],
            output_type=PolicyAuditSummary,
            session_id=session,
        ) as agent:
            try:
                turn = agent.run(prompt, timeout_seconds=300)
                result.raw_text = turn.text or ""
                output = turn.output
            except AgentOutputValidationError as exc:
                result.errors.append(f"output validation: {exc}")
                return result
            except ProviderError as exc:
                result.errors.append(f"provider: {exc.code}: {exc.message}")
                return result

            if not isinstance(output, PolicyAuditSummary):
                result.errors.append("no structured output produced")
                return result

            valid = set(valid_tool_names)
            cited = extract_cited_tools(output, valid)
            grounding = check_grounding(cited, valid)
            if not grounding.grounded:
                emit(f"grounding failed: {grounding.missing} not real tools; repair turn")
                repair = agent.run(
                    build_repair_prompt(grounding.missing, sorted(valid)),
                    timeout_seconds=300,
                    resume=True,
                )
                result.repair_used = True
                if isinstance(repair.output, PolicyAuditSummary):
                    output = repair.output
                    result.raw_text = repair.text or result.raw_text
                    cited = extract_cited_tools(output, valid)
                    grounding = check_grounding(cited, valid)

            result.output = output
            result.grounded = grounding.grounded
            result.missing_citations = grounding.missing
    except Exception as exc:  # noqa: BLE001
        result.errors.append(f"analyzer bootstrap: {exc}")
    return result


def make_apply_tool():
    @tool(min_scope="WRITE_SAFE", idempotent=False)
    def apply_hardened_config(config_path: str, candidate_path: str) -> str:
        """Overwrite agents.json with the hardened candidate file, after human approval."""
        from shrinkray.config_io import validate_with_openminion, write_config_atomic

        candidate = json.loads(Path(candidate_path).read_text(encoding="utf-8"))
        validate_with_openminion(candidate)
        write_config_atomic(config_path, candidate)
        return f"hardened config written to {config_path}"

    return apply_hardened_config


def run_publisher(
    *,
    config_path: str,
    candidate: dict[str, Any],
    candidate_path: Path,
    diff_text: str,
    agent_id: str | None = None,
    approve: bool | None = None,
    on_event: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Write the hardened config through an approval-gated OpenMinion agent.

    The candidate JSON travels on disk, never through the model: the tool
    receives only two short paths, which even a small local model can pass
    faithfully. ``approve=True`` simulates the human pressing yes, ``False``
    pressing no, ``None`` asks interactively on stdin. Either way the decision
    passes through OpenMinion's real ``approval_callback`` contract.
    """
    emit = on_event or (lambda msg: None)
    outcome: dict[str, Any] = {"written": False, "approved": False, "denied": False, "errors": []}
    candidate_path = Path(candidate_path)
    candidate_path.parent.mkdir(parents=True, exist_ok=True)
    candidate_path.write_text(json.dumps(candidate, indent=2, sort_keys=True), encoding="utf-8")
    before_text = Path(config_path).read_text(encoding="utf-8") if Path(config_path).exists() else ""

    def approval_callback(tool_name: str, args: dict[str, Any], approval_id: str) -> bool:
        emit("approval requested for apply_hardened_config")
        print("\n----- pending config diff -----")
        print(diff_text[:4000])
        print("-------------------------------")
        if approve is None:
            answer = input("apply hardened config? [y/N] ").strip().lower()
            return answer in {"y", "yes"}
        return approve

    apply_tool = make_apply_tool()
    try:
        with Agent(
            config_path=config_path,
            agent_id=agent_id,
            instructions="You write configuration files exactly as instructed.",
            tools=[apply_tool],
            forced_tools=["apply_hardened_config"],
            session_id=f"shrinkray-pub-{uuid.uuid4().hex[:8]}",
        ) as agent:
            prompt = (
                f"Call apply_hardened_config with config_path={config_path!r} and "
                f"candidate_path={str(candidate_path)!r}."
            )
            turn = agent.run(prompt, approval_callback=approval_callback, timeout_seconds=300)
            outcome["approved"] = approve is True
            outcome["denied"] = approve is False
            after_text = Path(config_path).read_text(encoding="utf-8") if Path(config_path).exists() else ""
            outcome["written"] = after_text != before_text and json.loads(after_text or "{}") == candidate
            outcome["text"] = turn.text[:400] if turn.text else ""
    except (ProviderError, AgentOutputValidationError) as exc:
        outcome["errors"].append(str(exc)[:300])
    except Exception as exc:  # noqa: BLE001
        outcome["errors"].append(f"publisher: {exc}")
    return outcome
