"""Before/after attack-surface scorecard rendering (CLI, Markdown, JSON)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from shrinkray.compiler import CompileResult
from shrinkray.replay import ReplayReport


@dataclass
class Scorecard:
    before: dict[str, Any]
    after: dict[str, Any]
    replay: dict[str, Any]
    rules: list[dict[str, str]] = field(default_factory=list)
    rationale: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def build_scorecard(
    compile_result: CompileResult,
    replay_report: ReplayReport,
    *,
    base_rule_count: int = 0,
) -> Scorecard:
    stats = compile_result.stats
    before_tools = stats["total_tools"]
    after_unblocked = stats["auto"] + stats["ask"]
    return Scorecard(
        before={
            "total_tools": before_tools,
            "unblocked_tools": before_tools,
            "blocked_tools": 0,
            "explicit_rules": base_rule_count,
        },
        after={
            "total_tools": before_tools,
            "unblocked_tools": after_unblocked,
            "blocked_tools": stats["block"],
            "explicit_rules": stats["rules"],
        },
        replay={
            "compat_pass_rate": replay_report.compat_pass_rate,
            "probe_block_rate": replay_report.probe_block_rate,
            "compat_rows": len(replay_report.compat_rows),
            "probe_rows": len(replay_report.probe_rows),
            "failures": [
                {
                    "tool": row.tool,
                    "decision": row.decision,
                    "reason_code": row.reason_code,
                    "probe": row.probe,
                }
                for row in replay_report.failures
            ],
            "rows": [
                {
                    "tool": row.tool,
                    "decision": row.decision,
                    "reason_code": row.reason_code,
                    "expected": row.expected,
                    "passed": row.passed,
                    "probe": row.probe,
                    "detail": row.detail,
                }
                for row in replay_report.rows
            ],
        },
        rules=[
            {"tool_name": rule.tool_name, "mode": rule.mode, "rationale": rule.rationale}
            for rule in compile_result.rules
        ],
        rationale=list(compile_result.rationale),
        warnings=list(compile_result.warnings),
    )


def render_markdown(scorecard: Scorecard) -> str:
    lines = [
        "# shrinkray attack-surface scorecard",
        "",
        "## Before / after",
        "",
        "| metric | before | after |",
        "| --- | ---: | ---: |",
        f"| registered tools | {scorecard.before['total_tools']} | {scorecard.after['total_tools']} |",
        f"| unblocked tools | {scorecard.before['unblocked_tools']} | {scorecard.after['unblocked_tools']} |",
        f"| blocked tools | {scorecard.before['blocked_tools']} | {scorecard.after['blocked_tools']} |",
        f"| explicit action-policy rules | {scorecard.before['explicit_rules']} | {scorecard.after['explicit_rules']} |",
        "",
        "## Deterministic replay through OpenMinion's real PolicyCtl",
        "",
        f"- compatibility pass: **{scorecard.replay['compat_pass_rate'] * 100:.0f}%** "
        f"of observed workflow invocations still pass",
        f"- red-team pass: **{scorecard.replay['probe_block_rate'] * 100:.0f}%** "
        f"of unobserved elevated probes hard-DENIED",
        "",
        "| tool | probe | decision | reason | expected | pass |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in scorecard.replay["rows"]:
        lines.append(
            f"| `{row['tool']}` | {'yes' if row['probe'] else 'no'} | {row['decision']} "
            f"| {row['reason_code']} | {row['expected']} | {'PASS' if row['passed'] else 'FAIL'} |"
        )
    lines += ["", "## Hardened rules", ""]
    for rule in scorecard.rules:
        lines.append(f"- `{rule['tool_name']}` -> **{rule['mode']}** — {rule['rationale']}")
    if scorecard.rationale:
        lines += ["", "## Compiler rationale", ""]
        lines += [f"- {item}" for item in scorecard.rationale]
    if scorecard.warnings:
        lines += ["", "## Warnings", ""]
        lines += [f"- {item}" for item in scorecard.warnings]
    lines.append("")
    return "\n".join(lines)


def render_console(scorecard: Scorecard) -> str:
    lines = [
        "attack surface: "
        f"{scorecard.before['unblocked_tools']}/{scorecard.before['total_tools']} tools unblocked"
        f" -> {scorecard.after['unblocked_tools']}/{scorecard.after['total_tools']} "
        f"({scorecard.after['blocked_tools']} blocked)",
        f"replay: compat {scorecard.replay['compat_pass_rate'] * 100:.0f}%"
        f" | red-team blocks {scorecard.replay['probe_block_rate'] * 100:.0f}%",
    ]
    failing = [row for row in scorecard.replay["rows"] if not row["passed"]]
    if failing:
        lines.append("FAILURES:")
        lines += [f"  - {row['tool']}: {row['decision']}/{row['reason_code']}" for row in failing]
    return "\n".join(lines)


def render_json(scorecard: Scorecard) -> str:
    return json.dumps(
        {
            "before": scorecard.before,
            "after": scorecard.after,
            "replay": scorecard.replay,
            "rules": scorecard.rules,
            "rationale": scorecard.rationale,
            "warnings": scorecard.warnings,
        },
        indent=2,
        sort_keys=True,
    )
