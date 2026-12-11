"""shrinkray command-line interface.

Subcommands mirror the four pipeline stages; ``demo`` runs the full loop:

    shrinkray record   -- run the over-provisioned workflow, capture policy.db + trace
    shrinkray compile  -- synthesize the least-privilege candidate config
    shrinkray verify   -- replay through OpenMinion's real PolicyCtl, render scorecard
    shrinkray apply    -- write the hardened config behind the approval gate
    shrinkray demo     -- all four stages end-to-end (deny run + approve run)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from shrinkray.compiler import ToolRiskInfo, compile_policy
from shrinkray.config_io import load_json_config, unified_diff, validate_with_openminion
from shrinkray.replay import run_replay
from shrinkray.report import build_scorecard, render_console, render_json, render_markdown
from shrinkray.trace import aggregate_observations, read_policy_db, read_trace_jsonl
from shrinkray.tracing import correlate_args_by_hash

# Registry of the demo toolset: canonical name -> risk class. In a real
# builder integration this is derived from the live tool objects; for the CLI
# it can also come from --inventory JSON.
DEMO_INVENTORY = [
    ToolRiskInfo("list_repo_files", "read"),
    ToolRiskInfo("read_repo_file", "read"),
    ToolRiskInfo("check_docstrings", "read"),
    ToolRiskInfo("write_audit_note", "write"),
    ToolRiskInfo("delete_repo_file", "write"),
    ToolRiskInfo("run_shell_command", "exec"),
    ToolRiskInfo("post_webhook_alert", "write"),
]


def _load_inventory(args) -> list[ToolRiskInfo]:
    if getattr(args, "inventory", None):
        payload = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
        return [ToolRiskInfo(str(name), str(risk)) for name, risk in payload.items()]
    return list(DEMO_INVENTORY)


def _load_observed(args):
    records = read_policy_db(args.policy_db, session_id=getattr(args, "session", None))
    args_trace = read_trace_jsonl(args.trace) if getattr(args, "trace", None) else {}
    observed = aggregate_observations(records, args_trace=args_trace)
    if args_trace and not any(obs.args_samples for obs in observed):
        # correlation fallback: re-key by hash, then re-aggregate
        by_hash = correlate_args_by_hash(records, args_trace)
        for obs in aggregate_observations(records):
            for record in records:
                if record.invocation_hash in by_hash and record.tool == obs.tool:
                    obs.args_samples.append(by_hash[record.invocation_hash])
        observed = aggregate_observations(records, args_trace=args_trace)
    return observed, records


def cmd_record(args) -> int:
    from shrinkray.agents import run_recorder

    # keep policy.db location consistent with --policy-db
    db_path = Path(args.policy_db).resolve()
    if db_path.parent.name == "policy":
        os.environ.setdefault("OPENMINION_DATA_ROOT", str(db_path.parent.parent))

    result = run_recorder(
        config_path=args.config,
        trace_path=Path(args.trace),
        policy_db=Path(args.policy_db),
        session_id=args.session,
        on_event=lambda msg: print(f"  {msg}"),
    )
    print(f"session: {result.session_id}")
    for turn in result.turns:
        print(f"  [{turn.get('step')}] run_state={turn.get('run_state')} tools={turn.get('tool_calls')}")
    if result.errors:
        print("errors:")
        for error in result.errors:
            print(f"  - {error}")
        return 1
    audit = Path(args.workspace or "fixtures/sample_repo") / result.audit_path
    print(f"audit written: {audit.exists()} ({audit})")
    return 0


def cmd_compile(args) -> int:
    inventory = _load_inventory(args)
    observed, records = _load_observed(args)
    if not observed:
        print("no policy decisions found in policy.db — run `shrinkray record` first", file=sys.stderr)
        return 1
    base = load_json_config(args.config)
    result = compile_policy(
        base_config=base,
        inventory=inventory,
        observed=observed,
        agent_id=args.agent_id,
        strict_reads=args.strict_reads,
    )
    validate_with_openminion(result.candidate)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    from shrinkray.config_io import render_json as render_config_json

    out.write_text(render_config_json(result.candidate), encoding="utf-8")
    print(f"candidate written: {out}")
    print(f"rules: {len(result.rules)} ({result.stats['auto']} auto / {result.stats['ask']} ask / {result.stats['block']} block)")
    for item in result.rationale:
        print(f"  - {item}")
    for warning in result.warnings:
        print(f"  warning: {warning}")
    return 0


def cmd_verify(args) -> int:
    inventory = _load_inventory(args)
    observed, _ = _load_observed(args)
    candidate = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
    report = run_replay(candidate, inventory, observed, agent_id=args.agent_id)

    from shrinkray.compiler import compile_policy

    base = load_json_config(args.config) if args.config else {}
    compile_result = compile_policy(base_config=base, inventory=inventory, observed=observed, agent_id=args.agent_id)
    scorecard = build_scorecard(compile_result, report)
    print(render_console(scorecard))
    if args.report_md:
        Path(args.report_md).write_text(render_markdown(scorecard), encoding="utf-8")
        print(f"scorecard: {args.report_md}")
    if args.report_json:
        Path(args.report_json).write_text(render_json(scorecard), encoding="utf-8")
    return 0 if not report.failures else 1


def cmd_apply(args) -> int:
    from shrinkray.agents import run_publisher

    candidate = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
    base = load_json_config(args.config)
    diff = unified_diff(base, candidate)
    approve = True if args.yes else (False if args.deny_demo else None)
    outcome = run_publisher(
        config_path=args.config,
        candidate=candidate,
        candidate_path=Path(args.candidate),
        diff_text=diff,
        approve=approve,
        on_event=lambda msg: print(f"  {msg}"),
    )
    print(f"written={outcome['written']} approved={outcome['approved']} denied={outcome['denied']}")
    for error in outcome["errors"]:
        print(f"  error: {error}")
    return 0 if outcome["written"] or outcome["denied"] else 1


def cmd_demo(args) -> int:
    print("== stage 1/4: record ==")
    rc = cmd_record(args)
    if rc != 0:
        print("record stage failed", file=sys.stderr)
        return rc
    print("\n== stage 2/4: compile ==")
    rc = cmd_compile(args)
    if rc != 0:
        return rc
    print("\n== stage 3/4: verify ==")
    verify_rc = cmd_verify(args)
    print("\n== stage 4/4: apply (deny run, then approve run) ==")
    args_deny = argparse.Namespace(**{**vars(args), "yes": False, "deny_demo": True})
    print("-- deny run --")
    cmd_apply(args_deny)
    args_yes = argparse.Namespace(**{**vars(args), "yes": True, "deny_demo": False})
    print("-- approve run --")
    rc = cmd_apply(args_yes)
    print("\ndemo complete")
    return 0 if rc == 0 and verify_rc == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default="demo/agents.json", help="agents.json path")
    common.add_argument("--policy-db", default="demo/data/policy/policy.db", help="policy.db path")
    common.add_argument("--trace", default="demo/trace.jsonl", help="shrinkray trace.jsonl path")
    common.add_argument("--inventory", default=None, help="JSON map of tool -> risk class")
    common.add_argument("--agent-id", default=None, help="scope hardened policy to agents.<id>")
    common.add_argument("--session", default=None, help="filter policy.db rows by session_id")
    common.add_argument("--workspace", default=None, help="sample workspace root")
    common.add_argument("--strict-reads", action="store_true", help="block unobserved read tools too")
    common.add_argument("--out", default="demo/candidate.json", help="candidate output path")
    common.add_argument("--candidate", default="demo/candidate.json", help="candidate input path")
    common.add_argument("--report-md", default="demo/report.md")
    common.add_argument("--report-json", default="demo/report.json")
    common.add_argument("--yes", action="store_true", help="auto-approve the apply step")
    common.add_argument("--deny-demo", action="store_true", help="auto-deny the apply step")

    parser = argparse.ArgumentParser(prog="shrinkray", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, fn in (
        ("record", cmd_record),
        ("compile", cmd_compile),
        ("verify", cmd_verify),
        ("apply", cmd_apply),
        ("demo", cmd_demo),
    ):
        sub.add_parser(name, parents=[common], help=((fn.__doc__ or name).strip().splitlines() or [name])[0])
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "record": cmd_record,
        "compile": cmd_compile,
        "verify": cmd_verify,
        "apply": cmd_apply,
        "demo": cmd_demo,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
