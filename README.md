# shrinkray

**Least-privilege action-policy compiler for OpenMinion agents** — Cortensor Hackathon #5 submission (OpenMinion `0.1.26` Python SDK).

> Dev agents are almost always over-provisioned: every tool they might ever need is registered and unblocked. shrinkray watches one real workflow run, compiles the tightest `agents.json` action policy that still lets the workflow pass, **proves it by replaying every invocation through OpenMinion's own policy engine**, and applies it behind the human approval gate it enforces.

- Track/goal: builder tooling for OpenMinion 0.1 SDK users
- Key capabilities: policy compilation, deterministic replay verification, approval-gated config writes
- Docs: [BUILDING_BLOCKS_TESTED.md](BUILDING_BLOCKS_TESTED.md) · [WHAT_WE_LEARNED.md](WHAT_WE_LEARNED.md)

## Why This Matters

OpenMinion agents act on real machines: file writes, shell commands, network egress. The SDK ships a real action-policy layer (`action_policy.rules`, `security.tool_policy` budgets, approval callbacks, a durable SQLite decision ledger in `policy.db`) — but nothing in the ecosystem tells a builder *which* rules their agent actually needs. Builders either run wide open (`mode: bypass` / empty rules) or hand-write exact-tool rules with no evidence. shrinkray closes that gap with evidence: the least-privilege policy is derived from what the workflow provably did, verified by replay, and applied only after a human approves the diff.

## How It Works

```
 [1. RECORD]                     [2. COMPILE]
 Dev Agent (broad policy)        Deterministic compiler (pure Python)
   7 tools registered             reads demo/data/policy/policy.db
   4 tools actually used          + trace.jsonl + inventory
   writes policy.db +             -> exact least-privilege rules + budgets
   trace.jsonl                            |
        |                          Analyzer Agent (output_type=
        |                          PolicyAuditSummary, grounded)
        v                                  v
 [3. VERIFY]                     [4. APPLY]
 Real in-memory PolicyCtl        Publisher Agent (WRITE_SAFE tool)
  Pass A: observed calls pass     approval_callback shows unified diff
  Pass B: unobserved dangerous    human: deny -> untouched / approve ->
    probes all DENY               validated hardened agents.json
        |                                  |
        +-----> attack-surface scorecard (md + json) <-----+
```

## Architecture & Capability Mapping

| shrinkray module | OpenMinion building block exercised |
| --- | --- |
| Recorder pipeline (`agents.py`) | declarative `Agent`, `@tool` risk metadata, multi-turn sessions (`session_id`, `resume`), durable `policy.db` |
| Trace capture (`tracing.py`) | `stable_invocation_hash` compatibility with the policy engine |
| Compiler (`compiler.py`) | `action_policy` rule semantics (exact tool names, block/ask/auto), `security.tool_policy` budgets |
| Replay verification (`replay.py`) | real `PolicyCtl.with_sqlite`, `policy_config_from_action_policy`, `InvocationSummary`/`ContextSummary` — zero reimplemented policy logic |
| Analyzer agent (`agents.py`) | `output_type` Pydantic validation, `forced_tools`, grounding + repair turn in same session |
| Publisher agent (`agents.py`) | `approval_callback` contract, WRITE_SAFE tool gating |
| Config validation (`config_io.py`) | `OpenMinionConfig.from_dict` — OpenMinion's own parser as the validator |

## Try It in 5 Minutes

```bash
python3.11 -m venv .venv && .venv/bin/pip install -e .
# configure any real model provider (OpenAI-compatible shown)
python scripts/setup_demo_config.py demo   # needs NEAR_API_KEY or ~/.near_api_key

export SHRINKRAY_SAMPLE_ROOT=$PWD/fixtures/sample_repo
shrinkray record  --config demo/agents.json   # live model-backed workflow
shrinkray compile --config demo/agents.json   # least-privilege candidate
shrinkray verify  --config demo/agents.json --candidate demo/candidate.json
shrinkray apply   --config demo/agents.json --candidate demo/candidate.json
# or all four stages: shrinkray demo --config demo/agents.json
```

`compile`/`verify` also work on **any** OpenMinion builder's existing `policy.db` — point `--policy-db` at it.

## Safety, Privacy & Guardrails

1. Compilation and replay are 100% deterministic Python; the model never decides what is safe.
2. The candidate JSON never passes through the model — it travels on disk; the Publisher tool receives only paths.
3. Nothing is written without OpenMinion's real `approval_callback` firing and a human (or explicit `--yes`/`--deny-demo` flag) deciding.
4. Every config write is validated by OpenMinion's own parser *before* touching disk, is atomic, and keeps a timestamped backup.
5. Sample dangerous tools are workspace-confined fixtures; `post_webhook_alert` is never invoked by the workflow — it exists to be red-team-probed.
6. The deny path is part of the demo: a denied apply leaves `agents.json` byte-identical.

## Engineering Highlights (Verified)

- 51 offline tests pass (`pytest`), including end-to-end compile→verify with a synthetic `policy.db` matching OpenMinion 0.1.26's real schema.
- Live verified on a 2-vCPU VM with a real hosted model: recorder completed a 3-turn, 5-tool-call docstring audit; `policy.db` captured `require_confirm` → `EXPLICIT_ALLOW` grant pairs exactly as designed.
- Real run attack surface: **7/7 tools unblocked → 3/7** (3 hard-blocked), with **100%** compatibility replay and **100%** red-team probe blocks — see `demo/report.md`.
- Replay uses zero mocks: the in-memory `PolicyCtl` is OpenMinion's own enforcement engine loaded through its own config parser.

## Repository Structure

```
shrinkray/
├── src/shrinkray/
│   ├── cli.py            # record | compile | verify | apply | demo
│   ├── agents.py         # Recorder / Analyzer / Publisher OpenMinion agents
│   ├── compiler.py       # deterministic least-privilege synthesis
│   ├── replay.py         # real PolicyCtl compatibility + red-team passes
│   ├── trace.py          # policy.db reading + aggregation (invocation-deduped)
│   ├── tracing.py        # argument-level JSONL trace keyed by invocation hash
│   ├── config_io.py      # diff / validate / atomic write with backup
│   ├── grounding.py      # hallucinated-tool-citation detection + repair
│   ├── report.py         # attack-surface scorecard (console/md/json)
│   └── sample_tools.py   # 7-tool over-provisioned workspace fixture
├── fixtures/sample_repo/ # tiny python repo audited by the workflow
├── tests/                # 51 offline tests, zero model required
├── scripts/setup_demo_config.py
└── demo/                 # generated run artifacts (gitignored)
```

## Local Development & Verification

```bash
pip install -e ".[dev]"
pytest                  # 51 tests, fully offline
shrinkray --help
```

## Disclaimer

Built for Cortensor Hackathon #5. OpenMinion is alpha software; shrinkray pins `openminion==0.1.26` and validates everything through its public config/parser surface. Not affiliated with OpenMinion or Cortensor.
