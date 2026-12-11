# shrinkray

**Least-privilege action-policy compiler for OpenMinion agents** — Cortensor Hackathon #5 submission (OpenMinion `0.1.26` Python SDK).

> Dev agents are usually over-provisioned: every tool they might ever need is registered and unblocked. shrinkray records one real workflow run, compiles the tightest `agents.json` action policy that still lets that workflow pass, proves the result by replaying every invocation through OpenMinion's own policy engine, and applies it only through the approval gate it enforces.

- Track/goal: builder tooling for OpenMinion 0.1 SDK users
- Key capabilities: per-invocation evidence correlation, monotonic policy compilation, deterministic replay verification, grounded analysis, approval-bound config writes
- Docs: [BUILDING_BLOCKS_TESTED.md](BUILDING_BLOCKS_TESTED.md) · [WHAT_WE_LEARNED.md](WHAT_WE_LEARNED.md) · [STATUS.md](STATUS.md) · [RELEASE.md](RELEASE.md)

## Why This Matters

OpenMinion agents act on real machines: file writes, shell commands, and network egress. The SDK ships an action-policy layer (`action_policy.rules`, `security.tool_policy` budgets, approval callbacks, and a durable SQLite decision ledger in `policy.db`), but builders still have to infer which exact-tool rules their agent needs. shrinkray turns a real run into that policy, measures the before/after attack surface with OpenMinion's own `PolicyCtl`, and never lets the model decide what is safe.

## How It Works

```
 [1. RECORD]                      [2. COMPILE]
 Dev Agent (broad policy)         Deterministic compiler (pure Python)
   7 tools registered              reads policy.db by rewritten session prefix
   read/check/write tools used     correlates args FIFO by invocation hash
   writes policy.db + trace.jsonl  preserves/merges base restrictions
        |                          monotonicity-checks every inventory tool
        |                                  |
        v                                  v
 [3. VERIFY]                      [4. ANALYZE]
 Real in-memory PolicyCtl         Analyzer Agent (output_type=
   one row per logical invocation   PolicyAuditSummary)
   historical verdict must match   prose citations checked against
   unobserved elevated probes DENY  inventory + observed tools only
        |                                  |
        v                                  v
 [5. APPLY]                       scorecard + analysis evidence
 Publisher Agent (paths only)
   PublishGate binds exact paths
   + candidate sha256 + full diff
   deny -> byte-identical target
   approve -> validated atomic write
        |
        v
 hardened re-run: reads CONFIG_RULE_AUTO,
 write CONFIG_RULE_ASK -> EXPLICIT_ALLOW
```

## Architecture & Capability Mapping

| shrinkray module | OpenMinion building block exercised |
| --- | --- |
| Recorder pipeline (`agents.py`) | declarative `Agent`, `@tool` risk metadata, multi-turn sessions (`session_id`, `resume`), durable `policy.db` |
| Trace capture (`tracing.py`, `trace.py`) | `stable_invocation_hash` correlation, including both as-passed and defaults-stripped argument hashes |
| Compiler (`compiler.py`) | exact `action_policy` rule semantics, base-rule preservation, risk-severity merging, `security.tool_policy` budget tightening |
| Replay verification (`replay.py`) | real `PolicyCtl.with_sqlite`, `policy_config_from_action_policy`, `derive_tool_risk_spec`-shaped risk registry — zero reimplemented policy logic |
| Scorecard (`report.py`) | before/after verdicts computed with real `PolicyCtl` over the full inventory, not inferred from compiler intent |
| Analyzer agent (`agents.py`) | `output_type` Pydantic validation, grounding checks, one repair turn in the same session |
| Publisher agent (`agents.py`) | `approval_callback` contract plus trusted path/byte binding; the candidate JSON never enters the model context |
| Config validation (`config_io.py`) | `OpenMinionConfig.from_dict` — OpenMinion's own parser as the validator |

## Try It in 5 Minutes

```bash
python3.11 -m venv .venv && .venv/bin/pip install -e .
python scripts/setup_demo_config.py demo   # writes a key-free config

export NEAR_API_KEY=<your NEAR AI Cloud key>
export SHRINKRAY_SAMPLE_ROOT=$PWD/fixtures/sample_repo
shrinkray demo    # record -> compile -> verify -> analyze -> deny apply -> approve apply

# hardened replay against the newly written demo/agents.json
shrinkray record --trace demo/trace-hardened.jsonl
```

Individual stages are also available:

```bash
shrinkray record  --config demo/agents.json
shrinkray compile --config demo/agents.json
shrinkray verify  --config demo/agents.json --candidate demo/candidate.json
shrinkray analyze --config demo/agents.json --candidate demo/candidate.json
shrinkray apply   --config demo/agents.json --candidate demo/candidate.json
```

`compile`/`verify` also work on an existing OpenMinion `policy.db`; pass `--policy-db`, `--session`, and optionally `--inventory` (a JSON map of tool name to risk class).

## Safety, Privacy & Guardrails

1. Compilation, replay, monotonicity checks, grounding checks, and validation are deterministic Python; the model never decides what is safe.
2. The candidate JSON never passes through the model. The Publisher model receives only two paths; trusted `PublishGate` code re-checks the resolved paths and the candidate SHA-256 before using an approval.
3. Nothing is written unless OpenMinion's real `approval_callback` fires and approves. Each approval is consumed once.
4. Every write is validated by OpenMinion's parser, written atomically, and preceded by a timestamped backup.
5. The demo config contains `api_key: ""` plus `api_key_env: "NEAR_API_KEY"`; no API key is written to `agents.json` or example artifacts.
6. The shell and webhook fixtures raise `PermissionError` unless `SHRINKRAY_ALLOW_DANGEROUS_FIXTURES=1`; file deletion remains confined to the sample workspace.
7. The deny path is part of the demo: a denied apply leaves `agents.json` byte-identical.

## Engineering Highlights (Verified)

- **60 tests pass** (`pytest`), including offline end-to-end compile/verify and a regression fixture sanitized from the real live run.
- Live run on this VM with the hosted NEAR/OpenAI-compatible model: 3 recorder turns, **5 logical invocations** (6 ledger rows because the approved write logs a `require_confirm`/`allow` pair), and all 5 invocation arguments correlated (`args_unmatched=0`).
- Real measured scorecard: **7/7 tools unblocked before -> 4/7 after**; ALLOW `3 -> 3`, REQUIRE_CONFIRM `4 -> 1`, DENY `0 -> 3`; **100%** compatibility replay and **100%** red-team probe blocks.
- Hardened re-run enforcement was visible in `policy.db`: reads logged `CONFIG_RULE_AUTO`; the write logged `CONFIG_RULE_ASK` before approval and then `EXPLICIT_ALLOW`.
- Analyzer evidence in `demo/analysis.json` is grounded (`grounded=true`, no missing citations) after one schema-repair turn; the small hosted model otherwise remained flaky at raw JSON emission.
- Replay uses zero mocks: the in-memory `PolicyCtl` is OpenMinion's own enforcement engine loaded through its own config parser.

## Repository Structure

```
shrinkray/
├── src/shrinkray/
│   ├── cli.py            # record | compile | verify | analyze | apply | demo
│   ├── agents.py         # Recorder / Analyzer / Publisher agents + PublishGate
│   ├── compiler.py       # deterministic monotonic least-privilege synthesis
│   ├── replay.py         # real PolicyCtl per-invocation replay + red-team pass
│   ├── trace.py          # rewritten-session policy.db reads + invocation correlation
│   ├── tracing.py        # argument-level JSONL trace with dual hash variants
│   ├── config_io.py      # diff / validate / atomic write with backup
│   ├── grounding.py      # hallucinated-tool-citation detection + repair prompt
│   ├── report.py         # truthful attack-surface scorecard (console/md/json)
│   └── sample_tools.py   # 7-tool over-provisioned workspace fixture
├── fixtures/sample_repo/ # tiny Python repo audited by the workflow
├── tests/                # 60 offline tests, zero model required
├── tests/fixtures/live_run/ # sanitized real-run policy.db/trace/config fixture
├── scripts/setup_demo_config.py
└── demo/                 # generated run artifacts (gitignored)
```

## Local Development & Verification

```bash
pip install -e ".[dev]"
pytest                  # 60 tests, fully offline
shrinkray --help
python scripts/setup_demo_config.py demo
```

## Disclaimer

Built for Cortensor Hackathon #5. OpenMinion is alpha software; shrinkray pins `openminion==0.1.26` and validates everything through its public config/parser surface. Not affiliated with OpenMinion or Cortensor.
