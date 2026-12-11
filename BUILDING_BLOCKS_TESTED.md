# Building Blocks Tested — OpenMinion 0.1.26

Environment: Linux aarch64 VM (2 vCPU, 11 GiB), Python 3.11, `openminion==0.1.26` from PyPI.
Model provider: OpenAI-compatible hosted endpoint (`openai` provider adapter, custom `base_url`); the pipeline is provider-neutral (ollama/groq/openrouter/cortensor need only a config change).

| Building block | Used how | Result |
| --- | --- | --- |
| Declarative `Agent` | Recorder (7 tools, 3-turn session), Analyzer, Publisher | works |
| `@tool` decorator with `min_scope`/`idempotent`/`dangerous` | 7 sample tools + analyzer + publisher tools; risk metadata correctly flows into `policy.db` `risk_spec_json` | works |
| Multi-turn durable sessions (`session_id`, `resume=True`) | Recorder's check/write turns continue the same session | works — model used prior turn context correctly |
| Action policy engine (`action_policy` mode/rules) | compiled candidate applied and re-run | works — see notes |
| `PolicyCtl` in-memory evaluation | replay verification of candidate policies | works — `with_sqlite(":memory:")`, `register_risk`, `check` |
| `policy_config_from_action_policy` | candidate → engine config conversion | works |
| `policy.db` durable decision ledger | authoritative input to compilation | works — schema as documented below |
| `stable_invocation_hash` | trace↔decision correlation | works — recomputed inside `check` |
| `approval_callback` | Publisher gate: exact `(tool_name, args, approval_id)` | works — fired under `mode: auto` for WRITE_SAFE non-idempotent tool |
| `output_type` (Pydantic) | Analyzer `PolicyAuditSummary` | works |
| `forced_tools` | Publisher single-tool forcing | works with real provider |
| `OpenMinionConfig.from_dict` | candidate validation before disk writes | works — rejects globs/`tool_category` exactly as parser documents |
| Echo provider (`config init --provider echo`) | credential-free smoke test | **rough edge — see below** |
| Ollama provider | local model path | **rough edge — environment-dependent, see below** |

## Rough edges found (details in WHAT_WE_LEARNED.md)

1. **Echo provider silently never executes tools.** `forced_tools` with the echo provider completes `run_state=completed` with zero tool calls — `EchoProvider.complete()` hardcodes `tool_calls=[]`, and `tool_selection.enforce_required_tool_call: true` does not surface any error. A newcomer following the README's credential-free tour cannot tell whether their tool wiring works.
2. **`policy_decisions` stores only `invocation_hash`, never sanitized arguments.** You cannot reconstruct *what* was invoked from the ledger alone — a gap for audit/least-privilege tooling (shrinkray works around it with its own argument trace keyed by the same hash).
3. **Approved write invocations log as two rows sharing one `invocation_id`** (`require_confirm` then `allow`). Correct as an audit trail, but naive consumers double-count invocations. Not documented.
4. **Turn cost on CPU-only local inference is dominated by ~2,100–2,700-token system prompts per LLM call** (measured via ollama logs) with 5–6 LLM calls per simple turn (`llm_calls_count=6` for one forced tool call). On a 2-vCPU VM (~40 tok/s prompt ingestion) a single turn exceeds 4 minutes and timed out at 240s. Not a bug — but builders on small boxes should know the per-turn amplification factor.
