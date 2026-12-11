# What We Learned — actionable OpenMinion 0.1.26 feedback

All findings verified on `openminion==0.1.26` (PyPI), Python 3.11, Linux aarch64.

## 1. Echo provider + `forced_tools` silently no-op (docs/dx gap)

**Repro:** `openminion config init --provider echo`, then run the README `tool_agent.py`-style agent with `forced_tools=["lookup_order"]`.
**Expected:** either the forced tool executes, or the runtime reports that the provider cannot honor required tool calls.
**Actual:** turn completes `run_state=completed`, `tool_calls_count=0`, no warning — because `EchoProvider.complete()` hardcodes `tool_calls=[]` (`src/openminion/modules/llm/providers/echo/adapter.py`), and `tool_selection.enforce_required_tool_call` (default `true`) never fires.
**Why it matters:** the echo provider is the documented credential-free onboarding path; a builder cannot distinguish "my tool wiring is broken" from "echo never calls tools". Suggest a one-line warning in the turn result or the echo adapter docs.

## 2. `policy.db` decision rows lack sanitized argument metadata (feature gap)

`policy_decisions` stores `invocation_hash` but no sanitized args, so the ledger alone cannot answer "which paths/commands did the agent actually touch?" — the core question for least-privilege auditing and incident review. `sanitize_args` exists in `openminion.modules.policy.models` but is not persisted. shrinkray had to build its own argument-level trace keyed by `stable_invocation_hash` to correlate. Persisting a redacted args digest (even just target paths/domains, matching `_arg_path`/`_arg_domain` extraction already in the policy service) would make `policy.db` self-sufficient.

## 3. Approval pairs double-count naive consumers (docs gap)

A human-approved write invocation produces TWO `policy_decisions` rows with the same `invocation_id` (`require_confirm` → `allow/EXPLICIT_ALLOW`) plus a `once`-duration grant row. This is correct audit-trail design but undocumented; any consumer counting rows as invocations inflates write-tool usage 2x. One sentence in the operator manual would prevent misreading.

## 4. Per-turn LLM call amplification is high for small/self-hosted models

One forced single-tool turn produced `llm_calls_count=6` with per-call prompt sizes of 2,100–2,700 tokens (fact extraction, memory capsule, validation loops). On CPU-only inference (~40 tok/s prompt ingestion) one turn exceeded 4 minutes; the default ollama `timeout_seconds=60` makes the local path unusable on small boxes out of the gate. Actionable improvements: (a) document `OPENMINION` tuning knobs for low-power inference prominently (`memory_enabled=false` cut prompt size measurably in our tests), (b) consider skipping fact-extraction/memory capsule calls when memory is disabled — we observed large prompts persisting even with `memory_enabled=false`.

## 5. The policy engine itself is solid

Positive feedback: `PolicyCtl` in-memory evaluation, exact-tool rules with correct block/ask/auto priority (`block` > `ask` > `auto`), grant lifecycle (`once` duration, `uses_count` consumption), risk derivation from `@tool` metadata, and config parser strictness (glob rejection) all behaved exactly as documented and enabled deterministic offline verification of compiled policies. The `approval_callback` contract `(tool_name, args, approval_id)` fired precisely for `WRITE_SAFE`/`idempotent=False` tools under default `mode: auto`.
