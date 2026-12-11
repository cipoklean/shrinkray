# What We Learned — actionable OpenMinion 0.1.26 feedback

All findings verified on `openminion==0.1.26` (PyPI), Python 3.11, Linux aarch64.

## 1. `policy.db` rewrites `session_id`, breaking exact session filtering

OpenMinion does not store the caller's session id verbatim in `policy_decisions`. It rewrites it to `<session_id>::conv:<session_id>:<hex>` (for example, `shrinkray-rec-38b80713::conv:shrinkray-rec-38b80713:17bf…`). An exact `session_id = ?` query therefore returns zero rows for the session the caller supplied. Consumers need either the raw conversation id or a carefully escaped prefix match. This is correct internal normalization, but it should be documented because `session_id` is the obvious filter for evidence collection.

## 2. `PolicyCtl._resolve_risk` only consults canonical invocation keys

The policy engine looks up only `tool.method`, `tool.*`, `*.method`, and `*.*` in its risk registry. Registering a bare tool name such as `post_webhook_alert` silently has no effect for a default-method invocation; the engine falls back to name heuristics. In the original shrinkray demo that made the dangerous webhook fixture score as read/allow (`READ_ONLY_ALLOW`) instead of destructive/require-confirm. The runtime's own `derive_tool_risk_registry` avoids this by registering both `name` and `name.default`. Builder documentation should make the canonical-key requirement prominent.

## 3. Invocation hashes depend on arguments exactly as passed

`stable_invocation_hash` hashes the argument object exactly as the model/runtime passed it. `list_repo_files` invoked with `{}` and with `{"root": ""}` produce different hashes, even when `root=""` is merely the Python function default. A tracer that normalizes with `bind.apply_defaults()` cannot correlate both forms. shrinkray now records two hashes per trace row: as-passed and defaults-stripped. A canonical SDK-side correlation id or persisted sanitized argument digest would remove this ambiguity.

## 4. `policy.db` decision rows lack sanitized argument metadata (feature gap)

`policy_decisions` stores `invocation_hash` but no sanitized args, so the ledger alone cannot answer "which paths/commands did the agent actually touch?" — the core question for least-privilege auditing and incident review. `sanitize_args` exists in `openminion.modules.policy.models` but is not persisted. Persisting a redacted args digest (even just target paths/domains, matching `_arg_path`/`_arg_domain` extraction already in the policy service) would make `policy.db` self-sufficient.

## 5. Approval pairs double-count naive consumers (docs gap)

A human-approved write invocation produces TWO `policy_decisions` rows with the same `invocation_id` (`require_confirm` → `allow`/`EXPLICIT_ALLOW`) plus a `once`-duration grant row. This is correct audit-trail design but undocumented; any consumer counting rows as invocations inflates write-tool usage 2x. One sentence in the operator manual would prevent misreading.

## 6. Echo provider + `forced_tools` silently no-op (docs/dx gap)

**Repro:** `openminion config init --provider echo`, then run the README `tool_agent.py`-style agent with `forced_tools=["lookup_order"]`.
**Expected:** either the forced tool executes, or the runtime reports that the provider cannot honor required tool calls.
**Actual:** turn completes `run_state=completed`, `tool_calls_count=0`, no warning — because `EchoProvider.complete()` hardcodes `tool_calls=[]`, and `tool_selection.enforce_required_tool_call` (default `true`) never fires.
**Why it matters:** the echo provider is the documented credential-free onboarding path; a builder cannot distinguish "my tool wiring is broken" from "echo never calls tools". Suggest a one-line warning in the turn result or the echo adapter docs.

## 7. Small hosted models are unreliable at schema-only structured output

OpenMinion's `output_type` validation is strict and useful, but it does not itself make a small model emit valid JSON. The hosted demo model sometimes wrapped or malformed an otherwise plausible `PolicyAuditSummary` reply. Explicitly printing the required keys in the prompt plus one schema-repair turn eventually produced a grounded analyzer result, but malformed output still occurred in the final end-to-end run (visible in `demo.log`); a retry succeeded and is preserved in `analysis.json`. Providers with native structured-output enforcement would make this path much more reliable.

## 8. Per-turn LLM call amplification is high for small/self-hosted models

One forced single-tool turn produced `llm_calls_count=6` with per-call prompt sizes of 2,100–2,700 tokens (fact extraction, memory capsule, validation loops). On CPU-only inference (~40 tok/s prompt ingestion) one turn exceeded 4 minutes; the default ollama `timeout_seconds=60` makes the local path unusable on small boxes out of the gate. Actionable improvements: (a) document tuning knobs for low-power inference prominently (`memory_enabled=false` cut prompt size measurably in our tests), (b) consider skipping fact-extraction/memory capsule calls when memory is disabled — we observed large prompts persisting even with `memory_enabled=false`.

## 9. The policy engine itself is solid

Positive feedback: `PolicyCtl` in-memory evaluation, exact-tool rules with correct block/ask/auto priority (`block` > `ask` > `auto`), grant lifecycle (`once` duration, `uses_count` consumption), risk derivation from `@tool` metadata, and config parser strictness (glob rejection) all behaved exactly as documented and enabled deterministic offline verification of compiled policies. The `approval_callback` contract `(tool_name, args, approval_id)` fired precisely for `WRITE_SAFE`/`idempotent=False` tools.
