# STATUS

**Version:** v0.1.0 · **Status:** working, demo-verified · **License:** MIT

## Done
- 4-stage pipeline: record → compile → verify → apply (plus `demo` all-in-one)
- 51 offline tests passing; deterministic compile/replay verified against real `PolicyCtl`
- Live end-to-end run with a real model provider (hosted OpenAI-compatible): workflow recorded, candidate compiled, attack surface 7/7 → 3/7 unblocked, 100% compat replay, 100% red-team blocks, approval-gated apply with deny + approve paths verified, hardened re-run passes

## Known limitations
- `compile`/`verify` consume `policy.db` decision rows; argument-level detail requires shrinkray's own trace (SDK stores only invocation hashes — see WHAT_WE_LEARNED.md #2)
- Inventory for non-demo toolsets comes from `--inventory` JSON; auto-derivation from live tool objects is demo-scoped
- Budget caps (`max_calls_per_run/tool`) are validated through the config parser but enforced by OpenMinion's runtime, not by replay

## Roadmap
- Policy-Drift Watchdog (cron re-verification)
- Expansion Ray (detect denied-but-needed capabilities)
- Shareable hardened-policy recipes
