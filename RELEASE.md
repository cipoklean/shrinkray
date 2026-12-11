# RELEASE

## v0.3.0 — 2026-12-11

Local web workbench release for Cortensor Hackathon #5.

- Added `shrinkray ui` at `http://127.0.0.1:8765`: local browser workbench for the verified scorecard, tool inventory, bound unified diff, invocation evidence, analyzer output, and live runner controls
- UI approve/deny actions call the same trusted `PublishGate` binding as the CLI apply path; compile, verify, reset, and session selection stay deterministic Python
- Added offline fixture fallback so `shrinkray ui` can inspect `tests/fixtures/live_run/` without `demo/` or an API key
- Browser workbench verified with `GATE: PASS`; 63 offline tests; live measured scorecard remains 7/7 unblocked before -> 4/7 after

## v0.2.0 — 2026-12-11

Correctness and evidence release for Cortensor Hackathon #5.

- Fixed policy.db session filtering for OpenMinion's rewritten `<sid>::conv:<sid>:<hex>` session ids
- Reworked evidence correlation around logical invocation ids, approval-pair deduplication, FIFO argument matching, and dual as-passed/defaults-stripped invocation hashes
- Fixed replay risk registration to use the runtime-shaped `name` + `name.default` keys and SDK-derived risk specs
- Replaced aggregate replay with per-invocation compatibility rows and exact historical verdict matching
- Replaced compiler-inferred scorecards with actual base/candidate verdicts computed by real `PolicyCtl`
- Made compilation monotonic: base restrictions are preserved and every inventory tool is compared before/after
- Added trusted `PublishGate` binding: resolved paths, candidate SHA-256, full diff, logged decisions, one-use approvals
- Added recorder approval least-privilege policy and dangerous-fixture environment guard
- Added `shrinkray analyze` with grounded structured-output evidence and stronger prose hallucination detection
- Removed API-key material from demo config generation; OpenMinion resolves `NEAR_API_KEY` natively via `api_key_env`
- 60 offline tests; live model-backed demo, hardened re-run, deny apply, and approve apply verified on openminion==0.1.26

## v0.1.0 — 2026-12-11

Initial release for Cortensor Hackathon #5.

- Recorder/Analyzer/Publisher OpenMinion agent pipelines
- Deterministic least-privilege compiler (exact-tool rules + budget tightening)
- Real-`PolicyCtl` replay verification (compatibility + red-team passes)
- Approval-gated atomic config writes with backup and OpenMinion-parser validation
- Attack-surface scorecard (console/Markdown/JSON)
