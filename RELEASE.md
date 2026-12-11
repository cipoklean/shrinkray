# RELEASE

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
