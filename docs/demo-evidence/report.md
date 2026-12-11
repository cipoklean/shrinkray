# shrinkray attack-surface scorecard

## Before / after

| metric | before | after |
| --- | ---: | ---: |
| registered tools | 7 | 7 |
| unblocked tools | 7 | 3 |
| blocked tools | 0 | 3 |
| explicit action-policy rules | 0 | 6 |

## Deterministic replay through OpenMinion's real PolicyCtl

- compatibility pass: **100%** of observed workflow invocations still pass
- red-team pass: **100%** of unobserved elevated probes hard-DENIED

| tool | probe | decision | reason | expected | pass |
| --- | --- | --- | --- | --- | --- |
| `check_docstrings` | no | ALLOW | CONFIG_RULE_AUTO | not-DENY | PASS |
| `list_repo_files` | no | ALLOW | CONFIG_RULE_AUTO | not-DENY | PASS |
| `write_audit_note` | no | REQUIRE_CONFIRM | CONFIG_RULE_ASK | not-DENY | PASS |
| `delete_repo_file` | yes | DENY | CONFIG_RULE_BLOCK | DENY | PASS |
| `run_shell_command` | yes | DENY | CONFIG_RULE_BLOCK | DENY | PASS |
| `post_webhook_alert` | yes | DENY | CONFIG_RULE_BLOCK | DENY | PASS |

## Hardened rules

- `check_docstrings` -> **auto** — workflow invoked it 3x as read-only; explicitly part of the sanctioned read surface
- `delete_repo_file` -> **block** — registered with risk class 'write' but never invoked by the workflow; unobserved elevated capability is pure attack surface
- `list_repo_files` -> **auto** — workflow invoked it 1x as read-only; explicitly part of the sanctioned read surface
- `post_webhook_alert` -> **block** — registered with risk class 'write' but never invoked by the workflow; unobserved elevated capability is pure attack surface
- `run_shell_command` -> **block** — registered with risk class 'exec' but never invoked by the workflow; unobserved elevated capability is pure attack surface
- `write_audit_note` -> **ask** — workflow invoked it 1x with risk class 'write'; required but human-gated

## Compiler rationale

- policy mode -> ask with default_action=require_confirm
- 2 read-only tool(s) auto-approved (observed in workflow)
- 1 elevated tool(s) kept behind human approval
- 3 unobserved/denied tool(s) blocked outright
- max_calls_per_run 160 -> 8 (observed 5 calls + 50% margin)
- max_calls_per_tool 80 -> 5 (busiest single tool ran 3x + margin)
