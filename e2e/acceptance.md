# Private alpha acceptance · 2026-12-20

**Release blocked.** Installed Python and TypeScript clients, local gateway and workers, real stores and Terraform CLI, synthetic tenants and scripted inference. One of the five journeys passed end to end on this fixture. This is not a managed/BYOC certification, a model-quality evaluation or a migration pilot.

| Journey | Verified | Remaining |
| --- | --- | --- |
| 1 · Provision | `failure_factory.py`: fresh skill, custom rig, agent pin, repository environment and manual loop from the checked-in definition. Same deployment pin on a second client plan; a changed skill was detected. First result and model input verified. | The tenant was preconfigured. Buildless readiness ran no repository check. No real machine enrollment or runner-bound job. |
| 2 · Adopt | **Passed locally.** Library form → fresh browser read → CLI export and MCP/HTTP/Python comparison → Terraform import, empty plan → TypeScript edit → saved plan rejected with 412 → winning ETag → drift, reconcile, empty plan, destroy. A Git-owned edit returned 409 and changed nothing. | Repeat on release packages and deployment targets. |
| 3 · Deliver | One signed historical PR-shaped webhook, three independent trials (MCP/Python/TS), equal event digest, trigger succeeded, agent skipped, zero recorded cost, positive and negative evaluation. Separate `journeys.py factory` proves pinned rollout, stale refusal, denial, old-run pin and rollback. | A real repository PR to production promotion with approval, audit and quality/cost comparison is not demonstrated. An agent skipped by a trial gives no quality result. |
| 4 · Embed | `failure_factory.py`: Python commits an exact-linked failure, reads it back and dispatches. TypeScript redelivers without the receipt and recovers one record and run, checks bounded PostgreSQL evidence and agrees with direct HTTP. `surfaces.py`: timeout leaves the approval pending, wrong actor refused, denial and explicit cancellation observed separately. | Runs use a signed-in person. No unattended execution grant or signed outbound callback recovery; polling and replay are not callback delivery. |
| 5 · Extend | `journeys.py integrations`: signature tampering, invalid step and revoked grant refused. Microsoft Learn MCP ran with the pinned grant and duplicate delivery converged. The failure handler separately tests client-driven commit → readback → invocation. | No developer-owned endpoint tested. The alpha accepts one operator-approved compatible tool. No native committed-model subscription, end-to-end typed source mapping, scoped correlator or release/flags/live telemetry demonstration. |

## Interface evidence

- 90/97 successful HTTP operations **per installed SDK**, accumulated across the fixture runs; 97/97 rejected an invalid bearer. That denial count does not prove all role boundaries. Cloud discovery returned no accounts.
- 32/32 public MCP names actually invoked. [24 partial overlaps and eight distinct operations](../capabilities.json), including personal skill save versus organization writes. Every successful full `surfaces.py` run asserts the live inventory, writes synthetic IDs and fails on duplicate cross-transport starts. It compares role refusals for cancellation and approval, memory isolation and skill ownership. Use `check_contract.py --release --mcp-names <inventory.json>` with the receipt's `inventory` array. The release guard remains intentionally red.
- The Library proof uses Chromium. Other UI checks compare **the gateway responses used by the UI**, including members, ingestion, rig readiness, environment state, suggestions, packages, Git pins, database scope, notifications, watches, agent and loop revisions, cost counters, approval, session and run state. They are not rendered-page tests. The broader route inventory includes internal and legacy endpoints; it is not the denominator of a customer-workflow scorecard.
- Cross-interface retry scope: the same signed-in person in an enrolled organization, same operation/input, explicit portable `request_id`, no overriding header. Manual starts share the pinned run; session start/send/stop share the corresponding inbox item. Separate MCP keys, delegated credentials and richer tool inputs remain separate. The UI click has its own identity.

## What requires access

1. A disposable enrollment-enabled box with the runner bundle and reachable Temporal/conductor endpoints. Six positive operations remain: register, get, select, rename, reissue enrollment and remove. Also verify actual enrollment and execution on a tagged machine.
2. A build-capable template provider in that test environment, plus an accessible repository with passing and failing checks. This affects the meaning of environment readiness, not the HTTP operation count.
3. An authorized AWS test connection and readable log group (account ID, region and group name) for `lookupCloudLogs`. Use `BONEZ_TEST_LOG_SOURCE` with `account_id`, `region`, `log_group` and set `BONEZ_TEST_CLOUD=1`. Keep provider credentials in the workspace.

The software gaps in the table cannot be cleared by adding credentials. See [rerun instructions](README.md).
