# Private alpha acceptance · 2026-12-20

**14/14 domain workflows passed locally. Release blocked.** Python and TypeScript each exercised 96/97 operations successfully and rejected invalid credentials on 97/97. Public MCP: 32/32 names invoked. Release journeys: 1/5 complete locally. External migration pilot: none run; workflow denominator not yet established. These are separate measures.

## Baseline receipts · `0.1.0-alpha.3`

The December 20 run used a disposable Studio gateway, MySQL, graph, Temporal, workers, Linux computers, standard signed webhooks, PostgreSQL and scripted inference. The test ID in each row names an executable case in the [rerun guide](README.md). The workspace alpha owner is `@shay` (rollout registry, 1SI-3061); domain ticket numbers below identify the work, not individual assignments. The [HTTP contract](../openapi.json) documents the operations and the [capability ledger](../capabilities.json) records interface differences. Counts are distinct successful operations **per SDK**, not the number of assertions.

| Domain / ticket | Mode · successful | Test ID | Observed result and negative control |
| --- | --- | --- | --- |
| A · 4844 | Manage, run · 13/13 | `journeys.py factory`, `failure_factory.py` | Validated, trialed, published and bound a pinned agent. Live revision 1 survived republish, stale draft and changed request rejected, rollback published revision 3, retired. Exported an agent and loop into new names without activating the copy. Second plan clean; changed Git input showed a diff. |
| B · 4845 | Manage · 8/8 | `journeys.py library`, `adopt.py` | Bound indexed Git skill, command, rule and built-in plugin digest with tool ceiling. Denied empty ceiling, reread effective pin, no-op apply, unbound. Git-owned edit returned 409. |
| C · 4846 | Manage, run · 13/13 | `runner.py`, `check_worker.py` | Enrolled `cmp_8dc5df28` and `cmp_b832dc1f`; reused token, member actions and stale hash refused. Same unittest suite failed on `149fb3235fc610cd147b35aa9a97904dc49ff4b3` (1) and passed on `36f623433f1dc97ece9bfc332176b1afca5495cb` (0). Removed recipes and revoked both computers. Opt-in companion, not a template build. |
| D · 4847 | Manage, run · 6/6 | `journeys.py rigs`, `failure_factory.py` | Validated and bound a timed rig; unchanged ETag, effective timeout, referenced delete 409, reset, delete. Separate custom rig executed; trace cost inspected. |
| E · 4848 | Extend, run · 4/4 | `journeys.py integrations` | Git HEAD MCP read → title/URL mapping → `3893791921a0ee5e01196622d02f62d1` and `aa1d292f5ded9fda50753e101e6f5025` (run suffixes). Each signed delivery produced one provider read and one UI-listed run after replay. Tampering, wrong actor, tenant, step, tool and revoked grant refused. |
| F · 4836 | Extend · 10/10 | `journeys.py model`, `surfaces.py memories` | Schema, provenance, recall, close, preview, keyed create, unchanged replay, versioned alias and exact link, update, stale 409, delete and 404. Private memory isolation verified. |
| G · 4841 | Run · 9/9 | `journeys.py sessions`, `surfaces.py sessions loops` | Start, follow-up, stop and cross-transport retries; wait timed out while approval remained pending. Wrong actor refused, rejection `apr_984cdd4ba557cdab5355f783`, separate cancellation `flow-run/5f77a3e167eab0557790794b74e8e066`. |
| H · 4837 | Manage · 6/6 | `journeys.py factory` + `BONEZ_TEST_REVOKE=1` | Vault ID only, other tenant 404, per-use read consumed. Reapproved then revoked while `flow-run/0570d6b8f3559f3769da316112ab9df9` was pending. Next read 401. Audit matched the service actor, grant, denial and no secret. The person owned the loop. |
| I · 4849 | Read, run · 3/3 | `journeys.py factory`, `surfaces.py history` | Step state, duration and cost; refused evaluation of a live run. Release/hotfix trial gate exited 0 then 1 for a missing step. Three trials on `evl_001a294b5eb39f042597847d63b85` left live routing unchanged. |
| J · 4850 | Read, manage · 7/7 | `journeys.py workspace` | Read seats, repos and onboarding, denied member export, surfaced vendor consent, removed optional SCM selection, rebound vault placeholder and previewed zero missing bindings. Imported into a second empty Library, repeated without writes, cleaned up. |
| K · 4851 | Read, manage · 4/4 | `journeys.py operations` | Owner-created task invisible to peer, private suggestion 404. Reviewed findings and recommendation run/agent handles; accepted fresh revisions and checked UI status. |
| L · 4852 | Read · 4/5 | `journeys.py evidence`, `failure_factory.py` | Discovered cloud and PostgreSQL scope, checked `shop.orders` presence, refused cross-tenant read. Linked only the resource ID to the failure. No AWS log source. |
| M · 4853 | Read, manage · 8/8 | `journeys.py personal` | Timers, preferences, capabilities; created, paused and deleted a watch. Peer read, change and delete each returned 404. |
| N · 4854 | Read · 1/1 | `journeys.py usage` | Plan, usage and limits matched UI counters. Member refused; expired trial returned `payment_required` with status 402 and human billing action. |

### Revisions and isolation

- Gateway `907004324bf164fc1cbf9eda989580becb923aa8`, API examples `707cf3008baf8cada00c57bb7cf85a5f7790ac3f`. OpenAPI SHA-256 `31631f9fa5316910df3bd190d64a652e9b5daef7c7ed0e385a7b48ab325c20c6`.
- `bonez-workspace 0.1.0a1` at `a4a647b325ddcb3f6f9da368aebec65de0cab554`, wheel SHA-256 `cfba11528c747469b136d460bca1ea77a8f01ec7749812c674e0cacccc8989bf`. `@bonez-io/sdk 0.1.0-alpha.1` at `e2943b2e25edd9534f993e7be7f09e34bd556811`, tarball SHA-256 `ad036aa5ab26e585ae61a4a416e6d3ec4dbfda16c04d1b086c9709728e912b0d`.
- Browser skill `skl_7ef0c750c0ae`, CLI `f95279d0fcb2`, provider `499a46f8a46c` (subsequent `3375a37c1c08` updates only contract and README). Both Terraform resources have import, no-op, drift, reconcile and destroy evidence. Go `7f2769e1d80b` covers its own subset.
- Fresh read-only Node 22 container with Python 3.12, an API Git archive and offline-installed SDK artifacts only: `incident-7fb06ea09155`, imported copy `incident-7fb06ea09155-import`, record `m:cad7f2d2f913340d`, successful `flow-run/f43591fc1607eff404f95f4e7826e07c`. No backend checkout mounted. This is a package-isolation test. An independent fresh coding-agent handoff and human PR approval are not recorded here.

## Five release journeys

| Journey | Verified | Remaining |
| --- | --- | --- |
| 1 · Provision | `failure_factory.py`: fresh skill, custom rig, agent pin, repository environment and manual loop from the checked-in definition. Same deployment pin on a second client plan; a changed skill was detected. First result and model input verified. `runner.py` independently ran the pinned repository checks. | The tenant was preconfigured. The factory did not provision an empty tenant and run the checks as one deployment. |
| 2 · Adopt | **Passed locally.** Library form → fresh browser read → CLI export and MCP/HTTP/Python comparison → Terraform import, empty plan → TypeScript edit → saved plan rejected with 412 → winning ETag → drift, reconcile, empty plan, destroy. A Git-owned edit returned 409 and changed nothing. | Repeat on release packages and deployment targets. |
| 3 · Deliver | One signed historical PR-shaped webhook, three independent trials (MCP/Python/TS), equal event digest, trigger succeeded, agent skipped, zero recorded cost, positive and negative evaluation. Separate `journeys.py factory` proves pinned rollout, stale refusal, denial, old-run pin and rollback. | A real repository PR to production promotion with approval, audit and quality/cost comparison is not demonstrated. An agent skipped by a trial gives no quality result. |
| 4 · Embed | `failure_factory.py`: Python commits an exact-linked failure, reads it back and dispatches. TypeScript redelivers without the receipt and recovers one record and run, checks bounded PostgreSQL evidence and agrees with direct HTTP. `surfaces.py`: timeout leaves the approval pending, wrong actor refused, denial and explicit cancellation observed separately. | Runs use a signed-in person. No unattended execution grant or signed outbound callback recovery; polling and replay are not callback delivery. |
| 5 · Extend | `journeys.py integrations`: developer-owned Git MCP and previously Microsoft Learn, each with a pinned grant and replay. The failure handler separately tests client-driven commit → readback → invocation. | The alpha accepts one operator-approved compatible tool. No native committed-model subscription, end-to-end typed model source, scoped correlator or release/flags/live telemetry demonstration. |

## Interface evidence

- Counts use unique successful operation IDs within one complete run per installed SDK. Invalid-bearer denial alone does not establish role boundaries. The additional import and clean-container checks are separate runs.
- 32/32 public MCP names actually invoked. [24 partial overlaps and eight distinct operations](../capabilities.json), including personal skill save versus organization writes. Every successful full `surfaces.py` run asserts the live inventory, writes synthetic IDs and fails on duplicate cross-transport starts. It compares role refusals for cancellation and approval, memory isolation and skill ownership. Use `check_contract.py --release --mcp-names <inventory.json>` with the receipt's `inventory` array. The release guard remains intentionally red.
- The Library proof uses Chromium. Other UI checks compare **the gateway responses used by the UI**, including members, ingestion, rig readiness, environment state, suggestions, packages, Git pins, database scope, notifications, watches, agent and loop revisions, cost counters, approval, session and run state. They are not rendered-page tests. The broader route inventory includes internal and legacy endpoints; it is not the denominator of a customer-workflow scorecard.
- Cross-interface retry scope: the same signed-in person in an enrolled organization, same operation/input, explicit portable `request_id`, no overriding header. Manual starts share the pinned run; session start/send/stop share the corresponding inbox item. Separate MCP keys, delegated credentials and richer tool inputs remain separate. The UI click has its own identity.

## What requires access

An authorized AWS test connection and readable log group are needed for `lookupCloudLogs`. Use `BONEZ_TEST_LOG_SOURCE` with `account_id`, `region`, `log_group` and set `BONEZ_TEST_CLOUD=1`. Keep provider credentials in the workspace. Testing a managed template build separately requires a build-capable provider. Neither is required for the demonstrated PostgreSQL and enrolled-computer paths.

The software gaps in the table cannot be cleared by adding credentials. See [rerun instructions](README.md).
