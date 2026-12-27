# Cross-client acceptance

Run against clean **installed** clients. `python3`, `uv`, Node 22+, npm, Go and the Terraform CLI are required. Install/build the clients from reviewed sources without any live credentials in the environment. From this checkout, using sibling repos:

```sh
uv venv .venv
uv pip install ./../bonez-sdk-python/workspace ../bonez-cli
npm --prefix ../bonez-sdk-typescript ci
npm --prefix ../bonez-sdk-typescript run build
npm install --no-save --ignore-scripts --prefix e2e ../bonez-sdk-typescript
python3 testkit/check.py .venv/bin/python e2e/parity.py
python3 testkit/check.py .venv/bin/python e2e/inventory.py
```

Run the same `e2e/parity.py` directly with `BONEZ_TEST=1`, `BONEZ_TEST_LOOP` (a harmless manual test loop accepting `{}`), `BONEZ_URL` and `BONEZ_TOKEN` in **isolated trusted acceptance only**. Never provide real credentials to a pull request. Optionally point `BONEZ_TEST_PROVIDER` at a trusted, already built provider binary for Terraform. The test uses a unique disposable skill and runs the named loop; loop history persists. Do not run against production.

The test checks shared resource identity and conditional errors across Python, TypeScript, CLI and direct HTTP. It starts the same request in both languages and requires the same run ID and successful terminal result. With the optional provider, Terraform imports the skill, detects an SDK edit, reconciles and destroys it. Run Go's `go test -count=1 ./...` from its checkout with the same environment for Go's own HTTP lifecycle suite. Do not count mocks or skipped interfaces as live evidence.

`inventory.py` compares seven reads. Run directly against an isolated workspace with `BONEZ_MCP_URL` and `BONEZ_MCP_TOKEN` for a separate, optional public tool inventory and `list_agents` check. Do not set these variables when using a fixture. A disabled feature is reported as blocked even when all clients agree.

## Build, version and embed one factory

### Investigate a failed check

Use this path when your pilot host has set up a disposable gateway. For a first run on your own machine, use the [standalone quickstart](../README.md#first-run) instead. The small test server cannot deploy a factory.

1. Install the two SDKs as above. Ask the host for the local gateway origin (`BONEZ_URL`), your signed-in test admin session (`BONEZ_TOKEN`), workspace ID (`BONEZ_EXPECTED_ORG`), indexed repository (`BONEZ_TEST_REPO`), scripted model ID (`BONEZ_TEST_SCRIPTED_MODEL`) and local recorder origin (`BONEZ_TEST_MODEL_ORIGIN`). The gateway and recorder must be on `127.0.0.1`. The lab needs the `lab-one-step.step` script and the sample PostgreSQL shop. Keep the token out of files and shell history.
2. Read [the definition](failure-factory.json), then run `BONEZ_TEST=1 BONEZ_TEST_SCRIPTED=1 .venv/bin/python e2e/failure_factory.py` from the API root. Use normal Python with assertions enabled.
3. Expect an empty second plan, a detected change to the skill and rig, an inactive import, and a final JSON receipt with `status: succeeded`. A duplicate delivery within that invocation must recover the same record and run. Running the program again creates a **new** factory and event.

The [handler](failure_factory.py) reads a table-presence result and passes only its resource ID into the investigation. On success it retires both loops. The lab retains the agent definitions, skill, rig, environment, record and history; have the host reset the disposable workspace after the exercise.

### Author through MCP

`BONEZ_TEST_FACTORY=1 .venv/bin/python e2e/factory.py` is the stronger test for a **disposable local gateway**, not the HTTP mock. Set the two URLs to the same loopback origin, supply separate authorized workspace and MCP credentials for the same person, enable loops and use the local scripted `lab-one-step.step` model with an answer and a nonempty handoff. This example writes a new shared skill and agent and intentionally leaves them in the temporary org. It validates a manual loop, publishes it, changes it, restores the first definition as a new revision, runs it through Python, retries through TypeScript, verifies evidence through MCP and retires the loop. Each run uses unique names. Never run this with customer data or paid inference.

This example uses the **public MCP** operation contract through the SDK for authoring, not a promise of typed HTTP methods for loop publication. The runtime goes through the alpha HTTP API. The test stops on pending approval and does not approve for the user. The default rig and credentials must already be configured.

Set `BONEZ_TEST_MODEL_ORIGIN` to the loopback test recorder to require proof of the unique skill body in the model input. Set `BONEZ_TEST_RIG=1` for the additional real rig import, drift, reconcile and destroy in `parity.py`.

## Versioned API through both installed clients

Use the wheel and npm tarball generated from this `openapi.json`. The URL must name the disposable gateway at `127.0.0.1`. Set `BONEZ_TEST=1`. The denial test supplies its own invalid bearer. Positive journeys use `BONEZ_TOKEN` (test admin) and `BONEZ_OTHER_TOKEN` (another member). They write real records. Run them only against seeded synthetic workspaces.

```sh
.venv/bin/python e2e/contract.py
.venv/bin/python e2e/journeys.py workspace usage identity personal model
.venv/bin/python e2e/journeys.py library rigs execution evidence operations
.venv/bin/python e2e/journeys.py factory sessions integrations
```

- `workspace` uses `BONEZ_TARGET_TOKEN` for a clean second org. Without it this only checks same-org import. `identity` also checks cross-tenant access with this token. `usage` checks an expired trial when `BONEZ_QUOTA_TOKEN` is supplied.
- `rig_etags` is left out of the default run until the service ships the per-rig ETags from #13. Run it by name: `.venv/bin/python e2e/journeys.py rig_etags`.
- `model` needs a repository. Set `BONEZ_TEST_REPO` to an indexed test repo with one skill, command and unscoped rule. `library` binds the approved video-review plugin. `execution` requires a template provider to run the check; enable `BONEZ_TEST_ENROLL=1` only for a test enrollment box. A skipped check is not a pass.
- `evidence` reads row presence in the scoped `Sample shop (PostgreSQL)` fixture, table `shop.orders`. Set `BONEZ_TEST_CLOUD=1` to also require cloud discovery. `operations` uses a personal suggestion, a finding, and one fresh test recommendation per client (`BONEZ_TEST_SUGGESTION_PYTHON`, `BONEZ_TEST_SUGGESTION_TYPESCRIPT`).
- `factory` exercises versioned HTTP authoring, trial, evaluation, deployment, rollback, output, cancellation and retirement. Set `BONEZ_TEST_APPROVER` to the other member ID to require a real denial. The fixture model scripts are `lab-one-step.step` (submit a nonempty result) and `sdk.session` (call `send_message` with `end_turn: true` and `task_status: completed`); set `BONEZ_TEST_SCRIPTED=1` to select the session script.
- `integrations` needs a disposable signed webhook connection. Supply `BONEZ_TEST_HOOK_REF`, `BONEZ_TEST_HOOK_URL` (loopback receiver) and `BONEZ_TEST_HOOK_SECRET` from the fixture owner. The test pins the approved Microsoft Learn MCP search, verifies tamper refusal and deduplication, waits for completion and revokes its grant. Retire the fixture connection after testing.

The loopback fixture in `testkit/` is deliberately too small for these journeys. A package smoke test is not a substitute for an authorized run against the service.

## Explicit checks on a buildless computer

`runner.py` registers a dedicated tag, hands one join token to a trusted installer on stdin and checks replay refusal, heartbeat, the selector, removal and credential invalidation. The fixture owner provides the installer executable and arguments, plus `BONEZ_TEST_REPO`, `BONEZ_TEST_FAIL_SHA` and `BONEZ_TEST_CHECK_SHA`: two full commits reachable from the local mirror's `main` branch, with failing and passing Python tests respectively. Run `.venv/bin/python e2e/runner.py <installer> [args...]` with the two test bearers. The installer receives a JSON line (`id`, `tag`, `token`); it replies `enrolled`, responds to `check` with `checked` after reporting a result and confirms `removed` with `revoked` after checking credential refusal.

For the explicit runner path, enroll with `facts.workspace_checks_v1` set to `["unittest"]` and run the heartbeat normally. Ordinary machines don't advertise check support. The operator runs this standalone companion for each assignment on the enrolled host. Give it only the computer credential via stdin, a **trusted bare mirror** of the selected repository and a digest-pinned local image with `sh`, `tar`, `timeout` and Python 3. Use a dedicated test host and trusted synthetic repositories.

```sh
python3 e2e/check_worker.py --url "$GATEWAY_ORIGIN" --computer "$COMPUTER_ID" \
  --repository "$REPO" --mirror "$BARE_MIRROR" --image "$IMAGE_ID" < "$CREDENTIAL_FILE"
```

The companion claims once, checks the repository and ancestry, and feeds `git archive` to an offline, read-only container. It submits only attempt, commit and exit status; no repository credentials, environment secrets or output. The gateway trusts that computer's report. A stale recipe, wrong SHA, revoked computer or replaced assignment cannot complete the check. Poll `getEnvironment` for the same `check_id`; any missing verdict after five minutes is a failed attempt. No template build is implied.

## Developer MCP and governance

- To substitute the Git read for Learn, the operator mounts a dedicated directory at `/run/bonez/workspace-mcp` in the gateway and configures `BONEZ_WORKSPACE_MCP_READ=unix://workspace-mcp/mcp#release_head` and `BONEZ_WORKSPACE_MCP_ORG_ID` for the exact tenant. Set `BONEZ_TEST_MCP_DIRECTORY` to the host directory, then run `journeys.py integrations` with the signed webhook settings above. The provider needs a Git checkout. Only `provider.sock` is used. Expect one read per SDK even after signed replay. This maps title and URL into the agent step, not a native graph subscription.
- To check revocation while work is pending, run `journeys.py factory` with the approver, `BONEZ_TEST_REVOKE=1`, `BONEZ_TARGET_TOKEN` and an admin-owned `BONEZ_VAULT_ITEM_ID`. The caller consumes one read and approves another before revoking. The person owns the pending loop; the service account owns only the scoped read. The fixture owner verifies audit attribution separately.
- For a clean import, set `BONEZ_TEST_CLEAN_IMPORT=1` and `BONEZ_TEST_TARGET_PLACEHOLDER` to the target owner's existing vault placeholder. The test verifies a vendor consent action, omits the optional vendor binding, resolves the placeholder and re-previews before import. No vendor authorization or vault value travels in the manifest.

## Adoption, cross-interface checks and the failure handler

Use the installed clients above on a trusted disposable server, with `BONEZ_TEST=1` and both origins set to the same loopback gateway. Use the same signed-in person on HTTP and MCP. A personal MCP key does not have the same retry identity. The fixture owner supplies these inputs; contributors need no backend source or production credentials.

| Command | Fixture and assertions |
| --- | --- |
| `.venv/bin/python e2e/adopt.py` | Set `BONEZ_TEST_UI_RECEIPT` to the browser's new organization skill (`id`, `name`, `version`, `description`, `body`), `BONEZ_TEST_REPO_SKILL` to a separate Git-managed entry and `BONEZ_TEST_PROVIDER` to a trusted binary. Checks CLI export, identity through MCP/HTTP, read-only refusal, real import, no-op, TypeScript drift, stale saved plan (412), winning ETag, reconciliation and destruction. Consumes the fresh `migration-` receipt once. |
| `.venv/bin/python e2e/surfaces.py --out proof.json` | Set `BONEZ_TEST_SCRIPTED=1`, `BONEZ_OTHER_TOKEN`, `BONEZ_TEST_APPROVER`, `BONEZ_TEST_REPO`, `BONEZ_TEST_HISTORY_LOOP` and `BONEZ_TEST_EVENT_ID`. The last two name a published webhook loop and a matching event logged **before** activation. Runs all advertised tools, including both actor roles, cross-transport retries and three historical trials. `--cases skills memories sessions loops history` selects individual cases. A subset cannot prove full coverage. |
| `.venv/bin/python e2e/failure_factory.py` | Requires the same synthetic repository, `BONEZ_TEST_SCRIPTED=1`, `BONEZ_TEST_SCRIPTED_MODEL` (explicit fake model route), `BONEZ_TEST_MODEL_ORIGIN` and the sample PostgreSQL database. Creates pinned resources from `failure-factory.json`, checks a second plan, applies one exact-linked source record and starts a manual investigation after readback. The second handler recovers by delivery ID alone. Checks the recorded model input and the same terminal result via TypeScript, Python and direct HTTP. |

`failure_factory.py` requires an authorized signed-in administrator. The application handler uses that person's workspace session, not a service skill token. Set `BONEZ_EXPECTED_ORG` to the test workspace ID; the example checks the selected ID before the first write and pins both SDKs and subsequent HTTP reads to that ID. The import copies the agent and loop **within the same workspace** and retains references to the original skill, rig and environment. The plan compares the entire validated rig including defaults and checks both skill and rig drift. The scripted answer proves delivery of the handoff, not whether a model identified the right owner. The separate runner case tests the repository.

These tests leave synthetic agents, environment recipes, personal skills, records and history in the disposable workspace. A scheduled or customer deployment must never use these fixtures.
