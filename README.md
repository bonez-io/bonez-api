# Bonez API · Build with Bonez and embed Bonez

Use this repository to sign in, check your workspace, and publish a review workflow. It also contains the [HTTP contract](openapi.json) and [contributor testkit](testkit/README.md).

## Connect to your workspace

Alpha: workspace API access is limited to pilot workspaces. Ask your pilot contact for an enrolled sandbox, its HTTPS gateway origin and organization ID. Use your own Bonez administrator account and Python 3.10+. Replace the two values below. Run from this checkout in a shell with tracing off.

```sh
export BONEZ_URL='https://your-gateway.example'
export BONEZ_EXPECTED_ORG='your-workspace-id'
BONEZ_TOKEN=$(python3 auth.py issue read) && export BONEZ_TOKEN
python3 auth.py whoami
```

Open the printed link and verify the code in your browser. Expect your workspace ID and slug. The helper keeps your login in memory and returns only the new personal key to the shell. Keep it server-side. A 404 can mean the gateway release or enrollment is pending. A 409 means the selected workspace differs: stop and check the ID.

| Scope | Use it for |
| --- | --- |
| `read` | Workspace inventory, skills and rigs |
| `terraform` | Read access plus shared skill and rig writes, including delete |
| `factory` | Terraform access plus authoring agents, deploying manual loops, running and retiring eligible loops |
| `run --loop NAME` | Check workspace identity, start one loop you own and read only this key’s runs |

Use `python3 auth.py list` to see active keys and `python3 auth.py revoke KEY_ID` to revoke one. Both prompt for sign-in. `unset BONEZ_TOKEN` removes the local variable only. Keys expire after 24 hours. Issuing another does not revoke the previous one. Retry a run with the same key, request ID and inputs; another key cannot recover its result. Check Loops before resubmitting if the key expires. The [contract](openapi.json) lists eligible scopes under `x-bonez-key-scopes`. Other operations require a personal session or their designated service grant.

## Sign in once (Terraform and scripts)

Run `python3 auth.py login` once, with `BONEZ_URL` and `BONEZ_EXPECTED_ORG` set as above. Open the printed link and confirm the code. After that, each job or Terraform run gets a key without prompting:

```sh
BONEZ_TOKEN=$(python3 auth.py token --scope terraform) && export BONEZ_TOKEN
```

Turn off `set -x` (command tracing) before this line, and in CI mask the value as a secret. A traced shell prints the token. `token` refuses a terminal, so capture its output as shown.

Use `--scope read` for the read-only key. Each key lasts 24 hours, and `token` renews it when less than an hour remains. Renewal uses the cached sign-in, so there is no prompt. While a sign-in is being renewed, Ctrl-C is held until that step finishes, which can take a minute or more if the gateway hangs.

The Terraform provider's names are accepted as aliases: `BONEZ_BASE_URL` for `BONEZ_URL` and `BONEZ_WORKSPACE_ID` for `BONEZ_EXPECTED_ORG`. Set either name. If an alias disagrees with its partner, every command stops with an error until you fix it.

The cache is `credentials.json` in `~/.config/bonez`, or in `BONEZ_CONFIG_DIR` or `$XDG_CONFIG_HOME/bonez` when set. The file must be 0600. The helper creates the directory as 0700 and refuses a directory that is writable by others (group or everyone). It never repairs either silently. The file holds your full sign-in, not only keys: a refresh token that the helper rotates on every use, plus the current 24-hour keys. Treat it like a password. Do not print, commit or sync it.

While it holds the lock, the helper deletes leftover `credentials.json.<hex>.tmp` files. A hard kill can still leave one, so delete such a file by hand if you find one.

The sign-in is expected to expire 30 days after login, or after 15 days without use. These limits are not confirmed for production. When `token` says the sign-in expired or was already used, run `python3 auth.py login` again. For any other renewal error, retry: the saved sign-in is kept. Do not copy the cache to another machine: the first renewal rotates the token and breaks the other copy. Sign in on each machine instead.

`python3 auth.py login` replaces the local sign-in and revokes the keys it held. Do not rely on it, or on deleting the file, to end the old sign-in at the gateway. This helper cannot yet revoke a leaked sign-in, and the process for doing so is not settled. If the file may have leaked, use `python3 auth.py list` and `python3 auth.py revoke KEY_ID` to revoke its workspace keys, and tell your pilot contact. Revoking keys does not end the sign-in, which can still issue new ones.

`login` and `token` need POSIX (`os.getuid` and `fcntl`). On Windows they stop with a clear error before touching the cache. `issue` still works there.

## Publish a review workflow

Use a sandbox with Loops enabled and a working default model, or set `BONEZ_RIG` to a ready model configuration ID. Install the [Python SDK](https://github.com/bonez-io/bonez-sdk-python) from a sibling checkout. Pick an unused name. These writes persist.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ../bonez-sdk-python/workspace
export BONEZ_LOOP=proposal-review
BONEZ_TOKEN=$(python auth.py issue factory) && export BONEZ_TOKEN
python review.py publish
```

[The script](review.py) creates a skill and agent, validates a manual workflow, publishes its first revision and activates it. Wait for `Ready:`. If it stops early, inspect the last printed resource in Library or Loops before making more changes. Starting the loop uses your configured model and may incur costs.

```sh
BONEZ_TOKEN=$(python auth.py issue run --loop "$BONEZ_LOOP") && export BONEZ_TOKEN
python - <<'PY2'
import os
from bonez_workspace import Bonez
runtime = Bonez(expected_org=os.environ['BONEZ_EXPECTED_ORG']).runtime
run = runtime.loops.run(os.environ['BONEZ_LOOP'], request_id='proposal-1', input={})
print(run.id, flush=True)
result = runtime.runs.wait(run.id, timeout=90)
if result.status != 'succeeded':
    raise SystemExit(result.status)
print(next(step.handoff for step in result.steps if step.node_id == 'review'))
PY2
```

A timeout stops the wait, not the run. Repeat only the Python block to recover it. To stop new starts, issue a `factory` key again and run `python review.py retire`. This targets revision 1. The skill, agent and history remain. Revoke the exercise keys by ID when done.

## Contributor tests

For an isolated HTTP simulation, run:

```sh
python3 testkit/check.py python3 testkit/quickstart.py
```

```text
Workspace: example
Skill: revision 1 -> 2; stale edit refused (412)
Run: same ID on retry; changed input refused (409)
Result: Review complete.
```

[Read the HTTP requests](testkit/quickstart.py) or try the [interactive example](#try-the-interface-offline). The local loop is preconfigured and independent of the skill. It simulates a review without calling a model. `python3 testkit/check.py <command> [args...]` runs a client with temporary fixture settings and stops the server automatically. Each invocation starts clean.

## Choose a workflow

| Journey | First round trip | Next |
|---|---|---|
| **Build with Bonez** | Author a shared skill, read back its revision, detect drift, update or delete conditionally. | [Deploy a factory from Git](e2e/failure-factory.json) and compare the second client's plan. |
| **Embed Bonez into a product** | A backend starts an existing manual loop, repeats a request after simulated transport loss, then observes the same run to a terminal state. | [Handle a failure](e2e/failure_factory.py) against that factory and recover the same record, run and handoff on redelivery. |

The contract separates durable **resources** from **actions**. A plan or refresh must never start a run. A successful start acknowledges a run, not the outcome of that run. Use the `terminal` field to stop waiting and inspect `status` before treating it as success.

The `0.1.0-alpha.6` export has **102 operations across 14 domains**. See [the installed-client journeys](e2e/README.md) for executable examples, including publishing a loop, requesting a human decision, reading a bounded database result and importing workspace settings. The local fixture implements only the initial inventory, skill and run subset.

New in alpha.6: a service account with a `workspace.read` or `workspace.terraform` grant signs in to CI with OAuth client credentials. Create the account, then a client secret, while signed in as an administrator. In each job, exchange them for a one-hour token and use it as `BONEZ_TOKEN`:

```sh
curl --fail --silent --user "$BONEZ_CLIENT_ID:$BONEZ_CLIENT_SECRET" \
  --data grant_type=client_credentials "$BONEZ_URL/api/v1alpha1/oauth/token"
```

The client ID is the `svc_` account ID. The token is in `access_token` and allows the same operations as the matching key scope. Add `--data scope=read` to narrow a Terraform account. Secrets don't expire: rotate with a second secret, then revoke the first, which also stops its tokens. The local fixture does not serve these routes yet.

Upgrading from alpha.3? `deleteRig` now declares the existing `If-Match` requirement. Supply the exact quoted ETag from `getRig`. Both rig writes document precondition errors: `400` for ambiguous conditions, `428` for a missing condition and `412` for stale state. Read and plan again on `412`.

The standard bearer is a signed-in workspace session, subject to the workspace pilot and feature permissions. Pin requests with `X-Bonez-Expected-Org` after reading `getWorkspace`. A `skills.read` service token is valid **only** for `getServiceSkill`. No service account can start loops. Keep token issuance and runner enrollment responses out of logs, state files and Git.

### Try the interface offline

Python 3.10+ and curl are enough. From the root of this repo:

```sh
python3 testkit/server.py 8787
```

In a second terminal:

```sh
export BONEZ_URL=http://127.0.0.1:8787 BONEZ_TOKEN=fixture-admin
curl -i -X PUT "$BONEZ_URL/api/v1alpha1/skills/review" \
  -H "Authorization: Bearer $BONEZ_TOKEN" -H 'If-None-Match: *' -H 'Content-Type: application/json' \
  -d '{"description":"Review a change","body":"Check its tests."}'
curl -i "$BONEZ_URL/api/v1alpha1/skills/review" -H "Authorization: Bearer $BONEZ_TOKEN"
curl -i "$BONEZ_URL/api/v1alpha1/loops/demo-review/runs" \
  -H "Authorization: Bearer $BONEZ_TOKEN" -H 'Content-Type: application/json' \
  -d '{"request_id":"example-001","input":{}}'
```

Use the returned run ID for `GET /api/v1alpha1/runs/{id}`. The fixture loop is preconfigured; it does not execute a real agent. An actual workspace must already contain the loop and the caller must be authorized. The alpha accepts workspace bearer authentication, **not** a general MCP key. Never send live credentials to a fixture.

### Rules every client must implement

* Use the workspace implied by the bearer. No org identifier in the payload. Maintain credential isolation between configurations. Do not log bodies, tokens, or raw authentication responses.
* Skill names are stable addresses. The returned ID distinguishes a replacement from an update. `If-None-Match: *` creates. Send the exact quoted ETag from the previous GET as `If-Match` to replace or delete. A stale write returns 412; inspect and re-plan, never silently acquire the latest tag and overwrite. A missing resource is distinct from a forbidden read. An unchanged spec must not bump the revision. Repository-backed resources are read-only.
* On ambiguous run start, reuse the **same request ID and inputs**. Do not issue a new request ID on timeout. A client timeout stops waiting, not the job. Bound waits and support caller cancellation. Treat response fields as extensible. Do not parse human-readable content to recover state.
* Terraform owns durable desired state only. Use explicit import. Do not store credentials or continuously changing run history. The same definition must lead to an empty second plan. Verify import, external edits, stale saved plan, read-only ownership, recreation and destroy.

### Verification and releases

`python3 check_contract.py` checks the exported routes against [the capability ledger](capabilities.json) and reports SDK gaps relative to named MCP actions. `python3 check_contract.py --release` additionally fails on unresolved coverage. This inventory is a starting point, not UI parity certification. For package tests see [the E2E runner](e2e/README.md). Local fixture success never satisfies the live release gate.

The API version, resource revision, client release and Terraform state version are independent. Additive response fields are supported. Changing a required argument, permission, default, meaning, deletion behavior or existing type requires a migration review and parallel version. Release the reviewed contract before updating clients, pin it in client builds, and test the previous supported package against the new service. Supply only synthetic data and schemas in contributor jobs. Live acceptance belongs in trusted CI with temporary workspace credentials.

## License

[Mozilla Public License 2.0](LICENSE). The license does not grant rights to the Bonez name or logo. See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute and [SECURITY.md](SECURITY.md) to report a vulnerability.
