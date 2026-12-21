# Bonez API · Build with Bonez and embed Bonez

Create reusable instructions for an agent, or start a review from your application and recover the same result after a retry. This private alpha includes the [HTTP contract](openapi.json) and a [local test workspace](testkit/README.md). You don't need an account or server code to start.

## First run

From this checkout, use Python 3.10+ and the standard library:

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

The private `0.1.0-alpha.4` export has **97 operations across 14 domains**. See [the installed-client journeys](e2e/README.md) for executable examples, including publishing a loop, requesting a human decision, reading a bounded database result and importing workspace settings. The local fixture implements only the initial inventory, skill and run subset.

Upgrading from alpha.3? `deleteRig` now declares the existing `If-Match` requirement. Supply the exact quoted ETag from `getRig`. Both rig writes document precondition errors: `400` for ambiguous conditions, `428` for a missing condition and `412` for stale state. Read and plan again on `412`.

The standard bearer is a signed-in workspace session, subject to the workspace pilot and feature permissions. Pin requests with `X-Bonez-Expected-Org` after reading `getWorkspace`. A scoped service token is valid **only** for `getServiceSkill` and never for unattended loop starts. Keep token issuance and runner enrollment responses out of logs, state files and Git.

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
