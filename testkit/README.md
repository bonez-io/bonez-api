# Offline HTTP testkit

Use Python 3.10+ and the standard library. The directory is self-contained. Run from the repository root:

```sh
python3 testkit/check.py                              # direct HTTP conformance suite
python3 testkit/check.py python3 testkit/conformance.py -v
python3 -m unittest discover -s testkit -v            # suite plus runner tests
```

To run an SDK's own tests, invoke the runner **from the SDK checkout**. For example:

```sh
python3 ../bonez-api/testkit/check.py go test -count=1 ./...
```

`check.py <command> [args ...]` starts a fresh, in-memory workspace on an ephemeral loopback port. It preserves the working directory and arguments, returns the child's exit code, and closes the server even when the tests fail. It overrides these variables for the child:

| Variable | Value |
| --- | --- |
| `BONEZ_TEST` | `1` |
| `BONEZ_URL` | `http://127.0.0.1:<port>` (origin only) |
| `BONEZ_TOKEN` | `fixture-admin` |
| `BONEZ_TEST_LOOP` | `demo-review` |

For interactive testing, `python3 testkit/server.py 8787` keeps the workspace alive until interrupted. Set the same variables in your client shell with port `8787`. Use synthetic inputs only. There are no live credentials, agents, or external services involved.

## Scenarios for each client

`conformance.py` exercises these paths over HTTP without importing the fixture or an SDK. Prefix paths with `/api/v1alpha1` and send `Authorization: Bearer <token>`. `fixture-reader` can read but receives `403` on writes and starts. Missing or unknown credentials return `401`.

* **Workspace:** `GET /workspace` returns `id` and `slug` set to `example`. Send `X-Bonez-Expected-Org: example` to pin this workspace. A different ID returns `409 org_changed` before any write.
* **Skills:** `PUT /skills/{name}` with `If-None-Match: *` and `{"description":"Review","body":"Check the tests."}` creates the skill. `GET` and successful `PUT` return `200`, the stored spec, identity, revision, ownership flag and a quoted `ETag` header. Send that exact tag in `If-Match` for replacement or `DELETE` (`204`). Trimming alone preserves the revision and tag.
* **Conflicts:** a duplicate create or stale update/delete returns `412`. Deleting and recreating the same name gives it a new ID, so a saved plan still fails even at the same revision. The seeded `from-repo` skill has `read_only: true`; a write with its current tag returns `409`.
* **Runs:** `POST /loops/demo-review/runs` with `{"request_id":"event-1","input":{"change":7}}` returns `202` and `{"id":"…"}`. `input` is optional and must be an object if supplied. Retry the same event with the same request ID and input to recover its original run. Use a distinct request ID for a new event. Treat IDs as opaque.
* **Service accounts:** admin-only `GET` and `POST /service-accounts`, `GET` or `DELETE /service-accounts/{id}`, and `GET` or `POST /service-accounts/{id}/secrets` with `DELETE .../secrets/{secret_id}`. `POST` returns `client_secret` once and `GET` never shows it. A third live secret returns `409`. A revoked account stays readable, with `revoked_at` set. The fixture rejects `vault_item_id` and `skills.read` grants with `422`. It does not serve `/oauth/token`. `POST /auth/device/token` with `refresh_token` rotates the saved sign-in and returns the fixture admin token, which `auth.py client` uses.
* **Observation:** `GET /runs/{id}` returns `200` with `id`, `status`, `terminal` and `steps`. This fixture immediately succeeds with one synthetic review step and a JSON `handoff`. No polling delay or actual execution is simulated. Unknown loops and runs return `404`; invalid request bodies return `422`.

The fixture checks client behavior in one disposable workspace. It does not model production authentication, tenancy, scheduling, retry windows or exact payload limits.
