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
