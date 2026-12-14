# v1.0.0 live black-box verification (work in progress)

Verifier: qsec-live. Build under test: wheel built from origin/main `b998b27` (version
1.0.0), installed in a fresh uv venv, driven over stdio by a small MCP client (python `mcp`
SDK 2.3.0). Targets: PVE 9.3 ("node A") and PVE 8.4 ("node B"), disposable AWS lab nodes. No
addresses, host names or token ids appear here.

Status: first round. Sections below are filled as each part finishes.

## Test matrix (so far)

| Area | PVE 9.3 | PVE 8.4 | Result |
|---|---|---|---|
| Tool list per tier equals `tests/fixtures/tier_tools.json` and docs (22 / 34 / 40) | pass | pass | OK |
| All 22 read tools, plausible arguments | pass (1 expected denial) | pass (same) | OK |
| Hostile and malformed input on read tools (102 cases) | identical on both | identical | all refused or neutralised |
| Out-of-tier tools at read and lifecycle tier | n/a | n/a | "Unknown tool", no request sent |
| Lifecycle: start, suspend, resume, stop, shutdown, reboot (VM); start, shutdown, reboot, stop (CT); snapshot create; stop_task | pass | pass | identical outcomes |
| Outside-allowlist VMID, out-of-pool VMID in range, other node | refused | refused | `target_not_allowed` |
