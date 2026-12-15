# Live Proxmox harness (T-063, T-135)

Opt-in tests that run the real `proxmox-mcp` server (a child process over stdio) against a
real Proxmox VE, with an in-process MCP client. They exist for the lab built by
`scripts/lab/pve-lab.sh` (pool `mcp-lab`, VMIDs 9100-9199) and nothing else. Without
`PROXMOX_MCP_LIVE=1` every test here is skipped, so `make check` never touches a network.

## Safety

- Every config the harness writes sets `allowed_nodes` (one node) and `allowed_vmids`
  (`9100-9199`), and the client refuses to send a call outside that range.
- Secrets: only the secret file *path* goes into the server's config. The harness never opens a
  secret file. Configs and audit logs are written to pytest's temp directory, never the repo.
- TLS verification stays on: the CA bundle is the cluster root CA (`pve-root-ca.pem`).
- Every test restores power state and removes the snapshots it made. Exceptions: the two
  guest-deletion tests (`PVE_LIVE_ALLOW_DELETE=1`) delete VM 9104 and container 9110; rebuild
  with `pve-lab.sh setup`. Some config keys cannot be unset through the tools; they are put back
  to their default value (`balloon`, `onboot`, `sockets` of VM 9100 stay explicit).
- Run serially (`-n0`): the tests change one lab.

## Environment variables

| Variable | Meaning |
|---|---|
| `PROXMOX_MCP_LIVE` | `1` enables the suite |
| `PVE_LIVE_BASE_URL` | `https://host:8006` |
| `PVE_LIVE_NODE` | node name of the lab |
| `PVE_LIVE_CA_BUNDLE` | absolute path of the cluster root CA (PEM) |
| `PVE_LIVE_TOKEN_READ_ID`, `_LIFECYCLE_ID`, `_DESTRUCTIVE_ID` | token IDs (`mcp-lab@pve!read` ...) |
| `PVE_LIVE_TOKEN_READ_SECRET_FILE`, `_LIFECYCLE_SECRET_FILE`, `_DESTRUCTIVE_SECRET_FILE` | absolute paths of the 0600 secret files |
| `PVE_LIVE_VMID_BASE` | optional, default `9100` |
| `PVE_LIVE_ALLOW_DELETE` | `1` runs the tests that delete guests or try to delete guarded ones |
| `PVE_LIVE_MCP_MODE` | optional, `legacy` (default) or `auto` |
| `PVE_LIVE_STORAGE` | optional storage ID for the content test (default: the first listed) |
| `PVE_LIVE_OVERPRIV_TOKEN_ID`, `PVE_LIVE_OVERPRIV_SECRET_FILE` | optional over-privileged token; the start-up refusal test runs only if both are set |
| `PVE_LIVE_REPORT` | optional file that receives the observations (JSON lines) |

```sh
PROXMOX_MCP_LIVE=1 PVE_LIVE_BASE_URL=... uv run pytest tests/integration/live -n0 --no-cov
```

## Modules (run in this order)

| Module | Covers |
|---|---|
| `test_t0_preflight.py` | the lab matches the README; a failure stops everything else |
| `test_t1_read.py` | read tier: all 22 tools, allowlists, shapes; `/cluster/status` privilege (F-1), storage content (F-2) |
| `test_t2_lifecycle.py` | lifecycle tier: power tools on VM and LXC, shutdown without an OS, stop during shutdown, snapshots (40-character name), audit log, read token refused (SR-35) |
| `test_t3_destructive.py` | destructive tier: rollback (RAM state, plain, LXC `start=0`), snapshot delete, confirmation (approve, decline, no elicitation, wrong echo), every config key, digests, running and protected guests |
| `test_t4_checklist.py` | `HTTPS_PROXY` ignored (SR-26), start-up privilege check (SR-37), lower-tier tokens get 403 (SR-35), lifecycle token and snapshots (D-01.3), protected rollback (S-2); with `PVE_LIVE_ALLOW_DELETE=1`: Proxmox refuses DELETE of running and protected guests |
| `test_t5_delete.py` | needs `PVE_LIVE_ALLOW_DELETE=1`: delete a stopped VM and a stopped container |
| `test_t6_blackbox.py` | from the v1.0.0 live audit: every guest tool refuses a guest outside the allowlists without asking for confirmation; an upstream error carries no Proxmox text unless `include_untrusted_text` is on (QS-LIVE-6, fixed: the behaviour follows the setting) |

Observations (what Proxmox actually did) are printed at the end of the run and written to
`PVE_LIVE_REPORT`; `docs/TEST_REPORT.md` records them.

## Needs a human (not automated here)

SR-36 setup guide run on a clean node; `pveum` items listed under D-04 in the guide; PVE 8;
`PVEAuditor` with `VM.GuestAgent.Audit`; unusual ACL paths in the privilege check; HA-managed
guests; unreferenced disks, backups and replication jobs surviving a delete; that deleted guests'
disks are gone from the storage (the storage listing is empty for the read role, F-2); a real MCP
client showing the confirmation question to a person.
