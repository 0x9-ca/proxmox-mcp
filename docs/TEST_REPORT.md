# Live test report (T-063 harness, first T-135 run)

Run on a disposable lab (`scripts/lab/pve-lab.sh`), harness `tests/integration/live/`, branch
`m5-T-063-live-harness`. One Proxmox VE: **9.2** (`pve-manager/9.2.4`), single node `pve`, not
clustered, storage `local-zfs` (zfspool). TLS verified against the cluster root CA. Server
`0.1.0`, MCP handshake mode `legacy`. PVE 8 was not available. No secrets appear here.

## Full end-to-end run (rebuilt lab, no deletes)

One run of `tests/integration/live` with `PVE_LIVE_ALLOW_DELETE` unset, serial, PVE 9.2, the
three real tokens, `legacy` handshake: **41 passed, 7 skipped, 2 xfailed in 10 min 30 s**.
Skipped: the guest-delete tests (2), the four "Proxmox refuses to delete a running or protected
guest" checks (they risk a guest; verified in the first run, below) and the over-privileged
token test (no such token). The two xfails are F-1 and F-2, still open. No test failed and no new
defect appeared. F-3 reproduced on containers 9111 and 9114 (after reboot, start and rollback),
about 1 to 3 seconds each time; the harness retries it. The preflight test passes after the run:
every guest is back in its starting power state with its starting snapshots and tags. The lab
was left intact (no guest created or deleted).

The tables below come from the first run (delete tests included) and the full run agrees with
them.

## Lab state

The first run's delete tests removed VM 9104 and container 9110; the owner rebuilt them with
`pve-lab.sh setup` before the full run. Residue that no tool can undo: VM 9100 has explicit
`balloon: 64`, `onboot: 0` and `sockets: 1` (equal to the defaults).

## Defects and differences (product code was not changed)

| ID | Where | Observed | Reproduce |
|---|---|---|---|
| F-1 | `pve_get_cluster_status`, docs say read role is enough | `403 permission_denied` for the read token, which has `Sys.Audit` on `/nodes/pve` (it cannot get more: `Sys.Audit` on `/` is refused at start-up) | read tier, call the tool. Harness: `test_cluster_status_with_the_documented_read_role` (strict xfail) |
| F-2 | `pve_list_storage_content` | Always `[]` on `local-zfs` for all three tokens, with and without `vmid` or `content`; the raw API response through the client is empty too. Token holds `Datastore.Audit` on `/storage/local-zfs` and `VM.Audit` via the pool. `pve_list_storage` works. So the tool cannot show disks, and the "listed disks are removed" check of T-113 item 3 could not be verified through the server | `test_storage_content_shows_the_lab_disks` (strict xfail) |
| F-3 | `pve_get_container_status` (and probably the lists and VM status) | Just after a container starts Proxmox reports a **negative `cpu`** (seen: `-0.0103905092908225`); the model refuses it: `upstream_invalid_data` for about 1 to 3 seconds. Any client polling status after a start sees an error | start container 9110 with the lifecycle token, poll `pve_get_container_status` every 0.4 s |
| F-4 | `pve_get_vm_config` vs container config | `memory` is a string (`"64"`) for VMs and an integer for containers | read both configs |
| F-5 | status of a deleted guest | `403 permission_denied`, not `not_found` (the token has no ACL on a path that no longer exists) | delete a guest, read its status |

## Results against the T-135 list (docs/security/reviews/T-113.md)

| Item | Result |
|---|---|
| 1. Proxmox refuses DELETE of a running or protected guest without `force`/`skiplock` | **Confirmed** for VM and LXC, running and protected (pre-checks switched off in process): `upstream_error`, guest unchanged |
| 2. Pre-checks pass real shapes | `status` is the string `stopped`/`running`, `protection` a boolean `true` (or null); stopped unprotected guests were deleted. **Proxmox does roll back a protected guest** (VM and LXC; task OK), so the server's refusal is the only guard. `protection` stayed `true` afterwards (snapshot taken while protected) |
| 3. `purge=0`, `destroy-unreferenced-disks=0` accepted on LXC | Accepted, task OK, guest gone. That the disks went, and that unreferenced disks/backups/replication/HA stay: **not verified** (F-2; needs a human) |
| 4. Rollback | RAM-state snapshot of a stopped VM **starts it** (running afterwards). Plain snapshot: stays stopped. Long (40 character) snapshot name: confirm echo and prompt fit. LXC accepts `start=0` (stopped CT stays stopped); rolling back the running CT 9114 left it **stopped** |
| 5. Privileges | Destructive role suffices for every tool and config key tried. Lifecycle token: `403` on config updates and on delete (aimed at protected guests). Read token: `403` on every lifecycle and destructive call tried. **A lifecycle token can roll back and delete snapshots** through the API (accepted risk D-01.3, confirmed) |
| 6. Task IDs pass node/VMID binding | Yes for create, rollback, snapshot delete, guest delete (`wait` returns OK, no `outcome_unknown`) |
| 7. Config PUT | Synchronous, no task; empty `description` clears; a stale `digest` is refused (`upstream_error`); the real digest is accepted (40 hex characters); tags come back sorted; a change on a running VM is accepted and the config read shows the new value at once; config change on a protected guest is allowed |

Other T-135 items:

| Item | Result |
|---|---|
| Tier suites, SR-35 | Read, lifecycle and destructive suites pass apart from F-1 to F-3. Lower-tier tokens get 403 from Proxmox at the higher tier |
| SR-26 `HTTPS_PROXY` | Ignored: six proxy variables pointing at a listener, zero connections; control with the config `proxy` key shows the listener works |
| SR-37 privcheck with real tokens | All three real tokens start at their tier (no refusal, no warning of over-privilege). Over-privileged token refusal: not run (no such token) |
| SR-36 setup guide | Not run by this harness |
| LXC rollback `start=0` | Accepted on 9.2 (PVE 8 not tested) |
| D-18: stop during a running shutdown | The stop task is accepted, then finishes with `exitstatus: error`; the VM keeps running until the shutdown task itself fails; the tool call returns a normal result (a result is not task success) |
| VM without an OS | `start` works; graceful shutdown fails (task `error`) as the lab README says; `stop` works |
| Containers | shutdown, reboot, start, stop all task OK |
| Duplicate snapshot name | Task accepted, then fails; the tool returns a normal result |
| Start of a running VM | no error from the tool |
| Audit log | attempt and outcome records with the UPID and the right token ID |
| Allowlists | out-of-range VMID and other node refused before any request; the 125 tasks visible under the allowlist all belong to lab guests |

## Needs a human

SR-36 on a clean node; D-04 `pveum` items; PVE 8; `PVEAuditor` with `VM.GuestAgent.Audit`;
unusual ACL paths; HA-managed guests; unreferenced disks, backups, replication; disks removed
after delete; an MCP client with elicitation shown to a person; the over-privileged token test
(set `PVE_LIVE_OVERPRIV_*`).
