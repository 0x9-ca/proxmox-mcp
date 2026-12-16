# Live test report (T-063 harness, first T-135 run)

> **How to read this report.** It is a log in date order; later sections replace
> earlier statements. The first section is the first run (server 0.1.0, PVE 9.2
> only). PVE 8.4 and 9.3 were covered later, with the 40 tools of 1.0.0: see
> [M6.1 live check on two nodes](#m61-live-check-on-two-nodes-t-221-2026-12-14),
> whose blocks 2 and 3 replace its own "Findings so far" and "Not run yet" parts.
> Still not covered anywhere: the server's tools on a cluster or on HA-managed guests,
> and an MCP client showing the confirmation to a person. The HA task types were
> observed on two-node clusters in Sprint 5 (last section).

Run on a disposable lab (`scripts/lab/pve-lab.sh`), harness `tests/integration/live/`, branch
`m5-T-063-live-harness`. One Proxmox VE: **9.2** (`pve-manager/9.2.4`), single node `pve`, not
clustered, storage `local-zfs` (zfspool). TLS verified against the cluster root CA. Server
`0.1.0`, MCP handshake mode `legacy`. PVE 8 was not available. No secrets appear here.

## Full end-to-end run after the fixes (m5 merged: T-143, T-144)

Second full run of `tests/integration/live` on the lab, `PVE_LIVE_ALLOW_DELETE` unset, serial,
PVE 9.2: **43 passed, 7 skipped, 1 xfailed in 10 min 1 s**. Skipped: the guest-delete tests (2),
the four "Proxmox refuses to delete a running or protected guest" checks (verified in the first
run) and the over-privileged token test (no such token). The xfail is F-2.

- **F-1 fixed live**: `pve_get_cluster_status` works with the read token (xfail removed).
- **F-3 fixed live**: no `upstream_invalid_data` on any status read in the whole run (the first
  full run saw it 6 times); the harness retry was removed.
- **F-4 fixed live**: `memory` is an integer in VM and container config (now asserted).
- **T-144 confirmed live**: for a server-made error (allowlist) and a Proxmox-made one (403 for
  a read token at the lifecycle tier), the `correlation_id` in the client error appears in a
  `[correlation_id=...]` stderr line of the server, with no traceback
  (`test_a_tool_errors_correlation_id_is_on_a_stderr_line`).
- No new defect. The lab was left intact (preflight passes; no guest created or deleted).

### F-2 probe: storage content by token (counts only, read-only)

`pve_list_storage` shows only `local-zfs` for all three tokens. `local` is not visible to them.

| Storage / content | read | lifecycle | destructive |
|---|---|---|---|
| `local`, no filter, `iso`, `vztmpl`, `backup`, `images`, `rootdir` | 403 `permission_denied` | 403 | 403 |
| `local-zfs`, no filter, `iso`, `vztmpl`, `backup`, `images`, `rootdir` | 0 volumes (not an error) | 0 | 0 |

So the 403 on `local` is the ACL (no `Datastore.Audit` granted there, as intended). On
`local-zfs` the token has `Datastore.Audit` and the call succeeds, yet no volume is returned
although root sees 23. The missing part is the per-volume check Proxmox applies
(`PVE::Storage::check_volume_access`); an earlier guess (`VM.Audit` on the guest) was wrong.

**Cause (read from the Proxmox source and the effective permissions on both lab nodes, PVE 8.4
and 9.3).** Proxmox lists a volume only if the caller passes the check for its content type:

| Content | Required to list a volume |
|---|---|
| `iso`, `vztmpl`, `snippets`, `import` | `Datastore.Audit` on `/storage/<id>` |
| `images`, `rootdir` | `Datastore.Audit` on `/storage/<id>` and `VM.Config.Disk` on `/vms/<id>` |
| `backup` | `Datastore.AllocateSpace` on `/storage/<id>` and `VM.Backup` on `/vms/<id>` |

`Datastore.Allocate` passes every check but is administrator level. The read, lifecycle and
destructive roles hold none of `VM.Config.Disk`, `VM.Backup` or `Datastore.AllocateSpace`
(SR-35 forbids them), so guest disks and backups are never listed, on both versions; ISOs and
templates are. It is not a server fault and not fixable inside the privilege model. Written
limit: `pve_list_storage_content` lists non-guest content only. `pve_list_backups` cannot ship
as a read tool and moves behind decision D3 (clone and backup), where a privileged role is
decided. Harness: `test_storage_content_lists_no_guest_disks_or_backups` asserts the limit.

## Lab state

The first run's delete tests removed VM 9104 and container 9110; the owner rebuilt them with
`pve-lab.sh setup` before the full run. Residue that no tool can undo: VM 9100 has explicit
`balloon: 64`, `onboot: 0` and `sockets: 1` (equal to the defaults).

## Defects and differences (product code was not changed)

| ID | Where | Observed | Reproduce |
|---|---|---|---|
| F-1 (fixed, verified live) | `pve_get_cluster_status`, docs say read role is enough | `403 permission_denied` for the read token, which has `Sys.Audit` on `/nodes/pve` (it cannot get more: `Sys.Audit` on `/` is refused at start-up) | read tier, call the tool. Harness: `test_cluster_status_with_the_documented_read_role` (was a strict xfail) |
| F-2 (cause found, documented limit; see the probe above) | `pve_list_storage_content` | Always `[]` on `local-zfs` for all three tokens, with and without `vmid` or `content`; the raw API response through the client is empty too. Token holds `Datastore.Audit` on `/storage/local-zfs` and `VM.Audit` via the pool. `pve_list_storage` works. So the tool cannot show disks, and the "listed disks are removed" check of T-113 item 3 could not be verified through the server. Cause: Proxmox lists guest disks only to a caller with `VM.Config.Disk` on the guest and backups only with `Datastore.AllocateSpace` and `VM.Backup`; the roles hold none (SR-35) | `test_storage_content_lists_no_guest_disks_or_backups` (was a strict xfail; now asserts the limit) |
| F-3 (fixed, verified live) | `pve_get_container_status` (and probably the lists and VM status) | Just after a container starts Proxmox reports a **negative `cpu`** (seen: `-0.0103905092908225`); the model refuses it: `upstream_invalid_data` for about 1 to 3 seconds. Any client polling status after a start sees an error | start container 9110 with the lifecycle token, poll `pve_get_container_status` every 0.4 s |
| F-4 (fixed, verified live) | `pve_get_vm_config` vs container config | `memory` is a string (`"64"`) for VMs and an integer for containers | read both configs |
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

## M6 live check (T-162, 2026-12-13)

Same lab (PVE 9.2, one node, 11 lab guests in pool `mcp-lab`, VMIDs 9100-9199), new tokens, roles
as in `docs/PROXMOX_SETUP.md`. Code under test: `m6` at 57aefe2 (the later T-163 merge changes docs
only). TLS verified against the cluster root CA; every config had `allowed_nodes` and
`allowed_vmids = ["9100-9199"]`; `PVE_LIVE_ALLOW_DELETE` unset. The five check groups were driven
with the Python MCP client against the server in process, recording every request (method, path,
body, status; never headers). The existing live suite ran over stdio afterwards.

### Verdicts

| Group | Verdict | Findings |
|---|---|---|
| 1 Pools | **FAIL**: with `allowed_pools` set, every guest is refused (fail closed, no leak) | T162-1 |
| 2 Suspend and resume | pass | T162-3, T162-9 |
| 3 Stop a task | pass | T162-4, T162-5 |
| 4 Five read tools | pass | T162-2 |
| 5 UPID VMID extraction | pass for 7 of the 8 stoppable types; `qmsuspend` is never produced | T162-3 |

### 1. Pools

Real Proxmox, `allowed_pools = ["mcp-lab"]`, token with the documented roles. The
`/cluster/resources?type=vm` rows carry **no `pool` field** for any of the three tokens (11 rows,
0 with `pool`).

| Call (guest in pool `mcp-lab`) | Requests | Result and audit record |
|---|---|---|
| `pve_get_vm_status`, `_config`, `_metrics` on 9101; `pve_get_container_status`, `_pending` on 9111; `pve_get_task_status` of a 9101 task; `pve_get_vm_status` 9199 (no such guest) | 1 (`cluster/resources`), 0 to the guest or task path | `target_not_allowed` |
| `pve_start_vm` 9100, `pve_suspend_vm` 9101 | 1, 0 to the guest path | `target_not_allowed`; one `denied` record, no attempt record |
| `pve_list_vms`, `pve_list_containers` (both forms), `pve_list_cluster_resources` `vm`, `pve_list_tasks`, `pve_list_storage_content` | 2 (list and pool snapshot) | empty, `total: 0` |
| `pve_list_cluster_resources` `storage`, `node` | 1 | shown (pools do not apply) |
| `pve_server_status` | 0 | `pools_restricted: true`, `pool_count: 1`, no name |

No start-up warning says that the pool list will refuse everything.

**Not testable live:** moving a guest between pools (no server tool can, and nothing else may
change the node) and a second guest outside the pool (the token cannot see one). **Simulated, not
a live result:** the same real rows with a `pool` value added on the client side. In-pool guest
allowed (2 requests); out-of-pool, no-pool and unknown VMID refused (1 request); lists and
`total` cut accordingly; moving 9101 out and 9102 in took effect on the next call in the same
session; a guest leaving the pool between the check and the mutation was refused at the re-check
(2 reads, no POST, one `denied` record, guest stayed stopped).

### 2. Suspend and resume (VM 9101, lifecycle token)

| Call | Requests | State and audit record |
|---|---|---|
| `pve_suspend_vm` (`wait`) | `POST .../status/suspend` body `todisk=0`, then task status | task `OK`; `qmpstatus` `paused`, `status` `running`, no lock; attempt and `success` with UPID (type `qmpause`) |
| `pve_suspend_vm` again | same | task `OK`, stays paused (no-op) |
| `pve_start_vm` while paused | POST and status | task error `VM 9101 already running`, stays paused |
| `pve_resume_vm` | POST (empty body) and status | task `OK`, `running`, type `qmresume` |
| `pve_resume_vm` on a running VM | same | task `OK` (no-op) |
| both tools on stopped VM 9100 and on container VMID 9111 | 1 POST, HTTP 500 | `upstream_error`, `outcome_unknown`; `error` record; nothing changed |
| `pve_suspend_vm` with `todisk=1` | 0 | `invalid_input`; `denied` |
| both tools with the read token at tier `lifecycle` | 1 POST, HTTP 403 | `permission_denied`; `error` record |

No container suspend or resume tool exists at any tier. Tool counts: 22 / 34 / 40.

### 3. Stop a task

| Call | Requests | Result |
|---|---|---|
| `pve_stop_task` of a running `qmshutdown` and `qmreboot` (VM without OS) | 1 `DELETE`, 200 (about 1 s) | task `error: received interrupt`, VM still running, no lock; audit attempt and `success` carry the UPID |
| running `vzshutdown` (9111) | 1 `DELETE`, 200 (3 s) | task ends **`OK`**; the container ended **stopped** (T162-5) |
| running `vzreboot` (9111) | 1 `DELETE`, 200 (4 s) | task ends `OK`; container running |
| ended task (`qmshutdown`, `qmstart`, `vzstart`, `qmresume`) | 1 `DELETE`, 200 | `stop_requested: true` (no-op) |
| foreign-node UPID (`node=pve`); node-level task; `qmpause`, `qmstop`, `vzstop`, `qmsnapshot`; `root@pam` task; VMID `09101`; VMID 100; foreign node in both arguments; extra `wait` | **0** each | `policy_denied`, `target_not_allowed` or `invalid_input`; one `denied` record each |
| read tier | - | tool not registered |
| during a waiting `pve_reboot_vm` of the same guest | 0 | refused (operation in progress); `denied` |
| running task of the destructive token, lifecycle token | 0 | refused (own tasks only); `denied` |
| same with the server's own-user pre-check switched off in process (lifecycle token, then read token) | 1 `DELETE`, **403** `Permission check failed (/nodes/pve, Sys.Modify)` | `permission_denied`; task kept running |

**V-3 (IMP-002): yes.** A token without `Sys.Modify` stops its own task (200) and is refused (403)
for another token's task. `qmstart`, `vzstart`, `qmresume` and `qmpause` end too quickly to be
aborted in flight.

### 4. Read tools under the read token

No call in this group or in the suite run returned `upstream_invalid_data`: the models rejected no
real field.

- **Metrics** (VM 9101 and 9100, container 9111 and 9110, all five time frames, both `cf`):
  1 request each, values unchanged for every returned point. Points returned by PVE: hour 60,
  week 336, **day, month and year 1440** (T162-2). Dropped by the model (by design):
  `memhost`, `pressurecpufull`, `pressurecpusome`, `pressureiofull`, `pressureiosome`,
  `pressurememoryfull`, `pressurememorysome`. A stopped guest and empty slots give `null`.
  `maxcpu`, `maxmem`, `maxdisk` come back as floats (`1.0`).
- **Pending:** with `cores` and `memory` changed on running VM 9101 (destructive token,
  `pve_update_vm_config`, then restored): raw rows `{key, value, pending}` with `pending` as a
  number (`cores`) and a string (`memory`); the tool showed `current` 1 / 64 and `pending`
  2 / 96, `pending_delete` empty, `other_pending_changes` 0. `meta`, `vmgenid`, `smbios1` and
  `parent` were never shown; `description` only with `include_untrusted_text`. No delete marker
  and no container pending change can be produced with the server's tools. The lab guests hold no
  `cipassword`, `sshkeys`, `args` or `hookscript`, so secret redaction was **not** exercised live
  (covered by the fake-PVE tests).
- **Cluster resources:** `vm` 11 rows (only lab guests), `storage` 1, `node` 1; each 1 request.
  Dropped: `vm` `id`, `type` (shown as `guest_type`), `netin`, `netout`, `diskread`, `diskwrite`,
  `memhost`; `storage` `id`, `type`; `node` `id`, `type`, `cgroup-mode`. Out-of-allowlist node,
  `type=sdn` and `timeframe=decade`: 0 requests.
- Task status: the raw `tokenid` is dropped, so `user` shows without the token name (the UPID has
  it).

### 5. UPID VMID extraction

500 task rows: every guest task has `id` equal to the VMID (no leading zeros) and the UPID's user
field is the full token ID. Observed for `qmstart`, `qmshutdown`, `qmreboot`, `qmresume`,
`vzstart`, `vzshutdown`, `vzreboot` (and `qmpause`, `qmstop`, `vzstop`, snapshot, rollback,
create and destroy types). Node-level tasks have an empty or non-numeric `id`. **`qmsuspend` never
appears:** a suspend with `todisk=0` is a `qmpause` task.

### Findings (no product code changed)

| ID | Sev | Observed | Reproduce / note |
|---|---|---|---|
| T162-1 | **High** | `allowed_pools` refuses every guest and empties every guest list at the documented privileges, without a start-up warning. Proxmox removes `pool` from a row unless the caller has `Pool.Audit` on `/pool/<pool>` (read in upstream `pve-manager` `PVE/API2/Cluster.pm`, current head). `PROXMOX_SETUP.md` ("needs no extra privilege", "`Pool.Audit` is optional... don't need it") and T-152 section 1.4 are wrong | read tier, `allowed_pools` = the guests' pool, `pve_get_vm_status`. Likely fix: grant `Pool.Audit` on the pool to user and token (SR-37 already accepts it) and warn or refuse at start without it. **That fix is untested**: it needs an ACL change by a person, then group 1 again |
| T162-2 | Medium | `day`, `month` and `year` return 1440 points; the 500-point cap keeps the newest only: about 8 h of a day, 10 days of a month, 125 days of a year. `truncated: true` is set but no argument reaches the older points (T-152 R-8 assumed about 70 per frame) | `pve_get_vm_metrics`, `timeframe=day` |
| T162-3 | Low | The suspend task type is `qmpause`, not `qmsuspend`: `pve_stop_task` refuses it, and its `qmsuspend` entry (hibernate) is never created by this server | suspend, then `pve_stop_task` with the returned UPID |
| T162-4 | Low | `pve_list_tasks` does not list running tasks (Proxmox lists finished ones by default), so a hung task's UPID is known only from the result of the call that started it | start a reboot of 9101 with `wait=false`, list tasks for 9101 |
| T162-5 | Low | Aborting `vzshutdown`/`vzreboot` interrupts only the waiting command: the task ends `OK` and the container can still shut down. `stop_requested: true` is also returned for an ended task | `pve_shutdown_container`, then `pve_stop_task` at once. Docs note |
| T162-6 | Low (tests) | The live suite still expects 17 / 26 / 32 tools (3 failures; `READ_TOOLS`, `LIFECYCLE_TOOLS`, `DESTRUCTIVE_TOOLS` in `test_t1/t2/t3`). Its config tests also clear `description` of 9100, 9102 and 9110 and do not restore it, against its README | run the suite |
| T162-7 | Info | Under `allowed_pools`, cluster-wide `pve_list_vms` / `pve_list_containers` and `pve_list_cluster_resources` `vm` read `cluster/resources` twice (T-152 P-6 says once) | request record of group 1 |
| T162-8 | Info | On a running VM `pve_get_vm_config` shows the queued values as if current; `pve_get_vm_pending` `current` has the running ones. Worth a line in `TOOLS.md` | group 4, pending |
| T162-9 | Info | Suspend or resume of a stopped VM (or a container VMID) is HTTP 500, reported as `outcome_unknown` although nothing happened. A config update while a task holds the guest lock is reported the same way (seen once, nothing applied) | group 2 |

### Existing live suite on M6

`tests/integration/live`, serial, delete tests off: **40 passed, 3 failed (T162-6), 7 skipped,
1 xfailed (F-2), 9 min 12 s**.

### Mutations and lab state

Through the server's tools only, on lab guests only: power actions, suspend/resume, task stops,
snapshot create, rollback and delete, and config updates (audit records kept by the tester; none
for a delete succeeded). One tester error left a `qmreboot` of 9101 (no OS) running for about two
minutes, which blocked its config lock; it was stopped with `pve_stop_task`.

Final state: power states and snapshots as found; `description` of 9100, 9102 and 9110 restored.
Residue that no tool can undo: 9100 now has explicit `sockets: 1` and `balloon: 64` (the
defaults), and `vmgenid` of 9100 and 9102-9105 changed with the rollbacks.

## F8: rerun on the real lab after the T-162 fixes (T-210, 2026-12-13)

Same lab. Code under test: `m6` at e927693. A person had added the `MCPPoolAudit` ACL on
`/pool/mcp-lab` for the lab user and tokens; the tester changed no ACL, user, token or pool. TLS
verified against the cluster root CA; every config had `allowed_nodes`,
`allowed_vmids = ["9100-9199"]` and, unless said otherwise, `allowed_pools = ["mcp-lab"]`. The
server ran in process with every request recorded (start-up checks: as a child process).

### Verdicts

| Item | Verdict |
|---|---|
| Start-up refusal and success | pass |
| Rows carry `pool` | pass |
| Pools group 1 again (was FAIL, T162-1) | **pass** |
| Suspend/resume type and `pve_stop_task` of a `qmpause` task | pass; none caught while running |
| Running tasks in `pve_list_tasks` | pass |
| Metrics `timeframe=day` thinned | pass |

No new product defect.

### Start-up

The grant was not removed. The refusal was provoked with `allowed_pools = ["mcp-lab",
"mcp-none"]` (no grant on the second): all three tiers **exit 8**, nothing on stdout, stderr ends
`REFUSED: allowed_pools is set and Proxmox will not say which guests are in a listed pool; missing
privilege (no override): Pool.Audit on /pool/mcp-none` and `startup failed (privileges): ...
[code=token_refused]`. `mcp-lab` is not named. With `["mcp-lab"]` all three tiers start (22 / 34 /
40 tools) and exit 0 when stdin closes. "Refused before the ACL change" for `mcp-lab` itself was
not observed: the ACL was already there.

### Pools (group 1)

- `/cluster/resources?type=vm`: each of the three tokens gets 11 rows, **11 with `pool`** (before:
  0). `pve_list_cluster_resources` `vm` shows `pool: mcp-lab` on all 11.
- All three tiers, with and without `allowed_pools`, gave identical totals: VMs 6 and containers 5
  (cluster-wide and per node), cluster resources `vm` 11, tasks 341 (errors only 32), storage
  content 0 (F-2). `pve_server_status`: `pools_restricted: true`, `pool_count: 1`, no name.
- `pve_get_vm_status`, `_config`, `_metrics` (9101), `pve_get_container_status`, `_pending` (9111)
  and `pve_get_task_status` of a 9101 task succeed (2 requests: pool snapshot and the call).
  VMID 9199 (no such guest) is `target_not_allowed` after 1 request.
- `pve_suspend_vm` 9101 and the power tools below work under the pool list (2 pool snapshots
  before the POST). `pve_start_vm` 9100 was not repeated under the pool list; the live suite runs it without pools.
- Still not testable live: a guest outside the listed pools (every guest the tokens see is in
  `mcp-lab`, and nothing may move one). The simulation in T-162 stands.

### Suspend, stop and running tasks (VM 9101, lifecycle token)

- `pve_suspend_vm` (`wait`): body `todisk=0`, task type **`qmpause`**, `OK`, `qmpstatus` `paused`.
  `pve_resume_vm`: `qmresume`, `OK`, `running`.
- `pve_stop_task` on the server's own `qmpause` task, three tries with `wait=false`: each accepted
  (one `DELETE`, 200, `stop_requested: true`). Each task had already ended `OK` and the VM stayed
  paused, so **no `qmpause` was aborted in flight**; only the server's acceptance of the type is
  shown.
- With a `qmreboot` and then a `qmshutdown` running: `pve_list_tasks` (with and without `vmid`,
  under pools) lists it first with `status: "running"`, no `endtime`, no `untrusted_text`; request
  `source=all`. With `errors_only` the request has no `source` and no running row. Both tasks were
  then stopped with `pve_stop_task` (task ends in error, VM running).

### Metrics

`pve_get_vm_metrics` (9101) and `pve_get_container_metrics` (9111), `timeframe=day`, `cf` `AVERAGE`
and `MAX`: Proxmox returned 1439 points, the tools **500**, `total: 1439`, `truncated: true`,
strictly increasing over 24 h, first and newest kept, times equal to the indices in SR-42 / the
T-162 ruling.

### Live suite and lab state

The three stale tool counts in `tests/integration/live` are now 22 / 34 / 40 (test-only). Suite,
serial, delete tests off, no `allowed_pools`: **43 passed, 0 failed, 7 skipped, 1 xfailed (F-2),
9 min 15 s**.

Final state compared with a snapshot taken before the run (power state, lock, snapshots, cores,
memory, sockets, balloon, onboot, protection, description of all 11 guests): identical. The suite
again cleared the `description` of 9100, 9102 and 9110 without restoring it (the second half of
T162-6, still open); the tester restored them with `pve_update_*_config`. Residue no tool can undo:
`vmgenid` of guests that were rolled back changes, and the tasks stay in the node's task history.
No guest was deleted and no guest outside 9100-9199 was touched.

## M6.1 live check on two nodes (T-221, 2026-12-14)

Two disposable lab nodes, called here the **PVE 8 node** (`pve-manager` 8.4.21) and the
**PVE 9 node** (9.3.1), each built by `scripts/lab/pve-lab.sh` with a ZFS pool as guest storage
and one extra container, VMID 200, outside the pool and the VMID range. Code under test: `m6.1`
at 17228da plus test-only changes. TLS verification stayed on. The nodes are preemptible cloud
machines and can be taken away during a run, so results are written per block.

### Block 1: live suite on the PVE 8 node, first run (first PVE 8 test ever)

All tiers, delete tests on, over-privileged token set. **The run is incomplete:** the node was
reclaimed part way through. 17 passed, 1 xfailed, 33 failed in 9 min 25 s; every failure is
"could not connect" or a time-out after that moment, not a product result.

| Passed before the node went | |
|---|---|
| Preflight, all read-tier tests | 10 passed; storage content is empty on PVE 8 too (F-2, xfail) |
| Lifecycle | tool set; read token refused (403); start/stop of a stopped VM; hard stop and restart of a running VM; a VM without an OS does not shut down gracefully (task `error`) |
| Not run | the rest of lifecycle, all destructive, checklist and delete tests |

The over-privileged token test also reported a pass, but it ran after the node was gone: it
accepted any start-up failure. It now requires the `token_refused` exit reason (test-only).

After the restart the guests, snapshots, ACLs and tokens on both nodes were as before the run.

### V-1, V-7: what is answered so far

- **V-1 on PVE 8, `token add`: pass.** The `--output-format json` output of
  `pveum user token add`, piped over ssh into `token import --from pveum-json`, was accepted
  (secret file 0600, expiry read, warnings for `--privsep 0` and for no expiry). No secret was
  shown. Only the import was checked, not a start with that token.
- **V-1 on PVE 8, `token modify --regenerate`: the option does not exist** (T221-1).
- An empty pipe (the ssh side failed) was refused and nothing was stored.

### Findings so far

| ID | Sev | Observed | Reproduce / note |
|---|---|---|---|
| T221-1 | Medium | PVE 8.4 (`libpve-access-control` 8.2.3) has no `pveum user token modify --regenerate`: `Unknown option: regenerate`. The product tells the operator to use it: `PROXMOX_SETUP.md` section 11 (Option A), `CONFIGURATION.md`, and the recovery messages of `token import`, `init` and `print-client-config`. On PVE 8 that rotation and recovery path fails (safely: the old secret is untouched by the refused command; the pipe stores nothing). 9.3 lists the option | on a PVE 8 node: `pveum user token modify <user> <tokenid> --regenerate 1`. Suggested: say that PVE 8 needs a new token (Option B, or remove and add, with the ACLs checked) |

### Not run yet

Both nodes: the rest or all of the live suite, pool allowlists and CT 200, the `Pool.Audit`
refusal, suspend/resume and `pve_stop_task` of a running task, metrics, running tasks, `doctor`
and `doctor --online` (V-7), expired and regenerated tokens, `init`, `print-client-config`.
`token export` / `token bundle` is not built yet and is out of scope.

### Block 2: after the nodes came back (code `m6.1` at 2eddd3f)

The nodes returned as on-demand machines. Health checks and `doctor --online` with all three
lab configs on each node: 0 failures, 0 warnings. (This supersedes "Not run yet" above.)

**Live suite, PVE 8 node, complete:** all tiers, delete tests on, over-privileged token set:
**50 passed, 1 xfailed (F-2), 0 failed, 0 skipped, 9 min 6 s.** First full run on PVE 8. What
Proxmox did matched 9.2: rollback of a RAM-state snapshot starts the VM; rolling back a running
container leaves it stopped; a protected guest can be rolled back; Proxmox itself refuses DELETE
of running and protected guests; a lifecycle token can roll back and delete snapshots (D-01.3);
a stale digest is refused. `pve-lab.sh setup` rebuilt the two deleted guests.

**T-199 lab export and bundle, both nodes: pass.**

| Step | PVE 8 and PVE 9 nodes |
|---|---|
| `setup --dry-run --storage local` | refused (cannot snapshot containers) |
| `setup --dry-run` (default `local-lvm`, absent) | refused, lists the storages there |
| `setup --dry-run --storage labzfs`; `setup --storage labzfs` | dry run says nothing was changed; setup keeps the three tokens |
| `status` | fingerprints equal `doctor` D-15 on the workstation; expiry shown |
| `export` to a terminal (`ssh -tt`); redirected to a file; `ssh -tt` with a remote pipe | all refused, nothing written |
| `export --tier <each>` piped over `ssh -T` into `token import --from bundle`, then `doctor --online` | config, intent, CA and secret files 0600 in a 0700 directory; secret identical to the node's lab token; 0 failures, 0 warnings |
| same again without `--replace`; with `--replace` and no `--base-url` | refused (exit 3); replaced |
| bundle cut short; one line altered | refused (exit 4, sha256), no file written |

**Pool allowlists, PVE 9 node: pass**, with the first live guest outside the pool (CT 200, the
tokens given a temporary ACL on it).

| Case | Result |
|---|---|
| `Pool.Audit` removed while a server runs | next call `target_not_allowed`, lists empty (fails closed) |
| Start without `Pool.Audit`, `allowed_pools` set, each tier | exit 8, names `Pool.Audit` on the pool; `doctor --online` exit 8 with the same line; without `allowed_pools` it starts |
| CT 200 visible to the token, no allowlist (control) | all reads and lists show it |
| Range only; pool only; pool plus a range that includes 200 | five reads and nine mutations on 200 refused `target_not_allowed`, task status and log refused, `pve_stop_task` `policy_denied`; lists and task lists omit it; node access log: no request naming guest 200; guest unchanged, no new task |
| 200 in another pool, with and without `Pool.Audit` there | refused |
| Both pools listed (positive control) | allowed |
| 200 moved into the listed pool and out again, one session | allowed, then refused, on the next call |

**Tasks and metrics, PVE 9 node: pass.** Suspend and resume (`qmpause`, `qmresume`) and their
no-op repeats; on a stopped VM or a container VMID HTTP 500 as `outcome_unknown` (T162-9).
`pve_stop_task` aborted tasks **still running**, the node recording `received interrupt`:
`qmpause`, `qmstart`, `vzstart` (each held back by a lock on the node) and `qmshutdown`. This
closes the gap left by F8 (no `qmpause` had been caught in flight). `qmresume` does not wait for
the lock, so none was caught. `pve_list_tasks` lists a running task first; `errors_only` does not.
`pve_wait_for_task` times out cleanly. A lifecycle token is refused (`policy_denied`) another
token's running task. `timeframe=day`: 1440 points thinned to 500 over 24 h (T162-2 fixed).

### Block 3: the rest of M6 and the M6.1 commands, both nodes

**Pool allowlists and tasks, PVE 8 node: pass**, every row of the two PVE 9 descriptions in
block 2 (pool table, `Pool.Audit` refusal, CT 200, suspend/resume, `pve_stop_task` on running
`qmpause`, `qmstart`, `vzstart` and `qmshutdown` tasks, running tasks listed, another token's
task refused). One difference: on the PVE 8 node `timeframe=day` returns 70 points (about 34 h),
not 1440, so nothing is thinned or marked truncated.

**`doctor` and `doctor --online`, both nodes: pass.** The three lab configs: offline and online
0 failures, 0 warnings; `--json --strict` exit 0; no secret in any output.

**V-7, answered on both versions.** An expired token, a regenerated secret (PVE 9), a removed
token, a disabled user and a wrong secret all give HTTP 401 after about 3 to 4 s; the node's
proxy logs `access expired` for the expired one. `doctor --online` and the server both exit 7,
and D-21 says it cannot tell the causes apart. With a past expiry in the intent file, D-14 and
D-21 also say so. A stale file gives the D-15 fingerprint warning.

**V-1, answered on both versions.**

| Input piped over ssh into `token import` (secret never shown) | PVE 8 | PVE 9 |
|---|---|---|
| `token add --output-format json`, with `--base-url` | pass (`doctor` needs `ca_bundle` added: exit 5 until then) | pass, same |
| `token modify --regenerate 1` | option absent; empty pipe refused, old secret untouched | pass (JSON keys `expire`, `full-tokenid`, `privsep`, `value`) |
| the documented `remove && add` one-liner of `PROXMOX_SETUP.md` section 11 (T-223), `--replace` | **pass** | **pass** |
| table output, existing files without `--replace`, failed upstream command | refused (exit 4, 3, 4); nothing written or shown | same |

**T-223's claim that removing a token drops its ACLs: confirmed on both.** After `token remove`,
`pveum acl list` no longer shows the token's entries. The lines stay in `user.cfg`, `pveum`
warns `ignore invalid acl token`, and the next write drops them. A token added again under the
same ID has no privileges (`token user permissions` is empty; `doctor` D-19 warns, D-20 sees 0
guests) until the ACLs are set again. They are not revived.

**Over-privileged token:** `doctor --online` refuses it (D-18, exit 8) on both.

**`init` on a pty, both nodes: pass.** Read tier with the hidden prompt (secret not echoed,
files 0600); existing name refused; higher tier needs the typed phrase and an allowlist; wide
VMID range needs its phrase; input pasted ahead is discarded; Ctrl-C exits 130 and writes
nothing; differing second entry exit 4; bad CA path asked again; `--from pveum-json` over ssh
with questions on the terminal; `--non-interactive` writes read only; without a terminal it
refuses. (The read configs made with the tester's destructive-capable token were then refused
by `doctor` as over-privileged, which is correct.)

**`print-client-config`, both nodes: pass.** All five client forms, with and without
`--use-env`: the server started from exactly the printed command, arguments and environment
(40 tools at the destructive tier). Client programs themselves were not run.

### Findings added by blocks 2 and 3

| ID | Sev | Observed | Reproduce / note |
|---|---|---|---|
| T221-2 | Low | After a secret is regenerated, or a token removed and added again, `doctor --online` D-21 says "the secret has the fingerprint the intent file records: check the expiry, the user and token_id first". The fingerprint only shows that the file is the one imported, not that Proxmox still holds it, so the hint points away from the real cause (a stale secret) | regenerate or re-add a token, keep the old file, `doctor --online`. Suggested: name a later regeneration or re-creation in that line |
| T221-3 | Info | `PROXMOX_SETUP.md` section 11 says the ACL drop "has not been tried on a node". It has now, on both | update the sentence |

T221-1 is fixed by T-223; its PVE 8 rotation commands passed live.

**Live suite, PVE 9 node:** all tiers, delete tests on, over-privileged token set: **49 passed,
1 failed, 1 xfailed (F-2), 7 min 13 s.** The failure was the test's and the tester's:
`test_tasks_list_status_log_wait` took the newest task of a guest and required it to have
succeeded, and the newest was the `qmstart` the tester had just aborted with `pve_stop_task`.
It now takes the newest task that ended `OK` (test-only); that test passes on a rerun.

**Final state, both nodes:** the three tier tokens and their ACLs as handed over (`doctor
--online` 0 failures, 0 warnings for all six configs); all throwaway users, tokens, ACL entries
and the extra pool removed; no lock; the deleted guests rebuilt with `pve-lab.sh setup`; guests
9101, 9111, 9114 and container 200 running. Not tested: the client programs that
`print-client-config` targets, a cluster, and `token export` as a server command (the export
is `pve-lab.sh export`).

## Sprint 5 lab checks (2026-12-15): HA task types, backup and clone behaviour

Run by hand on a disposable lab, before `pve_create_backup`, `pve_clone_vm` and `pve_clone_container`
were built: PVE 8.4 and 9.3, single nodes for the backup and clone checks and two-node clusters for
the HA checks. The built tools were not run in this lab, so nothing in this section says the tools
themselves work on a live node; they were run later, see
[Sprint 5 wave 3](#sprint-5-wave-3-live-check-of-the-built-tools-2026-12-15). No addresses, IDs or
secrets appear.

**HA task types.** For an HA-managed guest (VM and container) the API starts tasks of type
`hastart`, `hastop` and `hamigrate`; the task ID is the guest VMID and the user is the caller. All
three were confirmed on both versions. A command-line `ha-manager migrate` or `crm-command relocate`
starts no `ha*` task: the cluster does the work with `qmigrate` or `vzmigrate` plus a shutdown and a
start task. `harelocate` was not produced by any operation tried, and its name was not found in the
Proxmox sources read. `hashutdown` exists only as a label in the web interface and nothing forks it.
A node reboot starts a node-level `stopall` task and a shutdown task per guest. An unobserved type is
not evidence of absence on other versions: the server keeps `harelocate` and `hashutdown` hidden
anyway, because every type that is not a listed guest type counts as node-level (docs/TOOLS.md).
Rebooting one node of a two-node cluster reset the other when it was the HA master (quorum lost).

**Backup (`vzdump`) behaviour the tool relies on.** The task type is `vzdump` and the ID is the VMID
for one guest (empty for a list). A second backup is accepted and queued on a node-wide lock, not
refused. With `remove=0` nothing is pruned (when the storage limit is reached the job fails and
removes nothing); without it, the same token can prune. A failed or stopped backup leaves its log
file but no archive. On PVE 9.3 one read of the running-task list as the token returned an empty
body that was not explained; it worked on PVE 8.4. It was not reproduced in more than 700 later reads
(wave 3, below).

**Clone behaviour the tool relies on.** The task types are `qmclone` and `vzclone`; the task ID is
the source VMID, never the new one. A clone needs `VM.Clone` on the source, `VM.Allocate` on the
target pool, `Datastore.AllocateSpace` on the target storage and, only when the source has a network
device, `SDN.Use` on the bridge; it is refused for `SDN.Use` before anything is created. A stopped or
failed clone is cleaned up by Proxmox. The copy keeps start-at-boot, tags, protection, description
and network settings; a container copy keeps the source's host name.

## Sprint 5 wave 3: live check of the built tools (2026-12-15)

Run on two disposable single nodes: **PVE 8.4.21** (kernel 6.8) and **PVE 9.3.1** (kernel 7.0), each
installed from the vendor no-subscription repository on a Debian image, with nested virtualisation
switched on so that test VMs ran with KVM. Code under test: the `sprint-5` integration branch at
c47b747, built as a wheel in a throw-away environment. Every check ran through the product's own
commands and tools, with TLS verification on throughout. The nodes held a file-backed ZFS pool,
directory storages of several kinds (backup only, backup plus guest content, no backup content, tiny
ones), a pool, guests with unusual names and lines, and one cloud-image VM with a running guest agent.
Both versions behaved the same in every item below unless noted. No addresses, IDs or secrets appear.

**Check A, setup from the guide.** Every command in sections 3, 4, 5, 6, 13 and 14 of
[PROXMOX_SETUP.md](PROXMOX_SETUP.md) ran unchanged, including the bridge-path `SDN.Use` grant, and
`init --from pveum-json` worked for all six tokens. `doctor --online` was clean for the three tier
tokens. Following sections 13 and 14 literally gave a backup or clone token that held only the extra
roles, and `doctor` then warned that the tier needs privileges the token lacks (D-19): the guide now
says the grants are in addition to the tier roles and `MCPNodeAudit`, and shows the node line. The
mixed-content warning (D-22) appeared for a storage that holds backups and disks. `SDN.Use` on the
bridge: no message; none held: the info line; on a whole zone: the warning; on `/sdn`, `/sdn/zones` or
`/`: refused (exit 8), with the zone warning also shown for the same grant.

**Check B, backup (`pve_create_backup`).** Succeeded for a stopped VM (stop mode), a running VM
(snapshot mode), a running container on ZFS (snapshot mode) and a running container on a directory
root (Proxmox falls back to suspend mode). The task log shows the pinned options only. With a real
guest agent in a cloud-image VM the freeze and thaw of the guest's file systems were issued and seen by
the agent; no guest clock call reached the agent on PVE 9.3.1. Refused with no request that changes
anything: a guest outside the pool, outside the VMID range or on another node; a storage that is not
listed, has no backup content or is under 5 percent free; a list or non-integer VMID; unknown
arguments. The per-guest cap counted per storage. `backup_busy` was returned with a running list job
and with a locked container; `busy_check_unavailable` with an unreadable task list (empty body, error,
null body, non-list); a second backup queued on Proxmox's own node lock when it was not refused.
`pve_stop_task` refused vzdump, qmclone and vzclone tasks with the fixed text. The empty task-list read
seen once on PVE 9.3 was not reproduced in more than 700 reads (idle, running, queued, during clones,
on both versions); the only request shape that returns no rows is `limit=0`.

**Check C, clone.** Succeeded for a VM (running, stopped, template source) and a container (stopped
source); a running container is refused before any request or question. Names, pool and storage were
as sent and the read-back passed. The warnings `onboot_copied`, `protected_copy`, `network_copied` and
`duplicate_hostname` appeared as designed. A source with a network device: without `SDN.Use` on the
bridge the call returned `permission_denied` with the fixed hint and nothing was created; with it the
clone worked; a template source worked without it. A locked source, a locked new number in the pool and
a concurrent clone of the same source gave `clone_busy`. A storage without enough space was refused
before the request; a filler that fills the storage during a container clone gave `clone_unverified`
with `storage_exhausted` and the fixed text on both versions. The confirmation question names the tool,
node, both numbers, storage, pool and template flag only, and a decline sends nothing. Audit records
carry tool, both numbers, storage, pool and task ID.

**Checks D and E, output scoping and token flows.** The list and config tools showed exactly the
guests in the pool and VMID range, matching the node's own list; long names, tags with `. _ + -`, a
60-character name and multi-disk and multi-NIC lines came through whole. MAC addresses, `serial`,
`mbps_rd`, `queues`, `trunks` and `ms-cert` were left out (the last was then added to the disk pattern,
below). `[unrecognised]` appeared for a container bind mount by host path and for an ISO file name with
a space, both as documented. The rotation pipeline of section 11 worked on both versions;
`--regenerate` is refused on PVE 8.4 and works on 9.3, as documented, and the remove-and-add path drops
the ACLs, as documented.

**Findings and what was done.** Three, none rated above Medium; all were found only by running the
built tools against a live node, and each was fixed or documented for 1.2.0.

| Finding | Severity | Disposition |
|---|---|---|
| The backup busy check could not see another user's running backup for a token without `Sys.Audit` on the node (Proxmox then shows a token only its own tasks), so the call went ahead without a warning | Medium | Fixed: a per-call probe of the node status; `pve_create_backup` is refused (`backup_check_blind`) when the token cannot see other users' tasks, the clone tools carry `busy_check_unavailable`, and start-up and `doctor` warn. The setup guide examples now include the node grant. Fixed and rechecked in the final live window (see below) |
| A clone onto a number held by a guest outside the token's pools was reported as `upstream_error` with the outcome-unknown text, although nothing had changed | Low | Fixed: the refusal is recognised narrowly and answered like any other unusable number (`target_not_allowed`), so the documented single answer is true for hidden guests. Rechecked in the final live window: true except for a VM clone onto a number held by a hidden container (see below and Known limits) |
| The disk pattern left out the EFI `ms-cert` option | Info | Fixed: added as a closed set of values; any other value stays left out |

Wording corrections that came from the run: the guest-agent lines in the docs now say that freeze and
thaw were observed on both versions, and that the PVE 9 guest clock step was not seen with a running
agent on PVE 9.3 (kept conditional); `[unrecognised]` now lists a volume name with a space; the
CHANGELOG "Tested on" section records this run.

**Not covered.** Clusters, HA-managed guests and Proxmox Backup Server storage were not tested with the
built tools. All lab machines and their storage were removed at the end of the window.

## Sprint 5 final live window (2026-12-15)

A second, shorter live window on two fresh disposable single nodes: **PVE 8.4.21** and **PVE 9.3.1**,
each installed from the vendor no-subscription repository on a Debian image, with nested
virtualisation on. Code under test: the `sprint-5` branch at fa9ed27, built as a wheel in a throw-away
environment. Every check ran through the product's own commands and tools (token import, `doctor`, the
stdio server), with TLS verification on throughout. Each node held a pool, two directory storages (guest
disks; backup only), a stopped VM, a template, a VM and a container outside the pool but inside the VMID
range, and a spare VM and container in the pool. Four throw-away tokens per node: a backup token
(tier lifecycle, `backup_tools`) and a clone token (tier destructive, `clone_tools`), each without and
with `Sys.Audit` on the node. Both versions gave the same result in every item. No addresses, IDs or
secrets appear.

**1. Busy-check probe.**
- A token without `Sys.Audit` on the node: the node status read answers 403 and `pve_create_backup`
  refuses with `backup_check_blind`. The node's access log shows only reads for that token and no
  request that changes anything. `doctor` shows the node-audit warning (D-18) and D-19 lists
  `pve_create_backup`.
- A token with `Sys.Audit`: the status read answers 200 and the backup of a stopped VM runs with no
  warnings.
- A running list job owned by another user: the token without `Sys.Audit` sees no running rows (only
  its own tasks) and is refused, with nothing queued; the token with it sees the job and gets
  `backup_busy`.
- A clone with the token without `Sys.Audit` succeeds and carries exactly one warning,
  `busy_check_unavailable`.

**2. Taken-number refusal.** A clone of a container onto a hidden container number, a VM clone onto a
hidden VM number, and a container clone onto a hidden VM number (hidden: outside the token's pools)
each gave `target_not_allowed` with the same text as an out-of-range number. One POST was sent, nothing
was created, and the audit line holds no Proxmox text. Proxmox answered with HTTP 500 and one of these
reason forms (numbers and node are placeholders):
- `CT <n> already exists on node '<node>'`
- `unable to create VM <n>: config file already exists`
- `VM <n> already exists on node '<node>'`

**3. Low finding, listed as a known limit.** A VM clone onto a number held by a hidden container is
not refused by Proxmox at once: it accepts the request and the task fails (`ok: false`,
`exitstatus: error`). Nothing is left behind; on PVE 8.4 the failure comes after the disk copy and
Proxmox removes the temporary disk. The tool reports the failed task and no other detail. This is
listed in the CHANGELOG under Known limits and a pre-check covering both kinds is planned for Sprint 6.

**4. Smoke.** The backup of a stopped VM and the clone of a template pass with the merged build, with
no warnings for the tokens that hold `Sys.Audit`.

**Teardown.** Every lab resource was removed at the end of the window and a sweep found nothing left
running. Nothing from this lab remains on the cloud account or on the test machine.

**Not covered.** Clusters, HA-managed guests and Proxmox Backup Server storage remain untested with the
built tools.

## Release provenance check (T-255, 2026-12-15)

Published `proxmox-mcp-0x9` 1.0.0, 1.1.0 and 1.2.0 (wheel and sdist, six files): PyPI hashes match the downloads, and `gh attestation verify --repo 0x9-ca/proxmox-mcp` (GitHub CLI 2.107, user-local) passes for all six, naming `release.yml` at the matching `vX.Y.Z` tag; the PEP 740 records on PyPI name the same repository, workflow and `pypi` environment with subject digests equal to the files. No failures. Not done: an independent cryptographic check of the PEP 740 signatures (only the record contents and digests were compared).

## Release verification run on 1.3.0 (T-280, 2026-12-16)

The text of "Verify a release" in `docs/RELEASING.md` was run as written against the published
`proxmox-mcp-0x9` 1.3.0, in a new empty folder, with GitHub CLI 2.107 (user-local).
- Step 1: `pip download proxmox-mcp-0x9==1.3.0 --no-deps -d .` gave the wheel; the sdist was taken
  from the URL in the package index JSON (`urls`). `sha256sum` gave
  `f3bc4584a004cac907ab386ccbe4c5615a7fa4e87150eb158d0a0d64b76d3163` (wheel) and
  `bd4f6182084b54405e9f540d2f2d6e5a741e1556cb2b41f0d664e9364434d1c2` (sdist); both equal the
  hashes the index JSON lists.
- Step 2: `gh attestation verify <file> --repo 0x9-ca/proxmox-mcp --signer-workflow
  0x9-ca/proxmox-mcp/.github/workflows/release.yml --source-ref refs/tags/v1.3.0` exited 0 for
  both files and printed nothing (no terminal). With `--format json` the certificate names the
  repository `https://github.com/0x9-ca/proxmox-mcp`, the ref `refs/tags/v1.3.0` and the signer
  `.github/workflows/release.yml@refs/tags/v1.3.0`.
- Negative run: the same command for the wheel with `--source-ref refs/tags/v1.2.0` exited 1 with
  `expected SourceRepositoryRef to be refs/tags/v1.2.0, got refs/tags/v1.3.0`.
- The PEP 740 record of the wheel (`/integrity/.../provenance`) names the repository, the workflow
  `release.yml` and the `pypi` environment.
- Step 3: the project name is `proxmox-mcp-0x9`.
- The documented command pins the workflow and the tag, so the earlier gap (a command that
  accepted any workflow of the repository) is closed.

Not done: an independent cryptographic check of the PEP 740 signatures (the record contents were read,
not verified); steps 4 and 5 (rebuild, SBOM). The command was run only with `gh` 2.107. The minimum
version the text names (2.68, the first with `--source-ref`; `--signer-workflow` is there from 2.51 and
`gh attestation` from 2.49) was read from the CLI's public source at the release tags, not tried.

## Sprint 6 lab window (2026-12-15 to 2026-12-16)

One window on two fresh disposable single nodes, **PVE 8.4.21** and **PVE 9.3.1**, built from the stock
image; no guest was ever started. Planned: 8.0 node-hours with a hard stop at 9.0. Held: **0.70**
node-hours (about 20 minutes per node, read from the cloud's own launch and terminate times). This
section is transcribed from the live-lab record of the window; the raw outputs are not in this
repository. No addresses, IDs or secrets appear.

**Block 0: label caps against what Proxmox accepts.** The API description of each node was read for
every capped field, and probes ran as root on throw-away guests. Both versions agreed unless noted.

| Field | Cap in the output | Longest value accepted or seen |
|---|---|---|
| Guest name | 64 | 300 (one DNS label over 63 is refused) |
| Container host name | 64 | 255 (the schema limit) |
| One tag | 32 | 200 |
| Number of tags | 16 | 40 |
| Container NIC `name` | 64 | 200 |
| `boot` | 128 | 135 for 20 devices, 212 for 31 |
| `cpu` | 128 | 151 (one CPU type, eight flags, the vendor and phys-bits keys) |
| `agent`, `machine`, `vga`, `startup`, `features` | 128 | 65, 29, 34, 25, 83 |
| `lock`, guest `status`, config tokens | 32 | 15, 9, 18 |
| `digest` | 64 (identifier) | 40 |
| Task `user` | 128 | 8; the status `user` of a token's task is the bare user |
| Task `id`, task ID | 128, 256 (identifiers) | 41, 97 |

An upper-case tag is stored in lower case under the default tag style and reads back as typed with
the case-sensitive style, on both versions. `boot` and `cpu` are the two fields where a valid value
is longer than the cap of this build. Not measured: `qmpstatus`, `running_machine` and
`running_qemu` (no guest ran); the longest `agent` and `cpu` strings of 9.3 (it has more keys than
8.4); pool ID, volume ID and node name limits (the Sprint 5 results stand).

**Block A: `GET /cluster/nextid` with `vmid`.** Five identities (root on the node, a token with no
ACL, the clone token without and with `Sys.Audit` on the node, a read-tier token); each number case
ran three times, each failure case once. Root asked on the node's own command line, the tokens
over HTTPS with verification on. Every answer was the same for all five identities and stable, on both versions.

- A taken number (a VM, a container or a template; in or outside the token's pools; in or outside
  the datacenter next-ID range; just created): status 400, an `errors` object with the key `vmid`.
  Only the text under that key differs between 8.4 and 9.3.
- A free number: status 200, and `data` is the same number as a JSON string, not an integer.
- A number outside the schema (99, 1000000000, not a number): the same status, reason and key as a
  taken number.
- A wrong secret or a removed token: 401 with an empty body. A stopped web service: no HTTP status.
- No privilege beyond a valid token is needed, so the read answers the same for guests the token
  cannot see. A permission-denied answer was never produced.
- No task and no change on the node from any of these reads. Without `vmid` (tried as root only)
  Proxmox answers the lowest free number; the server never sends that form.

**Block B: the clone pre-check through the product.** Code under test: the T-267 branch at 367a478,
built as a wheel in a throw-away environment and driven through `token import`, `doctor --online` and
the stdio server, with `allowed_pools` only and with `allowed_vmids` only, each for a clone token
with and without `Sys.Audit` on the node. The mutation limits were raised above their defaults for
the run. Results were the same on both versions.

- A clone onto a free number in range: one free-number read with `vmid`, then the clone request.
- A clone onto a number held by a visible guest of either kind, or onto the source's own number:
  `target_not_allowed`, no free-number read, no question, nothing created.
- A clone onto a number held by a guest outside the token's pools, all four kind combinations,
  including a VM onto a hidden container (the 1.2.0 known limit): the same fixed text after one read,
  no clone request, no disk copy, nothing created. The refusal texts were byte-identical. The audit
  lines were searched for the 8.4 wording and held none; the search did not include the 9.3 wording.
- With `allowed_vmids`, a number outside the range is refused before any read.
- The free-number answer replaced by a loopback proxy: 500 gives `upstream_error`, 403
  `permission_denied`, a timeout `upstream_timeout`, and a 200 whose value is not the number (an
  integer was sent) or is `null` the fixed `target_not_allowed` text. No clone request followed in any of them.
  (Later change: how the free-number answer is read and judged changed in Sprint 7; the text above
  describes the run as it was and is not rewritten. See the 1.3.0 and later change notes.)
- The request log of the run: every free-number request line carried `vmid=`.

**What this window does not show.**
- Block B ran the commit before the rule that tells a taken number from a failed read took its
  final form. The tested commit counted more refusals as "taken" than the merged code does; the
  merged rule (the form recorded in block A) is covered by tests whose answers are rebuilt from the
  recorded values (status, key and texts; not the bodies as received) and has not been run on a
  live node.
- The answers were taken on a direct connection to a single node.
- A real server error on the free-number read was not seen; it was injected.
- Two planned rows were not run: a token whose privileges withhold the answer (block A found no such
  privilege) and a token removed after the server started (the first read of the call fails first).
- The second guest check of `pve_create_backup` (T-258.1), the label caps, the tag filter and
  `dropped` were not exercised through the product on a live node in this window.
- Security ruled on this window on 2026-12-16 (the ruling is in the team's sprint records, not in
  this repository): the block A table is accepted as the live evidence for the free-number read,
  with the limits above as conditions; `boot` and `cpu` are to rise to 256 before the tag, or the
  docs are to say that valid values are shown cut; what the clone tools tell about a number held
  by a guest outside the scope is open until the repository owner decides. The ruling asks for one
  more short window for the rows not run; none has been started.

**Teardown.** Both nodes and every lab resource were removed at the end of the window; a sweep of
every enabled region found nothing left running.

**Not covered.** Clusters, HA-managed guests and Proxmox Backup Server storage remain untested with the
built tools.
