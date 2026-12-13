# T-152 pre-review: rulings and merge conditions for Sprint 1 (M6, v1.1)

Reviewer: Security Engineer. Date: 2026-12-12. Base: branch `m6` @ `fbad4db`
(D-23 included), code of v1.0.0 plus the Sprint 1 planning records.
SRs: SR-06, SR-07, SR-09, SR-10, SR-11, SR-12, SR-13, SR-14, SR-15, SR-18, SR-24,
SR-25, SR-29, SR-31, SR-35, SR-37 and the new SR-41 and SR-42.

**Status:** no M6 code exists, so nothing is exploitable today. This file is the
gate for T-153, T-154 and T-156 (PO answer 2). T-155, T-157 and T-158 may start in
wave 3 but must follow sections 2, 4 and 5. Everything below was checked by reading
`src/` on `m6` or by running the existing code in a throw-away rig (section 7); PVE
behaviour that only the lab can show is listed in section 8 and is **not** assumed.
Nothing was run against the lab.

**Numbers assigned:** NEW SR-A is **SR-41** (pool-scoped allowlist), NEW SR-B is
**SR-42** (stop-task scope). Both are in `SECURITY_REQUIREMENTS.md` on this branch
(section 6 lists the existing SRs that were amended). The pools and stop-task QA
stories (T-160, T-161) can start from those texts.

## 0. Findings by severity

| ID | Sev | Where | Finding | Ruling |
|----|-----|-------|---------|--------|
| F-1 | High | `guards.py`, `policy.py`, `audit.py` | The first mutating tool with a UPID argument (`pve_stop_task`) hits **three gaps in today's code** (reproduced, section 7): the guard locks `node=pve1`, not the guest, so a stop-task and a reboot of the same VM run together; a node-level task reaches the handler when no VMID allowlist is set; the audit record shows `args.upid = "<UPID>"` and no guest in `target`. | K-4, K-8, K-9: all three MUST be fixed in T-156 (they live in shared code). |
| F-2 | High | `filter_by_allowlist`, `build_page`, per-node lists, `list_storage_content` | Pool scoping cannot be added the way the backlog words it ("applied by `check_targets` and `filter_by_allowlist`"). Both helpers are synchronous and have no client; per-node lists (`/nodes/{n}/qemu`) carry **no `pool` field**; `list_storage_content` filters by its own helper; a list helper that is simply not given a pool source would silently skip the check (**fail-open**). | P-6 to P-9: one per-call guest snapshot, helpers that raise instead of skipping, a hand-kept table of every tool's pool treatment. |
| F-3 | High (process) | T-153 / `tests/security/mcp_surface*.golden.json` | "Golden-first" is not possible as worded. The surface goldens hold each tool's **description and input schema** (`inputSchema`, `annotations`), which come from the tool code. The three files cannot be written before the tools are declared. | C-9: T-153 declares all eight tools with the final descriptions and signatures of section 5.4 and stub handlers; tool stories fill in the bodies and must not change the surface. |
| F-4 | High | `tests/security/test_registry_golden.py:176` | The Security-owned invariant "DELETE must be destructive tier" fails for `DELETE /nodes/{node}/tasks/{upid}` at lifecycle tier (the tier the backlog gives `pve_stop_task`). A regenerated golden alone would not pass. | Decision: keep the tool at `lifecycle` and add **one named exemption** (`task_stop`), C-4. Rationale in K-1. |
| F-5 | Medium | BACKLOG T-159 | The proposed signature `pve_list_cluster_resources(type, node?, include_untrusted_text?)` makes free text a **per-call argument the model controls**. SR-24 makes it operator configuration. | R-6: no such argument. |
| F-6 | Medium | `policy.py` `_call` | Between the allowlist check (step 2) and the request lie the rate limiter, the guard, **the human confirmation** (up to 120 s in the in-call era) and the audit write. A pool membership check done once at step 2 is stale for a destructive call. | P-10: re-check after the last step that can wait, immediately before the request. |
| F-7 | Medium | BACKLOG, `planning.md`, T-163 AC | Totals "22 / 33 / 40" are wrong. At tier `lifecycle` the server registers 22 read + 12 lifecycle tools = **34**. Today's golden has 17 / 26 / 32; the arithmetic is +5 / +8 / +8. The T-163 pass criterion ("40 / 22 / 33 / 40 everywhere") would fail correct docs and pass wrong ones. | Correct to **40 tools; 22 / 34 / 40 at read / lifecycle / destructive.** |
| F-8 | Medium | `endpoints.py` `_NEVER_PARAMS`, golden `_NEVER_PARAM_KEYS`, `_MUST_PIN` | `statestorage` and `nocheck` are not on either never-list and `todisk` is not in the "must pin" table, so a later edit could allow a suspend to storage and the independent golden test would not notice. | S-3, C-5. |
| F-9 | Medium | pending output | A pending row has a field named `key` in PVE; `FORBIDDEN_NAMES` in `test_output_models.py` bans `key` and a second allowlist for `pending` would be a second code path that can forget a field (backlog risk 4). | R-9: build the pending output by running the **existing** `config_input` on the current values and on the pending values. |
| F-10 | Low-Medium | `privcheck.py` | With `allowed_pools` set and guest privileges granted on `/`, `/vms` or another pool, the allowlist is the only control; today nothing says so at start-up. | P-14 (SHOULD, warning). |
| F-11 | Low | `server.py` `locate_guest` | It calls `/cluster/resources` without a correlation ID, and returns only the node. Pools need node and pool from the same row. | P-5. |
| F-12 | Low | `validation.PoolId` | PVE 8.1+ has nested pools (`a/b`). `PoolId` refuses `/`, so a guest in a nested pool is never in scope, even if its parent is listed. | P-4: accepted and documented; exact match only. |
| F-13 | Info | `endpoints.py` | A stray `GET /cluster/resources` with no `type` returns everything including pool entries (with comments) and SDN. The registry cannot say "param required". | R-5: the tool always sends `type`; a test pins the query. |

No finding is a vulnerability in v1.0.0. F-1, F-2, F-4 and F-6 are design faults
that would become exploitable the moment the stories are built as written.

## 1. Pool-scoped allowlists (T-154, SR-41)

### 1.1 Semantics

- **P-1 MUST: intersection across lists, any-of within a list.** A guest is in scope
  only if `allowed_nodes` admits its node (when set) **and** `allowed_vmids` admits
  its VMID (when set) **and** its pool is one of `allowed_pools` (when set).
  Union is refused: with a union, adding a list *widens* the server, a
  configuration mistake becomes more access, and it would be the only list pair that
  behaves that way. `allowed_nodes` and `allowed_vmids` are already an intersection
  (`policy.check_targets` rejects on either). A config of `allowed_vmids = 100-109`
  plus `allowed_pools = ["prod"]` means "VMs 100 to 109 that are also in prod".
- **P-2 MUST: config.** `allowed_pools` is a list of SR-07 pool IDs, file and
  environment (`PROXMOX_MCP_ALLOWED_POOLS`, comma separated, like the other two).
  Unset = no pool restriction. An empty list is a start-up error (same wording rule
  as `_node_list`: "must not be empty (omit the key to allow all)"), as is an entry
  that is not a `PoolId`, or more than the existing list maximum (1024). Duplicates
  collapse. The value is frozen (SR-14). `extra="forbid"` already refuses the key on
  v1.0.0 servers.
- **P-3 MUST: nothing else is pool-scoped.** Node reads (`pve_list_nodes`,
  `pve_get_node_status`, `pve_get_cluster_status`), `pve_list_storage` and the
  `storage` and `node` kinds of `pve_list_cluster_resources` have no pool. They stay
  governed by `allowed_nodes`. Documentation must say "pool scoping is not node
  scoping": a token with `Sys.Audit` on `/nodes/pve` still sees that node.
- **P-4 MUST: exact match.** A pool name is compared with `==` against the
  configured set, case-sensitive, after the **raw** upstream value passed
  `PoolId` (SR-06, no NFKC). No prefix, substring, case folding or `a/b` parent
  matching. A guest in `mcp/web` is not in `mcp`. Nested pools are therefore out of
  scope for v1.1 (F-12); the PVE ACL on `/pool/mcp` propagates to them, the server
  does not, which fails safe. A pool value that does not pass `PoolId` means "not
  in any allowed pool": the guest is refused or dropped, **without** a
  security-event flag (a nested pool is legal PVE state, not an attack) and without
  echoing the value.
- **P-5 MUST: one source.** Membership is the `pool` field of the guest's row in
  `GET /cluster/resources?type=vm`. No `GET /pools`, no `GET /pools/{poolid}`, no new
  endpoint, no new privilege (see 1.4). The existing `locate_guest` becomes one
  call that returns the **node and the pool of the same row** (duplicate VMID rows
  stay `UpstreamDataError`, T65-7; a non-integer VMID row is ignored as today), and
  passes the correlation ID. The `PolicyClient` protocol changes; the test doubles
  (`NoClient` in `test_guards_dev.py` and others) need the new method.

### 1.2 Resolved per call, never cached

- **P-6 MUST.** "Never cached" means: no state that outlives the tool call. No TTL,
  no `lru_cache`, no attribute on `Policy`, `ServerClient`, `ProxmoxClient` or
  `Settings` that remembers a guest, a pool or a VMID-to-pool map. A per-call
  snapshot object created at the start of the call and handed down through
  `ToolEnv` is allowed and is the intended shape: one `/cluster/resources` read per
  call serves the target check, the list filter and the node/pool cross-check of
  that call. The mutation re-check (P-10) takes a **new** snapshot. Cost: 1 read per
  read call, 2 per mutating call, plus today's `locate_guest` read is folded into
  it, not added. This answers backlog risk 1 and open question 1: **accepted**, with
  these bounds. The reads are not rate-limited (SR-17 counts mutations) but are
  bounded by `max_concurrent_requests` and the 4 MiB cap; on a cluster whose
  `type=vm` answer exceeds the cap every pool-scoped call fails closed with
  `upstream_error: response too large` (documented; the operator raises
  `max_response_bytes`).
- **P-7 MUST: fail closed, in every case.** A pool-scoped call is refused with no
  request to the guest's path if the snapshot cannot prove membership:

  | Situation | Result |
  |---|---|
  | `/cluster/resources` fails (timeout, 5xx, 401, 403, TLS, too large, bad JSON) | mapped error (`upstream_*`, `permission_denied`), **never** an allow and never a fallback to "node and VMID only" |
  | No row for the VMID | `target_not_allowed` (same answer as out-of-scope, so the reply does not tell the model whether a guest exists outside its scope; today `NotFound` would) |
  | More than one row for the VMID | `upstream_invalid_data` (T65-7) |
  | Row without `pool`, or `pool` null | `target_not_allowed` |
  | `pool` fails `PoolId`, or is not in the set | `target_not_allowed` |
  | Resolved node differs from the `node` argument | `target_not_allowed` (SHOULD; one read already made it free) |

  The message is the fixed one. It never contains the guest's pool, the configured
  pool names or the VMID's other attributes (A4). A refusal before a mutation is
  audited once as `denied`/`error` by the existing `audit.refused` path (nothing
  new needed); no `attempt` record, no quota use, no guard slot.
- **P-8 MUST: the moved guest.** Between two calls, a guest moved into or out of a
  pool is decided by the next call's snapshot (that is the point of no cache).
  Within one call the snapshot is consistent: a list shows what the single read
  showed. A guest that leaves the pool **during** a `wait=true` is irrelevant: the
  mutation was already sent.

### 1.3 Race between the check and the mutation

The window is longer than the backlog assumes. Order in `Policy._call`: unknown
arguments, tier, `check_targets` (the pool read), echo guard, rate limiter, guard,
**confirmation** (in-call era: the human may take up to 120 s), audit `attempt`,
handler. In the 2026-07-28 era the answered call is a new call through every step,
so only the in-call era and the few steps after the last check matter.

- **P-9 MUST: every list helper fails closed, not open.** `filter_by_allowlist`,
  `build_page` and the hand-made filters (`tasks._task_vmid` path,
  `storage._vmid_visible`) are the only places a list is cut. Rule: if
  `settings.allowed_pools is not None` and a helper is given guest-bound rows (it has a
  `vmid_of`/`vmid_key`, or its own VMID test) but no pool source, it **raises**
  (`InternalError`-class programming error), it does not skip. A new list tool that
  forgets the pool therefore fails its first test instead of leaking. Per-node lists
  (`/nodes/{n}/qemu`, `/lxc`) have no `pool` field: under `allowed_pools` the helper
  looks the row's VMID up in the call's snapshot; a VMID missing from the snapshot, or
  one whose snapshot node differs from the row's node, is dropped. `total` counts
  what survived the filter (SR-13). Storage content: a volume with a `vmid` is
  checked like a guest row; a volume of a guest-owned content type without `vmid` is
  dropped (as `_vmid_visible` does for the VMID list today); ISO, template and
  snippet volumes pass. Task lists: rows go through `upid_guest_vmid` then the
  snapshot; a node-level task is dropped.
- **P-10 MUST: re-check immediately before the request.** For every mutating tool,
  after the last step that can wait (guard, confirmation) and before the audit
  `attempt`, `Policy` runs the pool check **again with a new snapshot**. If it fails:
  `denied`, guards released, zero requests to the guest's path. This is the only
  protection for a destructive call whose human accepted "delete vm 105" while the
  guest sat in the allowed pool. Test: the fake changes the pool after the question
  is answered; the DELETE is never sent.
- **P-11 Residual, accepted.** After the re-check there is one round trip and one
  audit write before the request (milliseconds). Who can change a guest's pool: a PVE
  user with `Pool.Allocate` on the pool path (an administrator or another
  automation), or a creator with `VM.Allocate` on the pool at creation. Not the
  model (every `/pools` write is on the endpoint denylist, `_WRITE_PATTERNS`), not a
  guest or tenant. If the token's ACL is granted on the pool path (SR-35, the
  documented setup), a guest that has left the pool is **not covered by the token's
  ACL any more** and Proxmox answers 403 (the lab report shows the same effect for a
  deleted guest, F-5), so the residual exists only where the token has guest
  privileges outside the pool. T-154's documentation says so. `/cluster/resources` is
  also Proxmox's own cache: pool membership comes from `user.cfg`, runtime status can
  lag a few seconds; both are Proxmox's view and are accepted as such.
- **P-12 MUST: the tools that must change** (the QA sweep and the table in T-160
  use this list; a new tool needs a row):

  | Tool | Pool treatment |
  |---|---|
  | `pve_get_vm_status/config`, `pve_get_container_status/config`, `pve_list_snapshots`, `pve_get_vm_metrics`, `pve_get_container_metrics`, `pve_get_vm_pending`, `pve_get_container_pending` | guest target: `check_targets` |
  | `pve_get_task_status`, `pve_get_task_log`, `pve_wait_for_task`, `pve_stop_task` | `vmid_from` UPID guest: `check_targets`; node-level task refused when pools are set (P-13) |
  | all eight `pve_{start,shutdown,stop,reboot}_{vm,container}`, `pve_suspend_vm`, `pve_resume_vm`, `pve_create_snapshot`, the six destructive tools | guest target: `check_targets` and the re-check (P-10) |
  | `pve_list_vms`, `pve_list_containers` (both forms), `pve_list_tasks`, `pve_list_storage_content`, `pve_list_cluster_resources` (`type=vm`) | list: filter by snapshot (P-9) |
  | `pve_list_nodes`, `pve_get_node_status`, `pve_get_cluster_status`, `pve_list_storage`, `pve_server_status`, `pve_list_cluster_resources` (`storage`, `node`) | not guest-bound: unchanged |

  A hand-kept fixture (like `tests/fixtures/tier_tools.json`) lists the four groups
  and a test asserts the union equals the registry's tool names, so a new tool forces
  a decision.
- **P-13 MUST: `vmid_from` returning `None`.** Today `check_targets` refuses a
  node-level or multi-guest task only when `allowed_vmids` is set
  (`policy.py` step 2). With `allowed_pools` set it must refuse as well (a task with
  no guest has no pool). `pve_stop_task` refuses it in every configuration (K-4).
  `pve_list_tasks` drops it.

### 1.4 Token privilege and the SR-37 check

**Correction (2026-12-13, [T-162-rulings.md](T-162-rulings.md)):** `pool` is *not* shown
for `VM.Audit` alone; it needs `Pool.Audit` on the pool. The `pool`-field statement and the
"SR-35's role table is unchanged" statement below are superseded.

- `GET /pools` returns the pools the user holds `Pool.Audit` on; `GET /pools/{id}`
  needs `Pool.Audit` and returns members **and the pool comment (free text)**.
  SR-35 grants neither, SR-37 accepts `Pool.Audit` (optional, no finding), and v1 has
  no tool that needs it. **Ruling: the server never calls `/pools`.** `/pools` is not
  added to the registry (a `GET /pools/{poolid}` template would also be refused by
  the "unexpected placeholder" denylist pattern, so it would take two deliberate
  edits). The `pool` of a guest row in `/cluster/resources` needs only the `VM.Audit`
  that makes the guest visible (schema: "pool name for types pool, qemu, lxc";
  **not yet seen live**, section 8). If it were missing, every guest would be refused
  (fail closed), never allowed.
- **No new privilege in M6.** SR-35's role table is unchanged: `VM.PowerMgmt`
  already covers suspend and resume with `todisk=0`, a task of the token's own is
  stopped without a privilege, and `VM.Audit` covers `rrddata`, `pending` and
  `cluster/resources`.
- **P-14 SHOULD: SR-37 warning.** When `allowed_pools` is set, `check_privileges`
  adds a WARNING (not a refusal) for any guest privilege (`VM.*`) granted on `/`,
  `/vms`, `/vms/<id>` or `/pool/<p>` with `p` not in the set: "the Proxmox ACL is
  broader than the pool allowlist; the allowlist is the only control." Rationale:
  the documented ACL on `/pool/<pool>` is what makes P-11 harmless. Needs
  `check_privileges` to take the pool set; may land after T-154 as a follow-up
  without blocking the gate.
- **Status output:** `pve_server_status` and `Settings.startup_summary` show
  `pools_restricted` and the **count** of pools, as for nodes and VMID ranges. Never
  the names.

### 1.5 Interaction with the existing allowlists

- A VMID target without a `node` target and `allowed_nodes` set is located through
  the same snapshot, not a second read.
- Optional targets (D-14): a list called without `vmid` is cut by the filter (P-9).
- `pve_list_tasks(vmid=...)` and `pve_list_storage_content(vmid=...)` are targets: the
  explicit VMID is checked first, then the rows are filtered anyway (the row filter
  is the only protection for a row whose VMID differs from the argument).

## 2. Suspend and resume (T-155)

### 2.1 What PVE does (from the PVE API; confirm items in section 8)

`POST /nodes/{node}/qemu/{vmid}/status/suspend` pauses QEMU (`stop` on the monitor).
With `todisk=0` nothing is written: the guest's RAM stays in host memory and the
guest is `paused`. With `todisk=1` the VM state is **written to a storage volume**
(`statestorage`) and the VM powers off; that needs `Datastore.AllocateSpace`
(never granted, SR-35) and leaves RAM contents (keys, secrets, page cache) in a
file on shared storage that outlives the VM. `POST .../status/resume` continues a
paused VM. `skiplock` and `nocheck` are root-only options. Both return a UPID
(`qmsuspend`, `qmresume`).

### 2.2 Rules

- **S-1 MUST: tier `lifecycle`**, privilege `VM.PowerMgmt` only, annotations
  `readOnly=false, destructive=false, idempotent=true, openWorld=false` (a pause
  loses no data and is no more disruptive than `pve_shutdown_vm`, which has the same
  hints). No elicitation and no `confirm`: SR-16 is for the `destructive` tier;
  `pve_stop_vm` (a hard power-off, `destructiveHint=true`) already sets the precedent
  that lifecycle tools are not confirmed.
- **S-2 MUST: VM only.** No `pve_suspend_container`, no `pve_resume_container`. The
  `/lxc/{vmid}/status/suspend|resume` endpoints (CRIU) stay on the denylist and a test
  proves it (C-3). The descriptions say containers are not supported (section 5.4).
- **S-3 MUST: pinned parameters.** `QEMU_SUSPEND` allows exactly `todisk` and pins it
  to `0`; `statestorage`, `skiplock`, `nocheck` and `statefile`/`stateuri` are not
  parameters and are added to `_NEVER_PARAMS` (`statestorage`, `nocheck` are new) and
  to the independent `_NEVER_PARAM_KEYS` in `test_registry_golden.py`; `todisk`
  joins `_MUST_PIN` (value 0). `QEMU_RESUME` allows **no** parameter. The wire is
  `POST .../status/suspend` with form body `todisk=0`, and `POST .../status/resume` with
  an empty body (`Content-Length: 0`). A model-supplied `todisk`, `skiplock` or
  `statestorage` is refused as an unknown argument (SR-09) and never reaches the wire.
- **S-4 MUST: reuse `declare_power_tool`.** One required `node` and `vmid`, `wait`
  and `timeout_s` like the power tools (C-18 of T-090). The UPID goes through
  `TaskRef.from_upstream(upid, node=node, vmid=vmid)` and `TaskTracker.follow`;
  the audit record carries it on success, failed wait and cancellation (G-1, G-2).
  Task types are not pinned (HA-managed guests are believed to return `ha*`).
- **S-5 Lock behaviour.** Proxmox refuses suspend while the guest holds a config
  lock (backup, snapshot, migrate) unless `skiplock`, which is never sent. For
  resume the lock rule is believed to be the same but is **unverified** (section 8):
  a resume during a `backup` lock may be allowed. The server adds no pre-check read
  (it would only add a TOCTOU) and does not decide on the guest's `qmpstatus`.
  Proxmox's lock is the defence against resuming a guest that is mid-migration or
  mid-snapshot; this is why `skiplock` and `nocheck` must stay out of the registry
  (F-8). The per-guest server lock (T-084) covers only this process's own calls.
- **S-6 MUST: no claims about state.** The descriptions say "ask Proxmox", state
  that nothing is written to storage, and never claim the guest is now paused or
  running (C-22 of T-090). A hibernated guest created elsewhere (`lock: suspended`)
  is not touched by these tools; `pve_start_vm` on such a guest already resumes it
  from its saved state (unverified, section 8) and is unchanged.
- **S-7 Refuse and prove** (section 6.2): LXC paths, any `todisk` other than 0,
  `statestorage`, `skiplock`, unknown arguments, tier `read`, an out-of-allowlist
  node, VMID or pool.

## 3. Stop a task (T-156, SR-42)

### 3.1 Tier and annotations (answers AC question 3)

**Tier `lifecycle`, `destructiveHint=true`, `idempotentHint=true`, no elicitation.**

- **K-1.** `lifecycle` is right: a lifecycle token can already hard-stop the guest
  (`qmstop`), which is a bigger effect than aborting a start, shutdown or reboot, and
  the type list (K-3) excludes everything that destroys or rewrites data. An endpoint
  in the `destructive` tier would make the tool need a human confirmation and the
  destructive token, which the story does not intend. `destructiveHint=true`
  keeps clients asking, as for `pve_stop_vm`. The cost is one exemption in the
  Security-owned registry invariant (F-4, C-4): `DELETE` is allowed below
  `destructive` for the single endpoint `task_stop`. The exemption names the endpoint
  ID, the exact template and the tier, so it cannot be widened by accident.
- **K-2 MUST: the request.** Exactly `DELETE /nodes/{node}/tasks/{upid}` with no
  query and no body; one request; never retried (only GET is retried, `client.py`).
  The endpoint takes no parameters. The response body is **ignored** (PVE returns
  null) and never echoed; any 2xx means "Proxmox accepted the request". It does not
  go through `start_task`/`send_task` (no UPID comes back).

### 3.2 What may be stopped

- **K-3 MUST: exact type allowlist** (the "proposed" list is confirmed, plus an
  explicit refusal list). Allowed `task_type`: `qmstart`, `qmshutdown`, `qmreboot`,
  `qmsuspend`, `qmresume`, `vzstart`, `vzshutdown`, `vzreboot`. Everything else is
  refused, including an unknown, empty or future type. In particular refused:
  `qmstop`, `vzstop` (aborting a hard stop gains nothing and leaves the process
  state unknown), `qmsnapshot`, `vzsnapshot`, `qmdelsnapshot`, `vzdelsnapshot`,
  `qmrollback`, `vzrollback` (a half snapshot or rollback leaves a lock and a
  broken guest), `qmdestroy`, `vzdestroy`, `imgdel` (half-deleted disks), every
  `ha*` type (the CRM would reissue it), `vzdump`, `qmclone`, `qmrestore`,
  `vzrestore`, `qmigrate`, `vncproxy`/`vncshell`/`termproxy`, and every node task
  (`aptupdate`, `startall`, `stopall`, `srv*`, `download`, ...). The match is a
  frozenset lookup of the **raw** UPID `task_type` (already `[a-z0-9_.-]{1,64}`), no
  prefix match, no regex. Widening the list (M7 may want `vzdump`, `qmclone`,
  `qmrestore`, `vzrestore`) needs a new Security review with a case-by-case analysis
  of what half completion leaves behind; the list lives in one module constant that
  the registry golden test does not see, so it gets its own pinned test (K-12).
  Reasoning per allowed type: the worker holds the guest's lockfile, not a config
  lock (suspend with `todisk=0` takes none), so killing it releases the lock with
  the process and leaves no `lock:` key behind (unverified, section 8). A killed
  start can leave a QEMU that did start (visible in `status`); a killed shutdown
  leaves the guest running; a killed reboot can leave the guest stopped. All three
  are lifecycle states the operator can read and fix.
- **K-4 MUST: guest tasks only, in every configuration.** The UPID `id` field must be
  digits naming one valid VMID (`task_guest_vmid`); a node-level task (empty or
  non-numeric id), a multi-guest task and a non-string are refused **even when no
  `allowed_vmids` or `allowed_pools` is set**. Today
  `Policy.check_targets` lets a `None` through when no VMID allowlist is set (reproduced,
  section 7), so the extractor result needs a "guest required" flag on the tool
  declaration (or an equivalent check at step 2). The refusal happens at step 2, not
  in the handler: one `denied` record, no quota used, no guard taken.
- **K-5 MUST: own tasks only.** The UPID `user` field must equal the configured
  `token_id` exactly (`user@realm!tokenid`, case-sensitive, no normalisation) or the
  call is refused with zero requests. Proxmox enforces the same rule itself (a task
  of another user needs `Sys.Modify` on `/nodes/<node>`, which SR-35 never grants and
  SR-37 refuses at start-up), so on a correctly configured token the local check
  changes nothing. It matters under `allow_overprivileged_token = true`, where a
  token with `Sys.Modify` could otherwise abort an administrator's task or another
  tier's token's task. Note the consequence: a lifecycle token cannot stop a task
  started by the destructive-tier token, nor by a person in the GUI; documented.
  A 403 from Proxmox (a case the local check does not see) is returned as
  `permission_denied`.
- **K-6 MUST: node and allowlists.** The UPID node must equal the `node` argument
  (SR-07; `TaskRef.from_argument`); the `node` is checked against `allowed_nodes`
  (declared target); the UPID's guest VMID is checked against `allowed_vmids` and, with
  pools set, the guest's pool is resolved from the snapshot (SR-41) and re-checked
  before the request (P-10). A UPID whose guest has since disappeared from
  `/cluster/resources` is refused in pool mode (fail closed). SHOULD: the node
  equality is checked at step 2 as well (a single `denied` record, no quota). The
  handler repeats it as its first statement before `record_upid` and before any
  request; as it is today (`build_path` raises) the failure is audited `error`, not
  `denied`, and uses one unit of the rate budget.
- **K-7 MUST: size.** A UPID longer than 256 characters (`SHORT_TEXT_MAX`) is refused
  before the request, so the audit record and the result never carry a clipped UPID
  (the audit `VALUE_MAX` is 256 and would cut it).

### 3.3 Lock, audit, result

- **K-8 MUST: lock on the guest.** The mutation guard keys on `vmid=<VMID of the
  UPID>`, the same key every other mutating tool uses for that guest, not on the
  node. A stop-task for guest 100 conflicts with an in-flight `pve_reboot_vm` for 100
  in this process (refused, no queueing), and two stop-tasks for different guests on
  one node do not block each other. Consequence for the documentation (and the tool
  description): a `wait=true` call holds the guest's slot until it returns (at most
  `timeout_s`, cap 300 s), so a task you may need to abort should be started with
  `wait=false` or watched with `pve_wait_for_task`.
- **K-9 MUST: audit.** The attempt record carries the **UPID being aborted** as text
  in `args.upid` (today `_clean_value` writes `"<UPID>"` for the dataclass: fix by
  converting `UPID` arguments to their raw string in `Policy._call` or in
  `audit._clean_value`) and the guest in `target` (`node=pve1 vmid=100`; the target
  label today lists only declared targets). `env.record_upid(upid.raw)` is called
  before the request so every outcome record carries `upid` (it is the aborted task,
  and `AUDIT_LOG.md` says so). `success` means Proxmox accepted the request, not that
  the task has ended.
- **K-10 MUST: no claim of success.** The result is `{task: {upid, node},
  stop_requested: true}` plus `_notice`. It must not say "stopped", must not poll,
  and has no `wait` or `timeout_s` parameter. The description says the task may
  still be running when the call returns. The only parameters are `node` and `upid`.
- **K-11 MUST: outcome unknown.** A DELETE that timed out, lost the connection,
  was answered 5xx, or returned an unparseable or oversized body is
  `outcome_unknown: true` through the existing `CallScope` (only 400/401/403/404 and
  failures before sending are certain). The tool never retries and never turns an
  unknown outcome into a success. The model's next step is `pve_get_task_status`. A
  500 "task not found / not running" for a task that ended just before is expected
  and harmless (the call is idempotent); it is an error with the unknown-outcome
  message, not a success.
- **K-12 MUST: pin the list.** A test compares the allowed-type constant with a literal
  copy of the eight names (not imported) and fails on any addition.

### 3.4 UPID facts (the "code read" the PO asked for in answer 4)

From `validation.py` and `task_tracker.py`: `UPID.parse` takes
`UPID:node:pid:pstart:starttime:type:id:user:` with `type` `[a-z0-9_.-]{1,64}` and
`id`, `user` printable ASCII without `: / % \` or space (so a PVE-escaped `\x3a` in a
field is **not** parsed and the task is unreachable, which fails safe).
`task_guest_vmid` accepts only an `id` of ASCII digits (a storage ID starts with a
letter, a replication job id has a hyphen, a service name is a word, so none is
mistaken for a guest) and raises for a number outside 100..999999999. `policy`'s
`vmid_from` runs the extractor on the parameter and refuses on any exception.
PVE starts the eight allowed types as `fork_worker('<type>', $vmid, $authuser, ...)`,
so `id` is the VMID (from PVE source knowledge, **to be confirmed live for each type**,
T-162 group 5). `vncproxy`, `vzdump` (single guest) and `imgdel` also carry a VMID,
which is exactly why the **type list**, not the numeric id, is the control. The user
field of a token task is the full token ID (`mcp@pve!ops` in `docs/AUDIT_LOG.md`).

## 4. The five read tools (T-157, T-158, T-159)

All five: tier `read`, `readOnly=true, destructive=false, idempotent=true,
openWorld=false`, endpoints of tier `read` (a `read` tool can only reach `read`
endpoints, G-4), privilege `VM.Audit` (cluster resources: none beyond visibility).
Guest tools declare required `node` and `vmid` targets (SR-12, SR-41).

- **R-1 `rrddata`.** `GET /nodes/{node}/{qemu|lxc}/{vmid}/rrddata` with `timeframe` and
  `cf`, two endpoint IDs (separate templates, not `{type}`). `_PARAM_RULES` gets
  `timeframe` = enum `hour, day, week, month, year` and `cf` = enum `AVERAGE, MAX`
  (no `decade`, which PVE 9 may add; no other value). The tool parameters are
  `Literal`s of the same values with defaults `hour` and `AVERAGE`. The registry must
  not contain `GET .../rrd` (the PNG graph endpoint, its own parameters including a
  free-form `ds`): the golden invariant forbids a template ending in `/rrd` (C-6).
- **R-2 output model, metrics.** One record per point with **numbers only**: `time`
  (int, ge 0) and the allowlisted series (`cpu`, `maxcpu`, `mem`, `maxmem`, `disk`,
  `maxdisk`, `diskread`, `diskwrite`, `netin`, `netout`), each `float | null`. No
  string field, so no `untrusted_text`. Unknown keys are dropped by `UntrustedRecord`
  (PVE 9 adds series). A missing value is `null`; `NaN`/`Infinity` cannot arrive
  (the client's JSON parser rejects them, CL-2); a negative value is clamped as
  `PveRatio` does (F-3 of the lab report). The only float type `output.py` allows is
  `PveRatio` (`_scan_type` refuses any other float validator): reuse it, or add a
  finite-float type to `output.py`, which is a change to the O-1 field policy and
  needs my review. Wrapper: `node`, `vmid`, `timeframe`, `cf` (the validated
  arguments, echoed from the arguments, not from Proxmox), `points`
  (`max_length` ≤ 500), `total`, `truncated`, `_notice`. When more than 500 points
  arrive, keep the **newest** 500 (SHOULD; `cap_list` keeps the first n, so the tool
  slices before it). The cap is also in the JSON schema (`maxItems`).
- **R-3 `pending`.** `GET /nodes/{node}/{qemu|lxc}/{vmid}/pending`, no parameters.
- **R-4 No free text outside `untrusted_text`.** Guest names and tags are always
  shown, sanitised (SR-24), `description` only in `untrusted_text` and only when the
  operator enabled it. The same holds for `pve_list_cluster_resources`.
- **R-5 `pve_list_cluster_resources`.** `type` is a **required**
  `Literal["vm","storage","node"]`; the request query is exactly `{type: <value>}`,
  never absent (a test pins the recorded query for the three values: without
  `type` Proxmox returns every kind, including pool and SDN entries and pool
  comments). No `sdn`, no `pool`, no `all`. Optional `node` is a declared optional
  target (D-14). `vm` rows are cut by node, VMID and pool; `storage` and `node` rows
  by node only (P-3). Explicit per-kind models (three record types, a `Literal`
  `kind`); no pass-through of `id` (derived) or any unlisted key; `pool` is shown only
  if the raw value passes `PoolId`, else `null`; the cap is `settings.max_list_items`
  with `total`/`truncated` after filtering.
- **R-6 MUST NOT: a per-call free-text switch.** The backlog's
  `include_untrusted_text?` argument is dropped. SR-24 says the operator decides in
  configuration; a model that can set it can turn on every description in the
  cluster. No tool has such a parameter today; a test asserts no tool schema has a
  property named `include_untrusted_text` (C-8).
- **R-7 Allowlists apply to each entry** (SR-13): out-of-scope guests and nodes are
  dropped before the cap, so neither `total` nor an item reveals them.
- **R-8 Size and shape.** The 4 MiB response cap and the JSON depth and duplicate-key
  limits already apply (SR-29). No new cap is needed for rrddata (PVE returns about 70
  points per frame) or pending (a config has fewer than 150 keys), but both lists carry
  `maxItems`.
- **R-9 Pending: one allowlist, not two.** The model is built by running the existing
  `config_input` for the VM and the container on (a) the map of `key → value` and (b)
  the map of `key → pending` of the rows, so every reduction applies to both: NIC MAC
  dropped, memory property string reduced (`memory_mib`), disks and ipconfigs shaped,
  secrets dropped. Output: `current` (the config model), `pending` (the same model,
  fields only for keys with a pending value), `pending_delete` (a list of
  allowlisted setting names, shown as booleans or names from the allowlist, never the
  raw `delete` marker), and `other_pending_changes` (an integer count of keys that are
  not shown; no names). No field is named `key`, `keys` or `token` (the output golden
  rejects them). `description`, current and pending, only under `untrusted_text`
  (`description` and `description_pending`). A pending value that fails its field type is
  `upstream_invalid_data`, like the config tool. `lock`, `digest` are plain
  fields as in the config tool.
- **R-10 Tests that prove it:** a canary in `cipassword`, `sshkeys`, `args`,
  `hookscript`, `ciuser`, `smbios1`, `lxc.*`, an unknown key, in **both** `value` and
  `pending`, and as a `delete` marker (never in the output, the audit file or stderr);
  and a test that loops over **every** key the config tool drops and asserts the same
  key is dropped by the pending tool (so a key added to the config allowlist cannot
  appear in pending alone, or the reverse).

## 5. Contract for T-153 (registry, denylist, names, goldens)

### 5.1 Endpoints (`endpoints.py`) — exactly these seven

| `EndpointId` | Method and template | Tier | Privilege | Params | Pinned |
|---|---|---|---|---|---|
| `QEMU_SUSPEND` | `POST /nodes/{node}/qemu/{vmid}/status/suspend` | lifecycle | `VM.PowerMgmt` | `todisk` | `todisk=0` |
| `QEMU_RESUME` | `POST /nodes/{node}/qemu/{vmid}/status/resume` | lifecycle | `VM.PowerMgmt` | none | |
| `TASK_STOP` | `DELETE /nodes/{node}/tasks/{upid}` | lifecycle | `(own tasks; Sys.Modify for others, never granted)` | none | |
| `QEMU_RRDDATA` | `GET /nodes/{node}/qemu/{vmid}/rrddata` | read | `VM.Audit` | `timeframe`, `cf` | |
| `LXC_RRDDATA` | `GET /nodes/{node}/lxc/{vmid}/rrddata` | read | `VM.Audit` | `timeframe`, `cf` | |
| `QEMU_PENDING` | `GET /nodes/{node}/qemu/{vmid}/pending` | read | `VM.Audit` | none | |
| `LXC_PENDING` | `GET /nodes/{node}/lxc/{vmid}/pending` | read | `VM.Audit` | none | |

`CLUSTER_RESOURCES` is unchanged (params `{type}`; the `type` rule already allows
only `vm`, `storage`, `node`). Not added: `/pools`, `/pools/{poolid}`,
`.../rrd`, any `{type}` template for these paths, `.../status/suspend` for LXC.

### 5.2 Denylist (`FORBIDDEN_PATH_PATTERNS`)

- **C-1.** Replace `r"/(?:suspend|resume)(?:/|$)"` (any method) by
  `r"^(?!/nodes/\{node\}/qemu/\{vmid\}/status/(?:suspend|resume)$).*/(?:suspend|resume)(?:/|$)"`
  and add a write-only pattern for the same two exact templates that forbids
  `GET`, `PUT` and `DELETE`
  (`r"^/nodes/\{node\}/qemu/\{vmid\}/status/(?:suspend|resume)$"`, methods
  `{GET, PUT, DELETE}`) as a new entry of `FORBIDDEN_PATH_PATTERNS` with its own method
  set (`_WRITE_PATTERNS` is the POST/PUT/DELETE list and cannot express it), so the two
  paths are allowed for `POST` and nothing else.
  Checked here against 13 templates: the two QEMU paths pass for `POST`; the LXC
  paths, `/nodes/{node}/{type}/{vmid}/status/suspend`, `.../status/suspend/x`,
  `.../qemu/{vmid}/suspend` and `.../status/resume/x` stay refused; `tasks/{upid}`,
  `rrddata` and `pending` are not matched by any pattern. The `suspendall` pattern
  is untouched.
- **C-2.** `TASK_STOP` needs no denylist change (`DELETE /nodes/{node}/tasks/{upid}`
  matches no pattern today, reproduced). Keep it that way: no pattern may be loosened
  for it.
- **C-3.** `tests/unit/test_endpoints_dev.py` `FORBIDDEN_SAMPLES` lists
  `/nodes/{node}/qemu/{vmid}/status/suspend`: replace it by the LXC suspend and resume
  paths and the near misses above, and add an `ALLOWED` sample for the two QEMU `POST`s
  and a `forbidden_matches(..., GET)` check for them.

### 5.3 Security-owned tests (independent of `src/`)

- **C-4.** `test_registry_golden.py::test_golden_file_invariants`: replace
  `DELETE must be destructive tier` by "DELETE is destructive tier, except the entry
  named `task_stop` whose template is exactly `/nodes/{node}/tasks/{upid}` and whose
  tier is `lifecycle`". Add: no other template under `/tasks/` is non-GET.
- **C-5.** `_NEVER_PARAM_KEYS` gains `statestorage`, `nocheck`; `_MUST_PIN` gains
  `todisk: 0`; `endpoints._NEVER_PARAMS` gains `statestorage`, `nocheck`. New
  invariants: a template containing `/status/suspend` or `/status/resume` is exactly
  one of the two QEMU templates and `POST`; no template ends in `/rrd`; no template
  starts with `/pools` or `/pool`.
- **C-6.** `test_golden_file_invariants` keeps "read tier is exactly the GET
  endpoints"; the three new GETs are `read`.

### 5.4 Tool names, declarations and the golden-first gap (F-3)

- **C-7 `KNOWN_TOOL_NAMES`** gains: read `pve_get_vm_metrics`,
  `pve_get_container_metrics`, `pve_get_vm_pending`, `pve_get_container_pending`,
  `pve_list_cluster_resources`; lifecycle `pve_suspend_vm`, `pve_resume_vm`,
  `pve_stop_task`. Also by hand: `tests/fixtures/tier_tools.json` (read +5; lifecycle
  and destructive lists +8), `tests/security/test_abuse_cases.py` (`CALLS`: the three
  new mutating tools), the tier-matrix privilege expectations, the three
  `mcp_surface*.golden.json`. Totals: 40 tools; 22 / 34 / 40 (F-7).
- **C-8** A new surface test: no tool input schema has a property named
  `include_untrusted_text`, and none takes a list, `pool`, `pools`, `all` or `force`.
- **C-9 The golden-first gap.** `mcp_surface*.golden.json` hold `name`, `description`,
  `inputSchema` and `annotations`, all produced by the handler's signature and the
  `@REGISTRY.tool` call. They cannot exist before the tools do. Ruling: T-153
  declares all eight tools with the **final** declaration below and a handler body
  that raises (`NotImplementedError`), plus a `tests/tools` xfail(strict) per tool
  that each tool story removes; Security regenerates the three surface goldens once;
  tool stories must not change a declaration. Output models stay with their stories
  (the `output_models.golden.json` order T-157, T-158, T-159, T-156 holds); the stubs
  return the final model class only if the model is already written, otherwise
  T-153 may land with `output_models` unchanged **and the output-model test marked
  xfail(strict)** until each story regenerates its entry. `TOOL_MODULES` changes only
  if a new module is added (a new module needs my review).

  | Tool | Tier | Params (types from `validation`) | Hints (ro, destr, idem) |
  |---|---|---|---|
  | `pve_suspend_vm` | lifecycle | `node: NodeName`, `vmid: VMID`, `wait: StrictBool=False`, `timeout_s: WaitSeconds=60` | F, F, T |
  | `pve_resume_vm` | lifecycle | same | F, F, T |
  | `pve_stop_task` | lifecycle | `node: NodeName`, `upid: UPID`; `targets={"node":"node"}`, `vmid_from={"upid": upid_guest_vmid}`, guest required | F, T, T |
  | `pve_get_vm_metrics`, `pve_get_container_metrics` | read | `node`, `vmid`, `timeframe: Literal[hour,day,week,month,year]="hour"`, `cf: Literal[AVERAGE,MAX]="AVERAGE"` | T, F, T |
  | `pve_get_vm_pending`, `pve_get_container_pending` | read | `node`, `vmid` | T, F, T |
  | `pve_list_cluster_resources` | read | `type: Literal[vm,storage,node]` (required), `node: NodeName \| None = None` (optional target) | T, F, T |

  Descriptions (printable ASCII, none of the `_DESCRIPTION_DENYLIST` phrases,
  checked with `policy._check_description`):

  - `pve_suspend_vm`: "Ask Proxmox to pause one QEMU virtual machine in memory. The
    guest stops running but stays in host RAM: its memory is not written to storage
    and it is not hibernated. Network connections of the guest can time out. Returns
    the task ID. With wait true, also waits up to timeout_s seconds for the task to
    stop and returns its status. Containers are not supported."
  - `pve_resume_vm`: "Ask Proxmox to resume one paused QEMU virtual machine. Proxmox
    refuses a guest that holds a lock, such as a backup or a migration. Returns the
    task ID. With wait true, also waits up to timeout_s seconds for the task to stop
    and returns its status. Containers are not supported."
  - `pve_stop_task`: "Ask Proxmox to abort one running task that this server's own
    API token started: a start, shutdown, reboot, suspend or resume of one guest on
    the given node. Tasks of other users, tasks without a single guest, and other
    task types (backups, deletions, rollbacks, snapshots) are refused. The task can
    still be running when this call returns; read its status to confirm. Returns the
    task ID."
  - `pve_get_vm_metrics` / `pve_get_container_metrics`: "Get recent CPU, memory, disk
    and network figures of one QEMU virtual machine (LXC container) from the Proxmox
    round-robin data for a time frame: at most 500 points, oldest first. Numbers
    only."
  - `pve_get_vm_pending` / `pve_get_container_pending`: "Get the settings of one QEMU
    virtual machine (LXC container) that have a change waiting for a restart, with the
    current and the pending value. Only fields the configuration tool shows are
    returned; credentials, SSH keys, hook scripts and raw arguments (raw lxc.* keys
    and environment values) are never returned. The description is returned only when
    free-text output is enabled."
  - `pve_list_cluster_resources`: "List guests, storages or nodes from the Proxmox
    cluster resources, one kind per call (type vm, storage or node), optionally for
    one node. Only nodes, VM IDs and pools permitted by the server's allowlists are
    returned. At most 500 entries."

  Descriptions are config-independent (SR-32): they say "permitted by the server's
  allowlists" and name no pool.

## 6. Requirements, amendments and mutation proofs

### 6.1 What changed in `SECURITY_REQUIREMENTS.md` (this branch)

New: **SR-41** (pool-scoped allowlist) and **SR-42** (stop-task scope), in a new
section L. Amended with an "(M6)" marker: **SR-09** (suspend and state flags),
**SR-12** and **SR-13** (pools), **SR-14** (pools), **SR-18** (a pool allowlist is
configuration, not a target), **SR-24** (no per-call free-text switch),
**SR-31** (UPID arguments as text, the aborted UPID), **SR-35** (no new privilege in
M6, the pool is read from cluster resources, ACL on the pool path). The threat model
gains T-POOL-1, T-TASK-1 and T-PWR-1 (section 5.2 of `THREAT_MODEL.md`).
`scripts/check_traceability.py` counts SR-01 to SR-40 and ignores SR-41/42 until
T-164 extends `TRACEABILITY.md` (checked: the script still passes on this branch).

### 6.2 Mutation proofs each tool's tests must have (D-17)

Each line is an edit to `src/` that must make a named test fail; the commit body
lists the edit and the test that killed it (RA-06). "Survived" blocks sign-off unless
the record explains it is equivalent.

**Pools (T-154):**
1. `check_targets` skips the pool check for a VMID target -> out-of-pool guest reaches a request.
2. Pool check uses `in` on a string / prefix / `lower()` -> `mcp2`, `MCP`, `mcp/web` accepted.
3. Missing `pool` treated as allowed; or an invalid pool treated as allowed.
4. Lookup failure (`NotFound`, timeout, 500, oversize) swallowed and the call allowed.
5. Union instead of intersection (`or` for the three lists) -> VMID in range but wrong pool allowed.
6. A TTL or memo on the snapshot (second call, pool changed in the fake, still allowed).
7. The P-10 re-check removed -> the pool changes after the confirmation and the DELETE is sent.
8. `filter_by_allowlist`/`build_page` skip pools when no pool source is given (must raise).
9. `list_storage_content`, `list_tasks`, per-node `list_vms`/`list_containers` not cut by pool.
10. `vmid_from` `None` allowed under `allowed_pools` (node-level task shown or stopped).
11. Duplicate-VMID rows pick the first row; resolved node ignored.
12. Pool name or configured names appear in a refusal, the audit file or stderr (canary pool name).
13. Config: empty list accepted; entry `a/b` accepted; env list not parsed; `pool_count` shows names.
14. Each tool of table P-12 under `allowed_pools` with the guest in another pool: zero requests to the guest path (request recorder), one `denied` record for a mutating tool.

**Suspend/resume (T-155):**
1. `todisk` unpinned or pinned to 1; `statestorage`/`skiplock`/`nocheck` allowed in params.
2. Tool registered at tier `read`; or LXC suspend path added to the registry.
3. A model-supplied `todisk=1` / `skiplock` / `statestorage` reaches the wire (must be `invalid_input`, zero requests, one `denied` record).
4. Wrong request: body not exactly `todisk=0` on suspend, not empty on resume; method or path changed.
5. UPID not bound to the guest (G-5 again: a UPID for another VMID accepted).
6. `wait` failure turns an accepted task into an error (G-2); cancellation loses the UPID in the audit record.
7. Guard removed (second suspend of the same guest in flight is admitted); rate limiter removed.
8. Out-of-allowlist node, VMID or pool: zero requests; tier `read`: tool absent and `tier_not_enabled` direct call.
9. Annotations changed (destructive true; idempotent false).

**Stop task (T-156):**
1. Type check removed, widened (`qmstop`, `qmsnapshot`, `vzdump`, `qmdestroy`, `hastart`, empty type accepted), or prefix-matched (`qmstartx`).
2. Node-mismatch check removed (UPID of pve2 with `node=pve1`): zero requests.
3. Own-user check removed or case-folded (`MCP@PVE!OPS`, same user other token, `root@pam`).
4. Node-level task (empty id, `pveproxy`, `100,101`, numeric outside the VMID range) accepted when no VMID allowlist is set.
5. Guest VMID check removed or read from the wrong field; pool check removed (K-6).
6. Lock keyed on the node (reproduced as today's behaviour): a concurrent reboot of the same guest admitted.
7. UPID over 256 characters accepted; audit `args.upid` is `<UPID>`; `upid` missing on an error or cancel record.
8. Request has a query or body; method is POST; a retry on a timeout (two DELETEs); 403 not mapped to `permission_denied`.
9. Unknown outcome mapped to success; result says `stopped`; `wait`/`timeout_s` accepted.
10. Tier `read`: absent; direct call `tier_not_enabled`.
11. Foreign-node UPID, node-level task, unlisted type, out-of-allowlist guest: **zero requests to the task path** (request recorder), exactly one `denied` record each, no rate quota used for the step-2 refusals.

**Read tools (T-157 to T-159):**
1. `timeframe`/`cf` enum widened or removed, a free value reaches the query; the `/rrd` endpoint added.
2. Unknown series keys, a string value or a nested object in a point passes to the output; point count above 500; `truncated`/`total` wrong; newest points dropped.
3. Pending: a secret canary (`cipassword`, `sshkeys`, `args`, `hookscript`, `smbios1`, `lxc.*`, unknown key) in `value`, in `pending` or in a `delete` marker reaches the output, audit or stderr; MAC in a pending `net0`; `description` outside `untrusted_text`; a key dropped by the config tool shown by pending (the loop test of R-10).
4. Cluster resources: `type` omitted from the query; `sdn`/`pool` accepted; `include_untrusted_text` accepted as an argument; a row outside the node, VMID or pool allowlist returned; `total` counted before filtering; `id` or an unlisted key passed through; a hostile `pool` value shown; storage or node rows filtered by VMID or pool.
5. For all five: allowlist refusals send no request; tier matrix (present at all three tiers, `readOnlyHint=true`); the surface and output-model goldens fail on a changed description or a new field; names and tags with ANSI/bidi/NUL/newline are sanitised; a 5 MiB answer is refused, a 5000-row answer is cut to 500.

**Shared code (T-153/T-154/T-156):** guard keys include the UPID's guest; audit
converts `UPID` arguments to text; `ToolSpec` "guest required" flag; a test for each.

## 7. Reproductions (what was run)

A throw-away registry on `m6` (real `Policy`, `MutationGuard`, `AuditLogger` to a
temp file, `NoClient`) with a lifecycle tool `pve_stop_task(node, upid)` declared
`targets={"node": "node"}, vmid_from={"upid": upid_guest_vmid}` as the backlog says
(scripts in the session scratchpad, not committed):

- `guards._lock_keys` returned `frozenset({'node=pve1'})` for a UPID of VM 100. A
  `pve_reboot_vm` of VM 100 was in flight; the stop-task was **admitted** (both
  handlers entered). F-1 (K-8).
- With no `allowed_vmids`, a UPID `...:aptupdate::mcp@pve!qa:` (node-level, empty id)
  reached the handler and returned success. F-1 (K-4).
- Audit lines for the stop-task: `"target":"node=pve1"`, `"args":{"node":"pve1",
  "upid":"<UPID>"}`, `"upid":null` on the attempt. F-1 (K-9).
- `forbidden_matches` for the 13 templates of C-1: today the QEMU suspend and resume
  templates are refused for all four methods; `/nodes/{node}/tasks/{upid}`,
  `rrddata` and `pending` match nothing. The proposed pattern pair gives the table in
  C-1.
- Read of `test_registry_golden.py` lines 176-177 for F-4; of
  `test_output_models.py` `FORBIDDEN_NAMES` for F-9; of the three surface goldens
  (17 / 26 / 32 tools today, keys `annotations`, `description`, `inputSchema`, `name`)
  for F-3 and F-7.

## 8. PVE facts that only the lab can settle (feed to T-162)

None of these is assumed to hold; each has a safe failure mode.

| # | Question | If the answer is "no" |
|---|---|---|
| V-1 | `/cluster/resources?type=vm` rows carry `pool` for a guest in a pool, for a token with `VM.Audit` on `/pool/<p>` only | every guest is refused under `allowed_pools` (fail closed); T-154 then needs a different source, back to Security |
| V-2 | A guest moved to another pool disappears from the token's `/cluster/resources` (ACL on the pool path) | the in-row pool check decides; still safe |
| V-3 | `DELETE /nodes/{node}/tasks/{upid}` of the token's **own** task succeeds without `Sys.Modify`; of another user's task, 403 | if own tasks also need `Sys.Modify`, `pve_stop_task` is unusable at SR-35 and the PO decides on descoping (the SR-37 never-list stays) |
| V-4 | The call returns null at once, or after the worker is killed; behaviour for a task that already ended | result wording stays "requested" in every case |
| V-5 | `id` is the VMID for each of the eight allowed types, and the `user` field is the full token ID | K-3/K-5 refuse more tasks than intended (fail closed) |
| V-6 | Killing a start, shutdown, reboot, suspend or resume leaves no `lock:` in the config | if a lock stays, the type is removed from the list |
| V-7 | Suspend with `todisk=0` takes no config lock; resume refuses on `lock: backup`, `migrate`, `snapshot` | document; no code change |
| V-8 | `status/suspend` and `status/resume` on an already paused or running VM: error or no-op | affects only idempotent wording |
| V-9 | `pve_start_vm` on a hibernated guest (`lock: suspended`) resumes it | document |
| V-10 | `rrddata` and `pending` field names on PVE 9.2 (new RRD format) | unknown keys are dropped; fewer series |
| V-11 | HA-managed guest: UPID type of a start or shutdown | `ha*` types are refused by K-3; documented |

## 9. Merge conditions

- **T-153:** sections 5.1 to 5.4 in full; Security signs the registry golden and the
  three surface goldens in review; the registry golden must differ from `m6` by
  exactly the seven entries.
- **T-154:** P-1 to P-14 (P-14 may follow); SR-41 verify list; the P-12 fixture.
- **T-155:** S-1 to S-7 and the section 6.2 list.
- **T-156:** K-1 to K-12, the three shared-code fixes of F-1, V-3 in the plan for
  T-162 (a "no" changes the story, PO decides).
- **T-157, T-158, T-159:** R-1 to R-10; each regenerates only its own
  `output_models.golden.json` entries in the order T-157, T-158, T-159, T-156; I check
  the sha256 after each merge (RA-03).
- **T-160, T-161:** SR-41 and SR-42 are assigned; the mutation lists above are the
  minimum.
- **T-163:** totals 40 tools and 22 / 34 / 40; the type list, the "own tasks only"
  consequence, "pool scoping is not node scoping", the nested-pool limit and the
  `wait=true` slot note (K-8).
