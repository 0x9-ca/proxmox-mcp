# Product backlog — proxmox-mcp after the v1 scope (M6, M7, M8)

Owner: Project Manager (author), Product Owner (priority and scope). Process: Scrum, team decision D-22
(the team's internal records). Baseline: the v1 scope before M6, 32 tools (17 / 26 / 32 at read /
lifecycle / destructive). M6 and M6.1 ship in release 1.0.0 (the first public release; the planned "1.1" was folded into it). M7 is now planned as 1.1.0 and M8 as 1.2.0, and the Product Owner's current ordering is in [`PRODUCT_BACKLOG.md`](PRODUCT_BACKLOG.md), which supersedes the ordering below where they differ. The v1 scope and non-goals are in section 5 of the internal v1 project plan;
the v1 backlog and its IDs are in the internal task list (last used: T-150; T-151 is this
document). Requirements are `SR-xx` in
[`security/SECURITY_REQUIREMENTS.md`](security/SECURITY_REQUIREMENTS.md). Proposed new
requirements are written `SR-NEW-x` here; Security assigns the real numbers in each
pre-review.

This is a proposal for the Product Owner. Nothing here changes the plan until the PO accepts
the items marked "crosses a non-goal" and records a Decision-log entry.

## Conventions

- **Story format:** "As an operator ..., I want ..., so that ...". Acceptance criteria (AC)
  are binding on QA. Every story also meets the Definition of Done in D-22 (`make check`,
  QA sign-off, Security gate).
- **Priority:** P0 blocks the sprint goal, P1 needed for the milestone, P2 should have.
- **Estimate:** points 1 / 2 / 3 / 5 / 8. No velocity exists yet; M6 sets the baseline and
  the PO re-plans M7 and M8 at the M6 review.
- **Tier:** the tier of the tool the story adds, or "-" for no tool.
- **Roles:** dev, qa, sec, docs. A story names its main role first; "+" means a hand-off
  inside the story.
- **Task IDs** start at T-152 and are allocated in order across the three sprints.
- **Goldens (Security-owned):** `tests/security/registry.golden.json`,
  `mcp_surface.golden.json`, `mcp_surface_lifecycle.golden.json`,
  `mcp_surface_destructive.golden.json`, `output_models.golden.json`. Also
  `KNOWN_TOOL_NAMES` in `policy.py` and the `FORBIDDEN_PATH_PATTERNS` in `endpoints.py`
  (D-11: any registry change needs Security sign-off).

### Golden-change order (all sprints)

The five golden files are single JSON files that every new tool touches, so parallel tool
stories would conflict. Rule for each sprint:

1. **Golden-first story (registry and surface).** One story per sprint, first after the
   Security pre-review. A dev adds all the sprint's endpoint entries, denylist changes and
   `KNOWN_TOOL_NAMES`; Security updates `registry.golden.json` and the three
   `mcp_surface*.golden.json` files for **all** tools of the sprint in that one merge. Tool
   tests that assert the surface are red until the tools exist, and that is expected (they
   are marked `xfail(strict)` with the story ID, and the strict mark is removed by each tool
   story).
2. **Tool stories write code, not surface goldens.** They run in parallel in separate
   worktrees. Each tool story removes its own `xfail` and must not edit the registry or
   surface goldens. If a tool needs a registry change, it goes back through the golden-first
   story's owner.
3. **`output_models.golden.json` is merged serially** in the order listed per sprint,
   because each tool story adds its own model entries. Each story rebases on `main` after
   the previous one merges and regenerates only its own entries (the file is key-sorted, so
   unrelated entries do not conflict). Security signs each change in the story's review.
4. The manager merges; the golden-change stories are marked **[G]** below.

---

## Sprint 1 - M6 "Operations"

**Sprint goal:** an operator can scope the server by Proxmox pool, pause and resume VMs,
abort a stuck guest task, and see guest metrics, pending config changes and a filtered
cluster inventory, all inside the existing allowlist model.

**Tools added: 8** (read +5, lifecycle +3). New totals: **40 tools** (22 / 34 / 40 at read /
lifecycle / destructive).

New tools: `pve_get_vm_metrics`, `pve_get_container_metrics`, `pve_get_vm_pending`,
`pve_get_container_pending`, `pve_list_cluster_resources` (read);
`pve_suspend_vm`, `pve_resume_vm`, `pve_stop_task` (lifecycle).

### Scope notes and corrections

- **Pool-scoped allowlists.** The SR-07 pool validator exists, but there is no config key,
  no pool lookup and no policy check. A guest's pool is only known from
  `GET /cluster/resources` (its `pool` field); there is no cheaper per-guest source and
  `GET /pools/{id}` needs `Pool.Audit`, which SR-35 does not grant. Pool membership can
  change at any time, so **it is resolved on every call and never cached** (PLAN section 5
  "no caching"; SR-14 stays true for the configured list, not for membership). Each call
  therefore costs one `/cluster/resources` read; Security must confirm this is acceptable
  (it is the same read `locate_guest` already does). When pools and VMIDs are both set, a
  guest must satisfy **both** (intersection), the safe default. A guest whose pool cannot
  be resolved is refused (fail closed).
- **Suspend/resume for LXC.** PVE has no supported container suspend: the
  `/lxc/{vmid}/status/suspend|resume` endpoints are experimental (CRIU) and are not
  offered. The honest outcome is VM-only tools, with this stated in `TOOLS.md` and in the
  tool descriptions, and **no** `pve_suspend_container`. `todisk` (hibernate to storage)
  is pinned to 0: it needs `Datastore.AllocateSpace`, which SR-35 never grants.
- **Stop a task.** Ownership: PVE lets a user abort only their own tasks unless they hold
  `Sys.Modify` (on the never-grant list), so Proxmox itself already refuses other users'
  tasks. On top of that the server must (a) require a UPID whose node equals `node`
  (SR-07), (b) read the guest VMID out of the UPID and check it against the node, VMID
  and pool allowlists (SR-12), and (c) **refuse node-level tasks with no guest ID**, even
  when no VMID allowlist is set, because their effect cannot be bounded by an allowlist.
  Proposed default: only a fixed set of task types may be stopped (`qmstart`, `vzstart`,
  `qmshutdown`, `vzshutdown`, `qmreboot`, `vzreboot`, `qmsuspend`, `qmresume`; later
  `vzdump`, `qmclone`, `qmrestore`, `vzrestore`). Aborting a delete, rollback or
  snapshot-delete half way can leave a guest in a broken state, so those types stay
  refused. Security confirms the list in the pre-review. Tier `lifecycle`,
  `destructiveHint=true` (as `pve_stop_vm`). The mutation guard must lock on the UPID's
  guest, not on the node.
- **Cluster resources listing.** The endpoint exists and `list_vms` already uses it
  internally. The new tool exposes only `type` in {`vm`, `storage`, `node`} (never `sdn`
  or `pool`), applies the node, VMID and pool allowlists to every entry (storage entries
  by node), and returns explicit per-type models. It needs no new privilege.
- **Pending config** carries the same secrets as the config tools (`cipassword`, `sshkeys`,
  `args`, `hookscript`), in both the current and the pending value. It reuses the config
  field allowlist; the model must not pass values through by key name.
- **Non-goal check:** no story in M6 crosses a PLAN section 5 non-goal. The suspend/resume
  and task-stop paths are blocked only by the `endpoints.py` denylist
  (`/(?:suspend|resume)/`); the denylist change is a code change needing Security sign-off,
  not a plan change.

### Stories

| ID | Story | Pri | Pts | Tier | SR | Deps | Roles |
|----|-------|-----|-----|------|----|------|-------|
| T-152 | **Security pre-review of M6.** As the Security Engineer, I review the M6 design before code, so that pool, suspend and task-stop semantics are settled first. | P0 | 3 | - | SR-12, SR-13, SR-14, SR-35, NEW SR-A, SR-B | - | sec |
| T-153 | **[G] Registry and surface, golden-first.** As a maintainer, I want all M6 endpoints, the denylist changes and the tool-name allowlist landed once, so that tool stories do not fight over goldens. | P0 | 3 | - | SR-05, SR-19, SR-32 | T-152 | dev + sec |
| T-154 | **Pool-scoped allowlists.** As an operator, I want to restrict the server to one or more Proxmox pools, so that a pool is the unit of delegation. | P0 | 5 | - | SR-07, SR-12, SR-13, NEW SR-A | T-153 | dev |
| T-155 | **Suspend and resume a VM.** As an operator, I want to pause and resume one VM, so that I can free CPU without a shutdown. | P1 | 3 | lifecycle | SR-09, SR-15, SR-18, SR-35 | T-153 | dev |
| T-156 | **[G] Stop a running task.** As an operator, I want to abort one stuck guest task, so that a hung start or shutdown does not block the guest. | P1 | 5 | lifecycle | SR-07, SR-12, SR-18, SR-31, NEW SR-B | T-153, T-154 | dev |
| T-157 | **[G] Guest metrics (rrddata).** As an operator, I want recent CPU, memory, disk and network figures for a VM or container, so that I can judge load without a monitoring system. | P1 | 3 | read | SR-12, SR-25, SR-29 | T-153 | dev |
| T-158 | **[G] Pending config changes.** As an operator, I want to see config changes that need a restart, so that I know why a guest differs from its saved config. | P1 | 3 | read | SR-23, SR-24, SR-25 | T-153 | dev |
| T-159 | **[G] Cluster resources listing.** As an operator, I want one filtered inventory of guests, storage and nodes, so that I do not call five list tools. | P1 | 3 | read | SR-12, SR-13, SR-25, SR-29 | T-153, T-154 | dev |
| T-160 | **QA: pools and read tools.** As QA, I verify pool allowlists and the five read tools against the hostile corpus and the fake PVE. | P0 | 5 | - | SR-12, SR-13, SR-23-25, SR-29, NEW SR-A | T-154, T-157, T-158, T-159 | qa |
| T-161 | **QA: lifecycle additions.** As QA, I verify suspend, resume and task stop (tiers, allowlists, locks, audit, foreign UPIDs). | P0 | 3 | - | SR-10, SR-11, SR-12, SR-18, SR-31, NEW SR-B | T-155, T-156 | qa |
| T-162 | **Live lab check of M6.** As QA, I run M6 against the lab PVE 9 node: pool resolution, suspend/resume on a QEMU guest, stop of a real task, and the new read tools under a real read token. | P1 | 2 | - | SR-35 | T-160, T-161 | qa |
| T-163 | **Docs for M6.** As a user, I want `TOOLS.md`, `CONFIGURATION.md`, `PROXMOX_SETUP.md` and the CHANGELOG to describe pools, the new tools and the LXC suspend limit. | P1 | 3 | - | SR-32 | T-154-T-159 | docs |
| T-164 | **M6 security gate.** As the Security Engineer, I sign off M6 (`reviews/T-164.md`), including TRACEABILITY and goldens. | P0 | 3 | - | all | T-160-T-163 | sec |

AC (compact; QA expands each into tests):

- **T-152:** `reviews/T-152-prereview.md` decides: pool intersection semantics; fail-closed
  on an unresolvable pool; the stoppable task-type list; whether stop-task keeps
  `destructiveHint`; that no new privilege is needed. Threat model updated for pool
  membership races (a guest moved into the pool after the check). Assigns SR-A (pool
  allowlist) and SR-B (stop-task scope).
- **T-153:** `endpoints.py` gains `QEMU_SUSPEND`, `QEMU_RESUME`, `TASK_STOP`
  (`DELETE /nodes/{node}/tasks/{upid}`), `QEMU_RRDDATA`, `LXC_RRDDATA`, `QEMU_PENDING`,
  `LXC_PENDING`. Suspend: `todisk` pinned 0, `skiplock` absent. The denylist pattern
  `/(?:suspend|resume)/` is narrowed to the two exact QEMU paths, not removed (a test shows
  `/lxc/{vmid}/status/suspend` is still refused). Registry golden and all three surface
  goldens carry all 8 tools; `KNOWN_TOOL_NAMES` updated; the goldens show 40 tools.
- **T-154:** `allowed_pools` (list of SR-07 pool ids, file/env like the other lists; unset =
  all). A guest is allowed only if its `/cluster/resources` pool is in the list **and** it
  passes any node and VMID list. Applied by `check_targets` and `filter_by_allowlist`
  (SR-12, SR-13). Not cached: a membership change takes effect on the next call. Pool
  names from Proxmox are re-validated (SR-06). `pve_server_status` reports pool count only.
  A guest with no pool is refused while `allowed_pools` is set.
- **T-155:** `pve_suspend_vm` and `pve_resume_vm` follow the power-tool pattern
  (`_power.declare_power_tool`), `wait`/`timeout_s`, one target, no parameters otherwise.
  Not registered below `lifecycle`. Descriptions are static ASCII and say LXC is not
  supported.
- **T-156:** `pve_stop_task(node, upid)`. UPID parsed before any request; node mismatch,
  node-level task, unlisted task type and out-of-allowlist guest are refused with zero
  requests to the task path; a 403 from Proxmox is returned as `permission_denied`. Audit
  record carries the UPID. No parameters beyond `node` and `upid`.
- **T-157:** `pve_get_vm_metrics` / `pve_get_container_metrics(node, vmid, timeframe, cf)`:
  `timeframe` in {hour, day, week, month, year}, `cf` in {AVERAGE, MAX}. Output: numeric
  series only (no free text), at most 500 points, `truncated`/`total`, `_notice`.
  Unknown keys dropped; NaN and null map to `null`.
- **T-158:** `pve_get_vm_pending` / `pve_get_container_pending(node, vmid)`. Uses the
  config field allowlist; secret and unknown keys dropped from both the current and the
  pending value; `description` only under `untrusted_text`; a `delete` marker is shown as a
  boolean.
- **T-159:** `pve_list_cluster_resources(type, node?, include_untrusted_text?)`; `type`
  enum as above. Names, tags and pool sanitized; list cap 500; entries outside the node,
  VMID and pool allowlists dropped and `total` reflects filtering.
- **T-160/T-161:** the SR-12/13 verify cases for pools; a pool-membership change between
  two calls; hostile pool names; each new tool in the tier matrix, the MCP surface test and
  the output-model golden; request recorder shows zero requests to out-of-scope targets.
- **T-162:** preconditions (PO-confirmed): the lab node <lab node> reachable on the lab network; tokens read from
  <local secrets directory> by path only; only guests 9100-9199; a read-role and a
  lifecycle-role token; a pool containing one running QEMU guest and a second guest outside
  it; one long-running guest task available to stop. Nothing runs against the lab before
  this story. Checks, each recorded pass/fail in `TEST_REPORT.md` with the tool call, the
  request count and the audit record: (1) `allowed_pools` set: in-pool guest allowed,
  out-of-pool guest refused with zero requests to it, guest moved in and out of the pool
  takes effect on the next call, no-pool guest refused; (2) `pve_suspend_vm` then
  `pve_resume_vm` on a running QEMU guest, guest state confirmed, LXC offered no tool;
  (3) `pve_stop_task` stops a real stoppable task, refuses a foreign-node UPID, a
  node-level task and an unlisted type, and reports what a token without `Sys.Modify`
  gets; (4) each of the five read tools returns data under the read token, with the
  `pve_get_*_pending` output carrying no secret key and `pve_list_cluster_resources`
  showing only in-allowlist entries; (5) UPID VMID extraction checked for every type in
  the stoppable list. Pass: all five groups pass or each failure is filed as a finding
  with severity; no fix in-story; the PO decides on any T-156 change. Lab guests outside
  9100-9199 untouched; no secret in the report.
- **T-163:** files: `TOOLS.md`, `CONFIGURATION.md`, `PROXMOX_SETUP.md`, `CHANGELOG.md`, plus
  tool counts wherever they appear (`README.md`, `SECURITY.md` and the internal plan).
  Content: `allowed_pools` (file/env, intersection with node and VMID lists, resolved on
  every call, refused when unresolvable); the eight new tools with tier, arguments and
  limits; the LXC suspend limit and `todisk` pinned 0 stated in `TOOLS.md`; the stoppable
  task-type list and the refusal of node-level tasks; any new permission noted in
  `PROXMOX_SETUP.md` (or "none"); CHANGELOG entry (released as 1.0.0). Pass: totals read 40 / 22 / 34 / 40
  everywhere; every tool name, argument and limit stated in the docs is checked against the
  code and the surface golden and the check is listed in the report (RA-02); no secret or
  lab address in the docs; `make check` green (docs lint and links).
- **T-164:** `TRACEABILITY.md` updated; no open P0/P1; goldens re-checked against the code.

**Golden order in Sprint 1:** T-153 (registry and surface goldens), then
`output_models.golden.json` serially: T-157, T-158, T-159, T-156. T-154 and T-155 touch no
golden besides what T-153 already landed.

**Dependencies in practice:** T-153 first; T-154 before T-156 and T-159 (both check pools);
T-157 and T-158 can run in parallel with T-154 and T-155 (different worktrees).

### Open risks (Sprint 1)

1. **Pool resolution cost and races.** One extra `/cluster/resources` read per call, and a
   guest can be moved into a pool between the check and the request. A tool must not trust
   a pool check older than the request it guards.
2. **Task-type list for stop.** A wrong list lets an LLM abort a delete or a rollback half
   way. The default errs on the side of refusing.
3. **PVE behaviour not verified:** which task IDs carry the guest VMID in the UPID for every
   type (affects the allowlist check), and whether a token without `Sys.Modify` can abort
   its own task. Both are covered by T-162 and may change T-156.
4. **Pending config leakage.** Same secrets as the config tools, a second code path that can
   forget a field. Covered by the output-model golden and a canary test.

---

## Sprint 2 - M6.1 "Operator setup" (D-24, D-29)

**Sprint goal:** an operator can check, create and hand a configuration to a client without
hand-editing files or moving a secret through a terminal, argument or environment variable.

CLI subcommands only: no MCP tool, no golden change, no new runtime dependency. Story detail
is in [`security/reviews/T-191-token-ux-design.md`](security/reviews/T-191-token-ux-design.md)
section 9; acceptance criteria, DoR and waves are in
the Sprint 2 planning record (team records, not in this repository). Descope order: T-199, then
T-198.

| ID | Story | Pri | Pts | Tier | SR | Depends | Role |
|----|-------|-----|-----|------|----|---------|------|
| T-192 | **CLI skeleton and gates** (fixes E-1) | P0 | 3 | - | SR-43, SR-44 | - | dev |
| T-193 | **`doctor`, offline** | P1 | 5 | - | SR-46, SR-47 | T-192 | dev |
| T-194 | **`doctor --online`** | P1 | 5 | - | SR-47 | T-193 | dev |
| T-195 | **`print-client-config`** | P1 | 3 | - | SR-49 | T-192 | dev |
| T-196 | **Secret intake and writer library** | P1 | 5 | - | SR-44, SR-45 | T-192 | dev |
| T-197 | **`token import`** | P1 | 5 | - | SR-44 to SR-46, SR-50 | T-196, T-193 | dev |
| T-198 | **`init`** | P2 | 5 | - | SR-48 | T-196, T-193 | dev |
| T-199 | **Lab script export and transfer** | P2 | 5 | - | SR-50 | T-197 | dev |
| T-200 | **Docs** | P1 | 2 | - | SR-36 | T-197 | docs |
| T-201 | **QA leak sweep and parity** | P0 | 5 | - | SR-44 to SR-50 | T-197, T-198 | qa |
| T-202 | **Security review** | P0 | 3 | - | SR-43 to SR-50 | per story | sec |

The P0/P1/P2 column is the SM's inference from D-29 (order and descope order).

Status 2026-12-14: T-192 to T-202 delivered, Security gate PASS
(Sprint 2 review record, team records).

### Carried from Sprint 2 (proposed by the SM; PO to prioritise, not yet estimated by the team)

| ID | Item | Pri | Pts | Source | Role |
|----|------|-----|-----|--------|------|
| T-228 | `token import --base-url` can set `ca_bundle`, so no hand edit is needed with a private CA | P2 | 2 | T-221 | dev |
| T-229 | Bring `make check` within the runtime budget, or the PO records a new one. **Done 2026-12-14** (8c19348, merged 4cd53c3): 164.9 s at 4 workers, QA-verified, no coverage lost | P1 | 3 | T-201, review | qa |
| T-230 | `doctor`: same words as the server for FIFO or foreign audit paths (strict xfail); test that a refused report has no `connected` line | P2 | 2 | T201-2, T194-2 | dev |
| T-231 | A command with unwritable stdout ends with a documented status, not "internal error" 120 | P2 | 1 | T201-3 | dev |
| T-232 | Correct the `client.py` docstring on proxy and test transport; `CONFIGURATION.md` on retried GETs | P2 | 1 | T193-5, T194-1 | dev, docs |
| T-233 | Test harness: replace the remaining `select()` uses, find the descriptor build-up, set a stuck-test traceback | P1 | 3 | T-201, RA-16 | qa |

---

## Sprint 3 - M7 release 1.1.0 "Clone and backup"

**Sprint goal:** an operator can clone a guest, take and list a backup of one guest, and
restore a backup into a new VMID, with every new VMID and storage target inside an
allowlist and no existing guest ever overwritten.

**Tools added: 6** (read +1, lifecycle +3, destructive +2). New totals: **46 tools**
(23 / 38 / 46 at read / lifecycle / destructive).

New tools: `pve_list_backups` (read); `pve_clone_vm`, `pve_clone_container`,
`pve_create_backup` (lifecycle); `pve_restore_vm`, `pve_restore_container` (destructive).

### Non-goals crossed (PO decision needed before Sprint 3 starts)

This sprint crosses these PLAN section 5 non-goals. Recommend the PO accepts them as a
group, records a Decision-log entry, and has PLAN section 5 reworded to "no provisioning
except clone and restore into a new, allowlisted VMID":

| Non-goal in PLAN section 5 | Story | What is crossed |
|----------------------------|-------|-----------------|
| "No guest provisioning: no create, clone, ..." | T-169, T-172 | clone and restore create guests. Both still refuse anything that would modify an existing guest |
| "No backup/restore (vzdump, PBS)" | T-170-T-172 | vzdump create, list, restore. No PBS-specific work (a PBS storage is just a storage), no prune, no delete of backups |
| "No disk or NIC operations, and no storage allocation" | T-168-T-172 | clone, vzdump and restore allocate space, so the token needs `Datastore.AllocateSpace` on the target storages |
| SR-35 never-grant list | T-173 | `VM.Clone`, `VM.Backup`, `Datastore.AllocateSpace` move from "never" to a new, optional role. SR-35, SR-37 and `privcheck.py` change |
| `endpoints.py` denylist | T-167 | `/vzdump`, `/clone`, and the write pattern `^/nodes/{node}/(qemu|lxc)$` (POST creates a guest) get narrow, shape-pinned exceptions |

Without that decision this sprint cannot start; Sprint 4 does not depend on it.

### Scope notes and corrections

- **New VMID.** Clone and restore take an explicit `newid`; the server never calls
  `/cluster/nextid` without a number (that would let Proxmox choose a VMID outside the
  allowlist); the free-number check before a clone (T-267) calls it only with `vmid` set to the
  caller's own new number. The new
  VMID must be inside the VMID allowlist (SR-12), must be absent from
  `/cluster/resources` (advisory only: Proxmox rejects an existing VMID itself and that is
  the real guard), and must differ from the source. In pool mode (M6) a new guest is not
  in the pool yet, so the clone tools take an optional `pool` that must be in
  `allowed_pools`; restore the same. The mutation guard locks **both** source and new VMID.
- **Full vs linked clone.** Only full clones: `full=1` pinned. A linked clone needs a
  template and templates are out of scope; a linked clone also ties the new guest's disks
  to the source and makes a later source delete unsafe. Target `storage` is optional, must be
  in a new `allowed_storages` list (NEW SR-C) when that list is set. Same-node only: no
  `target` parameter, since a cross-node clone is a migration.
- **Storage allowlist is new.** Clone, backup and restore write to storage, so the existing
  node and VMID lists are not enough. `allowed_storages` (SR-07 storage ids, unset = all).
  Recommend the PO defaults it to "required when any of these tools is enabled"; the
  pre-review decides.
- **Backups list.** Reuses `GET /nodes/{node}/storage/{storage}/content?content=backup`,
  which `pve_list_storage_content` already calls. It always returns `[]` on the lab
  (F-2, `TEST_REPORT.md`), so this tool cannot ship before F-2 is understood. **F-2 is
  moved here from Sprint 4** (T-166). Backups are filtered by the guest VMID that Proxmox
  reports **and** by the VMID in the volume id, and a backup whose guest is outside the
  allowlist is dropped (SR-13). `notes` is free text: `untrusted_text` only.
- **Create backup.** `POST /nodes/{node}/vzdump` for one guest. Pinned: `mode=snapshot` (no
  `stop` or `suspend`, so no downtime), `compress=zstd`, `remove=0`; absent: `mailto`,
  `script`, `hookscript`, `exclude-path`, `prune-backups`, `bwlimit`, `ionice`, `tmpdir`,
  `dumpdir`, `pigz`, `all`, `pool`, `exclude`. One guest per call (SR-18; `vmid` is a
  single int, never a list). Storage required and allowlisted. A backup runs for minutes to
  hours, so the default stays `wait=false`; the caller uses `pve_wait_for_task`. Locks: PVE
  places a `backup` lock on the guest and refuses snapshots and some power actions meanwhile;
  the mutation guard keeps one backup per node and per guest (NEW SR-D), and the task
  tracker follows the vzdump UPID (its ID is the guest VMID; verified in the lab, T-176).
- **Restore.** Creates a guest from an archive: `POST /nodes/{node}/qemu` with `archive` and
  `vmid`, `POST /nodes/{node}/lxc` with `ostemplate=<archive>` and `restore=1`. Pinned:
  `force` absent (so an existing VMID fails), `unique=1` for QEMU (new MACs; no duplicate
  NICs on the network), `start=0`, no `bwlimit`. The archive must be a `storage:backup/...`
  volume id, validated by a new strict validator (NEW SR-E), must be present in the content
  listing of an allowlisted storage, and the **source guest VMID in the archive must be in
  the VMID allowlist** (NEW SR-E): otherwise the tool lets an LLM read another guest's
  disks by restoring them to an allowed VMID (confused deputy, T-CD-1).
  Restoring a privileged container needs `root@pam`, which the token cannot be, so such a
  restore fails with the Proxmox 403; that is documented, not worked around.
- **Tier recommendation for restore: `destructive`.** Restore cannot overwrite an existing
  guest here, so it destroys no data. It is still the most powerful of the new tools: it
  brings arbitrary archive content (config and disks, possibly written by another tenant)
  onto the cluster, it allocates large amounts of storage, and a guest restored under a VMID
  an operator expects to be free is a surprise. Human confirmation (SR-16) is a cheap, fitting
  control for that. Clone (copies a guest the operator already allows, same node and same
  storage rules) and backup (read-only against the guest, writes a file to an allowlisted
  storage) stay `lifecycle`. The destructive-tier role and token therefore carry
  `Datastore.AllocateSpace`; the lifecycle role needs it too for clone and backup (a
  bounded exposure: storage exhaustion, T-DOS). Alternative for the PO: a fourth tier
  `provision` between lifecycle and destructive, which keeps the lifecycle token free of
  `VM.Clone`/`VM.Backup`. It is a larger change (tier model, SR-10, SR-35, configs, every
  golden) and is **not** recommended for 1.2; the optional `MCPGuestProvision` role below
  gives the same separation at the Proxmox ACL level.
- **Roles.** SR-35 gains an optional role `MCPGuestProvision` (`VM.Clone`, `VM.Backup`,
  `VM.Allocate`, `Datastore.AllocateSpace` on `/storage/<id>` for allowlisted storages)
  granted on the guest pool and on the new VMID range or pool, and assigned only to tokens
  that use these tools. `privcheck.py` accepts those privileges only at `lifecycle` and
  `destructive` tiers and refuses them at `read`.

### Stories

| ID | Story | Pri | Pts | Tier | SR | Deps | Roles |
|----|-------|-----|-----|------|----|------|-------|
| T-165 | **Security pre-review of M7.** As the Security Engineer, I review clone, backup and restore design and write the new requirements before code. | P0 | 5 | - | SR-12, SR-16, SR-19, SR-35, SR-37, NEW SR-C, D, E, F | PO decision on non-goals | sec |
| T-166 | **Fix or explain F-2 (storage content empty).** As an operator, I want `pve_list_storage_content` to show a storage's content, so that backups and disks can be listed. | P0 | 3 | read | SR-13, SR-35 | - | dev + qa |
| T-167 | **[G] Registry and surface, golden-first.** As a maintainer, I want the M7 endpoints, the narrowed denylist and the tool names landed once. | P0 | 5 | - | SR-05, SR-19, SR-32, NEW SR-F | T-165 | dev + sec |
| T-168 | **Storage allowlist and new-VMID target.** As an operator, I want `allowed_storages`, and a "new VMID" target kind that policy checks, so that creation tools cannot reach outside my scope. | P0 | 8 | - | SR-07, SR-12, NEW SR-C, SR-D | T-167 | dev |
| T-169 | **[G] Clone a VM or container.** As an operator, I want a full clone of one guest to a new VMID, so that I can duplicate a known-good guest. | P1 | 5 | lifecycle | SR-09, SR-12, SR-18, SR-31, NEW SR-C | T-168 | dev |
| T-170 | **[G] List backups.** As an operator, I want the backups of one guest or storage, filtered by my allowlists, so that I can choose one to restore. | P1 | 3 | read | SR-13, SR-23-25, SR-29 | T-166, T-167 | dev |
| T-171 | **[G] Create a backup.** As an operator, I want a snapshot-mode backup of one guest to an allowlisted storage. | P1 | 5 | lifecycle | SR-09, SR-17, SR-18, SR-30, NEW SR-D | T-168 | dev |
| T-172 | **[G] Restore a backup to a new VMID.** As an operator, I want to restore a backup of an allowlisted guest into a new, allowlisted VMID, with confirmation. | P1 | 8 | destructive | SR-09, SR-12, SR-16, NEW SR-E, SR-F | T-168, T-170 | dev |
| T-173 | **Roles, privcheck and setup guide for provisioning.** As an operator, I want the setup script and the startup check to know the new privileges. | P1 | 3 | - | SR-35, SR-36, SR-37 | T-165 | dev + docs |
| T-174 | **QA: clone and new-VMID policy.** As QA, I verify clone, storage allowlist and new-VMID rules against the fake PVE and hostile corpus. | P0 | 5 | - | SR-12, NEW SR-C | T-168, T-169 | qa |
| T-175 | **QA: backup, list and restore.** As QA, I verify backups, listing and restore, including the confused-deputy cases (foreign source VMID, forged volid). | P0 | 8 | - | SR-13, SR-16, SR-30, NEW SR-D, E | T-170-T-172 | qa |
| T-176 | **Live lab check of M7.** As QA, I run clone, vzdump and restore on the lab PVE 9 node and record UPID shapes and privileges. | P1 | 5 | - | SR-35 | T-174, T-175 | qa |
| T-177 | **Docs for M7.** As a user, I want the new tools, `allowed_storages`, the role and the restore rules documented. | P1 | 5 | - | SR-32, SR-36 | T-169-T-173 | docs |
| T-178 | **M7 security gate.** As the Security Engineer, I sign off release 1.1.0 (`reviews/T-178.md`). | P0 | 5 | - | all | T-174-T-177 | sec |

AC (compact):

- **T-165:** `reviews/T-165-prereview.md` plus SR text for: SR-C `allowed_storages` and
  clone/restore target rules; SR-D backup concurrency and storage budget; SR-E archive
  volume-id validator and source-guest allowlist; SR-F `unique=1`, `force` and `start`
  pins and the new-VMID rules. Decides restore tier (this document recommends
  `destructive`), whether `allowed_storages` is mandatory, the per-node backup cap, and
  the SR-35 role. Threat model gains a provisioning section (storage exhaustion, archive
  content, confused deputy).
- **T-166:** root cause of the empty listing found in the lab (token ACL path, a `vmid`
  filter, or a Proxmox rule) and either fixed or documented with the exact privilege
  needed; the strict xfail `test_storage_content_shows_the_lab_disks` turns green or is
  replaced by a documented limit. If the cause is a privilege this server cannot hold,
  `pve_list_backups` is dropped from the sprint and this is raised to the PO the same day.
- **T-167:** endpoints `QEMU_CLONE`, `LXC_CLONE`, `NODE_VZDUMP`, `QEMU_CREATE_RESTORE`,
  `LXC_CREATE_RESTORE` (the last two are the same paths as guest creation but every
  registry entry pins `archive` or `restore=1`; a guest create without them stays
  refused and has a test). All pins above in the registry. `volid` validator in
  `validation.py`. Goldens carry all 6 tools; 46 tools.
- **T-168:** `allowed_storages` in config; policy target kinds `storage` and `new_vmid`;
  new-VMID checks (allowlist, unused, not equal to source); `MutationGuard` lock keys
  include every `vmid` and `new_vmid` target of the call and one node key for vzdump;
  concurrency cap holds with the new keys.
- **T-169:** `pve_clone_vm` / `pve_clone_container(node, vmid, newid, name?, storage?,
  pool?, wait?, timeout_s?)`. `full=1` pinned; no `snapname`, `target`, `format`,
  `bwlimit`. `name` sanitized (SR-07 free text). Output `TaskStarted` with the new VMID.
- **T-170:** `pve_list_backups(node, storage, vmid?)`. Fields: volume id, guest VMID,
  creation time, size, format, protected flag, `verification` state; `notes` only under
  `untrusted_text`. Backups of out-of-allowlist guests dropped before the cap.
- **T-171:** `pve_create_backup(node, vmid, storage, wait?, timeout_s?)` as described above.
  A second backup on the same node or guest is refused by the guard with a clear message.
  Audit has the storage and the UPID.
- **T-172:** `pve_restore_vm` / `pve_restore_container(node, archive, newid, storage?,
  pool?, ...)`; destructive tier with elicitation and the canonical-target echo (D-02),
  declined attempts audited. Refuses: archive not in the listing, source VMID outside the
  allowlist, `newid` in use, any attempt to restore over an existing guest. No `force`.
- **T-173:** `PROXMOX_SETUP.md` role and `pveum` commands for `MCPGuestProvision`;
  `privcheck.py` encodes the privileges per tier; SR-35/37 text updated; setup script
  covered by a test.
- **T-174/T-175:** each new tool through the tier matrix, MCP surface, output-model
  golden, leakage canary, rate limit and audit tests; forged `volid` corpus (`../`,
  other storage, absolute paths, wrong extension); archive of guest 200 with allowlist
  100-109 refused; two concurrent backups; restore with `newid` of an existing guest.
- **T-176:** records the real UPID `id` field for vzdump, clone and restore, the
  privileges actually required, and whether `unique=1` is accepted; PVE 8 recorded as
  "not tested" if still missing (see Sprint 4).
- **T-178:** `TRACEABILITY.md` for SR-C to SR-F; goldens re-checked; no open P0/P1.

**Golden order in Sprint 3:** T-167 (registry and surface goldens), then
`output_models.golden.json` serially: T-170, T-169, T-171, T-172. T-168 and T-173 touch no
golden. T-172 merges last because its model reuses the backup entry shape from T-170.

**Capacity warning:** this sprint is 73 points, 14 stories; the restore pair (T-172 and the
restore part of T-175) is 16 points. If the M6 velocity is below about 45, move T-172 and the
restore QA to the start of Sprint 4 (a 1.1.0 without restore, then 1.1.1) instead of
dropping QA depth. The PO decides at the M6 review.

### Open risks (Sprint 3, M7)

1. **Confused deputy through backups.** A backup of an out-of-scope guest restored into an
   allowed VMID leaks that guest's data. Mitigated only if the source-VMID check parses the
   volume id correctly and agrees with the listing. A parser bug here is a data breach.
2. **Privilege growth.** The lifecycle token gains `Datastore.AllocateSpace` and `VM.Backup`.
   Storage exhaustion by a looping LLM is bounded only by the rate limit (SR-17), the
   backup cap and the operator's storage quotas.
3. **F-2 may not be fixable inside the privilege model**, which would remove list-backups
   and make restore unusable (no way to find an archive). Decided in T-166 in the first days.
4. **PVE behaviour not verified:** UPID shapes (vzdump, clone, restore), PVE 8 behaviour,
   whether `unique=1` and `pool` are accepted for a token without `Pool.Allocate`,
   and unprivileged container restore.
5. **Long tasks and the 300 s wait cap.** A backup outlives any wait; operators must poll.
   Docs must say so, and the tracker must not be stretched (SR-30).

---

## Sprint 4 - M8 release 1.2.0 "Transport trust"

**Sprint goal:** the server can verify the Proxmox TLS certificate by fingerprint before it
sends any credential, can show HA state of allowlisted guests, and the v1.0 verification debt
(PVE 8, HA and cluster, workflow linting) is closed.

**Tools added: 2** (read +2; the second depends on the HA privilege spike). New total:
**48 tools** (25 / 36 / 46 at read / lifecycle / destructive; 47 if `pve_get_ha_status` is
dropped).

New tools: `pve_list_ha_resources`, `pve_get_ha_status` (read).

### Non-goals and decisions crossed

| Item | Where | PO decision |
|------|-------|-------------|
| SR-28 and D-01.2: "v1 MUST NOT offer a fingerprint option" | T-181 | SR-28 is explicitly conditional ("if pinning is ever built"). Needs a Decision-log entry that the v1 exclusion is lifted, and the threat model updated first (T-179) |
| "No migration, HA, or replication" | T-184 | Read-only HA status only. No HA writes, no `/cluster/ha` write endpoints. The denylist pattern `^/cluster/(...|ha|...)` is for all methods and needs a GET-only exception |
| `tls.py` docstring "no pinning", T-014 | T-181 | Code and comments change |

### Scope notes and corrections

- **Pinning design.** A post-response check is insufficient (SR-28). The check must happen
  after the TLS handshake and **before any byte of the HTTP request is written**, on every
  new connection (pooled connections reconnect), including through the `http://` proxy
  (the pin applies to the tunnelled TLS to Proxmox, not to the proxy). Likely mechanism: a
  custom network backend or stream wrapper that calls `getpeercert(binary_form=True)` after
  `start_tls` and aborts on mismatch; the dev spike (T-180) proves this works with the
  `httpx2` transport, and the story falls back to "pin via `ca_bundle` only" (document, do
  not build) if it cannot. Comparison with `hmac.compare_digest`. Config:
  `tls_fingerprint_sha256` (64 hex, colons accepted, normalized); **mutually exclusive
  with** `tls_insecure_skip_verify`; with a pin the chain and hostname checks are replaced
  by the pin (Proxmox's own certificate is usually self-signed), and that mode shows in
  `pve_server_status` (`tls_mode`) and in a startup banner (D-08). Certificate renewal
  breaks the pin: the connection is refused, category `tls`, with no relaxed retry, and the
  docs explain the rotation procedure.
- **HA read tools: privileges decide.** `GET /cluster/ha/resources` lists resources the token
  can see by `VM.Audit` on the guest, so it needs no new privilege. `GET
  /cluster/ha/status/current` needs `Sys.Audit` on `/`, which SR-35/SR-37 never grant and
  refuse at startup (the same trap as F-1, `pve_get_cluster_status`). T-183 checks this on the
  lab first. If confirmed, `pve_get_ha_status` is dropped or implemented the F-1 way
  (fall back to what is readable), and the HA state of a guest is added to existing outputs
  from `/cluster/resources` (`hastate`, no new endpoint) instead.
- **F-2** moved to Sprint 3 (T-166) because `pve_list_backups` depends on it. Only a
  residual item would stay here.

### Stories

| ID | Story | Pri | Pts | Tier | SR | Deps | Roles |
|----|-------|-----|-----|------|----|------|-------|
| T-179 | **Security pre-review and threat-model update for pinning and HA.** As the Security Engineer, I update `THREAT_MODEL.md` (T-TLS-2, new pin-rotation and downgrade threats), rewrite SR-28 and add new requirements before any code. | P0 | 5 | - | SR-26, SR-27, SR-28, SR-19, SR-35, NEW SR-G, H | PO decision on SR-28 | sec |
| T-180 | **Spike: verify the pin before the first request byte.** As a developer, I prove a hook that aborts on a wrong fingerprint before `Authorization` is written, with and without the proxy. Timeboxed to one story. | P0 | 3 | - | SR-28, SR-26 | T-179 | dev |
| T-181 | **TLS fingerprint pinning.** As an operator with a self-signed Proxmox certificate, I want to pin its SHA-256 fingerprint, so that I do not have to disable verification. | P0 | 8 | - | SR-26, SR-27, SR-28, NEW SR-G | T-180 | dev |
| T-182 | **QA: pinning.** As QA, I verify SR-28 end to end: a TLS server with another certificate records the bytes it received and sees no credentials. | P0 | 5 | - | SR-28, SR-27, NEW SR-G | T-181 | qa |
| T-183 | **HA privilege spike on the lab.** As QA, I record which HA endpoints a read token can call and what each returns, on PVE 9 (and a cluster if available). | P1 | 2 | - | SR-35, SR-37 | T-179 | qa |
| T-184 | **[G] HA read tools.** As an operator, I want the HA state of my guests, so that I know whether Proxmox will restart a guest I stop. Includes registry, denylist exception and goldens for the sprint (golden-first inside the story). | P1 | 5 | read | SR-12, SR-13, SR-19, SR-23-25, NEW SR-H | T-179, T-183 | dev + sec |
| T-185 | **QA: HA tools.** As QA, I verify the HA tools against the tier matrix, allowlists, hostile names and the denylist exception. | P1 | 3 | - | SR-12, SR-13, SR-19, NEW SR-H | T-184 | qa |
| T-186 | **Verification plan for PVE 8 and HA/cluster.** As QA, I write the plan: hosts needed, roles, cases, expected results, tied to the T-135 leftovers and the HA-managed-guest case. | P1 | 3 | - | SR-35, SR-37 | - | qa |
| T-187 | **Execute the PVE 8 and cluster verification.** As QA, I run the plan on a PVE 8 node and a two-node cluster (needs the hosts; see risks) and record results in `TEST_REPORT.md`. | P1 | 5 | - | SR-35, SR-36, SR-37 | T-186, T-181, T-184 | qa |
| T-188 | **Workflow lint: zizmor and actionlint.** As a maintainer, I want both linters in CI, SHA-pinned, with findings fixed, so that the release pipeline is checked by real tools (T-139 only read it by hand). | P2 | 2 | - | SR-39, SR-40 | - | sec + dev |
| T-189 | **Docs for M8.** As a user, I want a pinning guide (how to get the fingerprint, rotation, `tls_mode`), HA tool docs and the verified-versions table. | P1 | 5 | - | SR-27, SR-28, SR-32 | T-181, T-184, T-187 | docs |
| T-190 | **M8 security gate.** As the Security Engineer, I sign off release 1.2.0 (`reviews/T-190.md`). | P0 | 5 | - | all | T-182, T-185, T-187-T-189 | sec |

AC (compact):

- **T-179:** `THREAT_MODEL.md` updated before T-181 starts (review trigger "any change to TLS
  or credential handling"); SR-28 rewritten from "deferred" to active, SR-G (pin config, mutual
  exclusion with insecure mode, per-connection check, rotation, banner, status field) and
  SR-H (HA read scope) added; verdict on pin plus proxy; decision on whether `ca_bundle` and
  a pin may be combined (default: refused).
- **T-180:** a test with a local TLS server on the loopback shows: wrong pin, zero
  application bytes received by the server; right pin, request served; reconnect after idle
  re-checks. Written up in `reviews/T-180.md`; if impossible, stop the sprint's pin stories and
  report to the PO.
- **T-181:** `tls_fingerprint_sha256` parsed and normalized; the TLS error never contains the
  fingerprints beyond a short prefix; no retry with relaxed settings; audit and
  `pve_server_status` show `tls_mode` (`ca`, `pin`, `insecure`); startup banner for pin mode.
- **T-182:** the SR-28 Verify cases both ways; mismatch after a certificate change on a live
  pooled connection; pin with the proxy; malformed pin values; fuzz of the normalizer; the
  leakage canary shows no secret and no full fingerprint in logs.
- **T-183:** per-endpoint table (`/cluster/ha/resources`, `/cluster/ha/status/current`,
  `/cluster/resources` `hastate`) with the status each returns for the read token.
- **T-184:** `pve_list_ha_resources` (resources whose guest is in the allowlists; `sid`
  re-validated as `vm:<vmid>` or `ct:<vmid>`; fields: state, group, max restart, max relocate;
  `comment` untrusted-text only) and, if T-183 allows, `pve_get_ha_status`. GET-only
  exception in the denylist with a test that any HA write is still refused. Goldens updated in
  the same merge.
- **T-187:** T-135 leftovers run (PVE 8 rows of `TEST_REPORT.md`, `VM.Monitor` on PVE 8, LXC
  rollback `start=0` on 8, HA-managed guest stop and shutdown, per-tier privileges); every
  row ends "pass", "fail" with a filed task, or "not tested" with the reason.
- **T-188:** both tools run in CI on workflow changes; findings fixed or recorded with the
  reason in the PR; no suppressions without a comment.

**Golden order in Sprint 4:** the registry and surface goldens change once, in T-184 (HA
tools; pinning adds no endpoint and no tool). `output_models.golden.json` changes in T-184
only. T-181 changes `pve_server_status` output (`tls_mode`), so its output-model golden entry
merges first, then T-184. No other golden story.

### Open risks (Sprint 4, M8)

1. **Pin hook may not be possible cleanly with the `httpx2` stack** (private hooks, proxy
   tunnel). Mitigated by the T-180 spike and its stop rule; a fall-back of "documented CA
   bundle only" is acceptable and is the PO's call.
2. **Lab hosts.** T-187 needs a PVE 8 node and a two-node cluster. Without them the debt
   stays and the release notes say "not tested". The PO or the user provides them, or the
   stories shrink.
3. **HA status needs a privilege the project refuses.** Likely outcome: one HA tool, not two,
   or only `hastate` in existing outputs.
4. **Pin rotation.** A Proxmox certificate renewal turns a working server into a failing one
   with a `tls` error; operators need a clear path (docs, exact error text).

---

## Summary

| Sprint | Milestone | Stories | Points | Tools added | Total tools |
|--------|-----------|---------|--------|-------------|-------------|
| 1 | M6 Operations | 13 (T-152-T-164) | 44 | 8 | 40 |
| 2 | M6.1 Operator setup | 11 (T-192-T-202) | 46 | 0 | 40 |
| 3 | M7 1.1.0 Clone and backup | 14 (T-165-T-178) | 73 | 6 | 46 |
| 4 | M8 1.2.0 Transport trust | 12 (T-179-T-190) | 51 | 2 | 48 |

Golden-change stories (Security-owned files): M6 T-153, T-156, T-157, T-158, T-159; M7
T-167, T-169, T-170, T-171, T-172; M8 T-184 (registry and surface) with T-181 touching one
output-model entry.

Decisions the PO must record before the sprint that needs them: M7 non-goal group (before
Sprint 3 planning); SR-28 and D-01.2 lifted (before T-179); restore tier (`destructive`
recommended); whether `allowed_storages` is mandatory.
