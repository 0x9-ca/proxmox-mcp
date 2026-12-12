# Project Plan — proxmox-mcp v1

Owner: Project Manager. Source of truth for scope and milestones.
Backlog and status live in [`docs/TASKS.md`](TASKS.md). Baseline technical
decisions and the Decision log (D-xx) live in
[`docs/TEAM_CHARTER.md`](TEAM_CHARTER.md). Security requirements `SR-01`–`SR-40`
live in [`docs/security/SECURITY_REQUIREMENTS.md`](security/SECURITY_REQUIREMENTS.md).
When this plan and an SR disagree, the SR wins unless a later Decision-log
entry says otherwise. Known deviations are listed in §7.

---

## 1. Goal

Ship a small, secure-by-default MCP server, stdio only, that lets an LLM client
inspect and operate a Proxmox VE cluster through a **curated, typed, tiered**
set of `pve_`-prefixed tools (SR-32). These rules hold everywhere:

- **Tier gating.** A tool above the enabled tier is never registered (SR-10).
  Its tier is re-checked again at call time (SR-11).
- **Validated requests.** Every input is validated, and so is every
  Proxmox-sourced value placed into a path (SR-06/07). All requests use one
  static endpoint registry and one URL builder (SR-05).
- **Untrusted output.** All Proxmox output is treated as untrusted: it is
  field-allowlisted, sanitized, size-capped and labelled. Free-text fields are
  **off by default** (SR-23–25).
- **Human confirmation.** Destructive actions need human confirmation via MCP
  elicitation (SR-16), and mutating calls are rate-limited (SR-17).
- **Audit.** Every mutating call is audit-logged as JSON, with no secrets
  (SR-31).
- **Privilege check at startup.** The server refuses over-privileged or
  `root@pam` tokens at startup (SR-37).

Target platform: Proxmox VE 8.x and 9.x. The exact version matrix is confirmed
in T-135.

---

## 2. Milestones

Each milestone has a **security review gate** (a `sec` task). A milestone is
"done" only when its gate is `done`. The Security Engineer has veto power.

| ID | Name | Scope | Exit criteria | Gate |
|----|------|-------|---------------|------|
| **M0** | Scaffolding & tooling | `uv` project, quality gates, CI, test harness with a fake Proxmox API, hostile-data corpus, DEPENDENCIES.md, threat model + SRs, CI follow-ups from the SR reconciliation (T-009) | `make check` green in CI with `uv sync --locked`; SR-38/39/40 controls in place; fake PVE usable | T-006 |
| **M1** | Core | `errors`, `config`, `auth`, `validation`, `endpoints` (static registry), `tls` (CA bundle + loud insecure flag, **no pinning**), `client`, `logsetup` (redaction), `audit`, `output` (sanitize + labelled output + free-text gating), `policy` (tiers, re-check, allowlists, annotations), `privcheck` (startup over-privilege check), `server` | Server starts over stdio with zero tools; stdout carries only MCP frames; canary secret never leaks; startup refuses bad config, insecure TLS above `read` without acknowledgement, and over-privileged/root tokens | T-030, T-031, T-032 |
| **M2** | Read-only tools | All `read`-tier tools (§3.1), including `pve_server_status` | Tool tests + hostile-data / second-order-injection suite + MCP surface tests (annotations, golden `tools/list`, no `list_changed`/sampling) pass; TOOLS.md read section | T-065 |
| **M3** | Lifecycle + async tasks | Task tracker + `pve_wait_for_task` (default 60 s, cap 300 s), power tools for VMs and containers, `pve_create_snapshot`, mutation guards (per-guest lock, concurrency cap) and rate limit | Lifecycle tools absent at `read`; every call is audited (attempt + outcome); waits bounded; rate limit enforced | T-090 |
| **M4** | Destructive tools | Elicitation confirmation (SR-16), target-echo guard (D-02, *not* a security control), snapshot rollback/delete, guest delete, allowlisted config updates | Destructive tools require elicitation (refused without it by default); golden tier matrix; abuse-case suite; SECURITY.md | T-113 |
| **M5** | Hardening & release | SR traceability audit, fuzzing, coverage ≥ 90 %, supply chain, live PVE run incl. SR-35 role verification, packaging, final docs | Every SR maps to code + test (or is documented as deferred); all gates green; security sign-off | T-139 |

**Status (2026-12-11).** M0 to M3 are closed (D-12, D-16, D-18; gate T-090
PASS) and M3 is merged into `main`. M4 is open on the `m4` branch (D-19); its
waves are in TASKS.md. M5 does not start without user direction. Real Proxmox
behaviour is unverified until T-135.

Milestones are sequential at their gates. Inside a milestone, work runs in
parallel batches (TASKS.md §"Parallelizable batches").

---

## 3. v1 tool list

Conventions:
- **Names** carry the `pve_` prefix (SR-32). Descriptions are static ASCII
  literals.
- **Path values.** `{node}`, `{vmid}`, `{storage}`, `{snapname}` and `{upid}`
  use the SR-07 validators. The node embedded in a UPID must equal `{node}`.
  Proxmox-sourced values (e.g. the node from `/cluster/resources`, or a
  returned UPID) are re-validated before use (SR-06).
- **Guest type.** `{type}` ∈ {`qemu`, `lxc`}. Snapshot tools take a required
  `guest_type` parameter (D-02 Q1).
- **Allowlists.** Every targeted tool checks the node/VMID allowlists before
  any request (SR-12). List tools filter their output by the same allowlists
  (SR-13).
- **Strict inputs.** Input models are strict and `extra="forbid"`. Request
  bodies come from explicit per-tool mappings. Dangerous flags (`skiplock`,
  `force`, `purge`, `destroy-unreferenced-disks`, `forceStop`, shutdown
  `timeout`) are **hard-coded**, never parameters (SR-09). All mutating tools
  take a single target (SR-18).
- **Output.** Output is an explicit per-tool model with `_notice`. Free-text
  fields appear only under `untrusted_text`, and only when
  `include_untrusted_text: true` is set (SR-24/25). Lists are capped at 500
  with `truncated`/`total` (SR-29).
- **Async results.** Async endpoints return `TaskRef {node, upid}`. Lifecycle
  tools accept an optional `wait` that is bounded by the tracker (D-02 Q5:
  default 60 s, cap 300 s).
- **Annotations** (SR-15): `read` tools set `readOnlyHint=true`; destructive
  tools and hard stops set `destructiveHint=true`. All tools set
  `openWorldHint=false`.
- **Privileges.** "Priv" follows the role table in SR-35, using **path-split roles** (D-04): guest privileges on the pool, `Sys.Audit` only on `/nodes/{node}` (never on `/vms` or `/pool`), `Datastore.Audit` only on `/storage/{id}`. Items marked *(unverified)* are confirmed in T-135.

### 3.1 Tier `read` (default) — 17 tools

| Tool | Proxmox endpoint(s) | Priv | Notes |
|------|---------------------|------|-------|
| `pve_server_status` | none (local); optionally the cached result of the startup `GET /version` | — | Server version, tier, `tls_verify` (SR-27), confirm mode, untrusted-text flag, allowlist summary, rate-limit settings. Never secrets |
| `pve_list_nodes` | `GET /nodes` | (ACL-filtered) | Filtered by node allowlist |
| `pve_get_node_status` | `GET /nodes/{node}/status` | `Sys.Audit` on `/nodes/{node}` | |
| `pve_get_cluster_status` | `GET /cluster/status` | `Sys.Audit` *(unverified, T-135)* | Node entries filtered by allowlist |
| `pve_list_vms` | `GET /nodes/{node}/qemu`; if `node` is omitted: `GET /cluster/resources?type=vm` filtered to `qemu` | `VM.Audit` | Names and tags are sanitized; `node` values are re-validated (SR-06) |
| `pve_get_vm_status` | `GET /nodes/{node}/qemu/{vmid}/status/current` | `VM.Audit` | |
| `pve_get_vm_config` | `GET /nodes/{node}/qemu/{vmid}/config` | `VM.Audit` | Explicit field allowlist; `cipassword`, `sshkeys`, `args`, `hookscript` and unknown fields are dropped; `description` only via opt-in |
| `pve_list_containers` | `GET /nodes/{node}/lxc`; if `node` is omitted: `GET /cluster/resources?type=vm` filtered to `lxc` | `VM.Audit` | As `pve_list_vms` |
| `pve_get_container_status` | `GET /nodes/{node}/lxc/{vmid}/status/current` | `VM.Audit` | |
| `pve_get_container_config` | `GET /nodes/{node}/lxc/{vmid}/config` | `VM.Audit` | Field allowlist; `lxc.*` raw keys are not passed through |
| `pve_list_storage` | `GET /nodes/{node}/storage` | `Datastore.Audit` | `comment` only via opt-in |
| `pve_list_storage_content` | `GET /nodes/{node}/storage/{storage}/content` (`content` enum filter) | `Datastore.Audit` | List capped |
| `pve_list_tasks` | `GET /nodes/{node}/tasks` (`limit` ≤ 500, `vmid`, `errors`) | own tasks; `Sys.Audit` on `/nodes/{node}` for all | Tasks outside the allowlist are dropped (SR-13) |
| `pve_get_task_status` | `GET /nodes/{node}/tasks/{upid}/status` | as above | `exitstatus` sanitized and capped |
| `pve_get_task_log` | `GET /nodes/{node}/tasks/{upid}/log` (`start`/`limit`, ≤ 200 lines) | as above | Log lines are free text: returned only with `include_untrusted_text`; otherwise the tool returns metadata and a "disabled by config" notice (the tool list stays config-invariant, SR-32) |
| `pve_wait_for_task` *(M3)* | polls `GET /nodes/{node}/tasks/{upid}/status` | as above | `timeout_s` default 60, cap 300; fixed interval ≥ 1 s; returns the current status on timeout |
| `pve_list_snapshots` | `GET /nodes/{node}/{type}/{vmid}/snapshot` | `VM.Audit` | Takes `guest_type`; the `current` pseudo-entry is marked; descriptions only via opt-in |

### 3.2 Tier `lifecycle` (M3) — 9 tools

| Tool | Proxmox endpoint | Priv | Notes |
|------|------------------|------|-------|
| `pve_start_vm` | `POST /nodes/{node}/qemu/{vmid}/status/start` | `VM.PowerMgmt` | `wait` optional |
| `pve_shutdown_vm` | `POST /nodes/{node}/qemu/{vmid}/status/shutdown` | `VM.PowerMgmt` | Graceful; `forceStop=0` and the timeout are hard-coded (SR-09) |
| `pve_stop_vm` | `POST /nodes/{node}/qemu/{vmid}/status/stop` | `VM.PowerMgmt` | Hard power-off; `destructiveHint=true` (D-01.4) |
| `pve_reboot_vm` | `POST /nodes/{node}/qemu/{vmid}/status/reboot` | `VM.PowerMgmt` | |
| `pve_start_container` | `POST /nodes/{node}/lxc/{vmid}/status/start` | `VM.PowerMgmt` | |
| `pve_shutdown_container` | `POST /nodes/{node}/lxc/{vmid}/status/shutdown` | `VM.PowerMgmt` | `forceStop=0` hard-coded |
| `pve_stop_container` | `POST /nodes/{node}/lxc/{vmid}/status/stop` | `VM.PowerMgmt` | `destructiveHint=true` |
| `pve_reboot_container` | `POST /nodes/{node}/lxc/{vmid}/status/reboot` | `VM.PowerMgmt` | |
| `pve_create_snapshot` | `POST /nodes/{node}/{type}/{vmid}/snapshot` | `VM.Snapshot` | `guest_type`; `snapname` per SR-07 (rejects `current`); `description` ≤ 1024 chars with controls stripped; `vmstate` is **not offered** (always 0; SR-35 note) |

### 3.3 Tier `destructive` (M4) — 6 tools

Every tool here (1) obtains **human confirmation via MCP elicitation**
(SR-16). If the client lacks elicitation, the call is refused unless the
operator sets `confirm_destructive: client`. Each tool (2) also requires a
`confirm` echo of the canonical target string. Per D-02 that echo is only a
guard against the LLM picking the wrong guest, **not** a security control.
All attempts and outcomes are audited, including `declined`.

| Tool | Proxmox endpoint | Priv | Notes |
|------|------------------|------|-------|
| `pve_rollback_snapshot` | `POST /nodes/{node}/{type}/{vmid}/snapshot/{snapname}/rollback` | `VM.Snapshot.Rollback`; the destructive role carries both `VM.Snapshot` and `VM.Snapshot.Rollback` (D-01.3, D-04) | `guest_type`; `start=0` hard-coded |
| `pve_delete_snapshot` | `DELETE /nodes/{node}/{type}/{vmid}/snapshot/{snapname}` | `VM.Snapshot` | `guest_type`; `force` is never sent |
| `pve_delete_vm` | `DELETE /nodes/{node}/qemu/{vmid}` | `VM.Allocate` | Pre-check stopped; `purge=0`, `destroy-unreferenced-disks=0` hard-coded; PVE protection respected |
| `pve_delete_container` | `DELETE /nodes/{node}/lxc/{vmid}` | `VM.Allocate` *(unverified, T-135)* | As above |
| `pve_update_vm_config` | `PUT /nodes/{node}/qemu/{vmid}/config` | `VM.Config.CPU`, `VM.Config.Memory`, `VM.Config.Options` | Typed params only: `name`, `description`, `tags`, `onboot`, `cores`, `sockets`, `memory`, `balloon`; optional `digest`; no free-form keys, no `delete`/`revert` |
| `pve_update_container_config` | `PUT /nodes/{node}/lxc/{vmid}/config` | same | Typed params only: `description`, `tags`, `onboot`, `cores`, `memory`, `swap`; optional `digest`. **No `hostname`, `nameserver` or `searchdomain`**: they need `VM.Config.Network` (D-04) |

Total in v1: **32 tools** (17 / 26 / 32 registered at read / lifecycle /
destructive).

---

## 4. Module map (planned)

```
src/proxmox_mcp/
  __init__.py  __main__.py  py.typed
  errors.py        # exception hierarchy, SR-22 categories, correlation IDs
  config.py        # frozen pydantic model; env + TOML; all SR-01 defaults
  auth.py          # token id/secret loading, file checks, env scrub, header
  validation.py    # SR-07 validators, build_path (quote safe="")
  endpoints.py     # static endpoint registry (SR-05, SR-19)
  tls.py           # SSLContext: CA bundle, TLS>=1.2, insecure flag (no pinning)
  client.py        # httpx2.AsyncClient (sole HTTP stack, D-03): trust_env=False, no redirects, caps, timeouts
  logsetup.py      # stderr logging, redaction filter, httpx loggers >= WARNING
  audit.py         # JSON-lines attempt/outcome records, 0600 + O_APPEND
  output.py        # sanitizer, field allowlists, untrusted_text gating, _notice
  policy.py        # tiers, call-time re-check, allowlists, annotations, registration,
                   # MutationRateLimiter (default pre_mutation hook; T-093 folded into T-018)
  privcheck.py     # startup GET /access/permissions check (SR-37)
  guards.py        # per-guest mutation lock, concurrency cap (M3)
  task_tracker.py  # bounded UPID wait (M3)
  confirm.py       # MCP elicitation confirmation (M4)
  target_guard.py  # echo-string wrong-target guard (M4)
  server.py        # MCPServer assembly, stdio, startup sequence, RLIMIT_CORE
  tools/
    __init__.py    # fixed list of tool modules (T-050)
    server_status.py cluster.py qemu_read.py lxc_read.py storage.py tasks.py snapshots.py
    qemu_power.py lxc_power.py qemu_destroy.py lxc_destroy.py qemu_config.py lxc_config.py
```

---

## 5. Explicit non-goals for v1

- **No generic API passthrough** in any form, and none of the SR-19 endpoint
  families.
- **No network transport:** stdio only.
- **No password/ticket auth.** API tokens only.
- **No guest interaction:** no guest-agent exec or file access, no
  console/VNC/SPICE/termproxy, no node shell.
- **No guest provisioning:** no create, clone, template, import, cloud-init
  regeneration, or ISO/template upload.
- **No migration,** HA, or replication.
- **No backup/restore** (vzdump, PBS).
- **No disk or NIC operations,** and no storage allocation.
- **No infrastructure configuration:** network/SDN, firewall, storage
  definitions, Ceph, cluster membership, or certificates.
- **No access management:** users, groups, tokens, ACLs, roles, or realms.
  The only `/access` call is the startup `GET /access/permissions` (SR-37).
- **No node operations:** node power, apt, services, or subscriptions.
- **No multi-target mutations** (lists, pools, tags) (SR-18).
- **No multi-cluster.** One PVE endpoint per process.
- **No caching or background polling.**
- **No MCP resources, prompts or sampling,** and no `list_changed` (SR-33).

## 6. Post-v1 backlog

Items marked "Scheduled" are planned in [`docs/BACKLOG_V1X.md`](BACKLOG_V1X.md) (M6 to M8, D-22). The rest is not scheduled.

| Item | Notes |
|------|-------|
| TLS certificate fingerprint pinning | Deferred by D-01.2. If built, it must verify the pin on the connection **before** any credential is sent (SR-28). A post-response check is insufficient. Planned design: a custom transport/SSL hook. Needs its own threat review. **Scheduled: M8 (T-179 to T-182)** |
| Guest suspend/resume | Lifecycle candidates. **Scheduled: M6 (T-155), VMs only; LXC has no supported suspend** |
| Stop a running task (`DELETE /nodes/{node}/tasks/{upid}`) | **Scheduled: M6 (T-156)** |
| `vmstate` (RAM) snapshots | Needs `Datastore.AllocateSpace` (SR-35) |
| Pool-scoped allowlists | Validator already defined (SR-07). **Scheduled: M6 (T-154)** |

## 7. Decisions applied and open deviations

- **D-01 and D-02 applied:** Q1–Q5 resolved. Pinning is out of v1; hard stops
  stay in `lifecycle` with `destructiveHint`; elicitation is the confirmation
  control; `hypothesis` is accepted as a dev-only dependency; waits default to
  60 s with a 300 s cap.
- **D-04 applied:**
  - Path-split roles.
  - Container config update drops the network-related keys.
  - The privilege check is version-aware for PVE 8 and 9: `VM.Monitor` was removed in 9, and on 9 `Sys.Audit` on `/vms` grants monitor `info` (T-044, T-045).
  - Unverified setup-guide items are checked in the live run (T-135) before release.
- **D-05 to D-12 applied:**
  - Single secret unwrap in `auth.py` (D-05); logging redaction by literal registration only.
  - M1 Part A/B/C fixes (D-06, D-09, D-11): `ca_bundle` and `proxy` are file-only and `proxy` is `http://` only; the endpoint registry has pinned values and a method-aware denylist; the **registry golden test is owned by Security** and any registry change needs its sign-off.
  - Audit semantics (D-07) and startup warning banners (D-08).
  - SR-37 fails closed (D-10/D-11): REFUSE, WARN or always-refuse by finding kind; `Sys.Audit` on `/`, `/vms` or `/pool` is refused (PC-1).
  - The mutation rate limiter lives in `policy.py` (T-093 folded into T-018). `pre_mutation` hooks must append (P-1, fixed in T-050) before T-084 and T-100.
  - D-12 carries into M2: duplicate startup warnings (T-069), early env-secret scrub (T-070), `wakeonlan` denylist (T-071), CL-2 and gate hardening (T-072, T-073), QA leftovers (T-074), and the doc follow-ups (T-075, T-076). Into T-135: PVE 9 `PVEAuditor`, unusual ACL paths, LXC rollback `start=0`.
- **Deviation to reconcile with Security:** SR-30 says the task wait defaults
  to 120 s with a 600 s cap. D-02 Q5 (a later decision) sets 60 s / 300 s,
  which is within SR-30's bounds. The plan follows D-02. Security is asked to
  align the SR-30 text.
- **Naming note:** SR-39 lists a `sanitize` module in its coverage set. In
  this plan, sanitization lives in `output.py` (T-016, already dispatched).
  The coverage gate must include `output.py`.

## 8. SR traceability

Every task in TASKS.md cites its SR IDs. The SR → task coverage matrix is at
the end of TASKS.md. T-130 (M5) audits it end to end against code and tests.
