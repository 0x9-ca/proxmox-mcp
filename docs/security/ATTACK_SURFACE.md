# Attack surface

Status: Sprint 6 development branch, after 1.2.0. Recorded 2026-12-16 by the Security Lead.
This is a map, not a verdict. It complements [THREAT_MODEL.md](THREAT_MODEL.md) (actors
T1 to T7, boundaries TB1 to TB6) and [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md)
(SR-01 to SR-51). Where this map and those two disagree, treat it as a finding.

Evidence marks used below:

- **[R]** checked by running code during this review (registry enumeration, small probes,
  the `tests/security` and `tests/harness` folders, the Sprint 6 tool tests);
- **[C]** read in the source at this commit, not executed;
- **[D]** taken from a project document or record, not re-verified.

Anything without a mark is [C]. Section 8 lists what was not mapped.

## 0. One page

**What is protected:** the Proxmox API token; the guests, snapshots and backups the token
can change; the facts about guests the operator chose to hide (allowlists, pools); the
operator's intent (tier, allowlists, switches); the audit trail; the integrity of the
released package.

**Who attacks:** (1) text the model reads and obeys (a prompt-injected model is the normal
case, not the edge case); (2) whoever controls what Proxmox returns (a guest owner who can
set names, tags, descriptions and task text; a hostile or impersonated endpoint);
(3) whoever can edit the operator's files or the MCP client's configuration; (4) whoever
can change a dependency, a workflow or a release.

**Where the server stands:** between an untrusted caller (the model) and a trusted but
attacker-influenced data source (Proxmox). It trusts the operator's configuration
completely. It does not trust the model for anything, and it does not trust the MCP client
for the destructive confirmation only when `confirm_destructive = "require"`.

**The five things that carry the weight:**

1. the tier and the tool set registered at startup (`tools/__init__.py`, `policy.py`);
2. the static endpoint registry: 44 fixed method and path pairs, pinned parameters, a
   forbidden-path list (`endpoints.py`) **[R]**;
3. allowlists applied to every call and to every row returned (`policy.py`, `pools.py`,
   `tools/_support.py`);
4. the output models: nothing from Proxmox reaches the model except through a typed,
   capped, cleaned field (`output.py`);
5. the Proxmox ACL of the token, checked at startup (`privcheck.py`). It is the only
   control that still holds if the process itself is compromised.

**What does not hold by design:** a model at the `lifecycle` tier acts with no human in
the loop; a client that answers its own questions defeats the destructive confirmation;
anything that can set the server's environment can raise the tier; a pushed release tag
publishes with no second person.

## 1. Assets and trust boundaries

| Asset | Where it lives | Who can reach it |
|---|---|---|
| API token secret | Secret file (owner-only) or one environment variable; process memory | Same-user processes; a compromised dependency |
| Guest state and data | Proxmox | The token, within its ACL |
| Facts about hidden guests | Proxmox | Should be nobody on the MCP side |
| Operator intent | Config file, `PROXMOX_MCP_*` environment, MCP client config | The operator; anything that can write those |
| Trust anchors | `ca_bundle` file or the system CA store | The operator; root |
| Audit trail | stderr and an optional owner-only file | The operator; same-user processes |
| Release artefacts | Repository, CI, package index | Maintainers; the CI platform |

| Boundary | Crosses | Direction of distrust | Main control |
|---|---|---|---|
| B1 model and MCP client to server | stdio, JSON-RPC | Caller is untrusted | Strict schemas, tier, allowlists, budget, confirmation |
| B2 server to Proxmox | HTTPS, API token | Endpoint must be proven | TLS verification, fixed base URL, no redirects, no proxy from the environment |
| B3 Proxmox to server | Response bodies, task text, error text | Data is untrusted | Size caps, shape checks, output models, free text off by default |
| B4 server to model | Tool results and errors | Must not carry instructions, secrets or hidden facts | Output models, fixed error texts, secret masking |
| B5 operator to server | Config file, environment, CLI | Trusted, but files are checked | Ownership and mode checks, file-only keys, cross-checks |
| B6 server to local sinks | stderr log, audit file | Must not carry secrets or forged lines | Redaction, control-character stripping, one line per record |
| B7 source to user | Lock file, CI, release workflow, package index | Trusted, lightly guarded | Hash-locked dependencies, pinned actions, trusted publishing, provenance |
| B8 server to the human who confirms | Elicitation question shown by the client | The client displays it | Server-written text, validated identifiers only |

stdio is the only transport. There is no listening socket, no HTTP transport and no MCP
authentication; the process inherits the trust of whoever started it.

## 2. Entry points

### 2.1 Tools

44 tools, all registered from one table at startup; a tool above the configured tier, or
behind a switch that is off, is not registered and an unknown name gets one fixed refusal
**[R]**. Golden counts: 22 read, 34 up to lifecycle, 40 up to destructive, plus 1 read and
1 lifecycle tool behind `backup_tools` and 2 destructive tools behind `clone_tools`
(`tests/fixtures/tier_tools.json`) **[R]**.

Common to every tool: arguments are validated twice (the SDK schema, then the server's
own types in `validation.py`); unknown argument names are refused; `node`, `vmid`,
`storage` and pool arguments are checked against the allowlists before any request; the
path is built only from validated values by one builder. "Reach" below always means
"within the allowlists and the token's ACL".

**Read tier.** No confirmation, no audit record, **no rate limit** (bounded only by the
request concurrency limit, the timeouts and the response caps).

| Tool | Inputs from the model | Endpoints | Proxmox privilege |
|---|---|---|---|
| `pve_server_status` | none | none (local posture) | none |
| `pve_list_nodes` | none | `GET /nodes` | authenticated, ACL-filtered |
| `pve_get_node_status` | node | `GET /nodes/{node}/status` | Sys.Audit |
| `pve_get_cluster_status` | none | `GET /cluster/status`, `GET /nodes` | Sys.Audit |
| `pve_list_cluster_resources` | type, optional node | `GET /cluster/resources` | ACL-filtered |
| `pve_list_vms`, `pve_list_containers` | optional node | `GET /cluster/resources`, guest list of a node | VM.Audit |
| `pve_get_vm_status`, `pve_get_container_status` | node, vmid | guest `status/current` | VM.Audit |
| `pve_get_vm_config`, `pve_get_container_config` | node, vmid | guest `config` | VM.Audit |
| `pve_get_vm_pending`, `pve_get_container_pending` | node, vmid | guest `pending` | VM.Audit |
| `pve_get_vm_metrics`, `pve_get_container_metrics` | node, vmid, timeframe, cf | guest `rrddata` | VM.Audit |
| `pve_list_snapshots` | node, guest type, vmid | guest `snapshot` | VM.Audit |
| `pve_list_storage` | node | `GET /nodes/{node}/storage` | Datastore.Audit |
| `pve_list_storage_content` | node, storage, optional content and vmid | storage `content`, `GET /cluster/resources` | Datastore.Audit |
| `pve_list_backups` (switch `backup_tools`) | node, storage, optional vmid | storage `content` (backups only), `GET /cluster/resources` | Datastore.Audit |
| `pve_list_tasks` | node, limit (500 at most), start, optional vmid, errors only | `GET /nodes/{node}/tasks` | own tasks; Sys.Audit for all |
| `pve_get_task_status` | node, task ID (256 at most) | task `status` | own tasks; Sys.Audit for all |
| `pve_wait_for_task` | node, task ID, timeout (300 s at most) | task `status`, polled | as above |
| `pve_get_task_log` | node, task ID, start, limit (200 at most) | task `log` | as above |

**Lifecycle tier.** Mutating. No human confirmation. Counted by the mutation budget
(default 10 a minute and 100 a session; 0 turns mutations off), one mutation per guest at
a time, audited (attempt before the request, outcome after; no audit line means no
request).

| Tool | Inputs from the model | Endpoints | Proxmox privilege | Fixed by the server |
|---|---|---|---|---|
| `pve_start_vm`, `pve_start_container` | node, vmid, wait, timeout | `POST .../status/start` | VM.PowerMgmt | none |
| `pve_shutdown_vm`, `pve_shutdown_container` | same | `POST .../status/shutdown` | VM.PowerMgmt | no forced stop, timeout 180 |
| `pve_stop_vm`, `pve_stop_container` | same | `POST .../status/stop` | VM.PowerMgmt | none |
| `pve_reboot_vm`, `pve_reboot_container` | same | `POST .../status/reboot` | VM.PowerMgmt | timeout 180 |
| `pve_suspend_vm`, `pve_resume_vm` | same | `POST .../status/suspend`, `resume` | VM.PowerMgmt | never to disk |
| `pve_create_snapshot` | node, guest type, vmid, snapshot name, **description (free text, 1024 at most)**, wait, timeout | `POST .../snapshot` | VM.Snapshot | no memory state |
| `pve_stop_task` | node, task ID | `DELETE /nodes/{node}/tasks/{upid}` | own tasks only | only the token's own tasks, a short fixed list of task types, never a backup or a clone |
| `pve_create_backup` (switch `backup_tools`) | node, vmid, storage, wait, timeout | resources, storage list and content, node status, task list, then `POST /nodes/{node}/vzdump` | VM.Backup and Datastore.AllocateSpace | snapshot mode, no pruning, fixed compression, a cap of backups per guest |

**Destructive tier.** Everything above, plus: the call must repeat its target in a
`confirm` argument (a wrong-target guard, not a control against a hostile model), and a
human is asked through the client (see 2.2).

| Tool | Inputs from the model | Endpoints | Proxmox privilege | Fixed by the server |
|---|---|---|---|---|
| `pve_delete_vm`, `pve_delete_container` | node, vmid, confirm | status and config reads, then `DELETE` on the guest | VM.Allocate | no purge, unreferenced disks kept; a running or protected guest is refused |
| `pve_rollback_snapshot` | node, guest type, vmid, snapshot name, confirm | config read, then `POST .../rollback` | VM.Snapshot.Rollback | guest not started afterwards |
| `pve_delete_snapshot` | node, guest type, vmid, snapshot name, confirm | `DELETE .../snapshot/{name}` | VM.Snapshot | none |
| `pve_update_vm_config` | node, vmid, name, **description**, tags, onboot, cores, sockets, memory, balloon, digest, confirm | `PUT .../config` | VM.Config.CPU, Memory, Options | a fixed set of keys; no disk, network, boot, hook or passthrough key exists |
| `pve_update_container_config` | node, vmid, **description**, tags, onboot, cores, memory, swap, digest, confirm | `PUT .../config` | same | same |
| `pve_clone_vm`, `pve_clone_container` (switch `clone_tools`) | node, vmid, new guest ID, storage, pool, name (VM only), wait, timeout, confirm | resources, storage list, source config, node status, task list, **`GET /cluster/nextid` with the new ID**, then `POST .../clone` | VM.Clone, VM.Allocate, Datastore.AllocateSpace (SDN.Use for a network device) | full clone only; the new ID is always the caller's validated number, never one Proxmox chose |

What no tool can do, at any tier **[R: registry enumeration and the forbidden-path
check]**: run a command in a guest, open a console, read or write a file, migrate, restore,
resize or move a disk, change network, firewall, storage, user, ACL or node settings,
download or upload, or pass an arbitrary path or parameter through.

### 2.2 The confirmation path

- `confirm_destructive = "require"` (default): the server asks a question through the
  client and proceeds only on an explicit accept. The question text is written by the
  server; it carries validated identifiers and a few server-read facts, never Proxmox
  free text. For config updates it names the keys that change; values are shown only for
  numbers and switches.
- Older protocol versions: the question is asked inside the call, with a time limit and
  one open question at a time. Newer protocol versions: the call ends with "input
  required" and a single-use state bound to the tool and its exact arguments; the answer
  is a new call that goes through every check again (`confirm.py`, `policy.py`).
- `confirm_destructive = "client"`: no question; the client is trusted to have asked.
- The human sees what the client shows. A client that auto-accepts, hides or rewrites the
  question is outside what the server can detect.

### 2.3 Configuration keys and environment

One config file (path from `--config` or `PROXMOX_MCP_CONFIG`; opened without following
links; must be owned by the user or root, not group- or world-writable, small). Every key
can also come from `PROXMOX_MCP_<KEY>`, and **the environment wins over the file**
**[R]**, except the file-only keys.

| Group | Keys | Environment allowed | Why it matters |
|---|---|---|---|
| Target and identity | `base_url`, `token_id`, `token_secret_file` | yes | Where the token is sent and which token |
| Secret | `PROXMOX_MCP_TOKEN_SECRET` (variable only) | n/a | Alternative to the secret file; exactly one source is accepted |
| Agency | `tier`, `confirm_destructive`, `mutations_per_minute`, `mutations_per_session` | yes | How much the model may do and whether a human is asked |
| Scope | `allowed_nodes`, `allowed_vmids`, `allowed_pools`, `allowed_storages` | yes (storages refused from the environment while a switch is on; with `clone_tools`, the three clone limits are warned about when set there) | What the model may see and touch |
| Optional tools | `backup_tools`, `clone_tools`, `backup_max_per_guest` | **file only** | Adds tools and privileges |
| Transport | `ca_bundle`, `proxy`, `tls_insecure_skip_verify`, `i_understand_tls_risk` | **file only** | Trust anchors and the path of the token |
| Exposure | `include_untrusted_text`, `allow_overprivileged_token` | yes | Free text to the model; start despite an over-privileged token |
| Limits | `timeout_*`, `max_concurrent_requests`, `max_response_bytes`, `max_list_items` | yes | Resource bounds |
| Audit | `audit_log_path` | yes | Where the audit file is written |

Cross-checks at load **[R for the file-only refusals]**: a switch needs
`allowed_storages`; `clone_tools` also needs a guest list or a pool list; insecure TLS
above the read tier needs the second acknowledgement key; `root@pam` tokens are always
refused. Server arguments: `--config`, `--log-level`, `--version`.

### 2.4 Operator command line

Separate from the server; never reachable through MCP (`cli/`, entered from `__main__.py`).

| Command | Reads | Writes | Network | Notes |
|---|---|---|---|---|
| `doctor` | Config, environment, secret file metadata, CA bundle, intent file | nothing | none; with `--online` three fixed GET requests to the configured `base_url` only | Reuses the server's own checks; sees the shell's environment, not the MCP client's |
| `init` | Answers from the terminal; the secret through the same intake as `token import` | Config, secret file, intent file, owner-only, in an owner-only directory; never over an existing file | none | A tier above read or a very wide guest list needs a phrase typed on the controlling terminal; non-interactive mode is capped at read; the weakening keys cannot be written |
| `token import` | The secret from a hidden prompt, a pipe, Proxmox's own JSON output, or a framed bundle with a checksum and an optional CA | Secret file (atomic, owner-only), optional CA file | none | No option takes a secret; nothing derived from the secret is printed beyond a short check value |
| `print-client-config` | Config path | stdout only | none | Paths only, never a secret |

The intent file is advisory: `doctor` reports drift from it; the server does not read it.

## 3. Data flows that carry untrusted data

**F1. Proxmox response to model.**
`client.py` (status, content type, size cap while streaming, JSON only, envelope shape)
then the tool handler (allowlist filter on the **raw, re-validated** node and guest ID;
list cap) then `output.py` models (one declared type per field;
text cleaned: control, escape, bidirectional, zero-width and tag characters removed, then
normalised, then capped) then the structured result. Unknown fields are dropped: a field
that is not in a model does not exist for the model. Free text (descriptions, comments,
backup notes, task log lines, task exit text) sits under one key, `untrusted_text`, and is
absent unless the operator sets `include_untrusted_text`.

**F2. Proxmox error to model.** Upstream status codes map to a fixed set of error codes
with fixed texts (`errors.py`). Proxmox's own words reach the model only with
`include_untrusted_text`, cleaned and capped. Every error carries a random correlation ID.

**F3. Model arguments to Proxmox.** Validated arguments only, placed into a registry
template and a fixed parameter set. Several model-chosen text values travel outward: at the lifecycle tier (no human asked) the
snapshot `description` and the snapshot name; at the destructive tier the config `description` of a VM and of a
container, the VM `name` (config update and clone) and the `tags` of a VM and of a container. The
descriptions are bounded and cleaned on the way out; the VM name, the snapshot name and the tags
are held to a pattern or character class. All are stored in Proxmox and come back to every later
reader of that guest.

**F4. Anything to the logs.** stderr only (stdout is the protocol). Every record is
redacted for the registered secret and for authorization header forms before any handler
sees it; exception text is not rendered by default (`logsetup.py`). Library loggers are
capped at warning.

**F5. Mutating calls to the audit trail.** JSON lines, ASCII-escaped, one record per line,
values stripped and clipped, arguments passed through a key-based redaction twice
(`audit.py`). Proxmox free text is not written. If the attempt record cannot be written,
the request is not sent. Read calls and arguments rejected by the SDK schema are not
audited.

**F6. Model arguments to the human.** The confirmation question (2.2).

## 4. Threats, controls and residual risks by surface

Residual risks carry an ID (AS-n), the role that owns them and the date they were last
recorded. "No dated acceptance found" means exactly that: the risk is known in the code or
the docs, but no dated, owned decision could be found; the date given is today's and the
owner is proposed.

### 4.1 Tool surface (B1)

| Threat | Control | Implemented in |
|---|---|---|
| Call a tool above the tier (EoP) | Not registered; tier re-checked on every call | `tools/__init__.py`, `policy.py` |
| Reach a guest, node or storage outside scope (EoP) | Allowlists on arguments before any request; guest pool looked up from one fresh snapshot; re-checked after a confirmation | `policy.py`, `pools.py`, `config.py` |
| Path or parameter injection (Tampering) | Closed types for every identifier; one path builder; registry rejects unknown parameters; forbidden-path list checked at import | `validation.py`, `endpoints.py` |
| Dangerous flags (force, skip lock, purge, memory state) | Pinned by the registry or absent from every schema; a never-parameter list | `endpoints.py`, tool modules |
| Runaway or looping model (DoS) | Mutation budget, per-guest lock, global concurrency cap, bounded waits | `policy.py`, `guards.py`, `task_tracker.py` |
| Stop someone else's task | Only the token's own tasks and a fixed list of types | `tools/tasks.py` |
| Deny having acted (Repudiation) | Attempt and outcome records with correlation ID and task ID | `audit.py` |

Residual:

- **AS-1** A model at the lifecycle tier can stop, reboot and suspend guests, create
  snapshots and (with the switch) backups with no human in the loop, up to the budget.
  Availability and storage use are at risk by design. Owner: Product Owner. No dated
  acceptance found; recorded 2026-12-16.
- **AS-2** Outbound free text: a model can store bounded text in Proxmox through a
  snapshot description without confirmation, and through a config description or name with
  a confirmation that does not show the text. This is a storage place for injected
  instructions and a slow outbound channel to anyone who reads the guest in Proxmox.
  Owner: Security Lead. No dated acceptance found; recorded 2026-12-16.
- **AS-3** Read tools have no rate limit and are not audited. A model can poll, hold
  waits and read everything in scope without a trace other than debug logs.
  Owner: Security Lead. No dated acceptance found; recorded 2026-12-16.

### 4.2 Confirmation (B8)

| Threat | Control | Implemented in |
|---|---|---|
| Model answers the question itself | The answer comes from the client, not from tool arguments; the `confirm` argument is only a target echo | `confirm.py`, `target_guard.py` |
| Answer replayed for another target | State is single-use and bound to the tool and exact arguments by a digest; pending questions are capped | `confirm.py` |
| Target changes between question and action | Scope and guest re-checked after the answer | `policy.py` |
| Question text carries injected text | Server-written text, validated identifiers, no Proxmox free text | `confirm.py`, tool `prompt_facts` |

Residual:

- **AS-4** A client that approves its own questions, or `confirm_destructive = "client"`,
  removes the human. Stated as out of scope in THREAT_MODEL section 6. Owner: Product
  Owner. No dated acceptance found; recorded 2026-12-16.
- **AS-5** The question for a config update names keys, not text values; the question for
  a clone does not show the new name. A human approves a change whose text they did not
  see. Owner: Security Lead. No dated acceptance found; recorded 2026-12-16.

### 4.3 Clone and the free-number read (B1, B3)

| Threat | Control | Implemented in |
|---|---|---|
| Clone over, or onto the number of, a guest outside scope | New ID checked against the guest list; a visible holder refused before the question; the free-number read just before the request; Proxmox's own refusal mapped as a second control | `tools/clone.py`, `policy.py` |
| Proxmox words or the holder's kind leak in the refusal | One fixed code and text for every unusable number | `errors.py`, `tools/clone.py` |
| Proxmox chooses the number | The read is never sent without the caller's number: the registry requires the key and refuses the entry at load without it (T-274), and the handler and a test guard it | `tools/clone.py`, `endpoints.py` |
| Clone into a pool or storage outside scope | Pool required and listed under a pool list; storage listed; privilege paths checked at startup | `tools/clone.py`, `privcheck.py` |

Residual:

- **AS-6** The free-number read answers for every guest in the cluster, whatever the
  token may see; Proxmox applies no ACL to it **[D: lab record; R: against the test
  double]**. The refusal text is the same for every unusable number, and no Proxmox words
  are shown. Even so, a caller who can use the clone tools can learn that a number is
  held by a guest it cannot see **[R]**; how many numbers can be asked depends on which
  lists are configured. Bounds: destructive tier, the switch, one confirmation and one
  unit of the mutation budget per number, an audit record per try, and a free number
  produces a real clone. That the read also answers for hidden guests is stated in
  docs/TOOLS.md. An earlier form (Proxmox's own refusal of the clone request) was ruled
  Low and accepted on 2026-12-15. Owner: Security Lead. The Sprint 6 form is Medium by the
  team's scale (disclosure about hidden guests): the main set-up is closed by an argument
  check and the rest is accepted by the repository owner on 2026-12-16 (T-CLONE-1 in
  the threat model). Detail in the private review file.
- **AS-7** If the token cannot see node-level tasks, the check for a clone already running
  is skipped with a warning in the result, and the clone proceeds. Owner: Security Lead.
  No dated acceptance found; recorded 2026-12-16.
- **AS-8** A short window remains between the last check and the request (clone, backup,
  every pool-scoped mutation). Proxmox's own locks are the backstop. Owner: Security Lead.
  Recorded in the Sprint 6 backup review, 2026-12-15.

### 4.4 Proxmox responses and output shaping (B3, B4)

| Threat | Control | Implemented in |
|---|---|---|
| Instructions in names, tags, descriptions, task text (indirect prompt injection) | Free text off by default and labelled; labels capped (32, 64, 128); tags limited to the Proxmox character class, 16 of 32 characters | `output.py` |
| Invisible or terminal-control characters | Stripped before and after normalisation | `output.py` |
| A cut identifier that names another object | Identifiers are never cut: over the cap the row is left out (lists) or the read fails (single object) | `output.py`, `tools/_support.py` |
| Rows vanish silently | `total`, `truncated`, and from Sprint 6 `dropped` | `tools/_support.py`, `tools/tasks.py` |
| Counts reveal hidden guests | Allowlist filter first, counting after | `tools/_support.py` |
| Forged cut marker | The marker's first character does not survive normalisation of upstream text; in a tag list the marker is outside the tag class **[R]** | `output.py` |
| Oversized or malformed body (DoS) | Streamed size cap, JSON only, envelope shape, list cap | `client.py` |
| Secret echoed back by Proxmox | Registered secret masked in output and error text, also across a cut | `output.py`, `logsetup.py` |
| Redirect or proxy from a hostile endpoint | Redirects off, environment proxies ignored, fixed base URL | `client.py` |
| An upstream value steers a later request | Raw re-validation before reuse; task `id` now taken from the validated task ID | `validation.py`, `task_tracker.py` |

Residual:

- **AS-9** Text that fits inside the caps is still shown: 64 characters of a guest name,
  16 tags, 128 characters of a structured config string are enough for a short
  instruction. With `include_untrusted_text` the room is 2048 characters per field and
  whole task logs. Stated in SR-23. Owner: Security Lead. Recorded 2026-12-15 (Sprint 6
  clip design).
- **AS-10** Identifier-valued output fields are cleaned like other text before the length
  check, so an identifier that contained removed characters is shown in its cleaned form.
  Node, guest ID, storage, snapshot and task ID fields are re-validated raw first; not
  every identifier field is **[R for the cleaning; C for which fields are re-validated]**.
  No tool takes the affected fields back as a target today. Low. Owner: Security Lead.
  Recorded 2026-12-16; detail in the private review file.
- **AS-11** A statement in the product docs about the exact length of a cut label does not
  hold for one class of input **[R]**. The marker itself is still truthful. By the team's
  scale a wrong statement in a security document is Medium; the practical effect is Low.
  Owner: Security Lead. Recorded 2026-12-16; detail in the private review file.
- **AS-12** A valid structured config string longer than its cap is shown cut. That is a
  loss of information for the reader, not a bypass. A diary note proposes a higher cap for
  two fields; code and docs both say 128. Owner: Security Lead. Open question, recorded
  2026-12-16.

### 4.5 Transport and credentials (B2)

| Threat | Control | Implemented in |
|---|---|---|
| Token sent to the wrong endpoint | HTTPS only, fixed and validated base URL, certificate and host name verified before any header is sent, TLS 1.2 or later, no common-name fallback, no partial chains | `tls.py`, `client.py`, `config.py` |
| Verification disabled casually | File-only key, second acknowledgement above read, warning at every start and in `pve_server_status` | `config.py`, `server.py`, `tools/server_status.py` |
| CA bundle swapped or too open | Bundle must contain a CA certificate and pass an exposure check on the file and its directories | `capath.py`, `tls.py` |
| Secret read by others or leaked | Owner-only file refused otherwise, exactly one source, one unwrap point, core dumps off, redaction everywhere | `auth.py`, `logsetup.py`, `server.py` |
| Over-privileged token | Startup read of the token's own permissions; critical privileges refuse to start; optional privileges accepted only on their own paths | `privcheck.py` |

Residual:

- **AS-13** No certificate pinning; without `ca_bundle` the whole system CA store is
  trusted. Strict X.509 checking is not turned on (one supported Proxmox release ships a
  CA a strict client refuses **[D]**). Owner: Security Lead. Decision D-01.2; no date found
  for the strict-flag choice; recorded 2026-12-16.
- **AS-14** `allow_overprivileged_token` can be set from the environment and turns most
  privilege refusals into warnings. Owner: Product Owner. No dated acceptance found;
  recorded 2026-12-16.

### 4.6 Operator configuration, environment and CLI (B5)

| Threat | Control | Implemented in |
|---|---|---|
| Config or secret file replaced | No link following, owner and mode checks, size cap | `config.py`, `auth.py` |
| Weakening transport or adding tools from the environment | File-only keys | `config.py` |
| A coding agent runs `init` to widen scope | Typed phrase on the controlling terminal; non-interactive capped at read | `cli/init.py`, `cli/ask.py` |
| CLI leaks the secret | No option takes a secret, hidden prompt or pipe, stdout through one module | `cli/intake.py`, `cli/emit.py` |
| `doctor` contacts another host | No override; same `base_url` as the server | `cli/online.py` |
| Bundle truncated or altered | Framing, bounds, checksum, atomic write | `cli/bundle.py`, `cli/files.py` |

Residual:

- **AS-15** `tier`, every allowlist, `confirm_destructive`, `include_untrusted_text`,
  `allow_overprivileged_token`, the mutation budget, `base_url`, `token_id`, the secret
  file path and the audit path can all be set from the environment, and the environment
  wins **[R]**. Anything that can edit the MCP client's entry for this server (often a
  plain file in the user's home or in a project) can raise the tier, widen the scope,
  drop the human question or redirect the token, without touching the checked config
  file. The Proxmox ACL of the token is then the only bound. `doctor` does not see the
  client's environment block. Owner: Product Owner. Precedence is documented in
  docs/CONFIGURATION.md; no dated acceptance of the risk found; recorded 2026-12-16.
- **AS-16** A same-user process can read the secret file, edit the config, or give `init`
  its own terminal. Out of scope in THREAT_MODEL section 6 and 5.11. Owner: Product Owner.
  No dated acceptance found.

### 4.7 Logs and audit (B6)

Controls are in 3 (F4, F5). Residual:

- **AS-17** The audit file is a local, owner-writable file with no integrity protection
  and no remote copy; a same-user process can alter it. Read calls leave no audit record.
  Owner: Security Lead. No dated acceptance found; recorded 2026-12-16.

### 4.8 Supply chain and release (B7)

| Threat | Control | Implemented in |
|---|---|---|
| Malicious or drifted dependency | Three runtime dependencies with upper bounds; hash-locked lock file; locked sync in CI; audit of known vulnerabilities with a canary; dependency list documented and checked | `pyproject.toml`, `uv.lock`, `Makefile`, `scripts/check_deps_documented.py` |
| Unsafe code pattern slips in | Static gates (no subprocess, no dynamic code, no unverified TLS, one HTTP stack, stdout reserved) and workflow lint | `scripts/grep_gates.sh`, `scripts/lint_workflows.py` |
| Workflow compromise | Actions pinned by commit, read-only default token, no credentials kept after checkout, no secrets in pull-request runs | `.github/workflows/ci.yml` |
| Release from the wrong commit or version | Tag must be on the main branch and match the package version; full gate, reproducible build and SBOM before publishing | `.github/workflows/release.yml`, `scripts/check_release_version.py` |
| Forged package | Trusted publishing (no stored index token), build provenance and index attestations | `.github/workflows/release.yml` |

Residual:

- **AS-18** A pushed version tag publishes with no second person: the publishing
  environment has no required reviewer, and the main branch rule does not require
  code-owner review **[D]**. One maintainer account, or one accepted change to a workflow,
  is enough. Stated in docs/RELEASING.md as the repository owner's choice. Owner:
  repository owner. **No date on that choice.**
- **AS-19** A compromised dependency or build backend runs with the token in memory;
  only the token's ACL bounds it. THREAT_MODEL 5.7. Owner: Security Lead. No dated
  acceptance found.
- **AS-20** Provenance of published releases was compared by record and digest, not by an
  independent signature check **[D: docs/TEST_REPORT.md, 2026-12-15]**. Owner: Security
  Lead.

## 5. Two tables for reviewers

### 5.1 What a prompt-injected model can do

Assume the model follows hostile instructions completely and the client forwards every
call. "Scope" means the allowlists and the token's ACL.

| Tier | Can do | Cannot do | Human in the loop | Bound |
|---|---|---|---|---|
| read | Read every node, guest, config, snapshot, storage, volume and task in scope; read free text if the operator enabled it; poll and wait without limit; learn posture from `pve_server_status` | Change anything; see rows outside scope; get Proxmox error words (unless enabled) | none | Concurrency, timeouts, caps |
| read with `backup_tools` | Also list backups on listed storages for guests in scope | Read or restore a backup | none | same |
| lifecycle | Also start, shut down, stop, reboot, suspend, resume any guest in scope; create snapshots (with stored text); stop its own tasks | Delete, roll back, change config, clone | **none** | Mutation budget, per-guest lock, audit |
| lifecycle with `backup_tools` | Also create backups of guests in scope on listed storages | Prune, delete or restore a backup; choose mode or compression | **none** | Budget, per-guest backup cap, busy checks |
| destructive | Also delete guests and snapshots, roll back, change a fixed set of config keys including description, name and tags | Touch disks, network, boot order, hooks; purge; force | one question per call, unless the client is trusted to ask | Budget, audit, confirmation |
| destructive with `clone_tools` | Also full-clone a guest in scope to a chosen new ID, storage and pool; learn whether a number is held by a hidden guest (AS-6) | Clone onto a taken number; clone to an unlisted storage or pool | one question per call, same condition | Budget, audit, confirmation |
| any | Spend the operator's attention with questions; fill the session budget | Raise its own tier, change allowlists, reach another host, run code in a guest, reach the secret | | Startup-only settings |

### 5.2 What a malicious Proxmox response can do

Assume the attacker controls any field a guest owner can set, or the whole response body
(TLS intact), or the endpoint itself (TLS broken or disabled).

| Capability of the attacker | Can do | Cannot do | Control |
|---|---|---|---|
| Sets guest names, tags, host names, NIC names | Put short text in front of the model on every list call (AS-9) | Exceed the caps; use control or invisible characters; forge the cut marker | `output.py` |
| Sets descriptions, notes, comments, task log text | Reach the model only if the operator enabled free text, then up to 2048 characters a field | Appear outside `untrusted_text` | `output.py` |
| Controls whole response bodies | Hide rows (omit them); show false state for guests in scope; make reads fail; slow calls to the timeouts; make the free-number read say "taken" (no clone) or "free" (Proxmox then decides) | Add fields; return rows for guests outside scope that pass the filter without their raw ID passing it; exceed size or list caps; change which path the next request uses; inject a redirect | `client.py`, `tools/_support.py`, `validation.py` |
| Controls error bodies | Choose among the fixed error codes by status | Put its own words in the error (unless free text is enabled) | `errors.py` |
| Controls task IDs and task status | Make a wait end as failed or time out; drop a task row | Make the server report an ID other than the validated one; point a stop at another node | `task_tracker.py`, `validation.py` |
| Is the endpoint (verification off or CA compromised) | All of the above, and receive the token | | AS-13; `tls.py` |
| Anything above | | Write to the audit file as free text; break the stdio framing; reach the logs unredacted | `audit.py`, `logsetup.py` |

## 6. What Sprint 6 added or moved

| Change | Surface effect | Direction | Evidence |
|---|---|---|---|
| Free-number read before a clone (`GET /cluster/nextid` with the number) | One new registry entry, read tier, reachable only from the two clone tools. Closes a late failure after a disk copy. Turns "is this number taken by anything, anywhere" into a pre-request answer that needs no privilege: an existence oracle for hidden guests, reachable through the clone tools only (AS-6) | New request; residual moved earlier and made uniform across kinds | **[R]** tests, probe; **[D]** live answers |
| Label caps and cut marker | Less room for text in always-returned fields (64 for names, 32 for tokens, 128 for structured strings). The marker is the only sign of a cut; there is no per-record flag | Tighter | **[R]** |
| Tag class filter | Tags outside the Proxmox character class are not shown; one marker item when anything was left out; the marker item is refused by the tag write rule, so a read-then-write cannot silently drop tags | Tighter | **[R]** |
| `dropped` on ten list outputs | Makes rows left out for an over-cap identifier countable. Counted after the allowlist decision, so it says nothing about hidden guests. A new, small signal an upstream party can move | Additive | **[R]** tests |
| Task ID argument cap (256) and status `id` from the validated ID | Smaller input; one upstream value no longer shown | Tighter | **[R]** tests |
| Backup: guest snapshot renewed and guest required again before the request | Narrows the check-to-request window; does not close it (AS-8) | Tighter | **[R]** tests |
| Release checklist line for "before the tag" rulings | Process only | n/a | **[D]** |

Not changed in Sprint 6: the tool list, every tool argument other than the task ID length,
config keys, privileges, the tier and pool fixtures **[R: golden tests pass]**.

Loose ends found while mapping (none blocks this map; each needs an owner):

1. AS-6 (Sprint 6 form): decided on 2026-12-16, see AS-6.
2. A comment in the registry still calls the privilege of the free-number read a
   placeholder; the live answer is recorded elsewhere.
3. The registry entry for the free-number read does not itself require the number; its
   one caller always sends it and a test guards that. Defence in depth only.
4. One test of the hidden-guest refusal searches a result that contains a random
   correlation ID for a short number, so it can fail by chance. A gate that fails by
   chance trains people to re-run it.
5. One unreachable length check remains after the task ID cap.
6. AS-11 and AS-12.

Status on 2026-12-16 (Sprint 7, Security Engineer; checked in the code at `dc474ba`):

- 2: closed by T-274. The registry comment now records the live answer for the privilege.
- 3: closed by T-274. The registry entry requires the number, and the registry refuses at load
  an entry for that path that does not.
- 4: closed in Sprint 6 (S6L-8, QT-S6-04, under the T-266 rule). The test takes the correlation ID
  out before it searches; the fix was already in `a7c404b`.
- 5: closed by T-275.2. The unreachable check is gone.

## 7. Highest-risk surfaces (names only)

1. Environment-settable posture keys through the MCP client configuration
2. Clone tools and the free-number read
3. Destructive confirmation path and its trust in the client
4. Lifecycle-tier mutations without confirmation, including outbound free text
5. Output shaping: labels, tags, identifiers, `dropped`
6. Free-text opt-in (`include_untrusted_text`): task logs, descriptions, upstream error words
7. Release path: tag to package index without a second person
8. Optional privilege paths for backup and clone, where the server is the only boundary
9. Operator CLI: `init` and `token import` from a bundle
10. Pool-scoped allowlist and its snapshot timing

## 8. Not mapped

Stated so that nobody reads silence as coverage.

- **Live behaviour.** Nothing here was run against a Proxmox node during this review.
  Clusters with more than one node, HA-managed guests and Proxmox Backup Server storage
  have never been tested live **[D]**. The free-number read was observed on two releases,
  single node; a real server error from it was never seen.
- **Dependencies.** The MCP SDK (argument models, elicitation transport, protocol version
  negotiation), the HTTP stack, the validation library and the build backend were treated
  as trusted. The 78 locked packages were not reviewed one by one.
- **MCP clients.** How each client shows a question, whether it can auto-accept, how it
  stores and who can edit its server entries and environment blocks.
- **Hosting settings that are not in the repository.** Branch rules, environment
  reviewers, dependency alerts, secret scanning, the package index's publisher settings.
- **Operator CLI bodies.** Commands, inputs and outputs are mapped; `init`,
  `token import`, the bundle parser and `doctor --online` were not traced line by line in
  this pass.
- **Every output field.** The field inventory was taken from the output-model golden and
  its test, not re-derived field by field.
- **Proxmox ACL semantics.** The privilege named for each endpoint is the registry's
  statement; it was not re-measured.
- **Timing and size side channels** other than the one in AS-6.
- **Lab and maintenance scripts** under `scripts/` beyond the gates named in 4.8.
- **Platforms other than Linux.**
- **Mutation and fuzz runs.** Not repeated here; earlier results are the reviewers' claims.
