# T-113 pre-review: rulings and merge conditions for M4

Reviewer: Security Engineer. Date: 2026-12-11. Base: `m4` @ `169cf16`, `mcp` 2.3.0.
SRs: SR-06, SR-07, SR-09, SR-10, SR-11, SR-12, SR-15, SR-16, SR-18, SR-31, SR-33.

**Status:** no destructive tool exists and `server.py` installs no confirmer, so a
client with elicitation is refused. Nothing is exploitable today. Sections 1 to 3
are merge conditions for T-100 to T-105 and T-116. Where section 1 differs from
the T-100 wording or SR-16/SR-31, this file wins; the SR text is updated at T-113.

## 1. Confirmation (T-100) and echo guard (T-116)

### 1.1 SDK facts (run against 2.3.0, in memory and over stdio)

| # | Fact |
|---|---|
| S-1 | At protocol 2025-11-25, `session.elicit_form` works. At 2026-07-28 (the SDK client default) it raises `NoBackChannelError`; the question must be returned as `InputRequiredResult`, and the client calls the tool again with `input_responses` and `request_state` |
| S-2 | A tool function annotated `-> CallToolResult` may return `InputRequiredResult`; it reaches the client |
| S-3 | The SDK seals `request_state` (ephemeral key, TTL 600 s) bound to method, tool and raw arguments. Changed arguments, a tampered value or another process get `-32602` before our code runs |
| S-4 | **The sealed state can be replayed**: the same answer is accepted twice |
| S-5 | **`input_responses` without any `request_state` reaches the handler** |
| S-6 | A modern client without the elicitation capability still receives an `InputRequiredResult`; the server must check the capability |
| S-7 | Accept content `{"approve": "yes"}` or none reaches the server unchanged. `Context.elicit` validates with pydantic, which turns `"yes"` into `True` |
| S-8 | Legacy: a client time-out cancels the handler; an `asyncio.timeout` around `elicit_form` cancels the prompt and a late accept is dropped |

### 1.2 Rules, both protocol eras

- [ ] E-1 Install through `Policy`'s `confirmer=` (`server.py`), not as a
  `pre_mutation` hook. Order: unknown arguments, tier, allowlists, echo guard and
  argument checks (3.G-g), rate limiter, guard, confirmation, audit `attempt`,
  request.
- [ ] E-2 Form-capable means `elicitation` is declared and (`form` is set or `url`
  is not). URL-only counts as no capability. Without it, `require` refuses and
  `client` proceeds. A capable client is always asked, in either mode; no failure
  falls back to proceeding. Unknown protocol version or path: refuse.
- [ ] E-3 Prompt: server-authored ASCII, at most 600 characters: tool name, node,
  VMID, `guest_type`, `snapname`, one fixed sentence on what is lost. Config update
  adds the changed key names, with values for integer and boolean keys only. No
  Proxmox-returned data; no `name`, `tags`, `description` or `digest` value; no
  `confirm` string.
- [ ] E-4 Requested schema: an object with one required boolean `approve`, no
  default. Proceed only if `action == "accept"` and `content["approve"] is True`.
  Use `session.elicit_form`, never `Context.elicit` (S-7).
- [ ] E-5 Everything else (decline, cancel, client error, malformed answer,
  time-out, closed connection) is `Declined`: no request, outcome `declined`, a
  fixed message, no client text in the error, log or audit. No sampling, no
  URL-mode elicitation (SR-33).

### 1.3 Protocol before 2026-07-28 (server push, wait inside the call)

- [ ] E-6 The wait is bounded at 120 s (`asyncio.timeout`; a constant, injectable
  for tests, not a setting). The guest lock and mutation slot stay held.
- [ ] E-7 At most one prompt is pending per process. A second destructive call is
  refused at once (`policy_denied`, audit `denied`), not queued.
- [ ] E-8 If the client cancels the call while the prompt is pending, one `declined`
  record is written and the cancellation is re-raised. Releases still run.
- [ ] E-9 `input_responses` and `request_state` sent on such a connection are ignored.

### 1.4 Protocol 2026-07-28 and later (two calls)

- [ ] E-10 Round 1 runs every check, rate limiter and guard included, stores a
  nonce, writes the audit record of E-15 and returns `InputRequiredResult` with the
  single request `confirm`. The releases run: nothing is held while the human reads.
- [ ] E-11 `request_state` is a random nonce (`secrets`). The server's store binds it
  to a digest of the tool name and **all** validated arguments (not only the audited
  identifiers), with a 120 s monotonic expiry. At most 16 entries; when full the
  call is refused (`denied`).
- [ ] E-12 Round 2 re-runs every check of E-1. Execution needs all of:
  `request_state`, `input_responses["confirm"]`, a live nonce with the same
  binding, and E-4. The nonce is removed before any `await`, whatever the answer
  (single use; a decline consumes it). An answer without state (S-5), state without
  an answer, or an unknown, used or expired nonce: `declined`, no new prompt. A
  rate or guard refusal in round 2 leaves the nonce.
- [ ] E-13 Keep the SDK's default ephemeral key and 600 s TTL, so our shorter expiry
  is the one that applies and is audited. After a restart, in another process, or
  with changed arguments the SDK refuses (S-3): no request and no audit record
  (accepted).
- [ ] E-14 Both rounds use rate quota: one confirmed action costs two units. This
  throttles prompt floods and needs no exception in the limiter. Writer documents it
  (with `mutations_per_minute = 1` such clients cannot confirm).

### 1.5 Audit

- [ ] E-15 Round 1 writes event `confirmation_requested` (outcome null). If it cannot
  be written, no prompt is returned.
- [ ] E-16 Records gain the key `confirmation`: `elicitation` or `client` on the
  `attempt` and `outcome` of a confirmed or opted-out destructive call, else null.
  `docs/AUDIT_LOG.md` updated.

### 1.6 Capability spoofing (accepted residual, SR-16)

The capability and the answer are claims of the MCP client. Elicitation protects
against the model, **not** against the client or its host: a client may approve
automatically, or let a model answer. No decision uses `clientInfo`. SECURITY.md
and TOOLS.md must say this. Also residual: a client that gives up on the call
without cancelling it can still have a later approval executed (within 120 s).

### 1.7 Tests (T-106; mutation proof each, D-17)

Run each in `mode="legacy"` and the default mode. Assert Proxmox requests, audit
records and prompts seen: accept; accept with `approve` false, `"yes"`, `1`, missing
content; decline; cancel; client error; time-out; no capability under both modes;
URL-only capability; marker strings from mocked Proxmox data absent from the prompt.
Legacy: cancel while pending; second pending prompt. Modern: replay; answer without
state; state without answer; other arguments; expired nonce; full store.

### 1.8 Echo guard (T-116)

- [ ] G-1 Checked by `Policy` after the allowlists and before rate limiter, guard and
  prompt (a `pre_mutation` hook cannot see `confirm`). Declaring a destructive tool
  without `confirm: str` (strict, max length 128) and a canonical-string builder
  fails at import.
  *Corrected (T-113.md section 2): the maximum is 192, not 128. The longest
  canonical string is 141.*
- [ ] G-2 Exact `==`: no strip, case folding or normalization.
- [ ] G-3 The error is fixed text and contains neither the expected nor the given
  string, so the model cannot copy the answer from it. Audit `denied`. `confirm` is
  never logged or audited.
- [ ] G-4 Not described anywhere as a security control (D-02). Tool descriptions
  state the format with placeholders such as `VMID` (no angle brackets).

| Tool | Canonical string |
|---|---|
| `pve_rollback_snapshot` | `rollback {qemu\|lxc} {vmid} on {node} to {snapname}` |
| `pve_delete_snapshot` | `delete snapshot {snapname} of {qemu\|lxc} {vmid} on {node}` |
| `pve_delete_vm` | `delete vm {vmid} on {node}` |
| `pve_delete_container` | `delete container {vmid} on {node}` |
| `pve_update_vm_config` | `update vm {vmid} on {node}` |
| `pve_update_container_config` | `update container {vmid} on {node}` |

## 2. Developer checklist (T-101 to T-105)

T-090 pre-review C-1 to C-25 also apply.

### All six tools
- [ ] A-1 Tier `destructive`, `destructiveHint=true`, `readOnlyHint=false`,
  `idempotentHint=false`, `openWorldHint=false`. At `read` and `lifecycle` the six
  names are absent and a call sends nothing and prompts nothing.
- [ ] A-2 Required `node` and `vmid` targets. Tier, allowlist, echo or argument
  refusal: no request, no prompt.
- [ ] A-3 A declined call sends **no** Proxmox request, GETs included: pre-checks
  run after the confirmation, on fresh data.
- [ ] A-4 Inputs are closed: `force`, `purge`, `destroy-unreferenced-disks`, `start`,
  `skiplock`, `vmstate`, `delete`, `revert`, `protection` are not parameters.
- [ ] A-5 Exactly one mutating request, never retried. `outcome_unknown` on time-out,
  broken connection, 5xx or bad UPID; not on a pre-check refusal or 400/401/403/404.
- [ ] A-6 Task tools: `start_task`, `TaskRef.from_upstream(upid, node=, vmid=)`,
  `follow` with `wait` and `timeout_s`; test the `upid` in the audit file, including
  cancel during the wait.
- [ ] A-7 Refusal messages are server literals with no Proxmox data.

| Tool | Request | Query or body, exactly |
|---|---|---|
| rollback | `POST .../{type}/{vmid}/snapshot/{snapname}/rollback` | `start=0` |
| delete snapshot | `DELETE .../{type}/{vmid}/snapshot/{snapname}` | none (no `force`) |
| delete VM / CT | `DELETE .../{qemu,lxc}/{vmid}` | `purge=0`, `destroy-unreferenced-disks=0` |
| update config | `PUT .../{qemu,lxc}/{vmid}/config` | only the given keys, plus `digest` if given |

The registry already pins these (checked). Any registry change needs my sign-off.

### Snapshot tools
- [ ] S-1 `snapname: SnapshotName` (rejects `current` in any case and traversal);
  `guest_type: GuestType`. Both audited.
- [ ] S-2 **Rollback refuses a protected guest** (config pre-check, rule P-2 below).
  New rule: rollback discards the current disks, and the restored configuration may
  not carry `protection` (believed, T-135), which would let rollback then delete get
  round D-06. Delete snapshot needs no pre-check.
- [ ] S-3 The rollback prompt and description say that later data and configuration
  changes are lost and a running guest may be stopped.

### Delete VM and container
- [ ] P-1 After confirmation, `GET .../status/current`: proceed only if `status` is
  exactly the string `stopped` (missing, other type or value: refuse).
- [ ] P-2 `GET .../config`: proceed only if `protection` is absent or the integer `0`
  (anything else refuses). Use the raw values, not sanitized output.
- [ ] P-3 A failed or malformed pre-check sends no DELETE. A refusal is
  `PolicyDenied` (audit `denied`). Nothing else is awaited between the last check
  and the DELETE. Test running, protected, missing field and GET error.
- [ ] P-4 **TOCTOU:** the checks are not atomic. Another actor can start, protect,
  move or replace the guest (VMID reuse, also during the prompt) before the DELETE.
  Proxmox is the authority for running and protected guests (unverified for both
  types, **T-135 must prove it**). `skiplock` and `force` are never sent. The
  per-guest lock covers this process only. Docs claim no more than this.
- [ ] P-5 Docs: `purge=0` leaves backup job, replication and HA references; disks
  listed in the configuration are destroyed, unreferenced ones are not.

### Config update
- [ ] U-1 Parameters exactly: VM `name`, `description`, `tags`, `onboot`, `cores`,
  `sockets`, `memory`, `balloon`, `digest`; container `description`, `tags`,
  `onboot`, `cores`, `memory`, `swap`, `digest`. Strict types, with the registry's
  bounds and patterns on the parameter types.
- [ ] U-2 The body is built key by key. `delete` is never sent, although the registry
  would accept it: assert the exact body key set.
- [ ] U-3 At least one key besides `digest`, else refused before the prompt.
- [ ] U-4 **SDK pre-parse (closes T-090 follow-up 3):** every optional parameter is
  declared with a non-Optional type and a `None` default, for example
  `description: DescriptionText = None  # type: ignore[assignment]`. Checked: text
  `null`, `{"a":1}` and `[1]` then arrive unchanged; `"null"` for an integer or
  boolean and an explicit JSON `null` are refused. `""` clears `description` or
  `tags`. Test through the MCP client, not by calling the handler.
- [ ] U-5 Synchronous `PUT` (`api.request`, no UPID). The result holds node, VMID and
  changed key names only. The description says a change may wait for the next start.
- [ ] U-6 Every audit record of the call (refused and declined too) lists the changed
  key names in `args.changed`; never values.

## 3. Gaps in the current code

Reproduced with a throw-away destructive tool on a `MockTransport` (real `Policy`,
`ProxmoxClient`, `AuditLogger`, `MutationGuard`). Guard slots were freed in every case.

| ID | Sev. | Observed | Required (owner) |
|---|---|---|---|
| G-a | Medium, SR-31 | Client cancels while the confirmer waits: **no audit record** | E-8 (T-100) |
| G-b | Medium, SR-31 | Confirmer raises `TimeoutError` or `MCPError`: `internal_error`, outcome `error` | E-5 (T-100) |
| G-c | Low, SR-16 | `_supports_elicitation` is true for a URL-only client | E-2 (T-100) |
| G-d | High, SR-16 | `Confirmer` can only return a bool and `Policy.call` only a `CallToolResult`: no path for 2026-07-28. `MutationRequest` has neither all arguments nor `confirm` | 1.4, G-1 (T-100, T-116) |
| G-e | Medium, SR-31 | A config change audits `node` and `vmid` only | U-6 (T-104) |
| G-f | Medium, SR-09 | `name="null"` was dropped by the SDK, an **empty `PUT` was sent** and audited `success`; `description="null"` was dropped from a change | U-3, U-4 (T-104, T-105) |
| G-g | Medium, SR-16 | Value rules run in `prepare`, after the prompt: the human approved a call with an invalid `name`, and a call that changes nothing | All value and "something to change" checks run before the prompt: parameter types, plus a per-tool check beside the echo guard (T-116, T-104) |

Sound, no change needed: pinned flags on all four destructive deletes and rollback;
the client refuses a destructive endpoint from a lower tier; mutating targets are
required scalars; a missing confirmer fails closed.
