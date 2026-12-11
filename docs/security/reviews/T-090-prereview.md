# T-090 pre-review: rulings and merge conditions for M3

Reviewer: Security Engineer. Date: 2026-12-11. Sections 1 to 3 were written on
`m3` @ `f295834`; sections 4 and 5 add the branch verdicts and later rulings.
SRs: SR-06, SR-07, SR-09, SR-10, SR-11, SR-12, SR-15, SR-17, SR-18, SR-24, SR-25,
SR-30, SR-31.

**Status:** no mutating tool exists yet, so nothing is exploitable today.
T-084, T-095 and T-080 are approved (section 4).

**Nothing in sections 1 to 3 blocks the first mutating tool once T-097 is merged**
(section 6). G-3 was closed by T-084; G-5 holds for tools that use
`TaskRef.from_upstream`; C-23 and C-24 were closed by T-095.

## 1. Ruling on T65-3: task exit text

**Raw task exit text never appears outside `untrusted_text`.**

1. One shared function serves `pve_get_task_status`, `pve_list_tasks`,
   `pve_wait_for_task` and every `wait=true`. It classifies the **raw** upstream
   value, before any sanitizing or NFKC, with an ASCII full match.
2. Shown value (`exitstatus` on status and wait; `status` on list rows):

   | Upstream value | Shown |
   |---|---|
   | exactly `OK` | `OK` |
   | full match `WARNINGS: [0-9]{1,9}` | verbatim |
   | any other string (`""`, `ok`, `OK\n`, fullwidth `OK`, `unexpected status`) | `error` |
   | non-string, non-null | `upstream_invalid_data` |

3. Status and wait: upstream `status` must be exactly `running` or `stopped`
   (typed `Literal`); missing or anything else is `upstream_invalid_data`.
   `running` gives `exitstatus: null` whatever upstream sent. `stopped` never gives
   null: a missing exit status is `error`. Success is never inferred from absence.
4. List rows: missing or null `status` gives null; otherwise rule 2.
5. The raw text is returned only when `include_untrusted_text` is on, the class is
   `error` and upstream sent a string: `untrusted_text.exitstatus` (status, wait)
   or `untrusted_text.status` (list). The field is a `ShortStr` in an
   `UntrustedText` subclass (one line, 256 characters; `output.py` accepts this,
   checked). Otherwise `untrusted_text` is null. An upstream key named
   `untrusted_text` is ignored.
6. The raw text never reaches an error message, an audit record or a log line.
7. A wait that times out and a task that failed are both normal results, not tool
   errors.

Tests: the rows of the table with a marker string, flag off and on, on all three
routes; with the flag off the marker is nowhere in the serialized result, the audit
file or stderr. The output-model golden changes and needs my sign-off.

## 2. Developer checklist

### Policy, tiers, annotations
- [ ] C-1 Tier `read`: the 9 lifecycle names are absent from `tools/list`; calling
  one sends no request. `Policy.call` with a lifecycle spec at `read` returns
  `tier_not_enabled`, sends nothing and writes one `denied` record. Tier
  `lifecycle` exposes exactly the 17 read and 9 lifecycle tools.
- [ ] C-2 Every mutating tool takes **required** `node: NodeName` and `vmid: VMID`,
  both in `targets`. A disallowed node or VMID sends no request, uses no rate-limit
  quota and writes one `denied` record.
- [ ] C-3 Annotations, asserted from a literal table. All: `readOnlyHint=false`,
  `openWorldHint=false`. `destructiveHint=true` only for `pve_stop_vm` and
  `pve_stop_container`. `idempotentHint=true` for start, shutdown, stop; `false`
  for reboot and create snapshot. `pve_wait_for_task`: read-only, idempotent.

### Endpoints and requests (exact method, path, key set)
- [x] C-4 Registry change: pin `timeout=180` on `QEMU_SHUTDOWN`, `LXC_SHUTDOWN`,
  `QEMU_REBOOT`, `LXC_REBOOT` (today `prepare` omits it, or accepts 1). Golden
  regenerated and signed off by Security. No other new key.

  | Tool | POST path under `/nodes/{node}` | Body |
  |---|---|---|
  | start | `/{qemu,lxc}/{vmid}/status/start` | empty |
  | shutdown | `.../status/shutdown` | `forceStop=0`, `timeout=180` |
  | stop | `.../status/stop` | empty |
  | reboot | `.../status/reboot` | `timeout=180` |
  | create snapshot | `/{type}/{vmid}/snapshot` | `snapname`, `description` if given |

- [ ] C-5 Mutations go through `start_task`/`send_task` only, once. A timeout or
  connect failure on a POST produces exactly one POST (no retry).
- [ ] C-6 Extra arguments (`skiplock`, `force`, `forceStop`, `timeout`, `vmstate`)
  never reach the wire.

### Audit and rate limit
- [ ] C-7 Order: tier, allowlists, rate limiter, guard, audit `attempt`, request,
  audit `outcome`, guard release. A rate-limited call sends nothing and writes one
  `rate_limited` record. A guard refusal may consume quota (conservative).
- [ ] C-8 If the `attempt` record cannot be written, no request is sent. If the
  `outcome` record cannot be written, the real result carries
  `audit_degraded: true`. Test both on a real tool, not a stand-in.
- [ ] C-9 Records carry `node`, `vmid`, and for snapshots `guest_type`, `snapname`
  (works today). Never `description` or exit text. `upid` per G-1. `success` means
  Proxmox accepted the task, not that the task succeeded (T-092 documents this).
- [ ] C-10 Polling uses no mutation quota.

### Per-guest lock and cap (T-084, met)
- [x] C-11 Keyed on **vmid** alone (VMIDs are cluster-wide; stricter than
  `(node, vmid)`). Global cap 4. A conflict is refused at once (no queueing),
  `policy_denied`, no request, audit `denied`.
- [x] C-12 Held from before the `attempt` record until the handler returns, the
  wait included. Released after: success, upstream error, timeout, audit-attempt
  failure, a later hook refusing, and cancellation. One test each, ending with a
  second call that is admitted. See G-3.

For M4: the guard is taken before the confirmation gate, so a pending elicitation
holds one of the four slots. T-100 needs a bounded confirmation wait.

### Task tracker and `pve_wait_for_task` (T-080)
- [x] C-13 `timeout_s`: `TimeoutSeconds` (strict 1..300), default 60. The interval
  is a server constant of at least 1 s, not a parameter.
- [x] C-14 The deadline is wall-clock and covers requests in flight
  (`asyncio.timeout` or equivalent): a hanging status route returns within
  `timeout_s` plus one interval (relaxed from `timeout_s`; accepted). Polls are at
  most `timeout_s / interval + 1`.
- [x] C-15 Declared like `pve_get_task_status`: `targets={"node": "node"}`,
  `vmid_from={"upid": upid_guest_vmid}`; UPID node must equal `node` before any
  request. Disallowed or node-level task under a VMID allowlist: zero requests.
- [x] C-16 Result `{task: TaskStatusRecord, timed_out: bool}` per section 1. If no
  poll ever succeeded, an error is correct.
- [x] C-17 Cancellation stops polling (no further request after cancel).

### Power tools and `pve_create_snapshot`
- [ ] C-18 Return `task_tracker.TaskStarted` (`task`, `task_status`, `timed_out`,
  `status_unavailable`) through `follow`. Parameters: `wait: bool = false`,
  `timeout_s: WaitSeconds` (C-13). Bind the UPID with
  `TaskRef.from_upstream(upid, node=node, vmid=vmid)`.
- [ ] C-19 The returned UPID is bound to the call (G-5) before it is returned,
  audited or polled.
- [ ] C-20 After a valid UPID, nothing turns the result into an error (G-2).
- [ ] C-21 Snapshot: `guest_type: GuestType`, `snapname: SnapshotName` (rejects
  `current` in any case), `description` uses the validation module's description
  type (at most 1024, controls stripped); `vmstate` is not a parameter and not sent.
- [ ] C-22 Descriptions make no claim about resulting guest state. For HA-managed
  guests the task is believed to mean "request queued" (unverified, T-135).

### Carried items due in M3
- [x] C-23 **T65-7** (due before T-081): `locate_guest` raises
  `upstream_invalid_data` when more than one row has the VMID. Confirmed still open:
  rows `100@pve2`, `100@pve1` return `pve2`. Test both row orders with a node
  allowlist.
- [x] C-24 **T65-10** (due before the first mutation output): `max_length` /
  `maxItems` visible beside the sanitizing types, strict xfail removed, golden
  regenerated, my sign-off. A UPID is never returned clipped (over 256 characters
  is an invalid UPID, handled as G-5).
- [ ] C-25 Every new or changed security test has a mutation proof (D-17).

## 3. Gaps in the current mutation path

Each was reproduced with a throw-away lifecycle registry on a `MockTransport`
(real `Policy`, `ProxmoxClient`, `AuditLogger`); G-1, G-2, G-4, G-5, G-6 and T65-7
were rerun on `f295834` and are still open.

**G-1 (High, SR-31): the audit log never records the UPID.** `Policy.call` takes it
from `payload["upid"]` (`_upid_of`), but `ToolOutput` refuses a top-level string,
so a UPID can only be nested. A successful start wrote `upid: null`.
*Required:* the UPID is recorded on the audit call as soon as it is validated
(for example through `ToolEnv`), not scraped from the output. Also record
`http_status` on success (today null).

**G-2 (High, SR-31, T-CD-2): a started task can be reported as a failure.** With a
POST that succeeds and a status poll that returns 500, the client gets
`upstream_error` and the outcome record has no UPID; the same holds on
cancellation after the POST. The model is then likely to repeat the mutation.
*Required:* any failure while waiting is caught and returned as
`wait: "unavailable"` with the `TaskRef`; every outcome record written after the
UPID is known carries it, including on cancellation.

**G-3 (High, SR-30): CLOSED by T-084.** At `c7b4d6e` `pre_mutation` hooks had no
release path. Hooks may now return a `Release` that `Policy.call` runs in a
`finally`, and `MutationGuard` is installed at start-up. Reproduced: a second node
with the same VMID is refused while held; the slot is free after cancellation, an
upstream timeout, success and a failed audit `attempt`.

**G-4 (Medium, SR-11): nothing ties a request to the tool's tier.** A `read` tool
sent `POST .../status/start` at tier `read`, with no audit and no rate limit; a
`lifecycle` tool sent `DELETE /nodes/pve1/qemu/100`. This needs a coding error, but
one mistake would bypass every control. *Required:* an endpoint whose tier is above
the calling tool's tier is refused before any I/O (outside a tool call, above
`settings.tier`). Tests: both cases above.

**G-5 (Medium, SR-06): `send_task` checks only the UPID's node.** A start of VM 100
accepted `...:vzdump:999:...`, which `wait` would then poll past the VMID
allowlist. *Required:* `upid_guest_vmid(upid) == vmid`, else
`upstream_invalid_data`; the rejected value is not audited or returned. Do not pin
the task type (HA-managed guests are believed to return `ha*` types).

**G-6 (Medium, SR-22/31): an unknown outcome reads as a failure.** A POST read
timeout returns only "Request to Proxmox timed out." *Required:* when a mutating
request may have reached Proxmox (read/write timeout, broken connection, 5xx,
oversized or unparseable response, bad UPID), the error carries
`outcome_unknown: true` and a fixed message to check the guest before retrying.
Not for 400/401/403/404, TLS or connect failures.

**G-7 (accepted residual, SR-31):** arguments the SDK rejects (for example
`node="../x"`) send no request and write **no** audit record, although SR-31 lists
validation denials. Accepted: nothing reaches policy or Proxmox. SR-31 is amended.

**Checked and sound:** POST is never retried; an empty POST sends
`Content-Length: 0`; the rate limiter is first; mutating tools cannot declare
optional or list targets; `guest_type` and `snapname` are audited; audit
sanitizing leaves token-user UPIDs intact; `forceStop=0` is pinned.

## 4. Branch verdicts

### T-084 guards (merged, `f295834`): APPROVED
- **Lock keyed on VMID alone, cluster-wide:** approved; this is C-11.
- **A lock conflict consumes rate budget:** approved. It throttles a client that
  retries a busy guest and fails towards fewer mutations (same as T-032 P-3).
- **`Policy.call` runs hook releases in a `finally`:** approved. A release cannot be
  skipped by cancellation and cannot replace the result. Rule for later hooks
  (T-100): a hook must not suspend between taking something and returning its
  `Release`, because only a returned release is run.
- Mutations (no release, release only on success, node in the key, no cap, guard not
  installed, release not idempotent): each fails `test_guards_dev.py`.

### T-095 `8531be1` (T65-2, -4, -7, -10): APPROVED, merged `b5a5732`
- `output_models.golden.json` sha256
  `4b43ec1d3a88ebe4ef213fa42afddae6591f3ca365efb21c051f19afdd114189`:
  **SIGNED OFF.** Checked by script: only 126 `maxLength`/`maxItems` keys were added.
- The visible caps reject nothing: 1,639 hostile values, none refused, maxima equal
  to the caps. Mutations of each of the four fixes fail the suite.
- T65-2, T65-4, T65-7, T65-10 are **closed**.

### T-080 `13bad73` (tracker, `pve_wait_for_task`, T65-3): APPROVED
- **T65-3 closed.** Every row of the section 1 table was driven through all three
  routes with the flag off and on; no raw text outside `untrusted_text`, none in
  logs or audit. Wait bounds, allowlist refusals (zero requests) and cancellation
  behave as required. 11 mutations of the implementation all fail the suite.
- `mcp_surface.golden.json` sha256
  `990f72e10b41ee1c78bf7ea9eb9bbbe700ccb5db5ba7d05cfac4210e5c4b9034`:
  **SIGNED OFF** (adds `pve_wait_for_task`, read-only).
- `output_models.golden.json` conflicts with T-095 (the only conflict). Resolve by
  regenerating. The merged file must have sha256
  `b65647252980081ee7b0ac0587fcd33555a305760d2a9ec19a4f1c68d5f134b1`:
  **SIGNED OFF** (T-095's file plus the new tool and the two changed task tools, all
  strings capped). `make check` on that merged tree: 6,371 passed.
- **`policy._upid_of` reads `task.upid`:** accepted as an interim. It records the
  UPID for success and for a failed wait, not for cancellation.
- **(a) `wait=true` holds one of 4 guard slots for up to 300 s: ACCEPTED.** It is
  bounded, refuses instead of queueing, affects only this server process, and
  cancelling the call frees the slot. T-091 documents it and points to
  `wait=false` plus `pve_wait_for_task`, which holds no slot.
- **(b) Cancel during the wait audits `error` with `upid: null`: NOT ACCEPTED.**
  Reproduced. A client time-out below the wait is ordinary, and the audit trail then
  loses a change that happened (SR-31). Required before any mutating tool merges:
  record the UPID on the audit call as soon as it is bound (for example `follow`
  calls a `ToolEnv` callback before it waits), include it in every later outcome
  record, and replace `_upid_of`. The outcome value `error` is fine.
- Not blocking: with `timeout_s` of 2 or less the tool returns after one poll
  without waiting. `task_tracker.py` and `guards.py` are not yet in
  `scripts/coverage_gate.py` (T-085 and T-089 add them, D-03 F-05).

## 5. SR-31 against the code (writer's findings)

| # | Mismatch | Ruling | Blocks first mutating tool |
|---|---|---|---|
| 1 | Arguments rejected by the SDK are not audited | Accept (G-7). SR-31 amended; fix the `audit.py` docstring | no |
| 2 | `audit.py` says an attempt with no outcome was not sent | Code is right (D-07); fix the docstring to "may have been sent". SR-31 amended | no |
| 3 | `target` example `node1/qemu/100` | Fix the docstring to `node=pve1 vmid=100` | no |
| 4 | `http_status` null on success | Fix the code, with the G-1 change; then update `AUDIT_LOG.md` | no on its own |
| 5 | Only the file is written when `audit_log_path` is set | Accept: "and/or" allows it. SR-31 reworded | no |

## 6. T-097 `36c18e1`: APPROVED

- **G-1, G-2, G-4, G-6 and C-4 are closed.** The reproductions of section 3 were
  rerun: the UPID and `http_status` are audited on success, failed wait and
  cancellation; a `read` tool's POST and a `lifecycle` tool's DELETE are refused with
  nothing sent. 10 mutations of the change all fail the suite; `make check` passed
  (6,420 passed).
- `registry.golden.json` sha256
  `1120406c03b1c1344177a77e17c71ea6d5cd9e1b9bac7cfd2a2a0ba6dadde0d5`:
  **SIGNED OFF.** Checked by script: only `pinned.timeout = 180` on the four
  shutdown and reboot entries.
- **Other 4xx and mid-stream TLS errors count as `outcome_unknown`: accepted.** Only
  400/401/403/404 and failures before the request was sent are certain.
- Residual, accepted: a call cancelled while the POST is still unanswered audits no
  UPID, because none exists yet on our side.
- **Condition on T-081 to T-083:** the UPID is now audited only through
  `TaskTracker.follow` (or `env.record_upid`). Each tool's test asserts the `upid`
  in the audit file.
