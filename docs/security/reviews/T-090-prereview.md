# T-090 pre-review: rulings and merge conditions for M3

Reviewer: Security Engineer. Date: 2026-12-11. Base: `m3` @ `f295834` (includes
T-084, merged while this review was being written).
SRs: SR-06, SR-07, SR-09, SR-10, SR-11, SR-12, SR-15, SR-17, SR-18, SR-24, SR-25,
SR-30, SR-31.

**Status:** no mutating tool exists yet, so nothing is exploitable today. Open
findings G-1, G-2, G-4, G-5, G-6 (section 3) and section 2 are **merge conditions**
for the M3 tool branches (T-080 to T-083). The shared fixes (G-1, G-2, G-4) should
land first, in one change, before the first mutating tool. G-3 is closed by T-084.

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
- [ ] C-4 Registry change: pin `timeout=180` on `QEMU_SHUTDOWN`, `LXC_SHUTDOWN`,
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
- [ ] C-13 `timeout_s`: `TimeoutSeconds` (strict 1..300), default 60. The interval
  is a server constant of at least 1 s, not a parameter.
- [ ] C-14 The deadline is wall-clock and covers requests in flight
  (`asyncio.timeout` or equivalent): a hanging status route returns by `timeout_s`.
  Polls are at most `timeout_s / interval + 1`.
- [ ] C-15 Declared like `pve_get_task_status`: `targets={"node": "node"}`,
  `vmid_from={"upid": upid_guest_vmid}`; UPID node must equal `node` before any
  request. Disallowed or node-level task under a VMID allowlist: zero requests.
- [ ] C-16 Result `{task: TaskStatusRecord, timed_out: bool}` per section 1. If no
  poll ever succeeded, an error is correct.
- [ ] C-17 Cancellation stops polling (no further request after cancel).

### Power tools and `pve_create_snapshot`
- [ ] C-18 Output `{task: TaskRef{node, upid}, wait, result}` with `wait` a
  `Literal` of `not_requested|finished|timed_out|unavailable` and `result` a
  `TaskStatusRecord` or null. Parameters: `wait: bool = false`, `timeout_s` as C-13.
- [ ] C-19 The returned UPID is bound to the call (G-5) before it is returned,
  audited or polled.
- [ ] C-20 After a valid UPID, nothing turns the result into an error (G-2).
- [ ] C-21 Snapshot: `guest_type: GuestType`, `snapname: SnapshotName` (rejects
  `current` in any case), `description` uses the validation module's description
  type (at most 1024, controls stripped); `vmstate` is not a parameter and not sent.
- [ ] C-22 Descriptions make no claim about resulting guest state. For HA-managed
  guests the task is believed to mean "request queued" (unverified, T-135).

### Carried items due in M3
- [ ] C-23 **T65-7** (due before T-081): `locate_guest` raises
  `upstream_invalid_data` when more than one row has the VMID. Confirmed still open:
  rows `100@pve2`, `100@pve1` return `pve2`. Test both row orders with a node
  allowlist.
- [ ] C-24 **T65-10** (due before the first mutation output): `max_length` /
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
