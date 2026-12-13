# T-162 rulings: what the live lab changed (Security, 2026-12-13)

Input: `docs/TEST_REPORT.md`, "M6 live check", on `m6` at 2db5cfc. Upstream behaviour below was
read in the current `master` of `pve-manager`, `pve-access-control`, `pve-common` and
`qemu-server` (git.proxmox.com). PVE 8 sources were not read, and **none of the fixes has run
against a real Proxmox**. SR-29, SR-35, SR-37, SR-41 and SR-42 are amended in the same commit.

| Item | Finding | Ruling |
|---|---|---|
| (a) | T162-1 pools | Require `Pool.Audit` on every listed pool; refuse to start without it, no override |
| (b) | T162-3 suspend | Allow `qmpause`, **remove** `qmsuspend` |
| (c) | T162-4 running tasks | Send `source=all`, except with `errors_only` |
| (d) | T162-2 metrics | Thin evenly, and say so in the description |
| (e) | two descriptions | Change them: the golden is being re-signed anyway |

## (a) `allowed_pools` and `Pool.Audit`

Confirmed in `PVE/API2/Cluster.pm`: a guest row is shown for `VM.Audit`, then `pool` is deleted
from it unless the caller has `Pool.Audit` on `/pool/<pool>`. My T-152 section 1.4 said
otherwise. It was wrong; the fail-closed rule is why the mistake cost availability and not scope.

The PO's proposal is **confirmed**, with these terms:

1. **Every** listed pool, not "at least one". A half-granted list would hide guests with no
   explanation.
2. **No override.** `allow_overprivileged_token` is about having too much, not too little.
3. **A separate role, `MCPPoolAudit`**, not an extra privilege in the guest roles: people without
   `allowed_pools` should not get it.
4. **The message may name the listed pools that lack it** (they are the operator's own, already
   validated input, on stderr) and no other pool.
5. **Detection**, from the `/access/permissions` data already fetched (no new request, no
   registry change): an entry for `/pool/<p>` decides for `p`; with no such entry, `Pool.Audit`
   on `/pool` counts only with propagate `1`. (An ACL on `/pool/<p>` replaces what is inherited,
   so an exact entry is never topped up from above. Proxmox lists `/pool/<p>` only when an ACL
   names it; `/pool` is always computed and already includes `/`.)

What `Pool.Audit` adds for a leaked token: `GET /pools` for those pools, meaning the pool comment
(free text) and the member list, including storage IDs. The server never calls it. Accepted.

The per-call check does not change. Rejected: deriving membership from the `/vms/<id>` paths in
`/access/permissions` (they do not say which pool), and reading `/pools` (free text, T-152 1.4).

### Wording for `PROXMOX_SETUP.md`

Section 2, replacing "it applies on top of the ACLs, needs no extra privilege, and refuses guests
that are in no listed pool":

> It applies on top of the ACLs and refuses guests that are in no listed pool. It needs one more
> privilege: `Pool.Audit` on `/pool/<pool>` for **every** listed pool, for the user and for each
> token (section 6). Without it Proxmox does not say which pool a guest is in, and the server
> refuses to start.

Section 4, after the guest roles:

```sh
# Only if the server configuration sets allowed_pools
pveum role add MCPPoolAudit --privs "Pool.Audit"
```

Section 6, after the token blocks:

```sh
# Only with allowed_pools. Repeat for every listed pool; skip tokens you did not create.
pveum acl modify /pool/mcp --users  mcp@pve               --roles MCPPoolAudit
pveum acl modify /pool/mcp --tokens 'mcp@pve!read'        --roles MCPPoolAudit
pveum acl modify /pool/mcp --tokens 'mcp@pve!lifecycle'   --roles MCPPoolAudit
pveum acl modify /pool/mcp --tokens 'mcp@pve!destructive' --roles MCPPoolAudit
```

> This adds a role beside the guest role on the same path and replaces nothing. The user needs it
> too: a token never has more than its user. Grant it on the listed pools only, not on `/pool` or
> `/`, which would show the token every pool. With `Pool.Audit` a token can also read the pool's
> comment and member list (`GET /pools`); the server never does, but a stolen token could, so keep
> secrets out of pool comments.

Section 4 notes, replacing "`Pool.Audit` is optional for `read`. The tools don't need it.":

> `Pool.Audit` is needed only with `allowed_pools` (role `MCPPoolAudit`).

Section 7, add:

> With `allowed_pools`, `pveum user token permissions mcp@pve read --path /pool/mcp` must list
> `Pool.Audit`, for each listed pool.

Section 12 table, replace the `Pool.Audit` row:

> | `Pool.Audit` | Allowed silently. **Missing on a pool in `allowed_pools`: refuse, no override** |

## (b) Suspend is `qmpause`

`Qemu.pm` names the task `$todisk ? 'qmsuspend' : 'qmpause'`, and the registry pins `todisk=0`.

- **Add `qmpause`.** Aborting it leaves the VM running or paused; both are visible, and
  `pve_resume_vm` fixes the second. It finishes in a blink unless the monitor hangs, which is
  exactly when an abort is wanted.
- **Remove `qmsuspend`.** This server cannot create one (no `todisk`, no
  `Datastore.AllocateSpace`). It writes RAM to disk, and what an aborted one leaves behind has
  never been tested. An allowlist entry nobody can reach legitimately is only attack surface.

Still eight types. No change to the tool description ("suspend or resume" stays true).

## (c) Running tasks in `pve_list_tasks`

`Tasks.pm`: `source` is `archive` (default), `active` or `all`. The same permission filter (own
tasks, or `Sys.Audit` on the node), `vmid`, `start` and `limit` apply to both lists, and archived
entries in the active file are skipped, so nothing repeats.

**Yes, send `source=all`.** What it discloses is the rows that appear anyway once each task ends.
It gives no new power: `pve_stop_task` still takes only the token's own tasks. Three traps:

1. A running task has no status at filter time, so it counts as `unknown` and **passes
   `errors=1`**. With `errors_only`, send no `source`.
2. Proxmox then sets `status: "RUNNING"`, which `classify_exit_text` would show as `"error"`.
   A row with no `endtime` and status absent or `RUNNING` must show `running` (server-authored),
   with no `untrusted_text`. `RUNNING` on a row that has an `endtime` stays an error.
3. Running rows come first, in no promised order, so "newest first" must be reworded. (Their
   `user` carries the token name, which the UPID already does.)

Registry: `task_list` gains the param `source`, rule `_enum("all")`: `active` and `archive` are
not accepted. The registry golden changes; the output models do not.

New description:

> List tasks on one node: running tasks first, then finished tasks, newest first. Optionally only
> finished tasks that failed, or the tasks of one guest. At most 500 tasks per call. Tasks of
> guests outside the server's allowlist are not returned.

## (d) Metrics thinning

**Confirmed.** The declared description promises "at most 500 points, oldest first" for a time
frame, not contiguous points, so thinning keeps the promise. Sampling does drop spikes, which
matters most with `cf=MAX`, so the description must say so. No averaging or bucketing: every
returned point stays a value Proxmox sent. This replaces T-152 R-2 "keep the newest".

With `n` points sorted by time and `k = min(500, max_list_items)`:

- `n <= k`: all points, `truncated: false`;
- `k == 1`: the newest point;
- otherwise the indices `(j * (n - 1)) // (k - 1)` for `j` in `0 .. k-1` (integer arithmetic;
  distinct, first and newest included);
- `total = n`, `truncated = n > k`.

Both metrics descriptions get, before "Numbers only.":

> When the time frame holds more, an evenly spaced sample across all of it is returned, so short
> peaks can be missed.

## (e) The two mismatches: change both

Neither is a hole. Both mislead a model, and a re-sign is happening anyway.

`pve_list_cluster_resources`, replace "At most 500 entries.":

> The number of entries is capped by the server's list limit (500 by default).

`pve_get_vm_pending`, replace the first sentence:

> Get the settings of one QEMU virtual machine and the changes waiting for a restart: current
> holds every shown setting with its current value, pending only those with a waiting value, and
> pending_delete the names queued for removal.

`pve_get_container_pending`: the same sentence with "LXC container". The rest of both
descriptions is unchanged.

## Fix list

| # | Owner | Work | Done when |
|---|---|---|---|
| F1 | dev | `privcheck.py`: new refusal (no override) per (a) terms 1-5 and SR-41 item 7 | SR-41 verify (i) and the SR-37 case pass; `server.startup` exits with the token-refused code; no unlisted pool in the message; mutants "any pool is enough", "override downgrades it", "ignore the propagate flag", "`/pool` tops up an exact entry" each fail a test |
| F2 | dev | Fake PVE drops `pool` from rows without `Pool.Audit` | With the documented roles minus `MCPPoolAudit` the T162-1 symptom reproduces; with it the pool tests pass |
| F3 | dev | `STOPPABLE_TASK_TYPES`: `qmpause` in, `qmsuspend` out | Own `qmpause` sends exactly one `DELETE`; `qmsuspend` is refused with zero requests and one `denied` record; the set has eight entries |
| F4 | dev | `source` in the registry and `pve_list_tasks`, per (c) | Request has `source=all` without `errors_only` and no `source` with it; any other value refused by the registry; a running row shows `running` with no `untrusted_text`; `errors_only` returns no running row; allowlist and pool filtering tested on running rows |
| F5 | dev | Metrics thinning per (d), both tools; update the docstrings | `n=1440` gives 500 points with the first and newest times, strictly increasing, `total=1440`, `truncated: true`; `n <= k` unchanged; `max_list_items` 1 and 2 tested |
| F6 | dev | Descriptions per (c), (d), (e) | Text exactly as above; goldens regenerated (registry and the three surface files); output-model and tier-tool goldens unchanged; no `Signed-off` by dev |
| F7 | writer | `PROXMOX_SETUP.md` (wording above), `CONFIGURATION.md` (`allowed_pools` row, SR-37 list), `TOOLS.md` (role table, stop types, running tasks, thinning, T162-8 line), `CHANGELOG.md`, `privcheck.py` module table | No "needs no extra privilege" left; T162-5 noted for `pve_stop_task` |
| F8 | qa + a person | After F1-F7: a person adds the ACL, then T162 group 1 again, plus suspend/stop type, running-task list and `timeframe=day` | Start-up refused before the ACL change and succeeds after it; rows carry `pool`; in-scope guest works, `total` right |
| F9 | Security | Review the fix branch and sign the goldens | Done after F1-F6 |

The M6 gate should not pass `allowed_pools` as working until F8 has run: until then the fix is
read from source code, not seen.

Not ruled (no security change asked or needed): T162-5 (docs note, in F7), T162-6 (live tests),
T162-7 (an extra read, fail closed), T162-9 (`outcome_unknown` on a 500 is SR-22 doing its job).
