# M6 merged golden sign-off, and the SHOULD-fix list from T-155 to T-158

Reviewer: Security Engineer (the reviewer of T-155, T-156, T-157 and T-158). Date: 2026-12-13.
Base: `m6` @ `f3cea1a`; `src/` and `tests/` there are the same as at `0239b7d` (the two later commits are
D-25 and D-26). Branch `m6-golden-signoff` adds this file only.

## 1. Signature

**SIGNED: `tests/security/output_models.golden.json`, 40 tools,
sha256 `bb42e05d90a8883140cd81434293716445afaa802604819b537c0528db955074`.**

The signature covers exactly these bytes. Any later change needs a new signature.

### How it was checked

Hashes and comparisons were taken from `git show` blobs with `rtk bypass` (exact bytes, not condensed
output, D-25).

Each signed blob still hashes to the value in its review:

| Signed in | Commit | sha256 prefix | Content over the previous step |
|---|---|---|---|
| T-153 | `1c23abb` | `53ed3b00` | +2: `pve_suspend_vm`, `pve_resume_vm` (32 -> 34) |
| T-154 | `c78bc77` | `21a79696` | `pve_server_status` only: `AllowlistSummary` gains `pool_count`, `pools_restricted` (properties and `required`) |
| T-159 | `6b4d690` | `9c255e3a` | +1: `pve_list_cluster_resources` |
| T-157 / T-158 | `80a4c13` | `bcf79f0a` | +4 over `53ed3b00`: the two metrics and two pending tools |
| T-156 | `6a083de` | `c483845f` | +1 over `21a79696`: `pve_stop_task` |

I rebuilt the union (the T-159 blob, plus the four T-157/158 entries, plus the T-156 entry) and serialised it
the way `test_output_models.py` does. **The result is byte-identical to the merged file** (same sha256). So the
merged golden holds the signed content and nothing else: no entry differs, none is missing, none is extra. The
only pre-M6 entry that changed is `pve_server_status` (T-154). The entry fingerprints I recorded for merge
checking are intact (`e237d0586f102151` x2, `6a53aa5b32a442b0`, `c106c0b59cff07ef`, `feed69ccb33051d3`).

### Around the golden

* The registry golden, the three surface goldens and `tests/fixtures/tier_tools.json` still have the sha256
  signed in `T-153.md` section 4. No new signature is needed for them.
* `test_output_models.py`, `test_registry_golden.py`, `test_mcp_surface.py` on this head: 53 passed, so the
  signed files match the live code. (Before D-26 I had also run `tests/security tests/tools tests/unit` on
  `72a40d5`: 9029 passed, 6 skipped.)
* `guards.py`, `policy.py`, `tools/tasks.py`, `tools/qemu_power.py` are byte-identical to what I reviewed.
  `tools/qemu_read.py` and `tools/lxc_read.py` differ from the T-158 head only by T-154's `pool_snapshot` calls
  in the two list tools.
* **T-153 gate G-1 is closed:** no caller of `not_implemented` in `src/`, `M6_STUBS`, `STUBS` and `NO_MODEL_YET`
  are empty, and no xfail is collected. The cleanup commit changes only the typing of the three empty
  collections. (Info: the helper in `tools/_support.py`, `tests/tools/test_m6_stubs.py` and the xfail marks are
  now dead code and may be deleted.)

## 2. SHOULD-fix list (one developer)

All Low. None is exploitable and none blocks M6. Items S-1 to S-7 change tests only; S-8 is an optional code
change. "Killed" means: I wrote the test in scratch, saw it pass on the clean tree, applied the mutant and saw it
fail. The scratch files are not committed.

| Id | From | Where | Test to add or change | Proof |
|---|---|---|---|---|
| S-1 | T-155 F-1 | `tests/tools/test_power_dev.py` | Append to `TOOLS` (at the end, `TOOLS[2]` is used by index): `Power("pve_suspend_vm", "qemu", "suspend", {"todisk": "0"}, False, True)` and `Power("pve_resume_vm", "qemu", "resume", {}, False, True)`. In `_guest`, set the status with `{"start": "stopped", "resume": "paused"}.get(power.action, "running")`. | Killed: binding skipped for suspend (`vmid=None`). |
| S-2 | T-155 F-2 | `tests/tools/test_pause.py` | (a) `test_two_calls_on_one_guest_do_not_overlap`: `assert h.error_code(second) == "policy_denied"`. (b) `test_no_container_variant_...`: assert the request list is exactly `[("POST", f"/nodes/pve1/qemu/200/status/{action}")]`, and fix the docstring (the LXC proof is the denylist). | Both pass on the clean tree. They tighten assertions; no new mutant. |
| S-3 | T-157/158 F-1 | `tests/tools/test_pending_dev.py`, both tools | Rows `{"key": "cores", "value": 2, "pending": None}` and `{"key": "future_key", "value": "a", "pending": None}`; assert `pending["cores"] is None` and `other_pending_changes == 0`. | Killed: `"pending" in row`. |
| S-4 | T-157/158 F-2 | `tests/tools/test_metrics_dev.py` | For `inf`, `-inf`, `nan`: `metrics_output([{"time": 1, "cpu": value}], node=NodeName("pve1"), vmid=VMID(100), timeframe="hour", cf="AVERAGE", settings=harness().settings)` raises `UpstreamDataError`. | Killed: `math.isfinite` removed. |
| S-5 | T-156 F-1 | `tests/tools/test_stop_task.py` | (a) `await tasks.stop_task(SimpleNamespace(settings=...), NodeName("pve1"), parse_upid(make_upid("pve1", "qmstart", "100", "root@pam")))` raises `PolicyDenied`. (b) `guards._lock_keys` on a `SimpleNamespace` request (`spec.targets={"node": "node"}`, `spec.derived_vmids={"upid": <raises ValueError>}`, `args={"node": "pve1"}`, `arguments={"upid": "x"}`) raises `PolicyDenied`. | Killed: handler's second check removed; extractor failure swallowed. |
| S-6 | T-156 F-3, T-155 I-1 | `tests/unit/test_guards_dev.py` | Through `server.startup` at tier `lifecycle` (no hand-appended guard): hold `pve_reboot_vm(wait=true)` on guest 100 in its status poll, then call `pve_suspend_vm`, `pve_resume_vm` and `pve_stop_task` (an own `qmstart` UPID for 100, `adopt_task`) for the same guest: each is `policy_denied` and no further request is recorded. | Killed: `_lock_keys` returns nothing. |
| S-7 | New (found while preparing this list): 6.2 pools item 14, P-12 | `tests/tools/test_pools.py` | The treatment table lists the new tools, the behaviour lists do not. Add to `GUEST_READS`: `pve_get_vm_metrics`, `pve_get_vm_pending` (`VM100` / `VM_DEV`), `pve_get_container_metrics`, `pve_get_container_pending` (vmid 200 / `CT_NOPOOL`). Add to `LIFECYCLE`: `pve_suspend_vm`, `pve_resume_vm` (`VM100` / `VM_DEV`). | Enforcement is shared and works (the added rows pass). A mutant skipping the pool check for `pve_get_vm_metrics` only survives `test_pools.py` as merged and is killed with the row. |
| S-8 (MAY, code) | T-156 F-2 | `tools/tasks.py`, `_check_stoppable`, and `test_stop_task.py` | Refuse a UPID id with a leading zero (`if upid.task_id.startswith("0"): raise PolicyDenied(...)`, before the user check). Test: `own(vmid="0100")` is `policy_denied`, no request, no quota. | The test fails without the line and passes with it (`test_stop_task.py` green). |

**Correction to `T-156.md` F-2.** It suggested a canonical check inside `validation.task_guest_vmid`. Do not do
that: the task list tools deliberately treat `0100` as guest 100 (`test_tasks.py`, `test_tasks_dev.py`, T65-1),
and two of those tests fail with that change. Confine it to `pve_stop_task` (S-8).

A change to S-8 alters no golden. Run only the touched test files (D-26).

## 3. After the live-check fixes (T-209, fix F9 of T-162), 2026-12-13

Base: `m6` @ `cf42e5d` (T-206, T-207, T-208). **Verdict: pass, no change required.** It replaces the
registry and surface hashes of `T-153.md` section 4.

**SIGNED** (sha256 of the `git show cf42e5d:<path>` bytes; any later change needs a new signature):

| File | sha256 | Since the last signature |
|---|---|---|
| `tests/security/registry.golden.json` | `ae20c414677f19cf903e9357414da16c8defbc02c0b4e78afd0841520ec3bb46` | `task_list` gains the param `source` |
| `tests/security/mcp_surface.golden.json` | `086a73f66621db0a12ba57587d7d8a384b003a831d16cbe8a579bb5a76cf7b48` | six descriptions |
| `tests/security/mcp_surface_lifecycle.golden.json` | `4ab95d028de6657e9e958799cc407e8a8e325dc017ed649a4ecb3119e68014db` | the same six |
| `tests/security/mcp_surface_destructive.golden.json` | `9415f4e292823bff018198bf35569da3e2e83e50f482bf8ae31a4fda40c9d6da` | the same six |

**Recorded, unchanged since their signatures:** `output_models.golden.json`
`bb42e05d90a8883140cd81434293716445afaa802604819b537c0528db955074` (section 1; the final merged hash for
M6) and `tests/fixtures/tier_tools.json`
`e4eb07dce6c05383c05b0e671f6262d6e0804df626f1e2d77f0243d57acdf6d9`.

A structural comparison of the three surfaces with the previous ones shows that only the descriptions of
the two metrics tools, the two pending tools, `pve_list_cluster_resources` and `pve_list_tasks` differ, and
they are the wording ruled in `T-162-rulings.md`.

### Checked

F1 to F6, the lab script and the docs against the rulings. 1855 tests passed, 1 skipped (no shellcheck) in
the golden, privilege, start-up, registry, pool, task, stop, pause, metrics, abuse-case and lab-script
files; grep gates, ruff and mypy clean. 17 mutants of my own, all killed: any one pool is enough, the
propagate flag ignored, `/pool` topping up an exact entry, `/` counted, the override downgrading the
refusal, `source` sent with `errors_only`, two loosenings of the `running` rule, `active` accepted,
`qmsuspend` back, three wrong thinnings, validation after thinning, and the three lab-script guards for
`MCPPoolAudit` removed.

### The developer's four questions

1. **The P-14 warning names unlisted pool paths: keep.** They are the token's own ACL paths, which SR-37
   logs for every finding, on the operator's stderr only, and the operator needs them to fix the ACL. The
   "listed pools only" rule belongs to the refusal. SR-41 item 3 now says so.
2. **`_POOL_ACL_ROOT` and the SR-05 grep: accepted.** It is a key into the permissions mapping. A string
   cannot reach the client, which takes an `EndpointId`. This beats exempting `privcheck.py` from the gate.
   The same trick for a string that is sent anywhere is not accepted.
3. **The harness grants `Pool.Audit` on `/pool`: accepted, and it is the stronger test.** With the narrow
   grant the fake would hide the pool of an unlisted guest, and a filter that admitted any pool would pass.
   The documented narrow grant is tested in `test_pools.py` and `test_server_dev.py`.
4. **Lab teardown removes an unused `MCPPoolAudit` with exactly `Pool.Audit`: accepted (Info).** A role
   without an ACL entry grants nothing, the plan lists it before the confirmation, the README says so, and
   one command recreates it. One in use outside the lab, or with other privileges, is kept.

### Left over

* Info, cosmetic (writer, any time): in `PROXMOX_SETUP.md` section 6 the `MCPPoolAudit` explanation is a
  block quote, copied from the quoting in my ruling.
* **Not covered by this signature: a real Proxmox.** F8 (a person adds the ACL, then QA repeats the live
  groups) is still open, so `allowed_pools` is not yet shown to work live.
