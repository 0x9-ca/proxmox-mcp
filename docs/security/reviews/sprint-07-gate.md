# Sprint 7 Security gate record

Security Engineer, started 2026-12-16 and kept up to date as branches are read. Base: `origin/main`
at `a7c404b`; work branch `sprint-7`. This sprint had one security reader (the Security Engineer),
who read every code story before its merge (RA-34). One independent read of the whole `sprint-7`
diff follows at the close (ruling R16). The record is not final until that read and the closing
gate are in.

Wording is generic on purpose. Detail that a developer needed and that does not belong in a public
file was given to them outside the repository. Nothing below describes how to reach anything that is
not fixed.

## 1. Rulings before the build

Four rulings before any developer started, each checked against the code at `a7c404b` (team records,
`sprint-07/security-rulings-prebuild.md`):

1. T-274 (a): a required-key field on the registry entry, shown in the golden, plus a load-time check
   keyed on the path.
2. T-274 (b): the denylist backstop covers the classes the project never offers at any tier; plain
   reads it could reasonably offer are left to the registry golden. Seven classes added, three of
   them not in the planning note (one was a spelling gap in two existing write-only patterns).
3. T-275.2: both list handlers check identifiers only on rows that passed the scope decision, all of
   them before the item cap; an in-scope malformed row still fails the call.
4. T-275.1: any success answer of the free-number read that is not exactly the number, an integer
   included, is `upstream_invalid_data` with the class text and no clone request. The audit outcome
   for it moves from the denied kind to the error kind.

Also ruled: the bound form of the config digest on output equals the registry's input rule for the same
key (40 or 64 hex digits, either case, matched whole on the raw value).

## 2. Branch reads

| Branch | Stories | Read at | Verdict | Findings and what became of them |
|---|---|---|---|---|
| `s7-clone` | T-281, T-276, T-275.1 | `22ca316` | PASS | The first T-281 wording (`97b24e6`) could be read the opposite way; returned with a replacement, built in `22ca316`. Info: a dated live entry in `docs/TEST_REPORT.md` describes the earlier answer for its window; to the docs close-out (T-284). |
| `s7-registry` | T-274 (a), (b) | `554197b` | PASS | Info: the must-stay-allowed table checked reads only; three real neighbouring writes added as a test-only commit, `d5f341c`. |
| `s7-hygiene` | T-275.2 (list order, constant-zero fields, dead length check) | `e600ecb` | Signed | None. |
| `s7-config` | T-282.1 | `300ca2b`, then `e7eb7bc` | Signed at `e7eb7bc` | S7C-1 (Low): a hand-written equality on the settings class could stop comparing a limit without a test failing; removed, the library's equality restored. S7C-2 (Low): the warning line was untrue when the file did not set the key; reworded. S7C-3 (Info): the warning is now a sentence of SR-37 with a traceability line. All three fixed in `26d1cd1`. |
| `s7-output` | T-273 (a), (b), (c); T-275.2 guard | mid-branch `9b8e3e8`; final `5a01ba1` | PASS | S7O-1 (Low): the cut point of the tag string read a second copy of the separator set, so a future edit to one copy could show part of an item; fixed in `d327e19` (the cut reads the split pattern). S7O-2 (Info): two sentences dropped a qualifier; fixed in `d327e19`. Info: the "no shown tag is empty" invariant had no test after the guard was removed; test requested, added in `f14a04e` and read. |
| `s7-output` (after the sprint merge) | T-275.2 test, T-271 | `b25da6c` | Signed | The merge `74a6570` joined two edits of one SR-23 sentence: the task-list order signed under T-275.2 and the T-273 digest rule are both in it, word for word. T-271 reworded two output model descriptions; the meaning is the same. S7O-3 (Info): one of them said every value of the clone result is an argument of the call, which is not true of the task ID (Proxmox returns it and the server checks it). The old text had the same error, so the golden was not held; fixed on `s7-wording` (below). |
| `s7-small` | T-254, T-268 | `af86b65`, then `cbc2526` | Signed at `cbc2526` | T-254 is test only; a mutant that drops the terminal-mode check is killed. T-268 removes only a warning line, and only when a refusal is already in the report, so neither the start-up nor `doctor` can pass where it refused before. At `af86b65` the line was also dropped next to an unrelated refused path; ruling R25 narrowed it to the three paths that cover every zone, with the setup guide corrected (`cbc2526`). Accepted with no change: a wide grant counts whatever its propagate flag says, so a separate zone grant next to a grant on one of the three paths that is not propagated is not shown on that run. The start-up is refused either way, and the line returns once the wide grant is fixed. Two mutants survived at `cbc2526` (test gaps, Info); tests added on `s7-small-tests`. |
| `s7-small-tests` | T-268 tests | `18da4b1` | Signed | Test only. Kills both mutants that survived at `cbc2526`. Batch M5. |
| `s7-wording` | S7O-3 | `b103e1e` | Signed | The clone result text is the reader's wording. The same wrong claim was in the task status record and is corrected: each of the 16 tools that start a task binds the returned task ID to the call's node and guest, and all 16 take a guest number. The two status tools check the client's task ID against the node. Batch M5. |
| `s7-docs` | T-279 | `aa1b54e`, then `e5981e6` | Signed at `e5981e6` | No product code. Each clause on what the cap is measured on matches the sanitizer, and nothing SR-23 promised before is weaker: a shown label is still never longer than its cap. The order of the two masking steps is pinned by an existing test. Info: the shorter `docs/TOOLS.md` sentence no longer says that masking counts toward the cap; goes to the docs close-out. Batch M5. |
| `s7-corpus` | T-277 | `dca58ec` | Read by QA (test only) | To be filled in when QA hands back. |
| `s7-docs2` | T-284 (SR-23 clause) | `dc474ba` | Security Engineer's own commit | The docs writer found that the task-list `id` comparison skips rows that are left out whole for a task ID or node name over its cap. Checked in the code: it also skips a task whose numeric ID is no valid VMID, which is never listed. SR-23 and `docs/TOOLS.md` now name all three kinds of row in the same words. A gap in the documentation only: a row the list never shows cannot change what a later call can reach. |
| `s7-docs2` | T-284 (closing-read wording) | `3780e3e` | Security Engineer's own commit | The four Info findings of the closing read, section 8. Text and comments only: the syntax tree of `privcheck.py` without docstrings is identical before and after. |

Each read covered the whole branch against `a7c404b`. For every branch that changes a refusal or an
output, the reader ran mutants of their own beyond the developer's list. Survivors were judged one by
one: each was equivalent, unreachable, covered by a golden invariant, or, on `s7-small`, a test gap
closed by a later test-only commit.

## 3. Goldens

Regenerated by the Security Engineer only, one commit each, the old and new JSON compared value by
value. Every changed line is explained by its story.

| Golden | Branch, commit | Change | sha256 |
|---|---|---|---|
| `tests/security/mcp_surface_clone_destructive.golden.json` | `s7-clone-golden`, `498ae65` (from `22ca316`) | two `description` values, one clause each | `c365188c1cd39aa1bf3705b1b2fa1f28c1a3903a2685572abd61b6f33f338144` |
| `tests/security/registry.golden.json` | `s7-registry-golden`, `e6e7d29` (from `554197b`) | `required` on all 44 entries (`["vmid"]` on `cluster_nextid`), all additions; new invariants in `test_golden_file_invariants` | `6a4cd8ee28bf779da753c9c2b3140f02e739ea026f48786e9828ebfe720c3d07` |
| `tests/security/output_models.golden.json` (1 of 3) | `s7-output-golden`, `f72b6a3` (from `5a01ba1`) | T-273: four `pattern` values on `digest` (VM and container config, in the config and pending tools) | `9fb0d5369b7c5faec9ab35323aac3c356b157e4d4c2bee405b8b06269563674b` |
| `tests/security/output_models.golden.json` (2 of 3) | `s7-output-golden2`, `bb23767` (from `b25da6c`) | T-271: four `description` values (the clone result in both clone tools, the metrics point in both metrics tools) | `c4ff2283431284bedd21c50a7607c7afc9d598329febdc04815f982fe07fbd05` |
| `tests/security/output_models.golden.json` (3 of 3) | `s7-wording-golden`, `42dc39b` (from `b103e1e`) | S7O-3: twenty `description` values (the clone result in both clone tools, the task status record in the 18 tools that return it); batch M5 | `6a5ffbb09adeb88d8660214030638fa85ee78074a02d2395a092b9293438b2a2` |

## 4. Gate runs by the Security Engineer

- `s7-clone-golden` at `498ae65`: `make check PYTEST_WORKERS=4` under the shared lock, rc=0; 16110
  passed, 66 skipped, total coverage 99%.
- `s7-registry-golden`, `s7-output-golden`, `s7-output-golden2` and `s7-wording-golden`, and the
  reads of `s7-small`, `s7-small-tests`, `s7-wording` and `s7-docs`: targeted tests and the static
  checks only, by instruction (rc=0 each); the integrator gates the merged batches.

Gates of the merged batches by the integrator, `make check` on `sprint-7`, each rc=0 with 66 skipped:

| `sprint-7` at | Passed |
|---|---|
| `50d9cbc` | 16137 |
| `6c6c83e` | 16209 |
| `0d6bfcb` | 16393 |
| `37115b1` | 16671 |

## 5. Tickets raised

- T-285 (Low): an output-masking hardening for non-standard secret forms. It is older than this sprint
  and not made worse by it. Backlog, not this sprint (ruling R20).

## 6. Sprint 6 items carried

- AC-04: settled by the owner's decision of 2026-12-16 and T-282.1; see the addition to
  `sprint-06-gate.md`, section 7.
- AC-03: still open and narrowed; it closes with T-280. HD-16: open; it closes with T-280.

## 7. Not established from the repository

- The letter case of live config digests (only the length, 40, is recorded). The accepted form
  covers both cases, so this cannot refuse a live value.
- Whether Proxmox accepts any write on one storage path next to a new denylist pattern. A surviving
  mutant there is judged equivalent on that belief.
- The two PVE 9.x path names of one new denylist class. The Senior Manager confirmed them against the
  public API description; the repository holds no copy of it.

## 8. Closing read

The independent closing read (ruling R16) covered the whole diff `a7c404b..37115b1`. The reader
compared 200 tool calls and 160 clone flows on both trees. Every difference was intended, and none
of the clone flows sent a clone request it should not have. No High, Medium or Low finding. Four
Info findings, all wording, fixed by the Security Engineer in `3780e3e` on `s7-docs2`:

| # | Where | Finding | What became of it |
|---|---|---|---|
| 1 | `docs/security/ATTACK_SURFACE.md`, the Sprint 6 loose ends | Items 2 to 5 were still listed as open. | Each item was checked in the code, then marked with a dated status below the Sprint 6 text, which is left unchanged. 2 and 3: closed by T-274 (the registry comment, and the required key with its load check). 4: closed in Sprint 6 under S6L-8 and QT-S6-04, by the T-266 rule; the fix was already in `a7c404b`. 5: closed by T-275.2 (the unreachable check is gone). |
| 2 | `docs/security/ATTACK_SURFACE.md`, section 4.3 | The free-number control named only the handler and a test. | It now names the registry's required key and its load check as well. |
| 3 | `src/proxmox_mcp/privcheck.py`, two comments and the module docstring | They said a wide `SDN.Use` grant covers every zone. That is true only when the grant propagates; the edge was accepted under R25. | Reworded: such a grant covers every zone only when it propagates, and the zone line is dropped next to a refused one either way. No change of behaviour. |
| 4 | `docs/PROXMOX_SETUP.md`, clone section | The same claim as 3. | Reworded the same way, with one sentence on when the zone warning appears. |

## 9. Release classification (ruling R26)

T-275.1 changes the error for a malformed answer from the free-number read: before it was
`target_not_allowed`, now it is `upstream_invalid_data`. The audit outcome moves from the denied kind
to the error kind. No clone request is sent, before or after. The set of error codes and the
meaning of each code are unchanged: the malformed answer had been wrongly classified and is now
classified correctly. Ruling R26: this goes in a minor release, with its own line under
"Security-relevant", and is not a major change. The Security Engineer agrees, and asks that the
line also name the change of audit outcome, since an operator may alert on denied outcomes.

## 10. Still to come

This record is not final. Batch M5 is merged and gated (`37115b1`), and the closing read is in
(section 8). Still to come: the merge of `s7-docs2` with the rest of the docs close-out (T-284);
the QA result for `s7-corpus`; T-280, which closes HD-16 and AC-03 (both open until then); the
changelog; and then the verdict of this record.
