# Product backlog and roadmap

Owner: Product Owner. Written 2026-12-14, the day the repository became public. This
document orders the work; [`BACKLOG_V1X.md`](BACKLOG_V1X.md) keeps the detailed M7 and M8
stories and their acceptance criteria and is not repeated here. Where the two differ, this
one wins.

Release labels: 1.0.0 is the first public release (M6, M6.1 and the README Quickstart; the
earlier "1.1" was folded into it). The next minor is **1.1.0**, then 1.2.0. M7 was labelled
"v1.2" and M8 "v1.3" in earlier documents; they are now 1.1.0 and 1.2.0 (or later, see
section 3). Task IDs T-236 onward are new; T-165 to T-190 keep their numbers.

## 1. Product position

A security-first MCP server for Proxmox VE, public, one maintainer team, one release so far
that is not yet tagged. What a new user needs, in order: install it without being hurt,
get a working scoped token, understand what the server will and will not do, and know where
to go when it breaks. Features come second. Every priority below is ranked by the
user value times the chance that it hurts a user if it is wrong, with the security model as
the ceiling: nothing here widens the privilege of a token without a Security pre-review and a
user decision.

## 2. Ordered backlog

Priorities: P0 blocks the release it is listed for, P1 is needed for the next release, P2 is
worth doing.

### Gate 0: before the `v1.0.0` tag

| ID | Item | Who | Why now |
|----|------|-----|---------|
| G0-1 | The protected `pypi` environment has no required reviewer, so a pushed `v*` tag publishes without a person approving. Add the reviewer and the `v*` deployment rule (`RELEASING.md` step 1). | user | Tags cannot be deleted or moved, and a publish cannot be undone |
| G0-2 | The PyPI name `proxmox-mcp` is taken; the pending publisher is `proxmox-mcp-0x9`. Rename the distribution in `pyproject.toml` (the command, import name and `uvx` lines in README and CONFIGURATION change with it), rebuild, check the reproducible build. | dev + docs | A tag on the wrong name fails or publishes under a name we do not control |
| G0-3 | Repository settings the project already assumes: secret scanning with push protection, Dependabot alerts, private vulnerability reporting (on). | user | Free, one click each; the project is now a target |

G0-2 is a small code and docs change and goes first, or earlier if the tag should come first.

### Next release candidates (in rank order)

| Rank | ID | Item | Pri | Value / risk reasoning |
|------|----|------|-----|------------------------|
| 1 | T-236 | Community health files: issue forms (bug, feature, "doctor says no"), PR template, `SUPPORT.md`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`, labels list, `.github/` links in README | P0 | The first outside users arrive now; every unanswered or misrouted report costs more than any feature |
| 2 | T-237 | Security policy flow: `SECURITY.md` states acknowledgement and fix targets, the advisory-to-CVE-to-release path, supported versions, safe-harbour wording, what is out of scope (a user's own over-privileged token); a maintainer runbook `docs/security/DISCLOSURE.md`; the issue forms warn against pasting secrets, addresses, token ids | P0 | A vulnerability report mishandled in public is the worst outcome for a security-first project |
| 3 | T-238 | Release hygiene: `docs/VERSIONING.md` (SemVer: what is breaking for this project: tool names, argument names, tier membership, config keys, output models, privilege needs; deprecation rule; supported latest only; Proxmox versions supported), release-notes template and checklist in `RELEASING.md`, "how to verify a release" (attestations, SBOM, hash), GitHub release text from `CHANGELOG.md` | P0 | The first tag is irreversible; the policy must exist before the second one |
| 4 | T-228 | `token import --base-url` writes `ca_bundle` for a private CA (T-221) | P1 (was P2) | A self-signed or private CA is the normal Proxmox install, so a hand edit sits on the main path of the first-user flow |
| 5 | T-239 | Hygiene bundle: T-230 (`doctor` words FIFO/foreign audit path as the server; strict xfail turns green; refused report has no `connected` line, T194-2), T-231 (unwritable stdout gives a documented status, not 120), T-232 (`client.py` docstring, `CONFIGURATION.md` on retried GETs) | P2 | Small and accepted by Security as Info; one batch, one review |
| 6 | T-233 | Test harness debt: no `select()`, find the descriptor build-up, stuck-test traceback (RA-16) | P1 | Contributors will run `make check`; a flaky or slow gate turns away the first outside PR |
| 7 | T-166 | Explain F-2 (storage content lists nothing on the lab): cause recorded, limit documented | P0 for 1.1.0 | Answered: not a server bug; Proxmox lists guest disks and backups only to a privileged caller |
| 8 | T-170 | `pve_list_backups`: needs an optional, more privileged role. Proxmox lists a backup volume only to a caller with `Datastore.AllocateSpace` on the storage and `VM.Backup` on the guest, which the standard roles never hold (SR-35). Starts only after the Security pre-review of the backup tools (T-165) passes, and then only under that optional role. | on hold until T-165 passes | High value, medium risk. Decision D3 is yes, so it returns under the optional role only |
| 9 | T-165 | Security pre-review of M7 (clone, backup, restore) | P1, started (D3 is yes) | Needed to plan the clone and backup work; docs only, no risk |
| 10 | T-240 | First-user feedback loop: a README "if something goes wrong" section (`doctor`, `--json`), triage labels and a weekly look at new issues by the PO | P1 | Closes the loop between T-236 and the backlog |
| 11 | T-244 | Document two tool behaviours in `TOOLS.md`. (1) With `wait=false`, `ok` means only that Proxmox accepted the request; it is not the result of the task, which the caller reads with `pve_wait_for_task` or the task tools. (2) `pve_reboot_vm` on a guest with no OS agent: Proxmox can leave a reboot pending that restarts the VM after a later stop, and on PVE 9 a snapshot taken in that state fails as a task while the tool answer says `ok` with the error exit status shown. Same behaviour in 1.0.0. Acceptance: both statements appear in `TOOLS.md` in generic wording (no lab details), each checked against the code and a run on PVE 9; no code change, no Security re-check, no 1.0.x patch. | Closed in Sprint 4 except the PVE 9 snapshot clause, pending live confirmation | Docs only Status: statement (1) and the reboot statement are in `TOOLS.md`, checked against the code. The PVE 9 snapshot clause is not in `TOOLS.md`: the code and test report do not show it, so it waits for a live run on PVE 9 (see the HA live-check request).. The HA live check for `hastart` and `hastop` is confirmed on PVE 8.4 and 9.3 (`TOOLS.md`). |
| 12 | T-256 | Build story for the T-246 output-scoping outcome (option B): scope what tool output shows to the caller's allowed scope. Minor release with a Security-relevant entry in `CHANGELOG.md`. Conditions: identifier fields never clip, and the drop is per row (a row outside scope is dropped whole, not edited); any size cap needs the live schema check first; goldens change only together with Security; the full conditions are in the sign-off in the Security-approved design note. | P1 | Minor release, Security-relevant. **Status: the identifier half was released in 1.2.0; the clip half is row T-256.2 (Sprint 6).** |
| 13 | T-256.1 | A `dropped` property on list outputs: the number of rows left out whole for an over-cap identifier (new output property, so a golden property addition; it revises condition 6 of the T-246 sign-off, which allowed only `maxLength` and `maxItems` changes). Until then a reader sees only `total` above the rows listed with `truncated` false. | P2 | Minor, Security-relevant; needs Security sign-off for the golden property change **Done (Sprint 6, released in 1.3.0, merged to `main` in a7c404b): `dropped` on the ten list outputs.** |
| 14 | T-256.2 | The clip half of option B and the `_truncated_fields` decision. No output model carries `_truncated_fields` today (only the unused `project()` helper emits it), so a clipped label shows only the `…[truncated]` marker. Decide: add the property to every record (golden property addition) or keep the marker only and say so in the docs and in condition 4. Also holds the caps that wait for the live schema check: guest name and hostname, tags, NIC name, config and status labels, task user, storage-content `volid`. | P1 | **Sprint 6, not in 1.2.0** (1.2.0 ships the identifier half only; its Known limits say so). Needs the live schema check on 8.4 and 9.x and a Security decision **Done (Sprint 6, released in 1.3.0, merged to `main` in a7c404b): marker only, no `_truncated_fields` (decision D-A); caps and tag class as in `TOOLS.md`.** After the lab window: `boot` and `cpu` had valid values over their 128 cap (`TEST_REPORT.md`). Security ruling of 2026-12-16: cap 256. **Done on `s6-close-caps`: code, golden lines (4, read), `TOOLS.md`, `CHANGELOG.md` and SR-23 say 256; `agent`, `machine`, `vga`, `startup`, `features` and the task `user` stay 128.** |
| 15 | T-256.3 | Optional follow-ups from the Security review: (a) refuse a client-supplied UPID over 256 characters at input, so the by-ID tools fail on the argument and not as upstream-invalid data; (b) take the task status `id` from the validated UPID instead of the upstream status record, so an over-cap upstream `id` cannot fail a status read after a mutation. | P3 | Small; (a) changes an input check, (b) changes where a field comes from **Done (Sprint 6, released in 1.3.0, merged to `main` in a7c404b): parts (a) and (b).** |
| 16 | T-263.1 | Follow-ups to T-263 (disk lines and network fields by pattern): (a) a `pattern` keyword on the network field types in the output models. Deferred, low priority: a model pattern cannot express the address parse or the VLAN and MTU ranges, so it would be weaker than the parser, and a test already ties every model field to a check. If done, it is a golden change that Security regenerates and reviews (only added `pattern` keywords). (b) Moved into T-256.2 (clip half): the tag character class `[a-z0-9_][a-z0-9_.+-]*` as a per-item filter beside the 16 by 32 cap. (c) Merged with the clip-half marker design (T-256.2): one record-level list for fields left out and fields clipped, instead of `null` with no mark. | P3 | Small; (a) and (c) need Security sign-off for the golden. **Status after Sprint 6: (b) is built in T-256.2, with letters of both cases; (c) is not built (decision D-A: marker only), so a network field that is left out still shows as `null` with no mark; (a) is open.** |
| 17 | T-263.2 | Disk lines that show as `[unrecognised]` and could be shown: a QEMU drive on a host CD-ROM device and a container bind mount by host path. They fail closed today (availability only). Design a pattern for each, or leave as documented. | P3 | Small; no golden change expected |
| 18 | T-266 | Harden the random-value `not in` assertions in tests/fuzz/test_fuzz_scope.py (around the refusal-text and repr(secret) checks) the same way as the Authorization masking test (low odds of collision). | P3 | Small; test only **Done (Sprint 6, released in 1.3.0, merged to `main` in a7c404b).** |
| 19 | T-258.1 | `pve_create_backup`: renew the guest snapshot and require the guest again just before the vzdump request. The tool does three more reads (storage list, backup count, running tasks) after the policy re-check; a guest moved out of its pool in that window is not re-checked. | P2 | Low; small code change plus a test with a pool move during the reads **Done (Sprint 6, released in 1.3.0, merged to `main` in a7c404b).** |
| 20 | T-258.2 | `pve_create_backup`: a per-node backup lock inside the server. The busy check is best effort, so two concurrent calls for different guests on one node can both pass it and Proxmox queues the second. A lock would close the same-instance case; several server instances stay best effort. | P3 | Info; Proxmox's own node lock remains the real control |
| 21 | T-258.3 | Live re-check on PVE 9.3 for `pve_create_backup`: the task-list read the busy check uses, and a backup of a guest with a running guest agent (freeze and thaw, and the PVE 9 guest clock step that was not observed in the lab). Then turn the "not observed" docs lines into confirmed ones. | Closed in Sprint 5 | Docs and test evidence only unless the lab shows a difference. Status: the live run of 2026-12-15 observed freeze and thaw with a running agent on PVE 8.4 and 9.3; the PVE 9 guest clock step was not observed on 9.3.1 with a real agent, so that docs line stays conditional; the empty task-list read was not reproduced in more than 700 reads on both versions, so nothing is left to re-check (the busy check keeps its warning for an unreadable list). |
| 22 | T-267 | Clone: refuse a taken number of either kind before the request. A VM clone onto a number held by a hidden container is accepted and the task fails late (after the disk copy on PVE 8.4). Add a cluster-wide, kind-independent free-number pre-check (endpoint and privilege to be verified live on PVE 8.4 and 9.3), mapped to the fixed `target_not_allowed` text; new registry entry and golden regeneration (Security); live re-check of the visible and hidden cross-kind cases. | P3 | Sprint 6. Severity Low; Security sign-off on the endpoint **Done (Sprint 6, released in 1.3.0, merged to `main` in a7c404b): free-number read before the clone; one registry golden entry; live answers of PVE 8.4 and 9.3 are test fixtures.** The live re-check ran on the build before the final rule for a taken number; the final rule has not been run on a live node (`TEST_REPORT.md`). |
| 23 | T-268 | Polish for D-18 (`doctor` and start-up lines): `SDN.Use` granted at `/`, `/sdn` or `/sdn/zones` prints both the REFUSED line and the zone WARNING for the same grant. Print the zone warning only when no refused `SDN.Use` finding exists. | P3 | Stretch in Sprint 6, not done (nothing released in 1.3.0, merged to `main` in a7c404b). Info, no security value, no release impact (Security ruling, sprint 5 Info 3) **Sprint 7 stretch: merged on `sprint-7` (0d6bfcb).** |
| 24 | T-253 | Check-only mode for `init` and `token import`: every check and validation runs, nothing is written, the exit codes and refusal texts are the same as a real run. Acceptance: no file or directory is created (a test shows the file system untouched). | P2 | Stretch in Sprint 6, not done (nothing released in 1.3.0, merged to `main` in a7c404b). First-user value; touches the secrets path, so Security reviews it (CLI change) **Sprint 7: not started (stretch, not reached).** |
| 25 | T-254 | Stricter test for the terminal check: a named mutant of the check must fail a test; the mutation proof is in the commit body. | P3 | Stretch in Sprint 6, not done (nothing released in 1.3.0, merged to `main` in a7c404b). Test only, no Security gate **Sprint 7 stretch: merged on `sprint-7` (0d6bfcb).** |
| 26 | T-255 | Attestation and PEP 740 check of the published files (1.0.0, 1.1.0, 1.2.0) with `gh` 2.49 or newer; the result is written down generically, or the failure is recorded as a finding. Needs a newer `gh` than the one on the build machine (user-local install, approved as D-C). If it does not run, the "verify a release" text keeps its present caveat. | P2 | Sprint 6. Ops, no code; users are told to verify releases, so the team should have done it **Done (Sprint 6, released in 1.3.0, merged to `main` in a7c404b): result in `TEST_REPORT.md`; no failures.** |
| 27 | T-271 | Public wording in the output model golden: the `CloneHandle` description carries process wording ("the ruling's flat result"). Replace it with plain wording in the docstring; the golden description line changes (Security regenerates and reviews it). Check the other handle models for the same style. | P3 | Info from the Sprint 5 clone review (F-9); wording only, golden description change **Sprint 7 stretch: merged on `sprint-7` (0d6bfcb).** |
| 28 | T-272 | A test that the stderr log line written when an audit write fails does not contain the supplied tool name (today only the envelope is tested; the code path does not include it). | P3 | Info from the Sprint 5 review of the unknown-tool audit record; test only **Closed (Sprint 7, no change needed): `tests/unit/test_unknown_tool_dev.py::test_a_failed_audit_write_still_answers_with_the_envelope` already makes the audit write fail with a planted name and asserts that no log record of the policy logger carries it (R2).** |
| 29 | T-273 | Output shaping follow-ups (S6L-4 with HD-07, S6L-10, QT-S6-06): a shown tag is always a whole item of the original list, or the cut is marked; an identifier-like output field is bound to its known form; the size of the tag work bound is pinned by a test. Acceptance: each has a failing test first and a named mutant killed. | P3 | Sprint 7 candidate. Low; Developer. Any golden change is Security's **Sprint 7: merged on `sprint-7` (0d6bfcb).** |
| 30 | T-274 | Registry and backstop (S6L-5, S6L-I1): the registry itself enforces the one property of the new entry that only its caller enforces today; a denylist fuzz covers unregistered sensitive paths against the SR-19 backstop patterns. Acceptance: a registry entry without the property is refused at load; the fuzz runs in `make check`. | P2 | Sprint 7 candidate. Low and Info; Developer with Test; Security signs the golden **Sprint 7: merged on `sprint-7` (6c6c83e).** Decided: a required-key field on the registry entry, so the golden shows it (R8). |
| 31 | T-275 | Free-number read and code hygiene (S6L-7, HD-18, QS6-LIVE-8, QT-S6-12, S6L-I2, QT-S6-07, AC-07): an answer of the wrong type gets its own refusal text and still fails closed; stale comments and docstrings match the evidence; the dead guard, the constant-zero fields and the pre-scope row validation order are removed or justified (AC-07 is decided together with HD-04). Acceptance: tests for the answer-type case; comments checked against `TEST_REPORT.md`. | P3 | Sprint 7 candidate. Low and Info; Developer. Refusal-text change needs Security sign-off **Split in Sprint 7 into T-275.1 and T-275.2 (below); this row is kept for the finding ids.** |
| 31a | T-275.1 | Free-number read, answer type and comments (S6L-7, HD-18, QT-S6-12): any success answer that is not exactly the number is an upstream-data error, and a taken number keeps the fixed refusal text; stale comments and docstrings match the evidence. Acceptance: a test for the wrong-type answer with a mutant that treats it as free; comments checked against `TEST_REPORT.md`. | P3 | Sprint 7. Low and Info; Developer; Security signs the text. **Merged on `sprint-7` (75f9bec).** |
| 31b | T-275.2 | Hygiene (QS6-LIVE-8, S6L-I2, QT-S6-07, AC-07): the dead guard is removed or justified; the constant-zero output fields are kept, with a comment and a test that pins them (removing an output field would be a major change); the task list validates a row only after the scope decision, as the other list handlers do, if Security agrees. Acceptance: each has a test; the one refusal change has its old behaviour grepped and both protocol flows named. | P3 | Sprint 7. Info; Developer; Security signs the one refusal change. **Merged on `sprint-7` (0d6bfcb).** |
| 32 | T-276 | Clone pre-check tests (QT-S6-05, QS6-LIVE-3, QS6-LIVE-4): the exactness of the taken-answer match is pinned on every axis; fixtures hold the full recorded answers and a test replays the recorded bodies; the 9.3 taken wording is in a leak word list. Acceptance: the surviving mutant is killed; the replay test fails if a fixture body is shortened. | P2 | Sprint 7 candidate. Low; Developer with Test **Sprint 7: merged on `sprint-7` (75f9bec).** |
| 33 | T-277 | Test hardening (S6L-9, QT-S6-08, AC-02): the hostile corpus covers the output field it lost and the regression class that passes today; the older fuzz property is made robust the way T-266 did; the renewed guest check before a backup is tested in the most common set-up and with wait. Acceptance: a named mutant for each fails a test. | P2 | Sprint 7 candidate. Low and Info; Test **Sprint 7: merged on `sprint-7` (37115b1).** |
| 34 | T-278 | Repeatable live test for clone and the other Sprint 6 behaviour (QT-S6-09): a live suite run that can be repeated on a lab node. Acceptance: one documented command runs it and the result is recorded generically. | P3 | Sprint 7 candidate, conditional. Needs a lab window the repository owner approves; no window without that approval. Live Lead with Developer |
| 35 | T-279 | Docs follow-up (AC-06): the cut-length sentence is made exact and checked against the code. Acceptance: each sentence is checked against the code and the check is noted in the commit. | P3 | Sprint 7 candidate. Low; Docs, small **Sprint 7: merged on `sprint-7` (37115b1).** |
| 36 | T-280 | Release verification, remaining scope (HD-16, AC-03). The check itself ran on 2026-12-15 and passed for 1.0.0, 1.1.0 and 1.2.0 (`TEST_REPORT.md`, "Release provenance check"); an independent cryptographic check of the PEP 740 signatures was not done. Left: make the documented check pin what the text around it claims (workflow, tag, and the file hash compared with the one on PyPI), run the exact documented text against a published release and run a wrong repository or tag to see it fail, then close HD-16 on the recorded evidence (the Security Engineer decides). Acceptance: the command text as written is run on a published release with `gh` 2.49 or newer and the result is written down generically; the negative run fails. | P2 | Sprint 7. Low; Docs with the release owner; it is run again on 1.3.0 as step 3 of the post-publish check. **Done (Sprint 7, `s7-docs3`, in the last batch): the documented commands pin the signer workflow and the tag ref and compare the file hash with the one on PyPI; run as written on the published 1.3.0 files they pass, and a wrong tag fails (2026-12-16). HD-16 closes on the recorded evidence at the Security Engineer's say. Not done: an independent cryptographic check of the PEP 740 signatures.** |
| 37 | T-281 | Clone tools, model-facing description (SCV-3): the description of `pve_clone_vm` and `pve_clone_container` does not say that a `pool` argument is refused when no pool list is set. Acceptance: the description says so; the surface golden is regenerated and read by Security. | P3 | Sprint 7. Low; Developer with Security (the text is in a surface golden, so Security regenerates it) **Sprint 7: merged on `sprint-7` (75f9bec); the surface golden was regenerated by Security.** |
| 38 | T-282 | Decision ticket (AC-04, see D8): close in code the environment settings `allowed_vmids`, `allowed_pools` and `confirm_destructive` while `clone_tools` is on. Acceptance: after D8, either a refusal at start-up with a test and a named mutant killed, or a documented decision to keep them stated only. | P3 | Sprint 7, after D8. Low; Developer; Security reads any golden or refusal-text change **Decided 2026-12-16 (D8): warn at start-up now; refuse only in a major release. Split into T-282.1 and T-282.2 (below).** |
| 38a | T-282.1 | Start-up warning (AC-04, D8): with `clone_tools` on, one start-up line when `allowed_vmids`, `allowed_pools` or `confirm_destructive` comes from the environment and so replaces the file value; no refusal, no value printed. Acceptance: a test per setting, none for a file value or with `clone_tools` off, a mutant that warns on a file value and one that misses a setting killed; the tools reference and the threat-model sentence updated. | P3 | Sprint 7. Low; Developer; no golden. **Merged on `sprint-7` (0d6bfcb).** |
| 39 | T-283 | Reference check (RA-38): a script or test that every "SR-NN item N" and "SR-NN, item N" reference in `docs/` and `tests/` names a requirement and an item that exist, run in `make check`. Acceptance: no unresolved reference today; a planted bad pointer fails it; mutants that resolve against the wrong section or skip the comma form are killed. | P3 | Sprint 7. Process; Developer with Test; no golden. **Merged on `sprint-7` (50d9cbc).** |
| 40 | T-284 | Docs close-out for Sprint 7: the `Unreleased` change notes name each change of the sprint, and the goldens that moved are listed under "Security-relevant" (`VERSIONING.md`). Acceptance: each line checked against the merged code; every golden diff of the sprint is named. | P3 | Sprint 7. Docs; written last. **Done (Sprint 7, `s7-docs3`, in the last batch): the 1.3.0 change notes and the Sprint 7 `Unreleased` notes, with each moved golden listed.** |
| 41 | T-285 | Tag masking, hardening: a registered secret of a non-standard form is masked on the raw tag string before the string is split into items, so a form that survives the split is not shown. Acceptance: a test with such a value at the raw-string stage fails before the change and passes after; no output field is added. | P3 | Low. Older than Sprint 7 and not made worse by it (Security ruling, R20); not in this sprint. Developer; Security reads it |
| 42 | T-286 | Test run time: the full run takes 216 to 289 s against the soft 180 s budget (D-31); Sprint 7 added about 3 s. Most of the time is in `tests/scripts/test_pve_lab.py`, `tests/scripts/test_pve_lab_export.py` and `tests/security/test_leakage_e2e.py`. QA proposes: replace the subprocess or sleep layer in the lab script tests, run the two all-tools leakage cases once per phase, share the teardown set-up. Acceptance: a timed full run at 4 workers is shorter by a stated amount; no test is removed without a named mutant that a remaining test kills; the leakage coverage is unchanged. | P3 | Not scheduled. Info; QA with Developer; no golden |
| 43 | T-287 | Signal tests depend on how the run was started: with SIGHUP ignored by the parent process (`nohup`, some background runs), two tests in `tests/unit/test_cli_signals_dev.py` fail and `test_a_signal_at_the_prompt_restores_the_echo[SIGHUP]` hangs. The product is right to leave an ignored SIGHUP alone; the tests should set the default handler themselves and carry a time limit. Acceptance: the file passes with SIGHUP ignored and with it default, and a test that would hang fails at its time limit instead. | P3 | Not scheduled. Low (gate reliability); Developer with Test; no golden |
| 44 | T-288 | Small test and code hygiene: the fixed error text and one log text are pinned in several files instead of being taken from the error class; four label-cap tests run 46 fields where about five would do; the length branch for a config digest in `output.py` can no longer be reached. Acceptance: one place pins each text; the label-cap tests keep a named mutant for each cap; the dead branch is removed or justified with a pinning test. | P3 | Not scheduled. Info; Developer with Test; no golden expected |
| 45 | T-289 | An independent cryptographic check of the PEP 740 signatures of the published files (so far only the record contents and digests were compared, `TEST_REPORT.md`, "Release provenance check"). Acceptance: the signatures of the 1.3.0 files verify against their stated identity by a tool other than the one that made the first check, or the failure is recorded as a finding; the result is written down generically. | P3 | Not scheduled. Low; release owner with Docs; needs network; no code |
| 38b | T-282.2 | Refuse the same three settings from the environment at start-up while `clone_tools` is on (as `allowed_storages` is). Breaks 1.2.0 set-ups that give them that way, so it needs a major release or a named exception. | P3 | Not scheduled. Held for a major release by the owner's decision of 2026-12-16 (D8). |

Ranks 1 to 3 (T-236, T-237, T-238) are never deferred; ranks 9 and 10 go first if the list
has to be cut.

### Later releases (release order)

| Release | Content | Ranking reason |
|---------|---------|----------------|
| 1.1.0 | T-166 closed as a documented limit (cause and exact privileges recorded); `pve_list_backups` under the optional role once T-165 passes (rank 8); first backup-role groundwork if the pre-review allows (T-167 golden-first, T-168 `allowed_storages`, new-VMID target) | Read-only first, user value early; the privileged role is added only after the Security pre-review |
| 1.2.0 | `pve_clone_vm`, `pve_clone_container`, `pve_create_backup` under the same optional role (T-169, T-171, T-173 role `MCPGuestProvision`, QA, live check T-176, gate T-178) | Highest requested feature after backups; privilege grows (`VM.Clone`, `VM.Backup`, `Datastore.AllocateSpace`); needs the pre-review and D3 (yes, after the pre-review) |
| 1.3.0 (released 2026-12-16: the Sprint 6 content, a minor release) | Not restore. `pve_restore_vm`, `pve_restore_container` (T-172, T-175) at `destructive` were planned here; restore stays a no and takes a later number if it is ever decided | Highest risk of the set (confused deputy, arbitrary archive content). Last, separately decided, own security gate |
| 1.4.0 | Transport trust: TLS fingerprint pinning (T-179 to T-182), HA read tools (T-183 to T-185), PVE 8 and cluster verification (T-186, T-187), workflow lint (T-188) | Pinning helps self-signed users but `ca_bundle` plus T-228 already covers them; a long spike with a stop rule; ranked after the clone and backup user value |

The pinning and HA block moves behind the M7 work because the Quickstart and T-228 make the
CA path acceptable now. If the user prefers pinning first (security over features), swap 1.2.0
and 1.4.0; the stories do not depend on each other except through goldens, see
`BACKLOG_V1X.md`.

### Further Proxmox coverage, ranked (not yet stories)

Ranked by user value then risk. None crosses into code before a Security pre-review.

| Rank | Candidate | Value | Risk | PO position |
|------|-----------|-------|------|-------------|
| 1 | List backups (T-170) | High | Medium risk: needs the optional privileged role (`Datastore.AllocateSpace`, `VM.Backup`) | Accepted after the Security pre-review (D3) |
| 2 | Clone to a new VMID, full clone only | High | Medium (new guests, storage use) | Accept after D3 |
| 3 | Create one backup (snapshot mode, allowlisted storage) | High | Medium (storage exhaustion, backup lock) | Accept after D3 |
| 4 | HA state of guests (`hastate` in existing outputs; `pve_list_ha_resources`) | Medium | Low (read) | Accept; `hastate` first, `ha/status/current` needs `Sys.Audit`, decline unless a spike shows otherwise |
| 5 | Storage and node usage reads (storage status, disk usage beyond today's) | Medium | Low | Candidate; check each endpoint's privilege on the lab first (RA-07) |
| 6 | Restore to a new VMID | Medium | High (confused deputy) | Accept last, `destructive` tier, separate decision (D3b) |
| 7 | Guest IP addresses through the guest agent (read only) | High for LLM use | Medium to High (it is guest interaction, a non-goal; agent output is guest-controlled text) | Not now; needs its own decision and threat-model section |
| 8 | Disk resize and add or move disk, NIC changes | Medium | High (data loss) | Decline for 1.x; revisit with a real request |
| 9 | Migration and replication | Low to Medium | High (cluster-wide effect) | Decline for 1.x |
| 10 | Create VM or container from nothing, templates, ISO upload, cloud-init | Medium | High (provisioning scope, supply chain) | Decline; clone covers the safe part |
| 11 | Console, guest exec, node shell, user or ACL management, firewall and SDN writes | - | Catastrophic | Never (v1 non-goals, SR-19) |

### How security and QA findings are prioritised

Every finding from security review or QA is recorded with a severity and one owner, and is
placed by severity, not by the order it arrives.

| Severity | Placement | Examples |
|----------|-----------|----------|
| Critical (data loss, leak, auth bypass) | Stops other work. Fix first; a hotfix release if 1.0.0 is already out. Never deferred | secret in a log, a guard that fails open |
| High | Next, ahead of every feature | allowlist bypass with a plausible input |
| Medium | The next release, alongside planned work | wrong refusal category, missing audit field |
| Low and Info | Batched (as T-239) and done before features are added on top | docstrings, wording, test gaps |

Info items from the Security review of sprint 4 (batched as T-239 is):

| Item | Info finding | Status |
|------|--------------|--------|
| I-1 | Removing a tool from a created server leaves its name registered | Done (Sprint 5): `remove_tool` drops the name |
| I-2 | A call to an unknown tool writes a log line but no audit record | Done (Sprint 5): one `denied` record, name not recorded |
| I-3 | Add a comment on the `add_tool` guard that the private tool manager is outside the boundary | Done (Sprint 5) |
| I-4 | The CA check-then-load gap is accepted: exploiting it needs write access, which the rule already excludes | Accepted risk; documented in CONFIGURATION.md (Sprint 5), no code change |

Dispositions for the Info items from the Sprint 5 reviews that had none recorded (T-269).
"Declined" means the Security reviewer accepted the behaviour and no change is planned.

| Item | Info finding | Disposition |
|------|--------------|-------------|
| S5-1 | Clone, taken number: the audit lines carry the attempt record and `http_status` 500, where the pre-check refusals carry neither | Declined. Operator side only, truthful, no Proxmox text; the caller-visible answer is identical. T-267 removes most such cases by checking before the request |
| S5-2 | The log field `cause_type` can read `UpstreamError` for the taken-number refusal (the cause is suppressed in display, not cleared) | Declined. A type name only |
| S5-3 | A whole number inside a storage-volume wording (`vm-100-disk-0 already exists`) also maps to the taken-number refusal | Declined. The result is the harmless "not available" answer |
| S5-4 | `Sys.Audit` granted at `/` still gets the start-up node-audit warning, and the check is not per node (a grant on one node passes it while a call for another node is refused at call time) | Declined as ruled: the warning is advisory, the call-time probe decides; documented as a start-up check |
| S5-5 | D-18 prints both the refusal and the zone warning for one `SDN.Use` grant | Row T-268 |
| S5-6 | The disk pattern left out the EFI `ms-cert` option; an ISO name with a space shows as `[unrecognised]` | Done (Sprint 5): `ms-cert` added as a closed set; the space case is in `TOOLS.md` |
| S5-7 | Every call to an unregistered tool name writes one audit line and is not rate-limited, so a caller can grow the audit file at call speed | Declined. Same exposure as the existing denial records; records are small and fixed-size. Operators bound audit growth with log rotation (`AUDIT_LOG.md`) |
| S5-8 | The audit field table did not name `unknown` as a tier value | Done (Sprint 5): `AUDIT_LOG.md` lists `unknown` for an unregistered tool name |
| S5-9 | Failed audit write: no test that the stderr line is free of the supplied name | Row T-272 |
| S5-10 | Backup: two concurrent calls for different guests can both pass the busy check | Row T-258.2 |
| S5-11 | Backup: a task with an empty task ID is refused by the guest-required rule before the stop text, so the fixed stop text is not shown for it | Declined. Zero requests are sent either way |
| S5-12 | Clone review: the guest-list read count in the abuse case, and the `SDN.Use` hint match by substring | Done (Sprint 5 follow-up): the hint matches Proxmox's own permission form; the abuse-case read count is pinned |
| S5-13 | Clone: a source row with no `template` field shows as `template: no` to the human; a read failure during the read-back is an ordinary error with the generic outcome-unknown text (the task ID is in the audit); a synchronous "already exists" error is not mapped | Declined. Display only, or fail closed with no Proxmox text shown |
| S5-14 | A golden description carries process wording | Row T-271 |

No other findings are currently open against this backlog.

## 3. Acceptance criteria for the top stories

Every story also meets the project's definition of done (`make check`, QA sign-off, Security
gate where the story says so). "Docs" means the text exists and each command in it was run.

**G0-2 PyPI name.** The distribution name in `pyproject.toml` equals the PyPI pending
publisher; the console command and import package are unchanged unless Security says
otherwise; `make build` and `make repro` pass and the wheel metadata shows the new name;
README, CONFIGURATION, `print-client-config` output and `RELEASING.md` use it consistently
(a grep for the old distribution name finds only historical text); `uv.lock` is regenerated;
no tag is made by the developer.

**T-236 community health files.**
- Three issue forms exist: bug, feature request, and "setup help (doctor output)"; each asks
  for version, tier, PVE version and the redacted `doctor` result, and states in the form
  itself what must not be pasted (token secret, token id, addresses, hostnames).
- Blank issues are off; one contact link goes to the private security reporting page.
- The PR template asks for the task or issue, `make check` result, docs and CHANGELOG
  touched, and a Security-owned golden checkbox.
- `SUPPORT.md` says where to ask, what is best-effort, and that only the latest release is
  supported. `CODE_OF_CONDUCT.md` is a recognised standard text. `CODEOWNERS` covers
  `src/`, `tests/security/`, `docs/security/` and `.github/`.
- The README links to all of it. CONTRIBUTING states which contributions are welcome now and
  how merges happen (a review by the maintainer is required on `main`).
- Pass: the forms render on GitHub (checked on a branch or the web editor), no file contains
  a real address, name or token id, link check green.

**T-237 security policy flow.**
- `SECURITY.md` gives an acknowledgement target and a triage target (best effort, written as
  targets, not guarantees), the private reporting link, coordinated disclosure with an
  expected window, what earns an advisory and a CVE request, supported versions, and what is
  out of scope (a token the operator over-privileged; a lab setup; a missing hardening the
  docs already name).
- `docs/security/DISCLOSURE.md` is the maintainer runbook: who reads advisories, where a fix
  is developed (the advisory's temporary private fork or a local clone that is not pushed), how a fixed release is cut and
  announced, how a reporter is credited, how a leaked token in a report is treated.
- The SECURITY.md text contains no promise the team cannot keep (no SLA, no bounty).
- Pass: Security reviews the text; one mock advisory is walked through the runbook and the
  result is noted in the review.

**T-238 release hygiene.**
- `docs/VERSIONING.md` defines breaking and non-breaking for this project (tool names and
  arguments, tier membership, config keys and defaults, output model fields, required
  Proxmox privileges, minimum Python and Proxmox versions). A new privilege requirement is a
  minor release with a "Security-relevant" heading and an upgrade note, never a patch.
  Deprecation: a name or key stays for at least one minor with a warning. Goldens changed by
  Security are listed in the release notes.
- `RELEASING.md` gains a pre-tag checklist (G0-1 to G0-3 confirmed, `CHANGELOG` section
  dated, version equals tag, `make check` green on the tagged commit), a release-notes
  template (summary, security-relevant changes, upgrade steps, tested Proxmox versions,
  known limits), and the post-publish check.
- A user-facing "verify a release" section (the build attestation, the SBOM, the hash) is
  run on the real 1.0.0 artifacts by someone other than the author.
- Pass: the checklist was dry-run against the current `dist/` and `make repro`; Security
  signs the text; the CHANGELOG format is stated.

**T-228 private CA.**
- `token import --base-url https://host:8006 --ca-bundle PATH` (name decided by Security)
  writes `ca_bundle` in the config it creates; with a CA-signed or default-trust server the
  key is absent. The path must be a readable regular file; a missing or wrong file is
  refused before any secret is written and no file is left half made.
- `doctor` accepts the result with zero failures and `--online` connects with TLS verification
  on; there is no flag or default that turns verification off.
- A test shows `--replace` keeps `ca_bundle`; a mutant that drops the key is caught.
- Docs: README Quickstart and `PROXMOX_SETUP.md` use the flag instead of a hand edit; the
  commands were run on a PVE 8 and a PVE 9 lab node. Security reviews as a CLI change.

**T-239 hygiene bundle.**
- T-230: the strict xfail for T201-2 is removed and passes; a FIFO and a foreign-owned
  audit path give `doctor` and the server the same refusal text; a test asserts a refused
  `doctor` report has no `connected` line (T194-2) and fails on a mutant.
- T-231: with `>/dev/full`, every command ends with a documented status and a message that is
  not "internal error"; `token import` leaves no half-written set of files; the status is in
  the CLI documentation.
- T-232: the `client.py` docstring matches the proxy and test-transport behaviour (checked
  by a test with a proxy and a fake transport); `CONFIGURATION.md` says "three kinds of
  GET, retried as the server retries them".

**T-233 test harness.** No `select()` remains in tests; the source of the descriptor growth
is named in the commit; a stuck test dumps a traceback (`faulthandler_timeout`, RA-16);
`make check PYTEST_WORKERS=4` is within the 180 s budget on an idle machine; no coverage is
lost (the test count and the mutation proofs of the changed tests are stated).

**T-166 and T-170 list backups.**
- T-166: the cause of the empty content listing is recorded with the exact privileges
  (guest disks: `Datastore.Audit` and `VM.Config.Disk`; backups: `Datastore.AllocateSpace`
  and `VM.Backup`; ISOs and templates: `Datastore.Audit`) in `TOOLS.md`,
  `TEST_REPORT.md` and `DEPLOYMENT_HARDENING.md`; the strict xfail is replaced by a written
  limit. The server cannot hold those privileges under the standard roles (SR-35).
- T-170: ships only under the optional role; the standard read, lifecycle and destructive
  roles gain no new privilege; `privcheck` accepts the backup privileges only for tokens
  configured with that role; docs say what the role grants and what storage exposure it
  adds. Filtered by allowlists and by the volume id; `notes` only under untrusted text; list
  cap. The surface, registry and output-model goldens change only with Security.
- T-165 (pre-review) answers: which privileges the role holds, whether `allowed_storages` is
  mandatory, the restore tier, and what changes in SR-35 and SR-37.

## 4. Decisions

| # | Decision | Recommendation | Needed by |
|---|----------|----------------|-----------|
| D1 | The PyPI distribution name (`proxmox-mcp` is taken; the pending publisher is `proxmox-mcp-0x9`). | Publish as `proxmox-mcp-0x9`; keep the command `proxmox-mcp` and the import name; do not wait for a name transfer. | Before the tag |
| D2 | Add the required reviewer and the `v*` rule to the `pypi` environment; enable secret scanning with push protection and Dependabot alerts. | Yes, all of it, before any tag. A tag publishes without approval until then. | Before the tag |
| D3 | Cross the v1 non-goals "no provisioning" and "no backup/restore" for clone and backup (the M7 group), with the new optional role `MCPGuestProvision` and the new `allowed_storages` list. D3b: restore, on top, at `destructive` tier. | Decided: yes, for clone and create-backup only, under the optional role and after the Security pre-review (T-165). Restore is a separate later decision (D3b), taken only after a second look at the pre-review's confused-deputy findings. The non-goal now reads "no provisioning except clone and restore into a new, allowlisted VMID". | Decided 2026-12-14 |
| D4 | Contribution policy now that the repository is public: external pull requests and discussions. | Decided, as recommended: issues and pull requests welcome; features start as an issue; docs and bug fixes may go straight to a PR; GitHub Discussions off; every merge needs a maintainer review; no response-time promise beyond "best effort". | Decided 2026-12-14 |
| D5 | The support and versioning promise: SemVer, latest release only, Proxmox 8.4 and 9.x as tested, no backports, a new privilege requirement is never a patch. | Decided, as recommended: adopted as written in T-238. | Decided 2026-12-14 |
| D6 | Theme of the next release: first-user experience and release hygiene (ranks 1 to 10), then clone and backup, before pinning. | Yes (as above). Swap to pinning first only if transport trust is valued over features. | Before the next release is scoped |
| D7 | Keep guest-agent reads (for example guest IPs) out of scope. | Keep out of scope for 1.x; reconsider on a concrete request with its own threat model. | Not urgent |
| D8 | Close AC-04 in code: refuse `allowed_vmids`, `allowed_pools` and `confirm_destructive` from the environment while `clone_tools` is on (as is done for `allowed_storages`). It would break 1.2.0 set-ups that give them that way. | **Decided 2026-12-16 (repository owner): warn at start-up now (T-282.1); refuse only in a major release (T-282.2, not scheduled).** The owner's earlier decision to document the remainder stands. | Sprint 7 |

## 5. Not decided here

The tag, the release and the merge to `main` stay with the maintainer. Security-owned
goldens (`tests/security/*.golden.json`, `tests/fixtures/tier_tools.json`) change only with
Security's say-so.
