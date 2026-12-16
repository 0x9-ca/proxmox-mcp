# Sprint 6 Security gate record

Quality and Security, 2026-12-16. Author: the Quality and Security Manager. Reviewed: `sprint-6` at
`2c6eea5` (the tip after the fixes of this review were merged) against `origin/main` at `dfabd93`
(1.2.0). 55 files changed. No source, test, golden or other document is changed by this record
except the open-items lines it adds to `docs/RELEASING.md` (rule RA-33).

Wording is generic on purpose. Detail of every open finding (inputs, outputs, code lines,
reproductions) is kept by Security outside the repository; the private file names are given in
section 8. Nothing in this record is a proof that an open finding cannot be reached: where it says
"fails closed", the lead named the path he or she ran.

## 1. Verdict

**PASS WITH CONDITIONS** for cutting a release candidate from `sprint-6`.

- No High finding. Nothing found lets a prompt-injected model or a caller send a clone after a bad
  free-number answer, send a backup without the renewed guest check, show a tag outside the
  Proxmox class, or count a row an allowlist hides. The leads tried, and the controls held.
- 12 Medium findings were raised; 5 are closed and 7 are open. One of the open
  Medium findings is a real disclosure about hidden guests (S6L-1: one bit per number, needs the
  highest tier, the clone switch and a confirmed call). It is a decision for the repository owner,
  not for Security. Until it is made the tag is blocked.
- A release candidate may be cut from `sprint-6` now. **The release tag may not be cut until the
  items in section 6 are done.** Each has an owner. Items marked "decision" are the repository
  owner's.

## 2. Scope

Everything that differs between `origin/main` (1.2.0) and `sprint-6`: the clip half of output
scoping (T-256.2b), the `dropped` count on ten list outputs (T-256.1), the task ID argument cap and
the status `id` from the validated ID (T-256.3), the renewed snapshot and guest check before a
backup (T-258.1), the free-number read before a clone (T-267), fuzz-test hardening (T-266), the
documentation and release-verification changes (T-255, T-269, T-270), the QA test-quality commits,
the new attack-surface map, and the changes made by this review. The Sprint 6 lab window (two
single nodes, PVE 8.4 and 9.3, 0.70 node-hours) was reviewed from its records.

## 3. Method

1. **Map.** A Security Lead wrote a map of the attack surface (`docs/security/ATTACK_SURFACE.md`,
   merged) from the registry, tools and settings; used as the checklist of the other leads.
2. **Four leads, each against the whole change:** Security (code and goldens read line by line;
   own probes and 14 own mutants), Test (mutation of the new checks, with whole-suite runs of
   combined mutants), Live (the lab window's evidence against the
   diary and the code), Docs (every security-relevant sentence checked against the code, the
   traceability gate checked by an independent reader).
3. **Critic.** A fifth reviewer re-ran the lead claims that decide severity (combined mutant runs
   across the whole suite; probes for S6L-1, S6L-2, QS6-LIVE-1, HD-01 to HD-05, HD-12) and added
   seven findings of its own. All twelve claims it re-ran held.
4. **Fixes and re-verification.** Eight fixes were attempted. Five were merged after a second lead
   re-ran the original reproduction and tried variants (S6L-2, QS6-LIVE-1, HD-01, HD-02, HD-03).
   Three were not closed on first re-verification (QT-S6-01, QT-S6-03, HD-04); two Medium
   findings (HD-12, AC-01) had no fix attempt, and S6L-1 waits for a decision.
5. **Manager's own checks on the tip (this record).** Full gate, reproducible build and build, each
   in the foreground with the return code read (section 4); a scan of the added lines for
   addresses, host names, local paths and account details (none found); re-run of one fail-open
   mutant of the free-number read and one widened-class mutant of the tag filter against the tip's
   targeted tests (both survive, which is why QT-S6-01 and QT-S6-03 stay open); a read of the
   boot and cpu cap state, the threat model, the requirement text and the release checklist.

## 4. Gate runs

On `sprint-6` at `2c6eea5`, nothing changed between runs, each foreground:

| Command | Result |
|---|---|
| `make check PYTEST_WORKERS=4` (under the lock) | rc=0; 15751 passed, 66 skipped; coverage gates ok; static checks, the traceability gate, type check, security lint and dependency audit ran |
| `make repro` | rc=0; two builds identical (wheel and sdist hashes equal) |
| `make build` | rc=0; sdist and wheel built, version string `1.2.0` |

The gate is re-run on the commit that adds this record; its return codes are in the hand-back.
Two earlier full runs by the Security Lead on the review branch gave rc=2 once (the chance
assertion, S6L-8, now closed) and rc=0 once.

Note for the tag: the package version is still `1.2.0` and the change notes are headed
"Unreleased". Setting the number is a before-the-tag item.

## 5. Counts

Findings as raised, by the five reviewers: **59** (about 51 distinct issues; eight are the same
issue seen by two leads). No High.

| Severity | Closed | Open, before the tag | Open, ticket | Accepted | Total |
|---|---|---|---|---|---|
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 7 | 0 | 0 | 12 |
| Low | 10 | 5 | 16 | 0 | 31 |
| Info | 1 | 1 | 8 | 6 | 16 |
| All | 16 | 13 | 24 | 6 | 59 |

By reviewer: Security Lead 13, Test Lead 12, Live Lead 8, Docs Lead 19, Critic 7.

## 6. Before the tag

Each line has an owner. The lines are also in `docs/RELEASING.md` (open items).

1. **Hidden-guest occupancy (S6L-1, with HD-12, AC-01, AC-04, AC-05).** Decision: the repository
   owner accepts, or does not accept, that a holder of the clone switch can learn which numbers are
   in use. Security's recommendation: accept the remainder once (a) the argument check that closes
   the one set-up is merged (Developer), (b) the threat model says it in plain words (Docs; the
   requirement text and tools reference already do), (c) the pre-check is tested in more than one
   set-up (Test), and (d) the two environment-settable bounds the ruling relies on are stated or
   closed (Developer). The Senior Manager brings the decision with the critic's note on what
   remains.
2. **`boot` and `cpu` caps (S6L-3, QS6-LIVE-2, HD-06).** Apply 256 (Developer; Security Engineer
   reads the golden lines; Security signs), or keep the documented cut and add the backlog row the
   ruling asks for (Product Owner). The documents already say the values are shown cut.
3. **Two test holes in security filters (QT-S6-01, QT-S6-03).** Merge the tests-only commits that
   close them after a second reader other than their author (QA Lead reads; Integrator merges; the
   gate is re-run). The product code is correct; the holes are in the tests.
4. **Rule sentence on identifier fields (HD-04).** Make the sentence that lists the exceptions
   complete, or change the code to match (decide with AC-07). Owner: Docs; Developer if the code
   changes.
5. **The live claim for the free-number read (HD-05).** Align the one sentence of the tools
   reference with the change notes, and either run the final rule live on a PVE 8 and a PVE 9 node
   or put it under Known limits in the release notes. Owner: Docs for the sentence; QSec Manager
   for the choice. No lab window is requested: the locally replayed answers cost nothing and the
   Live Lead found no unmeasured field that affects a refusal. A real node behind a real
   intermediary would cost about 0.7 node-hours and needs the repository owner's approval; it is
   not requested.
6. **Versioning (HD-13).** Decision: the repository owner rules on how lowering an output cap and
   filtering shown values count under the versioning policy, and so on the release number. Then
   the Senior Manager sets the version and date in the project file and the change notes.
7. **Backlog rows.** The Product Owner adds rows for every open ticket item in section 7 (grep the
   id first, RA-28).
8. **Final gate.** `make check`, `make repro` and `make build` re-run on the exact commit to be
   tagged, return codes read, CI green on `main` first (Integrator, QSec Manager).

After publishing: the provenance and attestation check of the release (T-255; AC-03, HD-16) is run
with a `gh` at least 2.49 (Senior Manager).

## 7. Findings

Status key: **closed** (fix merged and re-checked), **open, before the tag** (section 6),
**open, ticket** (after the tag; target Sprint 7, owner named; not a blocker), **accepted** (dated;
by the QSec Manager; nothing Medium or higher is accepted by this record).

| ID | Severity | Area | Finding (generic) | Status |
|---|---|---|---|---|
| S6L-1 | Medium | Clone tools, free-number read (T-267) | A caller of the clone tools can learn that a number is in use even when a guest outside the token's scope holds it; no clone is made. One bit per number. | Open, before the tag. Decision by the repository owner (brought by the Senior Manager); Developer: the argument check that closes one set-up; Docs: threat model (see HD-12). |
| S6L-2 | Medium | Docs: tools reference, change notes, SR-23 | Stated length of a cut label was false for one input class. | Closed: fix merged, re-verified by the Security Lead. See AC-06 for a residual wording point. |
| S6L-3 | Low | Output caps, VM config (`boot`, `cpu`) | Signed rise of two caps was never ruled or applied; valid values are shown cut. | Open, before the tag (ruling of 2026-12-16, section 2). Developer applies 256, Security Engineer reads the golden; or option (b) plus a backlog row. Docs already say the values are shown cut; the row is missing. |
| S6L-4 | Low | Output shaping, tags | In one cut case a tag shown is not a whole item of the original list. | Open, ticket. Developer, Sprint 7. |
| S6L-5 | Low | Endpoint registry | The registry does not itself enforce one property of the new entry; its only caller does. | Open, ticket. Developer; Security signs the golden. Sprint 7. |
| S6L-6 | Low | Clone tools, free-number read | Recognition of a taken number depended on one more property of the answer than it needs. | Closed: fix merged, re-verified on the test double by the Live Lead. Behind a real intermediary: not measured (Known limits). |
| S6L-7 | Low | Clone tools, free-number read | A success answer that is not the number is reported as an allowlist refusal. | Open, ticket. Developer, Sprint 7. Ruled not a blocker; fails closed. |
| S6L-8 | Low | Tests, release gate | A chance assertion in the hidden-guest test failed one gate run unforced. | Closed: test made deterministic; gate rc=0 on the tip. |
| S6L-9 | Low | Tests, hostile corpus | One output field left the hostile corpus; one class of regression in it passes. | Open, ticket. Test, Sprint 7. |
| S6L-10 | Low | Output shaping, identifiers | An identifier-like output field is not bound to its known form. | Open, ticket. Developer, Sprint 7. |
| S6L-I1 | Info | Registry and SR-19 backstop | Backstop patterns do not cover unregistered sensitive paths; no denylist fuzz. | Open, ticket. Test, Sprint 7. |
| S6L-I2 | Info | Code hygiene and docs | Stale comment, dead branch, pre-existing row validation order. | Open, ticket. Developer, Sprint 7. |
| S6L-I3 | Info | Process, rulings | Release-checklist line for the cap ruling was missing. | Closed: the line is in docs/RELEASING.md. |
| QT-S6-01 | Medium | T-267 tests (free-number pre-check) | Fail-open mutants of the pre-check passed every test. | Open, before the tag. Fix is a tests-only commit on a review branch, not merged; I re-ran it: a fail-open mutant of two read failures survives the tip's targeted tests and is killed by that commit. Integrator merges after a second reader (QA Lead). |
| QT-S6-02 | Low | T-267 tests (traceability of refusals) | A refusal raised without the call's id passed every test. | Closed: tests merged on the tip. |
| QT-S6-03 | Medium | T-256.2b tests (tag class filter) | Tag class widened by one character passed every test. | Open, before the tag. The merged test covers ASCII only; a further tests-only commit on a review branch covers the rest. I re-ran one widened-class mutant: it survives the tip's targeted tests. Integrator merges after a second reader (QA Lead). |
| QT-S6-04 | Low | T-267 tests (flake) | Root cause of the rc=2 gate failure: a short number searched in text with a random id. | Closed: merged; same as S6L-8. |
| QT-S6-05 | Low | T-267 tests (near-miss mapping) | One surviving mutant: exactness of the taken-answer match is not pinned on one axis. | Open, ticket. Test, Sprint 7. |
| QT-S6-06 | Low | T-256.2b tests (tag input bound) | One surviving mutant: the size of the tag work bound is not pinned. | Open, ticket. Developer, Sprint 7. |
| QT-S6-07 | Info | Mutation results | Seven equivalent mutants expose a dead guard and two constant-zero fields. | Open, ticket. Developer, Sprint 7. |
| QT-S6-08 | Info | Fuzz tests (older property) | Latent false positive of the kind T-266 fixed, in another fuzz file. | Open, ticket. Test, Sprint 7. |
| QT-S6-09 | Low | Live suite | No repeatable live test for clone or any Sprint 6 behaviour. | Open, ticket. Live Lead with Developer, Sprint 7; needs a lab window the repository owner approves. |
| QT-S6-10 | Info | Goldens (provenance) | All golden changes are explained and tightening; authorship cannot be proven from git. | Accepted 2026-12-16, owner QSec Manager. The Security reviews read each golden against the signed table. |
| QT-S6-11 | Info | Primary QA claims | Two primary QA statements do not hold as written. | Accepted 2026-12-16, owner QSec Manager. QA Lead corrects the diary lines. |
| QT-S6-12 | Info | T-267 source comment | A docstring says the read is never retried; one failure kind is retried by the client. | Open, ticket. Developer, Sprint 7. |
| QS6-LIVE-1 | Medium | Clone free-number pre-check and client status mapping | Taken-number recognition rested on a transport detail the lab confirmed only for a direct connection. | Closed on the test double (fix merged, re-verified by the Live Lead). A real intermediary is unmeasured: Known limits; a local replay of the kept answers costs nothing. |
| QS6-LIVE-2 | Low | Output caps, `boot` and `cpu` | Caps ship at 128 though the window measured longer valid values. | Open, before the tag. Same item as S6L-3. |
| QS6-LIVE-3 | Low | Test fixtures and fake | Fixtures do not hold the full live answer; no test replays the recorded bodies. | Open, ticket. Developer, Sprint 7. |
| QS6-LIVE-4 | Low | T-267 tests, 9.3 wording | The 9.3 taken wording is in no leak word list. | Open, ticket. Developer with Test, Sprint 7. |
| QS6-LIVE-5 | Info | Lab evidence vs diary | Small gaps between the window's diary and the kept evidence. | Accepted 2026-12-16, owner Live Lead; noted here. |
| QS6-LIVE-6 | Info | Cloud teardown and sweep reporting | Teardown confirmed clean; sweep reports under-count old leftovers that are not the lab's. | Accepted 2026-12-16, owner Live Lead. Nothing is running. |
| QS6-LIVE-7 | Info | Unmeasured lab fields | No unmeasured field affects a refusal; no second window is justified. | Accepted 2026-12-16, owner QSec Manager, with the lab request of this review (none). |
| QS6-LIVE-8 | Info | Code comments and docstrings | A registry comment and a docstring no longer match the evidence. | Open, ticket. Developer, Sprint 7. |
| HD-01 | Medium | docs/security/TRACEABILITY.md | A traceability row named a test that no longer exists. | Closed: fix merged, re-verified by the Docs Lead. |
| HD-02 | Medium | scripts/check_traceability.py | The traceability gate skipped every bullet that carries a story tag. | Closed: gate now reads tagged bullets; 8 references of the document remain outside it, none in a Code or Tests bullet. |
| HD-03 | Medium | docs/TOOLS.md, SR-23, CHANGELOG | Cut-label length claim false for one input class. | Closed: same as S6L-2. |
| HD-04 | Medium | SR-23, docs/TOOLS.md | Identifier cases said to leave the row out and count it do not all do so. | Open, before the tag. Three cases corrected and pinned; the sentence that lists the exceptions is still one case short. Docs (wording), or Developer (if the code is changed to match: see AC-07). |
| HD-05 | Medium | CHANGELOG, TRACEABILITY, T-267 | Docs claimed the merged rule was checked live; it was not. | Open, narrow, before the tag. Change notes and traceability are corrected. One sentence in the tools reference (clone check 6) still says 'checked live' without the qualifier; and the live run or the Known-limits line is still owed (RELEASING item). Owner Docs; QSec Manager. |
| HD-06 | Low | output caps (`boot`, `cpu`) | Signed cap decision not applied; valid values shown cut. | Open, before the tag. Same item as S6L-3. |
| HD-07 | Low | output shaping (tags) | One input class shows a shortened tag without its own cut marker. | Open, ticket. Same item as S6L-4. |
| HD-08 | Low | docs/TOOLS.md, CHANGELOG | Caps text wrong or incomplete; ten list rows did not name `dropped`. | Closed: merged on the tip. |
| HD-09 | Low | docs/TEST_REPORT.md | Sprint 6 lab window not recorded in the test report. | Closed: section present on the tip. |
| HD-10 | Low | docs/RELEASING.md | The 'before the tag' rule had no items under it. | Closed: items present. |
| HD-11 | Low | docs/PRODUCT_BACKLOG.md | Backlog statuses untrue and rows missing. | Closed: merged. Rows for the deferred findings of this review are still to be added (see before-the-tag item 8). |
| HD-12 | Medium | docs/security/THREAT_MODEL.md, SR-35 | Security docs did not state what the clone tools reveal about hidden guests. | Open, before the tag. The requirement text now states the exception; the threat model still does not. Docs. Rides with S6L-1. |
| HD-13 | Low | docs/VERSIONING.md | No versioning rule for lowering an output cap or filtering shown values. | Open, before the tag. Decision by the repository owner; it decides the release number. |
| HD-14 | Low | docs/TOOLS.md (tags) | Tag read shows fewer tags than the write accepts, and the write replaces all. | Closed: stated in the tools reference. |
| HD-15 | Low | tests (clone pre-check) | A hidden-guest test can fail the gate by chance. | Closed: same as S6L-8. |
| HD-16 | Low | docs/RELEASING.md (Verify a release) | Documented verify command not re-run. | Open, ticket. Release owner runs it after the first publish; needs a newer `gh` than this machine has. |
| HD-17 | Low | docs/security/ATTACK_SURFACE.md | One count in the attack-surface map is an undercount. | Open, ticket. Docs, Sprint 7 (one sentence). |
| HD-18 | Info | src (registry comment, clone answer type) | Stale comment; answer-type handling misleads if a version sends an integer. | Open, ticket. Same as S6L-7 and QS6-LIVE-8. |
| HD-19 | Info | review coverage | Provenance line and live behaviour not re-verified in the docs review. | Accepted 2026-12-16, owner QSec Manager; listed under 'not reviewed'. |
| AC-01 | Medium | tests / clone pre-check (T-267) | The pre-check is tested in one set-up only. | Open, before the tag. Test; rides with the S6L-1 change, which touches the same code. |
| AC-02 | Low | tests / backup re-check (T-258.1) | The renewed guest check before a backup is untested in the most common set-up and with wait. | Open, ticket. Test, Sprint 7. |
| AC-03 | Low | docs / release verification (T-255) | The documented download check pins less than the text around it claims. | Open, ticket. Docs and release owner; checked at the first publish. |
| AC-04 | Low | configuration / settings from the environment | Two bounds the S6L-1 ruling relies on can be set from the environment. | Open, before the tag, as input to the S6L-1 decision. Developer states or closes it. |
| AC-05 | Info | clone pre-check / decision support for S6L-1 | What remains after the proposed fix for S6L-1 is the general case. | Open, before the tag: part of the decision brief for S6L-1 (not a separate task). |
| AC-06 | Low | docs / label cut wording | The corrected cut-length sentence is still not exact. | Open, ticket. Docs, Sprint 7. The tip's wording differs from the version reviewed and was not re-checked. |
| AC-07 | Info | tools / task list | One more list handler validates a field of every row before the scope decision. | Open, ticket. Developer; decide together with HD-04. |

## 8. Private detail

Local to Security, not in the repository: the Security Lead's review and attack-surface detail, the
Test Lead's mutation records and re-verification notes, the Live Lead's lab review and
re-verification note, the Docs Lead's review and re-verification notes, the critic's review. They
name inputs, code lines and reproductions of the open findings.

## 9. Not reviewed

- Anything on a real node in this review: no lab node was used. The lab answers were read from the
  lab's records, not re-measured. The order of Proxmox's own clone refusals for one set-up of S6L-1
  is not measured.
- Clusters, HA-managed guests, Proxmox Backup Server storage, a reverse proxy in front of Proxmox
  (only recorded answers with changed text), versions other than PVE 8.4 and 9.3.
- Timing as a side channel.
- The fields the lab did not measure (some VM status labels, the longest `agent` and `cpu` strings
  on the newer version, pool and volume ID and node limits, one proxy row of the lab plan).
  The Live Lead found none that changes a refusal.
- Settings given through the environment, beyond what is named in AC-04; the operator command
  line; the release workflow at run time; repository settings (owner-only, out of scope by
  decision).
- The provenance and attestation check of a release (T-255) and the documented download check:
  not run (needs a newer `gh`).
- Authorship of golden changes: no proof from git (QT-S6-10); the changes were read against the
  signed table.
- Every full-suite run of this record is one run on one machine. A pass does not rule out a flake
  below one in a hundred runs.
- Mutants of the Security Engineer's own runs were not re-run.
- The wording of the tools reference, change notes and requirements outside the sentences named in
  section 7 was not re-read in this record.

## 10. Process notes

- Two Medium findings (QT-S6-01 and QT-S6-03) were reported as fixed on the review branch and
  were not closed when re-run on the tip. A fix is closed when the original reproduction fails
  to reproduce on the merged code, not when its commit message says so.
- A fix written by the lead who raised the finding wants a second reader other than its author.
- The gate flake (S6L-8) is the second time a chance assertion has failed a full run in this
  project. The fuzz-hardening rule of T-266 applies to every test that searches random text.
