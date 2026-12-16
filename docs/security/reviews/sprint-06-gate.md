# Sprint 6 Security gate record

Quality and Security, 2026-12-16. Author: the Quality and Security Manager. Two passes, both on
2026-12-16, against `origin/main` at `dfabd93` (1.2.0):

- **First pass (sections 1 to 10 as first written):** `sprint-6` at `2c6eea5`, the tip after the
  fixes of the review were merged. 55 files changed.
- **Final pass (this update, marked "final pass" in each section):** `sprint-6` at `f147186`,
  the tip after the close-out work (the argument check, the cap change, the second-reader tests,
  the backlog rows and the docs) was merged. 67 files changed, 5109 lines added, 319 removed.

No source, test, golden or other document is changed by this record except the open-items lines
it changes in `docs/RELEASING.md` (rule RA-33) and the one test that pins those lines
(`tests/unit/test_docs_releasing_open_items.py`).

Wording is generic on purpose. Detail of every open finding (inputs, outputs, code lines,
reproductions) is kept by Security outside the repository; the private file names are given in
section 8. Nothing in this record is a proof that an open finding cannot be reached: where it says
"fails closed", the lead named the path he or she ran.

## 1. Verdict

### Final pass (`sprint-6` at `f147186`)

**PASS WITH CONDITIONS** for cutting a 1.3.0 release candidate from `sprint-6`. The repository
owner ruled on 2026-12-16 that the next release is a minor one; the number and the date are the
Senior Manager's, and no tag is cut now.

- No High finding and **no Medium finding is open**. Of the 12 Medium findings, 11 are closed with
  evidence (section 7). The twelfth, S6L-1 (a holder of the clone switch can learn which numbers
  are in use), is closed in the sense the repository owner decided: the one set-up that an
  argument check closes is closed in code and re-verified by the Security Lead; the rest is
  documented (threat model T-CLONE-1, SR-41 item 3, the tools reference) and **accepted by the
  repository owner, not by this record**. It is still reachable by design.
- Every before-the-tag item of the first pass is closed except those in section 6 ("What is left
  before the tag"): the version number and date, three small documentation corrections, the
  backlog rows, and the final gate on the exact commit to be tagged. None of them needs a code
  change. The condition for the tag is that they are done and that the gate is re-run on the
  tagged commit.
- Not reviewed, and not claimed (section 9): anything on a real node, the order of Proxmox's own
  refusals when a clone names a number in use, a read behind a real intermediary, timing, the
  merge to `main` and its gate.

### First pass (`sprint-6` at `2c6eea5`), kept for the record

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
6. **Final pass (after the close-out merge).** Security Lead re-verification of the three
   close-out branches (the argument check for S6L-1, the cap change, the second-reader tests),
   read from the Security Lead's hand-back and re-checked by me where it decides a status:
   the golden sha256 and its diff against the first-pass tip; three mutants of the tip's
   free-number read (fail open on a lost read, on a data error, on every failure) and three of
   the tag class (leading dot, a character outside the class, Unicode word class) against the
   tip's tests; one mutant of the argument check (the check switched off). `make check`,
   `make repro`, `make build` and `make sbom` on `f147186`, each in the foreground with the
   return code read (section 4). A scan of the added lines of `origin/main..origin/sprint-6`
   for addresses, host names, token ids, local paths and personal details. A read of the
   documents the close-out changed, against the list of items in section 6.

## 4. Gate runs

On `sprint-6` at `2c6eea5`, nothing changed between runs, each foreground:

| Command | Result |
|---|---|
| `make check PYTEST_WORKERS=4` (under the lock) | rc=0; 15751 passed, 66 skipped; coverage gates ok; static checks, the traceability gate, type check, security lint and dependency audit ran |
| `make repro` | rc=0; two builds identical (wheel and sdist hashes equal) |
| `make build` | rc=0; sdist and wheel built, version string `1.2.0` |

**Final pass.** On `sprint-6` at `f147186` (a clean checkout of the tip, nothing changed between
runs), each foreground, return code read by me:

| Command | Result |
|---|---|
| `make check PYTEST_WORKERS=4` (under the lock) | rc=0; 16016 passed, 66 skipped (223 s); coverage gates ok; static checks, the traceability gate, type check, security lint and dependency audit ran |
| `make repro` | rc=0; two builds identical (wheel and sdist hashes equal) |
| `make build` | rc=0; sdist and wheel built; version string still `1.2.0` |
| `make sbom` | rc=0; the CycloneDX file was written |

These runs are on the tip of `sprint-6`, not on the commit that will be tagged. They support a
release candidate; they do not replace the gate on the tagged commit (section 6). The commit
that adds this final pass changes one test (the one that pins the open-items list) and is gated
separately; its return code is in the hand-back.

First pass: the gate is re-run on the commit that adds this record; its return codes are in the
hand-back. Two earlier full runs by the Security Lead on the review branch gave rc=2 once (the chance
assertion, S6L-8, now closed) and rc=0 once.

Note for the tag: the package version is still `1.2.0` and the change notes are headed
"Unreleased". Setting the number is a before-the-tag item.

## 5. Counts

Findings as raised, by the five reviewers: **59** (about 51 distinct issues; eight are the same
issue seen by two leads). No High.

**Final pass (`f147186`).** Same 59 findings, status as in section 7:

| Severity | Closed | Open, before the tag | Open, ticket | Accepted | Total |
|---|---|---|---|---|---|
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 11 | 0 | 0 | 1 (S6L-1, by the repository owner) | 12 |
| Low | 15 | 0 | 16 | 0 | 31 |
| Info | 2 | 0 | 8 | 6 | 16 |
| All | 28 | 0 | 24 | 7 | 59 |

Three further Low findings were raised after the review, by the Security Lead's close-out
verification (section 7, "Raised after the review"): two are documentation corrections before the
tag, one is a ticket. They are not in the 59.

First pass (`2c6eea5`), for comparison:

| Severity | Closed | Open, before the tag | Open, ticket | Accepted | Total |
|---|---|---|---|---|---|
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 7 | 0 | 0 | 12 |
| Low | 10 | 5 | 16 | 0 | 31 |
| Info | 1 | 1 | 8 | 6 | 16 |
| All | 16 | 13 | 24 | 6 | 59 |

By reviewer: Security Lead 13, Test Lead 12, Live Lead 8, Docs Lead 19, Critic 7.

## 6. Before the tag

### Final pass: status of the eight items of the first pass (`f147186`)

Closed means: the original reproduction no longer reproduces on the tip, or the text is on the tip
and was read, and the gate is green on the tip.

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Hidden-guest occupancy (S6L-1, HD-12, AC-01, AC-04, AC-05) | **Closed by the repository owner's decision of 2026-12-16** (close the main set-up, document the rest; the one set-up an argument check closes). Remainder accepted by the owner. AC-04 see below. | (a) The argument check is merged. The Security Lead re-ran the original reproduction against the test double (it no longer reproduces), ran 1440 cells of set-up, tool, argument form, answer and kind of number before and after, with only the intended cells changed, and killed 16 distinct mutants of the check; two survivors are equivalent. I re-ran one mutant of the check on the tip: killed. (b) T-CLONE-1 in the threat model, SR-41 item 3 and clone check 6 of the tools reference say what is revealed and what bounds it. (c) The pre-check is tested in the set-ups of the finding (`tests/tools/test_precheck_configurations.py`, kept from the argument-check branch; the second-reader copy of that file was not kept because one of its flows is now refused). (d) The two environment-settable bounds are stated in the tools reference and in T-CLONE-1; closing them in code is not done (AC-04, ticket). |
| 2 | `boot` and `cpu` caps (S6L-3, QS6-LIVE-2, HD-06) | **Closed** | 256 applied in the code. The golden changed in its own commit; sha256 before `86f374b9...d40a8` (the first-pass tip), after `d43dd760...5546bf` (the final tip; I computed both). The diff of that commit is four lines, `maxLength` 128 to 256, for the two fields in the config and pending outputs; the diff between the first-pass tip and `f147186` is those four lines and no other golden or fixture changed. The Security Lead regenerated the golden the documented way and got the same bytes, and signed the four lines. Tools reference, change notes and SR-23 say 256; the other config strings stay 128. |
| 3 | Test holes QT-S6-01 and QT-S6-03 | **Closed** | The tests-only commits are merged, after a second reader other than their author (the QA second reader; the Security Lead ran his own mutants before and after). On the tip I re-ran three fail-open mutants of the free-number read (a lost read, a data error, every failure): 8, 4 and 84 tests fail. Of three tag-class mutants (leading dot, one more character, Unicode word class), all are killed; a fourth, dropping the ASCII flag, is equivalent because the class is spelled out. The deterministic hidden-guest test is still in the merged file. Gate rc=0 on the tip. |
| 4 | Identifier-field rule sentence (HD-04) | **Closed** | The sentence lists four cases, as built, in the tools reference and SR-23; a test pins the four cases. AC-07 (one more list handler validates every row before the scope decision) stays a ticket and is decided with the code change in Sprint 7. |
| 5 | Live claim for the free-number read (HD-05) | **Closed for the claim; the Known-limits line is still owed** (section 6, "What is left") | The tools reference now says the final rule was run only in the test suite against rebuilt answers; the change notes say the rule was written from direct, single-node answers and not run live in its final form, and that no further lab window was run (the repository owner declined one on 2026-12-16). Still owed: one line for what was never measured (next section). |
| 6 | Versioning (HD-13) | **Ruling made; number and date open** | The repository owner ruled the next release a minor one (1.3.0). `docs/VERSIONING.md` now states that lowering an output cap, filtering shown values and adding an output field are minor changes with a "Security-relevant" entry. The project file still says 1.2.0 and the change notes are still headed "Unreleased". Owner: Senior Manager. |
| 7 | Backlog rows | **Closed, with two corrections owed** | T-273 to T-280 cover every ticket item of section 7 (I mapped each id). Owed: rows for the two items raised after this review, and T-279 still lists HD-17, which is done. |
| 8 | Final gate on the exact commit to be tagged | **Open** | My runs on the tip (section 4) support a release candidate. The tag needs the same four commands on the tagged commit, return codes read, and CI green on `main` first. Owner: Integrator; QSec Manager reads. |

### Decisions of the repository owner, 2026-12-16

1. **S6L-1:** close the main set-up with an argument check, document the rest, Security
   re-verifies; do not revert T-267 (the free-number read stays).
2. **Release:** the next release is a minor one (1.3.0). The number and the date are the Senior
   Manager's. No tag now.
3. **No further lab window.** A line under Known limits stands in for it.
4. **`boot` and `cpu` caps:** apply 256 as Security ruled.

### What is left before the tag (final pass)

Each line has an owner and is in `docs/RELEASING.md` (open items). None needs a code change.

1. **Version and date.** Set `[project].version` and the dated heading of the change notes,
   `uv lock`, commit. Owner: Senior Manager.
2. **Three documentation corrections.** Owner: Docs.
   - The tools reference, clone check 6, says a call needs "a confirmed question". With
     `confirm_destructive = client` and a client that cannot be asked, no person is asked, and the
     owner's acceptance rests on that bound. The sentence should say so (SCV-2).
   - SR-41 item 2 points to "SR-35, item 7"; SR-35 has no items, and the point is SR-41 item 7
     (SCV-1; the pointer in the S6L-1 lines was corrected on the tip, this older one was not).
   - One Known-limits line, in place of the lab window: the order of Proxmox's own checks when a
     clone names a number in use and another refusal applies is not measured on a real node
     (T-CLONE-1 states the behaviour as fact; it is a statement about the test double), and
     the free-number read has not been measured behind a real intermediary.
3. **Backlog.** Owner: Product Owner (grep the ids first, RA-28). Rows for SCV-3 (the
   model-facing description of the two clone tools does not say that a pool argument is refused
   without a pool list; the text is in a surface golden, so Security regenerates it; Sprint 7,
   not needed for the tag) and for the code closure of AC-04; drop HD-17 from T-279.
4. **AC-04 confirmation.** The settings that can be given through the environment while the clone
   switch is on are stated, not closed. I count the owner's decision "document the rest" as
   covering that, and the code closure as a ticket. Security Lead and Senior Manager confirm
   once; if either does not, AC-04 returns to the list before the tag.
5. **Final gate.** `make check`, `make repro` and `make build` on the exact commit to be tagged,
   return codes read, CI green on `main` first. Owner: Integrator; QSec Manager reads.

After publishing: the provenance and attestation check of the release (T-255; AC-03, HD-16) with
a `gh` at least 2.49 (Senior Manager).

### First pass (for the record)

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
by the QSec Manager, or by the repository owner where named; nothing Medium or higher is accepted
by this record. The one Medium finding with an accepted remainder, S6L-1, is accepted by the
repository owner). Statuses are as of the final pass on `f147186`; the text of a status that
changed replaces the first-pass text, which is in the git history of this file.

| ID | Severity | Area | Finding (generic) | Status |
|---|---|---|---|---|
| S6L-1 | Medium | Clone tools, free-number read (T-267) | A caller of the clone tools can learn that a number is in use even when a guest outside the token's scope holds it; no clone is made. One bit per number. | Accepted 2026-12-16 by the repository owner (decision: close the main set-up, document the rest). The set-up an argument check closes is closed in code and re-verified by the Security Lead; the remainder is documented (T-CLONE-1, SR-41 item 3, tools reference) and remains reachable by design. Not accepted by this record. |
| S6L-2 | Medium | Docs: tools reference, change notes, SR-23 | Stated length of a cut label was false for one input class. | Closed: fix merged, re-verified by the Security Lead. See AC-06 for a residual wording point. |
| S6L-3 | Low | Output caps, VM config (`boot`, `cpu`) | Signed rise of two caps was never ruled or applied; valid values are shown cut. | Closed: cap 256 applied, golden read and signed by Security, documents match (section 6, item 2). |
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
| QT-S6-01 | Medium | T-267 tests (free-number pre-check) | Fail-open mutants of the pre-check passed every test. | Closed: tests merged after a second reader; fail-open mutants killed on the tip (re-run by me); gate rc=0. |
| QT-S6-02 | Low | T-267 tests (traceability of refusals) | A refusal raised without the call's id passed every test. | Closed: tests merged on the tip. |
| QT-S6-03 | Medium | T-256.2b tests (tag class filter) | Tag class widened by one character passed every test. | Closed: tests merged after a second reader; widened-class mutants killed on the tip (re-run by me); gate rc=0. |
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
| QS6-LIVE-2 | Low | Output caps, `boot` and `cpu` | Caps ship at 128 though the window measured longer valid values. | Closed: same item as S6L-3. |
| QS6-LIVE-3 | Low | Test fixtures and fake | Fixtures do not hold the full live answer; no test replays the recorded bodies. | Open, ticket. Developer, Sprint 7. |
| QS6-LIVE-4 | Low | T-267 tests, 9.3 wording | The 9.3 taken wording is in no leak word list. | Open, ticket. Developer with Test, Sprint 7. |
| QS6-LIVE-5 | Info | Lab evidence vs diary | Small gaps between the window's diary and the kept evidence. | Accepted 2026-12-16, owner Live Lead; noted here. |
| QS6-LIVE-6 | Info | Cloud teardown and sweep reporting | Teardown confirmed clean; sweep reports under-count old leftovers that are not the lab's. | Accepted 2026-12-16, owner Live Lead. Nothing is running. |
| QS6-LIVE-7 | Info | Unmeasured lab fields | No unmeasured field affects a refusal; no second window is justified. | Accepted 2026-12-16, owner QSec Manager, with the lab request of this review (none). |
| QS6-LIVE-8 | Info | Code comments and docstrings | A registry comment and a docstring no longer match the evidence. | Open, ticket. Developer, Sprint 7. |
| HD-01 | Medium | docs/security/TRACEABILITY.md | A traceability row named a test that no longer exists. | Closed: fix merged, re-verified by the Docs Lead. |
| HD-02 | Medium | scripts/check_traceability.py | The traceability gate skipped every bullet that carries a story tag. | Closed: gate now reads tagged bullets; 8 references of the document remain outside it, none in a Code or Tests bullet. |
| HD-03 | Medium | docs/TOOLS.md, SR-23, CHANGELOG | Cut-label length claim false for one input class. | Closed: same as S6L-2. |
| HD-04 | Medium | SR-23, docs/TOOLS.md | Identifier cases said to leave the row out and count it do not all do so. | Closed: the sentence lists four cases, as built; a test pins them. AC-07 stays a ticket. |
| HD-05 | Medium | CHANGELOG, TRACEABILITY, T-267 | Docs claimed the merged rule was checked live; it was not. | Closed for the claim: tools reference, change notes and traceability agree that the final rule was not run live. One Known-limits line for what was never measured is still owed (section 6). |
| HD-06 | Low | output caps (`boot`, `cpu`) | Signed cap decision not applied; valid values shown cut. | Closed: same item as S6L-3. |
| HD-07 | Low | output shaping (tags) | One input class shows a shortened tag without its own cut marker. | Open, ticket. Same item as S6L-4. |
| HD-08 | Low | docs/TOOLS.md, CHANGELOG | Caps text wrong or incomplete; ten list rows did not name `dropped`. | Closed: merged on the tip. |
| HD-09 | Low | docs/TEST_REPORT.md | Sprint 6 lab window not recorded in the test report. | Closed: section present on the tip. |
| HD-10 | Low | docs/RELEASING.md | The 'before the tag' rule had no items under it. | Closed: items present. |
| HD-11 | Low | docs/PRODUCT_BACKLOG.md | Backlog statuses untrue and rows missing. | Closed: merged; rows T-273 to T-280 cover every ticket item of this table. Two corrections owed (section 6, item 3). |
| HD-12 | Medium | docs/security/THREAT_MODEL.md, SR-35 | Security docs did not state what the clone tools reveal about hidden guests. | Closed: T-CLONE-1 states what the clone tools reveal about hidden guests and what bounds it; SR-41 item 3 records the owner's decision. |
| HD-13 | Low | docs/VERSIONING.md | No versioning rule for lowering an output cap or filtering shown values. | Closed: the owner ruled the next release a minor one; `docs/VERSIONING.md` states the rule. The number and date are open (section 6, item 1). |
| HD-14 | Low | docs/TOOLS.md (tags) | Tag read shows fewer tags than the write accepts, and the write replaces all. | Closed: stated in the tools reference. |
| HD-15 | Low | tests (clone pre-check) | A hidden-guest test can fail the gate by chance. | Closed: same as S6L-8. |
| HD-16 | Low | docs/RELEASING.md (Verify a release) | Documented verify command not re-run. | Open, ticket. Release owner runs it after the first publish; needs a newer `gh` than this machine has. |
| HD-17 | Low | docs/security/ATTACK_SURFACE.md | One count in the attack-surface map is an undercount. | Closed: the map names every model-chosen text value sent to Proxmox; a test reads the registry against the map. T-279 still lists it (section 6, item 3). |
| HD-18 | Info | src (registry comment, clone answer type) | Stale comment; answer-type handling misleads if a version sends an integer. | Open, ticket. Same as S6L-7 and QS6-LIVE-8. |
| HD-19 | Info | review coverage | Provenance line and live behaviour not re-verified in the docs review. | Accepted 2026-12-16, owner QSec Manager; listed under 'not reviewed'. |
| AC-01 | Medium | tests / clone pre-check (T-267) | The pre-check is tested in one set-up only. | Closed: the pre-check is tested in the set-ups of the finding, with fail-open mutants killed; gate rc=0. |
| AC-02 | Low | tests / backup re-check (T-258.1) | The renewed guest check before a backup is untested in the most common set-up and with wait. | Open, ticket. Test, Sprint 7. |
| AC-03 | Low | docs / release verification (T-255) | The documented download check pins less than the text around it claims. | Open, ticket. Docs and release owner; checked at the first publish. |
| AC-04 | Low | configuration / settings from the environment | Two bounds the S6L-1 ruling relies on can be set from the environment. | Open, ticket. The environment-settable bounds are stated (tools reference, T-CLONE-1) under the owner's decision to document the rest; closing them in code is a Sprint 7 item (Developer). Confirmation by Security Lead and Senior Manager is owed (section 6, item 4). |
| AC-05 | Info | clone pre-check / decision support for S6L-1 | What remains after the proposed fix for S6L-1 is the general case. | Closed: part of the S6L-1 decision; the remainder is stated in T-CLONE-1. |
| AC-06 | Low | docs / label cut wording | The corrected cut-length sentence is still not exact. | Open, ticket. Docs, Sprint 7. The tip's wording differs from the version reviewed and was not re-checked. |
| AC-07 | Info | tools / task list | One more list handler validates a field of every row before the scope decision. | Open, ticket. Developer; decide together with HD-04. |

### Raised after the review (final pass)

By the Security Lead's close-out verification and read again by me. Not in the 59 of section 5.

| ID | Severity | Area | Finding (generic) | Status |
|---|---|---|---|---|
| SCV-1 | Low | Docs: requirement text | A cross-reference points to a requirement that has no such item (SR-41 item 2 cites "SR-35, item 7"; the item is SR-41 item 7). The same wrong pointer in the S6L-1 lines is corrected on the tip. | Open, before the tag. Docs; one line (section 6, item 2). |
| SCV-2 | Low | Docs: tools reference, clone check 6 | The paragraph says a call needs "a confirmed question"; with `confirm_destructive = client` no person is asked. The owner's acceptance rests on that bound. | Open, before the tag. Docs; one sentence (section 6, item 2). |
| SCV-3 | Low | Tools: model-facing description of the clone tools | The description does not say that a pool argument is refused without a pool list. The text is in a surface golden. | Open, ticket. Developer with Security (regenerates the golden), Sprint 7; Product Owner adds the row. |

### Addition, 2026-12-16 (Sprint 7, Security Engineer)

Added after the record was closed. The rows above are not changed; this note says what became of
two of them.

- **AC-04: settled.** The repository owner decided on 2026-12-16 (decision D8): the three settings
  that can still come from the environment while the clone switch is on (`allowed_vmids`,
  `allowed_pools`, `confirm_destructive`) stay accepted there, the server warns about each one at
  start-up, and refusing them waits for a major release. The Sprint 7 rulings record that this
  answer settles the confirmation of section 6, item 4 directly (the Security Lead was not started
  this sprint, by the owner's direction). T-282.1 carries the warning: `s7-config` at `e7eb7bc`,
  read and signed by the Security Engineer. One start-up line per setting that came from the
  environment, naming the setting and the variable and never the value. `doctor` prints the same
  lines. The same branch adds the rule to SR-37 and a line to `docs/security/TRACEABILITY.md`. The refusal
  (T-282.2) is not scheduled. AC-04 needs no further confirmation before a tag.
- **AC-03: still open, narrowed.** The release check this row waited for has been run:
  `docs/TEST_REPORT.md`, "Release provenance check (T-255, 2026-12-15)", records the hashes and
  `gh attestation verify` passing for all six published files of 1.0.0, 1.1.0 and 1.2.0. What is
  left is the finding itself: the documented verify command pins the repository only, less than the
  text around it claims. T-280 (Sprint 7) changes the command. HD-16 is not changed by this note;
  it closes with T-280.
- **2026-12-16, AC-03 and HD-16: closed by T-280** (Security Engineer, Sprint 7). The documented
  verify command now pins the workflow and the tag. It was run as written on the published 1.3.0
  files, and a wrong tag was refused (`docs/TEST_REPORT.md`, "Release verification run on 1.3.0").
  The limits of that run are in `sprint-07-gate.md`, section 6.

## 8. Private detail

Local to Security, not in the repository: the Security Lead's review and attack-surface detail, the
Test Lead's mutation records and re-verification notes, the Live Lead's lab review and
re-verification note, the Docs Lead's review and re-verification notes, the critic's review, the
Security Lead's close-out verification (probes, result files and mutant lists). They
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

Final pass, in addition:

- The merge to `main` and the gate on it. My gate runs are on the tip of `sprint-6`; the tagged
  commit will be another commit.
- Real-node behaviour of any kind. In particular the order of Proxmox's own refusals when a clone
  names a number in use, and the free-number read behind a real intermediary, are unmeasured
  (the repository owner declined a lab window on 2026-12-16; a Known-limits line is owed).
- Whether Proxmox refuses any `name` the clone tools accept (the Security Lead compared the two
  rules by reading, not on a node).
- Timing and request count as a side channel, for the free-number read.
- The Security Lead's 1440-cell matrix and 16 mutants of the argument check were read from the
  Security Lead's report; I re-ran one mutant of the check, three of the free-number read and
  three of the tag class, against named test files, not the whole suite.
- The cap golden: I compared hashes and read the four changed lines; I did not regenerate it
  (the Security Lead did, with the same bytes).
- Documents outside the lines the close-out changed, and every sentence of the change notes that
  the close-out did not touch.
- The settings given through the environment (AC-04): stated, not re-tested.
- Test-double results do not say how Proxmox itself orders its checks. A reproduction on the
  double and a mutant killed on the double are the strongest claims this record makes.

## 10. Process notes

- Two Medium findings (QT-S6-01 and QT-S6-03) were reported as fixed on the review branch and
  were not closed when re-run on the tip. A fix is closed when the original reproduction fails
  to reproduce on the merged code, not when its commit message says so.
- A fix written by the lead who raised the finding wants a second reader other than its author.
- Final pass: a status in section 7 changes only after I have seen the evidence run or read the
  text on the tip. Where a developer's report gave a result I did not re-run (the 1440-cell
  matrix, the mutant lists, the golden regeneration), the row says so in section 9.
- A pinned list of open items in a document (`tests/unit/test_docs_releasing_open_items.py`)
  makes a checklist change a test change. That is by design; it is also why this record's commit
  is not tests-free, and it was gated on its own.
- The gate flake (S6L-8) is the second time a chance assertion has failed a full run in this
  project. The fuzz-hardening rule of T-266 applies to every test that searches random text.
