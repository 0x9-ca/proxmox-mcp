# Sprint 6 Security Lead review: the whole change against the released version

Reviewer: Security Lead, Quality and Security. 2026-12-16. Reviewed: `sprint-6` at `161d532`
against `origin/main` at `dfabd93`, and the surfaces the change touches. Review notes only: no
source, test, golden or other document is changed on this branch.

Wording is generic on purpose. Detail of every open finding (inputs, outputs, code lines,
reproductions) is kept outside the repository by Security and is named by file in the hand-back
to the team.

## 1. Verdict

**No High finding. Two Medium, eight Low, Info items. Not a GO for the tag as it stands:**
one Medium needs a decision by the user (S6L-1), one Medium is a one-sentence docs fix
(S6L-2), and one Low is a signed design condition that was not applied (S6L-3). The remaining
Low items can be tickets.

The controls the sprint added do what they say on every path I could reach: nothing I tried
sent a clone after a bad free-number answer, sent a backup without the renewed check, forged a
tag past the class filter, or made `dropped` count a row an allowlist hides.

## 2. What was examined and how

| Area | Method | Result |
|---|---|---|
| Free-number read before a clone (T-267) | Code read; shipped tests; own sweep of 25 odd answers; five own mutants on the recognition function and one on its position; comparison of refusals with the released version on an export of it | Fails closed on every answer tried. Finding S6L-1 (what the refusal tells), S6L-5, S6L-6, S6L-7 |
| Label clip, tag filter (T-256.2b) | Own probes: case, full-width and accented letters, separators (newline, tab, no-break space, look-alike semicolons), zero-width characters, look-alike letters, a forged marker item, 16 and 17 items, very large inputs | No class-filter bypass. Findings S6L-2, S6L-4 |
| `dropped` (T-256.1) | Code read of each of the ten list tools; own mutant that counts before the scope decision (killed) | Counted after the scope decision everywhere I read. No finding |
| Goldens | Structural diff of each golden against the released one, line by line against the signed design table | Output models: 109 changed values, all length or item caps, exactly the table; 10 added `dropped` properties; nothing removed; `required` unchanged. Surfaces: the task ID length only. Registry: one added entry. Tier and pool fixtures unchanged |
| Task ID (T-256.3) | Code read of the argument path and the upstream path; two own mutants (both killed) | Argument path refuses over the limit before any request; upstream path parses the longer form and leaves over-limit rows out; the status `id` comes from the validated argument. No finding |
| Backup re-check (T-258.1) | Code read of every path from the last read to the request; two own mutants (both killed) | No path skips the renewed check. The window between the check and the request is inherent; the concurrent-request race on a node is the known backlog item |
| Registry and SR-19 backstop | Own probe: write methods and near names of the new path; a list of sensitive paths against the backstop patterns | New entry is one GET with one key; write methods and the trailing-slash form are refused. S6L-5 and Info I-3 |
| Sprint 5 surfaces touched (clone, backup, redaction order, error envelopes, audit) | Targeted suite (2652 tests) and the changed lines of pre-existing tests read for weakening | One weakened corpus (S6L-9). Audit record takes only the error code and status, no upstream text |
| Supply chain, CI | Diff of workflows, scripts, lock file, build metadata, make targets, security policy | Unchanged in this sprint |

Own mutation run: 14 mutants, 13 killed, 1 survived (S6L-9).

## 3. Findings

| ID | Severity | Area | Finding (generic) | Owner |
|---|---|---|---|---|
| S6L-1 | Medium | Clone tools, free-number read | The pre-check answers for guests outside the token's scope. In some set-ups a caller of the clone tools can now learn that a number is occupied without a clone being made, which the released version did not allow under the same test double. One bit per number; needs the highest tier, the clone switch, a confirmed call, the rate budget; one audit record per number. The Sprint 5 acceptance rested on a ground that no longer holds. Reproduced against the test double; one part needs a lab row | Developer (one argument check), Docs (say it plainly), user (accept the rest) |
| S6L-2 | Medium by the scale (a wrong statement in a security document), practically Low | Tools reference, change notes, SR-23 | A stated invariant about the length of a cut label does not hold for one class of input. Reproduced | Docs |
| S6L-3 | Low | Output caps | The signed design note says a cap rises when the lab shows a valid value above it. The lab showed that for two VM config fields. The rise was written in a diary, never ruled and never applied. Ruled today: see the Sprint 6 lab ruling. Needs the golden lines for those fields | Developer, Security for the golden |
| S6L-4 | Low | Tag shaping | In one cut case an item shown is not a whole item of the original list. The list is marked as cut; the item is not. Reproduced | Developer |
| S6L-5 | Low | Endpoint registry | One property of the new entry is enforced by its only caller (and pinned by a test) but not by the registry itself. Defence in depth; not reachable from a tool. Reproduced | Developer, golden |
| S6L-6 | Low | Clone tools | Recognition of a taken number depends on one more property of the answer than it needs. Where an intermediary changes it the tool still refuses, with another code, and the fixed-text promise no longer holds when the free-text opt-in is on. Reproduced against the test double; not seen live | Developer |
| S6L-7 | Low | Clone tools | A success answer that is not the number is reported as an allowlist refusal instead of an upstream-data error, with no log line. Fails closed; misleading for the operator if a later Proxmox version changes the answer type | Developer |
| S6L-8 | Low | Tests | One assertion in the hidden-guest test for the free-number read can fail by chance. Reproduced by pinning the random part, and it failed one of my two full gate runs unforced (section 5) | Test |
| S6L-9 | Low | Tests | One output field left the hostile corpus when its cap changed, so one class of regression in that field would pass the security suite. Shown with a surviving mutant | Test |
| S6L-10 | Low | Output | The same field is described as an identifier but is not bound to its known form | Developer |

Info:

- I-1 A comment on the new registry entry describes its privilege value as temporary; it is final.
- I-2 One length comparison in the task-stop path can no longer be true. Harmless.
- I-3 The SR-19 backstop patterns do not cover a number of sensitive paths that are simply not
  in the registry today. Not reachable. The repository has fixed rows for the backstop, not a
  fuzz; a generated test over method and path forms would make "not reachable" a tested claim.
- I-4 One list tool validates every row before its allowlist filter, so one malformed row
  outside the scope fails the call. Present before this sprint. Availability only.
- I-5 The requirement text says that answers do not reveal what exists outside the scope,
  without an exception for the clone tools (see S6L-1).

## 4. Not verified

- Nothing was run against a real Proxmox node in this review. The lab answers were read from
  the lab's records, not re-measured.
- The order of Proxmox's own checks for one of the two set-ups in S6L-1.
- Timing differences. Not measured.
- Clusters, HA-managed guests, a reverse proxy in front of Proxmox.
- The settings that can be given through the environment (noted in the attack-surface map)
  were not re-tested in this review.
- The operator command line, the release workflow at run time, repository settings.
- Mutants of the Security Engineer's own runs were not re-run, only my own 14.

## 5. Gate

Targeted suite before the notes: 2652 passed.

Full gate on this branch at `ce8bc12` (the commit that added this file), run twice, serialised:

1. First run: **failed** (return code 2). One test failed, 15486 passed: the assertion of S6L-8,
   by chance, not forced. The gates that run after the tests did not run.
2. Second run, nothing changed in between: **passed** (return code 0), 15487 passed, 66 skipped.

So S6L-8 is not theoretical. By my count it fails roughly one full gate run in 25. A release
gate that fails by chance teaches people to re-run a red gate, and that is a habit I do not
want on a security project. Fix it before the tag.
