# Sprint 2 retrospective

Sources: git log, CI run logs for `m6.1`, TEST_REPORT, TEST_AUDIT, security reviews and team
diaries. "Inferred" marks the SM's reading; "reported" marks the manager's account with no record
in the repository. No other agent took part in this write-up.

## Went well

- No descope: 46 points and two carried items delivered, gate passed.
- Review before merge worked: T197-1 (`--replace --base-url` silently rewrote a config and lost
  its allowlists) never reached `m6.1`.
- Lab checks before build (RA-07): V-1, V-4 and V-6 answered in wave 0; the OpenCode config shape
  was checked against the program, not memory.
- The live run on two nodes covered PVE 8 for the first time and found a real defect.
- Docs were verified by running them; that found a CA-mode step that would have lost a secret.
- QA traced both "flaky" symptoms to causes instead of rerunning.
- A refused folder removal was left alone and reported, not worked around.

## Did not go well

- **CI was red on `m6.1` from 05:06 to about 09:25 UTC** (three failed runs; the user got the
  alerts). First 619bc36: a lint error (ASYNC240) in a live-test assertion, merged without
  `make check`; fixed by 7777d09. The next two runs (7777d09, 2eddd3f) failed on four shellcheck
  findings from T-199; shellcheck was not installed locally, so the test was skipped and no local
  check could see them. Fixed by T-224 (9421fa8), then pinned as `shellcheck-py`. Merges and
  pushes continued while red. Part of the window was a work pause (inferred: no commits from
  05:55 to 09:18).
- A fuzz test failed at random (T-225): the expectation was wrong, the sanitizer was right.
- A full run hung twice in three (pty harness: `select()` refuses descriptors from 1024 up; fixed
  in the harness with `poll()`). Hung test processes from earlier worktrees were found hours
  later. A second flake came from a process-wide "server" mark leaking between tests.
- The manager did hands-on work and needed the user's reminder to delegate (reported).
- AWS Spot reclaimed both lab nodes twice (reported; TEST_REPORT records one run lost part way
  and the move to on-demand). An over-privilege test passed while the node was gone, because it
  accepted any start failure (fixed).
- Repeated 5-hour usage-limit pauses (IMP-003). Inferred from commit gaps: about 20:18 to 22:51,
  00:27 to 03:51 and 05:55 to 09:18 UTC.
- Test time is over the 180 s budget (review.md). Sprint 1 ended at 105 to 139 s.
- T-200 started only after the last code story merged. The plan put it in wave 4, so this was as
  planned, but its six findings and the CA step then landed just before the gate.
- RA-11 missed: T162-6 was to land before the next live run; it merged after all of them.
- RA-12 missed: no `daily-NN.md` was written this sprint.
- RA-07 partly missed: V-1 was answered for PVE 9 only and did not cover the `--regenerate`
  command the product printed (T221-1).

## Impediments recurring

IMP-003 usage limits; IMP-004 test runtime (reopened as the budget is exceeded). New: IMP-007 CI
red, IMP-008 lab nodes reclaimed (closed).

| Action | Owner | Due sprint | How to check |
|--------|-------|------------|--------------|
| RA-14 Run full `make check` on the merged result before every push to an integration branch, small fixes included; read the CI result before the next merge and merge nothing onto red | Manager | 3 | `gh run list --branch <branch>` shows no `failure` at the sprint review; any red is followed only by its fix |
| RA-15 Every tool CI uses also runs locally, pinned; a skip for a missing tool is a finding | dev-ci | 3 | `make check` with `pytest -rs` on the development machine lists no "not installed" skip for a tool CI has (true on `0f71a5e`) |
| RA-16 A random failure or hang gets its traceback or seed and a tracker row the same day, never a plain rerun; the suite dumps a traceback on a stuck test | QA Lead | 3 | `faulthandler_timeout` set in `pyproject.toml`; no test process older than 30 minutes at the sprint review (`ps`) |
| RA-17 Bring `make check PYTEST_WORKERS=4` back under 180 s, or record a new budget with its reason | QA Lead (measure), PO (decide) | 3 | a timed run in the next review is within the figure in WORKING_AGREEMENT.md |
| RA-18 The manager delegates code, test, script and lab work; keeps to merges, rulings and records | Manager | 3 | at the review, every commit in `git log --first-parent --no-merges <base>..<branch> -- src tests scripts` is traced to an agent's report |
| RA-19 Live runs use on-demand nodes; results are committed block by block, and a live test asserts the exact refusal | lab-ops, QA | 3 | TEST_REPORT names the node type before the first result and has one commit per block |
| RA-20 Each user-visible story ships its docs text; the docs writer starts when the first one merges and runs the commands | PO, docs writer | 3 | the first docs commit is earlier than the last code-story merge |
| RA-21 A refused command is not retried another way: leave the item, report its path; the manager disposes of it or asks the user | Manager | 3 | each leftover reported is listed with its outcome in the next review (open now: the docs scratch folder) |

## Previous actions

- RA-01: no incident recorded. Standing.
- RA-02: done this sprint (T-200 ran the commands). Standing.
- RA-03: goldens unchanged, not exercised. Standing.
- RA-04: one minor slip (a mutation backup in the shared scratch root, self-reported, nothing
  lost). RA-05: no incident; QA left other worktrees' processes alone.
- RA-06: met. One developer wrote "all mutants killed" before reading the result, caught it and
  amended before review; the proof line goes in after the output.
- RA-07: partly (above). Extend to every command the product prints, on each supported version.
- RA-08: done, but the budget is now exceeded (RA-17).
- RA-09: applied (`Pool.Audit` and guest visibility in the fake). Close.
- RA-10: met in planning (D-30) and for review findings; open Info items now have rows
  (T-228 to T-233). Close.
- RA-11: missed on order; T162-6 itself is done. Live check ran before sprint end. Keep open.
- RA-12: not met. Keep open; check: one `daily-NN.md` per batch of reports (SM).
- RA-13: mostly met; pauses cost time, no lost work recorded. Standing.
