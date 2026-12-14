# Retro actions

Carried across retrospectives until closed.

| ID | Raised | Action | Owner | Status |
|----|--------|--------|-------|--------|
| RA-01 | M4 (T-140, T-141) | Safety-critical scripts: self-review shell tracing (xtrace secret leaks) and destructive flags (e.g. `--purge`) before reporting | Developers | open (standing) |
| RA-02 | M5 (T-138, T-137) | Verify docs against the code and run the check before reporting; do not report unverified | Technical Writer, Developers | open (standing) |
| RA-03 | M5 | Parallel branches conflict on the Security-owned goldens: regenerate after merge and check sha256 | Developers, Security | open (standing) |
| RA-04 | M3 (qa-m3a) | Each agent uses its own scratch subdirectory, never the shared scratchpad root | All | open (standing) |
| RA-05 | M3 (dev-snapshot) | Stay in your own worktree; do not probe colleagues' worktrees | All | open (standing) |
| RA-06 | M2 to M3 | Every new test gets a mutation proof, noted in the commit body; QA asserts the exact error category, not only `is_error` | QA | open (standing) |
| RA-07 | Sprint 1 (T-162) | Check upstream source or run a lab spike for every Proxmox behaviour a story depends on, before it is built | Security, PO | open: partly met in Sprint 2 (T221-1); now also covers every command the product prints, on each supported version |
| RA-08 | Sprint 1 (D-26) | Finish T-204 and put a test runtime budget in the Definition of Done; mutation runs stay targeted | QA Lead | done 2026-12-13: `make check` 283 s to 105-118 s idle (139 s at 4 workers), same coverage; budget 150 s / 180 s in WORKING_AGREEMENT.md |
| RA-09 | Sprint 1 (T162-1) | Fake PVE withholds what Proxmox withholds by privilege | Developers, QA | done 2026-12-14 |
| RA-10 | Sprint 1 (T-160, T-161) | One named owner per finding; every SHOULD gets a tracker row or a written decline | PO | done 2026-12-14: open items have backlog rows T-228 to T-233 |
| RA-11 | Sprint 1 (T-162) | Live suite restores all it changes (T162-6); schedule the live check or a spike before sprint end | QA | open: T162-6 done, but it landed after the Sprint 2 live runs |
| RA-12 | Sprint 1 | Every report ends with Done/Next/Blockers and reaches the SM each round | PO, all | open: not met in Sprint 2 (no daily records); check one `daily-NN.md` per batch of reports |
| RA-13 | Sprint 1 | Commit small and early so a usage-limit pause loses no work | All | open |
| RA-14 | Sprint 2 | Run full `make check` on the merged result before every push to an integration branch, small fixes included; read the CI result before the next merge and merge nothing onto red. Check: `gh run list --branch <branch>` shows no `failure` at the sprint review; any red is followed only by its fix | Manager | open |
| RA-15 | Sprint 2 | Every tool CI uses also runs locally, pinned; a skip for a missing tool is a finding. Check: `make check` with `pytest -rs` on the development machine lists no "not installed" skip for a tool CI has (true on `0f71a5e`) | dev-ci | open |
| RA-16 | Sprint 2 | A random failure or hang gets its traceback or seed and a tracker row the same day, never a plain rerun; the suite dumps a traceback on a stuck test. Check: `faulthandler_timeout` set in `pyproject.toml`; no test process older than 30 minutes at the sprint review (`ps`) | QA Lead | open |
| RA-17 | Sprint 2 | Bring `make check PYTEST_WORKERS=4` back under 180 s, or record a new budget with its reason. Check: a timed run in the next review is within the figure in WORKING_AGREEMENT.md | QA Lead (measure), PO (decide) | done 2026-12-14: T-229 (8c19348) made it faster; on `4cd53c3` 164.9 s at 4 workers, 117.0 s with default workers, same coverage (QA sign-off, second) |
| RA-18 | Sprint 2 | The manager delegates code, test, script and lab work; keeps to merges, rulings and records. Check: at the review, every commit in `git log --first-parent --no-merges <base>..<branch> -- src tests scripts` is traced to an agent's report | Manager | open |
| RA-19 | Sprint 2 | Live runs use on-demand nodes; results are committed block by block, and a live test asserts the exact refusal. Check: TEST_REPORT names the node type before the first result and has one commit per block | lab-ops, QA | open |
| RA-20 | Sprint 2 | Each user-visible story ships its docs text; the docs writer starts when the first one merges and runs the commands. Check: the first docs commit is earlier than the last code-story merge | PO, docs writer | open |
| RA-21 | Sprint 2 | A refused command is not retried another way: leave the item, report its path; the manager disposes of it or asks the user. Check: each leftover reported is listed with its outcome in the next review (open now: the docs scratch folder) | Manager | open |
