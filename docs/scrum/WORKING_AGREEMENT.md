# Working agreement (D-22)

The Scrum Master (SM) facilitates and keeps records. The SM does not decide
technical matters and cannot waive the Definition of Done. Merges to `main`
still need user approval; no tag or publish without it.

## Roles

| Role | Who | Responsibility |
|------|-----|----------------|
| Stakeholder | the user | Sets direction, approves merges to `main`, tags and publishing |
| Product Owner (PO) | manager | Owns the product backlog and sprint goal, accepts work, resolves impediments, rates deliveries |
| Scrum Master (SM) | scrum agent | Runs ceremonies, compiles the daily scrum, tracks impediments, velocity and retro actions |
| Developers | dev agents | Implement stories with tests, report in the fixed block |
| QA Lead + QA | qa agents | Independent tests, mutation proofs, audit for duplicates, sign-off |
| Security Engineer | sec agents | Reviews and gates; owns the registry golden |
| Technical Writer | writer agents | Docs verified against code |

The SM cannot spawn agents. The PO runs them and relays their reports to the SM.

## Sprint

One sprint is one milestone increment. It ends with the security gate (PASS) and
the sprint review. Length is measured in deliveries, not days: the sprint closes
when every committed story is Done or the PO descopes it explicitly. Records live
in `sprints/sprint-NN/`; each sprint is indexed in `SPRINT_LOG.md`.

## Ceremonies

Time-box is in turns (one turn = one agent report or one SM write-up).

| Ceremony | Purpose | Inputs | Outputs | Time-box | Attends |
|----------|---------|--------|---------|----------|---------|
| Sprint planning | Agree the sprint goal and commit stories | Refined backlog, `VELOCITY.md`, open `IMPEDIMENTS.md` | Goal, committed stories with owners, `sprints/sprint-NN/planning.md` | 2 turns (PO brief, SM write-up) | PO, SM, leads of dev/QA/sec/docs |
| Daily scrum | Visibility and blocker detection | Each agent's `Done/Next/Blockers` block | `daily-NN.md` compiled by the SM; new impediments logged | 1 turn per round, one round per batch of reports | All active agents (asynchronous) |
| Backlog refinement | Make stories Ready | Candidate stories, SR refs, post-v1 backlog | Stories meeting the Definition of Ready, estimates | 2 turns per refinement | PO, SM, one dev, QA Lead, Security |
| Sprint review | Inspect the increment against the goal | Merged branches, gate result, test evidence | `review.md`: done vs committed, demo notes, PO ratings, stakeholder feedback | 2 turns | PO, SM, all leads; stakeholder gets the summary |
| Retrospective | Improve how the team works | Impediments, ratings, review notes | `retro.md`, updated `RETRO_ACTIONS.md` | 2 turns | PO, SM, one agent per role |

### Daily scrum block

Every agent ends every report with exactly:

```
Done: <what was finished since the last report>
Next: <what is planned next>
Blockers: <none, or what is blocking and who can unblock>
```

The SM compiles these into `daily-NN.md` (template in `templates/daily-scrum.md`)
and logs each blocker in `IMPEDIMENTS.md`. A report without the block is
returned to the PO as incomplete.

## Definition of Ready

A story enters a sprint only with:

- acceptance criteria that can be tested;
- security requirement refs (SR-xx) or an explicit "none";
- tier (read-only, lifecycle, destructive, or n/a);
- test notes (what QA must prove, including mutation targets);
- estimate in points: 1, 2, 3, 5 or 8 (larger stories are split).

## Definition of Done

- `make check` is green.
- Every new security test has a mutation proof (break the code, see the test
  fail, restore), noted in the commit body.
- QA sign-off, with the QA Lead's duplicate audit.
- Security gate PASS for anything touching the registry, policy, tiers or the
  output model.
- Docs updated and verified against the code.
- No secrets in logs, traces or reports.
- Goldens signed off by Security; sha256 checked after any merge or regeneration.
- The test runtime budget below holds.

### Test runtime budget (T-204, D-26)

Measured with `time make check` on the 8-core development machine:

| Run | Budget | Measured 2026-12-13 |
|-----|--------|---------------------|
| Machine idle, default workers | 150 s | 105 to 118 s (283 s before T-204) |
| `make check PYTEST_WORKERS=4`, other agents active | 180 s | 139 s |

- A branch over budget is not Done: speed it up, or the PO records a new budget here
  with the reason. Never meet the budget by dropping coverage, a security test or a
  golden.
- A new test slower than 5 s (`pytest --durations=25`) is named in the report with
  the reason. The QA Lead checks the slowest tests in the sprint audit.
- Tests that build one server per test use the `harness` fixture, or wrap the build
  in `tests/fakes/fastbuild.py::fast_build`.
- Mutation proofs run only the tests that should catch the mutant
  (`pytest <files> -n0 --no-cov -x`); full `make check` once per branch, at the end.

The SM checks that the evidence exists; only the PO accepts, and the DoD cannot
be waived.

## Limits and escalation

- **WIP limit:** at most 5 agents at once.
- **Impediments:** raised in the daily block, logged in `IMPEDIMENTS.md` by the SM
  with an owner. If unresolved after one round, the SM escalates to the PO with
  the impediment id, impact and the options seen. The PO decides; the SM records.
  Anything needing the user (merge, tag, publish, scope) goes PO to stakeholder.
- **Working rules:** each agent stays in its own worktree and uses its own
  scratch subdirectory; shell and file tools only unless told otherwise.

## Ratings

The PO rates a sprint's deliveries together, not one by one. Meets baseline is
the default. Exceeds is allowed for at most 15 % of the sprint's ratings. Below
needs a written note of the fix expected. Ratings go to `docs/team/PERFORMANCE.md`;
the SM only records the outcome in `review.md`.

## Diaries

Agents keep personal diaries in the separate `agent-diaries` repo; it is outside the project record and never contains project secrets.
