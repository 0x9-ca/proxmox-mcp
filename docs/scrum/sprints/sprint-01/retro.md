# Sprint 1 retrospective

Sources: git log, TEST_REPORT, security reviews, decision log and themes from team diaries.
"Inferred" marks the SM's reading.

## Went well

- The pre-review fixed the contract before code (4 High findings, SR-41, SR-42); developers could
  work and test against it.
- Fail-closed design: the wrong pool assumption cost availability, not scope.
- The live check found it within the sprint, and ruling, fix, sign-off and rerun all landed.
- Golden-first plus serial signatures: the merged output-model golden was rebuilt byte-identical.
- Mutation proofs and second-reviewer mutants found real test gaps.

## Did not go well

- A Proxmox fact nobody had seen live was built on, then repeated in the docs as settled.
- The fake PVE was more generous than Proxmox, so pool tests passed while the feature refused
  everything.
- The live check came last (as planning warned); it caused an unplanned fix wave.
- A QA task and a fix batch closed the same Low findings at once (duplicated effort).
- Shared stub tables and goldens invited merge collisions; some tests added the per-guest guard by
  hand instead of going through real start-up (later one test does).
- Daily scrum: only wave 1 blocks reached the SM.
- Over-commitment (inferred): 44 points were delivered, but with unplanned work on top; one data
  point is not a capacity figure.

## Impediments recurring

IMP-003 usage limits (also seen in M3 and M4), IMP-004 test runtime under parallel load,
IMP-005 command-rewriting hook (closed, D-28), IMP-006 push block.

| Action | Owner | Due sprint | Added to RETRO_ACTIONS.md |
|--------|-------|------------|---------------------------|
| RA-07 Check upstream source or run a lab spike for every Proxmox behaviour a story depends on, before build | Security, PO | 2 | yes |
| RA-08 Finish T-204 and put a test runtime budget in the DoD | QA Lead | 2 | yes |
| RA-09 Fakes withhold what Proxmox withholds (by privilege) | Developers, QA | 2 | yes |
| RA-10 One named owner per finding; every SHOULD gets a tracker row or a written decline | PO | 2 | yes |
| RA-11 Live suite restores everything it changes; lab spike or live check scheduled mid-sprint | QA | 2 | yes |
| RA-12 Every report ends with Done/Next/Blockers and reaches the SM each round | PO, all | 2 | yes |
| RA-13 Commit small and early so a usage-limit pause loses nothing | All | 2 | yes |

## Previous actions

- RA-01: no incident recorded. Standing.
- RA-02: partly. Docs were checked against code, but live behaviour was not yet verified.
- RA-03: done this sprint (byte-identical rebuild). Standing.
- RA-04, RA-05: no incident recorded; not assessable beyond that.
- RA-06: mostly. Mutation proofs were used; one lock test accepted any error until T-205.
