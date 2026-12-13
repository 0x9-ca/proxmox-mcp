# Sprint 1 review

Goal met: **yes** (pool delegation, suspend/resume, task stop, five read
tools; 40 tools, 22 / 34 / 40).

| Story | Committed | Done (DoD met) | Evidence (commit, gate, QA) |
|-------|-----------|----------------|------------------------------|
| T-152 pre-review | 3 | delivered | 49e9824, `reviews/T-152-prereview.md` |
| T-153 registry, golden-first | 3 | delivered | 1c5c4df, 1c23abb, `reviews/T-153.md` |
| T-154 pools | 5 | delivered | c78bc77, `reviews/T-154.md`; fixes 5cd9c14, 1d1b20c, 7c61d22 |
| T-155 suspend/resume | 3 | delivered | b49189a, `reviews/T-155.md` |
| T-156 stop task | 5 (8 for the record) | delivered | 6a083de, `reviews/T-156.md`; fix 33551d2 |
| T-157 metrics | 3 | delivered | 40f7ce4, `reviews/T-157-T-158.md`; fix c194556 |
| T-158 pending config | 3 | delivered | 80a4c13, `reviews/T-157-T-158.md` |
| T-159 cluster resources | 3 | delivered | 6b4d690, `reviews/T-159.md` |
| T-160 QA pools and reads | 5 | delivered | e322383 |
| T-161 QA lifecycle | 3 | delivered | 0627c03 |
| T-162 live check | 2 | delivered; rerun passed | a181197, 8e2a55a, TEST_REPORT |
| T-163 docs | 3 | delivered | 219066b; live rulings cef8766 |
| T-164 security gate | 3 | delivered | 083ef41, `reviews/T-164.md` |

Committed pts: 44 | Completed pts: 44. `make check` on 3113b9f: 9725 passed, 54 skipped.
Security gate result: **PASS**, 2026-12-13, `docs/security/reviews/T-164.md`; no open P0, P1, High or
Medium.

## What the increment showed

- T-162 found one High (T162-1): with `allowed_pools` set, every guest was refused, because Proxmox
  omits `pool` without `Pool.Audit` on the pool. It failed closed; no scope was exposed.
- Security ruled (`reviews/T-162-rulings.md`), fixes F1 to F9 merged, and the F8 rerun passed: rows
  carry `pool`, start-up refuses a listed pool without the privilege, running tasks are listed,
  metrics are thinned evenly. Live suite 43 passed, 7 skipped, 1 xfailed.
- **Not shown live:** a guest outside the listed pools (simulated only); no `qmpause` task was
  aborted while running; secret redaction in pending config (fake PVE only). PVE 8 was not tested.
- **Still open:** the live suite does not restore guest descriptions (part of T162-6); T-204 (test
  runtime) finished after the review: `make check` 283 s before, 106 s after.

## Not done and why

No story was descoped; the descope order (T-159, then T-156) was not used.
The missing QA Lead duplicate audit was run before closing (dc65056): two duplicates removed, no
vacuous M6 test found.

## Estimates (PO answer 5)

Inferred by the SM from follow-up commits, not from agent-reported effort:

- **T-154 under-estimated** (5): two review fixes, a list-consistency fix and the `Pool.Audit` work.
- **T-156 under-estimated** (5, recorded 8): shared-code changes for lock, audit and node tasks.
- **T-153 under-estimated** (3): stubs, invariant exemption, a denylist follow-up.
- **T-162 under-estimated** (2): the run produced an unplanned fix wave (T-206 to T-210).
- Unplanned or unpointed work in the sprint: T-191, T-203, T-204, T-205 to T-210.

Ratings (PO, together; Exceeds <= 15 %): 2 of 17 Exceeds, no Below; see PERFORMANCE.md
Stakeholder feedback: none yet on the increment. Recorded during the sprint: D-24 (operator setup
milestone), D-26 (test runtime), D-28 (command hook removed).
Backlog changes: D-24 inserts M6.1 "Operator setup" as Sprint 2; M7 and M8 move to Sprints 3 and 4.
