# Sprint 2 review (M6.1, "Operator setup")

Date: 2026-12-14 | SM: scrum | Branch: `m6.1` at `0f71a5e` | Not merged to `main` (needs the user, D-29).

**Goal met: yes, with one exception.** An operator can check (`doctor`), create (`init`,
`token import`, the lab `export` and bundle) and hand over (`print-client-config`) a
configuration without a secret in a terminal, argument or environment variable. The exception to
"without hand-editing": `token import --base-url` writes no `ca_bundle`, so with a private CA the
operator adds that line by hand (`CONFIGURATION.md`; seen live, T-221). `init` and the bundle do
not need it. Backlog T-228.

| Story | Committed | Done | Evidence (merge, gate, QA) |
|-------|-----------|------|----------------------------|
| T-192 CLI skeleton and gates | 3 | delivered | a7a30b5, `reviews/T-192.md` |
| T-193 `doctor` offline | 5 | delivered | 325d8b1, `reviews/T-193.md` |
| T-194 `doctor --online` | 5 | delivered | 846341c, `reviews/T-194.md` |
| T-195 `print-client-config` | 3 | delivered | 960ec93, `reviews/T-195.md` |
| T-196 intake and writer | 5 | delivered | 8c2130e, `reviews/T-196.md` |
| T-197 `token import` | 5 | delivered | 0ec2fa9, `reviews/T-197.md` (changes required once, T197-1 Medium) |
| T-198 `init` | 5 | delivered | d77dcdf, `reviews/T-198.md` |
| T-199 lab export and bundle | 5 | delivered | 61d72d7, `reviews/T-199.md`; fixes 2eddd3f (T-223) |
| T-200 docs | 2 | delivered | de164c9, `reviews/T-200.md` (6 findings fixed, f6500bb) |
| T-201 QA sweep and parity | 5 | delivered | 6d14136, `qa/TEST_AUDIT.md` (T-201) |
| T-202 Security review and gate | 3 | delivered | 0f71a5e, `reviews/T-202.md` |

Committed pts: 46 | Completed pts: **46**. The runtime budget, on which this was provisional, is met since T-229.
Security gate result: **PASS**, 2026-12-14, `docs/security/reviews/T-202.md`; no High, Medium or
Low finding open. No story descoped; the descope order (T-199, then T-198) was not used.

## Definition of Done

| Item | State |
|------|-------|
| `make check` green | Yes. T-202: 11,697 passed, 59 skipped, 1 xfailed. SM rerun on `0f71a5e`: the same counts, exit 0 |
| Mutation proofs for new security tests | Yes, by the story reviews and the T-202 sample |
| QA sign-off with the QA Lead's duplicate audit | **Passed** (second sign-off, 2026-12-14, after T-229); the first was not passed, on the runtime budget only. One Low finding open (T229-1). `qa/TEST_AUDIT.md` |
| Security gate | PASS |
| Docs verified against the code | Yes (T-200 ran the commands; Security checked the claims) |
| No secrets in logs, traces or reports | Yes within the accepted gap of T-227 (SR-46, T-CLI-2) |
| Goldens | Unchanged against `main` (T-202) |
| **Test runtime budget (180 s at 4 workers)** | **Yes, since T-229 (8c19348).** Before: 184 to 190 s, 232 s beside another run. After, on `4cd53c3`, nothing else running: 164.9 s wall at 4 workers (developer 162 to 163 s, manager 162.7 s), 117.0 s with default workers (budget 150 s). Same coverage, no test gone. Beside a second full suite: 207 s |

**QA sign-off, M6.1: PASSED** (acting QA Lead, second sign-off, 2026-12-14, `4cd53c3`). The
first, at `7644e1a`, was not passed: the runtime budget was exceeded (185.8, 189.8, 184.9 s).
T-229 brought it to 164.9 s with the same coverage. One new Low finding is open: T229-1, a
race in `pve-lab.sh teardown` that can leave a lab role and make a full check fail now and then;
the fix is one line, the PO decides when.

RA-17 is closed: the branch was made faster (T-229) instead of the budget being changed. The
180 s row is written for "other agents active"; it is met with no other suite running, not
beside one. The PO may want the agreement to say which.

## What the increment showed

- First PVE 8 runs (T-221): full live suite 50 passed, 1 xfailed. PVE 9: 49 passed, 1 failed
  (a test fault left by the tester's own aborted task, fixed and rerun), 1 xfailed.
- First live guest outside a pool allowlist, and tasks aborted while running, on both versions.
  This closes two "not shown live" items of Sprint 1.
- Found live: T221-1 (Medium; a rotation command printed by the product does not exist on PVE 8,
  fixed by T-223), T221-2 (Low; misleading D-21 hint, fixed by T-226), T221-3 (Info, fixed).
- Found by the sweep: T201-1 (Low; `doctor` printed a secret also typed into the token name,
  fixed by T-227). Two test-code faults: an order-dependent failure and a run that hung.
- No change to the MCP surface, the goldens or the runtime dependencies; `shellcheck-py` added
  to the development group (T-224).

## Not done and why

- **Not shown live:** the client programs `print-client-config` targets; a cluster; T-226 and
  T-227 against a node.
- **Open Info items** (`reviews/T-202.md` section 4): T201-2, T201-3, T193-5, T194-1, T194-2.
  Backlog T-230 to T-232.
- **Open Low:** T229-1 (`pve-lab.sh` teardown race; see `qa/TEST_AUDIT.md`).
- **Test debt:** `select()` remains in two test files and file descriptors still accumulate per
  worker (`qa/TEST_AUDIT.md`). Backlog T-233.
- **Left on disk:** a docs scratch folder whose removal a safety check refused (RA-21).

## Unplanned and unpointed work

T-221 (live run), T-223 (review fixes and T221-1), T-224 (shellcheck findings and pin), T-225
(flaky fuzz test), T-226 (D-21 hint), T-227 (T201-1), and the carried T164-1 and rest of T162-6
(both done in T-201).

## Estimates

Inferred by the SM from follow-up commits, not from agent-reported effort: **T-197** (5) needed a
changes-required round; **T-199** (5) led to T-223 and T-224; **T-201** (5) also had to repair the
test harness; **T-202** (3 for eight stories) was light, as planning warned.

Ratings: decided by the manager on 2026-12-14, accepted as proposed; see `../../../team/PERFORMANCE.md` (5dd784c).
Stakeholder feedback (reported by the manager): CI failure alerts for `m6.1`; a reminder that
hands-on work is to be delegated.
Backlog changes: T-228 to T-233 added (`BACKLOG_V1X.md`). Sprint 3 stays M7, not opened: its
non-goal decisions are still the PO's (D-23).
