# Team performance log (manager-owned)

Each agent is reviewed after every delivery.

## Rating scale (revised 2026-12-12, D-22)

- **Meets** is the baseline: the work is correct, honest, in scope and
  reviewed clean after normal findings. Most deliveries are Meets.
- **Exceeds** is rare. At most about 15 % of the ratings in a sprint (and of the
  team over a quarter) may be Exceeds. It needs something the sprint's goal
  depended on: a real defect nobody else would have found, a security gap
  closed with proof, a design that removed work for others. Finishing on time,
  being honest or being clean are Meets.
- **Below** needs improvement: a written note with the fix expected. Two Below
  in a row means replacement.
- **Removed**: the agent leaves the team.
- Rewards: harder or lead work, a higher effort level, first pick. The manager
  rates each sprint's deliveries together so the 15 % cap is applied against the
  whole sprint, not one task at a time.

### Recalibration of M2 to M5 ratings (the old scale was too generous)

Old A/B/C ratings below were given when almost every clean delivery was an A.
Read them on the new scale as: **old A = Meets, old B = Meets (with the note
shown), old C = Below.** Only these deliveries are re-rated **Exceeds** on the
new scale (about 15 % of the 70 or so M3 to M5 deliveries): dev-power (T-081,
T-082, T-098), sec-m3 (pre-review), qa-m4b (unconfirmable snapshot targets),
qa-live (live run, five defects), dev-confirm (T-100, T-116) and sec-m4 (replay
and forged-answer paths before code existed), plus sec-m5 (T-130, eight
traceability gaps). New ratings use the new labels.

## Carried from M2
- Dev and Security agents: caught and fixed real defects (SR-20, T65-1). Rating A/B.
- QA workers: several vacuous tests found by the QA Lead. Every new test now needs
  a mutation proof (break the code, watch the test fail, restore).
- qa-w9 (Haiku): used tools outside its scope and wrote outside the repo. Stopped.
  Workers are now limited to shell and file tools.

## M3
| Date | Agent | Model / effort | Task | Rating | Notes and action |
|------|-------|----------------|------|--------|------------------|
| 2026-12-11 | pm-m3 | Haiku / medium | T-096 backlog | C | Backlog accurate and honest about unverified rows. Reprimand: tried a remote-session send_message despite "shell and file tools only" (denied by the permission classifier, nothing sent). Next PM work goes to Sonnet. |
| 2026-12-11 | dev-guards | Sonnet / medium | T-084 guards | A | Small, clear design; found that hooks could not release and fixed it minimally; 9/9 mutation proofs; stated limits honestly. Reward: gets a power-tool task. |
| 2026-12-11 | writer-m3 | Sonnet / low | T-092 AUDIT_LOG.md | A | Verified against code; reported 5 SR-31/code mismatches instead of papering over them. |
| 2026-12-11 | qa-m3a | Sonnet / medium | T-094, WP-INF-1/2 | A | QA Lead accepted without changes; mutation notes belong in commit bodies next time. Also flagged the shared-scratchpad hazard: agents now use a per-agent subdirectory. |
| 2026-12-11 | qa-lead | Sonnet / medium | review of T-094 | A | Independent mutations, removed two duplicates. |
| 2026-12-11 | dev-hygiene | Sonnet / medium | T-095 follow-ups | A | Security approved first time; one commit per finding; golden diff reported exactly. |
| 2026-12-11 | dev-tracker | Sonnet / high | T-080 tracker | A | Applied the late T65-3 ruling cleanly, flagged its own side effects (audit UPID on cancel, slot holding). Security approved. |
| 2026-12-11 | sec-m3 | Sonnet / high | M3 pre-review, 3 branch reviews | A | Reproduced every gap; found two High mutation-path gaps before any tool existed. Reward: keeps the M3 gate. |
| 2026-12-11 | dev-guards | Sonnet / medium | T-097 mutation prerequisites | A | Closed five security gaps in one pass, 18 mutation proofs, approved first time. |
| 2026-12-11 | qa-m3b | Sonnet / medium | T-085, T-089, T65-8 | A | Accurate mutation notes in every commit; spotted the read-stall under four slow POSTs. |
| 2026-12-11 | dev-snapshot | Sonnet / medium | T-083 create snapshot | B | Delivered and reported honestly; probed a colleague's worktree (refused, not retried). Stay in your own worktree. |
| 2026-12-11 | dev-power | Sonnet / medium | T-081, T-082, T-098 | A | Approved with one Low finding (F-1). Found and reported the ignored-unknown-argument hole, then closed it. Team MVP for M3. |
| 2026-12-11 | writer-m3 | Sonnet / low | T-091 lifecycle docs | A | Surfaced the held-lock hard-stop behaviour for Security. |
| 2026-12-11 | qa-m3c | Sonnet / medium | T-086..T-088 | B | QA Lead: strong coverage, but repeated dev unknown-argument tests and asserted only is_error. Assert the exact error category next time. |
| 2026-12-11 | qa-lead | Sonnet / medium | M3 audit | A | 9 duplicates removed, 12 mutations spot-checked. |
| 2026-12-11 | sec-gate | Sonnet / high | lifecycle review | A | 20 own mutations, found the fail-open path in the argument check (F-1). |
| 2026-12-11 | dev-closer | Sonnet / low | T-099 | A | Three findings closed in one pass, approved. |
| 2026-12-11 | sec-gate | Sonnet / high | M3 gate | A | Gate PASS with 15 further mutations; survived a usage-limit interruption. |
| 2026-12-11 | writer-m4 | Sonnet / low | T-115 SECURITY.md | A | Concise; flagged the repository setting the report link depends on. |
| 2026-12-11 | pm-m4 | Sonnet / low | T-120 M4 backlog | A | Stayed within tools; verified against git rather than the brief. |
| 2026-12-11 | sec-m4 | Sonnet / high | M4 pre-review | A | Verified the two protocol flows by running them; found replay and forged-answer paths before code existed. |
| 2026-12-11 | dev-confirm | Sonnet / high | T-100, T-116 | A | Found the second protocol flow before the ruling; approved after 49 security mutations, one Low finding. Reward: noted as first pick for M5 lead work. |
| 2026-12-11 | dev-f1 | Sonnet / low | T-121 | A | Narrow fix, verification left to the gate. |
| 2026-12-11 | dev-destroy | Sonnet / high | T-101..T-103 | A | 46 of 47 security mutations killed; raised the RAM-snapshot restart risk, confirmed by Security. |
| 2026-12-11 | dev-config | Sonnet / medium | T-104, T-105 | A | Approved; shared parameter types, clean merge notes. |
| 2026-12-11 | qa-m4b | Sonnet / medium | T-107, T-108 | A | Found a real bug (unconfirmable snapshot targets) that developer and Security both missed. Commended. |
| 2026-12-11 | sec-m4-tools | Sonnet / high | destructive tools review | A | Checked the RAM-snapshot claim against Proxmox source; owned the 128-cap error. |
| 2026-12-11 | dev-f1 | Sonnet / low | T-122, T-123 | A | Third quick, clean delivery in a row. Reward: raised to the default fixer for gate findings. |
| 2026-12-11 | qa-m4a | Sonnet / medium | T-106, T-117 | B | QA Lead: good proofs, but a stand-in tool and duplicates; branch lagged a cap change. |
| 2026-12-11 | qa-m4c | Sonnet / medium | T-109, T-110 | A | Systematic bounds tests, almost no overlap. |
| 2026-12-11 | qa-m4d | Sonnet / medium | T-111, T-112 | A | Whole-surface sweeps made weaker per-tool tests redundant. |
| 2026-12-11 | qa-lead-m4 | Sonnet / medium | M4 audit | A | Removed 70 duplicate or stale cases, each traced to a covering test. |
| 2026-12-11 | sec-m4-gate | Sonnet / high | M4 gate | A | PASS; checked the audit deletions by mutation; resumed cleanly after a usage limit. |
| 2026-12-11 | dev-lab | Sonnet / high | T-140 lab script | B | Strong tests and honest unverified list; but shipped a token leak under xtrace and a destroy with --purge that Security caught. Safety-critical scripts: review your own shell tracing and destructive flags before reporting. |
| 2026-12-11 | sec-lab | Sonnet / high | T-140 review | A | Reproduced the secret leak, fixed six defects with tests. |
| 2026-12-11 | dev-lab | Sonnet / high | T-141 template arch | B | Real-world failure fixed with a post-create check and 7 mutation proofs. Second review in a row where Security found a residual defect (empty pct config accepted). |
| 2026-12-11 | sec-lab | Sonnet / high | T-141 review | A | Tested the exact half-built lab state from the owner's failed run. |
| 2026-12-11 | dev-m5b | Sonnet / medium | T-136 packaging | A | Refused to guess action SHAs and left a failing lint instead; Manager resolved them. Raised licence, environment and PyPI decisions. |
| 2026-12-11 | qa-m5a | Sonnet / medium | T-131 coverage | A | Found the real weakness (combined figure hid branch gaps), added no padding tests. |
| 2026-12-11 | qa-m5b | Sonnet / medium | T-132 fuzzing | A | 46 properties, a 7-minute 20000-example run, honest about four surviving equivalent mutants and its own over-strict assertions. |
| 2026-12-11 | sec-m5 | Sonnet / high | T-130 traceability | A | About 105 own mutations, 8 real gaps found and rated honestly; nothing above Low. |
| 2026-12-11 | dev-m5a | Sonnet / high | T-134 leakage | A | Four deliberate leaks all caught by the sweep; reported the stderr correlation-id mismatch instead of hiding it. |
| 2026-12-11 | dev-f1 | Sonnet / low | T-143 live defects | A | Reproduced against the real node (read-only), kept F-2 honest as unresolved instead of guessing. Security sign-off of the golden and the 403 fallback is part of T-139. |
| 2026-12-11 | writer-m5 | Sonnet / low | T-138, T-137 docs | B | First pass skipped the verification I asked for; the second pass did it properly and fixed an exit-code error. Verify before reporting. |
| 2026-12-11 | qa-live | Sonnet / high | T-063, T-135 live run | A | Ran the real lab safely (lab VMIDs only, secrets by path), found five real defects, reported one deleted-guest incident immediately. Reward: owns live verification for the release. |
| 2026-12-11 | qa-lead-m5 | Sonnet / medium | M5 audit | A | Found two real fuzz holes and cut test runtime by about a quarter without deleting coverage. |
| 2026-12-11 | sec-release | Sonnet / high | T-139 release sign-off | A | PASS; verified every pinned SHA, inspected the built artifacts, added a test for the one gap found. |

## Sprint 1 (M6), rated together 2026-12-13

17 agents rated, 2 Exceeds (12 %), no Below. One rating per agent for the whole sprint.

| Agent | Tasks | Rating | Notes and action |
|-------|-------|--------|------------------|
| qa-live-m6 | T-162 live check | Exceeds | Found that pool allowlists refused every guest on a real node. No test or review could see it, and the sprint goal depended on it. |
| qa-lead-m6 | T-204, M6 audit | Exceeds | Cut `make check` from 283 s to about 105 s with coverage unchanged, and set a budget. Removes waiting for every later agent. |
| sec-m6 | T-152, goldens, rulings, sign-off, T-164 | Meets | Flagged the `pool` field as unverified before code existed; thorough gate. |
| sec-rev | story reviews | Meets | Reviews with reproductions; found the suspend/resume denylist anchor gap. |
| pm-m6 | backlog | Meets | |
| sm-scrum | ceremonies, records | Meets | Caught the missing QA Lead audit. |
| dev-m6a | T-153 | Meets | Follow-up needed on the denylist anchor. |
| dev-pools | T-154, T-159 | Meets | Note: fix rounds needed; keep list and get behaviour consistent. |
| dev-pause | T-155, T-156, T-205 | Meets | |
| dev-metrics | T-157, T-158 | Meets | |
| dev-pools2 | T-206 | Meets | Reported four judgement calls for Security instead of deciding them. |
| dev-m6b | T-207 | Meets | Followed the ruling over a wrong brief from the manager and said so. |
| qa-m6a | T-160 | Meets | |
| qa-m6b | T-161 | Meets | |
| qa | T-210 live rerun | Meets | Honest about what the run could not show. |
| writer-m6 | T-163 | Meets | |
| writer | T-208 | Meets | Fixed two old statements the live run had contradicted. |

Manager note: one developer was launched with an unfilled placeholder instead of the team
rules, and one brief misstated a ruling. Check each brief before launching.

## Sprint 2 (M6.1), decided by the manager 2026-12-14

Drafted by the SM and accepted by the manager as proposed. 18 rated, the manager included: 2
Exceeds (11 %), no Below.

| Agent | Tasks | Rating | Evidence |
|-------|-------|----------|----------|
| Security (sec-s2) | T-192 to T-200 reviews, T-202 | Exceeds | Stopped T197-1 (Medium: `--replace --base-url` dropped a config's allowlists) before merge; found the sdist build fallback in T-224; gate with its own mutants. One own miss, found and closed by itself (T192-8) |
| qa-live-s2 | T-221 | Exceeds | First PVE 8 runs; found T221-1 (Medium, a printed command that does not exist); first live guest outside a pool allowlist. Its red results caused by its own leftovers were identified as such |
| qa-sweep | T-201 | Meets | Close to Exceeds: T201-1 secret leak, the hang and the order flake traced to causes, carried T164-1 and T162-6 done. Runtime ended over budget (reported, not hidden) |
| dev-cli | T-192 | Meets | Approved first time, two Low fixed in T-193; fixed E-1 |
| dev-doctor | T-193 | Meets | 479-case parity test; three Low in review |
| dev-online | T-194 | Meets | Approved with Info only |
| dev-client | T-195 | Meets | Checked the OpenCode shape against the program; no High, Medium or Low |
| dev-writer-lib | T-196 | Meets | Two Low (leftover secret temp file, `chmod` advice) |
| dev-import | T-197 | Meets | One Medium needed a changes-required round; fixed with the two Low |
| dev-init | T-198 | Meets | One Low, one Info; stated the limit of the typed confirmation |
| dev-lab-export | T-199 | Meets | Note: four shellcheck findings reached CI (no local tool). Claimed mutants killed before reading the output, then corrected it unprompted |
| dev-fixes | T-223 | Meets | All four closed and passed live |
| dev-ci | T-224 to T-227 | Meets | Fast CI recovery and clear limits stated; T-224 needed one Security change |
| docs-m61 | T-200 | Meets | Ran the commands and found the CA-mode trap; three Low and three Info from review |
| lab-ops | two lab nodes | Meets | Both labs built and handed over; own `pipefail` stumble, self-reported |
| SM, planning (T-212) | refinement, planning | Meets | Flagged over-commitment and light Security points; both proved fair. Refinement written without the other roles (disclosed) |
| SM, close (scrum-s2) | review, retro | Meets | |
| Manager | merges, rulings, coordination | Meets | Misses recorded: merged a test fix without `make check` (CI red, RA-14); needed the user's reminder to delegate hands-on work (RA-18) |

