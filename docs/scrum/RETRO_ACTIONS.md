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
| RA-07 | Sprint 1 (T-162) | Check upstream source or run a lab spike for every Proxmox behaviour a story depends on, before it is built | Security, PO | open |
| RA-08 | Sprint 1 (D-26) | Finish T-204 and put a test runtime budget in the Definition of Done; mutation runs stay targeted | QA Lead | done 2026-12-13: `make check` 283 s to 105-118 s idle (139 s at 4 workers), same coverage; budget 150 s / 180 s in WORKING_AGREEMENT.md |
| RA-09 | Sprint 1 (T162-1) | Fake PVE withholds what Proxmox withholds by privilege | Developers, QA | open |
| RA-10 | Sprint 1 (T-160, T-161) | One named owner per finding; every SHOULD gets a tracker row or a written decline | PO | open |
| RA-11 | Sprint 1 (T-162) | Live suite restores all it changes (T162-6); schedule the live check or a spike before sprint end | QA | open |
| RA-12 | Sprint 1 | Every report ends with Done/Next/Blockers and reaches the SM each round | PO, all | open |
| RA-13 | Sprint 1 | Commit small and early so a usage-limit pause loses no work | All | open |
