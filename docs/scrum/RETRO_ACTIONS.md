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
