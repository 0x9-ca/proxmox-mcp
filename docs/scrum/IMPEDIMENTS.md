# Impediments

| ID | Date | Raised by | Description | Owner | Status |
|----|------|-----------|-------------|-------|--------|
| IMP-001 | 2026-12-12 | sec-m6 | V-1: does `/cluster/resources` carry the `pool` field for a token whose ACL is pool-scoped? Lab-only. A "no" reshapes T-154 (PO decides) | qa-live, at T-162 | closed 2026-12-13: answered **no** (T162-1, High); `Pool.Audit` now required (T-206), verified live (F8, T-210) |
| IMP-002 | 2026-12-12 | sec-m6 | V-3: can a token without `Sys.Modify` stop its own task? Lab-only. A "no" reshapes T-156 (PO decides) | qa-live, at T-162 | resolved 2026-12-13: **yes**. Own task stopped without `Sys.Modify` (200), another token's refused (403). No T-156 change needed for this (TEST_REPORT section 3) |
| IMP-003 | 2026-12-13 | team diaries | Usage limits pause agents; one worktree was gone after a pause | PO | open (recurring, RA-13) |
| IMP-004 | 2026-12-13 | stakeholder, D-26 | Full test runs by several agents oversubscribed the machine | QA Lead (T-204) | closed 2026-12-13: T-204 cut `make check` from 283 s to about 105 s; budget in the Definition of Done |
| IMP-005 | 2026-12-13 | D-25, D-27 | A user-level hook rewrote shell commands after the permission check | PO | closed: hook removed (D-28) |
| IMP-006 | 2026-12-13 | PO | A diary push by one agent was refused by the permission classifier (stale auto-mode setting on the stakeholder machine). Surfaced to the stakeholder, not worked around | PO | closed: stakeholder removed the setting; the retry succeeded |
