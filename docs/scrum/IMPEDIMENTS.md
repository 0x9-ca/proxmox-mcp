# Impediments

| ID | Date | Raised by | Description | Owner | Status |
|----|------|-----------|-------------|-------|--------|
| IMP-001 | 2026-12-12 | sec-m6 | V-1: does `/cluster/resources` carry the `pool` field for a token whose ACL is pool-scoped? Lab-only. A "no" reshapes T-154 (PO decides) | qa-live, at T-162 | closed 2026-12-13: answered **no** (T162-1, High); `Pool.Audit` now required (T-206), verified live (F8, T-210) |
| IMP-002 | 2026-12-12 | sec-m6 | V-3: can a token without `Sys.Modify` stop its own task? Lab-only. A "no" reshapes T-156 (PO decides) | qa-live, at T-162 | resolved 2026-12-13: **yes**. Own task stopped without `Sys.Modify` (200), another token's refused (403). No T-156 change needed for this (TEST_REPORT section 3) |
| IMP-003 | 2026-12-13 | team diaries | Usage limits pause agents; one worktree was gone after a pause | PO | open (recurring, RA-13) |
| IMP-004 | 2026-12-13 | stakeholder, D-26 | Full test runs by several agents oversubscribed the machine | QA Lead (T-204) | reopened 2026-12-14: budget (180 s at 4 workers) exceeded, 184 to 232 s (RA-17). T-204 had cut `make check` from 283 s to about 105 s |
| IMP-005 | 2026-12-13 | D-25, D-27 | A user-level hook rewrote shell commands after the permission check | PO | closed: hook removed (D-28) |
| IMP-006 | 2026-12-13 | PO | A diary push by one agent was refused by the permission classifier (stale auto-mode setting on the stakeholder machine). Surfaced to the stakeholder, not worked around | PO | closed: stakeholder removed the setting; the retry succeeded |
| IMP-007 | 2026-12-14 | stakeholder | CI red on `m6.1` from 05:06 to about 09:25 UTC: an unchecked lint error, then shellcheck findings no local run could see | PO | closed: 7777d09, T-224; prevention RA-14, RA-15 |
| IMP-008 | 2026-12-14 | qa-live-s2, lab-ops | Preemptible lab nodes reclaimed during live runs | PO | closed: nodes are on-demand (RA-19) |
