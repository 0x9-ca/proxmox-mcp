# Impediments

| ID | Date | Raised by | Description | Owner | Status |
|----|------|-----------|-------------|-------|--------|
| IMP-001 | 2026-12-12 | sec-m6 | V-1: does `/cluster/resources` carry the `pool` field for a token whose ACL is pool-scoped? Lab-only. A "no" reshapes T-154 (PO decides) | qa-live, at T-162 | answered 2026-12-13: **no**. Rows have no `pool` without `Pool.Audit` on the pool, so `allowed_pools` refuses every guest (TEST_REPORT T162-1, High). PO decides on T-154 |
| IMP-002 | 2026-12-12 | sec-m6 | V-3: can a token without `Sys.Modify` stop its own task? Lab-only. A "no" reshapes T-156 (PO decides) | qa-live, at T-162 | resolved 2026-12-13: **yes**. Own task stopped without `Sys.Modify` (200), another token's refused (403). No T-156 change needed for this (TEST_REPORT section 3) |
