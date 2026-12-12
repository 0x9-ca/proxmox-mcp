# Daily scrum 01 (Sprint 1)

Date: 2026-12-12 | Round: after wave 1 (T-152)

| Agent | Done | Next | Blockers |
|-------|------|------|----------|
| sec-m6 | T-152 pre-review merged (`docs/security/reviews/T-152-prereview.md`); SR-41 (pools) and SR-42 (stop-task) assigned. 4 High findings: F-1 stop-task lock, node-level and audit gaps in shared code; F-2 pools need a per-call `/cluster/resources` snapshot, helpers must raise, not skip; F-3 golden-first needs tool declarations as stubs; F-4 DELETE-must-be-destructive invariant needs a named `task_stop` exemption. F-7: corrected totals 22/34/40 | Review T-153 goldens | V-1, V-3 (lab-only, see IMPEDIMENTS) |
| dev-m6a | T-153 running on `m6-T-153-registry` | Land registry, stubs, exemption; hand goldens to Security | none reported |

New impediments: IMP-001 (V-1), IMP-002 (V-3).
Escalated to PO: both, as decision flags (a wrong lab answer reshapes T-154 or T-156).
Agents active: 2 of 5 (sec-m6, dev-m6a).

## Sprint impact (SM notes, PO decides)

- **Scope growth:** T-152 and T-153 grew (stub tool declarations, `task_stop` invariant
  exemption).
- **T-156:** F-1 puts shared-code work (lock on the UPID's guest, node-level refusal,
  audit) inside it; re-estimated 5 to **8 for the record**. Commitment stays 44; the
  actual is noted at the review. Descope order unchanged (T-159, then T-156).
- **SR numbers now exist:** SR-41 replaces NEW SR-A, SR-42 replaces NEW SR-B. T-154 and
  T-160 are Ready on SR-41; T-156 and T-161 on SR-42, subject to the finding follow-ups
  in the pre-review. T-160 and T-161 may now be started per the PO ruling once their
  tools merge.
- **Totals corrected:** lifecycle total is 34, not 33 (22 / 34 / 40). Fixed in
  `BACKLOG_V1X.md` (Sprint 1 header, T-163 AC, Sprint 2 line) and in the Sprint 1 records.
  `BACKLOG_V1X.md` line 414 (Sprint 3 totals) was not recomputed; PM to recheck.

Wave 3 may now start with T-155, T-157 and T-158 once T-153 is merged (PO ruling).
