# Sprint 1 refinement 01

Date: 2026-12-12 | Input: `docs/BACKLOG_V1X.md` Sprint 1 (T-152 to T-164)

## Sizing doubts

| Story | Backlog | SM view | Why |
|-------|---------|---------|-----|
| T-153 | 3 | 3 to 5 | Seven endpoint entries, a denylist narrowing with a negative test, `KNOWN_TOOL_NAMES`, xfail marks across the tool tests, and Security regenerating four goldens |
| T-154 | 5 | 5 to 8 | Config key, pool lookup per call, `check_targets` and `filter_by_allowlist`, pool name revalidation, race handling, status output; the central story |
| T-156 | 5 | 5 to 8 | UPID parser, per-type VMID extraction, task-type list, lock on the UPID guest, 403 mapping; PVE behaviour unverified |
| T-160 | 5 | 5 to 8 | Pools, hostile pool names, membership change, five tools in the tier matrix, surface and golden tests |
| T-162 | 2 | 3 | Needs lab setup and the unlisted pool and read-tool checks |

## Risky stories

1. **T-156** (stop task): two PVE unknowns, and a wrong type list lets an agent abort a
   delete or rollback. Highest risk.
2. **T-154** (pools): races between check and request; every other story's allowlist
   behaviour depends on it. Blocks T-156 and T-159.
3. **T-162**: finds problems last. Risk 3 says it may change T-156.
4. **Security stream**: single path for T-152, goldens, four sign-offs, gate.

## Backlog inconsistencies

- T-153 lands all registry/surface goldens, yet T-156/157/158/159 are tagged [G]; they
  only touch `output_models.golden.json`. Tag meaning should be stated in the sprint.
- T-156 is [G] and also the last in the output-model merge order but depends on T-154;
  T-159 depends on T-154 too. If T-154 slips, both slip and the serial golden chain stalls.
- T-163 lists dependency "T-154-T-159" but no story owns the doc check against code.
- SR-A and SR-B are used in five stories before they exist.

## Questions for the PO

1. **Descoping order** if the sprint runs long: is T-159, then T-156, acceptable?
2. **T-152 as a hard gate:** may T-154 and T-156 be started only once the pre-review is
   written, even if that leaves wave 3 short of work?
3. **T-153 split:** accept the dev + sec hand-off inside one story, or split into
   T-153a (dev) and T-153b (Security goldens)?
4. **T-162 environment:** who confirms the lab node, tokens and guests are available, and
   can a UPID/permission spike run earlier (during wave 3) so a T-156 change is cheap?
5. **Estimates:** re-estimate T-154, T-156, T-160 up, or keep 44 as the committed figure
   and record the actual as the first velocity data point?
6. **T-162 and T-163** need acceptance criteria before commitment; who writes them (PM or
   the SM drafts and the PO approves)?

## Outcome

Ready: T-152, T-155, T-157, T-158, T-159, T-164, T-153 (after Q3). Conditional on T-152:
T-154, T-156, T-160, T-161. Not Ready: T-162, T-163.
