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

## PO answers (2026-12-12)

1. **Descope order:** T-159 first, then T-156. Never T-152, T-153, T-154 or T-164.
2. **T-152 is a hard gate** for T-154 and T-156. Wave 3 starts with T-155, T-157, T-158
   only (no new SR needed). T-160 and T-161 wait for the SR numbers.
3. **T-153 is not split.** Security signs off its goldens in review.
4. **UPID/permission spike** is folded into T-152: Security reads the code and reports.
   Nothing runs against the lab until T-162. Lab (PO-confirmed): node `pve`, 192.168.17.1,
   tokens in `/home/matt/mcp-lab-secrets`, guests 9100-9199, as in `docs/TEST_REPORT.md`.
5. **Estimates kept** at 44 points. The actual becomes the first velocity data point; the
   review records which stories were under-estimated (watch T-154, T-156, T-160, T-153).
6. **AC for T-162 and T-163** drafted below and copied into `docs/BACKLOG_V1X.md` for those
   two stories only. SR-12 added to T-159.

### Draft AC: T-162 (live lab check)

- Preconditions: lab as in answer 4; read-role and lifecycle-role tokens; a pool with one
  running QEMU guest plus one guest outside it; a long task to stop; start only after
  T-160 and T-161 are signed.
- Checks, each pass/fail in `TEST_REPORT.md` with call, request count and audit record:
  1. Pools: in-pool allowed; out-of-pool refused with zero requests; membership change
     effective on the next call; no-pool guest refused.
  2. Suspend then resume on a running QEMU guest; state confirmed; no LXC tool.
  3. Stop task: real stoppable task stops; foreign-node UPID, node-level task and unlisted
     type refused; behaviour of a token without `Sys.Modify` recorded.
  4. Five read tools under the read token; pending output has no secret key; cluster
     listing shows only in-allowlist entries.
  5. UPID VMID extraction for each type in the stoppable list.
- Pass: all groups pass, or every failure is filed as a finding with severity (no fixes
  in-story; the PO rules on any T-156 change). Only guests 9100-9199 touched; no secrets.

### Draft AC: T-163 (docs)

- Files: `TOOLS.md`, `CONFIGURATION.md`, `PROXMOX_SETUP.md`, `CHANGELOG.md`, and tool
  counts wherever they appear.
- Content: `allowed_pools` semantics; the eight tools; LXC suspend limit and `todisk` = 0;
  stoppable task types and node-level refusal; permission changes or "none"; CHANGELOG
  1.1.0.
- Pass: totals 40 / 22 / 34 / 40 everywhere; every stated name, argument and limit checked
  against code and surface golden, with the checks listed in the report (RA-02); no
  secrets or lab addresses; `make check` green.
