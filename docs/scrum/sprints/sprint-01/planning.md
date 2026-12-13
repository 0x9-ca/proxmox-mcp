# Sprint 1 planning (milestone M6, v1.1 "Operations")

Date: 2026-12-12 | PO: manager | SM: scrum | Source: `docs/BACKLOG_V1X.md` Sprint 1, D-23
Integration branch: `m6`.

**Sprint goal (PO, D-23):** pool-scoped delegation plus suspend/resume, task stop and
five read tools, no v1 non-goal crossed. Result: 8 new tools, 40 total (22 / 34 / 40).

## Committed stories (13 stories, 44 points)

| Story | Pts | Pri | Role | Deps | Definition of Ready |
|-------|-----|-----|------|------|---------------------|
| T-152 Security pre-review | 3 | P0 | sec | - | Ready |
| T-153 [G] Registry and surface, golden-first | 3 | P0 | dev + sec | T-152 | Ready (not split, PO answer 3) |
| T-154 Pool-scoped allowlists | 5 | P0 | dev | T-153 | Ready: SR-41 assigned (T-152 done); V-1 open (IMP-001) |
| T-155 Suspend/resume VM | 3 | P1 | dev | T-153 | Ready |
| T-156 [G] Stop a task | 5 | P1 | dev | T-153, T-154 | Ready on SR-42 and the pre-review list; est. 8 for the record (F-1); V-3 open (IMP-002) |
| T-157 [G] VM/CT metrics | 3 | P1 | dev | T-153 | Ready |
| T-158 [G] Pending config | 3 | P1 | dev | T-153 | Ready |
| T-159 [G] Cluster resources | 3 | P1 | dev | T-153, T-154 | Ready (SR-12 added) |
| T-160 QA pools and read tools | 5 | P0 | qa | T-154, 157, 158, 159 | Ready: SR-41; waits for tools to merge |
| T-161 QA lifecycle additions | 3 | P0 | qa | T-155, T-156 | Ready: SR-42; waits for tools to merge |
| T-162 Live lab check | 2 | P1 | qa | T-160, T-161 | Ready after PO answers: AC drafted (refinement.md, BACKLOG_V1X.md) |
| T-163 Docs | 3 | P1 | docs | T-154 to T-159 | Ready after PO answers: AC drafted (refinement.md, BACKLOG_V1X.md) |
| T-164 M6 security gate | 3 | P0 | sec | T-160 to T-163 | Ready (AC thin but standard) |

Points: P0 = 22 (T-152, 153, 154, 160, 161, 164), P1 = 22. By role: dev 25, qa 10,
sec 6, docs 3. Velocity: none yet; this sprint sets the baseline.

## Definition-of-Ready check: gaps

Test notes: only the QA stories (T-160, T-161) carry them. The dev stories are accepted
as Ready on the understanding that the QA story AC is their test notes; mutation targets
are not named anywhere and QA must name them in the commit bodies (RA-06).

- **T-153:** AC does not say how tool tests are marked `xfail(strict)` with the story ID,
  nor who runs the golden regeneration (Security) and the hand-off point inside a dev+sec
  story. Clarify before the dev starts.
- **T-154 / T-160:** cite NEW SR-A, which does not exist until T-152 assigns it. Ready only
  after the pre-review states pool semantics (intersection, fail closed, no cache, race).
- **T-156 / T-161:** cite NEW SR-B. The stoppable task-type list is a proposal and risk 3
  (UPID VMID per task type; can a token without Sys.Modify abort its own task) is
  unverified. Cannot be estimated reliably until T-152. Treat 5 as a floor.
- **T-159:** SR refs omit SR-12 although it applies the VMID allowlist.
- **T-162 fails:** AC is only "results appended to TEST_REPORT.md" plus three actions. It
  omits the pool resolution and the read tools named in the story title; has no pass/fail
  criterion; does not state the lab preconditions (PVE 9 node, a QEMU guest, a long task,
  tokens at read and lifecycle roles) or who provides them; and its outcome can change
  T-156 after QA has signed it.
- **T-163 fails:** no acceptance criteria at all. Needs: which files, an explicit
  "verified against code" check per tool (RA-02), the LXC suspend limit worded, CHANGELOG
  entry, tool counts 40 / 22 / 34 / 40 in every doc.

## Dependency order and waves (capacity: at most 5 agents at once)

1. **Wave 1:** T-152 (sec). One agent.
2. **Wave 2:** T-153 (dev, then sec merges goldens). Two agents. Nothing else may start:
   every tool story needs the registry.
3. **Wave 3a (start together, 4 agents):** T-154 (critical path), T-155, T-157, T-158.
   Fifth slot: the T-163 writer may begin non-tool sections, or QA starts writing T-160
   pool tests against the T-152 semantics.
4. **Wave 3b:** T-156 and T-159 start as soon as T-154 is merged. Output-model goldens merge
   serially: T-157, T-158, T-159, T-156.
5. **Wave 4:** QA T-160 and T-161 (SM suggests starting each as its tools merge rather than
   waiting for all of wave 3).
6. **Wave 5:** T-162 and T-163, then the gate T-164.

Critical path: T-152, T-153, T-154, T-156, T-161, T-162, T-164 (3+3+5+5+3+2+3 = 24 points
in series).

## Assessment: over-committed?

**Yes, on risk, not on raw capacity.** Reasons:

- 44 points with no velocity, in a first Scrum sprint.
- Four stories (T-154, T-156, T-160, T-162) rest on open design or environment unknowns,
  and three of the sizes look light (see refinement.md).
- Security is a single stream with six touch points: T-152, golden merge in T-153, four
  serial output-model signatures, then T-164. Any Security delay stalls waves 2, 3 and 5.
- A defect found in T-162 (end of the sprint) re-opens T-156 after QA sign-off.

Mitigation proposed to the PO (not decided by the SM): pre-agree a descoping order, first
T-159 (and its share of T-160 and T-163), then T-156 with T-161's part; never T-154, T-152,
T-153 or the gate. Without T-159 and T-156 the sprint is 33 points and still meets the goal
for pools, suspend/resume and the other four read tools but not the full goal text.

## Retro actions taken in

RA-03 (goldens: regenerate, check sha256 after each merge), RA-04, RA-05, RA-06.
Open impediments carried in: none.

## PO decisions applied (2026-12-12)

- Committed stays 44 points. Descope order: T-159 first, then T-156; never T-152, T-153,
  T-154 or T-164.
- T-152 is a hard gate for T-154 and T-156 and includes the UPID/permission code read
  (nothing runs on the lab before T-162). T-160 and T-161 wait for the SR numbers.
- Wave 3 starts with T-155, T-157, T-158 only. T-154 and T-156 start once T-152 is merged
  and SR-A/SR-B are assigned; T-159 after T-154.
- T-153 is not split; Security signs off its goldens in review.
- T-162 and T-163 now have AC (refinement.md; BACKLOG_V1X.md). T-162 lab: node `pve`,
  192.168.17.1, tokens in `/home/matt/mcp-lab-secrets`, guests 9100-9199.
- The sprint review records the actual points as the first velocity data point and names
  under-estimated stories.

## Update after wave 1 (daily-01)

- T-152 done. SR-41 (pools) and SR-42 (stop-task) assigned; the "NEW SR-A/B" references
  above mean these.
- T-156 re-estimated 8 for the record (F-1); commitment stays 44. T-152 and T-153 scope
  grew (stubs, invariant exemption).
- Open lab-only impediments IMP-001 (T-154) and IMP-002 (T-156), owner qa-live at T-162.
- Totals corrected to 22 / 34 / 40.
