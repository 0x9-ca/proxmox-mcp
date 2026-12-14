# v1.0.0 live black-box verification (work in progress)

Verifier: qsec-live. Build under test: wheel built from origin/main `b998b27` (version
1.0.0), installed in a fresh uv venv, driven over stdio by a small MCP client (python `mcp`
SDK 2.3.0). Targets: PVE 9.3 ("node A") and PVE 8.4 ("node B"), disposable AWS lab nodes. No
addresses, host names or token ids appear here.

Status: first round. Sections below are filled as each part finishes.

## Test matrix (so far)

| Area | PVE 9.3 | PVE 8.4 | Result |
|---|---|---|---|
| Tool list per tier equals `tests/fixtures/tier_tools.json` and docs (22 / 34 / 40) | pass | pass | OK |
| All 22 read tools, plausible arguments | pass (1 expected denial) | pass (same) | OK |
| Hostile and malformed input on read tools (102 cases) | identical on both | identical | all refused or neutralised |
| Out-of-tier tools at read and lifecycle tier | n/a | n/a | "Unknown tool", no request sent |
| Lifecycle: start, suspend, resume, stop, shutdown, reboot (VM); start, shutdown, reboot, stop (CT); snapshot create; stop_task | pass | pass | identical outcomes |
| Outside-allowlist VMID, out-of-pool VMID in range, other node | refused | refused | `target_not_allowed` |

## Findings so far (round 1, work in progress)

No High or Medium finding yet.

| ID | Severity | Finding |
|---|---|---|
| QS-LIVE-1 | Low | Argument validation errors raised by the tool framework (wrong type, bad node, bad UPID, bad snapshot name) come back as plain pydantic text, not the structured `{"error": {category, code, correlation_id}}` envelope that policy and upstream errors use. The text echoes a clipped copy of the rejected input and a pydantic documentation URL. No secret is involved, but clients cannot match on `category`/`code` for these refusals. |
| QS-LIVE-2 | Low | Boolean arguments are coerced leniently: `errors_only: "yes"` on `pve_list_tasks` was accepted and treated as true, although `docs/TOOLS.md` states that integers are strict and the other argument types are validated. Strings such as "maybe" were refused. Check whether `wait`/`confirm`-adjacent booleans coerce the same way on mutating tools. |
| QS-LIVE-3 | Info | The startup banner is printed twice on stderr (once as timestamped log records, once as `proxmox-mcp:` lines). Harmless, noisy. Both contain the Proxmox base URL, which is expected for the operator. |
| QS-LIVE-4 | Info | `pve_list_storage_content` on the `local` storage is denied (`permission_denied`) for the lab tokens on both versions; this follows the documented ACL scope, not a defect. The error is clean and structured. |
| QS-LIVE-5 | Info | A guest description holding injection text is withheld by default and, with `include_untrusted_text = true`, is returned only inside `untrusted_text` (JSON-escaped). Invisible and bidi characters in a snapshot description are removed. Behaviour identical on 9.3 and 8.4. |

## Not yet done (for the next verifier)

- Destructive tier: confirmation flows (no elicitation capability, cancel, decline, `approve=false`, accept), `confirm` string mismatches, pre-checks (running, protected guest), allowlist and out-of-pool refusals, config-update key whitelist and value ranges, rollback, snapshot delete, VM and container delete. Script was written and started on node A and was stopped mid-run; it may have left lab guests 9160 and 9170 changed (cores, memory, tags) and snapshots deleted. Inspect before re-running.
- Mutation rate limit with default settings (10 per minute).
- Failure injection: dead port, wrong CA, expired or invalid token, slow API and timeouts.
- `doctor` (offline and `--online`), `token import`, `init`, `print-client-config`.
- Audit log and stderr: confirm no token secret appears.
- Clean-up: disposable lab guests 9160-9163, 9170-9172 (pool) and 9190, 9191 (no pool, used for the out-of-pool test) exist on both nodes. Remove them when finished.

## Round 2 (qsec-live2), work in progress: results so far

Build: wheel built from `b998b27`, fresh venv, python `mcp` SDK 2.3.0 client over stdio.
Leftover guests of round 1 were removed and replaced by a new disposable set.

- Containment, all three tiers, both nodes: every tool against six out-of-scope guests (outside
  pool and range; in the pool but outside the range; in the range in no pool; in the range in
  another pool), three other node names, node-level tasks and a task of another node: all refused
  (`target_not_allowed`; `pve_stop_task` answers `policy_denied` first). Repeated with direct
  Proxmox ACLs for the token on three of those guests: same. No request naming those guests in
  the node's API access log; config hashes, status, snapshots and pool of 17 guests unchanged.
- Destructive tier: 144 cases per node (answers, `confirm` mismatches, pre-checks, undeclared
  keys, value ranges, snapshot names, wrong guest type, changes while the question is open,
  concurrent questions, delete and replay): as documented; identical on both versions except
  where Proxmox itself answers differently.
- Two-call confirmation (protocol 2026-07-28): replayed, forged, cross-tool, cross-guest,
  cross-process and used-up states all refused; 17th open question refused.
- Hostile text (injection, ANSI, bidi, zero-width, tag characters, long strings) in descriptions,
  snapshot descriptions, a task log, names and tags: nothing unsanitized reached the client.
- Default rate limit: 11th mutating call in a minute refused; reads unaffected.
- Operator CLI: README Quickstart steps 2 to 7 pass on both versions.

Still to do: failure injection, `token import` sources, audit log comparison, final findings.
