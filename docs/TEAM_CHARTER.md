# Team Charter — proxmox-mcp

Goal: a Model Context Protocol (MCP) server for the Proxmox VE API that is
**secure by default**, small, well-tested and well-documented. Most existing
MCP servers are thin, permissive wrappers; this one must not be.

## Roles
- **Manager** (orchestrator): assigns work, resolves conflicts, final say.
- **Project Manager (PM)**: owns `docs/TASKS.md` (backlog: ID, title, owner role,
  priority P0–P3, dependencies, status, acceptance criteria) and `docs/PLAN.md`.
- **Security Engineer**: owns `docs/security/` (threat model, security
  requirements `SR-xx`), reviews all code, has veto on merges.
- **Developers**: implement tasks from `docs/TASKS.md`.
- **QA Lead**: keeps the QA team in line. Audits every test for being vacuous,
  brittle or irrelevant, records each finding and its reason in
  `docs/qa/TEST_AUDIT.md`, deletes tests that cannot be rewritten, assigns the
  rest to QA workers (via the manager), and re-reviews rewrites until each
  finding is closed. Reviews new QA branches before merge.
- **QA**: owns `tests/`, writes unit/integration/negative/security tests.
- **Technical Writer**: owns `README.md`, `docs/` user docs, `SECURITY.md`.

## Baseline technical decisions (manager-set; change only via manager)
- Python 3.12+, managed with `uv`; deps pinned via `uv.lock`.
- Official `mcp` Python SDK, `httpx2` (async) for HTTP (D-03), `pydantic` v2 for
  validation/config. Minimal dependency footprint — every new dependency
  needs a justification in `docs/DEPENDENCIES.md`.
- Layout: `src/proxmox_mcp/`, `tests/`, `docs/`.
- Transport: **stdio only** by default. No network listener in v1.
- Auth: **Proxmox API tokens only** (`user@realm!tokenid` + secret). No
  username/password, no ticket cookies. Secret from env var or a file path
  (file must not be world-readable). Secrets never logged, never returned in
  tool output, wrapped in a redacting type (`pydantic.SecretStr`).
- TLS verification **on** by default; support custom CA bundle and optional
  certificate fingerprint pinning. Disabling verification requires an
  explicit, loudly-warned config flag.
- Capability tiers: `read` (default) < `lifecycle` (start/stop/reboot/
  snapshot) < `destructive` (delete, rollback, config change). Tools above
  the enabled tier are **not registered at all** (not just refused).
  Optional allowlists for nodes / VMIDs.
- Curated, typed tools only. **No generic "call any API path" passthrough.**
  No guest-agent `exec`, no shell, no console/VNC proxy in v1.
- Strict input validation (node names, VMIDs, storage IDs, snapshot names via
  regex/ranges); path segments are URL-encoded; never build URLs by string
  interpolation of unvalidated input.
- Proxmox-returned data is **untrusted** (VM names/descriptions can carry
  prompt-injection text): return structured, size-limited output; never
  interpret it as instructions.
- Timeouts, response size caps, and audit logging (to stderr / file, JSON,
  no secrets) for every mutating call.
- Quality gates: `ruff`, `mypy --strict`, `pytest` (+ coverage ≥ 90% on
  core modules), `bandit`, `pip-audit`.

## Working rules
- Read this charter, `docs/TASKS.md`, and `docs/security/` before working.
- Report task status to the manager; only the PM edits `docs/TASKS.md` (D-02).
- Do not commit; the manager commits after review.

## Decision log
**D-01 (2026-12-10) — security review of charter, all accepted by manager:**
1. Secret file must be a regular file, owned by the running user, mode 0600/0400 (SR-02). Supersedes "not world-readable".
2. Primary TLS trust option is a CA bundle (e.g. the cluster's `/etc/pve/pve-root-ca.pem`). Certificate fingerprint pinning is **deferred past v1**; if ever built it must verify the pin on the connection before any credential is sent (SR-28).
3. `pve_create_snapshot` stays in `lifecycle`; rollback/delete snapshot are `destructive`. Accepted risk: PVE's `VM.Snapshot` privilege doesn't separate these, so that boundary is enforced by our server only. Mitigation: docs recommend one privilege-separated token per tier (SR-35/36).
4. Hard stop/reset stay in `lifecycle` but carry `destructiveHint=true` (SR-15).
5. Adopted: elicitation confirmation for destructive tools, refused when the client lacks elicitation unless the operator explicitly opts out in config (SR-16); mutation rate limit (SR-17); startup over-privilege / root@pam refusal (SR-37); httpx `trust_env=False` (SR-26); free-text fields off by default (SR-24).
6. Env-var secret allowed but documented as weaker; secret file is the recommended method; env var scrubbed after read (SR-03).

**D-02 (2026-12-10) — PM open questions (PLAN.md §7):**
- Q1: Yes — snapshot tools take a `guest_type` (`qemu`|`lxc`) parameter.
- Q2: Human confirmation is MCP elicitation (D-01.5/SR-16). The echoed `confirm` target string is kept only as a guard against the LLM targeting the wrong guest — it is NOT a security control and docs must not describe it as one.
- Q3: Settled by D-01.4 (hard stop stays in `lifecycle`, `destructiveHint=true`).
- Q4: Yes — `hypothesis` as a dev-only dependency (add to DEPENDENCIES.md).
- Q5: Yes — `wait_for_task` default 60 s, hard cap 300 s.
- T-014 scope: no fingerprint pinning in v1 (D-01.2); `tls.py` is CA bundle + insecure-flag only.
- M0 status: T-001, T-002, T-003 delivered by scaffold dev (pending T-006 gate); T-004 delivered.
- During parallel dispatch, only the PM edits `docs/TASKS.md`; other agents report status to the manager.

**D-03 (2026-12-10) — T-006 gate follow-ups:**
- F-04: **Single HTTP stack — use `httpx2`** (already required by `mcp`; same API incl. `MockTransport`). Drop the direct `httpx` and `respx` deps when T-017 lands (`httpx2<3` bound). Always pass an explicit `ssl.SSLContext` and `trust_env=False` (SR-26). DEPENDENCIES.md must list notable transitive deps of `mcp`. T-028 must assert the process opens no listening socket.
- F-05: 90% coverage gate applies per security-critical module as it lands (QA owns the gate config).
- F-06: workflow linting (actionlint/zizmor) + Trusted Publishing → M5.
- F-07: test TLS certs are generated at test time, never committed.
- Enable ruff `ASYNC` rules. Note: `mcp` 2.x uses `MCPServer` (not `FastMCP`).

**D-04 (2026-12-10) — writer's PVE privilege findings (T-036):**
- Accept **path-split roles**: guest roles on the pool (no `Sys.Audit`), `Sys.Audit` only on `/nodes/{node}`, `Datastore.Audit` only on `/storage/{id}`. Reason: on PVE 9+, `Sys.Audit` on `/vms/{vmid}` grants HMP `info` via the monitor endpoint. SR-35/36 must say `Sys.Audit` is never granted on `/vms` or `/pool` paths.
- `pve_update_container_config` **drops `hostname`/`nameserver`/`searchdomain`** (they need `VM.Config.Network`; not worth widening the role).
- Destructive role carries both `VM.Snapshot` and `VM.Snapshot.Rollback` as documented.
- `VM.Monitor` is gone in PVE 9: SR-35 never-list and SR-37 check must handle both PVE 8 and 9.
- Unverified items in PROXMOX_SETUP.md (pveum without password, list separators, `--append`, token policy, `/cluster/status` privilege, LXC delete privilege) are verified in the live-PVE run (T-135) before release; doc keeps them flagged until then.

**D-05 (2026-12-10) — single secret unwrap (SR-20):** `get_secret_value()` appears exactly once in `src/`, in `auth.py`. `logsetup.py` must not unwrap secrets: it exposes `register_redaction_literal(value: str)` (and never logs/stores it beyond the filter), and `auth.py` calls it from inside its single unwrap function. The grep gate stays strict (count == 1).

**D-06 (2026-12-10) — M1 Part-A review outcomes (T-030/031/032):**
- All five dev-core-a deviations accepted with Security's conditions (see reviews).
- Fix before any tool work (T-050+): O-1 (output model field check at subclass definition), O-2 (`from None`), O-4 (strip default-ignorables + U+2800 + Hangul fillers), plus A-2, V-2, V-3, O-3.
- V-1: the client accepts an `endpoints.py` registry entry, never a free template string. V-4: re-validate upstream values in raw form, never after NFKC.
- A-1: logsetup must not render exception chains/tracebacks containing upstream data.
- Config tools must never let the model change a guest's `protection` flag (key allowlist).
- Client must join base URL + path without decoding, with a test on the exact path sent.

**D-07 (2026-12-10) — dev-core-c open points:**
- Audit outcome values are SR-31's: `success|error|denied|declined|rate_limited`.
- Audit write failure: on the **attempt** record → fail closed (no request sent). On the **outcome** record → do NOT turn a completed mutation into an error (the model might retry it); emit an unredactable-by-level CRITICAL banner to stderr and return the real result plus an `audit_degraded: true` flag.
- `ca_bundle` must be the CA (`pve-root-ca.pem`), not the leaf; no partial-chain trust. Docs must say so.
- Markdown excluded from ruff (docs hold illustrative unsafe snippets).

**D-08 (2026-12-10) — startup security warnings:** every entry of `Settings.security_warnings()` (not only insecure TLS) is written as a direct-to-stderr banner at startup by `server.py` (T-019), independent of log level. Config file is named via `PROXMOX_MCP_CONFIG`; a `--config` CLI flag is optional for T-019.

**D-09 (2026-12-10) — M1 Part-B review outcomes:**
- `ca_bundle` and `proxy` become **config-file-only** (C-1, C-2); startup logs the CA path in use and warns when `proxy` is set (stronger if TLS insecure).
- `proxy` accepts **`http://` only** (CONNECT tunnel; TLS to PVE stays end-to-end with our context) (T-3).
- Before T-019: L-1 (excepthooks route through logging), L-2 (linear-time redaction regex; cap before redact), C-1.
- Also required: AU-1 (`finish` catches `Exception` → degraded), AU-2, AU-3, L-3, T-1, C-3 (covered by D-08 + print effective tier).

**D-10 (2026-12-10) — SR-37 severity (supersedes SR-37 text):** startup privilege check **fails closed**. REFUSE (downgradable to WARN only by `allow_overprivileged_token=true`): critical set, never-grant list, privileges above the tier, known-but-unneeded privileges (`Pool.Audit` allowed). WARN: `Sys.Audit` on `/vms` or `/pool`, tier privilege on wrong path, unknown privilege names. REFUSE always (no override): `root@pam` token, malformed permissions response. Security updates SR-37; writer updates PROXMOX_SETUP §12 / CONFIGURATION.

**D-11 (2026-12-10) — Part-C review outcomes:**
- SR-37 amendments to D-10: `Sys.Audit` on `/vms` or `/pool` → REFUSE (overridable). `SDN.Audit`/`Mapping.Audit` (from built-in roles like PVEAuditor) → WARN, not refuse. Docs recommend the custom roles.
- OB-1 (High, blocks T-050): output models must reject `extra != "ignore"`, extra validators on sanitized fields, computed fields and custom serializers. grep gate for `model_rebuild`.
- E-1: `delete=` values checked against the endpoint's key allowlist (never `protection`). E-2: registry pins safe values for `purge`, `destroy-unreferenced-disks`, rollback `start`, `forceStop`; drop `vmstate`; length-cap free-text params.
- E-3: denylist becomes method-aware and is extended; the real control is a **golden-file test of the full registry owned by Security** (any registry change needs Security sign-off).
- Grep gates G-1..G-6 fixed; structurally, `httpx2` may be imported only in `client.py`. Client re-checks `type(req) is PreparedRequest` and `is_registered` at send time.

**D-12 (2026-12-10) — M1 closed.** Security gate T-030 PASS, T-031/T-032 PASS-WITH-FINDINGS with blockers CL-1 and PC-1 fixed and verified by `make check` (3761 passed). Carried to M2: P-1 (pre_mutation hooks must append, before T-084/T-093/T-100), duplicate startup warnings, earlier env-secret scrub, `wakeonlan` denylist entry. Carried to T-135: PVE 9 `PVEAuditor` + `VM.GuestAgent.Audit`, unusual ACL paths, LXC rollback `start=0`.

**D-13 (2026-12-10) — git workflow (user direction):**
- `main` only receives milestone merges after the Security gate passes and `make check` is green.
- Each milestone has an integration branch (`m2`, `m3`, ...) cut from `main`.
- **Each agent works in its own git worktree on its own branch**, named `<milestone>-T-xxx-short-desc` (e.g. `m2-T-053-storage-tools`; a `m2/...` name is impossible while the `m2` branch exists), cut from the current integration branch. No more shared working tree.
- Agents **commit** their own work: small, logical commits; imperative subject ≤ 72 chars referencing the task ID (`T-053: add pve_list_storage`); body says what/why and lists SRs touched; end with the `Co-Authored-By:` attribution trailer the agent's harness specifies (plain `Co-Authored-By: Claude <noreply@anthropic.com>` if it specifies none); the manager does not rewrite commits to change trailers. Never commit secrets, `.coverage`, caches or scratch files. Never `git push`, never force-push, never rewrite shared history, never edit git config.
- Before reporting done: rebase on the latest integration branch, run `make check` in the worktree, and report the branch name and head commit.
- The manager reviews and merges task branches into the integration branch (`--no-ff`), resolving conflicts, and is the only one who pushes. The integration branch is pushed to GitHub after each merge (user direction).
- Security reviews happen on the task branch (or integration branch for milestone gates).

**D-14 (2026-12-10) — optional node targets:** policy must support optional targets (`NodeName | None`): when the argument is given, the allowlist check runs in policy before the handler; when absent, list results are filtered by `filter_by_allowlist`. Handler-local `node_allowed` checks in `qemu_read`/`lxc_read` are replaced once policy supports this (follow-up task, before T-065). MAC addresses are never returned by v1 read tools.

**D-15 (2026-12-10) — QA Lead and test audit (user direction):** a QA Lead role audits the whole suite. A test is *vacuous* if it cannot fail for a real defect (asserts nothing meaningful, asserts on its own mocks, always-true conditions, tautological parametrization); *brittle* if it fails on harmless change (exact message/ordering/count/timing coupling, private internals, hard-coded registry sizes); *irrelevant* if it tests nothing in this project's contract or duplicates another test exactly. Every finding is recorded in `docs/qa/TEST_AUDIT.md` with file, test, category, reason and resolution (deleted / rewritten in commit X). Deletion is allowed only when the test cannot be rewritten into a useful one and the behaviour is covered elsewhere or worthless; security-relevant tests (SR-xx, hostile corpus, canary, egress) are rewritten, never just deleted, and per-module coverage gates must still pass. Task branches: `m2-T-079-qa-audit-*`.

**D-16 (2026-12-11) — M2 closed:** the read-only tier passed the M2 security gate (T-065, `docs/security/reviews/T-065.md`: PASS after T65-1/T65-5/T65-6 were fixed). The test audit T-079 (D-15) is complete (`docs/qa/TEST_AUDIT.md`). Carried into M3: Security follow-ups T65-2 (duplicate `current` snapshot), T65-3 (task `exitstatus` text, before `pve_wait_for_task`), T65-4 (duplicate JSON keys), T65-7 (`locate_guest` ambiguity, before the first mutating tool), T65-8, T65-9, T65-10 (schema-visible caps, before M3 mutation outputs); QA's 7-item M3 re-check list in TEST_AUDIT.md; test-infra WP-INF-1 (shared `harness` fixture) and WP-INF-2 (FakePVE shadowed-injection guard).

**D-17 (2026-12-11) — M3 opened (user direction):** the manager has full leadership authority over the team (hire, fire, reprimand, reward) and reviews each member after every delivery (`docs/team/PERFORMANCE.md`). Manager commits end with the attribution trailer the manager's harness specifies. New or changed security tests need a mutation proof in the agent's report. Integration branch: `m3`, cut from `main`. M4 does not start without user direction.

**D-18 (2026-12-11) — M3 closed on `m3`:** the lifecycle tier passed the M3 security gate (T-090, `docs/security/reviews/T-090.md`: PASS). Carried into M4: bounded confirmation wait (T-100), the same pre-review rules for destructive tools, SDK text pre-parse (T-104/105), surface/tier matrix (T-111), T65-9. Real Proxmox behaviour is unverified until T-135. M4 and the merge to `main` wait for user direction.

**D-19 (2026-12-11) — M3 merged, M4 opened (user direction):** `m3` is merged into `main`. Integration branch: `m4`. M5 does not start without user direction.

**D-20 (2026-12-11) — M4 closed on `m4`:** the destructive tier passed the M4 security gate (T-113, `docs/security/reviews/T-113.md`: PASS). All 32 v1 tools exist. Behaviour against a real Proxmox is unverified until T-135 (list at the end of the review). The merge to `main` and M5 wait for user direction.

**D-21 (2026-12-11) — M4 merged; lab script (user direction):** `m4` is merged into `main`. Branch `m5` holds only the test-lab script the user asked for, ahead of T-135. The rest of M5 waits for user direction.

**D-22 (2026-12-12) — Scrum and new milestones (user direction):** the team now works in Scrum. A Scrum Master agent facilitates sprint planning, a daily scrum (asynchronous, written), backlog refinement, sprint review and retrospective; records live in `docs/scrum/`. The manager is Product Owner and sets the sprint goal; the user is the stakeholder. A sprint maps to one milestone increment and ends with the security gate. The Definition of Done is the existing `make check`, QA sign-off and Security gate, and cannot be waived by the Scrum Master. Performance ratings use Meets (baseline) / Exceeds (top 15 % only) / Below; M2 to M5 ratings recalibrated (`docs/team/PERFORMANCE.md`). New milestones M6 to M8 follow the post-v1 backlog. Merges to `main` still need user approval; no tag or publish without it.

**D-23 (2026-12-12) — Sprint 1 (M6 v1.1) opened:** product backlog `docs/BACKLOG_V1X.md` (T-152 to T-190) accepted. Sprint 1 commits all 13 stories T-152 to T-164 (44 points); its goal is pool-scoped delegation plus suspend/resume, task stop and five read tools, no v1 non-goal crossed. Integration branch `m6`. Sprint 2 (M7) crosses v1 non-goals (provisioning, backup and restore, storage allocation) and Sprint 3 (M8) lifts the SR-28 no-pinning rule; neither starts until the PO has the Security pre-review result and records the decision. Merges to `main` need the user.

**D-24 (2026-12-12) — Operator setup milestone inserted (user direction):** the stakeholder asked for an easier, equally safe way to manage tokens and configs. Security's design (`docs/security/reviews/T-191-token-ux-design.md`) is accepted in principle: `doctor` (offline then online), `print-client-config`, an intake/writer library, `token import`, `init` and a lab-script `export`, as CLI subcommands only (no MCP tool, no new runtime dependency, no keychain). Order: Sprint 1 (M6) stays as committed; **Sprint 2 becomes M6.1 "Operator setup"** (T-192 to T-199, T-201, T-202; SR-43 to SR-50 added by Security first); clone and backup (M7) move to Sprint 3 and pinning (M8) to Sprint 4. Security's finding E-1 (argparse echoes an unknown `--secret=` value to stderr) is the first story of M6.1. The `init`/`token import`/`export` stories are High risk and need Security review before merge.

**D-25 (2026-12-13) — condensed command output (user's environment change):** a user-level PreToolUse hook (`rtk hook claude`) now rewrites Bash commands so their output is condensed; the user's global instructions say to treat that output as complete. Team rules: run commands normally; rely on exit codes for pass/fail; a truncated result names its own recovery path. Use `rtk bypass <cmd>` only when a result is unusable (empty when output was expected, contradicting the exit code, or garbled), except that exact bytes are needed for Security evidence (golden diffs, hashes, mutation-proof failures, secret-leak sweeps), where that is a valid reason and is stated in the report. Never run a command whose output or arguments carry a secret, under `rtk` or not: the hook and its history see them.

**D-26 (2026-12-13) — test runtime (stakeholder concern):** several agents running the full suite at once oversubscribed the 8-core machine (load above 12). Until the profiling task T-204 reports: (1) mutation proofs run only the tests that should catch the mutant (`pytest <files> -n0 --no-cov -x`), never the whole suite per mutant; (2) full `make check` once per branch, at the end, as `make check PYTEST_WORKERS=4` while other agents are active; (3) T-204 (QA lead): measure the suite on an idle machine (`--durations`), cut or speed up the slowest tests without losing coverage or mutation strength, and set a runtime budget in the Definition of Done. Retro action for Sprint 1.

**D-27 (2026-12-13) — hook and auto mode:** because the hook rewrites a Bash command after the permission check has reviewed it, the check can then give no verdict for that call or for other calls batched with it. Issue calls that change things (messages, spawns, pushes) in a response of their own, not beside Bash. A refused call may be reissued once; after that, report it and do not work around it.

**D-28 (2026-12-13) — hook removed (user direction):** the manager removed the `rtk hook claude` PreToolUse hook at the user's request; `~/.claude/RTK.md` now asks agents to prefix noisy commands with `rtk` themselves (`rtk git status`, `rtk make check`). This replaces the hook-specific parts of D-25 and D-27: nothing rewrites commands, so they may be batched again. Still in force: never put a secret in a command's arguments or output, and use unprefixed commands for exact evidence.


**D-29 (2026-12-13) — Sprint 2 (M6.1 "Operator setup") opened:** the user approved merging M6 to `main` (de0f734) and asked for M6.1. Integration branch `m6.1`. Commitment: T-192 to T-202 from `security/reviews/T-191-token-ux-design.md` section 9 (46 points, including the T-200 docs story that D-24 did not list; velocity 44). Descope order if needed: T-199 (lab script), then T-198 (`init`). Sprint goal: an operator can check, create and hand a configuration to a client without hand-editing files or moving a secret through a terminal, argument or environment variable. T-192 goes first and alone among code stories. Carried small items: T164-1 (committed test that pool names stay out of debug log and audit), the rest of T162-6 (live tests restore descriptions). Merges to `main`, tags and publishing still need the user.
**D-30 (2026-12-13) — Sprint 2 planning rulings (PO):** G-1 `doctor`, `init`, the intent file and the parity corpus cover `allowed_pools`. G-2 T-193 extracts the shared start-up helper. G-3 and G-4: the TOML emitter, its round-trip check and the intent-file writer move into T-196. G-5: the bundle format and its parser move from T-197 into T-199, so T-197 stands alone if T-199 is descoped. G-6: developers write their story's tests; QA (T-201) extends and audits. G-7 Security; G-8 T-199. Questions: `init` stays; two tokens per tier for rotation is acceptable; Linux only; T-195 targets Claude Code, Kiro and OpenCode first, then generic JSON and Claude Desktop from documentation; "not tested on PVE 8" is acceptable; `--allow-nonstandard-secret` stays; carried items get no points. The stakeholder is asked for the V-1, V-4 and V-6 checks now.
