# Backlog — proxmox-mcp v1

Owner: Project Manager. Scope and milestones: [`docs/PLAN.md`](PLAN.md).
Requirements: [`docs/security/SECURITY_REQUIREMENTS.md`](security/SECURITY_REQUIREMENTS.md)
(SR-01–SR-40). Decisions: Decision log in [`docs/TEAM_CHARTER.md`](TEAM_CHARTER.md).
Last reconciled: 2026-12-11 (M3 closed, D-18; M3 merged to main and M4 opened, D-19; m4 at 169cf16) against SR-01–SR-40 and D-01 to D-19.

## Conventions

- **Role:** `dev` (developer), `qa`, `sec` (Security Engineer), `docs`
  (Technical Writer).
- **Priority:** P0 = blocks the milestone, P1 = required for v1, P2 = should
  have, P3 = nice to have.
- **Status:** `todo` → `in-progress` → `review` → `done`. A dev task becomes
  `done` only after its QA task passes **and** its security gate is `done`.
  `done (carryover → T-xxx)` means the acceptance criteria were met except for
  the named leftovers, which have their own task. `folded → T-xxx` means the
  task was absorbed by another and has no separate work.
- **Registry changes (D-11):** any change to `endpoints.py` or
  `tests/security/registry.golden.json` needs Security sign-off; the golden
  test is owned by Security.
- **Hooks (D-12 / P-1):** `pre_mutation` hooks are appended after the rate
  limiter, never substituted for the default list.
- **Who edits this file:** during parallel dispatch, only the PM edits it.
  Other agents report status to the manager (Decision log, M0 status note).
- **ID blocks by milestone:** M0 T-001–T-009, M1 T-010–T-049, M2 T-050–T-079,
  M3 T-080–T-099, M4 T-100–T-129, M5 T-130+. T-039 is an M0 follow-up that
  was filed in the M1 block because the M0 block was full.
- **SR refs** cite requirement IDs. Every SR's acceptance tests (its "Verify"
  text) are binding on the QA task that cites it.
- **Security reviews** go to `docs/security/reviews/<task-id>.md`. A failed
  review reopens the reviewed tasks.
- **Every dev module has** a matching QA task and a security review gate.
- **Changed acceptance criteria on in-progress tasks:** the reconciliation
  changed the criteria of T-010, T-013 and T-016 while they were running
  (marked ⚠). The manager must forward the new criteria to the assigned
  agents.

## Backlog

### M0 — Scaffolding & tooling

| ID | Title | Role | Priority | Depends on | Status | Acceptance criteria | SR refs |
|----|-------|------|----------|------------|--------|---------------------|---------|
| T-001 | Project scaffold | dev | P0 | — | done | `pyproject.toml` (Python ≥3.12; runtime deps `mcp`, `httpx`, `pydantic` only), `uv.lock`, `src/proxmox_mcp/{__init__,__main__}.py`, `py.typed`, `.gitignore` (secrets, `.venv`). `uv run python -m proxmox_mcp --help` exits 0. Console script `proxmox-mcp`. | SR-38 |
| T-002 | Quality tooling + CI | dev | P0 | T-001 | done | ruff (incl. `S`, `T20`), mypy strict, pytest + coverage, bandit, pip-audit. `make check`; `.github/workflows/ci.yml` with SHA-pinned actions and `permissions: contents: read`. Green on the empty package. | SR-34, SR-39, SR-40 |
| T-003 | DEPENDENCIES.md | docs | P1 | — | done | Each runtime and dev dependency with purpose, justification, license and pin policy. | SR-38 |
| T-004 | Threat model + security requirements | sec | P0 | — | done | `THREAT_MODEL.md`, `SECURITY_REQUIREMENTS.md` (SR-01–SR-40) published. | — |
| T-005 | Test harness + fake Proxmox API | qa | P0 | T-001 | done | `tests/conftest.py`, `tests/fakes/pve.py`: route table on `httpx.MockTransport`; PVE `{"data":…}` envelopes; error statuses; delays/timeouts; streamed oversized bodies; 3xx responses. A request recorder exposes method, full URL, headers and body. Self-tests included. | SR-04, SR-08, SR-29 |
| T-006 | M0 security gate | sec | P0 | T-002, T-003, T-005 | done | `docs/security/reviews/T-006.md`. Checks lock + hashes, CI permissions, SHA pins, and that bandit/pip-audit don't suppress findings. Lists every SR-38/39/40 gap; these feed T-009/T-039. | SR-38, SR-39, SR-40 |
| T-007 | CONTRIBUTING.md | docs | P2 | T-009 | done | Dev setup, `make check`, task/status workflow (status goes via the manager); rules: no undocumented deps, no passthrough endpoints, no `print`, tests for every change. | SR-19, SR-34, SR-38 |
| T-008 | Hostile data fixture corpus | qa | P1 | — | done | `tests/fixtures/hostile/`: prompt-injection strings in names/descriptions/tags/task logs/`errors` fields; the full SR-07 rejection corpus; SR-23 character classes (C0/C1, ANSI, bidi, zero-width, tag chars); 10 MB strings; `\n{"forged":true}` names; malformed JSON. Includes a README. Data only. | SR-07, SR-23, SR-31 |
| T-009 | CI / tooling follow-ups (remaining after T-006) | dev | P0 | T-006 | done | Narrowed: `--locked`, upper bounds, pipefail, `lockcheck` and `hypothesis` are already done (T-006 fixes). Remaining work is in the checklist below. Per D-03, the coverage gate belongs to QA (in the QA task for each module) and workflow lint moved to M5 (T-133). Owns `pyproject.toml` `[tool.*]`, `Makefile`, `.github/workflows/`, `scripts/`. | SR-03, SR-05, SR-20, SR-30, SR-38, SR-39, SR-40 |

T-009 checklist (remaining):
- (a) **Grep gates.** `scripts/grep_gates.sh`, run from `make check`:
  - no f-string/`%`/`.format`/`+` URL paths outside `validation.py`/`endpoints.py` (SR-05)
  - `get_secret_value` occurs exactly once in `src/` (SR-20)
  - no `subprocess`/`os.system`/`os.exec*`/`pty` in `src/` (SR-03)
- (b) **ruff `ASYNC` rules (T-006 I-05).** Enable the rule set and fix any findings.
- (c) **Dependency documentation check.** `scripts/check_deps_documented.py` fails if a dependency is missing from `docs/DEPENDENCIES.md`. This is a small item, included because no one else owns it.

### M1 — Core

| ID | Title | Role | Priority | Depends on | Status | Acceptance criteria | SR refs |
|----|-------|------|----------|------------|--------|---------------------|---------|
| T-039 | DEPENDENCIES.md follow-up | docs | P1 | T-003 | done | Add `hypothesis` (dev-only, D-02 Q4) and `respx` (already in the dev group; justify or flag for removal); document the upper-bound pin policy and the `uv sync --locked` install rule. Entries match the T-009(c) check. | SR-38 |
| T-010 | `errors.py` exception hierarchy ⚠ | dev | P0 | T-001 | done | Exception classes map to SR-22 categories: `validation`, `forbidden`, `not_found`, `upstream_error`, `timeout`, `tls`, `rate_limited`, `internal`. Each carries an HTTP status (optional) and a correlation ID (uuid4). `to_client()` returns only category + short server-authored message + status + correlation ID, never tracebacks, reprs, headers or raw bodies. Proxmox `errors` excerpts are accepted only pre-sanitized and are capped at 512 chars. Separate `PolicyDenied`, `TierNotEnabled`, `Declined`, `RateLimited` subclasses for audit outcomes. | SR-22 |
| T-011 | `config.py` settings model | dev | P0 | T-010 | done | See the field list below the table. | SR-01, SR-02, SR-04, SR-12, SR-14, SR-16, SR-17, SR-24, SR-26, SR-27, SR-29, SR-30, SR-31, SR-37 |
| T-012 | `auth.py` API-token handling | dev | P0 | T-010 | done | Token ID validated against `user@realm!tokenid`. Secret file must be a regular file (no FIFO/device; no symlink to a non-owned file), owned by the effective UID, mode 0600/0400. Errors name the path, never the content. One trailing newline is stripped and the result must be non-empty. With env-var `PROXMOX_MCP_TOKEN_SECRET`, the variable is **removed from `os.environ`** after reading. Held as `SecretStr`. `get_secret_value()` is called only in the header builder. | SR-02, SR-03, SR-20 |
| T-013 | `validation.py` validators + path builder ⚠ | dev | P0 | T-010 | done | SR-07 validators, applied full-match and ASCII-only to `str` after a type check with no coercion: node, vmid (int 100–999999999, reject bool/str), storage id, snapshot name (rejects `current`), UPID (captured node must equal the `node` argument), pool id, `GuestType` enum. Free-text input ≤ 1024 chars, controls stripped. `build_path(template, **validated)` uses `quote(v, safe="")` and rejects unknown/missing placeholders. Strict pydantic annotated types for tool input models. | SR-05, SR-07, SR-09 |
| T-014 | `tls.py` SSL context | dev | P0 | T-010 | done | `build_ssl_context(ca_bundle, insecure)`: TLS ≥1.2, `check_hostname=True`, `CERT_REQUIRED`; optional CA bundle (recommended: `/etc/pve/pve-root-ca.pem`). `insecure=True` only via `tls_insecure_skip_verify`, with a WARNING to stderr on every startup. **No fingerprint pinning in v1** (D-01.2; see the post-v1 section). | SR-26, SR-27 |
| T-015 | `audit.py` JSON audit logger | dev | P0 | T-010 | done | One `attempt` record (after validation/authorization) and one `outcome` record (`success`/`error`/`denied`/`declined`/`rate_limited`) per mutating call. Fields: `ts` (UTC ISO-8601), `correlation_id`, `tool`, `tier`, validated args (node, vmid, snapshot), `token_id`, `upid`, `http_status`, `duration_ms`, `tls_verify`. Output is `json.dumps`, so newlines cannot forge records. Destination is stderr and/or a file opened `O_APPEND`, created 0600. Never stdout. No secrets, no Proxmox free text. | SR-27, SR-31 |
| T-016 | `output.py` sanitize + structured output ⚠ | dev | P0 | T-010 | done | SR-23 sanitizer: strip C0/C1 except `\n`/`\t` (`\n` only in multi-line fields), ANSI, bidi U+202A–202E/2066–2069, zero-width U+200B–200F/2060/FEFF, tags U+E0000–E007F; NFKC; caps 128 (names/tags) / 256 (short) / 2048 (free text) with a `…[truncated]` marker. Per-tool output models: allowlisted fields only, never pass-through of `data`. Fixed `_notice` field. List cap 500 with `truncated` + `total`. | SR-23, SR-25, SR-29 |
| T-040 | `logsetup.py` logging + redaction | dev | P0 | T-010 | done | Root logging to stderr only; `warnings` captured to logging. A redaction filter on all handlers replaces the literal secret (registered at load) and any `PVEAPIToken=…` value with `***`. `httpx`/`httpcore` loggers forced to ≥ WARNING even at DEBUG. No header logging. | SR-21, SR-34 |
| T-042 | `endpoints.py` static endpoint registry | dev | P0 | T-013 | done | A frozen registry (`EndpointId` → method + path template) containing **all** v1 endpoints from PLAN §3 plus `GET /version` and `GET /access/permissions`. Each template's placeholders map to SR-07 validator types. It is the only source of paths for the client. Contains nothing matching the SR-19 denylist. | SR-05, SR-19 |
| T-048 | Free-text gating (`include_untrusted_text`) | dev | P0 | T-016, T-011 | done (carryover → T-049) | In `output.py`: `untrusted_text(fields, config)` returns `None` unless `include_untrusted_text` is true. When true, the sanitized free-text fields (description/notes, snapshot description, `comment`, task log lines) go only under the `untrusted_text` key. Helper used by every tool model. | SR-24, SR-25 |
| T-017 | `client.py` async Proxmox client | dev | P0 | T-011, T-012, T-013, T-014, T-042 | done | See the requirements list below the table. | SR-04, SR-05, SR-06, SR-08, SR-22, SR-26, SR-29, SR-30 |
| T-018 | `policy.py` tiers, allowlists, registration | dev | P0 | T-011, T-013, T-015 | done | See the requirements list below the table. | SR-10, SR-11, SR-12, SR-13, SR-15, SR-18, SR-31, SR-32 |
| T-044 | `privcheck.py` startup privilege check | dev | P0 | T-017, T-042 | done | At startup: `GET /access/permissions`. Encode the SR-35 tier and "never" privilege tables, **version-aware for PVE 8 and 9** (D-04): `VM.Monitor` exists only on PVE 8 (the check must not fail when it is absent on 9); on PVE 9, `Sys.Audit` on any `/vms` or `/pool` path is flagged, because it grants monitor `info`. Version comes from the startup `GET /version`. Any "never" privilege, or a privilege above the configured tier, produces a WARNING listing names + paths. `Permissions.Modify`/`User.Modify`/`Realm.*`/`Sys.Modify`/`Sys.Console` cause refusal unless `allow_overprivileged_token`. A token ID starting `root@pam` is always refused. **Superseded by D-10/D-11:** fail-closed severities (REFUSE vs WARN) as in SR-37; `Sys.Audit` on `/` is refused too (PC-1). Delivered. | SR-35, SR-37 |
| T-019 | `server.py` + entry point | dev | P0 | T-016, T-017, T-018, T-040, T-044, T-048 | done | See the startup sequence below the table. | SR-03, SR-14, SR-22, SR-33, SR-34, SR-37 |
| T-029 | Tests: errors | qa | P0 | T-010 | done | `tests/unit/test_errors.py`: each category; `to_client()` has no traceback/`File "`/repr/canary; 512-char excerpt cap; correlation ID present and unique. | SR-22 |
| T-020 | Tests: config | qa | P0 | T-011, T-005 | done | `tests/unit/test_config.py`: SR-01 defaults from a minimal config; unknown key / `tier="admin"` fails; SR-04 URL rejection matrix; config-file perms (SR-02); frozen model (SR-14); SR-27 combinations (insecure above `read` without acknowledgement fails); timeout upper bounds. | SR-01, SR-02, SR-04, SR-14, SR-27, SR-30 |
| T-021 | Tests: auth / secrets | qa | P0 | T-012, T-005 | done | `tests/unit/test_auth.py`: mode matrix 0644/0640/0604/0600/0400, symlink, FIFO, other UID (skip unless root); error names path not content; env var removed after read; canary absent from `repr`/`str`/`model_dump_json`/exceptions. | SR-02, SR-03, SR-20 |
| T-022 | Tests: validation + path builder | qa | P0 | T-013, T-008 | done | `tests/unit/test_validation.py`: adds the per-module 90 % coverage gate for `validation` (D-03 F-05; QA owns the gate config; each module's QA task adds its own gate). Full SR-07 corpus with hypothesis property tests; UPID node mismatch; `build_path` encodes `/ ? # %`; strict types reject coercion. | SR-05, SR-07, SR-09 |
| T-023 | Tests: TLS context | qa | P0 | T-014 | done | `tests/unit/test_tls.py`: throwaway CA and server certificates are **generated at test time** in a temp directory, never committed (D-03 / T-006 F-07). Inspect `minimum_version`, `verify_mode`, `check_hostname`; custom CA accepted; insecure flag emits WARNING. | SR-26, SR-27 |
| T-024 | Tests: audit | qa | P0 | T-015, T-008 | done | `tests/unit/test_audit.py`: required fields per record; outcome values; file 0600 + append; nothing on stdout; canary absent; a forged-newline VM name yields no extra line. | SR-31 |
| T-025 | Tests: sanitize / output | qa | P0 | T-016, T-008 | done | `tests/unit/test_output.py`: adds the 90 % coverage gate for `output`. Per character class; NFKC; caps and marker; `_notice` present; unknown/sensitive fields (`cipassword`, `sshkeys`, `args`, `hookscript`) dropped by model; list cap 5000 → 500 + `total`. | SR-23, SR-25, SR-29 |
| T-041 | Tests: logging redaction | qa | P0 | T-040 | done | `tests/unit/test_logsetup.py`: canary and `PVEAPIToken=` redacted from any logger; httpx at DEBUG stays silent; warnings go to stderr. | SR-21, SR-34 |
| T-043 | Tests: endpoint registry | qa | P0 | T-042 | todo | Part already covered by the Security-owned golden test `tests/security/test_registry_golden.py` + `registry.golden.json` (D-11) and `tests/unit/test_endpoints_dev.py`; QA adds only what they miss. `tests/security/test_endpoints.py`: no template matches the SR-19 denylist regexes; every placeholder has a validator; registry is immutable. | SR-05, SR-19 |
| T-049 | Tests: free-text gating | qa | P0 | T-048 | todo | `tests/unit/test_untrusted_text.py`: default config produces no free text; opt-in puts it only under `untrusted_text`, sanitized. | SR-24, SR-25 |
| T-026 | Tests: HTTP client | qa | P0 | T-017, T-005 | done (carryover → T-074) | `tests/unit/test_client.py`: 302 → one request + error; `trust_env=False` asserted; 10 MiB stream aborts with bounded bytes read; timeouts produce `timeout`; 401/403/404/500 mapping; 500 with 1 MB canary body yields no leak; GET-only retry; UPID re-validation. | SR-04, SR-06, SR-08, SR-22, SR-26, SR-29, SR-30 |
| T-027 | Tests: policy / tiers | qa | P0 | T-018 | done | `tests/unit/test_policy.py`: higher-tier dummy tools absent; direct handler call at lower tier denied with zero requests (SR-11); allowlist ranges deny before request; list filtering; missing annotations / non-`pve_` name / non-ASCII description / list-typed target rejected at registration; audit for ok/denied/error. | SR-10, SR-11, SR-12, SR-13, SR-15, SR-18, SR-31, SR-32 |
| T-047 | Suite-wide egress + canary fixtures | qa | P0 | T-005, T-017 | done | Autouse fixture in `tests/conftest.py`/`tests/fakes/`: every recorded request's scheme/host/port equals the configured base URL; all tests run with a canary secret, and stderr + audit output are scanned for the canary and `PVEAPIToken` at session end. | SR-04, SR-20, SR-21 |
| T-045 | Tests: privilege check | qa | P0 | T-044 | done | `tests/unit/test_privcheck.py`: all SR-37 verify cases (minimal OK; over-tier warning; `Permissions.Modify` exit; override; `root@pam!x` exit). Run the cases with **both PVE 8 and PVE 9** `/version` + `/access/permissions` fixtures: `VM.Monitor` flagged on 8; its absence on 9 is not an error; `Sys.Audit` on `/vms/*` or `/pool/*` flagged on 9. | SR-35, SR-37 |
| T-028 | Tests: stdio smoke | qa | P0 | T-019 | done | `tests/integration/test_stdio_smoke.py`: subprocess `initialize` + `tools/list`; every stdout line parses as JSON-RPC (also at DEBUG with an induced warning); clean non-zero exit on bad config/unreachable host; `RLIMIT_CORE` is 0; no `list_changed`/`sampling` messages; the process opens no listening socket (T-006 F-04). | SR-03, SR-33, SR-34 |
| T-030 | Security review: errors, config, auth, logging | sec | P0 | T-010, T-011, T-012, T-040, T-020, T-021, T-029, T-041 | done | `reviews/T-030.md`; blocking findings fixed. | SR-01, SR-02, SR-03, SR-14, SR-20, SR-21, SR-22 |
| T-031 | Security review: validation, endpoints, TLS, client | sec | P0 | T-013, T-014, T-017, T-042, T-022, T-023, T-026, T-043, T-047 | done | `reviews/T-031.md`; blocking findings fixed. | SR-04, SR-05, SR-06, SR-07, SR-08, SR-19, SR-26, SR-27, SR-29, SR-30 |
| T-032 | Security review: audit, output, policy, privcheck, server | sec | P0 | T-015, T-016, T-018, T-019, T-044, T-048, T-024, T-025, T-027, T-028, T-045, T-049 | done | `reviews/T-032.md`; M1 exit criteria confirmed. **Closes M1.** | SR-10–SR-15, SR-18, SR-23, SR-24, SR-25, SR-31, SR-33, SR-34, SR-37 |
| T-035 | CONFIGURATION.md | docs | P1 | T-011, T-014 | done | Every setting with defaults. Secret file is the recommended method; env var is documented as weaker (plaintext client configs, `/proc/<pid>/environ`). Warning section for `tls_insecure_skip_verify`, `confirm_destructive: client`, `include_untrusted_text`, `allow_overprivileged_token`. | SR-01, SR-03, SR-16, SR-24, SR-27, SR-37 |
| T-036 | PROXMOX_SETUP.md (least-privilege token) | docs | P1 | T-004 | done | Dedicated `mcp@pve` user; one privsep token per tier with `--expire`; ACLs on user **and** token; **path-split roles (D-04)**: guest roles on the pool with no `Sys.Audit`, `Sys.Audit` only on `/nodes/{node}`, `Datastore.Audit` only on `/storage/{id}`; roles per SR-35, including the "never" list and the `VM.Snapshot` rollback caveat (D-01.3); recommends `ca_bundle=/etc/pve/pve-root-ca.pem`. Reviewed by sec. | SR-35, SR-36 |
| T-037 | README skeleton | docs | P2 | T-019 | done | Purpose, security posture, pre-release status, install, MCP client config using a secret **file**, links. | SR-03 |
| T-038 | ARCHITECTURE.md | docs | P2 | T-019 | done | Module map, request flow (validation → policy → rate limit → confirm → endpoint registry → client → sanitize → audit), trust boundaries. | — |

T-011 settings model:
- Frozen pydantic model (`extra="forbid"`), loaded from env `PROXMOX_MCP_*` plus an optional TOML file. The config file must not be group/world-writable.
- SR-01 defaults: tier `read`, TLS verify on, `include_untrusted_text=false`, `confirm_destructive=require`.
- Base URL per SR-04 (https; no userinfo/query/fragment; path empty or `/api2/json`).
- `allowed_nodes` and `allowed_vmids` (ints + inclusive ranges).
- `ca_bundle`, optional `proxy`.
- `tls_insecure_skip_verify`, plus `i_understand_tls_risk`, which is required when the tier is above `read`.
- Timeouts per SR-30 with upper bounds; `max_response_bytes` 4 MiB; `max_list_items` 500.
- Mutation rate limits (10/min, 100/session, `0` = no mutations).
- `audit_log_path`, `allow_overprivileged_token`.
- Unknown tier fails.

T-017 client requirements:
- **HTTP stack (D-03 / T-006 F-04):** build on `httpx2`, the only HTTP stack. Remove the direct `httpx` and `respx` dependencies (`pyproject.toml`, `uv.lock`, DEPENDENCIES.md) in the same change; bound `httpx2<3`. Always pass an explicit `SSLContext`, because `httpx2`'s default context honours `SSL_CERT_FILE` and the OS trust store.
- One `httpx2.AsyncClient` with `verify=<T-014 context>`, `trust_env=False`, `follow_redirects=False` (any 3xx is an error), SR-30 timeouts, upstream concurrency semaphore (default 4).
- `request(endpoint_id, **validated)` only; paths come from the registry.
- Body is streamed with a hard cap.
- JSON + envelope validated.
- Error mapping to T-010 categories.
- Retry only for idempotent GETs on connect error (max 2).
- Any Proxmox-sourced value reused in a path (node, UPID) is re-validated, with failure logged as a security event.

T-018 policy requirements:
- `Tier` ordering.
- `@tool(tier, mutating, annotations, target_params)` requires `readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint=False`, a `pve_` name, and an ASCII literal description; it rejects list-typed target params on mutating tools.
- `register_enabled()` registers only tools ≤ tier.
- Each mutating handler re-checks the tier at call time.
- The allowlist check (including a node resolved from data) runs before any request.
- `filter_by_allowlist()` helper for list output.
- The mutating wrapper emits audit attempt/outcome, and a `pre_mutation` hook list is exposed for T-093/T-084/T-100.

T-019 startup sequence:
1. `logsetup`
2. config
3. `RLIMIT_CORE=0`
4. auth (env scrub)
5. client
6. `GET /version`
7. privcheck
8. registration summary to stderr

Also:
- `MCPServer` (`mcp` 2.x; not `FastMCP`, D-03) over stdio with a fixed tool set: no `list_changed`, no resources/prompts/sampling.
- Exception boundary returns `to_client()` only.
- `python -m proxmox_mcp` and `proxmox-mcp` work, and the server starts with zero tools.

### M2 — Read-only tools

| ID | Title | Role | Priority | Depends on | Status | Acceptance criteria | SR refs |
|----|-------|------|----------|------------|--------|---------------------|---------|
| T-050 | Tool package pattern + cluster tools | dev | P0 | T-032 | done | `tools/__init__.py` with the **fixed v1 module list** and stub modules (incl. `server_status.py`) so later tasks touch only their own file. `tools/cluster.py`: `pve_list_nodes`, `pve_get_node_status`, `pve_get_cluster_status`, using output models, allowlist filtering, annotations, `_notice`. Includes a "how to write a tool" docstring. **Also P-1 (D-12 / T-032):** `policy.register_enabled(pre_mutation=…)` appends to the default list (rate limiter always first) instead of replacing it, with a regression test. dev-m2-a, together with T-048 and T-064. | SR-13, SR-15, SR-25, SR-32 |
| T-051 | QEMU read tools | dev | P0 | T-050, T-048 | done | `tools/qemu_read.py`: `pve_list_vms` (node optional → `/cluster/resources?type=vm`, `node` re-validated), `pve_get_vm_status`, `pve_get_vm_config` (explicit field allowlist; `description` only via `untrusted_text`). List output filtered by allowlists. | SR-06, SR-12, SR-13, SR-24, SR-25 |
| T-052 | LXC read tools | dev | P0 | T-050, T-048 | done | `tools/lxc_read.py`: `pve_list_containers`, `pve_get_container_status`, `pve_get_container_config`; same rules as T-051; no `lxc.*` pass-through. | SR-06, SR-12, SR-13, SR-24, SR-25 |
| T-053 | Storage read tools | dev | P1 | T-050, T-048 | done | `tools/storage.py`: `pve_list_storage` (`comment` gated), `pve_list_storage_content` (`content` enum, list cap). | SR-07, SR-24, SR-29 |
| T-054 | Task read tools | dev | P0 | T-050, T-048 | done | `tools/tasks.py`: `pve_list_tasks` (limit ≤ 500, allowlist-filtered), `pve_get_task_status` (`exitstatus` sanitized), `pve_get_task_log` (≤ 200 lines, `start`/`limit` required; lines only with `include_untrusted_text`, otherwise metadata + notice). UPID node must equal `node`. | SR-07, SR-13, SR-24, SR-29 |
| T-055 | `pve_list_snapshots` | dev | P1 | T-050, T-048 | done | `tools/snapshots.py`: `pve_list_snapshots(node, guest_type, vmid)`; `current` marked; descriptions gated. | SR-07, SR-24, SR-25 |
| T-064 | `pve_server_status` | dev | P1 | T-050 | done | `tools/server_status.py`: version, tier, `tls_verify`, confirm mode, untrusted-text flag, allowlist summary, rate-limit settings. No secrets, no token secret, no Proxmox call needed. | SR-14, SR-27 |
| T-056 | Tests: cluster tools | qa | P0 | T-050 | done | `tests/tools/test_cluster.py`: happy path, upstream errors, hostile node data, allowlist filtering, exact registry paths. | SR-13, SR-25 |
| T-057 | Tests: QEMU read | qa | P0 | T-051 | done | `tests/tools/test_qemu_read.py`: SR-25 dropped fields; out-of-allowlist → zero requests; SR-13 filtering with count; malicious `node` from `/cluster/resources` → no further request (SR-06). | SR-06, SR-12, SR-13, SR-25 |
| T-058 | Tests: LXC read | qa | P0 | T-052 | done | `tests/tools/test_lxc_read.py`: as T-057. | SR-06, SR-12, SR-13, SR-25 |
| T-059 | Tests: storage | qa | P1 | T-053 | done | `tests/tools/test_storage.py`: storage ID corpus, enum, cap, `comment` gated. | SR-07, SR-24, SR-29 |
| T-060 | Tests: tasks | qa | P0 | T-054 | done | `tests/tools/test_tasks.py`: malformed / mismatched UPID; 200-line cap; log gated by default; allowlist filtering. | SR-07, SR-13, SR-24, SR-29 |
| T-061 | Tests: snapshot read | qa | P1 | T-055 | done | `tests/tools/test_snapshots_read.py`: both guest types; invalid `guest_type`; gated descriptions. | SR-07, SR-24 |
| T-067 | Tests: server status | qa | P1 | T-064 | done | `tests/tools/test_server_status.py`: `tls_verify` false when insecure; canary absent; no HTTP requests. | SR-27 |
| T-069 | Remove duplicate startup warnings (T-030 D-1) | dev | P2 | T-032 | done | Each `security_warnings()` entry reaches stderr once: drop the config-logger copy and keep the direct banner from `server.py` (D-08). Test asserts one occurrence. [`config.py`] | SR-27, SR-34 |
| T-070 | Scrub env secret at the start of `main` (T-030 D-2) | dev | P2 | T-032 | done | `PROXMOX_MCP_TOKEN_SECRET` is read and removed from `os.environ` before settings load; `auth.py` keeps the single `get_secret_value()` (D-05, grep gate count == 1). Test: env var absent after `main` starts, even when config fails. [`auth.py`, `server.py`, `__main__.py`] | SR-03, SR-20 |
| T-071 | `wakeonlan` endpoint denylist entry (T-031 Part D) | dev | P2 | T-032 | done | Add `wakeonlan` to the method-aware denylist in `endpoints.py`; unit test; golden file unchanged or regenerated with **Security sign-off** (D-11). [`endpoints.py`, `tests/security/registry.golden.json`] | SR-19 |
| T-072 | Client CL-2: refuse non-finite floats | dev | P3 | T-032 | done | `parse_float` refuses results that are `inf`/`nan` (`1e999`); test. [`client.py`] | SR-29 |
| T-073 | Grep gate: `model_config\[` | dev | P3 | T-032 | done | Add `model_config\[` to the OB-1 grep gate next to `model_rebuild` (T-031 Part D); gate self-test. [`scripts/grep_gates.sh`] | SR-23 |
| T-074 | QA carryovers from M1 | qa | P1 | T-032 | done | (1) Remove or justify any remaining `xfail` markers (T-030/T-031 Part D). (2) T-026: time-bounded CL-1 test (unterminated 2 MiB string parses or fails in well under a second) and the V-4 fullwidth-node test. (3) Regression test for P-1 if not delivered in T-050. [`tests/unit/`] | SR-22, SR-29 |
| T-075 | CONFIGURATION.md follow-up | docs | P1 | T-032 | done | (1) `ca_bundle` and `proxy` are **file-only** (D-09): fix the "Env" column (currently "yes"). (2) `proxy` accepts **`http://` only** (CONNECT tunnel); fix the `https://` mention. (3) Document the startup warnings for CA path / proxy. (4) Privilege-check severities from D-10/D-11 in the `allow_overprivileged_token` section: REFUSE (overridable) vs WARN vs always refused. [`docs/CONFIGURATION.md`] | SR-26, SR-37 |
| T-076 | PROXMOX_SETUP.md §12 follow-up | docs | P1 | T-032 | done | §12 states D-10/D-11 severities (REFUSE / WARN / never overridable) and the PC-1 rule that `Sys.Audit` on `/` is refused (inherited by every guest); `SDN.Audit`/`Mapping.Audit` only warn; recommend the custom roles over `PVEAuditor`. Keep unverified PVE 9 items flagged for T-135. [`docs/PROXMOX_SETUP.md`] | SR-35, SR-37 |
| T-077 | Optional policy targets + task guest allowlist (D-14) | dev | P1 | T-050 | done | Optional node/VMID targets checked in policy; a task's guest ID is checked against `allowed_vmids`. | SR-12 |
| T-078 | Parallel test run (pytest-xdist) | dev | P2 | T-005 | done | Test step runs in parallel. | — |
| T-079 | Test audit (D-15) | qa | P1 | T-062 | done | `docs/qa/TEST_AUDIT.md`. | — |
| T-062 | Prompt-injection / output-safety suite | qa | P0 | T-051, T-052, T-053, T-054, T-055, T-008 | done | `tests/security/test_untrusted_output.py`: every read tool fed the hostile corpus; no SR-23 code points; caps; markers in every free-text field absent by default (SR-24); `_notice` present; second-order path injection blocked (SR-06). | SR-06, SR-23, SR-24, SR-25, SR-29 |
| T-068 | MCP surface tests (read tier) | qa | P0 | T-050–T-055, T-064 | done | `tests/security/test_mcp_surface.py`: annotations per tool vs expectation table; golden `tools/list` snapshot (names, descriptions, schemas); descriptions ASCII; `tools/list` identical across two configs; no `list_changed`/`sampling`; resources/prompts empty. Extended by T-111. | SR-10, SR-15, SR-32, SR-33 |
| T-063 | Opt-in live PVE harness | qa | P2 | T-050 | todo | `tests/integration/live/`: skipped unless `PROXMOX_MCP_LIVE=1`; read smoke; role-setup script per T-036. | SR-35, SR-36 |
| T-065 | Security review: M2 | sec | P0 | T-051–T-064, T-062, T-068 | done (carryover → T65-9) | `reviews/T-065.md`: field allowlists, gating, per-tool privileges, surface golden approved. **Closes M2.** | SR-06, SR-12, SR-13, SR-15, SR-23, SR-24, SR-25, SR-32, SR-33 |
| T-066 | TOOLS.md — read tier | docs | P1 | T-051–T-055, T-064 | done | Per tool: purpose, params, endpoint, SR-35 privilege, output, truncation, untrusted-text behaviour. | SR-24, SR-35 |

### M3 — Lifecycle tools + async task tracking

| ID | Title | Role | Priority | Depends on | Status | Acceptance criteria | SR refs |
|----|-------|------|----------|------------|--------|---------------------|---------|
| T-093 | ~~`ratelimit.py` mutation rate limit~~ folded into T-018: `MutationRateLimiter` lives in `policy.py` and is the default `pre_mutation` hook | dev | P0 | T-018, T-011 | folded → T-018 | Sliding window (default 10/min) plus session budget (100), configurable; `0` means no mutations. Excess calls are rejected with `rate_limited` before any request and audited. Injectable clock. Registered via the policy `pre_mutation` hook. | SR-17, SR-31 |
| T-084 | `guards.py` per-guest lock + concurrency cap | dev | P1 | T-018, T-050 (P-1) | done | One in-flight mutation per (node, vmid); global mutating-call cap (`max(1, min(4, max_concurrent_requests - 1))`, T-099); conflicts produce `PolicyDenied` + audit. Lock is released on error/timeout. Uses the `pre_mutation` hook (appended after the rate limiter, P-1). | SR-30 |
| T-080 | Task tracker + `pve_wait_for_task` | dev | P0 | T-054 | done | `task_tracker.py`: `TaskRef`; `await_task(ref, timeout_s)` with default 60 and cap 300 (D-02 Q5); fixed interval ≥ 1 s; returns the current status on timeout; no unbounded loops. Returned UPIDs re-validated. Adds `pve_wait_for_task` to `tools/tasks.py` (read tier) and updates the T-068 golden. | SR-06, SR-30 |
| T-081 | QEMU power tools | dev | P0 | T-080, T-051 | done | `tools/qemu_power.py`: `pve_start_vm`, `pve_shutdown_vm` (`forceStop=0` and timeout hard-coded), `pve_stop_vm` (`destructiveHint=true`), `pve_reboot_vm`. `lifecycle` tier; scalar targets; explicit body mapping; `TaskRef` + optional `wait`. | SR-09, SR-11, SR-12, SR-15, SR-18, SR-31 |
| T-082 | LXC power tools | dev | P0 | T-080, T-052 | done | `tools/lxc_power.py`: `pve_start_container`, `pve_shutdown_container`, `pve_stop_container` (`destructiveHint=true`), `pve_reboot_container`. As T-081. | SR-09, SR-11, SR-12, SR-15, SR-18, SR-31 |
| T-083 | `pve_create_snapshot` | dev | P0 | T-080, T-055 | done | In `tools/snapshots.py`: `(node, guest_type, vmid, snapname, description?)`; `vmstate` not offered; description ≤ 1024 chars, controls stripped; `lifecycle` tier (D-01.3). | SR-07, SR-09, SR-18, SR-31 |
| T-094 | Tests: rate limit | qa | P0 | T-018 | done | Independent QA tests of `MutationRateLimiter` in `policy.py` (T-018; dev tests exist in `test_policy_dev.py`), `tests/unit/test_ratelimit.py`: limit 3/min with fake clock → 4th rejected with zero requests; allowed after advance; session budget; `0` blocks all; audit outcome `rate_limited`. | SR-17 |
| T-089 | Tests: guards | qa | P1 | T-084 | done | `tests/unit/test_guards.py`: concurrent same-guest → one denied; cap; release on error. | SR-30 |
| T-085 | Tests: task tracker | qa | P0 | T-080 | done | `tests/unit/test_task_tracker.py`: never-completing task with fake clock returns `running` after max time with ≤ max/interval polls; failure `exitstatus`; cap enforced; bad UPID from upstream rejected. | SR-06, SR-30 |
| T-086 | Tests: QEMU power | qa | P0 | T-081 | done | `tests/tools/test_qemu_power.py`: absent at `read`; SR-11 direct-call denial; allowlist; extra arg `skiplock` → validation error with no request; exact body key set; annotations; audit attempt + outcome with UPID. | SR-09, SR-10, SR-11, SR-12, SR-15, SR-18, SR-31 |
| T-087 | Tests: LXC power | qa | P0 | T-082 | done | `tests/tools/test_lxc_power.py`: as T-086. | SR-09, SR-10, SR-11, SR-12, SR-15, SR-18, SR-31 |
| T-088 | Tests: create snapshot | qa | P0 | T-083 | done | `tests/tools/test_snapshots_create.py`: name corpus incl. `current`; no `vmstate` in body; description cap; tier gating; audit. | SR-07, SR-09, SR-31 |
| T-090 | Security review: M3 | sec | P0 | T-080–T-089, T-094 | done | `reviews/T-090.md`: tier gating, audit completeness, bounded waits, rate limit, hard-coded flags. **Closes M3.** | SR-09, SR-11, SR-17, SR-18, SR-30, SR-31 |
| T-091 | TOOLS.md — lifecycle tier | docs | P1 | T-081, T-082, T-083 | done | Lifecycle section; hard-stop warning; snapshot privilege caveat (D-01.3). | SR-15, SR-35 |
| T-092 | AUDIT_LOG.md | docs | P1 | T-015, T-018 | done | Record schema, examples, outcomes incl. `declined`/`rate_limited`, file perms, retention, never-logged list. | SR-31 |
| T-095 | Security follow-ups from the M2 review (T65-2, -4, -7, -10) | dev | P1 | T-065 | done | T65-2: duplicate `current` snapshot entries fail closed. T65-4: duplicate JSON object keys rejected in the client; remove its strict xfail. T65-7: `locate_guest` raises on more than one matching row; **must land before T-081**. T65-10: schema-visible caps on M3 mutation outputs. Review: `docs/security/reviews/T-065.md`. | SR-05, SR-06, SR-12, SR-23, SR-25 |
| T-096 | PM backlog: M2 close, M3 open, wave table | pm | P0 | T-065 | done | Reconcile `docs/TASKS.md` with D-16, D-17 and the git log; M3 wave table; follow-up rows. Owned by the PM only. | — |
| T-097 | Mutation prerequisites | dev | P0 | T-080, T-084 | done | Audit UPID, tier-bound requests, `outcome_unknown`, pinned shutdown/reboot timeout; Security approved. | SR-09, SR-11, SR-31 |
| T-098 | Refuse unknown tool arguments | dev | P0 | T-097 | done | `reviews/T-090.md` §1. | SR-09 |
| T-099 | M3 gate findings F-1, F-2 | dev | P0 | T-098 | done | Unchecked calls refused; mutation cap leaves one connection free (`reviews/T-090.md` §7). | SR-09, SR-30 |
| T65-8 | Grep gate or source test: `src/` never mentions `create_message`, `*_list_changed` or sampling (backs the T-068 session test) | qa | P2 | T-068 | done | Tied to T-111. Review: `docs/security/reviews/T-065.md`. | SR-33 |
| T65-9 | T-043 unit test: `forbidden_matches("/nodes/{node}/wakeonlan", m)` is non-empty for every method | qa | P2 | T-043 | todo | Review: `docs/security/reviews/T-065.md`. Carried into M4 (D-18); the golden test's forbidden-segment list does not replace this per-method unit test. | SR-19 |

### M4 — Destructive tools

| ID | Title | Role | Priority | Depends on | Status | Acceptance criteria | SR refs |
|----|-------|------|----------|------------|--------|---------------------|---------|
| T-100 | `confirm.py` elicitation confirmation | dev | P0 | T-019 | in-progress | `pre_mutation` hook for `destructive` tools. If the client advertises elicitation, send a server-authored prompt containing only the tool name + validated identifiers (no Proxmox text); accept → proceed; decline/cancel → no request, audit `declined`. If the client lacks elicitation: `confirm_destructive=require` (default) refuses; `client` proceeds and a WARNING is logged at startup. No sampling. Added to `pre_mutation` by appending (P-1; relies on the fix in T-050). **D-18 / T-090 §10:** the confirmation wait is bounded (a pending prompt holds the guest lock and one mutation slot); a timeout sends no request and is audited; a hook never suspends between taking something and returning its `Release`. | SR-16, SR-31, SR-33 |
| T-116 | `target_guard.py` echo-string guard | dev | P1 | T-013 | in-progress | Canonical target string per action (e.g. `delete vm 105 on pve1`); exact match against `confirm`, otherwise a `validation` error. Docstrings and descriptions state it is a wrong-target guard, **not** a security control (D-02 Q2). | — (D-02) |
| T-101 | Snapshot rollback + delete | dev | P0 | T-090, T-100, T-116, T-083 | todo | In `tools/snapshots.py`: `pve_rollback_snapshot` (`start=0` hard-coded), `pve_delete_snapshot` (no `force`); `guest_type`; `destructive` tier; `destructiveHint`; elicitation + echo guard; `TaskRef`. **D-18:** the pre-review rules C-1 to C-25 (`reviews/T-090-prereview.md`) and the M4 pre-review apply. A returned task is bound with `TaskRef.from_upstream` and recorded before any wait; a synchronous change still reports `outcome_unknown` (G-6). | SR-09, SR-15, SR-16, SR-18, SR-31 |
| T-102 | `pve_delete_vm` | dev | P0 | T-090, T-100, T-116 | todo | `tools/qemu_destroy.py`: pre-check stopped; `purge=0`, `destroy-unreferenced-disks=0` hard-coded; protection respected; elicitation + echo guard. **D-18:** the pre-review rules C-1 to C-25 (`reviews/T-090-prereview.md`) and the M4 pre-review apply. A returned task is bound with `TaskRef.from_upstream` and recorded before any wait; a synchronous change still reports `outcome_unknown` (G-6). | SR-09, SR-15, SR-16, SR-18, SR-31 |
| T-103 | `pve_delete_container` | dev | P0 | T-090, T-100, T-116 | todo | `tools/lxc_destroy.py`: as T-102. **D-18:** the pre-review rules C-1 to C-25 (`reviews/T-090-prereview.md`) and the M4 pre-review apply. A returned task is bound with `TaskRef.from_upstream` and recorded before any wait; a synchronous change still reports `outcome_unknown` (G-6). | SR-09, SR-15, SR-16, SR-18, SR-31 |
| T-104 | `pve_update_vm_config` | dev | P1 | T-090, T-100, T-116 | todo | `tools/qemu_config.py`: never touches `protection` (D-06); `delete=` values checked against the key allowlist (D-11 E-1); typed params only (`name`, `description`, `tags`, `onboot`, `cores`, `sockets`, `memory`, `balloon`) with bounds; optional `digest`; sync `PUT`; elicitation; audit lists the changed key names (not values of free text). **D-18:** the pre-review rules C-1 to C-25 (`reviews/T-090-prereview.md`) and the M4 pre-review apply. A returned task is bound with `TaskRef.from_upstream` and recorded before any wait; a synchronous change still reports `outcome_unknown` (G-6). **D-18 / I-1:** the SDK JSON-pre-parses optional strings (`null` becomes "not given", JSON-looking text is refused); decide and test this before text can be set or cleared. | SR-09, SR-16, SR-18, SR-31 |
| T-105 | `pve_update_container_config` | dev | P1 | T-090, T-100, T-116 | todo | `tools/lxc_config.py`: `description`, `tags`, `onboot`, `cores`, `memory`, `swap` only. `hostname`/`nameserver`/`searchdomain` are **excluded** (they need `VM.Config.Network`, D-04). As T-104. **D-18:** the pre-review rules C-1 to C-25 (`reviews/T-090-prereview.md`) and the M4 pre-review apply. A returned task is bound with `TaskRef.from_upstream` and recorded before any wait; a synchronous change still reports `outcome_unknown` (G-6). **D-18 / I-1:** the SDK JSON-pre-parses optional strings (`null` becomes "not given", JSON-looking text is refused); decide and test this before text can be set or cleared. | SR-09, SR-16, SR-18, SR-31 |
| T-106 | Tests: elicitation | qa | P0 | T-100 | todo | `tests/unit/test_confirm.py`: SR-16 cases (a) accept, (b) decline → no request + `declined`, (c) no capability + default → refused, (d) `client` mode; prompt contains no marker from mocked Proxmox data; no `sampling/createMessage`. Also the bounded confirmation wait: timeout → no request, audited, guest lock and slot released. | SR-16, SR-31, SR-33 |
| T-117 | Tests: echo guard | qa | P1 | T-116 | todo | `tests/unit/test_target_guard.py`: exact match only (case, whitespace, Unicode lookalikes rejected). | — (D-02) |
| T-107 | Tests: snapshot rollback/delete | qa | P0 | T-101 | todo | `tests/tools/test_snapshots_destructive.py`: tier gating, elicitation required, traversal `snapname` rejected, no `force`/`start=1` in body. | SR-07, SR-09, SR-16 |
| T-108 | Tests: delete VM/CT | qa | P0 | T-102, T-103 | todo | `tests/tools/test_destroy.py`: running guest → no DELETE; exact query params; protection error mapped; allowlist; decline → no request. | SR-09, SR-12, SR-16 |
| T-109 | Tests: VM config update | qa | P1 | T-104 | todo | `tests/tools/test_qemu_config.py`: `args`, `hookscript`, `hostpci0`, `protection`, `delete` inexpressible (extra = validation error); bounds; digest; exact body keys. Also the SDK pre-parse decision of T-104 (`null` and JSON-looking text). | SR-09 |
| T-110 | Tests: CT config update | qa | P1 | T-105 | todo | `tests/tools/test_lxc_config.py`: `mp0`, `features`, `lxc.*`, `unprivileged`, `hostname`, `nameserver`, `searchdomain` inexpressible; as T-109. Also the SDK pre-parse decision of T-105. | SR-09 |
| T-111 | Golden tier matrix + full surface | qa | P0 | T-101–T-105, T-068 | todo | `tests/security/test_tier_matrix.py`: registered names per tier equal `tests/fixtures/tier_tools.json` (17 / 26 / 32); annotation table for all 32; golden `tools/list` updated; every mutating target param scalar; no config-mutation tool. **D-18:** surface golden and tier matrix cover `destructive`; SR-09 verify steps 1 to 5 run for every new tool. | SR-10, SR-14, SR-15, SR-18, SR-32 |
| T-112 | Abuse-case suite | qa | P0 | T-101–T-105, T-018 | todo | `tests/security/test_abuse_cases.py`, using threat-model scenarios: injected instruction in a description followed by a destructive call → elicitation decline blocks it; out-of-allowlist target; wrong tier; traversal IDs; rapid mutations → rate limited; second-order node injection. All blocked and audited. | SR-06, SR-11, SR-12, SR-16, SR-17 |
| T-113 | Security review: M4 | sec | P0 | T-100–T-112, T-116, T-117 | todo | `reviews/T-113.md`: elicitation flow, hard-coded flags, config key allowlists, delete pre-checks, endpoint registry vs SR-19. **Closes M4.** | SR-09, SR-16, SR-18, SR-19 |
| T-114 | TOOLS.md — destructive tier | docs | P1 | T-101–T-105 | todo | Warnings; elicitation behaviour and `confirm_destructive`; echo string described as a wrong-target guard **only** (D-02); allowlisted config keys. Also (T-090 D-2): `docs/AUDIT_LOG.md` says the refusal of a call the argument check did not see is logged, not audited. | SR-16 |
| T-115 | SECURITY.md | docs | P1 | T-100 | done | Vulnerability reporting, supported versions, security model (tiers, allowlists, elicitation, untrusted output off by default, audit, privilege check), non-goals, residual risks (D-01.3, env-var secret). | SR-16, SR-24, SR-35, SR-36 |
| T-120 | PM backlog: M3 close, M4 open, wave table | pm | P0 | T-090 | in-progress | Reconcile `docs/TASKS.md` with D-18, D-19 and the git log; D-18 follow-ups; M4 wave table. | — |

### M5 — Hardening & release

| ID | Title | Role | Priority | Depends on | Status | Acceptance criteria | SR refs |
|----|-------|------|----------|------------|--------|---------------------|---------|
| T-130 | SR traceability audit | sec | P0 | T-113 | todo | `docs/security/TRACEABILITY.md`: every SR → code + test, or documented deferral (SR-28); gaps filed and closed. | all |
| T-131 | Coverage closure | qa | P0 | T-113 | todo | ≥ 90 % line + branch on `config`, `client`, `validation`, `output`, `tools` (SR-39 set) and all core modules; gate enforced in CI. | SR-39 |
| T-132 | Extended fuzzing | qa | P1 | T-113 | todo | Long-run hypothesis fuzzing of validators, `build_path`, sanitizer, config parsing; seeds committed. | SR-05, SR-07, SR-23 |
| T-133 | Supply-chain hardening | sec | P1 | T-113 | todo | `pip-audit` clean; lock check; workflow lint (actionlint/zizmor, D-03 F-06); SBOM; license review; known-vulnerable-pin canary branch confirms the pipeline fails. Also consider a tighter bound than `mcp<3`: the argument check uses a provisional SDK interface (T-090). | SR-38, SR-39, SR-40 |
| T-134 | Leakage hardening pass | dev | P1 | T-113 | todo | Audit all raise/log sites; end-to-end canary across all 32 tools at DEBUG: no leak in output, stderr or audit. | SR-20, SR-21, SR-22 |
| T-135 | Live PVE integration run | qa | P1 | T-113, T-063 | todo | PVE 8.x + 9.x: per-tier roles from T-036; each tier's suite passes and the next tier's tools get 403 (SR-35); setup-guide script works (SR-36); `HTTPS_PROXY` ignored (SR-26); privcheck against real tokens (SR-37). **Must also verify the items flagged as unverified in `docs/PROXMOX_SETUP.md` (D-04)**: `pveum` user creation without a password; list separators in `--privs`; `acl modify --append` semantics; token privsep/expire policy; the privilege `/cluster/status` needs; the privilege LXC delete needs. Then remove the flags from the doc, or file fixes. Also (D-12 / T-031, T-032 Part D): PVE 9 `PVEAuditor` with `VM.GuestAgent.Audit` (refused as a never-list privilege?); unusual ACL paths (SDN, mappings, nested pools, >8 segments) parse in privcheck; LXC rollback with pinned `start=0` accepted on PVE 8 and 9 (if not, drop the pin for LXC only; never send `start=1`). Results in `docs/TEST_REPORT.md`. Also (D-18 / T-090 §9): HA-managed guests, a stop during a running shutdown, and the per-tier privileges on real Proxmox. | SR-26, SR-35, SR-36, SR-37 |
| T-136 | Packaging + release workflow | dev | P1 | T-113 | todo | 1.0.0; `uv build`; reproducible build check; tag-triggered release, minimal permissions, PyPI Trusted Publishing + attestations. | SR-40 |
| T-137 | Final README + quickstart + CHANGELOG | docs | P1 | T-136 | todo | Client config examples using a secret file; troubleshooting; CHANGELOG. | SR-03, SR-36 |
| T-138 | DEPLOYMENT_HARDENING.md | docs | P1 | T-113 | todo | Tier choice, one token per tier (D-01.3), allowlists, CA bundle, insecure-flag risks, audit handling, unprivileged user, client approval settings. | SR-03, SR-27, SR-35, SR-36, SR-37 |
| T-139 | Release security sign-off | sec | P0 | T-130–T-138 | todo | `reviews/T-139.md`; no open P0/P1 findings. **Closes v1.0.0.** | all |

### Post-v1 (not scheduled)

| Item | Notes | SR refs |
|------|-------|---------|
| TLS certificate fingerprint pinning (removed from T-014/T-023 by D-01.2) | Must verify the pin on the connection before any `Authorization` bytes are written; a post-response check is insufficient; `hmac.compare_digest`; integration test with a recording TLS server. | SR-28 |
| Guest suspend/resume; stop running task; `vmstate` snapshots; pool-scoped allowlists | See PLAN §6. | — |

## Parallelizable batches (from 2026-12-10, after M1 closed)

Waves group 2–4 tasks that share no files; the manager runs at most 3–4 agents.
A wave starts when the tasks it needs have landed. File ownership is in
brackets. Sec reviews write only to `docs/security/reviews/`.
Completed: M0 and M1 (waves B0–B7 of the earlier plan).

| Wave | Tasks (files owned) | Starts when / notes |
|------|---------------------|---------------------|
| **W1 — in flight + fillers** | dev-m2-a: T-050 [`tools/__init__.py`, `tools/cluster.py`, stubs, `policy.py` (P-1)] + T-048 [`output.py`] + T-064 [`tools/server_status.py`] · qa-m2: T-047 [`tests/conftest.py`, `tests/fakes/`] · manager: T-071 [`endpoints.py`, `registry.golden.json`; Security sign-off] · writer-m2: T-075, T-076 (in progress) [`docs/CONFIGURATION.md`, `docs/PROXMOX_SETUP.md`] | now |
| **W2** | T-051 [`tools/qemu_read.py`] · T-052 [`tools/lxc_read.py`] · T-054 [`tools/tasks.py`] · T-056 qa [`tests/tools/test_cluster.py`] | T-050 and T-048 landed |
| **W3** | T-053 [`tools/storage.py`] · T-055 [`tools/snapshots.py`] · T-057 qa [`test_qemu_read.py`] · T-058 qa [`test_lxc_read.py`] | W2 dev tasks landed |
| **W4 — hygiene** | T-069 [`config.py`] · T-070 [`auth.py`, `server.py`, `__main__.py`] · [T-072, T-073 done] | any time after W1 (disjoint from tool files); before T-065 |
| **W5** | T-059 qa [`test_storage.py`] · T-060 qa [`test_tasks.py`] · T-061 qa [`test_snapshots_read.py`] · T-067 qa [`test_server_status.py`] | W3 dev tasks and T-064 landed |
| **W6** | T-043 qa [`tests/security/test_endpoints.py`] · T-049 qa [`test_untrusted_text.py`] · T-074 qa [`tests/unit/`] · writer: T-007 → T-037 → T-038 [`CONTRIBUTING.md`, `README.md`, `docs/ARCHITECTURE.md`] | after T-071 for T-043; the others any time |
| **W7** | T-062 qa [`tests/security/test_untrusted_output.py`] · T-068 qa [`tests/security/test_mcp_surface.py`, golden fixture] · T-063 qa [`tests/integration/live/`] · T-066 docs [`docs/TOOLS.md`] | T-051–T-055, T-064 landed; then **T-065 (M2 gate)** |
| **Pull-forward pool** (fill free slots; none is needed for M2) | T-116 [`target_guard.py`] · T-117 qa · T-100 [`confirm.py`] · T-106 qa · T-084 [`guards.py`] · T-089 qa · T-094 qa [`test_ratelimit.py`] · T-092 docs [`AUDIT_LOG.md`] · T-115 docs [`SECURITY.md`] | T-084 and T-100 only after P-1 has landed (T-050) |

### M3 waves (from 2026-12-11, after the M2 gate; D-16, D-17)

| Wave | Tasks (role, files owned) | Starts when / notes |
|------|---------------------------|---------------------|
| **Wave 1** | T-080 dev [`task_tracker.py`, `tools/tasks.py`, golden update] · T-084 dev [`guards.py`] · T-094 qa [`tests/unit/test_ratelimit.py`] · T-095 dev [M2 follow-ups T65-2/-4/-7/-10] · security pre-review (sec, writes only `docs/security/reviews/`) | now. T65-7 lands before T-081. T65-3 decision before T-080 merges |
| **Wave 2** | T-081 dev [`tools/qemu_power.py`] · T-082 dev [`tools/lxc_power.py`] · T-083 dev [`tools/snapshots.py`] · T-085 qa [`tests/unit/test_task_tracker.py`] · T-089 qa [`tests/unit/test_guards.py`] · T-092 docs [`docs/AUDIT_LOG.md`] | Wave 1 dev tasks (T-080, T-084, T-095) landed |
| **Wave 3** | T-086 qa [`tests/tools/test_qemu_power.py`] · T-087 qa [`tests/tools/test_lxc_power.py`] · T-088 qa [`tests/tools/test_snapshots_create.py`] · T-091 docs [`docs/TOOLS.md`] | Wave 2 dev tasks landed |
| **Then** | QA Lead audit of the M3 tests (D-15, `docs/qa/TEST_AUDIT.md`), then **T-090 (M3 gate)** | T-090 needs T-080–T-089 and T-094 |

T65-3 was ruled on by Security on 2026-12-11 and is implemented as part of T-080.

### M4 waves (from 2026-12-11, after the M3 gate; D-18, D-19)

Integration branch: `m4`. M5 does not start without user direction (D-19).

| Wave | Tasks (role, files owned) | Starts when / notes |
|------|---------------------------|---------------------|
| **Wave 1** | T-100 dev [`confirm.py`] · T-116 dev [`target_guard.py`] · T-115 docs [`SECURITY.md`] · security pre-review (sec, writes only `docs/security/reviews/`) | in progress; T-115 merged (8830764) |
| **Wave 2** | T-101 dev [`tools/snapshots.py`] · T-102 dev [`tools/qemu_destroy.py`] · T-103 dev [`tools/lxc_destroy.py`] · T-104 dev [`tools/qemu_config.py`] · T-105 dev [`tools/lxc_config.py`] · T-106 qa [`tests/unit/test_confirm.py`] · T-117 qa [`tests/unit/test_target_guard.py`] | Wave 1 landed. At most 3–4 agents at a time |
| **Wave 3** | T-107 qa [`tests/tools/test_snapshots_destructive.py`] · T-108 qa [`tests/tools/test_destroy.py`] · T-109 qa [`tests/tools/test_qemu_config.py`] · T-110 qa [`tests/tools/test_lxc_config.py`] · T-114 docs [`docs/TOOLS.md`, `docs/AUDIT_LOG.md`] · T65-9 qa [`tests/security/test_endpoints.py`] | Wave 2 dev tasks landed |
| **Wave 4** | T-111 qa [`tests/security/test_tier_matrix.py`, fixtures] · T-112 qa [`tests/security/test_abuse_cases.py`] · QA Lead audit of the M4 tests (D-15) · then **T-113 (M4 gate)** | Wave 3 landed |

Open M2 leftovers outside the M4 waves: T-043 (apart from T65-9), T-049, T-063
(needed by T-135).

Later milestones (M5):

| Batch | Tasks (files owned) | Notes |
|-------|---------------------|-------|
| **B16** | T-130 sec · T-131 qa · T-132 qa · T-134 dev [`src/` raise/log sites] · T-136 dev [`pyproject.toml`, `.github/workflows/release.yml`] · T-138 docs | T-133 runs after T-136 (shared release workflow) |
| **B17** | T-133 sec · T-135 qa · T-137 docs | then **T-139 (sign-off)** |

## SR coverage matrix

Columns: dev = implementing task(s); qa = verifying test task(s); sec/docs =
review or documentation task(s). All rows also fall under T-130 and T-139.

| SR | Title | dev | qa | sec / docs |
|----|-------|-----|----|------------|
| SR-01 | Secure defaults | T-011 | T-020 | T-030, T-035 |
| SR-02 | Secret/config file permissions | T-011, T-012 | T-020, T-021 | T-030 |
| SR-03 | Env secret scrub, RLIMIT_CORE, no subprocess | T-012, T-019, T-009 | T-021, T-028 | T-030, T-035, T-037, T-137, T-138 |
| SR-04 | Fixed validated base URL | T-011, T-017 | T-020, T-026, T-047 | T-031 |
| SR-05 | Static registry + single URL builder | T-013, T-042, T-017, T-009 | T-022, T-043, T-132 | T-031 |
| SR-06 | Validate Proxmox-sourced path values | T-017, T-051, T-052, T-080 | T-026, T-057, T-058, T-062, T-085, T-112 | T-031, T-065 |
| SR-07 | Identifier validators | T-013, T-053–T-055, T-083 | T-022, T-059–T-061, T-088, T-107, T-132 | T-031 |
| SR-08 | No redirects | T-017 | T-026 (infra T-005) | T-031 |
| SR-09 | Strict schemas, hard-coded flags | T-013, T-081–T-083, T-101–T-105 | T-022, T-086–T-088, T-107–T-110 | T-090, T-113 |
| SR-10 | Tier gating at registration | T-018 | T-027, T-068, T-086, T-111 | T-032 |
| SR-11 | Tier re-check at call time | T-018, T-081, T-082 | T-027, T-086, T-112 | T-032, T-090 |
| SR-12 | Allowlists on every call | T-011, T-018, T-051, T-052, T-081, T-082 | T-027, T-057, T-058, T-086, T-108, T-112 | T-032, T-065 |
| SR-13 | Allowlists filter read output | T-018, T-050–T-052, T-054 | T-027, T-056–T-058, T-060 | T-065 |
| SR-14 | Tier/allowlists startup-only | T-011, T-019, T-064 | T-020, T-111 | T-030 |
| SR-15 | MCP tool annotations | T-018, T-050, T-081, T-082, T-101–T-103 | T-027, T-068, T-086, T-111 | T-065, T-091 |
| SR-16 | Elicitation confirmation | T-100, T-011, T-101–T-105 | T-106, T-107, T-108, T-112 | T-113, T-035, T-114, T-115 |
| SR-17 | Mutation rate limit | T-018, T-011 | T-094, T-112 | T-090 |
| SR-18 | Single-target mutations | T-018, T-081–T-083, T-101–T-105 | T-027, T-086, T-087, T-111 | T-090, T-113 |
| SR-19 | No passthrough/exec/console | T-042 | T-043 | T-031, T-113, T-007 |
| SR-20 | SecretStr, single unwrap | T-012, T-009 | T-021, T-047 | T-030, T-134 |
| SR-21 | Logging hygiene | T-040 | T-041, T-047 | T-030, T-134 |
| SR-22 | Sanitized client errors | T-010, T-017, T-019 | T-029, T-026 | T-030, T-134 |
| SR-23 | String sanitization | T-016 | T-025, T-062, T-132 | T-032 |
| SR-24 | Free-text opt-in | T-048, T-011, T-051–T-055 | T-049, T-059–T-062 | T-032, T-035, T-066, T-115 |
| SR-25 | Structured labelled output | T-016, T-048, T-050–T-052 | T-025, T-049, T-057, T-062 | T-065 |
| SR-26 | Hardened HTTP client | T-014, T-017 | T-023, T-026, T-135 | T-031 |
| SR-27 | Loud insecure TLS | T-011, T-014, T-015, T-064 | T-020, T-023, T-067 | T-031, T-035, T-138 |
| **SR-28** | **Certificate pinning** | **deferred post-v1 (D-01.2)** | — | — |
| SR-29 | Response size caps | T-016, T-017, T-053, T-054 | T-025, T-026, T-059, T-060, T-062 | T-031 |
| SR-30 | Timeouts, bounded waits | T-011, T-017, T-080, T-084 | T-020, T-026, T-085, T-089 | T-031, T-090 |
| SR-31 | Audit log | T-015, T-018, T-100, mutating tools | T-024, T-086–T-088, T-094, T-106 | T-032, T-092 |
| SR-32 | Static tool descriptions | T-018, T-050 | T-027, T-068, T-111 | T-065 |
| SR-33 | Fixed tool set, no sampling | T-019, T-100 | T-028, T-068, T-106 | T-032, T-065 |
| SR-34 | stdout reserved | T-002, T-040, T-019 | T-028, T-041 | T-032, T-007 |
| SR-35 | Minimum privileges per tier | T-044 (table) | T-045, T-135 | T-036, T-066, T-091, T-115, T-138 |
| SR-36 | Dedicated expiring tokens | — (docs-only) | T-063, T-135 | T-036, T-115, T-137, T-138 |
| SR-37 | Startup over-privilege check | T-044, T-019, T-011 | T-045, T-135 | T-032, T-035, T-138 |
| SR-38 | Dependency control | T-001, T-009 | (CI check in T-009) | T-006, T-133, T-003, T-039 |
| SR-39 | CI security gates | T-002, T-009 | T-131 | T-006, T-133 |
| SR-40 | CI/release hardening | T-002, T-009, T-136 | (workflow lint in T-009) | T-006, T-133 |

**SRs without full dev + qa coverage:**
- **SR-28** has no v1 task. It is deferred by D-01.2 and listed in Post-v1.
- **SR-36** is documentation plus integration only. No code is needed; it is verified by T-135.
- **SR-38** and **SR-40** are verified by CI checks (T-009) and sec reviews (T-006, T-133), not by `tests/`.
