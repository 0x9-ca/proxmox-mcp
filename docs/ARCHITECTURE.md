# Architecture

proxmox-mcp is a local, stdio-only MCP server. It holds one Proxmox VE API token,
exposes a fixed set of typed tools, and translates each call into one or more
fixed Proxmox API requests. It has no network listener (charter). Threat model:
[security/THREAT_MODEL.md](security/THREAT_MODEL.md). Requirements: [security/SECURITY_REQUIREMENTS.md](security/SECURITY_REQUIREMENTS.md).

```
 MCP client (host app + LLM)                 proxmox-mcp (one local process)                  Proxmox VE
 ───────────────────────────                 ───────────────────────────────                  ──────────
   tool call  ── stdio JSON-RPC ──▶  SDK ─▶ policy ─▶ tool ─▶ endpoints ─▶ client ── HTTPS ──▶  /api2/json
   result     ◀── stdio JSON-RPC ──  output ◀─ output ◀─ tool ◀──────────── client ◀── JSON ───
                                     │
                                     └──▶ stderr (logs, startup banners)  and  audit file (mutations)
```

## Module map

All modules are in `src/proxmox_mcp/`. "SRs" are the requirements the module's
docstring says it implements.

| Module | Owns | SRs |
|---|---|---|
| `__init__.py` | Package marker and version. | — |
| `__main__.py` | `proxmox-mcp` and `python -m proxmox_mcp` entry point. Calls `server.main`, or `cli.main` when the first argument is an operator command (`doctor`, `init`, `token`, `print-client-config`); the server path never imports `cli`. | SR-34, SR-43 |
| `cli/` | The operator commands, described in [CONFIGURATION.md](CONFIGURATION.md#command-line): `doctor.py` and `online.py` (checks D-01 to D-21), `init.py`, `token_import.py` and `bundle.py`, `client_config.py`; secret intake (`intake.py`), terminal questions (`ask.py`), the secret directory and atomic writer (`files.py`), the intent file (`intent.py`, `intent_writer.py`), the fixed TOML emitter (`tomlemit.py`) and the one stdout writer (`emit.py`). No MCP tool starts them and none sends anything but `GET` to Proxmox. | SR-43 to SR-50 |
| `server.py` | Startup sequence (steps 1–9), exit codes, `RLIMIT_CORE=0`, stdio run. | SR-03, SR-14, SR-22, SR-33, SR-34, SR-37 |
| `config.py` | Frozen `Settings`: defaults, TOML file plus `PROXMOX_MCP_*` env, validation, startup warnings. | SR-01, SR-02, SR-04, SR-14, SR-16, SR-17, SR-24, SR-26, SR-27, SR-29, SR-30, SR-31, SR-37 |
| `auth.py` | API token ID, secret loading (file or env), env scrub, the only secret unwrap. | SR-02, SR-03, SR-20, SR-37 |
| `errors.py` | `ProxmoxMCPError` hierarchy, client-safe messages, correlation IDs, `to_client_error`. | SR-22 |
| `logsetup.py` | stderr-only logging, redaction filter, library log caps, uncaught-exception hooks. | SR-21, SR-34 |
| `validation.py` | Identifier types (`NodeName`, `VMID`, `StorageId`, `SnapshotName`, `PoolId`, `UPID`), `build_path`, `revalidate_upstream`. | SR-05, SR-06, SR-07 |
| `endpoints.py` | The Proxmox endpoint registry (`EndpointId`, `Endpoint`, `prepare`), parameter rules, forbidden-path denylist, `PreparedRequest`. | SR-05, SR-09, SR-19, SR-35 |
| `tls.py` | The only `ssl.SSLContext` builder: CA bundle, TLS 1.2 minimum, explicit insecure mode. | SR-26, SR-27 |
| `client.py` | `ProxmoxClient`, the only `httpx2` user: send-time re-checks (including the calling tool's tier), bounded JSON, size and timeout caps, status mapping, GET-only retries. | SR-04, SR-05, SR-06, SR-08, SR-22, SR-26, SR-29, SR-30 |
| `audit.py` | JSON-lines audit of mutating calls (`attempt`/`outcome`/`confirmation_requested`), file mode and `O_APPEND` rules, fail-closed rules. | SR-27, SR-31, SR-34 |
| `output.py` | Output sanitizer, field allowlists (`UntrustedRecord`, `ToolOutput`), free-text gating, list caps, `_notice` envelope. | SR-23, SR-24, SR-25, SR-29 |
| `pools.py` | Per-call guest and pool snapshot for `allowed_pools`, never cached. | SR-12, SR-13, SR-41 |
| `policy.py` | Tool declaration (`ToolRegistry.tool`), tier registration, the per-call policy steps, `MutationRateLimiter`, the destructive confirmation gate, `filter_by_allowlist`. | SR-10, SR-11, SR-12, SR-13, SR-15, SR-16, SR-17, SR-18, SR-22, SR-31, SR-32, SR-33 |
| `guards.py` | `MutationGuard`, the per-guest lock and global cap for mutating calls. | SR-18, SR-30 |
| `privcheck.py` | Startup over-privilege check of the token against `GET /access/permissions`. | SR-35, SR-37 |
| `tools/__init__.py` | Fixed `TOOL_MODULES` list, the production `REGISTRY`, and "How to add a tool". | SR-10, SR-32, SR-33 |
| `tools/_support.py` | `build_page` (allowlist, cap, raw re-validation), `api_client`, `tracker_for`, `upstream_records`. Not a tool module. | SR-06, SR-13, SR-25, SR-29 |
| `tools/cluster.py` | `pve_list_nodes`, `pve_get_node_status`, `pve_get_cluster_status`, `pve_list_cluster_resources`. Reference module. | SR-13, SR-15, SR-25, SR-32 |
| `tools/server_status.py` | `pve_server_status`: the server's own posture. No Proxmox request. | SR-14, SR-27 |
| `tools/qemu_read.py` | `pve_list_vms`, `pve_get_vm_status`, `pve_get_vm_config` (config allowlist), `pve_get_vm_metrics`, `pve_get_vm_pending`. | SR-06, SR-12, SR-13, SR-24, SR-25 |
| `tools/lxc_read.py` | `pve_list_containers`, `pve_get_container_status`, `pve_get_container_config` (config allowlist), `pve_get_container_metrics`, `pve_get_container_pending`. | SR-06, SR-12, SR-13, SR-24, SR-25 |
| `tools/storage.py` | `pve_list_storage`, `pve_list_storage_content`. | SR-07, SR-13, SR-24, SR-29 |
| `tools/snapshots.py` | `pve_list_snapshots`, `pve_create_snapshot`, `pve_rollback_snapshot`, `pve_delete_snapshot`. The `current` pseudo-entry is flagged `is_current`. | SR-07, SR-09, SR-16, SR-24, SR-25 |
| `tools/tasks.py` | `pve_list_tasks`, `pve_get_task_status`, `pve_wait_for_task`, `pve_get_task_log`, `pve_stop_task` (lifecycle). UPID checks before any request. | SR-06, SR-07, SR-13, SR-24, SR-29 |
| `task_tracker.py` | `TaskRef`, task status records, exit-text classification, bounded waiting and the result of task-starting tools. | SR-06, SR-24, SR-30 |
| `tools/_power.py` | Shared body of the guest power tools. Not a tool module. | SR-09, SR-18, SR-31 |
| `tools/qemu_power.py`, `tools/lxc_power.py` | Start, shutdown, stop and reboot for VMs and containers; suspend and resume for VMs only (`lifecycle` tier). | SR-09, SR-15, SR-18 |
| `tools/_destroy.py`, `tools/_config.py` | Shared pre-checks and delete body; config parameter types. Not tool modules. | SR-09, SR-16, SR-18, SR-31 |
| `tools/qemu_destroy.py`, `tools/lxc_destroy.py` | `pve_delete_vm`, `pve_delete_container`. | SR-09, SR-15, SR-16, SR-18 |
| `tools/qemu_config.py`, `tools/lxc_config.py` | `pve_update_vm_config`, `pve_update_container_config`: closed key sets. | SR-09, SR-16, SR-18, SR-31 |
| `confirm.py` | Human confirmation of destructive calls through MCP elicitation, for both protocol eras. | SR-16, SR-33 |
| `target_guard.py` | The `confirm` echo string of destructive tools: a wrong-target guard, not a security control. | (D-02) |

## Startup sequence

`server.main` runs these steps. `server.startup` runs steps 3–8 and returns a `Started`
object without touching stdio, so tests can drive it with a fake transport.

1. `logsetup.configure_logging`: stderr only, redaction, library caps, exception hooks.
   Nothing logs before this.
2. `RLIMIT_CORE` set to 0, so no core dump can hold the secret (SR-03).
3. `config.load_settings` from `--config PATH` or `$PROXMOX_MCP_CONFIG`, plus `PROXMOX_MCP_*`
   env. Unknown keys fail startup.
4. `Settings.startup_summary()` and `Settings.security_warnings()` are written directly to
   stderr, whatever the log level (D-08).
5. `auth.load_api_token`: reads the secret file or the env var, then scrubs the env var.
6. `ProxmoxClient` is created, then `GET /version`. This fails fast if Proxmox is unreachable.
7. `GET /access/permissions` goes to `privcheck.check_privileges`. Its lines go to stderr,
   and `PrivilegeReport.enforce` refuses to start when the token is over-privileged (D-10, D-11).
8. `policy.create_server` (no subscriptions bus) and `policy.register_enabled` with
   `tools.REGISTRY`. Only tools at or below the configured tier are registered (SR-10).
   `_check_fixed_surface` refuses resources or prompts (SR-33). `logsetup.ensure_redaction`
   runs again after the imports (L-3). Library use: a server from `create_server` refuses
   `add_tool` and `tool()` outside `register_enabled`, which runs once (a failed run cannot be
   retried); this breaks code that added its own tools (T-249).
9. `server.run_stdio_async()` serves MCP over stdio only. The client is closed on exit.

Failures print one line on stderr, with an error code and correlation ID, and no traceback.
Each failure class has its own `ExitCode`. The unconfigured case (no `--config`, no
`PROXMOX_MCP_*` variables) prints usage and exits before step 1.

## Tool call path

A read tool and a mutating tool follow the same path. Steps 3–5 apply only where marked.

```
MCP request
  │ 0. SDK validation: pydantic strict types on tool arguments (no coercion). Failure sends no request and is not audited.
  ▼
Policy.call (policy.py)
  │ 1. tier re-check (check_tier)                                    → TierNotEnabled
  │ 2. allowlists (check_targets): node, VMID, pool; locate_guest if needed → TargetNotAllowed
  │    [destructive] confirm echo matches the target (target_guard)     → InputValidationError
  │ 3. [mutating] pre_mutation hooks, rate limiter always first (SR-17) → RateLimited
  │    then MutationGuard: per-guest lock and concurrency cap           → PolicyDenied
  │ 4. [destructive] confirm_destructive_gate (elicitation, SR-16)    → Declined
  │ 5. [mutating] audit "attempt" record; fails closed (D-07)
  ▼
Tool handler (tools/*.py)
  │ 6. api.request(EndpointId.X, params=..., **segments)
  ▼
endpoints.prepare (endpoints.py)
  │    validate params against the endpoint's key allowlist and value rules;
  │    build_path re-validates each segment and percent-encodes it → PreparedRequest
  ▼
ProxmoxClient.send (client.py), send-time re-checks
  │ 7. type(req) is PreparedRequest and is_registered(req.endpoint); path rebuilt; SafePath checked
  │    Authorization header built for this request only (auth.authorization_header_value)
  ▼
httpx2.AsyncClient (trust_env=False, no redirects, HTTP/1.1, explicit timeouts and connection limit)
  │ 8. status mapping; body streamed with a byte cap; JSON content type; bounded JSON parse
  ▼
Tool handler, continued
  │ 9. build_page / UntrustedRecord.from_upstream: allowlist filter, cap, raw re-validation,
  │    sanitize, free text only under untrusted_text when include_untrusted_text is set
  ▼
Policy.call, continued
  │10. [mutating] audit "outcome" record; if it cannot be written, result returned with audit_degraded: true
  │    errors: to_client_error → {"error": {...}} with isError: true (SR-22)
  ▼
MCP result to the client
```

Notes:

- The handler never builds a path or a query string itself. The only route to Proxmox is
  `EndpointId` → `prepare` → `send`.
- Read calls are not audited. Only mutating calls write `attempt` and `outcome` records. A
  call refused in steps 1–4 gets one `outcome` record (`denied`, `rate_limited`, `declined`).
  A call to an unregistered tool name gets one `denied` record with the tool shown as `unknown`.
- Hook order is fixed (P-1, D-12). The built-in rate limiter is always first, and any hooks
  added with `pre_mutation=` or later run after it. All hooks run before the confirmation gate.
- The record format is in [AUDIT_LOG.md](AUDIT_LOG.md).
- Redirects are never followed, so the token cannot be sent to a second host (SR-08).

## Mutation guards

`server.startup` passes a `guards.MutationGuard` to `register_enabled` as a `pre_mutation`
hook. It refuses (`policy_denied`, audited as `denied`, no request) a mutating call when
another one in flight targets the same guest, or when the cap of
mutations is already in flight: `max(1, min(4, max_concurrent_requests - 1))`, 3 by
default, so reads keep a free connection. It never queues.

- The lock key is the VMID alone, so naming another node does not avoid it. A tool with
  no VMID target locks its node.
- A hook may return a `Release`; `Policy.call` runs it when the call ends in any way,
  including cancellation or a refusal at a later step.
- The lock covers the tool call, not the Proxmox task it starts, and is per server process.
- With handshake-era protocols the lock and slot are held while the human is asked.
- The rate limiter runs first, so a call refused by the guard has used one unit of budget.

## Trust boundaries

From [security/THREAT_MODEL.md](security/THREAT_MODEL.md) section 3.

| ID | Boundary | Distrust | Enforced in |
|---|---|---|---|
| TB1 | MCP client / LLM → server | All tool arguments are untrusted. The server, not the LLM, is the policy point. | SDK strict types; `policy.py` tier, allowlist, rate and confirmation steps; no passthrough (`endpoints.py`). |
| TB2 | Server → Proxmox API | The network is untrusted. The token goes only to a verified peer. | `tls.py` (CA bundle, hostname check, TLS 1.2+); `client.py` (fixed origin, no redirects, `trust_env=False`). Fingerprint pinning (SR-28) is deferred past v1 (D-01.2). |
| TB3 | Proxmox API → server (response data) | All response data is untrusted. Guest owners control names, descriptions, tags, notes and log lines. | `client.py` (size cap, bounded JSON, content type); `validation.revalidate_upstream` on raw values; `output.py` (allowlist, sanitizing, free-text opt-in, `_notice`). |
| TB4 | Server → MCP client (tool output) | Output enters the LLM context. It must hold no secrets and mark free text as data. | `output.py` (`untrusted_text` container, fixed notice); `errors.py` (no traceback, no upstream text); `logsetup.py` and `SecretStr` for secrets. |
| TB5 | Local OS → server | Other local users are untrusted. Same-user processes are partly trusted. | `auth.py` (secret file: regular file, owner, mode 0600/0400, `O_NOFOLLOW`, `fstat`; env scrub); `config.py` (file owner and mode, file-only TLS keys); `audit.py` (0600, `O_APPEND`, `O_NOFOLLOW`); `server.py` (`RLIMIT_CORE=0`). |
| TB6 | Build and supply chain → installed code | Packages and CI can be compromised. | `uv.lock` with hashes and `uv sync --locked`; `depsdoc`; `pip-audit`; `bandit`; `docs/DEPENDENCIES.md`. |

The token's privileges are a further boundary, enforced at startup by `privcheck.py`
(SR-35, SR-37). Least privilege for the token is set in Proxmox, by the operator.
