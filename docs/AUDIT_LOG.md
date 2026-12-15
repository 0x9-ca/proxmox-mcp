# Audit log

The server writes one JSON object per line for every call to a **mutating** tool
(`lifecycle` or `destructive` tier). Read calls are not audited. The mutating tools
are listed under [Lifecycle tools](TOOLS.md#lifecycle-tools) and
[Destructive tools](TOOLS.md#destructive-tools).

## Destination

| `audit_log_path` | Records go to |
|---|---|
| unset (default) | stderr only; they are mixed with log lines, and keeping them is up to the MCP client |
| set | that file only, not stderr |

Nothing is ever written to stdout.

## Records

A call that passes every policy check writes an `attempt` record before the
handler runs, then an `outcome` record with the same `correlation_id`. A call
refused by policy writes a single `outcome` record. Every key is always present,
`null` when unknown.

With MCP protocol 2026-07-28 or later, confirming a destructive call takes two
calls. The first puts the question to the client and writes one
`confirmation_requested` record (`outcome` is `null`); nothing is sent to
Proxmox. If that record cannot be written, no question is put. The client's
answer is a second call with its own `correlation_id` and records. A question
that is never answered leaves only the `confirmation_requested` record.

| Key | Value |
|---|---|
| `ts` | UTC, ISO 8601, milliseconds, `Z` |
| `event` | `attempt`, `outcome` or `confirmation_requested` |
| `correlation_id` | Also in the client error and the stderr log |
| `tool`, `tier` | Tool name; `lifecycle` or `destructive`. Both are `unknown` for a call to an unregistered tool name |
| `target` | For example `node=pve1 vmid=100` |
| `args` | Validated identifier arguments only: node, VMID, snapshot, storage, pool, guest type, task ID. For a configuration update also `changed`: the names of the keys, never their values |
| `token_id` | API token ID (`user@realm!name`), never the secret |
| `outcome` | `null` on `attempt`; otherwise see below |
| `error_code` | Error code of a failed or refused call |
| `upid` | Proxmox task ID, once Proxmox has returned a valid one for this target. On every later `outcome`, including `error` and cancellation |
| `http_status` | HTTP status of the Proxmox change request, if it was answered, on success too. If no change request was answered, the status of the failed request, if any |
| `duration_ms` | Attempt to outcome; `null` on `attempt` and on single refusal records |
| `confirmation` | On the `attempt` and `outcome` of a destructive call that went ahead: `elicitation` (approved through the server's question) or `client` (`confirm_destructive = client` and a client that cannot be asked). Otherwise `null` |
| `tls_verify` | `false` when `tls_insecure_skip_verify` is set |

## Outcomes

| `outcome` | Meaning | `error_code` examples |
|---|---|---|
| `success` | The handler returned a result. For a task-starting tool this means Proxmox **accepted** the task, not that the task succeeded; check the `upid`. | none |
| `error` | Anything else that failed: Proxmox error, timeout, cancellation (no code), internal error. This does **not** say that nothing changed; see below. | `upstream_timeout`, `upstream_error` |
| `denied` | Server policy refused: tier (also a tool attempting a request above its own tier), node/VMID allowlist, an unknown argument to a mutating tool (its name and value are not recorded), a `confirm` string that does not match the target (not recorded either), a configuration update with nothing to change, the [concurrency guard](ARCHITECTURE.md#mutation-guards), or too many confirmations pending. A failed stopped or protection pre-check is also `denied`, after an `attempt` record. | `tier_not_enabled`, `target_not_allowed`, `policy_denied`, `invalid_input` |
| `declined` | A destructive call was not confirmed: declined, cancelled, not approved, no answer within 120 seconds, an unusable answer, or a client that cannot be asked while `confirm_destructive = require`. | `declined` |
| `rate_limited` | The per-minute or per-session mutation limit, or mutations disabled (limit `0`). | `rate_limited` |

A call to a tool name the server did not register writes a single `outcome` record:
`denied`, `error_code` `unknown_tool`, `tool` and `tier` both `unknown`, `args` empty. The
name that was sent is never recorded.

Calls rejected by argument validation (wrong type or format) are rejected before
policy runs and are **not** audited. A call refused because the unknown-argument
check did not run on it is logged to stderr, not audited. Neither is an answer whose `requestState`
the MCP SDK rejects (changed arguments, another server process, or older than ten
minutes). The rate limit is charged before the guard and the confirmation step,
so `declined` and guard `denied` calls use up quota, and with the two-call
confirmation one action uses two units.

When a change request may have reached Proxmox and the call still fails, the
client error says `outcome_unknown: true`. The record shows `error`, with the
`upid` and `http_status` if they are known. Check the guest and the Proxmox task
log before repeating the change.

## Examples

Generated with the real policy and audit code and stand-in tool handlers.

A successful call:

```json
{"ts":"2026-12-11T04:49:08.411Z","event":"attempt","correlation_id":"2213c8cd-50fa-450a-bfa8-c5c59fce9fa8","tool":"pve_start_vm","tier":"lifecycle","target":"node=pve1 vmid=100","args":{"node":"pve1","vmid":100},"token_id":"mcp@pve!ops","outcome":null,"error_code":null,"upid":null,"http_status":null,"duration_ms":null,"confirmation":null,"tls_verify":true}
{"ts":"2026-12-11T04:49:08.412Z","event":"outcome","correlation_id":"2213c8cd-50fa-450a-bfa8-c5c59fce9fa8","tool":"pve_start_vm","tier":"lifecycle","target":"node=pve1 vmid=100","args":{"node":"pve1","vmid":100},"token_id":"mcp@pve!ops","outcome":"success","error_code":null,"upid":"UPID:pve1:0000C530:001C6B2A:66F0A1B2:qmstart:100:mcp@pve!ops:","http_status":200,"duration_ms":0,"confirmation":null,"tls_verify":true}
```

A timeout (the `outcome` line; its `attempt` line precedes it):

```json
{"ts":"2026-12-11T04:49:08.412Z","event":"outcome","correlation_id":"dcaceeca-a8b1-48bc-8b70-a1da734a281f","tool":"pve_start_vm","tier":"lifecycle","target":"node=pve1 vmid=101","args":{"node":"pve1","vmid":101},"token_id":"mcp@pve!ops","outcome":"error","error_code":"upstream_timeout","upid":null,"http_status":null,"duration_ms":0,"confirmation":null,"tls_verify":true}
```

Refusals (no `attempt` line, no request to the target):

```json
{"ts":"2026-12-11T04:49:08.413Z","event":"outcome","correlation_id":"50c34515-fd2b-4585-9196-9d7d9a80deda","tool":"pve_start_vm","tier":"lifecycle","target":"node=pve1 vmid=999","args":{"node":"pve1","vmid":999},"token_id":"mcp@pve!ops","outcome":"denied","error_code":"target_not_allowed","upid":null,"http_status":null,"duration_ms":null,"confirmation":null,"tls_verify":true}
{"ts":"2026-12-11T04:49:08.413Z","event":"outcome","correlation_id":"39e9ade4-d2f5-402a-a9a1-7d54b519f1cc","tool":"pve_delete_vm","tier":"destructive","target":"node=pve1 vmid=100","args":{"node":"pve1","vmid":100},"token_id":"mcp@pve!ops","outcome":"declined","error_code":"declined","upid":null,"http_status":null,"duration_ms":null,"confirmation":null,"tls_verify":true}
{"ts":"2026-12-11T04:49:08.413Z","event":"outcome","correlation_id":"fe24623e-81e9-4da8-8289-de66edeb0771","tool":"pve_start_vm","tier":"lifecycle","target":"node=pve1 vmid=100","args":{"node":"pve1","vmid":100},"token_id":"mcp@pve!ops","outcome":"rate_limited","error_code":"rate_limited","upid":null,"http_status":null,"duration_ms":null,"confirmation":null,"tls_verify":true}
```

## Write failures and `audit_degraded`

- **Before the request** (`attempt`, or a refusal record): the call fails with
  `internal_error` and no change is made.
- **After the request** (`outcome`): the real result or error is returned with
  `audit_degraded: true`, so that the client does not retry a change that already
  happened. A `CRITICAL: ... AUDIT LOG WRITE FAILED` line with the correlation ID
  goes to stderr. If the call was cancelled there is no result, only the banner.

So an `attempt` with no `outcome` means the request may have been sent: the
process died, or the outcome write failed. Check the Proxmox task log.

## File permissions

- The file is created with mode `0600` (subject to the umask) and opened
  append-only. The server does not create the parent directory.
- Startup fails if the path is a symlink, is not a regular file, is owned by
  another user, or has any group or other permission bit.
- A group- or world-writable parent directory only logs a warning, but others
  could then rename or delete the log. Use a private directory
  (`mkdir -p -m 0700 ~/.local/state/proxmox-mcp`).
- This protects against other local users, not against the account running the
  server, which can edit the file. Records are not signed or `fsync`ed.

## Retention

The server never rotates, truncates or deletes the log; retention is yours to
set. It keeps the file open, so after a rename it goes on writing to the renamed
file until restarted. With `logrotate`, use `copytruncate` (which can lose
records written during the copy), or rotate while the server is stopped. Keep
rotated copies private.

## What is never logged

- The API token secret or the `Authorization` header.
- Proxmox response bodies, error text or free text (descriptions, notes, task logs).
- Tool arguments that are not identifiers, such as flags or free-text values,
  and tool output other than the `upid`.

As a second line of defence, values under secret-looking keys and recognised
secret patterns are masked, control and non-ASCII characters are stripped or
escaped, and strings are cut at 256 characters.

The log does contain node names, VMIDs, snapshot names and the token ID. Treat
it as sensitive.
