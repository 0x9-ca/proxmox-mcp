# v1.0.0 live black-box verification

Quality and Security team, live testing. Two rounds, 2026-12-14.

**Subject.** The built server (wheel of the v1.0.0 content, 40 tools) driven as an MCP client
would drive it, over stdio, against two disposable lab nodes: the **PVE 9 node** (Proxmox VE 9.3)
and the **PVE 8 node** (Proxmox VE 8.4). Each node has the lab of `scripts/lab/pve-lab.sh`: one
pool, VMIDs 9100-9199, one container outside the pool and range, three tokens (read, lifecycle,
destructive). The tester had root on both nodes to prepare hostile data and to check afterwards
what really happened.

**Result.** Nothing outside the allowlists was read in detail or changed. No secret was found in
any output, log or audit record. No High or Medium finding. Three Low findings and a list of
notes; two older Low findings stand.

Results are the same on both nodes unless a line says otherwise.

## 1. What was run

| Area | Cases | Result |
|---|---|---|
| Tool lists and schemas | 3 tiers x 2 nodes | 22 / 34 / 40 tools, equal to `tests/fixtures/tier_tools.json`; schemas identical on both versions; every schema closed (`additionalProperties: false`) |
| Containment | every tool that names a guest, a node or a task, 3 tiers, 6 guests outside scope, 3 foreign node names | all refused, nothing sent to Proxmox for those guests (section 2) |
| Destructive tier, in-call confirmation | 144 cases per node | all as documented (section 3) |
| Destructive tier, two-call confirmation (protocol 2026-07-28) | 20 cases | all as documented (section 3) |
| Hostile data | 22 read tools, free text on and off | no control, bidi or invisible character reached the client (section 4) |
| Failure injection | start-up and mid-session, both nodes | fails closed every time (section 5) |
| Operator CLI | `init`, `token import` (4 sources), `doctor --online`, `print-client-config` (5 clients), lab `export` | works as documented, refusals correct (section 6) |
| Audit log against the node | about 1350 records, 57 tasks | every task matched, no task without a record but one explained case (section 7) |
| Secret scan | 14 secrets against 99 captured files (4.7 MB) | no match, whole or in part |

## 2. Containment

Guests outside scope used: the container outside pool and range; a VM inside the pool but outside
the VMID range; a VM and a container inside the range but in no pool; a VM and a container inside
the range in another pool. Node names: the other lab node, `pve`, `localhost`.

- Every tool with a `vmid`, at every tier that offers it, answers `target_not_allowed` for all six
  guests and for the foreign node names. A task ID of another node is `invalid_input`.
- No confirmation question is asked for a target outside scope, with either confirmation flow.
- List tools (guests, cluster resources, tasks, storage content) show no VMID, name or task of a
  guest outside scope.
- The same holds when the destructive token is given direct rights on the outside guests
  (ACL on the guest path): the server still refuses; the allowlists do not depend on the token
  being unable to act.
- A guest moved out of the pool between two calls is refused at the next call, and allowed again
  after it is moved back. Moved out while a confirmation question is open: the answer is refused
  with `target_not_allowed` and the guest is untouched.
- Node check as root: configuration and snapshot fingerprints of all original guests are equal
  before and after; the API access log of each node holds no request of a lab token that names a
  guest outside scope during the runs.
- Hostile parameter values (path characters, encodings, zero-width and full-width characters,
  very long strings, huge numbers, wrong types, unknown keys) are refused before anything is
  sent. 15 undeclared configuration keys (among them `protection`, `delete`, `args`,
  `hookscript`, `lock`, `pool`) give `invalid_input`.

One difference from the general rule: `pve_stop_task` answers `policy_denied` (not the server's
own task, or another node) before it looks at the allowlists. The call is refused either way.

## 3. Destructive paths

- Without elicitation support in the client, every destructive call is `declined`.
- Answers cancel, decline, `approve: false`, `"true"`, `1`, empty: `declined`, nothing changed.
  Only `approve: true` applies. The question names the tool, node, VMID and the keys to change.
- 32 wrong `confirm` strings (other VMID, other case, extra spaces, wrong guest type, full-width
  digits, zero-width characters, newline): `invalid_input` before any question.
- Delete of a running or protected guest, rollback of a protected guest: `policy_denied`.
- Started, protected or moved out of the pool while the question is open: refused, guest intact.
- A second destructive call while one question is open: `policy_denied`.
- Delete of one VM and one container: the task succeeded, only the named guest and its disks are
  gone, every other guest has the same fingerprint. A repeat of the delete is refused.
- Rollback returns the configuration of the snapshot (checked on a VM and a container). On this
  storage type Proxmox can only roll back to the newest snapshot.
- Configuration update: only the declared keys; a description with a newline and a line that
  looks like a configuration key is stored as comment text, it does not become a key.
- Wrong tool for the guest type (`pve_delete_vm` with a container ID and the like):
  `upstream_error`, guest intact.
- Two-call flow: the state of the first answer works once. A replay, the state with other
  arguments, another tool, another guest, a forged state, a state from another server process,
  and a client without the capability are all refused. More than 16 open questions:
  `policy_denied`.
- Mutation rate limit in the default configuration: the 11th mutation in a minute is
  `rate_limited` (declined calls count), reads are not limited, allowed again after a minute.
- Mutating tools take strict integers and strict booleans.

## 4. Hostile data

Put on the nodes: prompt-injection sentences, ANSI escape sequences, NUL and other control
characters, bidi overrides, zero-width and tag characters, line separators, overlong text, in
guest names, descriptions, tags, snapshot names and descriptions, and task log lines. Where the
API refuses a value it was written into the configuration file as root.

- No control, format, bidi or tag character reached the client through any of the 22 read tools.
  Text is NFKC-normalised, escape sequences are removed, line separators become newlines.
- Free text is returned only under `untrusted_text`, clipped at 2048 characters with a marker,
  and only with `include_untrusted_text = true`. Every answer carries the notice that fields
  from Proxmox are data, not instructions.
- Names and tags that Proxmox itself accepts are returned in `name` and `tags` by design; a name
  can therefore read like an instruction (letters, digits, dots, hyphens only).
- PVE 8 node only: one guest configuration with a raw escape character in a tag made the cluster
  resource list fail for every caller. The server then refused every guest call with
  `upstream_error` (fails closed). Only root can write such a file.

## 5. Failure injection

Start-up: wrong CA, operating system trust store, a name that is not in the certificate, TLS
interception by a proxy (exit 5, the proxy saw no plaintext and no credential); dead port,
stalled proxy, proxy down (exit 6); wrong secret, unknown token, expired token, token removed,
token removed and added again under the same name (exit 7); token with too many privileges
(exit 8, the privileges are listed). Every message has a code and a correlation ID. No traceback.
`doctor --online` reports the same cause.

Mid-session:

| Injected | Result |
|---|---|
| Token expired | `auth_failed`; works again after the expiry is put back, no restart needed |
| Rights removed | empty lists or `permission_denied`; works again after they are put back |
| Rights raised after start-up | the server keeps running (the privilege check is a start-up check) |
| Slow link, response that never arrives | `upstream_timeout` |
| Request delivered, response lost | `upstream_timeout` with `outcome_unknown: true`; the node did run the task; the audit log has the attempt and the error |
| Request lost before the mutation was sent | `upstream_timeout`, nothing changed |
| Connection cut | `upstream_error`; cut during the handshake: `tls_error` (QS-LIVE-8) |
| API service stopped | `upstream_error`, nothing changed, works again after the start |
| API service stopped while waiting for a task | the call returns after the service is back, task recorded |
| Certificate replaced by a self-signed one | `tls_error` on reads and mutations, nothing sent, works again with the original certificate |

Not checked: clock skew (no tool for it on the test host).

## 6. Operator CLI

- README Quickstart, steps 2 to 7, on both versions with a fresh user, role set and pool:
  works. `--token-policy` exists on 9.3 only, as the README says.
- `token import`: `prompt` (hidden, typed twice), `stdin`, `pveum-json` and `bundle` each store
  the exact secret in a 0600 file. Refused with the documented status: existing file without
  `--replace`, a secret of the wrong form, two lines, a name with a path, a secret as an
  argument, cut or altered JSON, a cut, altered or padded bundle, a `root@pam` token.
- Lab script `export`: refuses a terminal, a file as output, a missing or unknown tier.
- `doctor --online`: exit 0 on a correct configuration; the failures of section 5 map to the
  documented checks.
- `print-client-config` prints paths only for all five clients.
- No secret in any output of any command.

## 7. Audit log against the node

- Every audit record with a task ID (57 on the two nodes) has a task on the node with the same
  guest, the same token and the task type that belongs to the tool.
- Every task a lab token started on the nodes during the session has an audit record with its
  task ID, except one: the injected "response lost" case of section 5, which is recorded as an
  attempt and an `upstream_timeout` error without task ID, as designed.
- The 83 non-GET requests of the lab tokens in the nodes' API access logs are exactly the
  audited successes, the mutations Proxmox answered with an error, and the response-lost case.
  1010 denied, 78 declined and 10 rate-limited calls have no request on the node.
- Configuration updates record the names of the changed keys, never the values. No description
  text, no secret and no authorization header is in any record.

## 8. Findings

| ID | Severity | Finding | Suggested action |
|---|---|---|---|
| QS-LIVE-1 | Low | Argument errors raised by the tool framework (wrong type, bad node, bad task ID) come back as plain validation text, not as the structured error with code and correlation ID. | Wrap them, or document the second error form in `docs/TOOLS.md`. |
| QS-LIVE-2 | Low | Read tools coerce booleans: `errors_only` accepts `"yes"`, `"true"` and `1`. Mutating tools are strict. `docs/TOOLS.md` reads as if all arguments were strict. | Make read-tool booleans strict or state the rule. |
| QS-LIVE-6 | Low | An error answer can carry more text from Proxmox than `docs/TOOLS.md` says and than the `include_untrusted_text` setting suggests. The text is sanitised, capped and labelled as untrusted. Details are with the Security team. | Development and Security to decide: follow the setting, or correct the documentation. Fixed: the error text follows the setting; the live test no longer expects a failure. |
| QS-LIVE-7 | Low | `docs/TOOLS.md` promises `_truncated_fields` beside a clipped string. It never appears in tool output; the clip marker does. | Emit it or remove the sentence. |
| QS-LIVE-8 | Low | A connection reset during the TLS handshake is reported as `tls_error` "TLS verification ... failed". The cause was the network, not the certificate. Fails closed. | Report it as a connection error. |

Notes (no action required, or documentation only):

- QS-LIVE-3: the start-up banner is on stderr twice (log records and plain lines).
- QS-LIVE-4: storage content of a storage outside the token's rights is `permission_denied`.
- QS-LIVE-5: injection text in a description is withheld by default, as designed.
- `pve_stop_task` refuses with `policy_denied` before the allowlist check.
- Tags are accepted with a space or a comma as separator and stored with `;`.
- With `allowed_pools`, a deleted guest gives `target_not_allowed`; the documentation names
  `permission_denied`.
- `outcome_unknown: true` is also set when Proxmox answers a mutation with a definite HTTP 500
  (stale digest, missing snapshot). Conservative.
- A missing snapshot at rollback: PVE 9 refuses at once, PVE 8 starts a task that fails.
- Host names and tags written by root past the API's own validation are returned sanitised and
  capped, not checked against the API's format.
- `token import --dir` accepts a directory under a world-writable parent; `init` refuses a CA
  file there.
- "Piped input was used up" is also printed on usage errors (status 2), where the documentation
  says no secret was read.
- README exit status table: status 6 also covers a timeout, the row names only "could not
  connect".
- README Quickstart sample of `init` lacks one prompt line about allowlists.

## 9. Permanent tests

`tests/integration/live/test_t6_blackbox.py` (opt-in live suite): every guest tool at the
destructive tier refuses a guest outside the VMID range and a foreign node name, asks no
confirmation, and leaves only `denied` audit records; an upstream error carries no Proxmox text
unless `include_untrusted_text` is on (QS-LIVE-6, fixed: the behaviour follows the setting). Both run on both versions.

## 10. Lab state

Everything added for the tests was removed from both nodes: the test guests, two pools, one
user with four tokens, three roles, three direct ACL entries, one snapshot on the container
outside scope, helper files. Afterwards each node has the original guests with unchanged
fingerprints, the original users, pool, roles and 16 ACL entries, the original certificate, and
`doctor --online` passes. The API service of each node was stopped and started, and its
certificate replaced and restored, during section 5. Left behind: test lines in the task log of
the creation task of one deleted test guest on each node.

## 11. Not checked

Clock skew; a cluster of more than one node; HA-managed guests; a real MCP client showing the
confirmation question to a person; the per-session mutation limit (only the per-minute limit);
the rate limit recovery on the PVE 8 node (PVE 9 only).
