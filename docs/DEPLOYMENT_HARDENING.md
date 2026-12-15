# Deployment hardening

A checklist for running proxmox-mcp in a way that keeps the damage from a wrong
or manipulated model small. Key names are those of
[CONFIGURATION.md](CONFIGURATION.md); the Proxmox side is in
[PROXMOX_SETUP.md](PROXMOX_SETUP.md).

## Tested Proxmox version

Live testing (see [TEST_REPORT.md](TEST_REPORT.md)) covered **Proxmox VE 8.4,
9.2 and 9.3**, each a single node, not clustered, ZFS guest storage, TLS verified
against the cluster CA. Not covered: clusters, HA-managed
guests, unusual ACL paths, `PVEAuditor` with `VM.GuestAgent.Audit`, and a
real MCP client showing the confirmation to a person. Try on non-critical guests
first.

## 1. Choose the lowest tier that does the job

| Tier | Adds | Use when |
|---|---|---|
| `read` (default) | inspection tools only | monitoring, questions about the cluster |
| `lifecycle` | start, shutdown, stop, reboot, suspend and resume of VMs, create snapshot, stop own task | the model must restart guests |
| `destructive` | rollback, delete snapshot, delete guest, config update | rarely; only for a short, supervised session |

Tools above the tier are not registered, so the model never sees them. Start
with `read`; move up for one task, then go back down.

## 2. One token per tier

Create three privilege-separated, expiring tokens (`mcp@pve!read`,
`!lifecycle`, `!destructive`) with the roles in PROXMOX_SETUP.md, and run each
tier from its own config file and its own secret file. Never reuse the
destructive token for a lower tier: the Proxmox ACL is the one limit that does not
depend on this code. Tokens of `root@pam` are always refused, and at startup a
token holding more than its tier needs is refused unless
`allow_overprivileged_token = true`. Leave that flag `false`; fix the token's
roles instead. Set an expiry (`--expire`, 90 days is a sensible default) and
rotate (PROXMOX_SETUP.md section 11).

Accepted risk: Proxmox's `VM.Snapshot` also allows rollback and snapshot
deletion, so the lifecycle token can do both through the API even though this
server does not offer them at that tier. Keep that token secret.

## 3. Allowlists

Set `allowed_nodes` and `allowed_vmids` at `lifecycle` and `destructive`, and
preferably at `read`. They apply to reads and changes, are checked before any
request, and are an extra layer on top of Proxmox ACLs. Example:

```toml
allowed_nodes = ["pve1"]
allowed_vmids = [110, 111, "200-204"]
```

Without them, everything the token can see is in scope. Put the guests you
let the model touch in a Proxmox pool and give the token its ACL on that pool.
`allowed_pools = ["mcp"]` makes the server enforce the same boundary itself.

At `lifecycle`, `pve_stop_task` can abort the token's own start, shutdown,
reboot, suspend and resume tasks, and `pve_suspend_vm` pauses a guest. Neither
asks for confirmation.

## 4. TLS: set `ca_bundle`

Copy the cluster CA (`/etc/pve/pve-root-ca.pem`, not a node certificate) to the
server host and point `ca_bundle` at it (PROXMOX_SETUP.md section 9). Only the
file's certificates are then trusted. Without `ca_bundle` the OS store is used,
which suits an ACME or installed internal CA. `SSL_CERT_FILE`, `SSL_CERT_DIR` and
the proxy variables are ignored. Use the DNS name in `base_url` that is in the
certificate's subject alternative names.

## 5. Insecure flags: what they cost

| Setting | Risk | Guard |
|---|---|---|
| `tls_insecure_skip_verify = true` | anyone on the network path can impersonate Proxmox and read the token from the first request | config file only; warning each start plus a stderr banner; `tls_verify: false` in `pve_server_status` and every audit record; above `read` also needs `i_understand_tls_risk = true`; cannot be combined with `ca_bundle` |
| `proxy = "http://host:port"` | the proxy sees which host is contacted and when; with insecure TLS it can read the token | config file only; warning each start |
| `confirm_destructive = "client"` | destructive tools run in clients without elicitation, checked only by the client's approval prompt, which many users auto-approve | warning each start |
| `include_untrusted_text = true` | guest descriptions, notes and task logs reach the model: prompt injection by anyone who can write them | warning each start; avoid at `destructive` |
| `allow_overprivileged_token = true` | the startup privilege check becomes a warning | warning each start |

Do not use any of these in production. A setting that warns on every start
should be a reason for a review, not routine.

## 6. Audit log

Set `audit_log_path` for `lifecycle` and `destructive`. Without it, audit
records go to stderr only, mixed with log lines, and keeping them is up to your
MCP client. Details: [AUDIT_LOG.md](AUDIT_LOG.md).

- Create the directory yourself, private: `mkdir -p -m 0700 ~/.local/state/proxmox-mcp`.
  The file is created `0600` and append-only; startup fails if it is a symlink,
  owned by another user, or has group/other bits.
- The log is not signed or `fsync`ed, and the account running the server can edit
  it. For evidence, ship it off the host.
- The server never rotates it and keeps the file open. Use `logrotate` with
  `copytruncate`, or rotate while the server is stopped.
- An `attempt` record without an `outcome` means the request may have been sent
  (crash or write failure): check the Proxmox task log. `audit_degraded: true`
  means the outcome could not be written; if the record before a change cannot
  be written, the change is not made.
- Watch stderr for `CRITICAL: ... AUDIT LOG WRITE FAILED`. The `correlation_id` of
  a call also appears in the stderr log lines and the client error, so you can
  match them to audit records.

## 7. Run as an unprivileged OS user

Run the server as a dedicated or ordinary user, never root. The config file may
be owned by that user or root and must not be group- or world-writable. The token
secret file must be owned by that user, mode `0600` or `0400`, a regular file
(no symlink). Keep it out of the MCP client's JSON; use `token_secret_file`,
not `PROXMOX_MCP_TOKEN_SECRET` (client configs are plain text and
`/proc/<pid>/environ` keeps the variable). Keep the secret out of shell
history, chat windows and backups. Code running as the same user can read the
token: the server does not defend against that.

### Where a token secret can leak

| Path | What protects you | What is left to you |
|---|---|---|
| Shell history, process list | No `proxmox-mcp` command takes a secret as an argument, and parse errors do not repeat what you typed. | Never `echo SECRET > file` or put a secret in an option of any tool. |
| Environment (`/proc/<pid>/environ`) | The operator commands never take a secret to store from a variable. | Do not use `PROXMOX_MCP_TOKEN_SECRET`; `doctor` warns (D-06) if your shell has it. |
| Terminal, scrollback, `tmux` or `script` logs | The hidden prompt does not echo; `pve-lab.sh export` refuses a terminal. | `pveum user token add` on a terminal prints the secret: use the [one-step pipeline](PROXMOX_SETUP.md#10-store-the-token-secret). |
| Clipboard managers | The pipelines do not use the clipboard. | A secret you copy and paste into the prompt may be kept. |
| MCP client config files | `print-client-config` writes paths only. | Do not add the secret to the client's `env`. |
| Backups, sync folders, git | Files are 0600 in a 0700 directory; `doctor` warns (D-04) about a git working tree or a known sync folder. | It cannot see every backup agent. Exclude the secret directory from backups and dotfile repositories. |
| Editors | `token import --replace` rotates without opening the file. | Do not open a secret file in an editor: swap and backup files copy it. |
| SSH transfer | The bundle is checked and written all or nothing. | Verify the node's host key once by hand; never set `StrictHostKeyChecking=no`. |
| Core dumps, swap, memory | The server and the commands set `RLIMIT_CORE` to 0. | A piped crash handler can ignore that limit, and Python cannot zero every copy in memory. Encrypt swap if it matters. |
| Another program running as you | Nothing: it can read any 0600 file of yours. | Short expiry, the lowest tier, narrow allowlists; a separate user (or sandbox) for a coding agent with a shell. |

`init` asks for a typed phrase before it writes a tier above `read` or a wide
VMID list, and reads it from the controlling terminal only. That stops a program
without a terminal from using `init` to widen access. It is not a sandbox: a
program running as you can make its own terminal or edit the config file.

`token import --from bundle` has no such confirmation: with `--base-url` it
writes a new config with the bundle's tier and allowlists, which can be above
`read`, without a phrase or a terminal. It never rewrites an existing config,
and whoever produces the bundle chooses what goes in, within the token's own
privileges. Do not auto-approve `proxmox-mcp token import` or `proxmox-mcp init`
in a coding agent's permission rules.

### systemd credentials

This applies only when a systemd unit starts the server or a wrapper of it; MCP
clients normally start the server themselves. No setting is needed:
`LoadCredential=` provides a read-only copy of the file, and `token_secret_file`
names it:

```ini
# in the unit
LoadCredential=token:/home/you/.config/proxmox-mcp/token-read.secret
```

```toml
# in the config; the path depends on the unit name and user
token_secret_file = "/run/user/1000/credentials/proxmox.service/token"
```

The TOML file does not expand variables such as `$CREDENTIALS_DIRECTORY`. This
was checked with `doctor` in a transient **user** unit (systemd 255), where the
credential is a `0400` file owned by the user. A **system** unit with `User=` was
not tested: the server needs that user to own the file and the mode to be `0400`
or `0600`, so run `doctor` inside the unit before you rely on it. There is no
keychain support.

## 8. Client approval settings and the elicitation residual

Destructive tools ask the human through MCP elicitation, and are refused when
the client cannot show the form (`confirm_destructive = "require"`, the
default). Know the limits:

- Elicitation guards against the model, not against the client. A client may
  approve automatically or let a model answer, and the server cannot tell.
- A client that abandons a call without cancelling it can still have a later
  approval executed (within 120 s).
- Lifecycle tools, including hard stop (`pve_stop_*`), have no server-side
  confirmation. Rely on the client's tool-approval prompt for them: do not
  enable "always allow" or auto-approve for this server, and in particular not
  for `pve_stop_*`, `pve_delete_*`, `pve_rollback_snapshot` and the config
  update tools.
- Use a client that renders form elicitation, and read the prompt: it names the
  guest, node and action. For config updates it names the changed keys, not a new
  name, description or tags.
- The `confirm` argument only guards against the wrong target; it is not a
  security control.
- Other MCP servers in the same client can influence the model. Do not combine
  this server with untrusted ones.

## 9. Known limits in 1.0.0

From the live run on PVE 9.2 ([TEST_REPORT.md](TEST_REPORT.md)); none weakens a
security control. F-1, F-3 and F-4 are fixed.

- `pve_list_storage_content` lists no guest disks and no backups (F-2). This is
  a Proxmox rule, not a fault: Proxmox shows a volume only to a caller that holds
  `VM.Config.Disk` on the guest (disks) or `Datastore.AllocateSpace` on the
  storage with `VM.Backup` on the guest (backups), and the tool roles must not
  hold them. ISOs, templates, snippets and import images are listed. Do not use
  the tool to confirm that disks or backups were removed, and do not add those
  privileges to a token to make it show more. The exception is the optional
  `backup_tools` switch: with its roles granted the tool also shows backup
  volumes (metadata only), and the token can do much more in Proxmox than the
  tool offers (`PROXMOX_SETUP.md` section 13).
- The status of a deleted guest gives `permission_denied`, not `not_found`
  (F-5; the token has no ACL on a path that no longer exists).

## Checklist

1. Lowest tier; one token and one config per tier; expiry set.
2. `allowed_nodes` and `allowed_vmids` set, or `allowed_pools` for a pool.
3. `ca_bundle` set; no insecure flag.
4. Secret in a `0600` file; client config holds only a path.
5. `audit_log_path` in a private directory, rotation planned.
6. Dedicated unprivileged user.
7. No auto-approve for this server; elicitation-capable client; `confirm_destructive` left at `require`.
8. Not run against production-critical guests until you have tested your own setup.
9. `proxmox-mcp doctor --online` passes, with no warning you have not decided to accept.
