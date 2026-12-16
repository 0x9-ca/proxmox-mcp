# proxmox-mcp

A [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server for
the Proxmox VE API, designed so that giving an AI client access to a
hypervisor is a bounded risk rather than an open door.

## Status

Version 1.3.0. Licence: Apache-2.0. The **read**,
**lifecycle** (start, shutdown, stop, reboot, suspend and resume of VMs, create snapshot, stop
own task) and
**destructive** (rollback, delete snapshot, delete guest, config update) tools
are implemented. Destructive tools ask for confirmation through MCP elicitation;
lifecycle tools, including hard stop, do not. Tested live on single,
non-clustered Proxmox VE 8.4, 9.2 and 9.3 nodes
([docs/TEST_REPORT.md](docs/TEST_REPORT.md)). The
40 tools (22 at `read`, 34 at `lifecycle`,
40 at `destructive`) are listed in [docs/TOOLS.md](docs/TOOLS.md). Four more are
optional and off by default: `pve_list_backups` and `pve_create_backup` with `backup_tools`, and
`pve_clone_vm` and `pve_clone_container` with `clone_tools` (see
[Optional tools](#optional-tools-off-by-default)). Release notes:
[CHANGELOG.md](CHANGELOG.md).

The PyPI distribution is named **`proxmox-mcp-0x9`**. The command is still
`proxmox-mcp` and the Python package is `proxmox_mcp`. The bare PyPI name
`proxmox-mcp` is another project's, not this one: install only `proxmox-mcp-0x9`
(`uv tool install proxmox-mcp-0x9`, or `uvx --from proxmox-mcp-0x9 proxmox-mcp`).
See [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md#published-name-and-lookalike-risk).
The Quickstart below installs from a clone of this repository's release tag.

## Security posture

- **stdio only.** The server speaks MCP over standard input/output. It opens
  no network listener.
- **Token authentication only.** It uses a Proxmox API token. Passwords and
  ticket authentication are not supported. The token secret is read from a
  file (recommended) or an environment variable that is removed after
  startup, and is never logged or returned.
- **Read-only by default.** The default tier is `read`.
- **Tiers are enforced by registration.** Tools above the configured tier
  (`read`, `lifecycle`, `destructive`) are not registered, so they do not
  appear in `tools/list` and cannot be called.
- **No passthrough.** There is no generic "call this API path" tool. Each
  tool calls fixed endpoints from a static registry, with validated
  parameters.
- **Allowlists.** `allowed_nodes`, `allowed_vmids` and `allowed_pools` restrict
  which nodes and guests the tools can touch or even list; `allowed_storages`
  does the same for storages and is required by the optional backup and clone tools.
- **Untrusted output handling.** Everything from Proxmox is treated as
  untrusted: output is projected onto explicit per-tool field lists,
  sanitized, capped, and labelled. Free text (descriptions, notes, task
  logs) is off by default and, when enabled, appears only under
  `untrusted_text`.
- **Startup privilege check.** At startup the server reads the token's own
  permissions and refuses to run if the token is `root@pam` or holds
  privileges beyond what the configured tier needs (an explicit override
  exists and is documented as risky).
- **TLS verification on** by default.

[SECURITY.md](SECURITY.md) covers vulnerability reporting, the security model and
residual risks. The threat model and requirements are in [docs/security/](docs/security/).

## Quickstart

From nothing to a working, read-only server in about ten minutes. You end up with
a least-privilege Proxmox API token whose secret was never typed, copied or shown,
a checked config, and an entry for your MCP client.

**You need**

- a Proxmox VE 8 or 9 node, and `root` access to it over `ssh`;
- a Linux machine to run the server on (the one your MCP client runs on), with
  Python 3.12 and [uv](https://docs.astral.sh/uv/). The setup commands below are
  written and tested for Linux only;
- an MCP client: Claude Code, Kiro, OpenCode, Claude Desktop or another.

Replace `pve1.example.lan` with a name of your node that its TLS certificate
covers (its subject alternative names; step 3 shows how to look), `pve1` with the
node name, `local-lvm` with a storage, and `101,102` with the guests the
model may see. Connect to the node with `ssh` once by hand first and check its host
key.

### 1. Install

```sh
git clone --branch v1.3.0 --depth 1 https://github.com/0x9-ca/proxmox-mcp.git
cd proxmox-mcp
uv sync --locked --no-dev
. .venv/bin/activate
proxmox-mcp --version
```

It prints `proxmox-mcp 1.3.0`. Later steps need `proxmox-mcp` on your `PATH`, so
activate the environment again in a new shell.

### 2. Prepare Proxmox: pool, user, roles (once)

On the node, as `root` (`ssh root@pve1.example.lan`). This creates a service
account with no password and a role that can only read the guests in one pool:

```sh
pveum pool add mcp --comment "Guests managed by proxmox-mcp"
pveum pool modify mcp --vms 101,102
pveum user add mcp@pve --comment "proxmox-mcp service account"

pveum role add MCPNodeAudit    --privs "Sys.Audit"
pveum role add MCPStorageAudit --privs "Datastore.Audit"
pveum role add MCPGuestRead    --privs "VM.Audit"

pveum acl modify /pool/mcp          --users mcp@pve --roles MCPGuestRead
pveum acl modify /nodes/pve1        --users mcp@pve --roles MCPNodeAudit
pveum acl modify /storage/local-lvm --users mcp@pve --roles MCPStorageAudit
```

These are the same commands as [the setup guide](docs/PROXMOX_SETUP.md), which
explains each one. Do not use `root@pam` or a built-in admin role: the server
refuses them.

### 3. Fetch the cluster CA

On your Linux machine. The modes matter: the setup commands refuse a directory
that is not `0700`, and a CA file that others can write.

```sh
mkdir -p -m 0700 ~/.config/proxmox-mcp && chmod 700 ~/.config/proxmox-mcp
scp root@pve1.example.lan:/etc/pve/pve-root-ca.pem ~/.config/proxmox-mcp/
chmod 600 ~/.config/proxmox-mcp/pve-root-ca.pem
ssh root@pve1.example.lan 'openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -ext subjectAltName'
```

The last line lists the names the node's certificate covers; use one of them as the
host in `base_url`. This fits a node with its default cluster certificate. If you
replaced it (ACME or your own CA), `pve-root-ca.pem` is not its issuer: use the CA
that issued it ([setup guide, section 9](docs/PROXMOX_SETUP.md#9-tls-trust-the-cluster-ca)).
Do this step first and carefully. `init` checks the CA, the directory (its parents,
owner and mode) and the files in the way before it reads the pipe, but `ssh` has
already made the token on the node by then: if `init` refuses, the secret is lost
and the token has to be removed and made again. The message says so. `init`
refuses a CA file or `--dir` under `/tmp` or any other world-writable directory,
so keep both in your home directory, as here.

### 4. Create the token and the config in one step

`pveum` makes the token on the node; its secret travels through `ssh` and a pipe
straight into a `0600` file. It is not on your screen, in your shell history, in
a command line or on the clipboard:

```sh
ssh -T root@pve1.example.lan 'pveum user token add mcp@pve read --privsep 1 --expire "$(date -d "+90 days" +%s)" --output-format json' \
  | proxmox-mcp init --name read --from pveum-json \
      --base-url https://pve1.example.lan:8006 \
      --ca-bundle "$HOME/.config/proxmox-mcp/pve-root-ca.pem" \
      --dir "$HOME/.config/proxmox-mcp"
```

If you already have the secret and only want the files, `token import` writes the
same CA into the config, as a copy in the secret directory ([details](docs/CONFIGURATION.md#token-import)):

```sh
proxmox-mcp token import --name read --token-id 'mcp@pve!read' \
  --base-url https://pve1.example.lan:8006 \
  --ca-bundle "$HOME/.config/proxmox-mcp/pve-root-ca.pem"
```

`--dir` is where the files go. Without it `init` uses `.config/proxmox-mcp` in the
home directory of your account in the system's user database, which is not
`$HOME` when that is changed (under `sudo`, in some containers); give `--dir` so
that every later command, which uses `$HOME`, agrees.

`ssh` may ask for the password. Then `init` asks about the tier and the three
allowlists; press Enter for each (tier `read`, no limit) and type `yes`:

```
Tier: read, lifecycle or destructive [read]:
Allowlists limit what the server may reach. Enter leaves one unset.
allowed_nodes (comma separated) [no limit]:
allowed_vmids (comma separated) [no limit]:
allowed_pools (comma separated) [no limit]:

Proxmox:       pve1.example.lan port 8006
token ID:      mcp@pve!read
tier:          read
...
Type 'yes' to confirm: yes
created a tier read configuration for mcp@pve!read
wrote /home/you/.config/proxmox-mcp/token-read.secret
wrote /home/you/.config/proxmox-mcp/read.intent
wrote /home/you/.config/proxmox-mcp/read.toml
fingerprint: 28932c24
expires: <date 90 days ahead>
check it with: proxmox-mcp doctor --config /home/you/.config/proxmox-mcp/read.toml
```

(The fingerprint is a short, non-secret check value that differs for you.)
`init` never overwrites a file, and the pipe cannot be read twice: if it refuses
after the token was made, remove the token on the node and start step 4 again.
Already have a secret? Run `proxmox-mcp init --name read` without the pipe; it
asks for the secret at a hidden prompt.

### 5. Give the token its permissions

A new privilege-separated token has none. On the node:

```sh
pveum acl modify /pool/mcp          --tokens 'mcp@pve!read' --roles MCPGuestRead
pveum acl modify /nodes/pve1        --tokens 'mcp@pve!read' --roles MCPNodeAudit
pveum acl modify /storage/local-lvm --tokens 'mcp@pve!read' --roles MCPStorageAudit
```

### 6. Check it

```sh
proxmox-mcp doctor --online --config ~/.config/proxmox-mcp/read.toml
```

`doctor` runs the server's own start-up checks and sends three read-only `GET`
requests. Success is no `[FAIL]` and no `[WARN]` line, and a last line of:

```
doctor: 0 failure(s), 0 warning(s), exit status 0. Online, a snapshot.
```

Among the `[OK]` lines are `D-16 TLS handshake and host name verified`,
`D-17 GET /version answered` and `D-18 connected: Proxmox VE ...`, and an
`[INFO] D-20` line counts the guests the token sees.

### 7. Add it to your MCP client

This prints an entry that holds paths only, never the secret. It does not edit any
client file:

```sh
proxmox-mcp print-client-config --client claude-code \
  --config "$HOME/.config/proxmox-mcp/read.toml" --command "$(command -v proxmox-mcp)"
```

| `--client` | You get | Put it |
|---|---|---|
| `claude-code` | a `claude mcp add --scope user` command | run it in a shell |
| `kiro` | `mcpServers` JSON | `~/.kiro/settings/mcp.json` |
| `opencode` | `mcp.servers` JSON | `~/.config/opencode/opencode.jsonc` |
| `claude-desktop` | `mcpServers` JSON | `claude_desktop_config.json` |
| `json` | `mcpServers` JSON | other clients |

Merge JSON into what the file already holds. `--command` gives the client the full
path of `proxmox-mcp`, because a client often does not have your shell's `PATH`.
Details and what was checked against which client version:
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#print-client-config).

### 8. Try it

Restart the client, then ask it: "Use `pve_server_status`", then "List my VMs".
The first returns the server's version, the Proxmox version, `tier: read`
and whether allowlists are set; the second lists the guests in your pool. With
Claude Code, `claude mcp list` shows whether the server connects. Nothing at
`read` tier can change a guest.

### If something fails

| You see | Meaning and fix |
|---|---|
| `doctor`: `[FAIL] D-17 Could not connect to Proxmox.` (exit 6) | Wrong `base_url`, or the port is blocked. Check it from this machine. |
| `[FAIL] D-16` (exit 5) | TLS: `ca_bundle` must be the cluster CA, and the name in `base_url` must be one the node's certificate lists. Do not turn verification off. |
| exit 7, with `D-21` | Proxmox rejected the token: expired, removed, regenerated, or a wrong secret. It cannot say which. Make a new token ([rotation](docs/PROXMOX_SETUP.md#rotate)). |
| `[WARN] D-19 ... holds on no path` | The ACLs of step 5 are missing or on the wrong path. |
| exit 8 | The token has more than its tier needs, or is `root@pam`. Fix its roles. |
| `Config file must not be group- or world-writable (chmod go-w)` (exit 3) | `chmod 600` the config file. |
| `secret directory ... must have mode 0700; run: chmod 700 ...` or `another user could change that CA file` | Do step 3's `chmod` lines. |
| `init`: `... exists and init never overwrites a file` | Nothing was read yet if no pipe was used: give another `--name`, or to replace a secret use `token import --replace`. If the pipe was used (step 4), the token `read` already exists on the node: remove it there (`pveum user token remove mcp@pve read`), fix the cause, and start step 4 again. |
| The client cannot start the server | Use `--command` with the full path in step 7. |

More: [Troubleshooting](#troubleshooting).

### Next

- **Tiers.** `lifecycle` adds power control and snapshots, `destructive` adds
  rollback and delete. Each tier needs its own token and config; start with the
  guide's [one token per tier](docs/DEPLOYMENT_HARDENING.md#2-one-token-per-tier).
  `init --name lifecycle` asks for the tier and the allowlists it requires.
- **Limit the scope** with `allowed_pools`, `allowed_nodes` and `allowed_vmids`
  ([CONFIGURATION.md](docs/CONFIGURATION.md#tier-allowlists-and-behaviour)).
  `allowed_pools` needs one more role on the pool (`MCPPoolAudit`,
  [PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md#2-choose-the-scope-pool-nodes-storages)).
- **Harden** before using a higher tier:
  [docs/DEPLOYMENT_HARDENING.md](docs/DEPLOYMENT_HARDENING.md).
- **Rotate** the token before its expiry:
  [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md#rotate).
- **Tools:** [docs/TOOLS.md](docs/TOOLS.md).

## Troubleshooting

Start with `proxmox-mcp doctor --online --config PATH`: it runs the server's own
start-up checks and says what to fix. The server exits before connecting on any configuration error; the MCP client's
server log shows the message (never the secret). Exit codes: 2 usage, 3 config,
4 secret, 5 TLS, 6 Proxmox unreachable, 7 authentication failed, 8 token refused
by the privilege check.

- **Config error naming a key:** unknown keys and unknown `PROXMOX_MCP_*`
  variables are fatal. `token_secret` is not a key; use `token_secret_file`.
- **Secret refused:** the file must be a regular file you own, mode `0600` or
  `0400`: `chmod 600 file`.
- **TLS verification failed:** set `ca_bundle` to the cluster CA
  (`/etc/pve/pve-root-ca.pem`), not a node certificate, and use a host name in
  `base_url` that appears in the certificate. Do not disable verification.
- **Refused at startup for over-privilege:** the token holds more than its tier
  needs (for example `Sys.Audit` on `/`); fix its roles per
  [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md). `root@pam` tokens are always refused.
- **`permission_denied` from Proxmox:** the token lacks the ACL for that node,
  guest or storage. A deleted guest also reports `permission_denied`.
- **`pve_list_storage_content` shows no guest disks or backups:** by design.
  Proxmox lists them only to a caller with `VM.Config.Disk` (disks) or
  `Datastore.AllocateSpace` and `VM.Backup` (backups), which the tool roles do not
  hold. ISOs, templates and snippets are listed. With the optional
  `backup_tools` roles granted, backups are listed by `pve_list_backups`, never by
  this tool. See [docs/TOOLS.md](docs/TOOLS.md).
- **Matching a failure to the log:** the error and the stderr log lines carry
  the same `correlation_id` as the audit record.
- **Destructive tool refused:** the client does not support form elicitation.
  Use a client that does, or read the risks of `confirm_destructive = "client"`
  in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- **A tool is missing:** it is above the configured `tier`.

## Optional tools (off by default)

Two file-only switches register extra tools and let the start-up check accept extra
Proxmox privileges that are otherwise refused. Both need `allowed_storages`; `clone_tools` also
needs `allowed_vmids` or `allowed_pools`. Use a token and a server instance of their own, and read
the matching section first: these privileges let a token do more in Proxmox than the tools offer.

| Switch | Tools added | Roles and privileges (each on its own path only) | Setup |
|---|---|---|---|
| `backup_tools` | `pve_list_backups` (read tier and up), `pve_create_backup` (lifecycle tier and up): start one backup of one guest, nothing is pruned or deleted | `MCPBackupStorage` (`Datastore.AllocateSpace`) on `/storage/<id>` of each listed storage; `MCPGuestBackup` (`VM.Backup`) on `/pool/<pool>` or `/vms/<id>` | [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md) section 13 |
| `clone_tools` | `pve_clone_vm`, `pve_clone_container` (destructive tier only): one full copy of one guest onto one listed storage, under a new VMID | `MCPGuestClone` (`VM.Clone`) on `/pool/<pool>` or `/vms/<id>`; `MCPBackupStorage` as above (one grant serves both switches); optional `MCPCloneNetwork` (`SDN.Use`) on the bridge path of each bridge the cloned guests use | [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md) section 14 |

Without `MCPCloneNetwork`, guests with a network device cannot be cloned. Settings:
[docs/CONFIGURATION.md](docs/CONFIGURATION.md). Tools: [docs/TOOLS.md](docs/TOOLS.md).

## Documentation

- [docs/TOOLS.md](docs/TOOLS.md): tool reference (all tiers, including the optional backup and clone tools)
- [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md): Proxmox users, roles, tokens, ACLs (sections 13 and 14: the optional backup and clone roles)
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): settings reference
- [docs/DEPLOYMENT_HARDENING.md](docs/DEPLOYMENT_HARDENING.md): production checklist
- [CHANGELOG.md](CHANGELOG.md): release notes
- [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md): audit records, file permissions, retention
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the server is built
- [SECURITY.md](SECURITY.md): reporting, security model, residual risks
- [CONTRIBUTING.md](CONTRIBUTING.md): development setup and quality gates
- [SUPPORT.md](SUPPORT.md): where to ask for help, and what is supported
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): how we work together
- [.github/ISSUE_TEMPLATE/](.github/ISSUE_TEMPLATE/): bug, feature and setup-help forms
- [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md), [.github/CODEOWNERS](.github/CODEOWNERS) and [.github/labels.yml](.github/labels.yml)
- [docs/security/](docs/security/): security requirements, threat model, reviews

## Licence

Apache License 2.0, see [LICENSE](LICENSE). The software is provided "as is", without warranty of any kind; it can stop and delete guests, so try it on non-critical guests first.
