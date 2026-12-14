# proxmox-mcp

A [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server for
the Proxmox VE API, designed so that giving an AI client access to a
hypervisor is a bounded risk rather than an open door.

## Status

Version 1.0.0. Licence: Apache-2.0. The **read**,
**lifecycle** (start, shutdown, stop, reboot, suspend and resume of VMs, create snapshot, stop
own task) and
**destructive** (rollback, delete snapshot, delete guest, config update) tools
are implemented. Destructive tools ask for confirmation through MCP elicitation;
lifecycle tools, including hard stop, do not. Tested live on single,
non-clustered Proxmox VE 8.4, 9.2 and 9.3 nodes
([docs/TEST_REPORT.md](docs/TEST_REPORT.md)). The
40 tools (22 at `read`, 34 at `lifecycle`,
40 at `destructive`) are listed in [docs/TOOLS.md](docs/TOOLS.md). Changes since
1.0.0, including the setup commands, are in [CHANGELOG.md](CHANGELOG.md).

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
  which nodes and guests the tools can touch or even list.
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

You end up with a `read`-tier setup in which the token secret is never typed,
copied or shown, and nothing is edited by hand. The commands run on the Linux
machine that runs your MCP client, except where they go to a Proxmox node over
`ssh`. Replace `pve1.example.lan` with a name of your node that its certificate
covers.

1. **Install**, from a checkout, with [uv](https://docs.astral.sh/uv/)
   (Python 3.12):

   ```sh
   uv sync --locked --no-dev
   . .venv/bin/activate
   ```

2. **Create the user, pool and roles** on a node, once per cluster
   ([setup guide](docs/PROXMOX_SETUP.md), sections 2 to 4). Do not create the
   token yet. Connect by `ssh` at least once by hand and check the host key.

3. **Fetch the cluster CA** into a private directory:

   ```sh
   mkdir -p -m 0700 ~/.config/proxmox-mcp && chmod 700 ~/.config/proxmox-mcp
   scp root@pve1.example.lan:/etc/pve/pve-root-ca.pem ~/.config/proxmox-mcp/
   chmod 600 ~/.config/proxmox-mcp/pve-root-ca.pem
   ```

4. **Create the token and the config in one step.** The secret goes from
   `pveum` through `ssh` into a `0600` file:

   ```sh
   ssh -T root@pve1.example.lan 'pveum user token add mcp@pve read --privsep 1 --expire "$(date -d "+90 days" +%s)" --output-format json' \
     | proxmox-mcp init --name read --from pveum-json \
         --base-url https://pve1.example.lan:8006 \
         --ca-bundle "$HOME/.config/proxmox-mcp/pve-root-ca.pem"
   ```

   It asks for the tier (Enter for `read`) and the allowlists (Enter for none),
   shows what it will write and waits for `yes`. If it stops after the token was
   made, the secret is gone: the message says how to get a new one.

5. **Set the permissions**: on the node, run the ACL lines of
   [section 6](docs/PROXMOX_SETUP.md#6-set-the-acls) of the guide for the user
   (with `MCPGuestRead` for a read-only setup) and for the `read` token. A new
   privilege-separated token has none.

6. **Check it.** Fix every `[WARN]` and `[FAIL]` line:

   ```sh
   proxmox-mcp doctor --online --config ~/.config/proxmox-mcp/read.toml
   ```

7. **Add it to your MCP client.** This prints the entry (it holds paths, never
   the secret); add it to the client yourself:

   ```sh
   proxmox-mcp print-client-config --client claude-code \
     --config "$HOME/.config/proxmox-mcp/read.toml" --command "$(command -v proxmox-mcp)"
   ```

   Other clients: `claude-desktop`, `kiro`, `opencode`, `json`.

Already have a token secret? `proxmox-mcp init --name read` asks for it at a
hidden prompt instead. To rotate, see
[the guide, section 11](docs/PROXMOX_SETUP.md#rotate). All commands and options
are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md#command-line). Read
[docs/DEPLOYMENT_HARDENING.md](docs/DEPLOYMENT_HARDENING.md) before using
`lifecycle` or `destructive`.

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
- **`pve_list_storage_content` returns an empty list on ZFS storage:** known
  issue seen on PVE 9.2 (F-2), cause unexplained; `pve_list_storage` works.
- **Matching a failure to the log:** the error and the stderr log lines carry
  the same `correlation_id` as the audit record.
- **Destructive tool refused:** the client does not support form elicitation.
  Use a client that does, or read the risks of `confirm_destructive = "client"`
  in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- **A tool is missing:** it is above the configured `tier`.

## Documentation

- [docs/TOOLS.md](docs/TOOLS.md): tool reference (all tiers)
- [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md): Proxmox users, roles, tokens, ACLs
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): settings reference
- [docs/DEPLOYMENT_HARDENING.md](docs/DEPLOYMENT_HARDENING.md): production checklist
- [CHANGELOG.md](CHANGELOG.md): release notes
- [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md): audit records, file permissions, retention
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the server is built
- [SECURITY.md](SECURITY.md): reporting, security model, residual risks
- [CONTRIBUTING.md](CONTRIBUTING.md): development setup and quality gates
- [docs/security/](docs/security/): security requirements, threat model, reviews

## Licence

Apache License 2.0, see [LICENSE](LICENSE). The software is provided "as is", without warranty of any kind; it can stop and delete guests, so try it on non-critical guests first.
