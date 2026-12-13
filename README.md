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
lifecycle tools, including hard stop, do not. Tested live against Proxmox VE
9.2 only; PVE 8 is untested ([docs/TEST_REPORT.md](docs/TEST_REPORT.md)). The
40 tools (22 at `read`, 34 at `lifecycle`,
40 at `destructive`) are listed in [docs/TOOLS.md](docs/TOOLS.md). The additions
since 1.0.0 are not yet verified against a live node. See [CHANGELOG.md](CHANGELOG.md).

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

1. **Prepare Proxmox.** Follow [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md):
   create a dedicated user, the least-privilege roles, a privilege-separated
   expiring token, and the ACLs.
2. **Configure the server.** Follow [docs/CONFIGURATION.md](docs/CONFIGURATION.md):
   write a config file (URL, token ID, secret file, tier, allowlists).
3. **Install.** From a checkout, with [uv](https://docs.astral.sh/uv/)
   (Python 3.12):

   ```sh
   uv sync --locked
   ```

   The command is `proxmox-mcp`; it must be on the MCP client's `PATH`, or
   referenced by absolute path.
4. **Add it to your MCP client.** The command takes no arguments; point it at
   the config file with `PROXMOX_MCP_CONFIG` (absolute path). The token secret
   lives in the file named by `token_secret_file` in that config (mode `0600`,
   owned by you), so the client configuration holds only paths:

   ```toml
   # /home/you/.config/proxmox-mcp/read.toml
   base_url          = "https://pve1.example.lan:8006"
   token_id          = "mcp@pve!read"
   token_secret_file = "/home/you/.config/proxmox-mcp/token-read.secret"
   ca_bundle         = "/home/you/.config/proxmox-mcp/pve-root-ca.pem"
   tier              = "read"
   ```

   ```json
   {
     "mcpServers": {
       "proxmox": {
         "command": "proxmox-mcp",
         "env": {
           "PROXMOX_MCP_CONFIG": "/home/you/.config/proxmox-mcp/read.toml"
         }
       }
     }
   }
   ```

   Do not put the secret in the client's `env`. To run two tiers, add a second
   entry with another name, config file and token. Read
   [docs/DEPLOYMENT_HARDENING.md](docs/DEPLOYMENT_HARDENING.md) before using
   `lifecycle` or `destructive`.

## Troubleshooting

The server exits before connecting on any configuration error; the MCP client's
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
