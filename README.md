# proxmox-mcp

A [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server for
the Proxmox VE API, designed so that giving an AI client access to a
hypervisor is a bounded risk rather than an open door.

## Status

Pre-release (version 0.1.0). Milestone M4 is in progress. The **read**,
**lifecycle** (start, shutdown, stop, reboot, create snapshot) and
**destructive** (rollback, delete snapshot, delete guest, config update) tools
are implemented. Destructive tools ask for confirmation through MCP elicitation;
lifecycle tools, including hard stop, do not. Verification is only against a fake
Proxmox server. The tools are listed in [docs/TOOLS.md](docs/TOOLS.md).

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
- **Allowlists.** `allowed_nodes` and `allowed_vmids` restrict which nodes and
  guests the tools can touch or even list.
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
residual risks. Behaviour has so far been verified only against a fake Proxmox
server. The threat model and requirements are in [docs/security/](docs/security/).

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
4. **Add it to your MCP client.** The command takes no arguments for now;
   point it at the config file with `PROXMOX_MCP_CONFIG`. The client
   configuration holds a path, not a secret:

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

   See [docs/CONFIGURATION.md](docs/CONFIGURATION.md#mcp-client) for more.

## Documentation

- [docs/TOOLS.md](docs/TOOLS.md): tool reference (all tiers)
- [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md): Proxmox users, roles, tokens, ACLs
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): settings reference
- [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md): audit records, file permissions, retention
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the server is built
- [SECURITY.md](SECURITY.md): reporting, security model, residual risks
- [CONTRIBUTING.md](CONTRIBUTING.md): development setup and quality gates
- [docs/security/](docs/security/): security requirements, threat model, reviews

## Licence

Apache License 2.0, see [LICENSE](LICENSE). The software is provided "as is", without warranty of any kind; it can stop and delete guests, so try it on non-critical guests first.
