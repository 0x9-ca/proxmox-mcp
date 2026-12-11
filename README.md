# proxmox-mcp

A [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server for
the Proxmox VE API, designed so that giving an AI client access to a
hypervisor is a bounded risk rather than an open door.

## Status

Pre-release (version 0.1.0). Milestone M2 is the current state: the **read
tools** are implemented. Lifecycle (start, stop, snapshot) and destructive
(rollback, delete, config update) tools are planned for M3/M4 and are not
registered yet. In particular, **destructive-action confirmation is not built
yet**; until it is, nothing above the `read` tier is available. The
implemented tools are listed in [docs/TOOLS.md](docs/TOOLS.md).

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

The threat model and security requirements are in [docs/security/](docs/security/).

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

- [docs/TOOLS.md](docs/TOOLS.md): tool reference (read tier)
- [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md): Proxmox users, roles, tokens, ACLs
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): settings reference
- [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md): audit records, file permissions, retention
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the server is built
- [CONTRIBUTING.md](CONTRIBUTING.md): development setup and quality gates
- [docs/security/](docs/security/): security requirements, threat model, reviews
