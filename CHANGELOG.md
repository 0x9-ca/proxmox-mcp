# Changelog

## 1.0.0 (release candidate)

First release. Licence: Apache-2.0.

### Added
- MCP server for Proxmox VE over stdio, authenticated with a Proxmox API token
  (`proxmox-mcp`).
- Three tiers enforced by tool registration: `read` (default), `lifecycle`
  (start, shutdown, stop, reboot, create snapshot) and `destructive` (rollback,
  delete snapshot, delete guest, config update). See docs/TOOLS.md.
- Destructive tools ask for confirmation through MCP elicitation
  (`confirm_destructive = "require"`, or `"client"`).
- `allowed_nodes` and `allowed_vmids` allowlists.
- Startup privilege check that refuses `root@pam` and over-privileged tokens.
- TLS verification on by default, `ca_bundle` for the cluster CA; insecure
  settings are file-only and warned.
- Token secret from a `0600` file (`token_secret_file`) or, weaker, from
  `PROXMOX_MCP_TOKEN_SECRET`.
- JSON-lines audit log of mutating calls (`audit_log_path`).
- Output projected onto field lists, sanitized, capped and labelled; free text
  off by default.
- Rate and session limits for mutating calls.
- Documentation: PROXMOX_SETUP, CONFIGURATION, TOOLS, AUDIT_LOG, ARCHITECTURE,
  DEPLOYMENT_HARDENING, security requirements and threat model.

### Tested
- Live against Proxmox VE 9.2 only (see docs/TEST_REPORT.md). PVE 8 is untested.

### Known issues
- F-1 to F-5 in docs/TEST_REPORT.md (cluster status permission, empty storage
  content on ZFS, negative `cpu` after start, `memory` type difference, status
  of a deleted guest).
