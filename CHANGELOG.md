# Changelog

## 1.1.0 (unreleased)

Not yet verified against a live node.

### Added
- `allowed_pools` allowlist: only guests in a listed Proxmox pool, read on every
  call; combines with `allowed_nodes` and `allowed_vmids` as an intersection.
  `pve_server_status` reports `pools_restricted` and `pool_count`.
- Read tools: `pve_list_cluster_resources`, `pve_get_vm_metrics`,
  `pve_get_container_metrics`, `pve_get_vm_pending`,
  `pve_get_container_pending`.
- Lifecycle tools: `pve_suspend_vm`, `pve_resume_vm` (VMs only, memory stays in
  host RAM) and `pve_stop_task` (only this token's own start, shutdown, reboot,
  suspend and resume tasks).
- 40 tools in total: 22 at `read`, 34 at `lifecycle`, 40 at `destructive`.

### Notes
- No new Proxmox privilege is needed.
- LXC suspend is not offered.

## 1.0.0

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
- `pve_list_storage_content` returns an empty list on ZFS storage (F-2 in
  docs/TEST_REPORT.md), cause unexplained.
- The status of a deleted guest gives `permission_denied`, not `not_found` (F-5).

### Fixed (found in live testing)
- `pve_get_cluster_status` with the documented read role (F-1), negative `cpu`
  just after a start (F-3), `memory` type differing between VM and container
  config (F-4).

### Changed
- The correlation id now appears in stderr log lines.
