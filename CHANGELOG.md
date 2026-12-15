# Changelog

## Unreleased

### Added
- `pve_list_backups` (read tier): lists the vzdump backups of one listed storage.
  Registered only with `backup_tools = true`; absent from `tools/list` otherwise.
  Docs: docs/TOOLS.md.

- `pve_create_backup` (lifecycle tier): starts one vzdump backup of one guest into one listed
  storage and returns the task ID. Registered only with `backup_tools = true`. The request body is
  fixed to `vmid`, `storage`, `mode=snapshot`, `remove=0` and `compress=zstd`; a list of guests,
  `all`, a pool and every other vzdump option cannot be sent. Nothing is pruned or deleted. Checks
  before the request: the guest is on the given node, in the allowlists and unlocked; the storage is
  active, holds `backup` and has 5 percent free; the guest is under `backup_max_per_guest`; no backup
  runs on the node (`backup_busy`). If the running-task list cannot be read, the call goes ahead with
  the warning `busy_check_unavailable`. New errors: `backup_busy`, `backup_limit_reached`,
  `storage_not_usable`. Docs: docs/TOOLS.md.
- `backup_max_per_guest` (file only, default 5, 1 to 50): the cap on backups per guest and storage.
- `pve_stop_task` refuses a backup or clone task with a fixed text ("Backup and clone tasks cannot
  be stopped by this server ...").
- `doctor --online` D-22 and a start-up warning for listed storages that hold backups together with
  guest disks, or whose content cannot be read (counts only).
- `pve_clone_vm` and `pve_clone_container` (destructive tier): make one full copy of one guest onto
  one listed storage under a new VMID (`new_vmid`), start one task and return its ID. Registered
  only with `clone_tools = true` (file only; needs `allowed_storages` and `allowed_vmids` or
  `allowed_pools`). Both numbers must pass the allowlists, a human confirms
  (`clone qemu 100 on pve1 to 150`), `full=1` is fixed, a running container is refused before the
  clone request (`source_running`; one read of the guest list comes first), the storage must be active and offer `images` or `rootdir` with
  enough space (the larger of the source's `maxdisk` and its disk sizes, plus 5 percent), and with
  `wait` a finished task is read back (`clone_unverified` with a reason). Results carry fixed
  warnings (`onboot_copied`, `protected_copy`, `duplicate_hostname`, `network_copied`). New errors:
  `clone_busy`, `source_running`, `clone_unverified`. Docs: docs/TOOLS.md, docs/PROXMOX_SETUP.md
  section 14.
- Start-up and `doctor --online` accept the clone privileges with `clone_tools`: `VM.Clone` on pool
  and guest paths, `Datastore.AllocateSpace` on the listed storages, and the optional
  `SDN.Use` on bridge paths (`MCPCloneNetwork`). The mixed-content storage warning (D-22) also runs
  with `clone_tools` and names both switches.

### Upgrade notes
- Server start now refuses a `ca_bundle` that is group- or world-writable (exit status 5).
  Under umask 002 (private-group distributions) a copied CA is group-writable, so the
  server will not start after upgrading. Fix with one line: `chmod go-w /path/to/ca.pem`.
- Library use only: a server from `create_server` no longer accepts `add_tool` or the
  `tool()` decorator, and `register_enabled` runs once per server (a failed run cannot be
  retried; make a new server). Code that added its own tools must register them through
  the registry. The stdio server is unchanged.

### Changed
- A `ca_bundle` that another local user could change (not owned by you or root,
  writable by group or others, or under a world-writable directory) now stops the
  server at start with the TLS exit status; `doctor` D-09 fails the same way
  instead of warning. Docs: docs/CONFIGURATION.md.
- A server made by `create_server` refuses `add_tool` (and the `tool()` decorator) except
  from `register_enabled`, so a tool cannot be added after startup or outside the registry,
  and `register_enabled` runs once per server. Library use only; the stdio server is unchanged.
- Calling an unknown tool name returns the standard error envelope with code `unknown_tool`
  and category `not_found`. It no longer repeats the supplied name, and a tool above the
  enabled tier looks the same as a name that does not exist. Docs: docs/TOOLS.md.
- A call to an unknown tool name now also writes one `denied` audit record (tool and tier
  shown as `unknown`, no arguments; the name is not recorded). Library use: removing a tool with
  `remove_tool` makes its name answer as unknown. Docs: docs/AUDIT_LOG.md.
- `pve_list_storage_content` no longer returns backup volumes. With
  `content=backup` it answers an empty list without a request; unfiltered, backup
  volumes are dropped. Its backup `notes` output is removed. Backups are listed by
  `pve_list_backups`.
- A token accepted through `allow_overprivileged_token` with `backup_tools` off
  loses backup listing: the old tool no longer shows backups and the new one is
  not registered.
- docs/TOOLS.md: a table of HA task types (guest task, visible under allowlists, stoppable; live check pending).
- docs/TOOLS.md: with `wait: false` the `ok` result means only that Proxmox accepted the request, not that the task succeeded; a reboot of a VM with no OS agent can leave a pending reboot; the task of a deleted guest is refused under `allowed_pools`.

### Security-relevant
- Output scoping, first part: identifier-valued output fields are never cut short, and a
  list row whose identifier is over its cap is left out whole instead of failing the call.
  The caps are the limits already enforced on the same paths: node name 63 characters
  (was 128), snapshot `name` and `parent` 40 (was 128), `pool` in
  `pve_list_cluster_resources` 64 (was 256), task `id` 128 (was 256), task ID (`upid`)
  256 (unchanged), volume ID 256 in `pve_list_storage_content` (unchanged) and 200 in
  `pve_list_backups` (was 256). Only values above the new cap are affected: before, a
  node name, task `id`, or volume ID over the cap was cut and marked; now it is not
  shown. A row with such a value is no longer listed; it still counts in `total`
  (the rows that passed the allowlists), so with `truncated` false a `total` above the
  rows listed means rows were left out, and the server logs one line per call with the
  count. A task ID over 256 characters (the format allows 512) is left out of a task
  list; a by-ID read or wait for one fails with `upstream_invalid_data`, as before. Other short text fields keep their caps (names and tags 128,
  other short text 256); tighter caps for them wait for a live check against the Proxmox
  schema. No field is added, removed or retyped. This reduces the room another party has
  in a field that is always returned; it does not stop instruction text inside the
  allowed length. Docs: docs/TOOLS.md, SR-23 in docs/security/SECURITY_REQUIREMENTS.md.
- Output scoping, disk lines and network fields (T-263): in `pve_get_vm_config`,
  `pve_get_container_config` and the two pending tools, a disk or mount line (`spec`) is
  rebuilt from a recognised volume ID and the options whose key and value match a strict
  pattern, and every network field (`name`, `bridge`, `tag`, `rate`, `mtu`, `type`,
  `firewall`, `link_down`, `ip`, `gw`, `ip6`, `gw6`) is shown only when its value matches
  the pattern of that field. Other options (for example `serial`) are no longer returned. A
  value outside its pattern is left out (the field is `null`) or, for a disk line without a
  recognised volume ID, replaced by the fixed text `[unrecognised]`; nothing is cut to a
  shorter value. A `null` network field means "not shown", not "off" or "not set". Letters
  in interface and bridge names are ASCII only on purpose. A field repeated in one value is left out. Valid Proxmox values are
  unchanged; only values outside the patterns change, and a `firewall` or `link_down`
  value other than `0` or `1` no longer fails the call. No field is added, removed or
  retyped and no cap changes. This reduces the room another party has in a field that is
  always returned; it does not stop instruction text that matches a pattern. Docs:
  docs/TOOLS.md.
- Hardening with no known attack path: the token secret is masked in tool output and in error text, as it is in the logs, since 1.1.0. See [docs/security/SECURITY_NOTES.md](docs/security/SECURITY_NOTES.md).
- Changed golden files (tests/security, tests/fixtures):
  - `mcp_surface.golden.json`, `mcp_surface_lifecycle.golden.json`,
    `mcp_surface_destructive.golden.json`: only the description of
    `pve_list_storage_content` changes.
  - `mcp_surface_backup.golden.json`: new, the surface with `backup_tools` on.
  - `output_models.golden.json`: new model for `pve_list_backups`; `notes`
    removed from the `pve_list_storage_content` model.
    Output scoping: `maxLength` values change on the identifier fields named above
    (node name, snapshot `name` and `parent`, pool, task `id`, backup `volid`); no
    property, `required` entry or type changes.
    Disk lines and network fields (T-263): no change to this file.
  - `tier_tools.json`: a separate key for the tool that exists only with the
    switch; the three tier lists are unchanged.
  - `pool_treatment.json`: an entry for `pve_list_backups`.
- No registry endpoint is added. No new privilege is needed beyond the optional
  pair that `backup_tools` already accepts.
- New endpoint-registry entry `POST /nodes/{node}/vzdump` (tier `lifecycle`, privilege
  `VM.Backup` plus `Datastore.AllocateSpace`, parameters `vmid` and `storage`, pins `mode=snapshot`,
  `remove=0`, `compress=zstd`) and a narrow denylist exemption for exactly that template, POST only.
  Every other `vzdump` or `backup` path stays refused for every method. No new privilege is needed
  beyond the optional backup pair. The pin `remove=0` is a security control: without it Proxmox
  prunes older backups with the same token. The server never prunes or deletes backups.
- Golden files that change: `tests/security/registry.golden.json` (one entry),
  `tests/fixtures/tier_tools.json` (one group), `tests/security/output_models.golden.json` (one
  model), `tests/fixtures/pool_treatment.json` (one row), and the new
  `tests/security/mcp_surface_backup_lifecycle.golden.json`. With `backup_tools` off no existing
  golden changes.
- `pve_stop_task` keeps refusing backup and clone tasks; only the refusal text is new.
- Clone tools (T-257, optional `clone_tools`, tier `destructive`): two new endpoint-registry
  entries, `POST /nodes/{node}/qemu/{vmid}/clone` and `POST /nodes/{node}/lxc/{vmid}/clone`
  (privilege `VM.Clone` plus `VM.Allocate` plus `Datastore.AllocateSpace`, and `SDN.Use` for a
  guest with a network device; parameters `newid`, `pool`, `storage`, and `name` for the VM only;
  pin `full=1`), and a denylist exemption for exactly those two templates, POST only. Every other
  `clone` path stays refused. The pin `full=1` is a security control: without it a template clone
  to a storage is a linked clone, and Proxmox refuses it only by accident of its own checks.
- The start-up privilege check accepts `VM.Clone` (pool and guest paths), `Datastore.AllocateSpace`
  (listed storages) and `SDN.Use` (bridge or vnet path below a zone) with `clone_tools`; `SDN.Use`
  on a whole zone is a warning, on `/`, `/sdn`, `/sdn/zones` or any other path it is refused, and a
  token with no `SDN.Use` gets one info line. With `clone_tools` off nothing changes: every one
  of them stays refused. `SDN.Use` lets a guest of the token attach to that bridge; the copy appears
  on the same bridge as its source with the same addresses and a new MAC address. The role that
  carries it, `MCPCloneNetwork`, is optional and separate from the clone role.
- A copy of a container keeps the source's host name and addresses, and a copy of a protected guest
  is protected. A container cloned onto a storage that another writer fills during the copy can be
  reported as successful with an unusable root file system, below the 1 percent threshold the
  read-back checks: verify a container clone before use.
- New confirmation target `new_vmid`: the question and the `confirm` string name both numbers, and
  both are locked while a clone runs.
- Golden files that change: `tests/security/registry.golden.json` (two entries),
  `tests/fixtures/tier_tools.json` (one group), `tests/security/output_models.golden.json` (two
  models and the warning enum), `tests/fixtures/pool_treatment.json` (two rows), and the new
  `tests/security/mcp_surface_clone_destructive.golden.json`. With `clone_tools` off no existing
  golden changes. The surface invariant that no tool takes the argument `pool` has one exemption,
  for the two clone tools.
- The mixed-content storage warning (start-up and D-22) also runs with `clone_tools`, and its text
  names both switches.

## 1.1.0 (2026-12-15)

A minor release: new optional settings and two new privileges
(`Datastore.AllocateSpace` on listed storages and `VM.Backup` on guest paths),
needed only by the optional backup roles. An existing config file works
unchanged; the behaviour changes are listed below. See docs/VERSIONING.md.

### Changed
- An error answer carries Proxmox's own error text only when
  `include_untrusted_text` is on, and then under `untrusted_text`; otherwise
  it carries the category, the code, our own fixed message, the correlation ID
  and the HTTP status where there is one.
- An argument that fails validation gets the usual error envelope (category
  `validation`, code `invalid_input`). Boolean arguments are strict: only JSON
  `true` and `false` are accepted (docs/TOOLS.md).
- Tool output is redacted in one consistent way. The token secret is masked in
  tool output and in error text, as it is in the logs.
- Guest task types are fixed (`qm*`, `vz*`, `hastart`, `hastop`, `resize`,
  `move_volume`); every other task type counts as node-level. With a VMID or pool allowlist, tasks of other types
  are left out of task lists and refused by ID. See docs/TOOLS.md.
- `proxmox-mcp --help` lists the operator commands (`doctor`, `init`,
  `token import`, `print-client-config`).
- A command whose standard output cannot be written (a full disk, a closed pipe)
  ends with the new status 74 and one message, not "internal error" and status
  120. `init` and `token import` name the files they wrote (all of them).
- An audit log path that is a FIFO, a socket or a file of another user gets the
  same refusal text from the server as from `doctor`.
- `init` copies the CA file named by `--ca-bundle` (or typed at the question) to
  `<name>.ca.pem` and names the copy in `ca_bundle`, with the checks of
  `token import --ca-bundle`.
- `init` and `token import` check the directory (its parents, owner and mode)
  and the files in the way before they read the secret, as they already did for
  the arguments and the CA file. A refusal says that the pipe was not read.

### Added
- `proxmox-mcp token import --ca-bundle FILE` (with `--base-url`) writes
  `ca_bundle` into the new config for a private CA, so no hand edit is needed.
  The file must be an absolute path to a regular file of CA certificates, all
  valid now, that other users cannot change; it is read once, checked before the
  secret is read and copied to `<name>.ca.pem` (mode 0600), which `ca_bundle`
  names. TLS verification stays on and no option turns it off.
- `allowed_storages` allowlist (list of storage IDs, unset by default): when set,
  `pve_list_storage` and the storage rows of `pve_list_cluster_resources` show only
  the listed storages and `pve_list_storage_content` refuses any other (`target_not_allowed`, before any request).
- `backup_tools` setting (file only, default `false`), the policy half of the
  optional backup roles `MCPBackupStorage` (`Datastore.AllocateSpace` on listed
  storages) and `MCPGuestBackup` (`VM.Backup` on guest paths). With it off, a
  token holding either privilege is refused at start-up, as before. With it on, the
  pair is accepted on its own paths only, `allowed_storages` is mandatory and
  non-empty (the server refuses to start otherwise, no override), and a warning is
  logged on every start: in Proxmox the pair also deletes backups, reads their
  content, starts backups, restores over the guest and allocates disk images on the
  storage. No dedicated backup tool is added yet, but with the roles granted the
  existing `pve_list_storage_content` shows backup volumes (metadata only).
  `PROXMOX_MCP_ALLOWED_STORAGES` is refused from the environment while the switch
  is on. See `docs/PROXMOX_SETUP.md` section 13 and
  `docs/CONFIGURATION.md`.

### Fixed
- Test harness: no `select()` in tests, a timeout with a traceback for a stuck
  test, a guard against leaked file descriptors, and the account home is
  isolated in tests.
- Reworked documentation: CONTRIBUTING, SECURITY (private reporting through
  GitHub), RELEASING (verify-a-release steps).

### Documented
- `pve_list_storage_content` lists no guest disks and no backups with the tier roles:
  Proxmox shows a volume only to a caller with `VM.Config.Disk` (disks) or
  `Datastore.AllocateSpace` and `VM.Backup` (backups), which SR-35 keeps out of the
  roles. This is a Proxmox rule, not a fault (`docs/TOOLS.md`).

## 1.0.0 (2026-12-14)

First release. Licence: Apache-2.0.

Published on PyPI as `proxmox-mcp-0x9` (the name `proxmox-mcp` is taken there by
another project). The command stays `proxmox-mcp` and the Python package
`proxmox_mcp`. Install with `uv tool install proxmox-mcp-0x9` or
`uvx --from proxmox-mcp-0x9 proxmox-mcp`.

Checked on live single nodes running PVE 8.4, 9.2 and 9.3
(docs/TEST_REPORT.md).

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
- `proxmox-mcp doctor [--config PATH] [--online] [--json] [--strict]`: a
  read-only check of the configuration, the secret and the TLS trust. It uses
  the server's own start-up functions, so a refusal has the server's message
  and exit status; with `--strict`, warnings exit 9. It can compare the config
  and the secret with an optional `<name>.intent` file. With `--online` it also
  checks the connection and the token's privileges, names the tools the token
  is too weak for, previews which guests are in scope and explains a 401. It
  sends only `GET /version`, `/access/permissions` and
  `/cluster/resources?type=vm`.
- `proxmox-mcp token import`: stores a token secret from a hidden prompt, a
  pipe or the JSON of `pveum user token add` (or, on PVE 9, `token modify
  --regenerate`),
  atomically in a 0600 file in a 0700 directory, with an intent file and, with
  `--base-url`, a `read`-tier config. It prints the secret's fingerprint and
  the `doctor` command. `--replace` rotates a secret; a config is never
  rewritten. It warns about a token without an expiry.
- `proxmox-mcp token import --from bundle`: takes the output of `pve-lab.sh
  export` through `ssh -T` and writes the secret, intent file, cluster CA and,
  with `--base-url`, a config with the bundle's tier and allowlists, all or
  nothing. An existing CA file is never replaced.
- Test lab script `pve-lab.sh`: an `export --tier` command, to a pipe only (a
  terminal or a file is refused); `setup` writes an
  intent file per tier, tightens its own `mcp-lab-secrets` directory to 0700 and
  prints one command per tier; `status` shows each secret's fingerprint and
  expiry. A lab made with an earlier version needs `setup` run once more.
- Test lab script: `setup` refuses a storage that cannot take the lab's
  snapshots before it makes anything, says how to pass `--storage` when the
  default is missing, and no longer ends a dry run with "Lab ready". `doctor`
  (D-14) tells a missing intent file from one without an expiry.
- `doctor` warns (D-09) and `init` refuses when another local user could change
  the CA file.
- `proxmox-mcp init`: creates a new config, secret file and intent file from a
  few questions. Tier `read` by default; a higher tier needs an allowlist and a
  phrase typed at the terminal, as does a VMID list of more than 1000 IDs.
  `--non-interactive` is limited to `read`. It never overwrites a file and
  cannot write a setting that weakens the server.
- `proxmox-mcp print-client-config`: prints the MCP client entry for one config
  file (Claude Code, Kiro, OpenCode, Claude Desktop, generic JSON). It holds
  paths only, writes no file and does not read the secret.

### Changed
- The correlation id now appears in stderr log lines.

### Fixed
- A command line that can't be parsed no longer repeats the arguments on
  stderr, so a secret typed as an option doesn't reach the MCP client's log.
  Abbreviated options (`--conf`, `--log-lev`) are now refused.
- The rotation docs and the `token import` and `init` recovery messages told
  you to run `pveum user token modify --regenerate`, which PVE 8 does not have.
  They now say to remove the token, add it again and set its ACLs again, and
  name `--regenerate` for PVE 9 only.

### Fixed (found in live testing)
- `pve_get_cluster_status` with the documented read role (F-1), negative `cpu`
  just after a start (F-3), `memory` type differing between VM and container
  config (F-4).

### Notes
- The new tools need no new Proxmox privilege. `allowed_pools` needs `Pool.Audit`
  on every listed pool, for the user and each token (role `MCPPoolAudit`, see
  docs/PROXMOX_SETUP.md); without it the server refuses to start, with no
  override.
- `pve_stop_task` accepts `qmpause` (what a suspend creates), not `qmsuspend`.
- `pve_list_tasks` also lists running tasks, except with `errors_only`.
- Metrics over the point cap are an evenly spaced sample of the whole time frame,
  so short peaks can be missed.
- Aborting a container shutdown or reboot may not stop it: the task can end `OK`
  and the container still shut down.
- LXC suspend is not offered.

### Known issues
- `pve_list_storage_content` returns an empty list on ZFS storage (F-2 in
  docs/TEST_REPORT.md), cause unexplained.
- The status of a deleted guest gives `permission_denied`, not `not_found` (F-5).
