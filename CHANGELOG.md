# Changelog

## Unreleased

Changes since 1.3.0. The release number and date are not set. No tool,
argument, config key or privilege is added, removed or moved, and no existing field changes
type. An existing config file works unchanged. Two things you may notice at once: a new
start-up warning when a clone limit comes from the environment, and a stricter rule on the config
`digest` that a real Proxmox node already meets.

### Security-relevant
- **Start-up warning for clone limits set in the environment.** With `clone_tools = true`, the
  server and `doctor` now print one warning line for each of `allowed_vmids`, `allowed_pools` and
  `confirm_destructive` that is set through its `PROXMOX_MCP_` environment variable, whatever the
  value is (a stricter one included). The line names the setting and never prints a value. The
  variable already took precedence over the config file; this only tells you, so the file may
  not show the limit in force. To silence a line, unset the variable and set the value in the
  config file. Nothing is refused: refusing these from the environment would need a major
  release.
- **The config `digest` must be 40 or 64 hex digits.** `pve_get_vm_config`,
  `pve_get_container_config`, `pve_get_vm_pending` and `pve_get_container_pending` show `digest`
  only when it is 40 or 64 hex digits (either case), the form the update tools accept. Any other
  value fails the read as `upstream_invalid_data`, as an over-long identifier does. The nodes we
  tested send 40 hex digits, and no Proxmox release that sends another form is known to us. The
  output schema shows the form. This replaces the 1.3.0 rule, which allowed any digest up to 64
  characters.
- **A shown tag is always a whole tag.** Only the first 544 characters of a guest's tag string are
  read. When the string is longer, the tag that reaches that point is now left out even if it
  ends there, and the list ends in the `…[truncated]` item as before. Before, the part that was
  read could be shown as a tag of its own. A tag over 32 characters is still shown cut and ends in
  the marker itself.
- **List reads no longer fail on rows you cannot see.** `pve_list_tasks` and `pve_list_storage`
  check the identifiers of a row only after the allowlists have decided it is in scope, so a
  malformed row that your allowlists hide no longer fails the whole call. A malformed row in
  scope still fails it (a row with an identifier over its cap is still left out and counted in
  `dropped`), and rows past the item cap are still checked.
- **A free-number answer that is not the number is now `upstream_invalid_data`.** The clone
  tools read `GET /cluster/nextid` with the new number before cloning. Any success answer that is
  not exactly the number as text (an integer, another number, `null`, an object) now gives
  `upstream_invalid_data` with its fixed text, and no clone request is sent. Before, it gave
  `target_not_allowed`; the 1.3.0 notes say "any other answer is refused the same way", which
  this replaces. In the audit log these answers are now an error, no longer a refusal (the outcome
  changes from denied to error). A number that is taken (status 400 with an error on `vmid`)
  still gives `target_not_allowed`.
- **The free-number read must carry the number.** The request registry now has a required-key
  rule: a call to that endpoint without `vmid` is refused before it is sent, and the server
  refuses to start if the entry loses that requirement.
- **The path backstop covers seven more classes.** The list of Proxmox paths that no tool may
  call, a second check behind the tool registry, now also covers the cluster log, node
  configuration, writes under storage content, the guest D-Bus state, node replication and
  container image fetches, and its patterns for node and guest creation are wider. No tool
  uses any of these paths.
- **Clone tool descriptions say that `pool` is refused without a pool list.** Wording only; the
  refusal itself came with 1.3.0.
- **Wording of two output descriptions.** The `CloneHandle` and `TaskStatusRecord` descriptions
  now say that a task ID in a result comes from Proxmox and is checked to belong to the call's
  node and guest, or, where a tool only reads a task, is the one you sent. `MetricPoint` and
  `CloneHandle` lost internal process wording.
- **Changed security goldens** (each regenerated and read by Security):
  - `tests/security/output_models.golden.json`: the `pattern` of the config `digest` (four tools),
    and description wording of `CloneHandle` (two tools), `MetricPoint` (two tools) and
    `TaskStatusRecord` (eighteen tools). Nothing else moved.
  - `tests/security/mcp_surface_clone_destructive.golden.json`: the two clone tool descriptions
    (the `pool` clause only).
  - `tests/security/registry.golden.json`: a `required` field on every entry (`[]` on 43,
    `["vmid"]` on the free-number read).

### Upgrade steps
- None are required. If you set a clone limit through the environment and want no warning, move
  it to the config file.

### Changed
- The documentation now states what the length cap counts: the cleaned text, with the marker
  inside the cap. The 1.3.0 wording is correct but did not say it.
- The documented way to verify a download (`docs/RELEASING.md`, "Verify a release") now checks
  the workflow and the tag, not only the repository, and needs `gh` 2.68 or newer.
- `doctor` and start-up: when a token holds `SDN.Use` on `/`, `/sdn` or `/sdn/zones` and
  `clone_tools` refuses it, the separate warning about `SDN.Use` on a whole zone is no longer
  printed. A grant there that propagates covers every zone, so the extra warning only repeated
  the refusal; the warning is dropped next to such a refusal in every case, so with a wide grant
  that does not propagate, a separate zone grant shows its warning once the wide one is removed.
  The refusal and its text are unchanged. With `allow_overprivileged_token`, where the refusal
  is only a warning, the zone warning is printed as before. (The 1.2.0 notes say
  `doctor` may print both lines for the same grant; that is no longer so.)

### Fixed
- `pve_list_tasks` and `pve_list_storage`: see the list-read item above (a hidden malformed row
  no longer fails the call).

### Tests and records
- New check `scripts/check_sr_items.py`, run by `make traceability`: every "SR-NN item N"
  pointer in the tree must name a numbered item of that requirement.
- More tests: the renewed guest check before a backup with a guest ID list and `wait`; the
  taken-number answer with the recorded 8.4 and 9.3 bodies replayed whole; the digest in the
  hostile-text corpus; the tag read at each place the 544-character bound can fall; a fuzz
  property that no longer searches a `*` secret in masked text; the path backstop by class.
- A path that opens but is not a terminal is refused by the terminal check (test only).
- Sprint 7 gate record added under `docs/security/reviews/`.

### Known limits
- A guest config whose `digest` is not 40 or 64 hex digits fails the whole read. The update
  tools already accept only that form, and no Proxmox release that sends another form is known.
- The clone limits set in the environment take precedence over the file and are warned about,
  not refused.

## 1.3.0 (2026-12-16)

A minor release: tighter output limits and a few extra checks, with one new output field. All of
the changes since 1.2.0 are tightening or additive: no tool, argument, config key or privilege is added, removed or
moved, and no existing field changes type. One output field is new (`dropped`), which is a minor
change under docs/VERSIONING.md. An existing config file works unchanged.

### Security-relevant
- **Clone tools: `pool` is refused without a pool list.** `pve_clone_vm` and `pve_clone_container`
  accepted a `pool` argument with a guest list and no `allowed_pools`, and sent it on unchecked.
  It is now refused before any request with `target_not_allowed` (the text of every unusable
  number). With `allowed_pools` set nothing changes: `pool` is still required and must be listed.
  A call that named a pool under a guest list alone must drop the argument or set `allowed_pools`.
- **Output scoping, clip half (T-256.2).** Free-form labels are now cut to a smaller cap and end
  in the marker `…[truncated]`; the row is always kept. Caps: guest name and container host name
  64 characters (was 128); the guest `status`, `lock`, `qmpstatus` and similar fixed-vocabulary
  config tokens, storage content `content` and `format`, and backup `time` 32 (was 256);
  the structured config strings `agent`, `machine`, `vga`, `startup` and `features` and the task
  `user` 128 (was 256); the `boot` and `cpu` config strings 256 (unchanged, because valid values
  of these two run over 128); other names 128 and other short text 256 (both unchanged).
  A config `digest` is an identifier: it is shown whole up to
  64 characters, and a longer one fails the read. A label shown cut ends in the marker and is at most its
  cap long (exactly the cap, except for a raw value longer than four times the cap
  plus 64 characters, where the part left after cleaning can be shorter); the cut value is not
  usable as an identifier. There is no per-record flag for cut fields: the marker is the only
  sign. The NIC `name` and `bridge` are not cut: as in 1.2.0 a value over 64 characters or
  outside the pattern is left out; only their limit in the output schema changed (256 to 64).
  A boot order of 20 devices is 135 characters and a `cpu` line of 151 was accepted on the lab
  nodes, so those two fields keep the cap of 256.
- **Tags are filtered to the Proxmox class.** A tag is shown only if it is made of ASCII
  letters, digits, `_`, `.`, `+` and `-` and does not start with `.`, `+` or `-`; at most 16 tags
  of at most 32 characters. If anything was left out (a tag outside the class, more than 16, or
  text cut before it was read), the list holds at most 15 tags and ends with one extra item
  `…[truncated]`. That item is not a valid tag, so a list read back and written with `tags` is
  refused and does not silently drop the tags that were not shown. This reduces room for text; it
  does not stop instruction text inside the allowed length.
- **Rows left out are now counted: `dropped` (T-256.1).** The ten list tools return an integer
  `dropped`: the rows left out whole for an over-cap identifier among the rows that passed the
  allowlists (0 when none; always 0 today for `pve_list_storage` and `pve_list_backups`, where no
  listed row can hold such an identifier). With `truncated` false, rows listed plus `dropped`
  equal `total`.
  Rows an allowlist hides are in neither `total` nor `dropped`, so the count says nothing about
  guests outside the token's scope. Rows removed before counting because they are not that kind
  of object (a backup row without a standard vzdump file name, a guest volume without a guest ID
  under a VMID or pool list) are in neither either. See docs/TOOLS.md.
- **Clone refuses a taken number of either kind before the request (T-267).** Just before the
  clone request, `pve_clone_vm` and `pve_clone_container` read `GET /cluster/nextid` with `vmid`
  set to the new number (never without it, so Proxmox cannot choose a number). Only an answer that
  is that number lets the clone go out. The answer for a taken number, whether or not the token
  can see the guest and whatever its kind, is the fixed `target_not_allowed` refusal with no
  Proxmox words; any other answer is refused the same way, and a failed read is its own error and
  sends no clone. The read needs no privilege beyond a valid token. The case recorded in 1.2.0
  Known limits (a VM clone onto a number held by a container outside the token's pools: a failed
  task after the disk copy) is closed. A taken number is recognised by the status code 400 and an
  error on `vmid`, not by Proxmox's status text, so a proxy or gateway that rewrites that text does
  not change the refusal. Checked against the live answers of PVE 8.4 and 9.3 (recorded as test
  fixtures; single node each, on a direct connection and through a hop that copies the status
  line). A hop that rewrites the status text was tested only with recorded answers whose text was
  changed, not with a real one.
- **A task ID you send is limited to 256 characters (T-256.3).** One of 257 to 512 characters
  (the format allows 512) is refused as `invalid_input` before any request, instead of reaching
  Proxmox and failing as `upstream_invalid_data` (`pve_stop_task` refused it later). The limit is
  on the argument only; a longer task ID in a Proxmox reply is still parsed and left out of a
  list whole. The task `id` in a status read is now taken from the validated task ID and no
  longer from Proxmox's reply, so an odd `id` there cannot fail a status read after a change.
- **`pve_create_backup` checks the guest again just before the request (T-258.1).** After its last
  read the tool renews the guest snapshot and requires the guest (node, pool, allowlists, no lock)
  once more; a guest that moved out of its scope or got a lock in between is refused with the
  usual fixed answers and no request is sent.
- **Changed security goldens** (each regenerated and read by Security):
  - `tests/security/mcp_surface.golden.json`, `mcp_surface_lifecycle.golden.json`,
    `mcp_surface_destructive.golden.json`, `mcp_surface_backup.golden.json`,
    `mcp_surface_backup_lifecycle.golden.json`, `mcp_surface_clone_destructive.golden.json`:
    only the `maxLength` of the task ID argument (T-256.3).
  - `tests/security/output_models.golden.json`: `maxLength` and `maxItems` values of the label and
    tag fields (T-256.2), and one integer property `dropped` (default 0, not required) on each of
    the ten list models (T-256.1).
  - `tests/security/registry.golden.json`: one new entry, the free-number read (T-267), limited
    to one GET with one key.
  - `tests/fixtures/tier_tools.json` and `tests/fixtures/pool_treatment.json`: unchanged.

### Upgrade steps
- None. Clients that read `tags` back should expect the final `…[truncated]` item when a list
  was cut, and must not write a `tags` value built from such a list with the item removed: `tags`
  replaces all tags, so the ones that were not shown would be deleted. Clients that sent a task
  ID of 257 to 512 characters now get `invalid_input`.

### Changed
- A guest name or container host name over 64 characters is now shown cut with the marker
  (before: up to 128), and so are the other labels over the caps above (before: up to 256).
  Proxmox accepts longer values.
- At most 16 tags are shown (before: 64), each of at most 32 characters (before: 128).
- A tag outside the Proxmox class is no longer shown (before: any text up to the cap).
- `docs/TOOLS.md`, SR-23 and the traceability table describe the above.

### Fixed
- A clone onto a number held by a container outside the token's pools no longer fails late (T-267).

### Tests and records
- The scope fuzz test compares whole messages instead of searching for random values (T-266);
  the release attestation and PEP 740 records of 1.0.0, 1.1.0 and 1.2.0 were checked
  (docs/TEST_REPORT.md, T-255); the release checklist gains a line for items a Security ruling
  marks "before the tag" (T-269); the lab window of this sprint is in docs/TEST_REPORT.md.

### Tested on
- The free-number read before a clone: the answers were recorded on single nodes of PVE 8.4.21
  and PVE 9.3.1 on 2026-12-15, on a direct connection. An earlier build of the check was run
  through the product on both nodes; the final rule has been run only in the test suite, against
  answers rebuilt from the recorded values (docs/TEST_REPORT.md, Sprint 6 lab window).
- The label caps were compared with what the same two nodes accept (the same section, block 0).
  The label caps, the tag filter, `dropped`, the task ID limit and the second guest check of
  `pve_create_backup` were not run through the product on a live node; the test suite covers them.
- Clusters, HA-managed guests and Proxmox Backup Server storage remain untested with the built
  tools.

### Known limits
- The Known limits of 1.2.0 still apply, except its last two lines (the clone onto a number held
  by a hidden container, and the missing clip half), which this section closes.
- The server shows at most 16 tags of 32 characters and accepts up to 32 tags of 64 characters
  on write, so it can write tags that a later read does not list.
- The rule that recognises a taken clone number was written from the answers PVE 8.4 and 9.3
  gave on a direct connection to a single node, and it has not been run on a live node in its
  final form. A refusal it does not recognise fails closed: no clone is sent. No further lab
  window was run for it: the repository owner declined one on 2026-12-16.
- Not measured on a real node: the order in which Proxmox's own refusals apply when a clone
  names a number in use, and the free-number read behind a real intermediary (same decision).
- Not measured on a live node: how long `qmpstatus`, `running_machine` and `running_qemu` can be
  (caps 32, 64 and 64).

## 1.2.0 (2026-12-15)

A minor release: two optional tool groups that are off by default (start one backup; make one full
copy of a guest), stricter handling of what Proxmox returns, and a few new start-up and library
refusals. With the new switches off, no privilege is added or accepted. An existing config file
works unchanged, but one new start-up refusal can stop a server that starts today (see Upgrade
steps). See docs/VERSIONING.md.

### Security-relevant
- **New optional privileges, behind new file-only switches.** `backup_tools` (already in 1.1.0)
  now also registers `pve_create_backup`. The new `clone_tools` switch registers the clone tools
  and makes the start-up check accept `VM.Clone` (on `/pool/<pool>` or `/vms/<id>`),
  `Datastore.AllocateSpace` (on `/storage/<id>` for a storage in `allowed_storages`, the same
  grant as for `backup_tools`) and, optionally, `SDN.Use` on a bridge path
  (`/sdn/zones/<zone>/<bridge>`, role `MCPCloneNetwork`). `SDN.Use` on a whole zone is a warning;
  on `/`, `/sdn`, `/sdn/zones` or any other path it is refused. With `clone_tools` off, all of
  these stay refused, exactly as in 1.1.0. Setup: docs/PROXMOX_SETUP.md section 14.
- **What the privileges allow in Proxmox.** `VM.Clone` with `VM.Allocate` and
  `Datastore.AllocateSpace` lets a token copy any guest it holds `VM.Clone` on into any pool it can
  allocate in, until the storage is full. `SDN.Use` lets a guest of the token attach to that
  bridge; a copy appears on the same bridge as its source with the same addresses and a new MAC
  address. The backup pair also lets a direct API user prune old backups, start list, `all` and
  pool backups, and restore over a guest. The server offers none of these: only the checks of this
  server stand between the model and them. Use a token, a storage and a server instance of their
  own, and leave the switch off if that is not acceptable (SECURITY.md, residual risks).
- **Two new endpoint-registry entries for clones and one for backups**, each limited to exactly one
  method and path template, with a fixed pin that is a security control: `POST
  /nodes/{node}/vzdump` (`vmid`, `storage`; `mode=snapshot`, `remove=0`, `compress=zstd` fixed;
  without `remove=0` Proxmox prunes older backups with the same token), and `POST
  /nodes/{node}/qemu/{vmid}/clone` and `POST /nodes/{node}/lxc/{vmid}/clone` (`newid`, `pool`,
  `storage`, and `name` for a VM; `full=1` fixed, so a template clone is never linked). Every other
  `vzdump`, `backup` and `clone` path stays refused for every method. A list of guests, `all`, a
  pool and every other vzdump option cannot be sent.
- **Output scoping: identifier fields are never clipped (T-256).** A field that names an object and
  may be used in a later call is shown whole or not at all. Caps: node name 63 characters (was
  128), snapshot `name` and `parent` 40 (was 128), `pool` in `pve_list_cluster_resources` 64 (was
  256), task `id` 128 (was 256), task ID (`upid`) 256 (unchanged), volume ID 256 in
  `pve_list_storage_content` (unchanged) and 200 in `pve_list_backups`. Before, a value over its
  cap was cut and marked; now a list row that holds it is left out whole and the call succeeds, and
  a single-object result fails with `upstream_invalid_data`. A left-out row still counts in
  `total`, so with `truncated` false a `total` above the rows listed means rows were left out; the
  server logs one line per call with the count. A task ID over 256 characters (the format allows
  512) is left out of a task list, and a read or wait by that ID fails with
  `upstream_invalid_data`, as before. Other short text fields keep their caps (names and tags 128,
  other short text 256). No field is added, removed or retyped. This reduces the room another party
  has in a field that is always returned; it does not stop instruction text inside the allowed
  length. Docs: docs/TOOLS.md, SR-23.
- **Output scoping: disk lines and network fields (T-263).** In `pve_get_vm_config`,
  `pve_get_container_config` and the two pending tools, a disk or mount line (`spec`) is rebuilt
  from a recognised volume ID and the options whose key and value match a strict pattern. Every
  network field (`name`, `bridge`, `tag`, `rate`, `mtu`, `type`, `firewall`, `link_down`, `ip`,
  `gw`, `ip6`, `gw6`) is shown only when its value matches the pattern of that field. Other
  options (for example `serial`) are no longer returned. A value outside its pattern is left out
  (the field is `null`) or, for a disk line without a recognised volume ID, replaced by the fixed
  text `[unrecognised]`; nothing is cut to a shorter value. A `null` network field means "not
  shown", not "off" or "not set". Letters in interface and bridge names are ASCII only on purpose,
  and a field repeated in one value is left out. Valid Proxmox values are unchanged, and a
  `firewall` or `link_down` value other than `0` or `1` no longer fails the call. This does not
  stop instruction text that matches a pattern. Docs: docs/TOOLS.md.
- **A call to an unknown tool name** returns the standard error envelope (code `unknown_tool`,
  category `not_found`), does not repeat the name, and looks the same for a tool above the enabled
  tier or behind a switch that is off. It now also writes one `denied` audit record (tool and tier
  `unknown`, no arguments; the name is not recorded). Docs: docs/TOOLS.md, docs/AUDIT_LOG.md.
- **`ca_bundle` check.** A CA file that another local user could change (not owned by you or root,
  writable by group or others, or under a world-writable directory) now stops the server at start
  with the TLS exit status 5, and `doctor` D-09 fails the same way instead of warning.
- **Library use:** a server from `create_server` refuses `add_tool` and the `tool()` decorator
  except from `register_enabled`, and `register_enabled` runs once per server, so a tool cannot
  be added after start-up or outside the registry. The stdio server is unchanged.
- **`pve_stop_task` keeps refusing backup and clone tasks** (`vzdump`, `qmclone`, `vzclone`); only
  the refusal text is new: "Backup and clone tasks cannot be stopped by this server ...". Stop such
  a task in the Proxmox web interface.
- Hardening with no known attack path: the token secret is masked in tool output and in error
  text, as it is in the logs, since 1.1.0. See
  [docs/security/SECURITY_NOTES.md](docs/security/SECURITY_NOTES.md).
- **Changed security goldens** (each approved by Security):
  - `tests/security/registry.golden.json`: three new entries (`backup_create`, `qemu_clone`,
    `lxc_clone`), no existing entry changes.
  - `tests/fixtures/tier_tools.json`: three new groups (the tools behind `backup_tools`, at read
    and lifecycle tier, and behind `clone_tools`); the three tier lists are unchanged.
  - `tests/security/output_models.golden.json`: new models for `pve_create_backup`,
    `pve_clone_vm`, `pve_clone_container` and `pve_list_backups`; the `notes` text of
    `pve_list_storage_content` is removed; `maxLength` changes on the identifier fields named
    above (node name, snapshot `name` and `parent`, pool, task `id`). No other property,
    `required` entry or type changes, and T-263 changes no schema.
  - `tests/fixtures/pool_treatment.json`: a row for each of the four new tools.
  - `tests/security/mcp_surface.golden.json`, `mcp_surface_lifecycle.golden.json`,
    `mcp_surface_destructive.golden.json`: only the description of `pve_list_storage_content`
    changes.
  - New: `mcp_surface_backup.golden.json` (the surface with `backup_tools` on),
    `mcp_surface_backup_lifecycle.golden.json` and `mcp_surface_clone_destructive.golden.json`.
    With both switches off no existing surface changes other than the description above.

### Upgrade steps
- **`ca_bundle` that others can write:** the server no longer starts (exit status 5). Under umask
  002 (private-group distributions) a copied CA is group-writable. Fix with one command:
  `chmod go-w /path/to/ca.pem`. If the file's directory is world-writable, or the file belongs to
  another user, move a copy you own into a private directory.
- **Library use only:** code that adds its own tools to a server from `create_server` must register
  them through the registry, and must not call `register_enabled` twice (make a new server).
- **Backups** (a named minor-release exception in docs/VERSIONING.md): `pve_list_storage_content`
  no longer returns backup volumes. If you listed backups with it (with the `backup_tools` roles
  granted), use `pve_list_backups`. A token accepted through `allow_overprivileged_token` with
  `backup_tools` off loses backup listing: the old tool no longer shows backups and the new one
  is not registered.
- **To use the new tools:** set `backup_tools` and, for clones, `clone_tools` in the config file
  (both are file only; both need `allowed_storages`, and `clone_tools` needs `allowed_vmids` or
  `allowed_pools`), create the roles and grant them on the paths named in docs/PROXMOX_SETUP.md
  sections 13 and 14 to the user and the token, and run `proxmox-mcp doctor --online`. The roles
  are `MCPBackupStorage` (`Datastore.AllocateSpace`), `MCPGuestBackup` (`VM.Backup`),
  `MCPGuestClone` (`VM.Clone`) and the optional `MCPCloneNetwork` (`SDN.Use`). Without
  `MCPCloneNetwork`, guests with a network device cannot be cloned.
- Otherwise none.

### Added
- `pve_list_backups` (read tier, with `backup_tools`): lists the vzdump backups of one listed
  storage (volume ID, owner VMID, guest type, file-name time, format, size; notes only with free
  text on), filtered by `allowed_storages`, `allowed_vmids` and `allowed_pools`. Backups on a
  Proxmox Backup Server storage are not listed.
- `pve_create_backup` (lifecycle tier, with `backup_tools`): starts one vzdump backup of one guest
  into one listed storage and returns the task ID. Nothing is pruned or deleted. Checks before the
  request: the guest is on the given node, passes the allowlists and is unlocked; the storage is
  active, holds `backup` and has 5 percent free; the guest is under `backup_max_per_guest`; no
  backup runs on the node (`backup_busy`). If the running-task list cannot be read, the call goes
  ahead with the warning `busy_check_unavailable`. New errors: `backup_busy`,
  `backup_check_blind`, `backup_limit_reached`, `storage_not_usable`.
- `backup_max_per_guest` (file only, default 5, 1 to 50): the cap on backups per guest and storage.
- `pve_clone_vm` and `pve_clone_container` (destructive tier, with `clone_tools`): make one full
  copy of one guest onto one listed storage under a new VMID (`new_vmid`), start one task and
  return its ID. Both numbers must pass the allowlists and a human confirms
  (`clone qemu 100 on pve1 to 150`). A running container is refused (`source_running`); the storage
  must be active, offer `images` or `rootdir` and have room for the source (the larger of its
  `maxdisk` and its disk sizes, plus 5 percent); with `wait`, a finished task is read back
  (`clone_unverified`, with a reason). Results carry fixed warnings (`onboot_copied`,
  `protected_copy`, `duplicate_hostname`, `network_copied`). New error: `clone_busy`. A new number
  held by a guest the token cannot see gets the same answer as any other unusable number
  (`target_not_allowed`), not an "outcome unknown" error; the one exception, a VM clone onto a
  hidden container, is under Known limits. Docs:
  docs/TOOLS.md, docs/PROXMOX_SETUP.md section 14.
- New confirmation target `new_vmid`: the question and the `confirm` string name both numbers, and
  both are locked while a clone runs.
- `clone_tools` setting (file only, default `false`); `allowed_storages` is now mandatory with it
  too, and `PROXMOX_MCP_ALLOWED_STORAGES` is refused from the environment while either switch is
  on.
- Start-up and `doctor --online` accept the clone privileges with `clone_tools` (see
  Security-relevant); `doctor --online` D-22 and a start-up warning report listed storages that hold
  backups together with guest disks, or whose content cannot be read (counts only), with either
  switch.
- docs/TOOLS.md: a table of the task types that Proxmox HA starts, with what was seen live (see
  Documented).

### Changed
- `pve_list_storage_content` no longer returns backup volumes: with `content=backup` it answers an
  empty list without a request, and unfiltered the backup volumes are dropped. Its backup `notes`
  output is removed. Backups are listed by `pve_list_backups`.
- Identifier fields are shown whole or not at all, and the caps of the node name, snapshot name and
  parent, pool and task `id` are tighter (see Security-relevant). A list row over a cap is left out.
- Disk and mount lines and network fields of a guest config are shown only when they match a
  pattern; options such as `serial` are no longer returned (see Security-relevant).
- An unknown tool name gets the `unknown_tool` envelope and one `denied` audit record.
- A `ca_bundle` that others can change stops the server at start (exit status 5), and `doctor`
  D-09 fails instead of warning.
- Library use: `add_tool` and the `tool()` decorator are refused outside `register_enabled`.

### Fixed
- Fixed during live testing: the backup busy check now refuses with `backup_check_blind` when the
  token cannot see other users' tasks on the node (needs `Sys.Audit` on the node); a clone onto a
  number held by a guest the token cannot see gets the not-available answer (except a VM clone
  onto a hidden container, see Known limits); the EFI disk option
  `ms-cert` is shown for its four values (`2011`, `2023`, `2023w`, `2023k`).

### Documented
- With `wait: false` the `ok` result means only that Proxmox accepted the request, not that the
  task succeeded (docs/TOOLS.md).
- HA task types (docs/TOOLS.md): `hastart` and `hastop` are guest tasks; `hamigrate` is hidden and
  not stoppable (confirmed live on PVE 8.4 and 9.3, ID is the guest VMID); `harelocate` and
  `hashutdown` were not seen on either version and stay hidden because any type not listed counts
  as node-level. Command-line HA migrate and relocate start no `ha*` task.
- A reboot of a VM with no OS agent can leave a pending reboot; the task of a deleted guest is
  refused under `allowed_pools`.
- A copy of a container keeps the source's host name and addresses, and a copy of a protected guest
  is protected. A container cloned onto a storage that another writer fills during the copy can be
  reported as successful with an unusable root file system, below the 1 percent threshold the
  read-back checks: verify a container clone before use.
- Setup guide sections 13 and 14: the backup and clone grants come in addition to the roles of the
  token's tier and to `MCPNodeAudit` on the node, and the examples now include the node line. A
  backup or clone token that holds only the extra roles makes `doctor` warn that the tier needs
  privileges it lacks (D-19). `SDN.Use` on `/`, `/sdn` or `/sdn/zones` is refused, and `doctor` may
  also print the zone warning for the same grant.

### Tested on
- Unit, integration and security tests with a fake Proxmox, on every change.
- Before the tools were built, the Proxmox behaviour they rely on (permissions, task types, pins,
  the backup lock, clone clean-up) was checked in a lab on PVE 8.4 and 9.3, single nodes and
  two-node clusters (docs/TEST_REPORT.md).
- The built `pve_create_backup`, `pve_clone_vm` and `pve_clone_container`, and the setup guide
  commands (sections 3 to 6, 13 and 14), were run live on 2026-12-15 against single nodes of
  PVE 8.4.21 and PVE 9.3.1, with a real guest agent, and the findings were fixed before release
  (docs/TEST_REPORT.md). Backup was run in stop, snapshot and suspend modes, including a real guest
  agent freeze and thaw of the guest's file systems. Clone was run for a VM and a container, with
  and without `SDN.Use` on the bridge, and including the `storage_exhausted` case.
- The 2026-12-15 live runs on PVE 8.4.21 and 9.3.1 also cover the busy-check probe (403 without
  and 200 with `Sys.Audit`), the refusal and the pass-through, and the taken-number refusal for VM
  and container clones. Clusters, HA-managed guests and Proxmox Backup Server storage remain
  untested with the built tools.

### Known limits
- Backup and clone tasks cannot be stopped through this server.
- The backup-busy check is best effort across several server instances and scheduled jobs; the
  Proxmox backup lock remains the real control. If the task list cannot be read the call goes ahead
  with `busy_check_unavailable`.
- Without `Sys.Audit` on the node, which every tier already needs, `pve_create_backup` is refused
  (`backup_check_blind`) and the clone tools carry `busy_check_unavailable`. At start-up and in
  `doctor` (D-18, D-19) a warning says so when `backup_tools` is on at tier lifecycle or above and
  the token holds no `Sys.Audit` on a node.
- `backup_max_per_guest` counts only backups with a standard vzdump file name, so on a Proxmox
  Backup Server storage the cap is inactive.
- Clusters, HA-managed guests and Proxmox Backup Server storage remain untested for the tools
  themselves.
- With a running guest agent, a snapshot-mode backup freezes and thaws the guest's file systems
  (verified on PVE 8.4 and 9.3). On PVE 9 Proxmox may also ask the agent to adjust the guest clock
  under the guest's own settings; this was not seen in the lab with a running agent on PVE 9.3.
- A disk or mount line whose volume name contains a space is shown as `[unrecognised]`, like a
  host CD-ROM device and a container bind mount by host path.
- A VM clone onto a number held by a container that the token cannot see (outside its pools) is not
  refused at once: Proxmox starts the task and the task fails (`ok: false`, `exitstatus: error`, no
  further detail), and on PVE 8.4 only after the disk copy; Proxmox removes the temporary disk and
  nothing is left behind. Every other clone onto a number held by a hidden guest is refused at once
  with `target_not_allowed`. Planned: a pre-check that covers both kinds.
- The clipping of long labels, tags and network-device fields (the clip half of output scoping) is
  not part of 1.2.0 and is planned. Identifier fields are never clipped (see Security-relevant).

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
