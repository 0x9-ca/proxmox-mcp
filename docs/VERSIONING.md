# Versioning and support

proxmox-mcp (PyPI: `proxmox-mcp-0x9`) uses [Semantic Versioning](https://semver.org):
`MAJOR.MINOR.PATCH`. Tags are `vX.Y.Z`, and the tag must equal the version in
`pyproject.toml`. Each release has a dated section in [CHANGELOG.md](../CHANGELOG.md).

## What the public interface is

The interface that these rules protect is what an operator, an MCP client or a
model depends on:

- tool names and their argument names and types;
- which tier each tool belongs to (`read`, `lifecycle`, `destructive`);
- configuration keys, their meaning and their defaults, and the exit statuses of
  the command line;
- the fields of tool output and the audit log;
- the Proxmox privileges the server needs for each tier;
- the minimum Python version and the tested Proxmox VE versions.

The Python modules under `proxmox_mcp` are not a public API. They can change in
any release.

## What each number means

| Change | Release | Examples |
|--------|---------|----------|
| Bug fix, documentation, a refusal that was missing, a dependency update with no visible change | patch | A wrong error text; a guard that let a bad value through |
| New tool, new optional argument, new optional config key, new output field | minor | A new read tool |
| **A new Proxmox privilege requirement** | **minor at least, never a patch** | A tool that needs a privilege your current token role lacks |
| Removing or renaming a tool, argument, config key or output field; moving a tool to a higher tier; a changed default; a changed meaning; raising the minimum Python or Proxmox version | major | `pve_stop_vm` becoming `destructive` |

Rules that follow from this:

- **A new privilege is never a patch.** A patch release works with the token and
  the roles you already have. A release that needs a new privilege is a minor
  release, has a "Security-relevant" heading in its notes and an upgrade step
  that names the privilege and the role to add. Install it only after you have
  read that step.
- **A tool never moves to a lower tier without a note.** A tool that moves to a
  higher tier is a major change. A tool added at a tier is a minor change.
- **Output caps, shown values and output fields are a minor matter.** Lowering an output
  cap, filtering the values shown (for example showing only the tags that fit the Proxmox
  class), and adding an output field are minor-release changes, not patches and not major.
  The notes carry an entry under "Security-relevant" for each. A value that was shown before
  may then be shown cut, shown differently or left out, so the entry says which fields and
  what the limit is. Removing or renaming an output field stays a major change.
- **Tightening a check is not breaking** if it only refuses what the documentation
  already said was refused. It is listed in the notes.
- The release notes list every change to the security test goldens
  (`tests/security/*.golden.json`, `tests/fixtures/tier_tools.json`) under
  "Security-relevant".
- **Named exception, 1.2.0:** `pve_list_storage_content` stopped returning backup volumes and
  their `notes` output. This is treated as a minor change, not a major one, although it removes
  output. Backups were only a side effect of a general listing (visible only with the optional
  backup roles granted); the dedicated tool `pve_list_backups` replaces them, and the 1.2.0
  upgrade steps call it out. It does not widen into a rule: any other removal of a tool,
  argument, config key or output field stays major.

## Deprecation

A tool, argument, config key or output field that will go away is first
deprecated in a minor release: it keeps working for at least one more minor
release, logs or reports a warning, and the notes name its replacement. It is
removed only in a major release.

## What is supported

- **Only the latest release is supported.** Fixes are made on the latest
  release; there are no backports. Upgrade to get a fix.
- **Proxmox VE:** 8.4 and 9.x, tested on single nodes
  ([TEST_REPORT.md](TEST_REPORT.md)). Clusters and HA-managed guests are not
  tested. The tested versions of each release are in its notes.
- **Python:** 3.12 or later.
- The software is provided as is, without warranty (see [LICENSE](../LICENSE)).
  Replies to issues are best effort; see [SUPPORT.md](../SUPPORT.md).

To check what you run: `proxmox-mcp --version`, and compare it with the latest
[release](https://github.com/0x9-ca/proxmox-mcp/releases). To check that a
release is genuine, see [Verify a release](RELEASING.md#verify-a-release).
