# Releasing proxmox-mcp (PyPI: proxmox-mcp-0x9)

Owner: dev (T-136). Nothing publishes unless a `v*` tag is pushed on a commit on
`main` and every gate passes. The `pypi` environment currently has **no required
reviewer**, so a pushed tag publishes without approval, by the repository owner's
choice. Adding a required reviewer later restores a human approval step; the
workflow needs no change.

The distribution is published on PyPI as `proxmox-mcp-0x9`. The bare name
`proxmox-mcp` belongs to someone else. The command (`proxmox-mcp`) and the import
package (`proxmox_mcp`) keep their names.

## Before the first release: manual steps (repository owner, outside git)

Do these once, before pushing a `v*` tag. Nothing publishes without them.

1. GitHub, Settings, Environments: create the `pypi` environment with a
   deployment rule limiting it to tags matching `v*`. **Required reviewers** are
   optional and currently not set (see above); with none, a pushed tag publishes
   without approval.
2. PyPI: add a Trusted Publisher for project `proxmox-mcp-0x9`: owner `0x9-ca`,
   repository `proxmox-mcp`, workflow `release.yml`, environment `pypi`. No API
   token is created or stored anywhere.
3. GitHub, Settings, Tags: protect `v*` so only maintainers can create them.
4. GitHub, Settings, Branches: protect `main` (the release workflow requires the
   tagged commit to be on `main`).

Already done in the repository: workflow action SHAs are resolved
(`make wflint`), `LICENSE` (Apache-2.0) and the `license` field exist, and the
package ships `py.typed`.

## Cutting a release

1. Merge to `main`; `make check` green.
2. Set `[project].version` in `pyproject.toml`, run `uv lock`, commit.
3. Tag `vX.Y.Z` (must equal the project version) and push the tag.
4. The workflow builds, runs every gate, checks the build is reproducible, and
   publishes from the `pypi` environment with build provenance and PEP 740
   attestations. It waits for approval only if the environment has a required
   reviewer (currently none).

Local checks: `make build`, `make repro`, `make sbom`, `make audit-canary`.
