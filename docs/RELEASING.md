# Releasing proxmox-mcp

Owner: dev (T-136). Nothing publishes unless a version tag is pushed **and** a
person approves the protected `pypi` environment.

## Before the first release: manual steps (repository owner, outside git)

Do these once, before pushing a `v*` tag. Nothing publishes without them.

1. GitHub, Settings, Environments: create the protected `pypi` environment with
   **required reviewers** and a deployment rule limiting it to tags matching `v*`.
2. PyPI: add a Trusted Publisher for project `proxmox-mcp`: owner `0x9-ca`,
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
   waits at the `pypi` environment. Approve it to publish with build
   provenance and PEP 740 attestations.

Local checks: `make build`, `make repro`, `make sbom`, `make audit-canary`.
