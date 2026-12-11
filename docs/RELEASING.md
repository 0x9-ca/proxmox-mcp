# Releasing proxmox-mcp

Owner: dev (T-136). Nothing publishes unless a version tag is pushed **and** a
person approves the protected `pypi` environment.

## One-time setup (repository owner, outside git)

1. PyPI: add a Trusted Publisher for project `proxmox-mcp`: owner `0x9-ca`,
   repository `proxmox-mcp`, workflow `release.yml`, environment `pypi`. No API
   token is created or stored anywhere.
2. GitHub, Settings, Environments: create `pypi` with **required reviewers**
   and a deployment rule limiting it to tags matching `v*`.
3. GitHub, Settings, Tags: protect `v*` so only maintainers can create them.
4. Resolve every `UNRESOLVED-SHA-...` placeholder in
   `.github/workflows/release.yml` to a verified full commit SHA (`make wflint`
   lists them and fails until they are gone).
5. Decide the project licence and add `LICENSE` plus a `license` field.

## Cutting a release

1. Merge to `main`; `make check` green.
2. Set `[project].version` in `pyproject.toml`, run `uv lock`, commit.
3. Tag `vX.Y.Z` (must equal the project version) and push the tag.
4. The workflow builds, runs every gate, checks the build is reproducible, and
   waits at the `pypi` environment. Approve it to publish with build
   provenance and PEP 740 attestations.

Local checks: `make build`, `make repro`, `make sbom`, `make audit-canary`.
