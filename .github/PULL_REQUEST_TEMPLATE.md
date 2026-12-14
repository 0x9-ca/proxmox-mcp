## What and why

<!-- One or two sentences. Link the issue: "Fixes #123". -->

Issue or task:

## Checklist

- [ ] `make check` passes locally (paste the last line of the output).
- [ ] Tests added or changed; a refusal test asserts that no request reached the fake PVE.
- [ ] Docs updated if behaviour, settings or tools changed.
- [ ] `CHANGELOG.md` updated (a line under the unreleased section, if the change is visible to users).
- [ ] No new dependency, or it is listed in `docs/DEPENDENCIES.md`.
- [ ] No secret, token id, address or host name in code, tests, fixtures or this description.
- [ ] If this changes a golden file (`tests/security/*.golden.json`, `tests/fixtures/tier_tools.json`)
      or the endpoint registry: the diff is in the description and a maintainer reviewed it.
      Do not regenerate a golden file only to make CI pass.
- [ ] If this needs a new Proxmox privilege: say so here. It is a minor release, never a patch.

A suspected vulnerability does not belong in a pull request. Use
[private reporting](https://github.com/0x9-ca/proxmox-mcp/security/advisories/new).
