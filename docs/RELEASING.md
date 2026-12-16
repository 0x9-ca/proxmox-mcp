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
5. GitHub, Issues, Labels: create every label in
   [`.github/labels.yml`](../.github/labels.yml) before the issue forms go live,
   in particular `needs-triage`, `setup-help`, `needs-info`, `security-relevant`,
   `privilege-change`, `proxmox-8` and `proxmox-9`. A form that names a missing
   label files the issue without it. Keep the forms' `labels:` in sync with
   that file.

Already done in the repository: workflow action SHAs are resolved
(`make wflint`), `LICENSE` (Apache-2.0) and the `license` field exist, and the
package ships `py.typed`.

## Pre-tag checklist

Do not push the tag until every line is true. Tags are not reused.

- [ ] The manual steps above are done and the `pypi` environment is as intended
      (including whether it has a required reviewer).
- [ ] `[project].version` in `pyproject.toml` is the version to release, and
      `uv.lock` is up to date (`uv lock --check`).
- [ ] `CHANGELOG.md` has a section `## X.Y.Z (YYYY-MM-DD)` with the real date,
      and it follows the [notes template](#release-notes-template).
- [ ] The version number follows [VERSIONING.md](VERSIONING.md): a new Proxmox
      privilege is a minor release at least, and the notes carry a
      "Security-relevant" heading and an upgrade step.
- [ ] The tested Proxmox versions in the notes match [TEST_REPORT.md](TEST_REPORT.md).
- [ ] `make check` is green on the commit to be tagged, and that commit is on `main`.
- [ ] `make build`, `make repro` and `make sbom` pass locally (see below).
- [ ] No secret, token id, address or host name in the changelog, docs or fixtures.
- [ ] Every item that a Security ruling marks "before the tag" is on this checklist as its
      own line, with a named owner, and is done. The person who writes the ruling adds the
      line and the owner the same day; the person who cuts the release reads the rulings
      for the release once more before tagging.

### Open items for 1.3.0 (all done)

Lines added under the rule above, each with its source. A line is removed only in the
commit that makes it true; a line that is true is ticked and keeps its owner and source.
These items belong to 1.3.0, which is published; every one is ticked. Status as of
2026-12-16 (final Security gate pass on `sprint-6` at `f147186`; see
[the Sprint 6 gate record](security/reviews/sprint-06-gate.md), section 6).

- [x] The repository owner's decision on what the clone tools tell about a number held by
      a guest outside the scope is on record (2026-12-16: close the main set-up, document the
      rest), the argument check is merged (a `pool` argument is refused when `allowed_pools`
      is not set), and the threat model (T-CLONE-1), SR-41 item 3 and
      [TOOLS.md](TOOLS.md), clone check 6, state the remainder. Owner: Senior Manager
      (decision); Developer (the check); Docs (the text). Source: Security ruling of
      2026-12-16 on the Sprint 6 lab window, section 4. Security re-verified the check (the gate record, section 6).
- [x] `boot` and `cpu` output caps: the cap of 256 is applied (code, the golden lines
      read by Security, [TOOLS.md](TOOLS.md), `CHANGELOG.md`, SR-23). Merged on
      `sprint-6` from `s6-close-caps`. Owner: Developer (the change);
      Security Engineer (the golden read). Source: the same ruling, section 2.
- [x] The merged rule that tells a taken number from a failed read (T-267) has not been run
      live in its final form, and the release notes say so under "Known limits" (no further
      lab window: the repository owner declined one on 2026-12-16). Owner: Quality and
      Security Manager. Source: the Sprint 6 docs review ([TEST_REPORT.md](TEST_REPORT.md)).
- [x] The two test holes in the free-number read and the tag filter (QT-S6-01, QT-S6-03)
      are closed on the tip: the tests-only commits were read by a second reader and merged,
      the mutants that survived before are killed on the tip, and the gate is green on it.
      Owner: QA Lead (reads); Integrator (merges). Source:
      [the Sprint 6 gate record](security/reviews/sprint-06-gate.md), section 6, item 3.
- [x] The rule sentence on identifier fields (SR-23, [TOOLS.md](TOOLS.md)) lists every
      exception (four cases), the threat model states what the clone tools reveal about hidden
      guests, and the sentence of the tools reference on the live check of the free-number read
      matches the change notes. Owner: Docs. Source: the same record, items 1, 4 and 5.
- [x] The version and date are set in `pyproject.toml` and `CHANGELOG.md`: 1.3.0, dated
      2026-12-16, a minor release ([VERSIONING.md](VERSIONING.md) names the rule for lowering
      an output cap, filtering shown values and adding an output field). The tag is cut by the
      Senior Manager after the merge and a green CI run on `main`. Owner: Senior Manager.
      Source: the same record, item 6.
- [x] Three documentation corrections: [TOOLS.md](TOOLS.md), clone check 6, no longer says a
      call needs "a confirmed question" (with `confirm_destructive = client` no person is
      asked); SR-41 item 2 points to SR-41 item 7; and one line under "Known limits" in the
      change notes says that the order of Proxmox's own refusals when a clone names a number in
      use, and the free-number read behind a real intermediary, were not measured (no lab
      window, by the owner's decision of 2026-12-16). Owner: Docs. Source: the gate record,
      section 6, "What is left".
- [x] Backlog corrections: rows T-281 (the model-facing description of the two clone tools; it
      does not say that `pool` is refused without a pool list; Sprint 7, Security regenerates
      the golden) and T-282 with decision D8 (closing in code the settings that can be given
      through the environment while `clone_tools` is on); the finished finding is dropped from
      `T-279`. Owner: Product Owner. Source: the same record, section 6, item 3.
- [x] The settings that can be given through the environment while `clone_tools` is on are
      stated, not closed in code. The repository owner decided on 2026-12-16 to keep them
      documented and to add a start-up warning in the next release (T-282.1); refusing them
      waits for a major release. Owner: Senior Manager. Source: the same record, item 4.
- [x] Backlog rows exist for every open ticket item of the gate record (ids grepped
      first; `docs/PRODUCT_BACKLOG.md`, T-273 to T-280). Owner: Product Owner. Source: the
      same record, item 7.
- [x] `make check`, `make repro` and `make build` are re-run on the exact commit to be
      tagged, with every return code read. This cannot be true inside the commit it describes:
      it is checked on the merge commit on `main` before the tag, and ticked in the first
      commit after the tag. Owner: Integrator; Quality and Security Manager reads the lines.
      Source: the same record, item 8. Done: commit `286feea`, 2026-12-16, every return code 0,
      16018 passed and 66 skipped.

### Open items for the next release

None yet. Add a line under the rule above when a ruling marks something "before the tag";
each line has an owner and a source.

## Cutting a release

1. Merge to `main`; `make check` green.
2. Set `[project].version` in `pyproject.toml`, run `uv lock`, commit.
3. Tag `vX.Y.Z` (must equal the project version) and push the tag.
4. The workflow builds, runs every gate, checks the build is reproducible, and
   publishes from the `pypi` environment with build provenance and PEP 740
   attestations. It waits for approval only if the environment has a required
   reviewer (currently none).
5. Create the GitHub release from the tag ([below](#github-release-text)), then run
   the [post-publish check](#post-publish-check).

Local checks: `make build`, `make repro`, `make sbom`, `make audit-canary`.
`make build` writes `dist/`; `make repro` builds twice in clean directories and
fails if the hashes differ (`KEEP_DIST=1 make repro` keeps `dist/`).

## Release notes template

Each `CHANGELOG.md` section, newest first, uses these headings. Leave a heading
out only when it has nothing to say, except "Security-relevant" and "Tested on".

```markdown
## X.Y.Z (YYYY-MM-DD)

One or two sentences: what this release is for.

### Security-relevant
- New or changed Proxmox privilege requirements, tier changes, tightened or
  loosened checks, changes to security test goldens. Write "None." if none.

### Upgrade steps
- What an operator must do: a role to add, a config key to change, a tool that
  was renamed. Write "None." if none.

### Added
### Changed
### Deprecated
### Removed
### Fixed

### Tested on
- Proxmox VE versions and the kind of setup (single node or cluster).

### Known limits
- Open problems a user can run into.
```

## GitHub release text

The GitHub release for tag `vX.Y.Z` is made from the changelog, not written
again:

- Title: `vX.Y.Z`.
- Body: the `CHANGELOG.md` section for `X.Y.Z`, then these lines:

```markdown
Install: `uv tool install proxmox-mcp-0x9==X.Y.Z` (the command is `proxmox-mcp`).
The PyPI name is `proxmox-mcp-0x9`; the project named `proxmox-mcp` is not this one.
To check a download, see [Verify a release](https://github.com/0x9-ca/proxmox-mcp/blob/vX.Y.Z/docs/RELEASING.md#verify-a-release).
```

- Do not attach files by hand. The files are the ones on PyPI; the build
  workflow keeps the SBOM as a workflow artifact (90 days).

## Post-publish check

Within a day of the tag:

1. The `Release` workflow run is green, and the project page
   <https://pypi.org/project/proxmox-mcp-0x9/> shows `X.Y.Z` with the attestation
   marked as verified.
2. In a clean directory, install the release and run it:
   `uvx --from proxmox-mcp-0x9==X.Y.Z proxmox-mcp --version` prints `X.Y.Z`. The package
   index can lag a few minutes behind the upload; if the version is not found, wait and
   try again before you suspect the release.
3. Run "Verify a release" below against the downloaded files.
4. The GitHub release exists, its text is the changelog section, and the links work.
5. If anything is wrong, say so in the release text and fix it in a new patch
   release. Do not move or delete a tag, and do not re-upload a file: PyPI
   does not allow the same file name twice, and the attestations would no longer
   match. If a release is dangerous, yank it (see below) and say why in the release text.

## Yanking a release

A yank hides a version from new installs without deleting it. On PyPI, open the
project, Manage, the release, Options, Yank, and give a reason. Then publish a
new patch release with the fix; never reuse the version or the tag. For a
security release, see [DISCLOSURE.md](security/DISCLOSURE.md).

## Verify a release

Anyone can check that a release came from this repository's workflow and that
the files are the ones that were built. Use the version you intend to install.
Steps 1 and 2 need network access to PyPI and GitHub.

1. **Get the files and note their hashes.** Use a new, empty directory:

   ```sh
   mkdir verify && cd verify
   pip download proxmox-mcp-0x9==X.Y.Z --no-deps -d .
   sha256sum *.whl
   ```

   The hash must equal the one on the file's page on PyPI (Download files, view
   hashes). `pip download --no-binary :all:` does not work for the sdist (pip
   tries to build it and fails). Download the `.tar.gz` from the PyPI "Download
   files" page, or take its URL from
   `https://pypi.org/pypi/proxmox-mcp-0x9/X.Y.Z/json` (`urls`), and check its
   hash the same way. The GitHub release has no attached files; the PyPI files
   are the release files.

2. **Check the build attestation.** Each file is attested with GitHub build
   provenance. With the [GitHub CLI](https://cli.github.com), version 2.49 or
   newer (older versions have no `gh attestation` command):

   ```sh
   gh attestation verify proxmox_mcp_0x9-X.Y.Z-py3-none-any.whl --repo 0x9-ca/proxmox-mcp \
     --signer-workflow 0x9-ca/proxmox-mcp/.github/workflows/release.yml \
     --source-ref refs/tags/vX.Y.Z
   gh attestation verify proxmox_mcp_0x9-X.Y.Z.tar.gz --repo 0x9-ca/proxmox-mcp \
     --signer-workflow 0x9-ca/proxmox-mcp/.github/workflows/release.yml \
     --source-ref refs/tags/vX.Y.Z
   ```

   `--repo` alone accepts any workflow of the repository; the two other options make the
   command check the workflow `.github/workflows/release.yml` and the tag `vX.Y.Z`. They
   were tried with `gh` 2.107. Version 2.49 is the first with the `gh attestation` command;
   whether it also has these two options was not checked, so run `gh attestation verify
   --help` and make sure your version lists both. Without a terminal (in a script, for
   example) the command prints nothing on success: the exit status is what counts (0 means
   verified; 1 means not verified, with a line on standard error that says which check
   failed). To see what was verified, add `--format json`: it prints a list, and in each
   entry `verificationResult.signature.certificate` holds `sourceRepositoryURI`,
   `sourceRepositoryRef` and `buildSignerURI`, which name the repository, the tag and the
   workflow.
   Run the command once with a wrong tag; it must fail. The PyPI
   page also shows the PEP 740 attestation; it must name the same repository,
   workflow and the `pypi` environment. The same record is at
   `https://pypi.org/integrity/proxmox-mcp-0x9/X.Y.Z/<file name>/provenance`. If the repository, workflow or tag is
   different, do not install the file.

3. **Check the name.** The PyPI project must be `proxmox-mcp-0x9`. The project
   `proxmox-mcp` is someone else's.

4. **Optional: rebuild it.** The build is reproducible. Check out the tag
   `vX.Y.Z`, run `make repro`, and compare the hashes of the files in `dist/` with
   step 1. Build tool versions are pinned (`uv`, see `Makefile` and the workflow),
   but a different `uv` version can give a different file; if the hashes differ,
   run the pinned one before you conclude anything.

5. **Optional: read the SBOM.** The workflow run for the tag keeps `sbom.cdx.json`
   (CycloneDX 1.5, runtime dependencies as locked) as an artifact for 90 days.
   Download it from the run page, or make the same file with `make sbom` on the
   tag. It lists what the release depends on; check it with your own scanner.

A release that fails step 2 must not be used. Report it through
[private reporting](https://github.com/0x9-ca/proxmox-mcp/security/advisories/new).

### Verification record: 1.0.0

Checked by someone other than the author against the published 1.0.0 files.

- Hashes: the wheel (`1cafc0f3...d676b`) and the sdist (`6bebb9ab...f46a9`) from
  PyPI equal the hashes PyPI lists, and the full values are in the build
  attestation.
- Build attestation: the GitHub attestation records for both files name
  `.github/workflows/release.yml` of `0x9-ca/proxmox-mcp` at `refs/tags/v1.0.0`
  with the matching hashes. The PEP 740 record on PyPI names the repository,
  `release.yml` and the `pypi` environment. The cryptographic check with
  `gh attestation verify` was not run, because the GitHub CLI used (2.45) is too
  old; run it with 2.49 or newer.
- Reproducible build: `make repro` on the tag, with the commit time as
  `SOURCE_DATE_EPOCH`, gives the same wheel and sdist hashes as the release.
- SBOM: `make sbom` on the tag gives the same components as the `sbom` artifact
  of the release run (the timestamp and serial number differ).
- Name: the project is `proxmox-mcp-0x9`.
