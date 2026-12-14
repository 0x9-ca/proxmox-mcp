# Handling a vulnerability report

Runbook for the maintainers. The public promise is in [SECURITY.md](../../SECURITY.md);
this file says how we keep it. It promises nothing the project cannot keep: all
times are targets, there is no bounty, and only the latest release is fixed.

## Before you start

- Reports arrive as GitHub **private vulnerability reports** (Security tab,
  advisories). Make sure the maintainer's GitHub notifications for security
  advisories are on. With one maintainer, that person reads every report and
  reviews every merge; nobody else reviews a fix, so re-read the diff against the
  advisory before merging.
- A report may arrive by another route anyway. A maintainer opens the draft
  advisory by hand and moves the reporter there. If details were posted in a
  public issue, treat them as public: an edit keeps its history, watchers are
  mailed at once, and only a repository admin can delete the issue.
- Work in the advisory itself and only in the advisory's temporary private fork,
  or in a local clone that is not pushed. A public repository has no private
  branch: any pushed branch is public, and CI runs on it with public logs. Actions
  do not run in a temporary private fork, so run `make check` locally. Do not
  discuss it in a public issue, pull request, commit message or CI log until it is
  published.
- Never ask for, store or forward a token secret.

## Steps

1. **Acknowledge (target: 7 days).** Reply in the advisory: thank the reporter,
   say you are looking at it, and ask for anything missing (version, tier,
   redacted config, steps). If the report is not a vulnerability (a question, a
   documented residual risk, a Proxmox bug), say so, say why, point to the
   right place and close it.
2. **If the report contains a secret or an address.** Ask the reporter to revoke
   the token. Edit the secret out of the advisory text if you can, and do not copy
   it anywhere. Treat anything already pasted as leaked.
3. **Reproduce and assess (target: 14 days after the acknowledgement).**
   Reproduce on a test setup, not on a production node. Decide: is it in
   [scope](../../SECURITY.md#scope); which tier and which requirement in
   [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md) does it break; how bad is
   it (what can a caller do that the model, the tier or the allowlists should
   have refused). Give a severity (CVSS if useful) and tell the reporter.
4. **Fix in private.** Develop the fix and a regression test (for a refusal, a
   test that asserts no request reached the fake PVE) in the private fork.
   Changes to security goldens (`tests/security/*.golden.json`,
   `tests/fixtures/tier_tools.json`) and to the endpoint registry need
   extra care: with one maintainer there is no second reviewer, so re-read the
   diff against the advisory. Run `make check` locally. Ask the reporter to test the fix.
5. **Decide the release.** Patch release, unless the fix needs a new Proxmox
   privilege (then minor; see [VERSIONING.md](../VERSIONING.md)). Prepare a
   `CHANGELOG.md` section with a "Security-relevant" entry and an upgrade step.
   Check the supported-version statement: only the latest release is fixed.
   **Agree an embargo date** with the reporter and write it in the advisory. Do
   not merge or tag before that date.
6. **Request a CVE** from the advisory (GitHub is a CVE numbering authority) when
   the issue affects a released version. Fill in the affected range (versions
   from the first affected release up to the fixed one), the fixed version, the
   weakness type and a short description with no exploit detail beyond what a
   user needs to judge the risk.
7. **Release (embargo and release note).** The tag push is the publication: the
   `pypi` environment has no required reviewer, so a pushed `v*` tag publishes
   to PyPI automatically and cannot be recalled. The fix is public from the
   moment it is merged, so:
   - do not merge or tag before the agreed embargo date;
   - do the merge, the version bump and the tag in one sitting, with neutral
     commit and pull request text that does not describe the vulnerability;
   - follow [RELEASING.md](../RELEASING.md) (pre-tag checklist, tag,
     post-publish check);
   - publish the advisory only after PyPI shows the release, so that it names
     the fixed version;
   - a wrong release is yanked
     ([yank step](../RELEASING.md#yanking-a-release)) and replaced by a new
     patch release.
8. **Announce.** Publish the advisory, mention it in the GitHub release text,
   and link it from the changelog entry. Credit the reporter with the name or
   handle they chose, or nobody if they asked.
9. **Close the loop.** Tell the reporter when the advisory is public. Add the
   weakness to [THREAT_MODEL.md](THREAT_MODEL.md) or the requirements if it was
   not covered, and a test so that it cannot return.

## If the 90 days run out

Tell the reporter before the date: the reason, a new date. If a fix is not
ready by the agreed date and the reporter wants to publish, agree what is said:
the advisory can describe the risk and a mitigation (for example "use the
`read` tier" or "revoke the privilege") without detail.

## If the report is about something already public

If the issue is already public (an issue, a post, an exploit), skip the quiet
period: tell users what to do (the advisory or a release note), and fix it as
fast as the tests allow.

## What we do not do

- No response-time guarantee, no bounty, no backports to old releases.
- No private patches handed to selected users before the release.
- No contact through personal addresses. The only channels are GitHub's private
  reporting, described in [SECURITY.md](../../SECURITY.md).
