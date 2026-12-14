# Handling a vulnerability report

Runbook for the maintainers. The public promise is in [SECURITY.md](../../SECURITY.md);
this file says how we keep it. It promises nothing the project cannot keep: all
times are targets, there is no bounty, and only the latest release is fixed.

## Before you start

- Reports arrive as GitHub **private vulnerability reports** (Security tab,
  advisories). Make sure each maintainer's GitHub notifications for security
  advisories are on, and that more than one maintainer can see them.
- Work in the advisory itself and in a private fork (the "temporary private fork"
  GitHub creates from the advisory) or a private branch. Do not discuss it in a
  public issue, pull request, commit message or CI log until it is published.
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
   `tests/fixtures/tier_tools.json`) and to the endpoint registry need a second
   maintainer's review. Run `make check`. Ask the reporter to test the fix.
5. **Decide the release.** Patch release, unless the fix needs a new Proxmox
   privilege (then minor; see [VERSIONING.md](../VERSIONING.md)). Prepare a
   `CHANGELOG.md` section with a "Security-relevant" entry and an upgrade step.
   Check the supported-version statement: only the latest release is fixed.
6. **Request a CVE** from the advisory (GitHub is a CVE numbering authority) when
   the issue affects a released version. Fill in the affected range (versions
   from the first affected release up to the fixed one), the fixed version, the
   weakness type and a short description with no exploit detail beyond what a
   user needs to judge the risk.
7. **Release.** Merge the private fix to `main`, then follow
   [RELEASING.md](../RELEASING.md) (pre-tag checklist, tag, post-publish check).
   Then publish the advisory so that it names the fixed version.
   If the bad release is dangerous and a fix is not ready, yank it on PyPI and
   say so in the advisory.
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
  reporting and, for someone who cannot use it, the route described in
  [SECURITY.md](../../SECURITY.md).
