# Product backlog, Sprint 3 and beyond (Product Owner)

Owner: Product Owner. Written 2026-12-14, the day the repository became public. This
document orders the work; [`BACKLOG_V1X.md`](BACKLOG_V1X.md) keeps the detailed M7 and M8
stories and their acceptance criteria and is not repeated here. Where the two differ, this
one wins. The Scrum Master's Sprint 3 plan is a separate document and takes its scope from
here.

Release labels: 1.0.0 is the first public release (M6, M6.1 and the README Quickstart; the
earlier "1.1" was folded into it). The next minor is **1.1.0**, then 1.2.0. M7 was labelled
"v1.2" and M8 "v1.3" in earlier documents; they are now 1.1.0 and 1.2.0 (or later, see
section 3). Task IDs T-236 onward are new; T-165 to T-190 keep their numbers.

## 1. Product position

A security-first MCP server for Proxmox VE, public, one maintainer team, one release so far
that is not yet tagged. What a new user needs, in order: install it without being hurt,
get a working scoped token, understand what the server will and will not do, and know where
to go when it breaks. Features come second. Every priority below is ranked by the
user value times the chance that it hurts a user if it is wrong, with the security model as
the ceiling: nothing here widens the privilege of a token without a Security pre-review and a
user decision.

## 2. Ordered backlog

Points are the PO's rough sizing, for the SM to re-estimate with the team. Velocity is 44, 46
(average 45). Reserve about 20 % (9 points) of every sprint for findings from the Quality and
Security Manager.

### Gate 0: before the `v1.0.0` tag (not a sprint item; blocks the Senior Manager)

| ID | Item | Who | Why now |
|----|------|-----|---------|
| G0-1 | The protected `pypi` environment has no required reviewer, so a pushed `v*` tag publishes without a person approving. Add the reviewer and the `v*` deployment rule (`RELEASING.md` step 1). | user | Tags cannot be deleted or moved, and a publish cannot be undone |
| G0-2 | The PyPI name `proxmox-mcp` is taken; the pending publisher is `proxmox-mcp-0x9`. Rename the distribution in `pyproject.toml` (the command, import name and `uvx` lines in README and CONFIGURATION change with it), rebuild, check the reproducible build. | dev + docs | A tag on the wrong name fails or publishes under a name we do not control |
| G0-3 | Repository settings the project already assumes: secret scanning with push protection, Dependabot alerts, private vulnerability reporting (on). | user | Free, one click each; the project is now a target |

G0-2 is a small code and docs change (about 3 points) and goes in the first days of Sprint 3
or earlier if the Senior Manager wants the tag first.

### Sprint 3 candidate order (34 points plus the 9-point reserve)

| Rank | ID | Item | Pts | Pri | Value / risk reasoning |
|------|----|------|-----|-----|------------------------|
| 1 | T-236 | Community health files: issue forms (bug, feature, "doctor says no"), PR template, `SUPPORT.md`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`, labels list, `.github/` links in README | 3 | P0 | The first outside users arrive now; every unanswered or misrouted report costs more than any feature |
| 2 | T-237 | Security policy flow: `SECURITY.md` states acknowledgement and fix targets, the advisory-to-CVE-to-release path, supported versions, safe-harbour wording, what is out of scope (a user's own over-privileged token); a runbook `docs/security/DISCLOSURE.md` for the team; the issue forms warn against pasting secrets, addresses, token ids | 2 | P0 | A vulnerability report mishandled in public is the worst outcome for a security-first project |
| 3 | T-238 | Release hygiene: `docs/VERSIONING.md` (SemVer: what is breaking for this project: tool names, argument names, tier membership, config keys, output models, privilege needs; deprecation rule; supported latest only; Proxmox versions supported), release-notes template and checklist in `RELEASING.md`, "how to verify a release" (attestations, SBOM, hash), GitHub release text from `CHANGELOG.md` | 3 | P0 | The first tag is irreversible; the policy must exist before the second one |
| 4 | T-228 | `token import --base-url` writes `ca_bundle` for a private CA (T-221) | 2 | P1 (was P2) | A self-signed or private CA is the normal Proxmox install, so a hand edit sits on the main path of the first-user flow |
| 5 | T-239 | Hygiene bundle: T-230 (`doctor` words FIFO/foreign audit path as the server; strict xfail turns green; refused report has no `connected` line, T194-2), T-231 (unwritable stdout gives a documented status, not 120), T-232 (`client.py` docstring, `CONFIGURATION.md` on retried GETs) | 4 | P2 | Small and Security-accepted as Info; one batch, one review |
| 6 | T-233 | Test harness debt: no `select()`, find the descriptor build-up, stuck-test traceback (RA-16) | 3 | P1 | Contributors will run `make check`; a flaky or slow gate turns away the first outside PR |
| 7 | T-166 | Explain F-2 (storage content lists nothing on the lab): cause recorded, limit documented | 3 | P0 for 1.1.0 | Answered "no": not a server bug; Proxmox lists guest disks and backups only to a privileged caller. Reshapes M7 |
| 8 | T-170 | `pve_list_backups` (deferred) | 5 + 3 | blocked | Blocked: Proxmox lists backup volumes only for a caller with `Datastore.AllocateSpace` and `VM.Backup`; SR-35 forbids both; moves behind D3 with clone and backup |
| 9 | T-165 | Security pre-review of M7 (clone, backup, restore) | 5 | P1, starts only if decision D3 is yes | Needed to plan Sprint 4; docs only, no risk |
| 10 | T-240 | First-user feedback loop: a README "if something goes wrong" section (`doctor`, `--json`), triage labels and a weekly look at new issues by the PO | 1 | P1 | Closes the loop between T-236 and the backlog |

Sum of ranks 1 to 10: 34 points (29 without T-165), plus the reserve: 43, under the average of 45. If velocity drops, descope in this order: T-165, T-240, T-239, T-233; never
T-236, T-237, T-238.

### Sprint 4 and later (release order)

| Release | Content | Ranking reason |
|---------|---------|----------------|
| 1.1.0 | No longer carries list-backups alone (T-170 is blocked, see rank 8). If D3 is yes, the M7 foundations that do not yet touch privilege (T-167 golden-first, T-168 `allowed_storages`, new-VMID target) | Read-only first, user value early, nothing a token needs more for |
| 1.2.0 | `pve_clone_vm`, `pve_clone_container`, `pve_create_backup` (T-169, T-171, T-173 role `MCPGuestProvision`, QA, live check T-176, gate T-178) | Highest requested feature after backups; privilege grows (`VM.Clone`, `VM.Backup`, `Datastore.AllocateSpace`); needs the pre-review and D3 |
| 1.3.0 | `pve_restore_vm`, `pve_restore_container` (T-172, T-175) at `destructive` | Highest risk of the set (confused deputy, arbitrary archive content). Last, separately decided, own security gate |
| 1.4.0 | Transport trust: TLS fingerprint pinning (T-179 to T-182), HA read tools (T-183 to T-185), PVE 8 and cluster verification (T-186, T-187), workflow lint (T-188) | Pinning helps self-signed users but `ca_bundle` plus T-228 already covers them; a long spike with a stop rule; ranked after the clone and backup user value |

The pinning and HA block moves behind the M7 work because the Quickstart and T-228 make the
CA path acceptable now. If the user prefers pinning first (security over features), swap 1.2.0
and 1.4.0; the stories do not depend on each other except through goldens, see
`BACKLOG_V1X.md`.

### Further Proxmox coverage, ranked (not yet stories)

Ranked by user value then risk. None crosses into code before a Security pre-review.

| Rank | Candidate | Value | Risk | PO position |
|------|-----------|-------|------|-------------|
| 1 | List backups (T-170) | High | Medium: needs privileged role; behind D3 | Deferred with clone and backup (D3) |
| 2 | Clone to a new VMID, full clone only | High | Medium (new guests, storage use) | Accept after D3 |
| 3 | Create one backup (snapshot mode, allowlisted storage) | High | Medium (storage exhaustion, backup lock) | Accept after D3 |
| 4 | HA state of guests (`hastate` in existing outputs; `pve_list_ha_resources`) | Medium | Low (read) | Accept; `hastate` first, `ha/status/current` needs `Sys.Audit`, decline unless a spike shows otherwise |
| 5 | Storage and node usage reads (storage status, disk usage beyond today's) | Medium | Low | Candidate; check each endpoint's privilege on the lab first (RA-07) |
| 6 | Restore to a new VMID | Medium | High (confused deputy) | Accept last, `destructive` tier, separate decision (D3b) |
| 7 | Guest IP addresses through the guest agent (read only) | High for LLM use | Medium to High (it is guest interaction, a non-goal; agent output is guest-controlled text) | Not now; needs its own decision and threat-model section |
| 8 | Disk resize and add or move disk, NIC changes | Medium | High (data loss) | Decline for 1.x; revisit with a real request |
| 9 | Migration and replication | Low to Medium | High (cluster-wide effect) | Decline for 1.x |
| 10 | Create VM or container from nothing, templates, ISO upload, cloud-init | Medium | High (provisioning scope, supply chain) | Decline; clone covers the safe part |
| 11 | Console, guest exec, node shell, user or ACL management, firewall and SDN writes | - | Catastrophic | Never (PLAN section 5, SR-19) |

### Findings from the Quality and Security Manager

`mgr-qsec` reports through the Senior Manager. Rule: every finding enters this document as a
row `Q-nn` with severity and one owner within one working day, and is placed by this table,
not by the order it arrives. When the first report lands, the PO adds the rows here.

| Severity | Placement | Examples |
|----------|-----------|----------|
| Critical (data loss, leak, auth bypass) | Stops the sprint. Fix first; a hotfix release if 1.0.0 is already out. Never descoped | secret in a log, a guard that fails open |
| High | In the current sprint, ahead of every feature | allowlist bypass with a plausible input |
| Medium | Next sprint, inside the 9-point reserve | wrong refusal category, missing audit field |
| Low and Info | One batch per sprint (as T-239), descoped before features | docstrings, wording, test gaps |

| ID | Severity | Finding | Owner | Placed |
|----|----------|---------|-------|--------|
| (none received yet) | | | | |

## 3. Acceptance criteria for the top stories

Every story also meets the Definition of Done in D-22 (`make check`, QA sign-off, Security
gate where the table says so). "Docs" means the text exists and each command in it was run.

**G0-2 PyPI name.** The distribution name in `pyproject.toml` equals the PyPI pending
publisher; the console command and import package are unchanged unless Security says
otherwise; `make build` and `make repro` pass and the wheel metadata shows the new name;
README, CONFIGURATION, `print-client-config` output and `RELEASING.md` use it consistently
(a grep for the old distribution name finds only historical text); `uv.lock` is regenerated;
no tag is made by the developer.

**T-236 community health files.**
- Three issue forms exist: bug, feature request, and "setup help (doctor output)"; each asks
  for version, tier, PVE version and the redacted `doctor` result, and states in the form
  itself what must not be pasted (token secret, token id, addresses, hostnames).
- Blank issues are off; one contact link goes to the private security reporting page.
- The PR template asks for the task or issue, `make check` result, docs and CHANGELOG
  touched, and a Security-owned golden checkbox.
- `SUPPORT.md` says where to ask, what is best-effort, and that only the latest release is
  supported. `CODE_OF_CONDUCT.md` is a recognised standard text. `CODEOWNERS` covers
  `src/`, `tests/security/`, `docs/security/` and `.github/`.
- The README links to all of it. CONTRIBUTING states which contributions are welcome now and
  how merges happen (a review by the maintainer is required on `main`).
- Pass: the forms render on GitHub (checked on a branch or the web editor), no file contains
  a real address, name or token id, link check green.

**T-237 security policy flow.**
- `SECURITY.md` gives an acknowledgement target and a triage target (best effort, written as
  targets, not guarantees), the private reporting link, coordinated disclosure with an
  expected window, what earns an advisory and a CVE request, supported versions, and what is
  out of scope (a token the operator over-privileged; a lab setup; a missing hardening the
  docs already name).
- `docs/security/DISCLOSURE.md` is the team runbook: who reads advisories, where a fix is
  developed (private fork or temporary private branch), how a fixed release is cut and
  announced, how a reporter is credited, how a leaked token in a report is treated.
- The SECURITY.md text contains no promise the team cannot keep (no SLA, no bounty).
- Pass: Security reviews the text (`reviews/T-237.md`); the Senior Manager walks one mock
  advisory through the runbook and the result is noted in the review.

**T-238 release hygiene.**
- `docs/VERSIONING.md` defines breaking and non-breaking for this project (tool names and
  arguments, tier membership, config keys and defaults, output model fields, required
  Proxmox privileges, minimum Python and Proxmox versions). A new privilege requirement is a
  minor release with a "Security-relevant" heading and an upgrade note, never a patch.
  Deprecation: a name or key stays for at least one minor with a warning. Goldens changed by
  Security are listed in the release notes.
- `RELEASING.md` gains a pre-tag checklist (G0-1 to G0-3 confirmed, `CHANGELOG` section
  dated, version equals tag, `make check` green on the tagged commit), a release-notes
  template (summary, security-relevant changes, upgrade steps, tested Proxmox versions,
  known limits), and the post-publish check.
- A user-facing "verify a release" section (the build attestation, the SBOM, the hash) is
  run on the real 1.0.0 artifacts by someone other than the author.
- Pass: the checklist was dry-run against the current `dist/` and `make repro`; Security
  signs the text; the CHANGELOG format is stated.

**T-228 private CA.**
- `token import --base-url https://host:8006 --ca-bundle PATH` (name decided by Security)
  writes `ca_bundle` in the config it creates; with a CA-signed or default-trust server the
  key is absent. The path must be a readable regular file; a missing or wrong file is
  refused before any secret is written and no file is left half made.
- `doctor` accepts the result with zero failures and `--online` connects with TLS verification
  on; there is no flag or default that turns verification off.
- A test shows `--replace` keeps `ca_bundle`; a mutant that drops the key is caught.
- Docs: README Quickstart and `PROXMOX_SETUP.md` use the flag instead of a hand edit; the
  commands were run on a PVE 8 and a PVE 9 lab node. Security reviews as a CLI change.

**T-239 hygiene bundle.**
- T-230: the strict xfail for T201-2 is removed and passes; a FIFO and a foreign-owned
  audit path give `doctor` and the server the same refusal text; a test asserts a refused
  `doctor` report has no `connected` line (T194-2) and fails on a mutant.
- T-231: with `>/dev/full`, every command ends with a documented status and a message that is
  not "internal error"; `token import` leaves no half-written set of files; the status is in
  the CLI documentation.
- T-232: the `client.py` docstring matches the proxy and test-transport behaviour (checked
  by a test with a proxy and a fake transport); `CONFIGURATION.md` says "three kinds of
  GET, retried as the server retries them".

**T-233 test harness.** No `select()` remains in tests; the source of the descriptor growth
is named in the commit; a stuck test dumps a traceback (`faulthandler_timeout`, RA-16);
`make check PYTEST_WORKERS=4` is within the 180 s budget on an idle machine; no coverage is
lost (the test count and the mutation proofs of the changed tests are stated).

**T-166 and T-170 list backups.**
- T-166: the cause of the empty content listing is recorded with the exact privileges
  (guest disks: `Datastore.Audit` and `VM.Config.Disk`; backups: `Datastore.AllocateSpace`
  and `VM.Backup`; ISOs and templates: `Datastore.Audit`) in `TOOLS.md`,
  `TEST_REPORT.md` and `DEPLOYMENT_HARDENING.md`; the strict xfail is replaced by a test of
  the written limit. The server cannot hold those privileges (SR-35), so T-170 is deferred.
- T-170 is deferred: no work in this sprint. If D3 is yes, it is re-planned with the
  privileged role (it is no longer "no new privilege") as in `BACKLOG_V1X.md`: filtered by
  allowlists and by the volume id; `notes` only under untrusted text; list cap. The surface,
  registry and output-model goldens change only with Security.

**T-165 pre-review.** As in `BACKLOG_V1X.md`; the PO adds that it must answer D3 and D3b in
writing (the restore tier and whether `allowed_storages` is mandatory) so Sprint 4 can be
planned from it.

## 4. Decisions the user must make

| # | Decision | Recommendation | Needed by |
|---|----------|----------------|-----------|
| D1 | The PyPI distribution name (`proxmox-mcp` is taken; the pending publisher is `proxmox-mcp-0x9`). | Publish as `proxmox-mcp-0x9`; keep the command `proxmox-mcp` and the import name; do not wait for a name transfer. | Before the tag |
| D2 | Add the required reviewer (you) and the `v*` rule to the `pypi` environment; enable secret scanning with push protection and Dependabot alerts. | Yes, all of it, before any tag. A tag publishes without approval until then. | Before the tag |
| D3 | Cross the PLAN section 5 non-goals "no provisioning" and "no backup/restore" for clone and backup (the M7 group), with the new optional role `MCPGuestProvision` and the new `allowed_storages` list. D3b: restore, on top, at `destructive` tier. | Yes to clone and create-backup after the Security pre-review (T-165); yes to restore only as the last step and only after a second look at the pre-review's confused-deputy findings. Reword PLAN section 5 to "no provisioning except clone and restore into a new, allowlisted VMID". | Before T-165 (Sprint 3, week 2) |
| D4 | Contribution policy now that the repository is public: external pull requests and discussions. | Issues and pull requests welcome; features start as an issue; docs and bug fixes may go straight to a PR; GitHub Discussions off; every merge needs your review; no response-time promise beyond "best effort". | With T-236 |
| D5 | The support and versioning promise: SemVer, latest release only, Proxmox 8.4 and 9.x as tested, no backports, a new privilege requirement is never a patch. | Adopt as written in T-238. | With T-238 |
| D6 | Sprint 3 theme: first-user experience and release hygiene (ranks 1 to 10), then clone and backup, before pinning. | Yes (as above). Swap to pinning first only if you value transport trust over features. | Sprint 3 planning |
| D7 | Keep guest-agent reads (for example guest IPs) out of scope. | Keep out of scope for 1.x; reconsider on a concrete request with its own threat model. | Not urgent |

## 5. Not decided here

Points and sprint capacity belong to the Scrum Master; the tag, release and merge to `main`
stay with the Senior Manager and the user. Security-owned goldens
(`tests/security/*.golden.json`, `tests/fixtures/tier_tools.json`) change only with
Security's say-so.
