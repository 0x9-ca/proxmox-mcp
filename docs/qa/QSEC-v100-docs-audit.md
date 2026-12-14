# v1.0.0 public documentation audit (QS-DOC)

Auditor: qsec-docs2 (Quality and Security team, technical writing). 2026-12-14.
Audited: `origin/main` at b998b27. Branch: `qsec/docs-audit`, since rebased onto
`release-1.0.0` at e31a24d (the PyPI rename, the move of the team records and the scrub of
the lab address are in that base; file and line references below are those of b998b27). This record replaces the
unfinished draft `V100_DOCS_ACCURACY.md` on branch `qsec/docs-accuracy`; its findings
QS-DOC-1 to 13 were re-checked and are carried here under the same subjects (new numbers).

Question asked of every public document: is it true, is it safe to follow, and can someone
who has never seen the project use it?

## 1. Verdict

No High finding. No document tells the reader to weaken a setup, and no privilege in the
documents differs from the code. Two Medium findings: one is fixed on this branch
(QS-DOC-2, stale "unverified" statements about the destructive tools), one is a release-order
item (QS-DOC-1, the Quickstart clones a tag that does not exist yet). One Medium gap in
evidence, now closed: the online half of the Quickstart had never been run as written on a
node (QS-DOC-3). qsec-live2 ran it on PVE 8.4 and 9.3 for this audit; it works as printed
(section 6).

## 2. What was done

| Step | How | Result |
|---|---|---|
| Quickstart trial | A new clone of b998b27 (from the local repository, branch name in place of the tag), `uv sync --locked --no-dev` in an empty environment (`env -i`, a throwaway `HOME`), a self-made CA, a made-up token in the `pveum` JSON form piped into `init` on a pseudo-terminal, then `doctor`, `doctor --online` against a name that does not resolve, and `print-client-config` for all five clients | Section 3 |
| `--help` | `proxmox-mcp`, `init`, `doctor`, `token`, `token import`, `print-client-config` compared with README and CONFIGURATION.md | Options, defaults and choices match. QS-DOC-8 |
| Tools | Every tool in docs/TOOLS.md against `tests/security/mcp_surface_destructive.golden.json` (names, required and optional parameters, bounds, defaults, the four hints), `registry.golden.json` (method, path, pinned parameters, privilege, tier) and `tests/fixtures/tier_tools.json` (22 / 34 / 40) | Match. No wrong tier, parameter, bound, hint or privilege found |
| Privileges | PROXMOX_SETUP.md sections 4, 6 and 12, the TOOLS.md role table and README step 2 and 5 against `privcheck.py` (`TIER_PRIVILEGES`, `NEVER_PRIVILEGES`, `SEVERITY`) and SR-35 | Match |
| Constants | Text caps 128 / 256 / 2048, poll interval 2 s, confirmation 120 s, 16 open states, `confirm` formats, shutdown and reboot 180 s, `todisk=0`, `start=0`, `purge=0`, `destroy-unreferenced-disks=0`, `forceStop=0`, file-only keys, audit file flags | Match |
| Links | Every relative link and anchor in the 82 Markdown files (script) | All resolve |
| Sensitive content | Tracked files searched for addresses, local paths, personal names, mail addresses, cloud instance and account identifiers | QS-DOC-13 |
| Staleness | Search for old tool counts, old versions, "unverified", "untested", "not run", "has not been tried" | QS-DOC-2, 9, 10, 11 |
| Public face | Repository description, licence, reporting path, what README promises | QS-DOC-14 |

Not checked: the OpenCode, Kiro and Claude Desktop client entries inside those clients (the
local OpenCode is 2.5.1 and Claude Code 2.1.346, the versions CONFIGURATION.md names; I did not
add the server to any client); docs/security/reviews/ one by one; docs/qa/TEST_AUDIT.md
beyond its header and a staleness search; anything that needs a node (section 6).

## 3. Quickstart trial, step by step

| Step | As written? | Notes |
|---|---|---|
| 1 Install | **No**: `git clone --branch v1.0.0` fails, "Remote branch v1.0.0 not found" (QS-DOC-1). With the branch in its place: `uv sync --locked --no-dev` and `proxmox-mcp --version` print as README says (`proxmox-mcp 1.0.0`) | Guess needed: README does not say where the commands of later steps run when the clone is removed (QS-DOC-7) |
| 2 Prepare Proxmox | Yes, by qsec-live2 on PVE 8.4 and 9.3: every command exits 0 with no output | Section 6 |
| 3 Fetch the CA | Local commands behave as written (directory 0700, file 0600 under umask 002) | With `HOME` under `/tmp`, step 4 refuses the CA ("it lies under a world-writable directory") after the pipe was read, exactly the loss README warns of. `/tmp` is named in CONFIGURATION.md; a reader who tries the Quickstart in a scratch directory under `/tmp` loses a real token. Info |
| 4 `init` | Works. Output matched README except one line the sample left out, "Allowlists limit what the server may reach. Enter leaves one unset." (fixed, QS-DOC-5) | Files and modes as stated: three files 0600. The summary lines README shortens to `...` are `allowed_nodes`, `allowed_vmids`, `allowed_pools`, `CA` and `files` |
| 5 Token ACLs | Yes, by qsec-live2 on both versions | Section 6 |
| 6 `doctor --online` | Failure path only: an unreachable host gives `[FAIL] D-17 Could not connect to Proxmox.` and exit 6, as the failure table says. Three `WARNING proxmox_mcp.client: proxmox transport failure` log lines come first, which README does not show | Success output seen by qsec-live2 on both versions: the last line and the D-16, D-17, D-18 and D-20 lines are as README quotes them (section 6). Offline `doctor`: 0 failures, 0 warnings |
| 7 `print-client-config` | As written for all five clients; paths only | The printed path is the `proxmox-mcp` inside the clone's `.venv` (QS-DOC-7) |
| 8 Try it | Not run (client and node) | |

## 4. Findings

Severity is for the reader of the public repository. "Fixed" means on this branch.

| ID | Sev | Finding | Evidence | Status / proposed fix |
|---|---|---|---|---|
| QS-DOC-1 | Medium | The Quickstart cannot be started today: step 1 clones tag `v1.0.0`, which does not exist. SECURITY.md ("Version 1.0.0 is the current release") and CHANGELOG.md ("1.0.0 (2026-12-14)") also speak of a release that has not happened | README.md:75; section 3 | Release order, for the Senior Manager: the repository is public now, so until the tag exists a stranger's first command fails. Either tag soon, or put one sentence above step 1 until then ("1.0.0 is not tagged yet; clone `main`"). Check the CHANGELOG date on the day of the tag. README line is left as it is |
| QS-DOC-2 | Medium | docs/TOOLS.md said the destructive tools were "verified only against a fake Proxmox server", that the metrics series on a live node is "unverified" and that suspend and resume "Live behaviour is unverified". TEST_REPORT.md records all three on live PVE 8.4, 9.2 and 9.3. A reader deciding whether to trust the delete tools was told less than is known; the remaining gaps (cluster, HA, disks after delete) were not named there | TOOLS.md (old lines 347, 698, 764); TEST_REPORT.md "Results against the T-135 list", "Suspend and resume", "Metrics", T-221 blocks 2 and 3 | **Fixed**: the three places now say what was run and what was not |
| QS-DOC-3 | Medium (evidence gap) | No record shows README steps 2, 4 (over `ssh`), 5, 6 (success) and 8 run as written on a node. The T-235 review ran steps 3 and 4 offline; TEST_REPORT.md lists "SR-36 setup guide: not run by this harness"; the lab script builds the same roles under other names (`MCPLab...`, `mcp-lab@pve`). So the exact role, user and ACL commands a stranger pastes as root are proven only by reading | docs/security/reviews/T-235.md section 2; TEST_REPORT.md:78, :90 | **Closed by a live run** (section 6): steps 2, 4, 5 and 6 work as written on PVE 8.4 and 9.3. Step 8 (a client) is still not run. Proposed: one line in TEST_REPORT.md by the runner |
| QS-DOC-4 | Low | CONFIGURATION.md said every setting "except the two insecure-TLS flags" can be an environment variable; four keys are file-only (`ca_bundle` and `proxy` too), as its own table and `config._FILE_ONLY_KEYS` say. The wrong sentence understated a protection | CONFIGURATION.md "Environment variables"; config.py:130 | **Fixed** |
| QS-DOC-5 | Low | README step 4 sample output lacked one line `init` prints; PROXMOX_SETUP.md section 10 gave the same pipeline without `--dir`, which README explains is needed when `$HOME` is not the account's home (the next commands of that section use `~`) | Section 3; PROXMOX_SETUP.md section 10 | **Fixed** (both) |
| QS-DOC-6 | Low | docs/ARCHITECTURE.md module map had no `cli/` package (all four operator commands) and said `__main__.py` only calls `server.main`. DEPLOYMENT_HARDENING.md: the tier table left suspend, resume and `pve_stop_task` out of `lifecycle`, and checklist item 2 left out `allowed_pools` | `src/proxmox_mcp/cli/`, `__main__.py` | **Fixed** |
| QS-DOC-7 | Low | Things a first-time reader has to guess. (a) The install lives in the clone's `.venv`; step 7 prints that path into the client entry, so moving or deleting the clone breaks the client later, and nothing says so. (b) README never says the setup commands are to be typed by a person: an AI coding agent asked to "follow the Quickstart" would make the token in step 4 and then lose its secret, because `init` needs a terminal (the secret is not shown to the agent, but the token has to be removed and made again). (c) "about ten minutes" assumes the node's host key is already known. (d) scripts/lab/README.md runs `scripts/lab/pve-lab.sh` "on the node" without saying how the script gets there (copy the one file; `setup` prints its own path in the export command) | README steps 1, 4, 7; scripts/lab/README.md "Quick start" | Proposed text, for the dev team (README lines near the install commands belong to the rename branch): after step 1, "Keep this directory: the client entry of step 7 points into it."; before step 4, "Type steps 2 to 6 yourself in a terminal; do not hand them to an AI agent with a shell."; lab README: "Copy `scripts/lab/pve-lab.sh` to the node (for example to `/root`)" |
| QS-DOC-8 | Low (needs dev) | `proxmox-mcp --help` shows the server options only and names no command; `doctor`, `init`, `token import` and `print-client-config` can be found only in the documents. `proxmox-mcp token --help` shows a bare `ACTION` | Section 2; `server.py` parser, `cli/__init__.py` `_parser` | Dev: an epilog in the server parser listing the four commands, and `help=` texts on the subparsers. Changes `--help` output only |
| QS-DOC-9 | Low | Public documents cite internal decision and task numbers that a stranger cannot look up, more so once the charter leaves the repository (decided, see QS-DOC-12): D-01.2, D-01.3, D-04 in PROXMOX_SETUP.md; D-01.3 in TOOLS.md; D-02, D-07, D-08, D-10 to D-12 in ARCHITECTURE.md; PC-1 and "M6" in PROXMOX_SETUP.md; T-numbers in DEPENDENCIES.md and scripts/lab/README.md; F-1 to F-5 in CHANGELOG.md and DEPLOYMENT_HARDENING.md (these do resolve, in TEST_REPORT.md). In CONFIGURATION.md "D-07" and "D-09" meant a charter decision in two places and a `doctor` check everywhere else | Search in section 2 | **Fixed** in CONFIGURATION.md (the four charter cites removed, so D-nn there is always a `doctor` check). Rest: for the dev team with the records move, drop the cite or say the rule in words |
| QS-DOC-10 | Low | scripts/lab/README.md "Not verified on real PVE" is partly out of date: `setup`, `status` and `export` have run on 8.4 and 9.3, so the command syntax and JSON shapes of items 1 to 3 held there, and item 6 (a RAM-state snapshot starts the VM on rollback) is answered in TEST_REPORT.md. The options table left out four environment variables that `--help` lists | scripts/lab/README.md:227-265; `pve-lab.sh --help` | Options table **fixed**. The list needs someone who ran the lab to strike what held (qsec-live2 or the dev team); I did not guess |
| QS-DOC-11 | Low | Stale or confusing statements in records that stay public. TEST_REPORT.md opened with "Server 0.1.0 ... PVE 8 was not available" and kept "Findings so far" / "Not run yet" parts that later blocks replace. docs/security/TRACEABILITY.md header: "Base: branch m5 ... (32 tools ...)". CHANGELOG.md, a first release, has "Changed" and "Fixed" entries and phrases such as "no longer" and "a lab made with an earlier version" about versions nobody outside ever had (also T235-6). CONTRIBUTING.md "the full suite takes well over an hour in one process": not measured by me; the parallel run is about one to three minutes, so the sentence deserves a fresh measurement | Files named | TEST_REPORT.md: a "how to read this report" note added at the top (**fixed**). Others: proposed, dev team; CHANGELOG and CONTRIBUTING have rename-branch edits |
| QS-DOC-12 | Info | Internal team material in a public repository (charter with decisions on stakeholders and tooling, sprint and scrum records, performance ratings of agents) and CONTRIBUTING.md sending contributors to it | docs/TEAM_CHARTER.md, docs/scrum/, docs/team/, docs/PLAN.md, docs/TASKS.md | **Decided: records moved** to the team's own repository (in `release-1.0.0`; the move also rewrites the links in CONTRIBUTING.md, DEPENDENCIES.md and the docstrings that named docs/PLAN.md). Not edited here. Left over after that branch, for its owner: CONTRIBUTING.md still tells a contributor to "report status to the manager" and describes an internal task list; an outside contributor needs "open an issue, then a pull request; `make check` must pass" instead. Git history keeps the moved files |
| QS-DOC-13 | Low | A private LAN address and a local home path in public files | docs/BACKLOG_V1X.md:171-172, docs/scrum/sprints/sprint-01/planning.md:102, refinement.md:59-60, docs/security/reviews/T-139.md:21 | Handled as QS-SEC-7 and by the records move; neither string is in `release-1.0.0`. History keeps them; both are low value (RFC 1918 address, a directory name). Nothing else found: no public address, host name, token ID, instance or account identifier, no personal mail address |
| QS-DOC-14 | Low | What a stranger sees first. The GitHub repository has an empty description and no topics. README has no line on where to ask a question or report an ordinary bug, and makes no statement on support (issues are enabled, there is no template). SECURITY.md gives the private reporting path and supported version, but no time within which a report is acknowledged. Licence, "as is" notice, tested versions (8.4, 9.2, 9.3, single node) and non-goals are stated and match | `gh repo view` on 2026-12-14; README.md; SECURITY.md | Owner: set the description (pyproject has one: "A secure-by-default Model Context Protocol (MCP) server for the Proxmox VE API") and topics. Proposed README section "Support": "Bugs and questions: GitHub issues. Vulnerabilities: SECURITY.md, never an issue. This is a small project: no response time is promised." Wording is the owner's to approve. Since the audit, `release-1.0.0` has gained SUPPORT.md, issue templates and a disclosure policy, which answer the README and SECURITY.md parts; the repository description and topics are still the owner's |
| QS-DOC-15 | Info | PyPI name. On `main`, docs/RELEASING.md names the PyPI project `proxmox-mcp` and promises that "a person approves" a release; both are corrected by the rename (in `release-1.0.0`), which also adds the lookalike warning to README, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md and DEPENDENCIES.md. I found no other place that uses `proxmox-mcp` as a PyPI name: every other use is the command, the repository or the product. No document on `main` has a `pip install` or `uv tool install` line | Search for `pip install`, `uvx`, `uv tool`, `pypi` | Nothing to do beyond that branch |
| QS-DOC-16 | Info | Safety of the instructions. Checked every command block in README, PROXMOX_SETUP.md, CONFIGURATION.md, DEPLOYMENT_HARDENING.md and scripts/lab/README.md: no secret is passed as an argument or `echo`ed; the one command that prints a secret on a terminal (`pveum user token add` in PROXMOX_SETUP.md section 5) is marked, with the pipeline as the recommended way and advice on scrollback; the manual way uses `read -s` under `umask 077`; no step disables TLS checks, sets `StrictHostKeyChecking=no`, uses a `root@pam` token, a `--privsep 0` token or a built-in admin role; `root` over `ssh` is used only to administer the node. The documents say not to paste a secret into a chat or MCP client prompt and not to auto-approve `init` or `token import` for a coding agent | Files named | None. One wish under QS-DOC-7 (b) |
| QS-DOC-17 | Low | PROXMOX_SETUP.md section 5 offered `pvesh set /cluster/options --token-policy ...` "if your PVE version has a datacenter token policy" without saying which: 9.3 has it, 8.4 has no such option. Section 11's statement that `token remove` is an alias of `token delete` is right on both | Section 6, items 4 and 5 | **Fixed**: the sentence now names PVE 9 |

## 5. Changes on this branch

Documentation only; no code, test, golden file or rename-owned line.

| File | Change | Finding |
|---|---|---|
| docs/TOOLS.md | Three stale "unverified" statements replaced by what the live runs showed and what they did not cover | QS-DOC-2 |
| docs/CONFIGURATION.md | Four file-only keys named; charter cites removed where they collided with `doctor` check numbers | QS-DOC-4, 9 |
| README.md | One missing line in the step 4 sample output; step 3 says that a CA file or `--dir` under `/tmp` is refused | QS-DOC-5, section 3 |
| docs/PROXMOX_SETUP.md | `--dir` in the section 10 pipeline, with the reason; token policy is PVE 9 | QS-DOC-5, 17 |
| docs/ARCHITECTURE.md | `cli/` row; `__main__.py` row | QS-DOC-6 |
| docs/DEPLOYMENT_HARDENING.md | Lifecycle row; checklist item 2 | QS-DOC-6 |
| scripts/lab/README.md | Four environment variables in the options table | QS-DOC-10 |
| docs/TEST_REPORT.md | Note at the top on how to read the log | QS-DOC-11 |

## 6. Live checks by qsec-live2

Run on one PVE 8.4 and one PVE 9.3 lab node, with throwaway names removed afterwards. The
two versions behaved the same unless said. I did not touch the nodes; these are the runner's
reported results.

| Check | Result |
|---|---|
| 1. README step 2 as written | Every command exits 0 with no output |
| 2. Step 4 over `ssh` into `init` on a terminal, then step 5 | Works; three files 0600 in a 0700 directory. The one difference from the README sample was the "Allowlists limit ..." line (QS-DOC-5, fixed). The final lines match |
| 3. Step 6 after step 5 | Last line exactly `doctor: 0 failure(s), 0 warning(s), exit status 0. Online, a snapshot.`; `[OK] D-16 TLS handshake and host name verified against ca_bundle:<path>`, `[OK] D-17 GET /version answered`, `[OK] D-18 connected: Proxmox VE 8.4` (or 9.3), `[INFO] D-20 guests the token sees: 2; in the allowlists: 2` and two more D-20 lines. As README quotes |
| 4. Step 6 before step 5 | Three `[WARN] D-19 tier read needs <privilege>, which the token holds on no path; ...` lines (`Datastore.Audit`, `Sys.Audit`, `VM.Audit`), D-20 sees 0 guests, exit status 0 with 3 warnings. As the failure table says |
| 5. `--token-policy` under `/cluster/options` (read-only look) | PVE 9.3 only; 8.4 has no token option (QS-DOC-17, fixed) |
| 6. `pveum user token delete` and `remove` | `delete` is the command, `remove` the alias, on both; README's `remove` works on both |
| 7. `--dir` or CA under `/tmp` | `init` refuses the CA after the pipe was read (exit 2), as in my own trial; README step 3 now says so |

## 7. For the dev team (plan)

| Item | Finding | Size |
|---|---|---|
| `--help` names the operator commands | QS-DOC-8 | small, with a test on the help text |
| README: keep-the-clone sentence, type-it-yourself sentence, Support section | QS-DOC-7, 14 | small, after the rename branch |
| CONTRIBUTING.md for outside contributors; measure the serial suite time | QS-DOC-11, 12 | small |
| Internal numbers in PROXMOX_SETUP.md, TOOLS.md, ARCHITECTURE.md, DEPENDENCIES.md, lab README | QS-DOC-9 | small |
| Lab README "Not verified" list | QS-DOC-10 | small, needs the lab runner |
| CHANGELOG wording for a first release; TRACEABILITY.md header | QS-DOC-11 | small |
| Owner: repository description and topics; tag order | QS-DOC-1, 14 | settings |
