# v1.0.0 adversarial security audit (qsec-sec, second pass qsec-sec2)

Date: 2026-12-14. Scope: the whole repository at `origin/main` b998b27 (v1.0.0 content,
not yet tagged), read from the attacker's side. Not in scope: the PyPI rename branch
(`pyproject` name, release workflow names, README install lines) and live nodes (another
lead). Method: source reading of every security-relevant module, mock-only reproductions
(`tests/security/test_v100_audit_probes.py`), a full-history scan of the public repo,
read-only `gh api` calls for the repository settings, `pip-audit` on the lock file, and a
build of the sdist and wheel. No secret file was read; no live node was touched.

**Publication note.** The repository is public. A finding that is not fixed yet is
described here in general terms only; its exact code path and its reproduction are kept
outside the repository by the Quality and Security team and are added to this file, and to
`tests/security/test_v100_audit_probes.py`, in the change that fixes it. Fixed items,
accepted risks and everything verified as sound are given in full.

Second pass (qsec-sec2, same day): the modules the first pass skimmed (`task_tracker`,
`pools`, `privcheck`, `logsetup`, the MCP SDK's logging and request handlers), the
Proxmox-string-to-model paths again (task logs, config values, error text), the remaining
operator commands, the workflows and helper scripts, and a read-only review of the rename
branch `rename-pypi-proxmox-mcp-0x9`. It adds QS-SEC-11 to 15; IDs 1 to 10 are unchanged.
No High or Medium finding was added.

## Verdict

No High finding. No finding lets the model, or a guest owner through Proxmox data, run
anything outside the tier, allowlists and fixed endpoint registry. The two Medium findings
are repository settings, not code: the branch rules on `main` are weaker than the release
documents assume (open, with the repository owner), and the `pypi` environment has no
required reviewer (accepted by the repository owner). Everything else is Low or Info.

| ID | Severity | Title | Status |
|----|----------|-------|--------|
| QS-SEC-1 | Medium | Branch rules on `main` are weaker than the release documents assume | open, repository owner (settings) |
| QS-SEC-2 | Medium | `pypi` environment has no required reviewer | accepted risk (repository owner) |
| QS-SEC-3 | Low | Output shaping of some short text fields in the default mode | open, fix planned; detail withheld |
| QS-SEC-4 | Low | Upstream text in error responses in the default mode | open, fix or doc change planned; detail withheld |
| QS-SEC-5 | Low | Repository hygiene features that are off | open, repository owner (settings) |
| QS-SEC-6 | Low | A file check the server leaves to the operator commands | open, fix planned; detail withheld |
| QS-SEC-7 | Low | A private LAN address and a local user path were in public docs | fixed on the release branch (records moved out, placeholders in the rest); history keeps them |
| QS-SEC-8 | Info | Release build runs dev tooling in the job that makes the artifacts | note |
| QS-SEC-9 | Info | Config update can set very large resource values; the human is not shown new names | note |
| QS-SEC-10 | Info | Residuals the documents already accept, confirmed | note |
| QS-SEC-11 | Low | A masking step that one output path lacks | open, fix planned; detail withheld |
| QS-SEC-12 | Info | Mapping of tasks to guests in an unusual naming case | open, fix planned; detail withheld |
| QS-SEC-13 | Info | A `Content-Length` of non-ASCII digits raised `ValueError` out of the client | fixed here |
| QS-SEC-14 | Info | What the sanitizer and the redactor leave, measured | note |
| QS-SEC-15 | Info | Rename branch `rename-pypi-proxmox-mcp-0x9`, read-only review | note for its owner |

## Findings

### QS-SEC-1 (Medium, open): branch rules on `main`

The rules that protect `main` do less than the release documents assume. `main` is the only branch a release tag may point at, so this matters for the
release path. It is a repository setting, not code; the exact gaps and the values to set
are with the repository owner. Nothing in the server changes.

### QS-SEC-2 (Medium, accepted risk): `pypi` environment has no required reviewer

The `pypi` environment that the publish job runs in has no required reviewer. A `v*` tag
pushed on a commit of `main` therefore publishes to PyPI once the gates pass, with no
human approval step in between.

Status: **accepted by the repository owner** (decision of 2026-12-14). It does not block a
tag. `docs/RELEASING.md` and the comments of `release.yml` say so since the rename change
(see QS-SEC-15), so the documents and the settings agree.

What still stands between a tag and PyPI: the tag must be `vMAJOR.MINOR.PATCH` on a commit
of `main`, it must equal the project version, every gate in `make check` and the
reproducible-build check must pass, PyPI accepts only this repository's `release.yml` in
the `pypi` environment (Trusted Publishing, no stored token), and `v*` tags cannot be
moved or deleted. Adding a required reviewer later needs no workflow change.

### QS-SEC-3 (Low, open): output shaping of some short text fields

In the default mode (`include_untrusted_text` off) a small group of short text fields is
shaped less strictly than the free-text fields. The values are still length-capped and
cleaned of control, format and bidi characters. No request, tier or allowlist is affected.
Fix planned with the developers; the field list and the reproduction follow with the fix.

### QS-SEC-4 (Low, open): upstream text in error responses

Error responses can carry sanitized, redacted and length-capped upstream text in the
default mode, labelled as untrusted. The security requirements describe this; the audit
recommends that it follow `include_untrusted_text` like other free text, or that the
documents say more plainly that it does not. Fix or document change planned.

### QS-SEC-5 (Low, open): repository hygiene features

Several GitHub features that catch mistakes early are not enabled for the repository. The
list is with the repository owner. No code change.

### QS-SEC-6 (Low, open): a file check the server leaves to the operator commands

The operator commands check the ownership and mode of every file they write or accept.
The server checks them for the secret file, and not to the same extent for one other
configuration input. Using this needs write access to the operator's files, which the
threat model places outside its scope. Fix planned; test-first.

### QS-SEC-7 (Low, fixed): private address and local path in public docs

The project rule is that real addresses and account details never enter the repository.
Four documents carried a private LAN address of an older lab and a local user's path to a
secrets directory (which names the account): two planning records and two documents that
stay. Nothing secret, an RFC 1918 address, but it maps the operator's network and account.

Fixed on the release branch, by the change that moved the internal team records out of
the repository and put placeholders in the two documents that stay
(`docs/BACKLOG_V1X.md`, `docs/security/reviews/T-139.md`). A search of the release tree
for the address and the path finds nothing. The history still holds the old text:
rewriting a public history is not worth it for this and is not done; the value should
simply never be reused as a secret. A scan of all 551 commits on every ref at the time of
the first pass found no private key, token, GitHub or AWS key, no public lab address, no
password and no personal mail address (the only synthetic-looking UUIDs are correlation
IDs and test values).

### QS-SEC-8 (Info): release artifacts are built next to the dev tooling

`release.yml` job `build` runs `uv sync --locked` (dev dependencies included), `make check`
and then builds the files that `publish` uploads. A compromised dev dependency could alter
the artifact; the reproducibility check builds twice in the same job, so it would not notice.
The risk is small (locked, hashed, `pip-audit` clean, no secrets in this job, OIDC only in
`publish`) but a separate minimal `build` job (`uv sync --locked --no-dev`, then
`uv build`) removes it, and attestation then covers a smaller surface. The build backend
`uv_build` is a range (`>=0.11.28,<0.12.0`) outside the lock, as is normal for build
requirements. `mcp` 2.x brings a web stack (starlette, uvicorn, pyjwt, python-multipart, ...)
that a stdio-only server never uses; it is in the lock, audited, and in the SBOM.

### QS-SEC-9 (Info): configuration update

`pve_update_vm_config` / `pve_update_container_config` take `memory` up to 8 TiB and `cores`
up to 1024. A model may ask, the human sees "memory=8388608" in the confirmation, and the
guest then fails to start or starves the node at next boot. Bounded by the human
confirmation and the ACL; consider ceilings matching the node, or at least say so in
`docs/TOOLS.md`. The confirmation shows `node`, `vmid` and key names but not the new `name`,
`description` or `tags` (documented in `SECURITY.md`), and not the guest's current name, so
the human confirms a number, not a machine they know. Showing the name would put Proxmox
text in the question; the design chose not to, which is right.

### QS-SEC-10 (Info): documented residuals, confirmed

- A same-user process can edit config files, or give `init` a pty of its own and type the
  phrases (THREAT_MODEL, T-198). Reproducing it needs the same user's shell: out of scope by
  the stated non-goals.
- `proxmox-mcp` in a printed client entry is found on `PATH`; `--command` takes an absolute
  path. A writable earlier `PATH` entry wins. Standard.
- `doctor` judges the file without the `PROXMOX_MCP_*` variables a client may set, and the
  environment overrides the file (tier, allowlists, `include_untrusted_text`, ...), so a
  client entry with `env` can widen what `doctor` reported. The startup summary names the
  effective values. A client entry from `print-client-config` carries no tier or env.
- `confirm_destructive = client` is a downgrade the operator chooses; it is warned at start.

### QS-SEC-11 (Low, open): a masking step that one output path lacks

Secrets are masked in log records, in the audit log and in upstream error text
(`test_registered_secret_is_masked_in_error_text`). One other output path does not have
the same defence-in-depth step. It is not a way to obtain a secret: the value would have
to be in the data already, by an operator's slip. Fix planned with the developers; the
reproduction follows with the fix.

### QS-SEC-12 (Info, open): mapping of tasks to guests in an unusual naming case

The rule that decides which guest a task belongs to is broader than intended for one
unusual way of naming a non-guest object. The effect is read-only and needs that naming on
the cluster; nothing can be changed or stopped through it.

Checked on the two lab nodes by the live-test lead (read-only task list, PVE 8 and PVE 9,
257 tasks each, nothing started for it): the case did not occur. The lab is one small
non-clustered node, so the task types in question do not exist there and are **not
verified on a node**; the finding stays Info for that reason. Fix planned.

### QS-SEC-13 (Info, fixed here): `Content-Length` of non-ASCII digits

`client._read_capped` tested the header with `str.isdigit()` and then called `int()`.
`isdigit()` is true for superscript digits and `int()` refuses them, so such a header made
`ValueError` leave `ProxmoxClient.request` instead of a mapped error. `h11` rejects that
header on a real connection, so only an in-process transport could deliver it, and the
capped read is the size control either way. Fixed on this branch: the declared length is
used only if it is ASCII digits
(`tests/unit/test_client_dev.py::test_non_ascii_digit_content_length_is_not_parsed`, three
cases, failed before the change).

### QS-SEC-14 (Info): what the sanitizer and the redactor leave

Measured with a hostile task log and guest fields
(`test_task_log_text_is_off_by_default_and_sanitised_when_on`):

- Removed or replaced: ANSI sequences, C0/C1 controls, bidi overrides, zero-width
  characters, the byte-order mark, NUL, DEL, carriage return, U+2028/2029, NEL.
- Kept: printable text as such. The sanitizer removes what is invisible or changes the
  display; it does not judge meaning, so free text stays untrusted data. It sits under
  `untrusted_text` with the `_notice`, and only with `include_untrusted_text` on (see
  QS-SEC-3 for the open exception).
- The truncation marker cannot be forged exactly: NFKC turns a guest's `…` into three dots,
  and only the server appends the real one. It is a hint for a reader, not a control.
- Error text is redacted before it is clipped, so a secret that straddles the 512-character
  cut leaves no prefix (probed 50 offsets).
- Log redaction matches the whole secret and its dash-separated parts of 8 or more
  characters. A secret cut in the middle by a library (a shortened `repr`) leaves the short
  parts: `logsetup.redact_text` on the first 20 characters of a UUID masks the first group
  and shows the next two groups (8 hex digits). Stderr only, and far from enough to rebuild
  a 122-bit secret.
- The MCP SDK calls `logging.basicConfig` when the server object is made
  (`mcpserver/utilities/logging.py`). It does nothing because the server's own handler is
  on the root logger first. If that order ever changed, a second handler without the
  redaction filter would write to stderr; the record factory would still redact messages.
  Not checked: whether a test pins the order.

### QS-SEC-15 (Info): rename branch `rename-pypi-proxmox-mcp-0x9` (read-only)

Read at b302b50 (four commits on b998b27, 13 files), before it became part of the release
branch. Nothing was changed there.

- Consistent: `[project].name`, `uv.lock`, the `importlib.metadata` lookup in
  `proxmox_mcp/__init__.py`, the environment URL and the Trusted Publisher text all say
  `proxmox-mcp-0x9`; `scripts/check_release_version.py` and a test refuse any other name;
  `module-name = "proxmox_mcp"` keeps the import package. No install command in the README
  or the documents uses the bare name.
- QS-SEC-2: the branch rewrites the `release.yml` comments and `docs/RELEASING.md` to say
  that the `pypi` environment has no required reviewer by the owner's choice, and that a
  pushed tag publishes without approval. The documents then match the settings, and the
  accepted risk is written where a maintainer reads it.
- Lookalike: the bare PyPI name belongs to another project and this project's command is
  still `proxmox-mcp`. The branch says so in the README, `SECURITY.md` and
  `docs/DEPENDENCIES.md`. Residual: a client entry from `print-client-config` runs
  `proxmox-mcp` from `PATH` and passes it the config path. A user who installs the other
  project by its bare name may get a program of the same name. `--command` with an absolute
  path is the existing answer; the Quickstart could recommend it.
- `uvx --from proxmox-mcp-0x9 proxmox-mcp` in the README takes the newest release each
  time. Normal for `uvx`; a pinned version (`proxmox-mcp-0x9==1.0.0`) in a client entry is
  the careful form.

## Verified sound (tried to break, could not)

- **Path and argument injection.** `validation.build_path` re-validates every segment (also
  upstream ones), rejects `..`, `/`, `\`, `%`, control and non-ASCII, percent-encodes each
  segment and refuses a UPID for another node; the client only accepts a `PreparedRequest`
  from the registry and rebuilds the path at send time. UPID regex excludes `: / % \` and
  space in free fields. The 40 endpoints (registry listing checked) have an explicit
  parameter allowlist; dangerous flags (`skiplock`, `force`, `purge`, `forceStop`,
  `vmstate`, `todisk`, `start`, `destroy-unreferenced-disks`) are pinned or absent; `delete`
  is never sent by a tool. Config keys are a closed set of eight (VM) and seven (CT).
- **Tier and allowlist.** Tools above the tier are not registered; the per-call tier check,
  the client's endpoint-tier check (G-4) and the scope context agree. The registry equals
  `tests/fixtures/tier_tools.json` for all three tiers (checked by script: 22 read, 34
  lifecycle, 40 destructive, no difference). Unknown arguments are refused and audited.
  Node, VMID and pool allowlists hold for every read tool I called unscoped
  (`test_scope_allowlists_*`). `pve_stop_task` only stops the server's own token's tasks of
  eight start/stop-type tasks.
- **Confirmation.** The question is server-authored ASCII; the `confirm` echo only guards
  against a wrong target; an elicitation answer is bound to the call (SHA-256 of tool and
  arguments), one use, 120 s, at most 16 open; the check and take of the single-question flag
  have no `await` between them.
- **Secrets.** Secret files: lstat + `O_NOFOLLOW|O_NONBLOCK` + fstat on the descriptor, owner
  and 0600/0400. Environment secret is removed from `os.environ` first. Header built per
  request, never a default header, no redirects followed, `trust_env=False`. Core dumps off.
  Log redaction, traceback suppression and error chaining rules are in place. The secret
  never appears in `repr`, the fingerprint is SHA-256 prefix of 8 hex.
- **TLS.** Own context, `CERT_REQUIRED`, hostname check without CN fallback, TLS 1.2+, no
  partial chain, `SSL_CERT_*` ignored, leaf certificates refused as trust anchors,
  insecure mode file-only with a banner and a second flag above `read`.
- **CLI writers.** `open_secret_dir` walks `O_NOFOLLOW|O_PATH`, keeps the directory
  descriptor, refuses `/`, `/tmp`, `$HOME`, foreign owners and loose modes; files are written
  to a 0600 temporary name, fsynced, then `link` (no overwrite, race-safe) or `rename`;
  leftovers are removed; a symlink or non-regular target is refused. The TOML emitter parses
  its output back and compares. The bundle grammar is exact, validated by the server's own
  validators, wipes its buffers, and a tier above `read` needs an allowlist of at most 1000
  VMIDs. The hidden prompt checks echo is really off and discards pasted tail input; the
  confirmations read `/dev/tty` only.
- **Lab script.** `pve-lab.sh`: `set +o xtrace`, secrets only in variables and builtins,
  `umask 077` with `set -C`, atomic `mv -T`, every guest guarded by range, pool and tag, no
  `rm -rf`, no `curl`, `export` refuses a terminal or a file as standard output and prints
  only the allowlisted fields and certificate blocks.
- **Supply chain.** `uv.lock` pins 78 packages with hashes from PyPI only; `pip-audit` on the
  lock: no known vulnerabilities. Workflows: every action pinned to a 40-hex SHA, top-level
  `permissions: {}` or `contents: read`, `persist-credentials: false`, no
  `pull_request_target` or `workflow_run`, no untrusted expression in a `run:` block (`TAG` goes
  through `env`), OIDC and attestation rights only in the environment-gated job, tag push
  only, commit must be on `main`. The sdist holds `src`, README, LICENSE, `pyproject.toml`
  and nothing else; the wheel holds the 53 modules.
- **Public repo.** Vulnerability reporting is on and the `SECURITY.md` link works; immutable
  releases are enabled; `v*` tags cannot be deleted or moved; no secrets, variables, runners,
  webhooks or deploy keys; one collaborator.
- **Output shaping.** Every output field is an allowlisted, capped model field (no
  unbounded string in any of the 40 output schemas); sanitizer removes ANSI, C0/C1, all
  format characters, bidi, tags, variation selectors, private use, unassigned, and turns
  U+2028/2029 and exotic spaces into a plain space (probed 25 inputs).

Added by the second pass:

- **MCP surface.** Request handlers of the built server: `ping`, `tools/list`, `tools/call`,
  `server/discover`, and the empty `prompts/*` and `resources/*` handlers the SDK always
  installs. No notification handler, no `logging/setLevel`, no completion, no tasks, no
  `list_changed`. Arguments are strict: a VMID as a string, float, bool or list, a VMID
  below 100, a node with `/` or `%`, and any unknown argument (`force`, `purge`) are refused
  before a request is sent (`test_type_confusion_and_unknown_arguments_send_no_request`).
- **SDK logging.** The SDK logs rejected arguments and tool failures at INFO under `mcp.*`
  loggers, and at exception level only the tool name. `logsetup` caps `mcp`, `httpx2` and
  `httpcore2` at WARNING, so call arguments are not written at any level the server emits.
- **Tasks.** `task_tracker` classifies exit text into three server words and keeps the raw
  text under `untrusted_text`. A task's guest comes from its UPID, a row whose `id` differs
  from its UPID fails the call, and with a VMID allowlist node-level and other guests'
  tasks are refused by status, log and list
  (`test_task_scope_hides_node_level_and_other_guest_tasks`; QS-SEC-12 is the open exception).
  Log text is off by default and capped at 200 lines of 2048 characters when on.
- **Pools and privileges.** `pools` decides the pool before anything else and fails closed
  on a guest with no pool reported; the pool is read again just before a mutation.
  `privcheck` refuses a start without `Pool.Audit` when pools are set; a tier privilege on
  `/` is a warning by design, since the allowlists are the control.
- **Audit log.** Opened `O_APPEND|O_NOFOLLOW`, must be a regular file of the server's user
  with no group or other bits, one `write` per entry, arguments are validated identifiers
  and key names only, ASCII-escaped; an attempt that cannot be written stops the call.
- **Operator commands.** `token import`, `doctor --online` and `print-client-config` read
  in full, `init`, `bundle`, `intent` and `tomlemit` by their output and write paths: the
  secret is read into `bytearray`s that are wiped, never taken from the environment or an
  argument, refused if it also appears in a value that is printed or stored, and the only
  derived value shown is the 32-bit fingerprint. `doctor --online` prints nothing Proxmox
  wrote except validated versions, ACL paths, VMIDs and pool names. Signals run the
  clean-up; no failure prints a traceback.
- **Scripts and workflows.** `audit_canary.sh` and `check_reproducible.sh` use `mktemp`
  with a trap and quote every expansion. `ci.yml` runs on `push` and `pull_request` with
  read-only contents. `release.yml` checks that the tagged commit is on `origin/main`, and the
  tag against the project version, before the gates and the build.

Not checked in either pass: live nodes; the client side of MCP (what a given client does
with `untrusted_text` or an elicitation); `init` and `bundle` line by line; the task
types of QS-SEC-12 that the lab does not have; GitHub settings after the first pass read
them.

## Changes that come with this record

- `docs/security/reviews/V100_ADVERSARIAL_AUDIT.md`: this file, in its publishable form.
- `tests/security/test_v100_audit_probes.py`: five passing tests for what was verified as
  sound. The reproductions of the open findings are added with their fixes.
- QS-SEC-13: `src/proxmox_mcp/client.py` (three lines) with its test in
  `tests/unit/test_client_dev.py`.
- No Security-owned golden was changed.

Repository settings (QS-SEC-1, 2, 5) were read, never changed.
