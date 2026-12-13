# T-191 Spike: easier token and config management without weakening security

Author: Security Engineer. Type: design only, no product code. Branch `m6-T-191-token-ux`
(cut from `m6` @ `1c23abb`). Stakeholder item: "an easier way to manage tokens etc. without
compromising security".

Status of this document: a proposal for the Product Owner. The new requirements in section 7
are drafts (SR-43 to SR-50); they enter `SECURITY_REQUIREMENTS.md` only when the PO accepts
the stories. Facts about current code were read in this worktree; facts about Proxmox
behaviour or third-party MCP clients that I could not check are listed in section 11 as lab
or implementation-time verifications and are marked **[V]** where they are used.

## 0. Summary and recommendation

| Option | Recommendation | Why, in one line |
|---|---|---|
| (a) `proxmox-mcp doctor` | **YES, first.** | Read-only, reuses the server's own loaders, and would have caught most of the incidents. Lowest risk, highest value. |
| (b) `proxmox-mcp init` and `token import` | **YES, second, with a human-on-a-terminal rule.** | This is where secrets are written, so it carries the most review, but it removes the hand-edited TOML, the `chmod` mistakes and the editor-swap-file risk. |
| (c) `proxmox-mcp print-client-config` | **YES.** | Prints paths only, to stdout, never writes into client files. Removes the per-client duplication and the temptation to put `env` secrets in client JSON. |
| (d) keychain, systemd credentials, fd passing | **Keychain NO. fd passing NO. systemd credentials: documentation only (already works). Revisit later only on demand.** | A keychain needs a new runtime dependency that loads plugins and protects only against backups, not against same-user malware. The other two add no real benefit for an MCP client that spawns the server. |
| (e) lab script bundle and transfer | **YES, after (b).** | `pve-lab.sh export` streams one framed bundle to a pipe (refuses a terminal); `token import --bundle` is the only writer on the other side. No secret on an argv, in an environment, on a terminal or in a clipboard. |

The design rests on four rules, each turned into a requirement in section 7:

1. **One writer, one reader.** Only `token import` writes a secret file (atomic, 0600, in a
   0700 directory); only `auth.py` unwraps a secret. `doctor` reads a secret only to hash it.
2. **The secret travels only on a pipe or a hidden terminal prompt.** Never argv, never an
   environment variable, never a terminal that echoes, never a file the operator edits.
3. **The tools prove what the server would do.** `doctor` runs the server's own start-up
   functions and returns the server's own exit codes, so a green `doctor` is a statement about
   the real code path and not a second opinion that can drift.
4. **Anything that widens agency needs a human on a controlling terminal.** `init` may produce
   a non-interactive read-tier config; a higher tier or a wide allowlist needs typed
   confirmation on `/dev/tty`. A prompt-injected coding agent has no controlling terminal
   (verified here: `open('/dev/tty')` fails with ENXIO in this agent's shell).

Verdict on scope: the stories add CLI subcommands only. No MCP tool is added, the five MCP
goldens do not change, no new runtime dependency is needed (stdlib `termios`, `tomllib`,
`ssl`, `hashlib`, `os` suffice), and `src/` still has no subprocess.

## 1. Where we are today (read from the code)

| Fact | Source |
|---|---|
| `proxmox-mcp` has no subcommands: flags `--config`, `--log-level`, `--version`; with no config at all it prints usage and exits 2. | `server.py` `_parse_args`, `main` |
| The secret comes from `token_secret_file` (regular file, `O_NOFOLLOW`, owner = effective UID, mode exactly 0600 or 0400, 8 to 512 printable ASCII, one trailing newline stripped) or from `PROXMOX_MCP_TOKEN_SECRET`, which is popped first thing. Both set is an error. | `auth.py` `read_secret_file`, `load_api_token`, `server.main` |
| The server checks the **file** mode, not the **directory** mode. The 0700-directory rule lives in `pve-lab.sh` (`prepare_secrets_dir`, hard `die` when the mode is not exactly 700), which is why a 0775 directory failed during the lab rebuilds. | `scripts/lab/pve-lab.sh` lines 795 to 818 |
| `get_secret_value()` appears exactly once in `src/`, in `auth.py`; a grep gate enforces it. | `scripts/grep_gates.sh` SR-20, G-1 |
| `src/` may not import `subprocess` or `pty`, call `os.system`/`exec`/`spawn`/`popen`/`fork`, use `ctypes`, `print(` or write to `sys.stdout`. These gates protect stdout as the MCP transport. | `scripts/grep_gates.sh` SR-03, SR-34, G-2 |
| Start-up already does most of what a doctor needs: `load_settings`, `load_api_token`, `ProxmoxClient`, `GET /version`, `GET /access/permissions` + `check_privileges`, with one exit code per failure class (3 config, 4 secret, 5 TLS, 6 unreachable, 7 auth, 8 token refused). | `server.startup`, `ExitCode` |
| The privilege check refuses privileges **above** the configured tier (and the never-list). It does not report a tier whose own privileges are **missing**. | `privcheck.py` |
| The registry allows exactly one `/access` endpoint, `GET /access/permissions`; a golden invariant enforces it. A token cannot read its own expiry through the registry. | `tests/security/test_registry_golden.py` |
| The lab script writes secrets straight from `pveum` into 0600 files (`umask 077`, temp file, `mv`), never prints them, switches off `xtrace`, and prints three example TOML files whose `base_url`, `ca_bundle` and secret path the operator edits by hand. | `pve-lab.sh` `write_secret`, `print_summary` |
| `docs/PROXMOX_SETUP.md` section 10 tells the operator to paste the secret into `cat` in a subshell with `umask 077`. The server's own docs call the env var "weaker". | `docs/PROXMOX_SETUP.md` |

Two defects in existing behaviour that this work touches (reproduced here):

- **E-1 (Low): the server's argument parser echoes unknown arguments.**
  `proxmox-mcp --secret=HUNTER2-canary-value` prints
  `error: unrecognized arguments: --secret=HUNTER2-canary-value` to stderr, and the MCP
  client's server log keeps stderr. An operator who tries `--secret` (it does not exist, so it
  is a natural guess) writes the secret to a log. Also, `argparse` accepts abbreviations
  (`--conf`, `--log-lev=DEBUG` were both accepted). Fix in T-192, for the server path too:
  `allow_abbrev=False`, and an `error()` override that never prints argument values.
- **E-2 (Info): `getpass` is not safe to reuse.** `getpass.unix_getpass` falls back to
  `fallback_getpass`, which prints a warning and then **echoes** the input (checked in the
  stdlib source). The CLI must implement its own hidden prompt (section 4.2) and refuse when
  it cannot disable echo.

## 2. Pain map: what hurt, why, and what fixes it

| Pain from the lab rebuilds | Root cause in the current design | Fixed by |
|---|---|---|
| Hand-writing TOML per tier | No generator; the lab prints a template with placeholders | `init` (b), lab bundle (e) |
| Copying secrets between machines | Operator runs `scp` then `chmod`; the secret sits on the PVE host disk and a laptop disk with whatever mode `scp` and `umask` gave | `export | token import` (e): a pipe, atomic 0600 write on arrival |
| Wrong `token_id` or a widened `allowed_vmids` found by luck | Nothing compares the config with what was intended; a wrong-tier token with a matching secret passes the "above the tier" check only when it holds more, and a wider range is simply valid | `doctor` intent check, allowlist-width findings, tier-gap and token-name findings (a) |
| Secret-dir mode check failing on 0775 | A default umask of 002 turns a plain `mkdir` into 0775; the script's hard stop is stricter than the server and gives no automatic way out | creation independent of umask in `init`/`import`; `doctor` WARN with the exact fix; lab script may tighten a dedicated, self-owned directory to 0700 (tightening is never a loosening) |
| Stale secrets after token recreation | The lab recreates a token whose file is gone; every other machine keeps the old secret and gets a bare 401 | secret fingerprint (8 hex) in `doctor` and in `pve-lab.sh status`; `token import --replace`; a 401 hint that names expiry and fingerprint |
| Per-client duplication of env/config | Every client has its own JSON dialect and the examples put `env` in each | `print-client-config` (c): one TOML per tier, clients hold a path |

## 3. Threat analysis

### 3.1 Leak paths, today and after

For each path: how a secret (or a token that is wider than intended) can leak, what the
current system does, and what each option does to it. "Improves" means a new control exists;
"same" means no change; "adds exposure" means the option creates a new way that needs a rule.

| Leak path | Today | After this design |
|---|---|---|
| Shell history | The documented flow types the secret into `cat` (safe); `echo SECRET > f` is the mistake people make; `pveum user token add` prints it to the terminal | Improves: no command takes a secret; `token import` reads a hidden prompt or a pipe. The lab flow never shows it. |
| argv / process list (`ps`, `/proc/<pid>/cmdline`, other users, audit daemons) | Server argv has only `--config PATH`. The parser **echoes** unknown args (E-1) | Improves: no option accepts a secret; error messages never print argument values (SR-44). The one-liner contains paths and a tier only. |
| Environment (`/proc/<pid>/environ`, children, `docker inspect`, crash reports) | `PROXMOX_MCP_TOKEN_SECRET` is supported, popped at start, but the initial environ stays readable | Improves: the CLI never reads that variable for intake; it pops it and prints a one-line notice if it was set. The server path is unchanged. |
| Terminal output, scrollback, tmux/screen logs, `script`, screen recordings | `pveum user token add` shows the secret; the lab script never prints it | Improves: `export` refuses a terminal stdout; `token import` never echoes; `doctor` prints at most an 8-hex fingerprint. |
| Logs (server stderr, client logs, CI, `ssh -v`) | Redaction filter, SecretStr, E-1 | Same on the server; new commands write nothing to the logging system; fingerprint is the only secret-derived value and is capped at 32 bits (SR-46). |
| Clipboard and clipboard managers | The doc says "paste, Enter, Ctrl-D", so people copy the secret from the PVE web UI or terminal | Improves: the stream flow has no clipboard step. Residual: an operator who still pastes into the hidden prompt exposes it to their clipboard manager; the doc says so. |
| Backups, sync, dotfile repos | The secret file sits under `~/.config`, which many people sync or commit | Improves partly: `doctor` WARNs when the secret path has a `.git` ancestor or sits under a known sync root (Dropbox, Nextcloud, iCloud, OneDrive, Syncthing marker). It cannot see every backup agent; stated as residual. |
| MCP client config files (plaintext JSON, synced, pasted into bug reports) | Docs already say use the file method, but the env example is there | Improves: `print-client-config` never emits the secret variable, and the validator rejects any `env` key beginning `PROXMOX_MCP_TOKEN`. |
| Error messages and exceptions | Careful already (SR-20 to SR-22); argparse is the hole (E-1); pydantic is guarded by `hide_input_in_errors` | Improves: new commands use the same message discipline; parse errors are value-free; a bracketed-paste escape in a hidden prompt is rejected without echo. |
| Editor swap and backup files | The operator may open the secret file in an editor | Improves: nobody has a reason to; `token import --replace` exists. The doc says never to edit it. |
| Swap, core dumps, memory | `RLIMIT_CORE=0` in the server | The CLI sets it too (SR-44). Python cannot zero immutable strings; stated as residual. |
| Another user on the machine | 0600 file, owner check | Same. Directory 0700 added by `init`/`import`; `doctor` WARNs on looser directories. |
| Same-UID malware or a coding agent with a shell | Can read any 0600 file the user can | **Same, and the design does not pretend otherwise.** A keychain does not change this either (any process of the user can ask for the item once it is unlocked). |

### 3.2 New threats the CLI itself introduces

- **T-CLI-1, agent-driven widening.** A prompt-injected coding agent runs `proxmox-mcp init`
  (or edits the TOML) to obtain a destructive tier with an unrestricted allowlist. Editing the
  TOML is already possible for any same-user process; the CLI must not make it *easier* than
  that. Control: privilege-raising or scope-widening results need a typed confirmation on a
  controlling terminal opened as `/dev/tty` (not stdin); non-interactive mode can only emit
  tier `read`. Residual: the agent can still edit the file by hand; that is a sandboxing
  question (`DEPLOYMENT_HARDENING.md`), not a CLI one.
- **T-CLI-2, secret leaks through the CLI's own I/O.** Covered by SR-44 to SR-46 and the
  canary sweep (T-201).
- **T-CLI-3, doctor as false assurance.** If `doctor` has its own validation it can say OK
  where the server refuses. Control: parity (SR-47): shared functions, shared exit codes, and
  a differential test over the whole config corpus.
- **T-CLI-4, doctor as a credential oracle.** `doctor --online` sends the token to
  `base_url`. It has no override flags (no `--base-url`, no `--insecure`), so it contacts
  exactly the host the server would. A config supplied by an attacker is equally dangerous
  when the server starts, so this adds nothing new, but the online run prints the target
  host and token ID before connecting.
- **T-CLI-5, TOML injection through `init` answers.** An answer such as
  `x"\ntier = "destructive` must not become a second key. Control: the answers are validated
  by the `Settings` rules, serialised by a small fixed emitter (strings, booleans, integers,
  lists of strings only), re-parsed with `tomllib`, and compared with the intended dict before
  anything is written (SR-48).
- **T-XFER-1, bundle tampering, truncation, wrong host.** The secret arrives on an ssh pipe;
  ssh authenticates the host if `StrictHostKeyChecking` is not weakened. A truncated pipe
  must not leave a partial secret file. Control: framed format with a length limit and a
  SHA-256 trailer; all-or-nothing atomic write; emitted commands never contain
  `StrictHostKeyChecking=no` or `UserKnownHostsFile=/dev/null` (SR-50).
- **T-XFER-2, the CA in the bundle.** The bundle may carry `pve-root-ca.pem`. It is a trust
  anchor delivered over the same authenticated channel as the secret, which is acceptable; it
  is **not** fetched from the Proxmox HTTPS port (no trust on first use). `doctor` shows its
  subject and expiry and refuses a leaf certificate (D-07).

## 4. Options

### 4.1 (a) `proxmox-mcp doctor`

**Purpose.** Tell the operator, before the MCP client starts the server, exactly what the
server will do, and flag what is weaker than it should be. It never prints a secret, never
changes a file and never calls anything but three read-only GET endpoints.

**Command line.**

```
proxmox-mcp doctor [--config PATH] [--online] [--json] [--strict]
```

`--config` defaults to `$PROXMOX_MCP_CONFIG`, as the server does. There are no override
flags for URL, tier, TLS or secret; there is no way to point doctor at something the server
would not use. Default is offline (no network). `--online` adds the connection checks.

**Parity rule (the core of the design).** Doctor runs, in order, `load_settings`,
`load_api_token` (with its secret-source rules), `ProxmoxClient` creation, `get_version`,
`get_permissions` and `check_privileges`: the same functions as `server.startup`. Both call
a shared helper extracted from `startup` (T-194) so that there is one implementation. Doctor
maps a failure to the **same exit code** the server would exit with (3, 4, 5, 6, 7, 8) and
prints the same server-authored one-line message. Added exit codes: `9` = warnings present
and `--strict` was given; `2` = usage.

**Checks** (ID, severity of a finding; ERROR means the server would refuse or the token is
rejected, WARN means it starts with a weaker posture, INFO is context).

| ID | Check | Severity |
|---|---|---|
| D-01 | Config file: regular, not a symlink, owner = user or root, not group/world-writable (server rule `_read_config_file`) | ERROR |
| D-02 | Secret file: server rule (regular, `O_NOFOLLOW`, owner, mode 0600/0400, length and charset) via `read_secret_file`; message names path and rule only | ERROR |
| D-03 | Secret directory: owner is the user; mode 0700 (WARN on any looser mode; the text is stronger when it is world-writable without the sticky bit); the message includes the exact `chmod 700 DIR` command and says the file itself is still protected by 0600 | WARN |
| D-04 | Secret path under a `.git` working tree or a known sync root | WARN |
| D-05 | Both secret sources set, or neither | ERROR (server rule) |
| D-06 | `PROXMOX_MCP_TOKEN_SECRET` present in this process environment | WARN (weaker source, MCP client env is plaintext) |
| D-07 | `token_id` format, not `root@pam` | ERROR |
| D-08 | Token name suffix equals a tier name that differs from the configured tier (`!destructive` with `tier = "read"`) | WARN (a hint, not proof) |
| D-09 | CA: file exists, parses, contains at least one **CA** certificate (using `ssl.create_default_context(cafile=...).get_ca_certs()`, which returned `[]` for a leaf and the subject for a CA in my test), none expired, WARN under 30 days | ERROR / WARN |
| D-10 | Every weakening setting the server warns about (`security_warnings()`), reused verbatim | WARN |
| D-11 | Allowlist width: at tier above `read`, no `allowed_vmids`/`allowed_pools`/`allowed_nodes` at all; or a VMID range wider than 1000 IDs or starting below 100 | WARN |
| D-12 | Effective summary: tier, base URL host and port, trust anchor, allowlists (counts and the ranges as written), confirm mode, audit target | INFO |
| D-13 | Intent file present: `token_id`, `tier` and allowlists compared with the config (section 5.3). Mismatch of token ID or tier, or a **wider** scope than intended. The server would still start, so this is a WARN (exit 9 under `--strict`), never an exit code the server would not give | WARN (high) |
| D-14 | Expiry from the intent file: past (WARN, "PVE will reject it"), within 14 days (WARN), absent (INFO "unknown"). Advisory only, PVE decides | WARN/INFO |
| D-15 | Secret fingerprint (8 hex, SR-46), shown on request line `secret fp: abcd1234`, compared with the intent file when present | INFO / WARN on mismatch |
| D-16 (online) | TLS handshake and hostname against the trust anchor | exit 5 |
| D-17 (online) | `GET /version` | exit 6 |
| D-18 (online) | `GET /access/permissions` + `check_privileges`: lines identical to the server's; 401/403 hints (below) | exit 7 / 8 |
| D-19 (online) | **Tier gap:** privileges the configured tier needs (`TIER_PRIVILEGES`) that the token holds on no path; message names the tools that will fail | WARN |
| D-20 (online) | **Scope preview:** `GET /cluster/resources?type=vm` once; counts guests visible, guests in the allowlist intersection, the pools they belong to (names printed only if they pass the pool-ID rule) and at most 20 VMIDs. No guest names or other Proxmox free text are printed | INFO |
| D-21 (online) | A 401 prints a hint that lists the three causes (expired, regenerated/recreated, wrong ID) and, if the intent file exists, whether the local fingerprint matches the one recorded at import | exit 7 |

The 401 hint addresses the stale-secret pain: today the answer is a bare "auth error".

**Output.** Human lines `[OK]`, `[INFO]`, `[WARN]`, `[FAIL]` with the ID, on **stdout**
(the CLI carve-out, section 5.1). `--json` emits a stable schema (`format`, `checks[]` with
`id`, `severity`, `message`, `fix`) that never contains a Proxmox-supplied string other than
VMIDs and pool names that passed their validators. Output can be pasted into a bug report:
no secret, no secret-derived value above 32 bits, no token secret path content.

**What it deliberately does not do.** It does not fix anything (`chmod`, rewriting TOML).
It does not read a token's expiry from Proxmox (that would need `GET
/access/users/{id}/token/{id}`, a second `/access` endpoint, which the registry golden
forbids and which a privilege-separated token may not be allowed to call **[V]**). It does not
start the MCP server or load tools.

**Residual risk.** A green doctor is a snapshot: Proxmox ACLs, expiry and the file can
change a minute later. The summary line says so. Doctor gives no protection against
same-user tampering.

**Required mutation proofs (examples).** Make doctor skip the owner check: the parity test
over the config corpus fails. Make `--json` include the secret: the canary sweep fails.
Add a POST to the doctor client: the fake-PVE "only GET" assertion fails. Make D-11 pass for
`1-999999999`: the width test fails. Swap the exit-code mapping 6 and 7: parity test fails.

**Recommendation: YES. Story T-193 (offline) and T-194 (online).**

### 4.2 (b) `init` and `token import`

**Commands.**

```
proxmox-mcp token import --name NAME [--dir DIR] [--replace]
                         [--from prompt | stdin | pveum-json | bundle]
proxmox-mcp init         [--dir DIR] [--name NAME]
```

**Secret intake: exactly two channels, no third.**

1. **Hidden prompt on the controlling terminal.** Open `/dev/tty` (`O_RDWR | O_NOCTTY`),
   `termios.tcgetattr`, clear `ECHO`, read bytes up to a newline with a hard cap of 514,
   restore the terminal in a `finally`. **If echo cannot be disabled the command stops**
   (no `getpass` fallback, E-2). The input is kept as `bytearray`, validated with the same
   rule as `read_secret_file`, and in addition must match the Proxmox secret shape (36
   characters, `[0-9a-f-]`) unless the operator passes `--allow-nonstandard-secret`, because
   the commonest mistake is pasting a whole table row or a terminal escape (bracketed paste
   begins with ESC, which fails the printable check; the error says "input rejected" and
   shows nothing). A second entry is requested and compared, since the prompt is hidden.
2. **stdin when it is not a terminal** (a pipe). One bounded read (16 KiB), no `readline`
   loop on an unbounded stream. Refused if stdin is a terminal and `--from stdin` was asked
   (use the prompt).

`--from pveum-json` reads the JSON that `pveum user token add ... --output-format json`
prints, takes `value` and `full-tokenid` from it, and **uses that token ID**, which removes
the `token_id` typo class. The expected shape (`full-tokenid`, `info.expire`, `info.privsep`,
`value`) is **[V]** in the lab; the lab script already parses `.value` from the same output.
`--from bundle` is section 4.5.

Never accepted: any option carrying the secret; the `PROXMOX_MCP_TOKEN_SECRET` variable
(popped, ignored, one-line notice); a secret on the command line of any subcommand. `token
import` and `init` set `RLIMIT_CORE=0`. Blocking `ptrace` (via `prctl`) is not attempted:
it needs `ctypes`, which the gates forbid.

**Atomic write, in a dedicated 0700 directory.**

- The directory: created with `os.mkdir(path, 0o700)` followed by `os.chmod(path, 0o700)`
  (the umask can only remove bits, so 0700 is the most it can be; the explicit chmod makes
  the result exactly 0700 whatever the umask). An **existing** directory
  is accepted only if owned by the user, not a symlink, and mode 0700; if it is looser,
  the command stops and prints the exact `chmod 700` line. It never `chmod`s a directory it
  did not create, because `--dir ~` would otherwise tighten the home directory. (The lab
  script may tighten, see 4.5, because it owns a directory with a fixed name.) Refused as a
  secret directory: `/`, the home directory itself, `/tmp`, `/var/tmp`, a world-writable
  parent without sticky, a path with a symlink in it.
- The file: open the directory with `O_DIRECTORY | O_NOFOLLOW`, then `os.open(tmp, O_WRONLY |
  O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600, dir_fd=dfd)`, `fchmod 0600`, write,
  `fsync`, `os.rename(tmp, final, src_dir_fd=dfd, dst_dir_fd=dfd)`, `fsync` the directory.
  The temp name is random and removed on every failure path (including `KeyboardInterrupt`).
- Overwrite: if the final file exists the command stops unless `--replace`; with `--replace`
  the rename replaces atomically (the old secret remains valid until the rename). A failed
  validation leaves the old file untouched. This is the "stale secret after recreation" fix.
- Nothing is written until the whole input validated (secret, token ID, tier, framing).

**What `init` produces.** `<dir>/<name>.toml` (mode 0600), `<dir>/token-<name>.secret`
(via the same writer), optionally `<dir>/pve-root-ca.pem`, and `<dir>/<name>.intent`
(section 5.3). Questions, with the narrowest default first:

| Question | Default | Rule |
|---|---|---|
| `base_url` | none | `Settings` validator; https only; host:port echoed back for confirmation |
| token ID | from `pveum-json` if used, else typed | `TokenId` rules; `root@pam` refused |
| `tier` | `read` | A choice of three; above `read` needs the terminal rule below |
| `allowed_nodes`, `allowed_vmids`, `allowed_pools` (pools is T-155) | none at `read` | **At tier above `read` at least one allowlist is mandatory.** A VMID range spanning more than 1000 IDs, starting below 100, or a single-ID-to-everything pattern needs the typed phrase `I allow N guests` where N is the width. |
| `ca_bundle` | path to a file the operator names | must contain a CA certificate (D-09) |
| everything else | the server defaults | `init` never writes `tls_insecure_skip_verify`, `allow_overprivileged_token`, `include_untrusted_text`, `confirm_destructive = "client"` or `proxy`; those stay hand-edited and are flagged by doctor |

**Human-on-a-terminal rule (T-CLI-1).** Any answer that makes the result more powerful than
`read` with a narrow scope (tier above read, or a width confirmation) is accepted only if a
controlling terminal can be opened and the phrase is typed there. Without one, `init`
produces at most a `read`-tier file or refuses. `init --non-interactive` exists for scripts
and agents and is capped at `read`.

**Config emission and injection guard.** A fixed emitter writes only `str` (escaped per the
TOML basic-string rules, control characters refused), `bool`, `int` and lists of those. After
rendering, `tomllib.loads` must give back exactly the intended mapping and
`Settings.model_validate` must accept it; otherwise nothing is written (SR-48). No new
dependency (a TOML writer package is not needed).

**Mutation proofs (examples).** Allow `tier=lifecycle` without a TTY: the "no TTY" test
fails. Change `O_EXCL` to `O_TRUNC`: the "refuses to overwrite" test fails. Write the
secret to the final name first and `chmod` after: the "mode 0600 at every instant" test (an
inotify-free check: `fstat` on the descriptor before the first write) fails. Echo the secret
in the mismatch error: canary sweep fails. Accept `--secret`: argv-parse test fails.

**Recommendation: YES.** Stories T-196 (intake and writer library), T-197 (`token import`),
T-198 (`init`). These are the highest-risk stories (they handle secrets and generate agency)
and get the full Security review and the leak sweep.

### 4.3 (c) `print-client-config`

```
proxmox-mcp print-client-config --client claude-code|claude-desktop|kiro|opencode|json
                                --config /abs/path/NAME.toml [--name proxmox-read]
```

Prints one snippet to **stdout**. It never writes into a client's config file (so it cannot
clobber a file, widen its mode or merge a secret) and never reads the secret file. It
validates `--config` offline with the doctor's file checks (D-01, D-02) and refuses a
relative path.

What is emitted, built with `json.dumps` and never with a text template: a server name, the
command `proxmox-mcp`, and `args = ["--config", "<abs path>"]` (an argv path is not a secret;
`PROXMOX_MCP_CONFIG` in `env` is the documented alternative via `--use-env`). For Claude Code,
the equivalent `claude mcp add --scope user NAME -- proxmox-mcp --config PATH` line. The
output **never** contains: an `env` entry beginning `PROXMOX_MCP_TOKEN`, a secret path
content, any `autoApprove`/`alwaysAllow`-style key (some clients let a config pre-approve
tools, which would bypass their own confirmation; destructive tools rely on elicitation,
SR-16), or a tier other than what the TOML says (the TOML is the only authority).

Client formats are third-party and drift **[V]**; the generator keeps one small table per
client in one module and a test per client that pins the output. The `opencode` and `kiro`
shapes in particular must be checked against current client documentation at implementation
time. A single TOML per tier is referenced by path from any number of clients, which removes
the duplication; entries for several tiers are separate server names the operator asks for
explicitly (`--name`), not a default of "all three".

Mutation proofs: put the canary secret in the environment, the secret file and a decoy
`env` block; the output must not contain it for any client. Add an `autoApprove` key: the
shape test fails. Accept a relative path: the test fails.

**Recommendation: YES. Story T-195.**

### 4.4 (d) OS keychain, systemd credentials, fd passing

| Mechanism | What it would give | Cost and attack surface | Recommendation |
|---|---|---|---|
| OS keychain (`keyring`, libsecret, macOS Keychain, Windows Credential Manager) | Secret encrypted at rest and out of backups; unlock tied to login | A new runtime dependency (SR-38 needs approval, `docs/DEPENDENCIES.md` entry, supply-chain exposure); backends are discovered through entry points, i.e. plugin loading; D-Bus Secret Service in the process; headless Linux has no backend and falls back to a plaintext file store in some configurations; behaviour differs per OS. Against same-UID malware it is no better than a 0600 file once the keyring is unlocked. | **NO.** Revisit only if the PO needs encrypted-at-rest and accepts a Security-approved dependency plus a new SR; the clean alternative is a documented wrapper outside our code. |
| systemd credentials (`LoadCredential=`) | Secret as a 0400 file in a tmpfs directory owned by the service user, gone when the unit stops | None in code: `token_secret_file` already accepts 0400 and an absolute path. The decrypt step (`systemd-creds`) is outside the server. It does not fit the main case (the MCP client, not systemd, starts the server). | **Documentation only** (service deployments). No `$CREDENTIALS_DIRECTORY` expansion in config (no environment interpolation in TOML). |
| fd passing (`token_secret_fd = 3`) | Secret never in a named file | An MCP client does not pass descriptors; a wrapper shell is needed, which re-introduces a file or a pipe; inherited descriptors are readable at `/proc/PID/fd`; a new config key and a new SR-02 sibling to review | **NO.** |
| Stdin for the secret | n/a | stdin is the MCP transport | not possible |
| Wrapper that runs a command to fetch the secret (`pass`, `op`, `vault`) | convenience | needs subprocess: forbidden by SR-03 and the gate | **NO** |

The honest statement for the operator documentation: every local store, including a keychain,
protects against other users and against backups, not against malware running as you. The
mitigation for that is a short-lived, privilege-separated, tier-narrow token (SR-36), which
the intent file and doctor make easier to keep honest.

### 4.5 (e) Lab script integration and the verified transfer

**`pve-lab.sh export --tier T`** (new subcommand, root on the PVE host):

- refuses if stdout is a terminal (`[[ -t 1 ]] && die`) and if `$SSH_TTY` is set;
- reads the existing `token-<tier>.secret` (checks dir 0700 and file 0600, as `setup` does);
- writes **one framed bundle to stdout with the builtin `printf`** (no argv, no `echo`, no
  temp file);
- the bundle (ASCII, at most 16 KiB):

```
PROXMOX-MCP-BUNDLE 1
token_id=mcp-lab@pve!lifecycle
tier=lifecycle
expires=2027-01-11
allowed_vmids=9100-9199
allowed_pools=mcp-lab
allowed_nodes=pve1
secret=<36 chars>
-----BEGIN CERTIFICATE-----        (optional: contents of /etc/pve/pve-root-ca.pem)
...
-----END CERTIFICATE-----
sha256=<64 hex of every byte above this line>
```

`token import --from bundle` accepts only this exact grammar: known keys once each, values
by the `Settings`/`TokenId` validators, secret by the SR-02 rule, at most 16 KiB, the digest
checked, and the CA block (if any) must parse and contain a CA. **All or nothing.** It then
writes the secret file, the intent file and, if `--base-url` is given, a TOML; it prints the
token ID, the tier, the secret fingerprint and the doctor command. The lab script prints the
same fingerprint in `pve-lab.sh status`, so the operator can compare the two ends.

**The one-line transfer** that `pve-lab.sh setup` prints at the end (paths and a tier only):

```
ssh -T -o BatchMode=yes root@PVEHOST 'pve-lab.sh export --tier lifecycle' \
  | proxmox-mcp token import --from bundle --name lab-lifecycle --base-url https://PVEHOST:8006 \
  && proxmox-mcp doctor --online --config ~/.config/proxmox-mcp/lab-lifecycle.toml
```

> Later ruling (T-192 review, V-4): the lab workstation has no root key, so the PO ruled
> that the printed command does not set `BatchMode=yes` and must work with a password
> prompt. The command above is to be built without that option. See `T-192.md` section 7.

Properties: the secret exists on the PVE host's disk (as today), on the wire inside ssh, in
a pipe, and then in the 0600 file; never in argv (the remote command line has only a tier,
the local one only names and URLs), never in an environment, never on a terminal (`-T`, and
`export` refuses one), never in a clipboard. The command contains no
`StrictHostKeyChecking=no`; the doc says the first ssh to a host must be done by hand to
verify the host key. A hardening option for non-lab use: a dedicated key with
`command="pve-lab.sh export --tier lifecycle",restrict` in `authorized_keys` on the PVE
host, so the key can do nothing else.

**Other changes to the script (all small):**
- `status` prints, per tier, `token-<tier>.secret: present mode 600 fp=abcd1234 expires=...`
  (fingerprint of the file content; this is the 401 diagnosis aid).
- `setup` emits `<secrets-dir>/<tier>.intent` with the tier, pool, VMID range, node and
  `expires` (the script knows `TOKEN_DAYS`), so the bundle and the doctor have intent.
- `prepare_secrets_dir`: if the directory exists, is owned by the user, is named as the
  script's dedicated directory and is not a symlink, **tighten** it to 0700 and log that
  (tightening cannot expose anything); keep the hard stops for foreign owners and symlinks.
  Today's `die "must have mode 0700"` becomes a tighten-and-log for the 0775 case.
- the printed example TOML is replaced by the one-liner above.

**Mutation proofs** (extend `tests/scripts/test_pve_lab.py`, which already runs the real
script against stub CLIs): `export` with a terminal on stdout must refuse (run with stdout attached to a pseudo-terminal helper); the secret never appears in the logged stub calls or in `ps`-style argument
capture; a truncated stream must yield no files on the importer; a 0775 directory is
tightened and a foreign-owned one is refused; the printed one-liner contains neither the
secret nor `StrictHostKeyChecking`.

**Recommendation: YES, after (b). Story T-199.**

## 5. Cross-cutting design

### 5.1 CLI architecture and the existing gates

- `proxmox_mcp/__main__.py` dispatches: if `argv[0]` is one of `doctor`, `init`, `token`,
  `print-client-config`, it imports `proxmox_mcp.cli` lazily and runs it; otherwise it is
  today's server path, byte for byte. The server process never imports `proxmox_mcp.cli`,
  and a test asserts `"proxmox_mcp.cli" not in sys.modules` after `server.startup()`.
- The stdout gate (SR-34) exists so nothing but MCP frames reaches stdout. The CLI must write
  reports. Carve-out: a **single** module `cli/emit.py` with `emit(text)` is the only file in
  `src/` allowed to write to `sys.stdout`; the grep gate lists it by name; `cli/emit.py`
  refuses to run if the MCP server path has been entered in the same process. Changing the
  gate needs Security review (this document is the pre-review). Every other gate stays,
  including SR-03 (no subprocess, no pty) and G-2 (no ctypes): that is why the design uses
  `termios` from the standard library and does not use `ctypes` or `prctl`.
- No new runtime dependency. A TOML writer, a prompt library or a keyring package would each
  need SR-38 approval and are not needed.
- `ExitCode` gains `DOCTOR_WARN = 9`; all other values are unchanged.
- `auth.py`: the single `.get_secret_value()` becomes a private `_unwrap(token)` used by
  `authorization_header_value` and a new `secret_fingerprint(token) -> str`; the grep gate
  still counts exactly one call. Fingerprint: first 8 hex characters of
  `SHA-256(b"proxmox-mcp fp v1\n" + secret)`.
- No MCP tool is added, so the five goldens and `KNOWN_TOOL_NAMES` do not change; a test
  asserts that no tool name or description in the registry mentions these commands.

### 5.2 Exit codes (doctor)

`0` all checks pass or only INFO/WARN without `--strict`; `2` usage; `3` config problem
(intent mismatches are warnings, exit 9 under `--strict`, so the codes stay the server's); `4` secret source problem; `5` TLS; `6` unreachable; `7` Proxmox rejected the token;
`8` token refused by the privilege check; `9` warnings present with `--strict`; `70`
internal; `130` interrupted. 3 to 8 are the server's start-up codes, so a script or a CI job
gets the same answer from `doctor` and from starting the server.

### 5.3 The intent file

`<name>.intent` is a TOML file next to the config, mode 0600, written by `init`,
`token import` and `pve-lab.sh`. Keys (all optional, unknown keys refused): `token_id`,
`tier`, `allowed_nodes`, `allowed_vmids`, `allowed_pools`, `expires` (an RFC 3339 date),
`secret_fp`, `issued_by`. It records what the issuer **meant**; `doctor` compares the live
config to it:

- different `token_id` or `tier`: finding D-13 (the wrong-token-id incident);
- a configured range or pool list **wider** than the intended one: D-13 (the widened-range
  incident, found by luck before). Narrower is fine;
- different `secret_fp`: the secret file is not the one that was issued (stale copy), D-15;
- `expires` in the past or near: D-14.

It is **not a security control**. Whoever can write the config can write the intent file;
the design claims a typo detector, not tamper evidence, and the doctor output says "advisory".
The server does not read it (no start-up behaviour change, no new trust input).

### 5.4 Interaction with planned work

- Pools (T-155): `init` and doctor learn `allowed_pools` when that setting lands; D-20 shows
  pools per guest from `/cluster/resources` (already read per call by SR-41).
- Pinning (M8, T-181): `init` gains a pin step, doctor shows the pinned fingerprint; until
  then the CA bundle is the only trust path and `init` offers nothing else.
- Provisioning roles (M7, T-173): `TIER_PRIVILEGES` grows; doctor reads the same table, so
  D-19 follows automatically.

## 6. Residual risks (stated plainly)

1. Same-user malware or an agent with a shell can read any 0600 file and edit the config.
   No option here changes that; sandboxing the agent (`DEPLOYMENT_HARDENING.md`) does.
2. Python cannot zero a secret in memory (`bytes`/`str` are immutable); `bytearray` is wiped
   best-effort. `RLIMIT_CORE=0` and the absence of swap-locking remain the only mitigations.
3. A hidden prompt cannot protect against a terminal emulator or multiplexer that logs
   keystrokes, or a clipboard manager if the operator pastes.
4. The intent file and the fingerprint detect mistakes, not an attacker.
5. Third-party client config formats change; the generator will drift unless pinned by tests
   and reviewed on client releases.
6. `doctor` is a snapshot; the online result can be stale a minute later.
7. A fingerprint of 32 bits is harmless for a random 122-bit Proxmox secret; it would let an
   offline attacker confirm a guess of a low-entropy secret, which is why `token import`
   requires the standard secret shape by default.

## 7. Proposed new requirements (drafts)

Numbering continues after SR-42; each is MUST unless marked SHOULD.

**SR-43 Operator CLI is separate from the server (single purpose).** The subcommands
`doctor`, `init`, `token import` and `print-client-config` live in `proxmox_mcp.cli`; the
server start-up path never imports it, and no MCP tool, tool description or tool argument
invokes, mentions or reproduces them. `src/` gains no subprocess, `pty`, `ctypes` or network
listener, and no runtime dependency. Writing to stdout is allowed only in `cli/emit.py`
(named exception to SR-34), and not in the server path. Verify: `sys.modules` test after
`startup`; goldens unchanged; grep gates with the one named exception; `pyproject.toml`
dependency list unchanged.

**SR-44 No secret on argv, in the environment or in an error.** No command accepts a secret
as an argument; the CLI never reads `PROXMOX_MCP_TOKEN_SECRET` for intake (it pops it and
says so); argument-parsing errors never print an argument value; abbreviations are off
(this also covers the server parser, E-1). Secret intake is by (1) a hidden prompt on
`/dev/tty` that refuses to continue if echo cannot be disabled, or (2) stdin when it is not a
terminal, bounded to 16 KiB. `RLIMIT_CORE` is 0 in every subcommand. Verify: a table-driven
test passes every plausible option spelling (`--secret`, `--password`, `--token`,
`--secret=`, abbreviations) and asserts a value-free usage error and exit 2 with the canary
absent from stdout, stderr and the log; a pty test proves echo is off and that a failure to
clear `ECHO` aborts.

**SR-45 Secret files are written atomically, owner-only, and never loosened.** The writer
uses an `O_EXCL | O_NOFOLLOW` temp file at mode 0600 created through a directory descriptor,
fsyncs, and renames; it creates a new secret directory at exactly 0700 independent of umask;
it never changes the mode of a directory it did not create, never overwrites without
`--replace`, refuses `/`, the home directory itself and world-writable parents, removes its
temp file on every failure path, and writes nothing until all input has validated. Verify:
fault-injection (write fails, rename fails, SIGINT between steps) leaves either the old file
or the new one and no temp; mode is 0600 on the descriptor before the first byte is
written; umask 000 and umask 077 both give 0700 and 0600.

**SR-46 No command prints a secret or a derived value beyond 32 bits.** stdout, stderr,
`--json`, logs, exceptions and files other than the secret file contain neither the secret
nor any substring of it, nor a hash of it longer than 8 hex characters. The only
secret-derived output is `secret_fp`. Verify: a canary secret is run through every command,
every failure path and `--json` and searched for in all sinks (argv, environ of children is
not applicable, stdout, stderr, log records, temp directory, the written non-secret files).
This is the T-201 sweep and extends the existing leakage suite.

**SR-47 `doctor` reproduces the server's decisions and is read-only.** For each start-up
step 3 to 7 doctor calls the same functions as `server.startup`, returns the same exit code
and the same server-authored message, and a green result means the server starts (up to
races). It performs no write (disk or Proxmox); its only requests are `GET /version`,
`GET /access/permissions` and `GET /cluster/resources?type=vm` through the registry; it has
no flag that changes URL, tier, TLS settings or secret source; it prints no Proxmox free
text. Verify: a differential test runs every config in the existing config-loading test
corpus through both and compares exit codes; the fake-PVE records only the three GETs; a
mutation that makes doctor skip one server check fails the differential test.

**SR-48 `init` is conservative and cannot be tricked into widening or injecting.** Defaults
are the server defaults (tier `read`); tier above `read` requires at least one allowlist and
a typed confirmation read from `/dev/tty`; a VMID range wider than 1000 IDs or starting
below 100 needs an extra typed confirmation naming the width; non-interactive mode produces
`read` only; `init` never writes `tls_insecure_skip_verify`, `allow_overprivileged_token`,
`include_untrusted_text`, `confirm_destructive = "client"` or `proxy`; every answer passes
the `Settings` validators; the TOML is rendered by a fixed emitter and must round-trip
through `tomllib` to the intended mapping before writing. Verify: injection corpus
(newlines, quotes, `[table]` headers, unicode controls) in every answer; a no-TTY run
requesting `lifecycle` fails; mutation: drop the round-trip check, the corpus fails.

**SR-49 Client configuration output carries paths only.** `print-client-config` emits the
command, the server name and an absolute config path (or `PROXMOX_MCP_CONFIG` with the same
path); never a secret, a secret path's content, an `env` key beginning `PROXMOX_MCP_TOKEN`,
or an auto-approve key; it writes to stdout only and never edits a client file; the output is
produced by a serializer, not text templates. Verify: canary in environment, secret file and
config; output pinned per client; an `autoApprove` addition fails the pin.

**SR-50 The transfer is framed, bounded, all-or-nothing and uses no weakened ssh option.**
`pve-lab.sh export` refuses a terminal on stdout and writes the secret only with a shell
builtin to stdout; the bundle grammar is fixed, at most 16 KiB, with a SHA-256 trailer; the
importer accepts nothing it cannot validate, writes nothing on any error, and the commands
the scripts and docs print contain no secret and no `StrictHostKeyChecking=no`,
`UserKnownHostsFile=/dev/null` or `-t`. Verify: truncated, oversized, duplicate-key, bad
digest and bad-CA inputs each produce no files; the printed command strings are scanned for
the forbidden options and for the canary.

Amendments to existing requirements (text edits when accepted): SR-02 gains "directory 0700
is a recommendation checked by doctor"; SR-03 notes the CLI does not weaken it; SR-34 names
the `cli/emit.py` exception; SR-36 documentation switches to the stream flow; SR-38 is
unchanged (no dependency).

## 8. Proposed threat-model additions

T-CLI-1 to T-CLI-5 and T-XFER-1, T-XFER-2 as written in section 3.2, to go under section 5.4
or a new 5.11 "Operator tooling". T-CRED-2 gains the sentence "the CLI never takes the secret
from the environment".

## 9. Story list

Task IDs are placeholders (the PM allocates real ones). Points use the backlog scale. Risk
is Security's estimate of how much damage a defect in that story can do: **Low** (read-only,
no secret handling), **Med** (reads a secret or touches shared gates), **High** (writes
secrets or generates agency, or scripts that handle them).

| Story | Description | Pts | Risk | New SR | Depends |
|---|---|---|---|---|---|
| T-192 | **CLI skeleton and gates.** Subcommand dispatch, lazy `cli` import, `cli/emit.py` and the named stdout exception, `allow_abbrev=False` and value-free parser errors for the server and CLI (fixes E-1), `ExitCode.DOCTOR_WARN`, `RLIMIT_CORE` in the CLI, `sys.modules` isolation test. | 3 | Med (touches `main` and `grep_gates.sh`) | SR-43, SR-44 (parser part) | - |
| T-193 | **`doctor`, offline.** D-01 to D-15; extract a shared loader step list from `startup`; `secret_fingerprint` with the single-unwrap refactor of `auth.py`; intent-file reader; `--json`. | 5 | Med (reads the secret to hash it) | SR-46, SR-47 | T-192 |
| T-194 | **`doctor --online`.** D-16 to D-21 via the shared start-up step helper; tier-gap check; scope preview; 401 hint; differential parity test over the config corpus. | 5 | Low-Med (same client, GET only) | SR-47 | T-193 |
| T-195 | **`print-client-config`.** Claude Code, Claude Desktop, Kiro, OpenCode, generic JSON; per-client pins; canary tests. | 3 | Low | SR-49 | T-192 |
| T-196 | **Intake and writer library.** Hidden `/dev/tty` prompt, stdin reader, secret validation incl. standard-shape check, directory rules, atomic fd-relative writer, fault-injection tests. No command yet. | 5 | High | SR-44, SR-45 | T-192 |
| T-197 | **`token import`.** Prompt, stdin, `pveum-json`, `bundle`; `--replace`; intent file; prints fingerprint and the doctor command. | 5 | High | SR-44 to SR-46, SR-50 | T-196, T-193 |
| T-198 | **`init`.** Questions and defaults, TTY confirmation rule, width confirmation, fixed TOML emitter with round-trip check, non-interactive read-only mode. | 5 | High (generates agency) | SR-48 | T-196, T-193 |
| T-199 | **Lab script: `export`, `status` fingerprints, intent files, directory tighten, printed one-liner.** shellcheck clean; tests extended. | 5 | High (script handles secrets) | SR-50 | T-197 |
| T-200 | **Docs.** `PROXMOX_SETUP.md` section 10 and 11 move to the stream flow; `CONFIGURATION.md` doctor and CLI; `DEPLOYMENT_HARDENING.md` leak-path table and systemd credentials note. | 2 | Low | - | T-197 |
| T-201 | **QA: leak sweep and parity.** Canary through every command and failure path and every sink; the table-driven secret-argument test; pty echo test; injection corpus; doctor differential test. | 5 | - | SR-44 to SR-50 | T-197, T-198 |
| T-202 | **Security review** of T-192 to T-199 (code, mutation proofs, the gate change, golden unchanged confirmation). | 3 | - | all | per story |
| Later | systemd-credentials deployment note with a worked unit (1); server start-up warning from the intent file's `expires` (2, changes server output, needs its own review); doctor pin awareness after T-181 (2). | 5 | Low | - | after M8 |
| **Not planned** | Keychain integration; fd passing; command-fetched secrets. Reasons in 4.4. | - | - | - | - |

Total planned: 46 points (3+5+5+3+5+5+5+5+2+5+3).

### 9.1 What fits which sprint

Sprint 1 (M6, D-23) is already committed at 44 points with a goal about pools, suspend and
resume, task stop and read tools. Security's advice:

- **Do not add any secret-writing story to Sprint 1** (T-196 to T-199). They need their own
  review time and compete for the same Security attention as T-155 (pools, SR-41) and T-156
  (stop task, SR-42), which are the riskier M6 stories.
- **If the PO wants something from this in M6, take only T-192 and T-193 (8 points)**, and
  only by swapping out equal points. Doctor offline already catches, without any lab change,
  the wider-than-needed allowlist, a token name that disagrees with the tier, a loose
  directory, a leaf CA, and an unknown or soon-to-expire token; with the intent file (from
  T-197/T-199) it also catches the wrong token ID and the widened range exactly as they
  occurred. T-192 also fixes E-1, a real if small leak in the existing server, and could go
  alone (3 points) as a security fix.
- **Sprint 2 (M7):** T-194, T-195, T-196, T-197. These are 18 points and do not touch the
  provisioning work (T-168 to T-173), so they can run beside it, but Security review
  capacity in M7 is already heavy (clone, vzdump and restore cross v1 non-goals); I suggest
  stopping at T-195 plus T-196 in M7 and putting T-197 to T-199 into a dedicated small
  hardening sprint between M7 and M8, with T-198 (init) last because it generates agency.
- **Sprint 3 (M8):** T-200, T-201, T-202 closing, then the "Later" items after pinning.

Order that preserves safety: doctor before importer (the importer's post-write check is
doctor), library before commands, `token import` before `init` and before the lab script (the
lab script's output is useless until the importer exists).

## 10. Test and review plan (what Security will demand per story)

- The mutation-proof style used in T-152/T-153: each requirement has a named mutant that
  makes a test fail, re-run by Security from its own worktree.
- A **canary secret** goes through every code path and every sink (SR-46), including
  failure paths, `--json` and bracketed-paste input.
- A **differential test** (SR-47): the config corpus and the secret-file mode corpus already
  used by the server tests are fed to `startup` and to `doctor`; exit codes must be equal.
- A **no-TTY test** for T-198: `init` run with no controlling terminal and with a
  `lifecycle` request must not produce a file.
- **Script tests** (T-199) run the real script against the existing stub `pveum` and
  friends, and scan every logged call and printed line for the canary.
- No golden changes: the five MCP goldens, `registry.golden.json` and `KNOWN_TOOL_NAMES`
  stay identical across all these stories; a failing golden is a design violation.

## 11. Open questions and things I could not verify

- **[V-1]** The JSON that `pveum user token add ... --output-format json` prints on PVE 8
  and 9 (`full-tokenid`, `info.expire`, `info.privsep`, `value`). The lab script parses
  `value` today; the other fields need a lab check.
- **[V-2]** Whether a privilege-separated token can read its own entry through
  `GET /access/users/{userid}/token/{tokenid}`. This design does not depend on it, because it
  would add a second `/access` endpoint to the registry.
- **[V-3]** Current config shapes of Kiro and OpenCode (and Claude Code's `claude mcp add`
  syntax). Confirm at implementation time from each client's documentation; pin with tests.
- **[V-4]** `ssh -T` behaviour with `BatchMode=yes` on the lab host and whether the PVE
  host's sshd restricts root login; the doc will use a named key and the `restrict` form.
- **[V-5]** `termios` behaviour on macOS and in Windows Subsystem for Linux; Linux is the
  supported platform (`pyproject.toml` classifier), so macOS and Windows support for these
  commands is out of scope unless the PO asks.
- Product questions for the PO: does the lab need the `init` flow at all if the bundle
  covers it; and is a second token per tier acceptable for rotation (it is; `--replace`
  and a new token name already allow no-gap rotation, SR-36 option B).

## 12. Findings in the existing code

| ID | Severity | Finding | Fix |
|---|---|---|---|
| E-1 | Low | The server's argument parser echoes unrecognised arguments and accepts abbreviations (reproduced above). A secret typed as an option is written to the client's server log. | T-192: `allow_abbrev=False`, value-free `error()`; applies to the server and the CLI. |
| E-2 | Info | `getpass` falls back to an echoing read; do not use it for intake. | T-196: own `termios` prompt that refuses when echo cannot be cleared. |
| E-3 | Info | The server does not check the secret directory mode, while the lab script does and hard-stops. The two disagree, which is how a 0775 directory became a blocker for a setup that was safe in practice (a 0600 file in a group-writable directory cannot be read or replaced by the group). | `doctor` D-03 reports it as a WARN with the exact fix; the lab script tightens a directory it owns. The server rule is unchanged. |
| E-4 | Info | `PROXMOX_SETUP.md` section 10 shows the secret on the terminal during creation (`pveum user token add` prints it). | T-200: the stream flow in section 4.5. |
