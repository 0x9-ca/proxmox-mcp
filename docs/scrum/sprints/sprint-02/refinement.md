# Refinement, Sprint 2 (M6.1)

Date: 2026-12-13. Written by the SM from the T-191 design, SR-43 to SR-50, D-24 and D-29.
**No developer, QA or Security agent took part in this write-up.** Owners are roles, and
nothing here records their agreement. "(SM)" marks the SM's inference or proposal; the rest
is read from the inputs. Tier is "n/a" for every story: CLI subcommands only, no MCP tool,
the five goldens do not change.

## Stories

| Story | Pts | Role | Depends | SR refs | Acceptance criteria (summary; the design and SRs bind) |
|-------|-----|------|---------|---------|--------------------------------------------------------|
| T-192 CLI skeleton and gates | 3 | dev | - | SR-43, SR-44 (parser) | Subcommands dispatch with a lazy `cli` import; server path unchanged and never imports `cli`; `cli/emit.py` is the one stdout exception in the grep gate; no abbreviations, argument errors never print a value (fixes E-1, server too); `DOCTOR_WARN = 9`; `RLIMIT_CORE=0` in the CLI |
| T-193 `doctor` offline | 5 | dev | T-192 | SR-46, SR-47 | Checks D-01 to D-15; same functions, exit codes and messages as `startup`; 8-hex `secret_fp` with still one unwrap in `auth.py`; intent-file reader; `--json`; writes nothing |
| T-194 `doctor --online` | 5 | dev | T-193 | SR-47 | D-16 to D-21; only the three GETs; tier-gap and scope preview; 401 hint; differential parity test over the config corpus |
| T-195 `print-client-config` | 3 | dev | T-192; T-193 file checks (SM) | SR-49 | Five client shapes, serialised not templated, pinned per client; absolute path only; no secret, token `env` key or auto-approve key; stdout only |
| T-196 Intake and writer library | 5 | dev | T-192 | SR-44, SR-45 | `/dev/tty` prompt that refuses if echo stays on; bounded stdin; secret shape check; atomic fd-relative 0600 write in a 0700 directory; fault injection leaves old or new file, no temp |
| T-197 `token import` | 5 | dev | T-196, T-193 | SR-44, SR-45, SR-46, SR-50 | Prompt, stdin, `pveum-json`, `bundle`; `--replace`; intent file; all-or-nothing; prints fingerprint and the `doctor` command |
| T-198 `init` | 5 | dev | T-196, T-193 | SR-48 | Narrowest defaults; above `read` needs an allowlist and a typed `/dev/tty` confirmation; wide ranges need a second one; non-interactive is `read` only; fixed TOML emitter with `tomllib` round trip |
| T-199 Lab script | 5 | dev | T-197 | SR-50 | `export` refuses a terminal, framed bundle with SHA-256; `status` fingerprints; intent files; tighten own secrets directory; print the one-liner without weakened ssh options; shellcheck clean |
| T-200 Docs | 2 | docs | T-197; T-198, T-199 for their sections (SM) | SR-36 amendment | Setup guide sections 10 and 11 use the stream flow; CLI and `doctor` in CONFIGURATION; leak-path table and systemd credentials note in DEPLOYMENT_HARDENING; verified against code (RA-02) |
| T-201 QA leak sweep and parity | 5 | qa | T-197, T-198 | SR-44 to SR-50 | Canary through every command, failure path and sink; secret-argument table; pty echo test; injection corpus; `doctor` differential test |
| T-202 Security review | 3 | sec | each story | all | Per-story review with mutants re-run from Security's own worktree; grep-gate change approved; goldens confirmed unchanged |

Points: 46 (dev 36, qa 5, docs 2, sec 3).

## Definition of Ready check

AC = testable criteria; SR = refs or "none"; Test = what QA must prove, with mutation
targets; every story has a tier (n/a) and an estimate.

| Story | AC | SR | Test notes and mutants | Ready? |
|-------|----|----|------------------------|--------|
| T-192 | yes | yes | verify lines of SR-43/44; no mutants named | Ready; dev names mutants in the commit body (SM) |
| T-193 | yes | yes | design 4.1 | Ready after gaps G-1, G-2 |
| T-194 | yes | yes | design 4.1, SR-47 | Ready after G-2 |
| T-195 | yes | yes | design 4.3 | Not fully: V-3 before build (RA-07) |
| T-196 | yes | yes | design 4.2 | Ready after G-3, G-4 |
| T-197 | yes | yes | design 4.2, SR-50 | Not fully: V-1 before `pveum-json`; G-3, G-5 |
| T-198 | yes | yes | design 4.2, SR-48 | Ready after G-3 |
| T-199 | yes | yes | design 4.5 | Not fully: V-1, V-4, V-6 |
| T-200 | thin | amendment only | none named | Needs AC above confirmed by PO |
| T-201 | yes | yes | is the test story | Ready after G-6 |
| T-202 | thin | yes | design 10 | Ready (standard review) |

## Gaps found (all SM reading; owner to decide)

| ID | Gap | Proposal | Decides |
|----|-----|----------|---------|
| G-1 | The design calls pools "T-155, when it lands". Pools landed on `main` as T-154, with the `Pool.Audit` start-up refusal (T-206). `doctor`, `init`, intent file and parity corpus must cover `allowed_pools` now | Add to T-193, T-194, T-198 AC | PO, Security |
| G-2 | The shared `startup` step helper is given to T-193 in the story table and to T-194 in section 4.1 | T-193 extracts it | PO |
| G-3 | `token import --base-url` writes a TOML, but the fixed emitter is listed under T-198, which T-197 does not depend on and which is second in the descope order | Move emitter and round-trip check into T-196 | PO |
| G-4 | The intent file has a reader story (T-193) and three writers (T-197, T-198, T-199) but no writer owner | Writer in T-196 | PO |
| G-5 | T-197 parses the bundle; only T-199 produces it, and T-199 is first to be descoped | PO says whether the bundle path leaves T-197 with T-199 | PO |
| G-6 | T-201 repeats tests that T-192, T-194 and T-196 also own (argument table, differential, pty) | Developer writes, QA extends and audits; one owner each (RA-10) | QA Lead |
| G-7 | SR section M still says "stories not yet scheduled" and `TRACEABILITY.md` omits SR-43 to SR-50, though D-29 schedules them | Security updates both with the T-192 review | Security |
| G-8 | `status` fingerprints are computed in bash, `secret_fp` in Python | T-199 test compares both on one input | Security |

Carried small items (D-29, unpointed): **T164-1** (committed test that pool names stay out of
debug log and audit) and the **rest of T162-6** (live tests restore descriptions). Proposed
owner for both: QA (SM; RA-10). T162-6 lands before the next live run (RA-11).
