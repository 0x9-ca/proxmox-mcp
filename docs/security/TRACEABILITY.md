# SR traceability: SR-01 to SR-51 (T-130; M6 added at T-164, M6.1 at T-192 to T-199)

Owner: Security Engineer. Base: branch `m5` @ `81085f9` (32 tools, M1 to M4 gates passed; T-131, T-132, T-133 and T-136 partly landed). `src/` is identical to `6c1031e`, where the `src/` mutation runs were made; the `scripts/` runs were made on `81085f9`.
Check the references with `python scripts/check_traceability.py` (every file exists, every
named symbol is defined, every non-deferred SR names a test). The script proves that the names
exist, not that the tests pass or are strong. The mutation lines below are the evidence for that.

Each SR record has:

- **Status:** `covered`, `partial` (some part has no automated proof), `deferred`, `docs-only`
  or `ci-only` (proved by a CI step, not by `tests/`).
- **Code:** where it is implemented. **Tests:** the tests that prove it. A reference is
  `path::symbol`; `Class.method` names a method.
- **Mutation:** what I changed in `src/` (one edit at a time, tests named in the record run
  with `pytest --no-cov`, tree restored) and the first test that failed (killed), or `SURVIVED`.
  An `equivalent` survivor is a change that cannot alter behaviour, with the reason.
- **Proof:** `strong` (the SR's control is removed and a named test fails), `adequate` or `weak`.

**M6 (T-164, 2026-12-13, `m6` @ `3113b9f`).** SR-41 and SR-42 are added, and the records of the
requirements that M6 amended carry lines marked `(M6)`. Gate record: `reviews/T-164.md`.

**M6.1 (T-192).** SR-43 and SR-44 are added as `partial`: the command-line skeleton and the parser
rules exist, the commands do not. The mutation lines of these records were re-run by Security
(`reviews/T-192.md`).

**M6.1 (T-193).** `doctor`, offline, exists: SR-46 and SR-47 are added as `partial`. The mutation
lines marked `(T-193)` are the developer's; Security re-ran a sample (`reviews/T-193.md`).

**M6.1 (T-196).** SR-45 and SR-48 are added as `partial`, and the SR-44 record gains the secret
intake: library code under `proxmox_mcp.cli` that no command calls yet. The mutation lines marked
`(T-196)` are the developer's; Security re-ran a sample (`reviews/T-196.md`). Not implemented yet,
so no record and not counted: SR-49 (T-195), SR-50 (T-199).

**M6.1 (T-195).** `print-client-config` exists and SR-49 is `covered`. Its mutation lines are the
developer's; Security re-ran a sample (`reviews/T-195.md`).

**M6.1 (T-197).** `token import` exists (prompt, stdin and `pveum` JSON; the bundle is T-199). The
lines marked `(T-197)` in SR-20 and SR-43 to SR-46 are the developer's. T196-1 to T196-4 and T193-3
are addressed. The grep gate G-1 gained a rule for `auth._unwrap`. Security re-ran a sample of the
`(T-197)` mutations (`reviews/T-197.md`). T197-1 to T197-3 are closed (re-check, section 6);
T197-4 and T197-5 (Info) are open for T-198, T197-6 is accepted.

**M6.1 (T-194).** `doctor --online` exists and SR-47 is `covered`. The mutation lines marked
`(T-194)` are the developer's; Security re-ran a sample (`reviews/T-194.md`).

**M6.1 (T-198).** `init` exists, so SR-43, SR-44, SR-45 and SR-48 are `covered`; T197-4, T197-5
and T195-1 are closed. The lines marked `(T-198)` in SR-44 to SR-46, SR-48 and SR-49 are the
developer's; Security re-ran a sample (`reviews/T-198.md`).

**M6.1 (T-199).** `pve-lab.sh export` and `token import --from bundle` exist, so SR-50 is added.
The lines marked `(T-199)` in SR-44 to SR-46, SR-48 and SR-50 are the developer's; Security
re-ran a sample (`reviews/T-199.md`; T199-1 to T199-3 closed at T-223). No real Proxmox node or `ssh`
connection was used.

**M6.1 gate (T-202, 2026-12-14, `m6.1` @ `aaafe24`).** PASS. T201-1 is fixed (T-227), so SR-46 is
`covered`. The script now requires SR-01 to SR-50 (T192-8). The live record is `TEST_REPORT.md`
(T-221). Gate record: `reviews/T-202.md`.

## 1. Summary

51 SRs are mapped (SR-01 to SR-51): 44 `covered`, 2 `partial` (SR-03, SR-35),
1 `docs-only`
(SR-36), 3 `ci-only`
(SR-38, SR-39, SR-40) and 1 `deferred` (SR-28, the one documented deferral, D-01.2).

Mutation spot-check: about 105 single edits (`src/`, two of `scripts/` and one of `docs/DEPENDENCIES.md`),
each run against the tests named in the record. 89 were killed by a named test. 15 runs survived, from 14
distinct edits: 6 are equivalent or redundant (explained in the records) and 8 show a gap (T130-1 to
T130-6; T130-3 has two edits). Four runs were invalid (an edit that hit a docstring, or text that did not
match) and were repeated correctly.
No finding is above Low. Nothing found blocks T-139.

SRs whose proof is weak or has a hole, in order: SR-03 (`RLIMIT_CORE=0` is not tested), SR-23 (32 `Cf`
characters depend on an untested rule), SR-08 (3xx guard), SR-28 (no test that a pin option is refused),
SR-29 and SR-30 (default values not pinned), SR-35 (guide and code tables are not compared),
SR-39 (the 90 % floor is not pinned), SR-38 (upper bounds not checked).

What this audit does not prove: that Proxmox behaves as assumed (T-135 on PVE 8 and 9, list in
`reviews/T-113.md`), SR-36 beyond a reading of the guide, and SR-40 beyond `ci.yml`.

| SR | Title | Status | Proof | Open |
|----|-------|--------|-------|------|
| SR-01 | Secure defaults | covered | strong |  |
| SR-02 | Secret and config file permissions | covered | strong |  |
| SR-03 | Secret in environment and process hygiene | partial | weak (RLIMIT_CORE) | T130-1 |
| SR-04 | Fixed, validated base URL | covered | strong |  |
| SR-05 | Static endpoint registry and single URL builder | covered | strong |  |
| SR-06 | Validate every path value regardless of origin | covered | strong |  |
| SR-07 | Identifier validators | covered | strong |  |
| SR-08 | No redirects | covered | adequate | T130-2 |
| SR-09 | Strict tool input schemas; no LLM-controlled dangerous flags | covered | strong |  |
| SR-10 | Tier gating at registration | covered | strong |  |
| SR-11 | Tier re-check at call time | covered | strong |  |
| SR-12 | Target allowlists enforced on every call | covered | strong |  |
| SR-13 | Allowlists filter read output | covered | strong |  |
| SR-14 | Tier and allowlist are startup-only | covered | strong |  |
| SR-15 | Accurate MCP tool annotations | covered | strong |  |
| SR-16 | Human confirmation for destructive actions (elicitation) | covered | strong | client residual in THREAT_MODEL T-CD-4 |
| SR-17 | Rate limit and budget on mutating calls | covered | strong |  |
| SR-18 | Single-target mutations | covered | strong |  |
| SR-19 | No passthrough, exec, console, or file access | covered | strong |  |
| SR-20 | Secret handling type | covered | strong |  |
| SR-21 | Logging hygiene | covered | strong |  |
| SR-22 | Sanitized errors to the client | covered | strong |  |
| SR-23 | String sanitization of returned data | covered | adequate | T130-4 |
| SR-24 | Free-text fields are opt-in | covered | strong |  |
| SR-25 | Structured, labelled output | covered | strong |  |
| SR-26 | Hardened HTTP client | covered | strong | live check T-135 |
| SR-27 | Disabling verification is explicit and loud | covered | strong |  |
| SR-28 | Certificate pinning before credentials are sent | deferred | adequate (guard test only) | T130-5; D-01.2 |
| SR-29 | Response size caps | covered | adequate | T130-6 |
| SR-30 | Timeouts and bounded task waiting | covered | adequate | T130-6 |
| SR-31 | Audit log for mutating calls | covered | strong |  |
| SR-32 | Static, reviewed tool descriptions | covered | strong |  |
| SR-33 | Fixed tool set; no sampling | covered | strong |  |
| SR-34 | stdout reserved for protocol | covered | strong |  |
| SR-35 | Minimum privileges per tier (path-split roles) | partial | adequate | T130-7; live check T-135 |
| SR-36 | Privilege-separated, dedicated, expiring tokens | docs-only | not automated | live check T-135 |
| SR-37 | Startup privilege check (fail-closed) | covered | strong | live check T-135 |
| SR-38 | Dependency control | ci-only | adequate | T130-8 |
| SR-39 | Security gates in CI | ci-only | adequate | T130-3 |
| SR-40 | CI and release hardening (SHOULD) | ci-only | adequate | repository settings, zizmor run (T-133, T-136) |
| SR-41 | Pool-scoped allowlist (`allowed_pools`) | covered | strong |  |
| SR-42 | Stop-task scope (`pve_stop_task`) | covered | strong |  |
| SR-43 | Operator CLI is separate from the server | covered | strong |  |
| SR-44 | No secret on argv, in the environment or in an error | covered | strong |  |
| SR-45 | Secret files written atomically, owner-only, never loosened | covered | strong |  |
| SR-46 | No command prints a secret or more than 32 derived bits | covered | strong | residual in T-CLI-2 |
| SR-47 | `doctor` reproduces the server's decisions and is read-only | covered | strong |  |
| SR-48 | `init` is conservative and cannot be tricked into widening or injecting | covered | strong |  |
| SR-49 | Client configuration output carries paths only | covered | strong |  |
| SR-50 | The transfer is framed, bounded, all-or-nothing and uses no weakened ssh option | covered | strong | not run on a real node |
| SR-51 | Backup listing (`pve_list_backups`, optional) | covered | strong | live check: T-165 condition 7 when it has run |

`T130-n` in the Open column is historical: all were closed at T-139 (below).

## 2. Findings

Severity is the effect on the SR if the code regressed unnoticed. Owner is the task that should close it.
IDs are `T130-n`. No P0 or P1 finding is open.

| ID | Sev. | SR | Finding | Fix | Owner |
|----|------|----|---------|-----|-------|
| T130-1 | Low | SR-03 | Nothing tests `RLIMIT_CORE = 0`. Replacing `disable_core_dumps` by a no-op passes all 3,907 unit and integration tests. T-028 promised the check; `test_main_core_dump_failure_is_internal_error` only tests the failure path. SR-03 makes it a SHOULD. | Test that `disable_core_dumps()` leaves `getrlimit(RLIMIT_CORE) == (0, 0)` (restore the old limit in the test), and that `main` calls it. | qa (T-131) |
| T130-2 | Low | SR-08 | The 3xx guard in `ProxmoxClient._handle_response` is not proved. Only the content-type check refuses a redirect today. A 3xx with `Content-Type: application/json` and `{"data": ...}` would pass if that check changed. The `Redirect` fake has no body. | A `Redirect` variant with a JSON body, for 301, 302, 307 and 308: error, one request. | qa (T-131) |
| T130-3 | Low | SR-39 | The 90 % floor of the coverage gate is not pinned. `MIN_LINE` and `MIN_BRANCH` can be lowered to 50 and 0 and `tests/scripts/test_coverage_gate.py` still passes, because the tests hand their own thresholds to `check`. (My first pass also found `tools/_config.py` ungated and no test of the gate; T-131 fixed both: every module is gated and there are tests.) `fail_under` in `pyproject.toml` is still 0, which is harmless while the script enforces the floor. | Assert `MIN_LINE >= 90` and `MIN_BRANCH >= 90`, and that `main` fails when a module is below them. | qa (T-131 follow-up) |
| T130-4 | Low | SR-23 | 32 Unicode `Cf` code points (U+0600 to U+0605, U+06DD, U+070F, U+0890, U+0891, U+08E2, U+FFF9 to U+FFFB, U+110BD, U+110CD, U+13430 and others) are removed only by the category rule. Removing `Cf` from `_REMOVED_CATEGORIES` passes all 796 output tests and the T-132 fuzz tests. They are mostly visible formatting marks, so the injection risk is small, but SR-23 lists `Cf` as a whole. | Parametrize over every code point of category `Cf` (and `Cc`, `Cs`, `Co`, `Cn` samples) and assert it is stripped. | qa (T-132) |
| T130-5 | Low | SR-28 | v1 must not offer a pin option. The one test inspects the `build_ssl_context` signature. Adding a `tls_fingerprint_sha256` field to `Settings` passes the config and TLS tests. | Assert that no `Settings` field name or `Settings` key matches `pin|fingerprint|thumbprint` and that such a key in a config file is an unknown-key error. | qa (T-131) |
| T130-6 | Low | SR-29, SR-30 | Default values are not pinned: `max_list_items` 500 (SR-29), `max_response_bytes` 4 MiB, timeouts 5/30/10/5 s (SR-30). `test_minimal_file_gives_secure_defaults` checks only the bounds on purpose (anti-brittleness, D-15). Changing the read timeout default to 300 s, or the list cap to 5,000, passes 4,552 tests. | One test per SR that asserts the documented defaults (they are in `docs/CONFIGURATION.md`), named as a documentation check so it is not brittle. | qa (T-131) |
| T130-7 | Low | SR-35, SR-36 | The role table in `docs/PROXMOX_SETUP.md` section 6 and the lab script are not compared to `privcheck.TIER_PRIVILEGES`. I compared them by hand on this branch and they match. | A test that parses the guide's tier table and the lab script's `role_privs` and compares them with `TIER_PRIVILEGES`. T-135 gives the live proof. | qa (T-135) |
| T130-8 | Info | SR-38 | Nothing checks that runtime dependency ranges have an upper bound. The dev group has lower bounds only by manager ruling (`docs/DEPENDENCIES.md`), which is accepted. T-133 also plans a tighter bound than `mcp<3`. | Extend `check_deps_documented.py` to fail on a runtime range without `<`. | sec (T-133) |

**Closure (T-139, 2026-12-11).** T130-1 to T130-8 are closed by T-131 and T-142 (`0bc5e39`). I re-ran
the mutations on `m5`: `setrlimit` removed, `MIN_LINE` 90 to 50, `Cf` dropped from the removed
categories, the 3xx guard off, `<3` dropped from `mcp`, `max_list_items` 500 to 5000: each now fails a
named test. No finding from this audit is open.

Not new, already tracked: a `zizmor` or `actionlint` run and the repository settings for the release environment (T-133, T-136); real-Proxmox checks (T-135);
README still says M4 is in progress (T-113 writer item); `SECURITY.md` and `docs/TOOLS.md` already carry
the SR-16 client residual, which `THREAT_MODEL.md` now has as T-CD-4 (T-113 follow-up, closed here).

Survivors judged equivalent or redundant (no finding): SR-02 `S_ISLNK` branch (the `S_ISREG` check also refuses a
symlink), SR-05 `quote(safe="/")` (the validator refuses `/` first), SR-07 `re.ASCII`, `bool` check and
`_max_len = 63` (each is implied by the regex or the range), SR-29 `LogLimit` 200 (the registry also bounds
`limit` to 200).

## 3. SR records

### SR-01 Secure defaults

- Status: covered
- Code: `src/proxmox_mcp/config.py::Settings`, `src/proxmox_mcp/config.py::Tier`, `src/proxmox_mcp/config.py::load_settings`
- Tests: `tests/unit/test_config.py::test_minimal_file_gives_secure_defaults`, `tests/unit/test_config.py::test_minimal_env_only_config`, `tests/unit/test_config.py::test_unknown_file_keys_are_fatal`, `tests/unit/test_config.py::test_unknown_env_vars_are_fatal`, `tests/unit/test_config.py::test_unknown_tiers_fail`, `tests/unit/test_server_dev.py::test_main_config_failure_exit_code`
- Mutation: Default tier `read` to `lifecycle`, `confirm_destructive` default to `client`, `include_untrusted_text` default to true, `extra="forbid"` to `"ignore"`: all killed (`test_minimal_file_gives_secure_defaults`, `test_unknown_file_keys_are_fatal`).
- Proof: strong. Defaults and the unknown-key refusal are pinned.

### SR-02 Secret and config file permissions

- Status: covered
- Code: `src/proxmox_mcp/auth.py::read_secret_file`, `src/proxmox_mcp/auth.py::_ALLOWED_SECRET_FILE_MODES`, `src/proxmox_mcp/config.py::_read_config_file`
- Tests: `tests/unit/test_auth.py::test_allowed_modes`, `tests/unit/test_auth.py::test_other_modes_rejected`, `tests/unit/test_auth.py::test_symlink_to_good_file_rejected`, `tests/unit/test_auth.py::test_fifo_rejected_without_blocking`, `tests/unit/test_auth.py::test_other_owner_rejected_via_fstat`, `tests/unit/test_auth.py::test_swap_to_symlink_between_lstat_and_open`, `tests/unit/test_auth.py::test_one_trailing_newline_stripped`, `tests/unit/test_auth_dev.py::test_secret_file_errors_never_contain_content`, `tests/unit/test_config.py::test_group_or_world_writable_config_rejected`, `tests/unit/test_config.py::test_symlinked_config_rejected`, `tests/unit/test_config.py::test_config_swapped_between_check_and_open`
- Mutation: Mode `0o640` allowed: killed (`test_other_modes_rejected[416]`). Owner check off: killed (`test_other_owner_rejected_via_fstat`). Config group/world-writable check off: killed (`test_group_or_world_writable_config_rejected[400]`). The `S_ISLNK` branch off: SURVIVED, equivalent (the `S_ISREG` check on the same `lstat` result refuses a symlink too).
- Proof: strong. The config file may also be owned by root (`config.py` allows euid or 0); SR-02 asks only for the write-bit rule on the config file, so this is accepted.

### SR-03 Secret in environment and process hygiene

- Status: partial
- Code: `src/proxmox_mcp/auth.py::load_api_token`, `src/proxmox_mcp/server.py::disable_core_dumps`, `src/proxmox_mcp/server.py::main`, `scripts/grep_gates.sh::SR-03`, `docs/CONFIGURATION.md::The token secret`
- Tests: `tests/unit/test_auth.py::test_env_round_trip_and_scrub`, `tests/unit/test_auth.py::test_real_os_environ_is_scrubbed`, `tests/unit/test_auth.py::test_env_var_removed_even_when_loading_fails`, `tests/unit/test_server_dev.py::test_main_removes_secret_from_environ_when_config_fails`, `tests/unit/test_server_dev.py::test_startup_removes_secret_even_when_config_fails`, `tests/unit/test_server_qa.py::test_main_core_dump_failure_is_internal_error`, `tests/integration/test_stdio_smoke.py::test_env_secret_never_on_child_stdio`, `tests/unit/test_grep_gates_dev.py::test_repository_passes`, `tests/unit/test_grep_gates_dev.py::test_planted_violation_fails`
- Mutation: `environ.pop` to `.get`: killed (`test_env_round_trip_and_scrub`). `import subprocess` planted in `src/`: killed (`test_repository_passes`, the grep gate). `setrlimit(RLIMIT_CORE, (0, 0))` replaced by a no-op: **SURVIVED**, also against all of `tests/unit` and `tests/integration` (3,907 tests). See T130-1.
- Proof: strong for the scrub and the no-subprocess rule; weak for `RLIMIT_CORE` (T130-1). SR-03 makes `RLIMIT_CORE` a SHOULD, so the status is `partial`, not a failure. `docs/CONFIGURATION.md` calls the file the recommended source and the env var weaker.

### SR-04 Fixed, validated base URL

- Status: covered
- Code: `src/proxmox_mcp/config.py::_check_base_url`, `src/proxmox_mcp/config.py::_split_origin`, `src/proxmox_mcp/client.py::ProxmoxClient`, `tests/conftest.py::_egress_net`
- Tests: `tests/unit/test_config.py::test_url_tricks_rejected`, `tests/unit/test_config.py::test_url_tricks_rejected_from_file`, `tests/unit/test_config.py::test_url_accepted_and_normalized`, `tests/unit/test_config.py::test_any_accepted_url_has_a_safe_shape`, `tests/unit/test_config.py::test_hostile_control_strings_never_form_a_url`, `tests/harness/test_safety_nets.py::test_egress_net_catches_other_host`, `tests/harness/test_safety_nets.py::test_egress_net_catches_other_port_and_scheme`, `tests/unit/test_client_dev.py::test_exact_raw_path_with_percent_encoding`
- Mutation: Path check off: killed (`test_url_tricks_rejected[.../api2/json/../../admin]`). `http` accepted: killed (`test_url_tricks_rejected[http://...]`).
- Proof: strong for config validation; adequate for the request level. The suite-wide `_egress_net` fixture fails any test whose fake server saw another host, port or scheme; its own tests prove it works, but I did not mutate a client URL builder, because the client only takes registry paths (SR-05).

### SR-05 Static endpoint registry and single URL builder

- Status: covered
- Code: `src/proxmox_mcp/endpoints.py::Endpoint`, `src/proxmox_mcp/endpoints.py::EndpointId`, `src/proxmox_mcp/endpoints.py::PreparedRequest`, `src/proxmox_mcp/validation.py::build_path`, `src/proxmox_mcp/validation.py::SafePath`, `src/proxmox_mcp/client.py::ProxmoxClient._recheck`, `scripts/grep_gates.sh::f-string URL path`
- Tests: `tests/unit/test_validation.py::test_build_path_encodes_reserved_chars_in_upid`, `tests/unit/test_validation.py::test_accepted_paths_survive_httpx2_unchanged`, `tests/unit/test_validation_dev.py::test_build_path_encodes_upid`, `tests/unit/test_client_dev.py::test_exact_raw_path_with_percent_encoding`, `tests/unit/test_client_dev.py::test_only_endpoint_ids_accepted`, `tests/unit/test_client_dev.py::test_forged_prepared_request_refused`, `tests/unit/test_endpoints_dev.py::test_registry_covers_every_endpoint_id`, `tests/security/test_registry_golden.py::test_registry_matches_golden_file`, `tests/unit/test_grep_gates_dev.py::test_repository_passes`
- Mutation: `is_registered` re-check off: killed (`test_forged_prepared_request_refused[unregistered endpoint]`). `type(req) is PreparedRequest` re-check off: killed (`[subclass]`). `quote(..., safe="")` to `safe=":"`: killed (`test_build_path_encodes_reserved_chars_in_upid`). `safe="/"`: SURVIVED, equivalent (a segment containing `/` is refused by the validator before it is encoded, so encoding is a second line only).
- Proof: strong. The golden registry file (owned by Security) is the main control for new endpoints.

### SR-06 Validate every path value regardless of origin

- Status: covered
- Code: `src/proxmox_mcp/validation.py::revalidate_upstream`, `src/proxmox_mcp/server.py::ServerClient.locate_guest`, `src/proxmox_mcp/task_tracker.py::TaskRef.from_upstream`, `src/proxmox_mcp/policy.py::Policy.check_targets`
- Tests: `tests/unit/test_server_qa.py::test_locate_guest_match_is_revalidated`, `tests/unit/test_server_qa.py::test_locate_guest_non_list_or_bad_items_fail_closed`, `tests/unit/test_validation.py::test_revalidate_upstream_node`, `tests/unit/test_validation_dev.py::test_v4_upstream_fullwidth_rejected_raw`, `tests/unit/test_task_tracker.py::test_rejected_upid_is_neither_polled_nor_echoed`, `tests/tools/test_qemu_read.py::test_cluster_list_hostile_node_rejected_no_followup`, `tests/tools/test_qemu_read.py::test_fullwidth_node_from_upstream_rejected`, `tests/tools/test_tasks.py::test_list_tasks_invalid_upstream_upids_fail_whole_call_no_partial`, `tests/security/test_untrusted_output.py::test_invalid_upstream_identifier_fails_closed_without_follow_up`, `tests/security/test_abuse_cases.py::test_a_returned_task_id_cannot_redirect_the_wait_to_another_node`
- Mutation: `revalidate_upstream` returns the value unchecked: killed (`test_revalidate_upstream_node[...]`). Derived-VMID refusal under a VMID allowlist off: killed (`test_vmid_from_checked_by_policy`).
- Proof: strong. The SR's own scenario (a hostile node in `/cluster/resources`) is `test_locate_guest_match_is_revalidated`, with the more general tool-level tests listed above.

### SR-07 Identifier validators

- Status: covered
- Code: `src/proxmox_mcp/validation.py::NodeName`, `src/proxmox_mcp/validation.py::VMID`, `src/proxmox_mcp/validation.py::StorageId`, `src/proxmox_mcp/validation.py::SnapshotName`, `src/proxmox_mcp/validation.py::PoolId`, `src/proxmox_mcp/validation.py::UPID`, `src/proxmox_mcp/validation.py::sanitize_description`
- Tests: `tests/unit/test_validation.py::test_corpus_invalid_rejected`, `tests/unit/test_validation.py::test_corpus_valid_accepted`, `tests/unit/test_validation.py::test_upid_corpus_invalid`, `tests/unit/test_validation.py::test_upid_node_mismatch_rejected_in_build_path`, `tests/unit/test_validation.py::test_validator_matches_sr07_reference`, `tests/unit/test_validation.py::test_vmid_property`, `tests/unit/test_validation.py::test_description_strips_controls`, `tests/unit/test_validation_dev.py::test_snapshot_invalid`, `tests/unit/test_validation_dev.py::test_storage_invalid`, `tests/unit/test_validation_dev.py::test_pool_invalid`, `tests/harness/test_hostile_corpus.py::test_invalid_identifiers_violate_sr07`
- Mutation: VMID minimum 100 to 1: killed (`test_corpus_invalid_rejected[vmid]`). Snapshot name `current` check off: killed (`test_corpus_invalid_rejected[snapshot]`). SURVIVED, equivalent: `re.ASCII` removed (the patterns use explicit ASCII classes only), `bool` check removed (`True` is 1, below 100), node `_max_len` 63 to 640 (the regex already caps at 63).
- Proof: strong.

### SR-08 No redirects

- Status: covered
- Code: `src/proxmox_mcp/client.py::ProxmoxClient`, `src/proxmox_mcp/client.py::ProxmoxClient._handle_response`
- Tests: `tests/unit/test_client_dev.py::test_redirect_is_error_and_not_followed`, `tests/unit/test_client_dev.py::test_client_passes_hardened_transport_settings`
- Mutation: `follow_redirects=True`: killed (`test_redirect_is_error_and_not_followed[301]`, `test_client_settings`). The `300 <= status < 400` guard off: **SURVIVED**. See T130-2.
- Proof: adequate. A redirect is not followed and is an error today, but the explicit 3xx guard is not proved: a 3xx answer with a JSON content type and a `data` body would be accepted as success if the content-type check were its only protection.

### SR-09 Strict tool input schemas; no LLM-controlled dangerous flags

- Status: covered
- Code: `src/proxmox_mcp/policy.py::_strict_arguments`, `src/proxmox_mcp/policy.py::_closed_input_schemas`, `src/proxmox_mcp/policy.py::Policy.make_tool_function`, `src/proxmox_mcp/endpoints.py::Endpoint.validate_params`, `src/proxmox_mcp/endpoints.py::_check_registry`, `src/proxmox_mcp/tools/_destroy.py::declare_delete_tool`
- Tests: `tests/unit/test_strict_arguments_dev.py::test_every_tool_refuses_an_unknown_argument`, `tests/unit/test_strict_arguments_dev.py::test_the_same_call_without_it_is_not_refused`, `tests/unit/test_strict_arguments_dev.py::test_published_input_schemas_are_closed`, `tests/unit/test_strict_arguments_dev.py::test_an_unchecked_call_is_refused`, `tests/unit/test_strict_arguments_dev.py::test_a_refusal_uses_no_quota_and_does_not_stick`, `tests/security/test_tier_matrix.py::test_destructive_call_with_unchecked_argument_names_is_refused`, `tests/security/test_tier_matrix.py::test_no_tool_takes_a_server_setting`, `tests/security/test_mcp_surface.py::test_destructive_golden_inputs_need_confirm_and_offer_no_dangerous_flag`, `tests/security/test_abuse_cases.py::test_control_the_unopposed_call_makes_its_one_change`, `tests/security/test_registry_golden.py::test_registry_matches_golden_file`, `tests/unit/test_endpoints_dev.py::test_e2_pinned_values_always_sent`, `tests/unit/test_endpoints_dev.py::test_e2_no_vmstate_on_snapshot_create`, `tests/tools/power_cases.py::test_unknown_argument_is_refused_with_no_request`
- Tests: `tests/unit/test_strict_booleans_dev.py`
- Mutation: Unknown-argument check off: killed (`test_every_tool_refuses_an_unknown_argument[pve_list_nodes]`). `additionalProperties` true: killed (`test_published_input_schemas_are_closed`). Boolean `0/1` parameter coerced with `str()`: killed (`test_e2_config_values_normalized`).
- Proof: strong. T-090 and T-113 ran their own mutation proofs on the per-tool request shapes.
- Code: (M6) `src/proxmox_mcp/endpoints.py::QEMU_SUSPEND`, `src/proxmox_mcp/tools/_power.py::declare_power_tool`
- Tests: (M6) `tests/tools/test_pause.py::test_the_registry_pins_todisk_and_resume_takes_nothing`, `tests/tools/test_pause.py::test_a_model_supplied_option_never_reaches_the_wire`
- M6 mutation: `todisk` pinned to 1: killed (`test_the_post_is_exact_and_needs_no_confirmation_or_read`).

### SR-10 Tier gating at registration

- Status: covered
- Code: `src/proxmox_mcp/policy.py::register_enabled`, `src/proxmox_mcp/tools/__init__.py::TOOL_MODULES`, `src/proxmox_mcp/config.py::Tier`
- Tests: `tests/security/test_tier_matrix.py::test_start_up_registers_exactly_the_tools_of_the_tier`, `tests/security/test_tier_matrix.py::test_calling_a_tool_of_a_higher_tier_by_name_does_nothing`, `tests/security/test_mcp_surface.py::test_tools_list_matches_golden`, `tests/security/test_mcp_surface.py::test_no_above_read_tool_is_listed_at_tier_read`, `tests/unit/test_policy_dev.py::test_only_enabled_tiers_listed`, `tests/unit/test_policy_dev.py::test_unregistered_tool_call_makes_no_request`, `tests/integration/test_stdio_smoke.py::test_in_process_handshake_and_tools_per_tier`, `tests/integration/test_stdio_smoke.py::test_tier_sets_are_nested_and_disjoint`
- Mutation: Registration tier filter off: killed (`test_start_up_registers_exactly_the_tools_of_the_tier`).
- Proof: strong, with the three golden `tools/list` files.

### SR-11 Tier re-check at call time

- Status: covered
- Code: `src/proxmox_mcp/policy.py::Policy.check_tier`, `src/proxmox_mcp/client.py::call_scope`
- Tests: `tests/unit/test_policy_dev.py::test_direct_call_above_tier_denied_without_request`, `tests/security/test_abuse_cases.py::test_a_registered_tool_above_the_tier_is_still_refused`, `tests/unit/test_mutation_prereqs_dev.py::test_endpoint_above_the_tool_tier_is_refused`, `tests/tools/power_cases.py::test_direct_call_at_tier_read_is_denied`
- Mutation: Call-time tier check off: killed (`test_direct_call_above_tier_denied_without_request`).
- Proof: strong.

### SR-12 Target allowlists enforced on every call

- Status: covered
- Code: `src/proxmox_mcp/policy.py::Policy.check_targets`, `src/proxmox_mcp/config.py::Settings.node_allowed`, `src/proxmox_mcp/config.py::Settings.vmid_allowed`, `src/proxmox_mcp/server.py::ServerClient.locate_guest`
- Tests: `tests/unit/test_policy_dev.py::test_allowlist_denies_before_request`, `tests/unit/test_policy_dev.py::test_vmid_only_tool_checks_resolved_node`, `tests/unit/test_policy_dev.py::test_optional_node_given_denied_before_request`, `tests/security/test_abuse_cases.py::test_no_mutating_tool_reaches_a_target_outside_the_allowlist`, `tests/tools/power_cases.py::test_both_allowlists_admit_exactly_the_listed_guest`, `tests/tools/test_destroy.py::test_both_allowlists_admit_only_the_listed_guest`, `tests/tools/test_snapshots_destructive.py::test_both_allowlists_admit_only_the_listed_guest`, `tests/tools/test_qemu_read.py::test_denied_target_sends_zero_requests`, `tests/tools/test_security_t065_findings.py::test_t65_1_task_without_guest_id_refused_under_vmid_allowlist`
- Code: `src/proxmox_mcp/validation.py::upid_guest_vmid`
- Tests: `tests/unit/test_task_guest_type_dev.py`, `tests/tools/test_tasks_dev.py::test_digit_id_of_non_guest_task_refused_under_vmid_allowlist`
- Mutation: VMID allowlist check off, node allowlist check off, resolved-node check off: all killed (`test_allowlist_denies_before_request[...]`, `test_vmid_only_tool_checks_resolved_node`).
- Proof: strong.
- Code: (M6) `src/proxmox_mcp/pools.py::GuestSnapshot.require`
- Tests: (M6) `tests/tools/test_pools_qa.py::test_a_guest_outside_any_one_list_is_refused_with_nothing_sent_to_it`, `tests/tools/test_pools_qa.py::test_the_qa_matrix_covers_every_guest_bound_tool`

### SR-13 Allowlists filter read output

- Status: covered
- Code: `src/proxmox_mcp/policy.py::filter_by_allowlist`, `src/proxmox_mcp/tools/cluster.py::list_nodes`, `src/proxmox_mcp/tools/qemu_read.py::list_vms`, `src/proxmox_mcp/tools/lxc_read.py::list_containers`, `src/proxmox_mcp/tools/tasks.py::list_tasks`, `src/proxmox_mcp/tools/storage.py::list_storage_content`
- Tests: `tests/unit/test_policy_dev.py::test_list_output_filtered_by_allowlist`, `tests/unit/test_policy_dev.py::test_filter_by_allowlist_fails_closed`, `tests/tools/test_qemu_read.py::test_hidden_guests_never_shown_or_counted`, `tests/tools/test_qemu_read.py::test_cap_applies_after_filtering`, `tests/tools/test_lxc_read.py::test_hidden_guests_never_shown_or_counted`, `tests/tools/test_cluster.py::test_list_nodes_hidden_nodes_absent_and_uncounted`, `tests/tools/test_tasks.py::test_list_tasks_vmid_allowlist_hides_other_and_nodelevel_tasks`, `tests/tools/test_storage.py::test_vmid_allowlist_hides_other_guests_volumes`
- Mutation: VMID filter off and node filter off in `filter_by_allowlist`: killed (`test_list_output_filtered_by_allowlist`, `test_filter_by_allowlist_fails_closed`).
- Proof: strong at the shared filter. Each list tool's use of it is proved by the tool tests listed, which I did not mutate one by one.
- Code: (M6) `src/proxmox_mcp/pools.py::GuestSnapshot.admits`, `src/proxmox_mcp/policy.py::filter_by_allowlist`
- Tests: (M6) `tests/tools/test_pools.py::test_filter_by_allowlist_raises_instead_of_skipping_the_pool_check`, `tests/tools/test_pools_qa.py::test_hidden_rows_take_no_room_under_the_cap_and_are_not_counted`
- M6 mutation: list filter ignoring pools; helper skipping the check without a pool source: both killed.

### SR-14 Tier and allowlist are startup-only

- Status: covered
- Code: `src/proxmox_mcp/config.py::Settings`, `src/proxmox_mcp/server.py::startup`
- Tests: `tests/unit/test_config.py::test_settings_are_frozen`, `tests/unit/test_config.py::test_allowlists_are_enforced_and_immutable`, `tests/unit/test_config.py::test_revalidation_rejects_tampered_instances`, `tests/unit/test_config.py::test_settings_have_no_setters_besides_pydantic`, `tests/security/test_tier_matrix.py::test_no_tool_takes_a_server_setting`, `tests/security/test_mcp_surface.py::test_tools_list_matches_golden`
- Mutation: `frozen=True` to `False`: killed (`test_settings_are_frozen[...]`).
- Proof: strong. No tool changes configuration (the golden surface lists none).
- Tests: (M6) `tests/unit/test_pools_config.py::test_the_value_is_frozen`

### SR-15 Accurate MCP tool annotations

- Status: covered
- Code: `src/proxmox_mcp/policy.py::ToolRegistry.tool`, `src/proxmox_mcp/policy.py::_check_annotations`, `src/proxmox_mcp/tools/_power.py::declare_power_tool`, `src/proxmox_mcp/tools/_destroy.py::declare_delete_tool`
- Tests: `tests/security/test_mcp_surface.py::test_golden_annotations_match_expectation_table`, `tests/security/test_mcp_surface.py::test_live_annotations_match_expectation_table`, `tests/security/test_mcp_surface.py::test_every_listed_tool_has_an_expectation_row`, `tests/unit/test_policy_dev.py::test_annotations_and_descriptions`, `tests/unit/test_policy_dev.py::test_declaration_rules`, `tests/tools/test_power_dev.py::test_annotations_and_input_schema`
- Mutation: `open_world=True` in the power tools: killed (declaration error at import). Hard stop of a container `destructive=False`: killed (`test_tools_list_matches_golden[destructive]`).
- Proof: strong.

### SR-16 Human confirmation for destructive actions (elicitation)

- Status: covered
- Code: `src/proxmox_mcp/policy.py::confirm_destructive_gate`, `src/proxmox_mcp/confirm.py::ElicitationConfirmer`, `src/proxmox_mcp/confirm.py::confirmation_prompt`, `src/proxmox_mcp/confirm.py::_approved`, `src/proxmox_mcp/confirm.py::_binding`, `src/proxmox_mcp/target_guard.py::check_confirm`, `src/proxmox_mcp/tools/_destroy.py::declare_delete_tool`, `src/proxmox_mcp/tools/_config.py::_registry_rule`, `src/proxmox_mcp/config.py::ConfirmMode`
- Tests: `tests/unit/test_confirm_dev.py::test_approval_sends_the_request`, `tests/unit/test_confirm_dev.py::test_anything_but_approval_sends_nothing`, `tests/unit/test_confirm_dev.py::test_client_without_elicitation`, `tests/unit/test_confirm_dev.py::test_answer_from_a_call_without_the_capability_is_declined`, `tests/unit/test_confirm_dev.py::test_legacy_wait_is_bounded`, `tests/unit/test_confirm_dev.py::test_legacy_one_question_at_a_time`, `tests/unit/test_confirm_dev.py::test_round_one_holds_nothing_and_state_is_single_use`, `tests/unit/test_confirm_dev.py::test_answer_without_state_is_declined`, `tests/unit/test_confirm_dev.py::test_state_expires`, `tests/unit/test_confirm_dev.py::test_open_questions_are_capped`, `tests/unit/test_confirm_dev.py::test_state_is_bound_to_tool_and_all_arguments`, `tests/unit/test_confirm_dev.py::test_unknown_protocol_version_is_refused`, `tests/unit/test_confirm.py::test_the_question_comes_before_any_request_and_holds_no_proxmox_text`, `tests/unit/test_confirm.py::test_no_sampling_request_even_when_the_client_offers_it`, `tests/unit/test_confirm.py::test_a_url_only_client_counts_as_unable_to_ask`, `tests/unit/test_confirm.py::test_modern_an_approval_cannot_be_moved_to_another_guest`, `tests/unit/test_confirm_dev.py::test_config_prompt_lists_keys_but_no_text_values`, `tests/unit/test_confirm_dev.py::test_echo_mismatch_asks_nobody`, `tests/tools/test_destroy.py::test_client_without_elicitation_is_refused_by_default`, `tests/tools/test_destroy_dev.py::test_only_the_string_stopped_is_stopped`, `tests/tools/test_destroy_dev.py::test_protection_refuses_unless_absent_or_integer_zero`, `tests/tools/test_destroy_dev.py::test_state_is_read_after_the_answer`, `tests/security/test_abuse_cases.py::test_injected_instruction_cannot_get_past_the_human`
- Mutation: Approval accepts any non-null value: killed (`test_anything_but_approval_sends_nothing`). `answer is not True` check off: killed (`test_legacy_a_failed_question_frees_the_guest_and_the_prompt`). No-capability refusal turned into a go-ahead: killed (`test_client_without_elicitation[require-legacy]`). State binding drops the arguments: killed (`test_state_is_bound_to_tool_and_all_arguments`). Wait timeout 120 s to 1,200,000 s: killed (`test_legacy_wait_is_bounded`). Open-question cap 16 to 1600: killed (`test_open_questions_are_capped`). Echo check off: killed (`test_only_an_exact_match_passes`).
- Proof: strong. T-113 section 1 ran 49 mutations of the confirmation change, and section 3 mutated the controls of all six destructive tools; no control was left without a test. The client residual is in `THREAT_MODEL.md` T-CD-4.

### SR-17 Rate limit and budget on mutating calls

- Status: covered
- Code: `src/proxmox_mcp/policy.py::MutationRateLimiter`, `src/proxmox_mcp/config.py::Settings`
- Tests: `tests/unit/test_ratelimit.py::test_window_slides_one_slot_at_a_time`, `tests/unit/test_ratelimit.py::test_session_budget_spans_windows_and_never_refills`, `tests/unit/test_ratelimit.py::test_zero_blocks_every_call_however_long_one_waits`, `tests/unit/test_ratelimit.py::test_call_over_the_limit_sends_nothing_until_the_window_moves`, `tests/unit/test_ratelimit.py::test_quota_is_shared_by_all_tools_and_targets`, `tests/unit/test_ratelimit.py::test_concurrent_calls_cannot_overrun_the_limit`, `tests/tools/test_lifecycle_limits.py::test_one_budget_is_shared_by_all_lifecycle_tools`, `tests/security/test_abuse_cases.py::test_asking_again_after_a_refusal_stops_at_the_rate_limit`, `tests/security/test_abuse_cases.py::test_lifecycle_calls_use_up_the_budget_of_destructive_ones`
- Mutation: `>=` to `>` on the per-minute window and on the session budget: both killed (`test_window_slides_one_slot_at_a_time`, `test_session_budget_spans_windows_and_never_refills`).
- Proof: strong.

### SR-18 Single-target mutations

- Status: covered
- Code: `src/proxmox_mcp/policy.py::_handler_signature`, `src/proxmox_mcp/policy.py::ToolRegistry.tool`, `src/proxmox_mcp/guards.py::MutationGuard`
- Tests: `tests/security/test_tier_matrix.py::test_every_mutating_parameter_is_one_scalar`, `tests/unit/test_policy_dev.py::test_declaration_rules`, `tests/unit/test_guards.py::test_simultaneous_calls_for_one_guest_send_one_post`, `tests/security/test_abuse_cases.py::test_traversal_and_bulk_identifiers_are_refused_by_every_mutating_tool`
- Mutation: `vmid: list[VMID]` on a power tool: killed (declaration error: a target must be a single value).
- Proof: strong. The rule is enforced when a tool is declared, so a bad tool cannot start; the schema test covers the published form.
- Code: (M6) `src/proxmox_mcp/guards.py::_lock_keys`
- Tests: (M6) `tests/unit/test_guards_dev.py::test_the_wired_server_locks_the_guest_against_suspend_resume_and_stop_task`, `tests/tools/test_pause.py::test_two_calls_on_one_guest_do_not_overlap`

### SR-19 No passthrough, exec, console, or file access

- Status: covered
- Code: `src/proxmox_mcp/endpoints.py::FORBIDDEN_PATH_PATTERNS`, `src/proxmox_mcp/endpoints.py::forbidden_matches`, `src/proxmox_mcp/endpoints.py::_check_registry`, `src/proxmox_mcp/endpoints.py::is_registered`
- Tests: `tests/unit/test_endpoints_dev.py::test_no_registry_template_matches_sr19_denylist`, `tests/unit/test_endpoints_dev.py::test_denylist_catches_forbidden_paths`, `tests/unit/test_endpoints_dev.py::test_access_permissions_is_the_only_access_endpoint_and_get_only`, `tests/unit/test_endpoints_dev.py::test_e3_new_patterns_forbid_every_method`, `tests/unit/test_endpoints_dev.py::test_e3_write_only_patterns_are_method_aware`, `tests/security/test_endpoints.py::test_wake_on_lan_is_forbidden_for_every_method`, `tests/security/test_registry_golden.py::test_registry_matches_golden_file`, `tests/security/test_registry_golden.py::test_golden_file_invariants`
- Mutation: Denylist pattern for `/agent` and for `/access` each broken: both killed (`test_denylist_catches_forbidden_paths[...]`).
- Proof: strong. The denylist is incomplete by nature (E-3); the golden registry file is the real control.

### SR-20 Secret handling type

- Status: covered
- Code: `src/proxmox_mcp/auth.py::ApiToken`, `src/proxmox_mcp/auth.py::authorization_header_value`, `src/proxmox_mcp/logsetup.py::register_redaction_literal`, `scripts/grep_gates.sh::get_secret_value`
- Tests: `tests/unit/test_auth.py::test_secret_unwrapped_in_one_place_only`, `tests/unit/test_auth.py::test_api_token_never_shows_secret`, `tests/unit/test_auth.py::test_loaded_token_never_shows_secret`, `tests/unit/test_auth.py::test_api_token_validation_errors_hide_input`, `tests/unit/test_config.py::test_settings_dump_has_no_secret_fields`, `tests/unit/test_grep_gates_dev.py::test_get_secret_value_count_is_exact`, `tests/unit/test_grep_gates_dev.py::test_repository_passes`
- Mutation: A second `get_secret_value` in `src/`: killed (`test_repository_passes`).
- Proof: strong. The single unwrap is `auth.py::_unwrap`.
- (T-197, T193-3) `_unwrap` registers the value with the log redactor itself, and gate G-1 refuses a
  reference to it outside `auth.py`.
- Code: (T-197) `src/proxmox_mcp/auth.py::_unwrap`, `scripts/grep_gates.sh::_unwrap`
- Tests: (T-197) `tests/unit/test_auth_dev.py::test_unwrapping_registers_the_secret_with_the_redactor`, `tests/unit/test_grep_gates_dev.py::test_planted_violation_fails`
- Mutation (T-197): registration removed; gate rule disabled: both killed.

### SR-21 Logging hygiene

- Status: covered
- Code: `src/proxmox_mcp/logsetup.py::RedactingFilter`, `src/proxmox_mcp/logsetup.py::redact_text`, `src/proxmox_mcp/logsetup.py::cap_library_loggers`, `src/proxmox_mcp/logsetup.py::_LibraryLevelFilter`, `src/proxmox_mcp/logsetup.py::configure_logging`
- Tests: `tests/unit/test_logsetup.py::test_secret_in_every_message_form`, `tests/unit/test_logsetup.py::test_auth_header_redacted_without_registered_secret`, `tests/unit/test_logsetup.py::test_library_debug_silent`, `tests/unit/test_logsetup.py::test_real_httpx2_request_at_debug`, `tests/unit/test_logsetup.py::test_debug_tracebacks_still_redacted`, `tests/unit/test_logsetup_dev.py::test_canary_redacted_from_any_logger`, `tests/unit/test_logsetup_dev.py::test_capped_logger_levels`, `tests/unit/test_logsetup_dev.py::test_child_logger_with_lower_level_still_capped`, `tests/harness/test_canary.py::test_leaks_are_detected`, `tests/harness/test_safety_nets.py::test_canary_net_catches_stderr_and_logs`, `tests/integration/test_stdio_smoke.py::test_stdio_handshake_tools_and_clean_exit`
- Mutation: Redaction of the registered secret off: killed (`test_logsetup.py` canary test). Library logger cap off: killed (`test_capped_logger_levels`). Library record filter off: killed (`test_library_debug_silent`).
- Proof: strong.

### SR-22 Sanitized errors to the client

- Status: covered
- Code: `src/proxmox_mcp/errors.py::to_client_error`, `src/proxmox_mcp/errors.py::ProxmoxMCPError.to_client`, `src/proxmox_mcp/errors.py::_sanitize_upstream_errors`, `src/proxmox_mcp/errors.py::UPSTREAM_DETAIL_MAX`, `src/proxmox_mcp/policy.py::_error_result`
- Tests: `tests/unit/test_errors.py::test_every_error_has_stable_code_and_category`, `tests/unit/test_errors.py::test_categories_match_sr22`, `tests/unit/test_errors.py::test_upstream_errors_are_sanitized_capped_and_labelled`, `tests/unit/test_errors.py::test_input_validation_names_field_not_value`, `tests/unit/test_errors_qa.py::test_to_client_error_hides_arbitrary_exceptions`, `tests/unit/test_errors_qa.py::test_upstream_excerpt_cap_512`, `tests/unit/test_errors_qa.py::test_pydantic_mapping_never_echoes_input`, `tests/unit/test_client_dev.py::test_500_with_large_canary_body_does_not_leak`, `tests/unit/test_client_dev.py::test_upstream_text_only_sanitized_under_untrusted`, `tests/tools/test_cluster.py::test_error_body_message_with_canary_not_echoed`, `tests/unit/test_server_qa.py::test_main_unexpected_exception_no_traceback_no_message`
- Tests: `tests/unit/test_validation_envelope_dev.py`, `tests/unit/test_policy_dev.py::test_server_not_made_by_create_server_refused`
- Mutation: Excerpt cap 512 to 5120: killed (`test_upstream_excerpt_cap_512`). Unknown exception passed through as `InternalError(str(exc))`: killed (`test_to_client_error_hides_arbitrary_exceptions`).
- Proof: strong.

### SR-23 String sanitization of returned data

- Status: covered
- Code: `src/proxmox_mcp/output.py::strip_controls`, `src/proxmox_mcp/output.py::sanitize_text_ex`, `src/proxmox_mcp/output.py::_INVISIBLE_RANGES`, `src/proxmox_mcp/output.py::_REMOVED_CATEGORIES`, `src/proxmox_mcp/output.py::NAME_MAX`
- Tests: `tests/unit/test_output.py::test_sr23_classes_stripped`, `tests/unit/test_output.py::test_ansi_sequences_fully_removed`, `tests/unit/test_output.py::test_tag_smuggled_instruction_removed`, `tests/unit/test_output.py::test_unlisted_invisible_chars_expected_stripped`, `tests/unit/test_output.py::test_line_separators_become_whitespace`, `tests/unit/test_output.py::test_nfkc_folds`, `tests/unit/test_output.py::test_cap_boundary_and_marker`, `tests/unit/test_output_dev.py::test_o4_invisible_code_points_removed`, `tests/unit/test_output_dev.py::test_o5_unterminated_osc_drops_rest_of_field`, `tests/harness/test_hostile_corpus.py::test_control_strings_contain_forbidden_chars`, `tests/security/test_untrusted_output.py::test_corpus_with_free_text_off`
- Code: `src/proxmox_mcp/output.py::sanitize_text_ex`, `src/proxmox_mcp/logsetup.py::redact_whole_literals`, `src/proxmox_mcp/logsetup.py::redact_cut_tail`, `src/proxmox_mcp/logsetup.py::redact_text`, `src/proxmox_mcp/errors.py::_clean_redacted`
- Tests: `tests/unit/test_output_redaction_dev.py`, `tests/unit/test_errors.py`, `tests/tools/test_cluster.py::test_secret_cut_by_the_upstream_text_window_is_masked`
- Code (T-256, identifier fields never clipped): `src/proxmox_mcp/output.py::NodeIdStr`, `src/proxmox_mcp/output.py::SnapshotIdStr`, `src/proxmox_mcp/output.py::PoolIdStr`, `src/proxmox_mcp/output.py::TaskIdStr`, `src/proxmox_mcp/output.py::UpidStr`, `src/proxmox_mcp/output.py::VolidStr`, `src/proxmox_mcp/output.py::BackupVolidStr`, `src/proxmox_mcp/output.py::_model_identifier`, `src/proxmox_mcp/output.py::from_upstream_or_drop`, `src/proxmox_mcp/tools/_support.py::build_page`, `src/proxmox_mcp/tools/_support.py::over_cap`, `src/proxmox_mcp/tools/snapshots.py::list_snapshots`, `src/proxmox_mcp/tools/tasks.py::list_tasks`, `src/proxmox_mcp/tools/storage.py::list_storage_content`
- Tests (T-256): `tests/unit/test_output_scoping.py::test_identifier_over_the_cap_is_refused_not_clipped`, `tests/unit/test_output_scoping.py::test_identifier_at_the_cap_is_kept_whole`, `tests/unit/test_output_scoping.py::test_drop_helper_still_raises_for_any_other_defect`, `tests/tools/test_page_scoping.py::test_a_row_with_an_over_long_identifier_is_left_out_whole`, `tests/tools/test_page_scoping.py::test_truncated_is_false_when_dropped_rows_leave_no_more_than_the_cap`, `tests/tools/test_page_scoping.py::test_a_row_outside_the_allowlist_is_not_counted_even_when_its_identifier_is_over_the_cap`, `tests/tools/test_page_scoping.py::test_one_log_line_gives_the_count_and_no_value`, `tests/security/test_identifier_scoping.py::test_snapshot_identifier_over_the_cap_removes_only_its_row`, `tests/security/test_identifier_scoping.py::test_volume_id_over_the_cap_removes_only_its_row`, `tests/security/test_identifier_scoping.py::test_task_list_upid_over_the_cap_removes_only_its_row`, `tests/security/test_identifier_scoping.py::test_pool_over_the_cap_is_not_shown_in_any_form`, `tests/security/test_identifier_scoping.py::test_over_long_upstream_identifier_removes_its_row_and_is_never_shown`, `tests/security/test_identifier_scoping.py::test_one_log_line_with_the_count_and_no_value_per_call`, `tests/security/test_output_models.py::test_identifier_caps_hold`, `tests/security/test_output_models.py::test_every_identifier_in_the_table_exists`
- Mutation: Variation selectors range shortened: killed (`test_unlisted_invisible_chars_expected_stripped`). NFKC off: killed (`test_nfkc_folds`). `NAME_MAX` 128 to 1280: killed (`test_truncated_fields_reported`). Unicode `Cf` removed from the category rule: **SURVIVED** (32 code points, such as U+0600, U+06DD, U+070F, U+110BD, depend on it alone). See T130-4.
- Mutation (T-256): Clip instead of refuse in the identifier validator: killed (22 tests in `test_output_scoping.py`). Every defect treated as a drop: killed (2). Snapshot cap 40 to 41: killed (2). Node cap 63 to 64: killed (11, `test_identifier_caps_hold` among them). Task id cap 128 to 200: killed (2). Node pre-check removed: killed (8). Snapshot row drop removed: killed (4). Task row drop removed: killed (5). Volume ID back to the clipping type: killed (1). Pool back to the clipping type: killed (1). `total` excluding the left-out rows: killed (9). Caller's left-out rows not counted: killed (3). Out-of-scope rows counted: killed (2). Log line removed: killed (2). Task list `total` exclusive: killed (1). Snapshot count lost: killed (2). Storage content `total` exclusive: killed (1).
- Code (T-263, disk lines and network fields by pattern): `src/proxmox_mcp/tools/_config_fields.py::disk_spec`, `src/proxmox_mcp/tools/_config_fields.py::nic_fields`, `src/proxmox_mcp/tools/_config_fields.py::ipconfig_fields`, `src/proxmox_mcp/tools/_config_fields.py::NIC_CHECKS`, `src/proxmox_mcp/tools/qemu_read.py::config_input`, `src/proxmox_mcp/tools/lxc_read.py::config_input`
- Tests (T-263): `tests/unit/test_config_fields.py::test_a_well_formed_line_is_shown_as_it_is`, `tests/unit/test_config_fields.py::test_unknown_keys_and_off_pattern_values_are_left_out`, `tests/unit/test_config_fields.py::test_an_unrecognised_volume_is_marked_never_shown`, `tests/unit/test_config_fields.py::test_a_volume_at_the_limit_is_shown_whole_and_one_over_is_marked`, `tests/unit/test_config_fields.py::test_the_line_is_never_cut_to_fit_a_cap`, `tests/unit/test_config_fields.py::test_every_network_field_of_every_record_has_a_check`, `tests/unit/test_config_fields.py::test_each_network_field_check_accepts_its_good_and_refuses_its_bad_values`, `tests/unit/test_config_fields.py::test_a_repeated_field_is_left_out_not_resolved`, `tests/tools/test_config_patterns.py::test_a_disk_line_shows_only_recognised_parts`, `tests/tools/test_config_patterns.py::test_network_fields_outside_their_pattern_are_left_out`, `tests/tools/test_config_patterns.py::test_pending_network_fields_use_the_same_patterns`, `tests/tools/test_config_patterns.py::test_ipconfig_fields_outside_their_pattern_are_left_out`, `tests/unit/test_config_fields.py::test_each_efi_ms_cert_value_is_shown`, `tests/unit/test_config_fields.py::test_an_ms_cert_value_outside_the_enum_is_left_out`, `tests/unit/test_config_fields.py::test_a_repeated_ms_cert_makes_the_line_unrecognised`
- Mutation (T-263): Whole raw disk value returned: killed (39). Unknown disk keys shown: killed (8). Disk value pattern ignored: killed (7). Any volume accepted: killed (22). Line cut instead of ended at whole entries: killed (1). Repeated disk key allowed: killed (1). Mount path shown for QEMU: killed (1). `..` allowed in a volume: killed (2). Network checks always true: killed (7). Label length unchecked: killed (2). VLAN upper bound removed: killed (1). IPv4 address or CIDR parse removed: killed (1 each). IPv6 address parse removed: killed (1), CIDR: killed (2). Repeated network field kept: killed (1). MTU key dropped: killed (3). Flag check accepts anything: killed (3). QEMU NIC or ipconfig unfiltered: killed (2 and 1).
- Code (T-256.2b clip half, T-256.1 `dropped`, T-256.3 task ID argument limit): `src/proxmox_mcp/output.py::Label32Str`, `src/proxmox_mcp/output.py::Label64Str`, `src/proxmox_mcp/output.py::Label128Str`, `src/proxmox_mcp/output.py::DigestStr`, `src/proxmox_mcp/output.py::TagList`, `src/proxmox_mcp/output.py::_shape_tags`, `src/proxmox_mcp/output.py::_TAG_CLASS_RE`, `src/proxmox_mcp/tools/_support.py::build_page`, `src/proxmox_mcp/tools/_support.py::RecordPage`, `src/proxmox_mcp/validation.py::UPID.parse_argument`, `src/proxmox_mcp/validation.py::UPID_ARGUMENT_MAX_LEN`, `src/proxmox_mcp/task_tracker.py`
- Tests (T-256.2b, T-256.1, T-256.3): `tests/security/test_label_clip.py::test_a_label_one_over_its_cap_is_cut_to_the_cap_and_marked`, `tests/security/test_label_clip.py::test_a_digest_over_64_characters_fails_the_read_and_shows_nothing`, `tests/security/test_label_clip.py::test_an_item_off_the_class_is_left_out_and_the_list_ends_with_the_marker`, `tests/security/test_label_clip.py::test_the_marker_item_is_refused_by_the_tags_write_rule`, `tests/security/test_label_clip.py::test_no_output_schema_carries_a_truncation_flag`, `tests/tools/test_dropped.py::test_a_row_left_out_for_an_identifier_is_in_total_and_in_dropped`, `tests/tools/test_dropped.py::test_rows_outside_the_scope_change_neither_rows_nor_total_nor_dropped`, `tests/security/test_identifier_scoping.py::test_task_status_id_is_the_upids_even_when_upstream_sends_one_over_the_cap`, `tests/tools/test_tasks.py::test_upid_argument_over_256_is_refused_at_input_before_any_request`, `tests/tools/test_tasks.py::test_upid_input_schema_is_capped_at_256`, `tests/security/test_output_models.py` (every string property classified with its exact cap)
- Mutation (T-256.2b, T-256.1, T-256.3): see the commit bodies; each new test names the mutant it kills.
- Proof: adequate. The enumerated classes and the cap are strong; the category rule is not proved for `Cf` characters outside the table.

### SR-24 Free-text fields are opt-in

- Status: covered
- Code: `src/proxmox_mcp/output.py::UntrustedRecord.from_upstream`, `src/proxmox_mcp/output.py::project`, `src/proxmox_mcp/task_tracker.py::classify_exit_text`, `src/proxmox_mcp/tools/tasks.py::get_task_log`, `src/proxmox_mcp/config.py::Settings`
- Tests: `tests/security/test_untrusted_output.py::test_corpus_with_free_text_off`, `tests/security/test_untrusted_output.py::test_corpus_with_free_text_on`, `tests/security/test_untrusted_output.py::test_tools_without_free_text_never_emit_untrusted_text`, `tests/security/test_output_models.py::test_free_text_only_under_untrusted_text`, `tests/tools/test_qemu_read.py::test_description_absent_by_default`, `tests/tools/test_qemu_read.py::test_description_opt_in_only_under_untrusted_text`, `tests/tools/test_snapshots_read.py::test_description_opt_in_confined_and_clean`, `tests/tools/test_storage.py::test_comment_absent_by_default_for_every_payload`, `tests/tools/test_tasks.py::test_log_text_absent_by_default`, `tests/tools/test_tasks.py::test_exitstatus_is_sanitized_and_capped`, `tests/unit/test_task_tracker.py::test_follow_reports_a_failed_task_with_gated_exit_text`, `tests/unit/test_task_tracker_dev.py::test_classify_exit_text`
- Tests: `tests/unit/test_errors.py::test_upstream_text_absent_when_opt_in_off`, `tests/unit/test_errors.py::test_upstream_text_under_untrusted_text_when_opt_in_on`, `tests/security/test_leakage_e2e.py::test_an_injected_upstream_error_follows_include_untrusted_text`, `tests/tools/test_pools.py::test_an_upstream_error_before_the_handler_follows_include_untrusted_text`
- Mutation: `UntrustedRecord.from_upstream` free-text strip off: killed (`test_failed_task_exit_text_stays_under_untrusted_text[...]`). `project` free-text gate off: killed (`test_project_allowlist_drops_unknown_and_sensitive`). Task exit text shown raw: killed (`test_follow_reports_a_failed_task_with_gated_exit_text`).
- Proof: strong.
- Tests: (M6) `tests/security/test_mcp_surface.py::test_golden_no_tool_takes_a_pool_a_list_or_a_free_text_switch`, `tests/tools/test_pending_dev.py::test_pending_description_only_under_untrusted_text_and_only_when_enabled`

### SR-25 Structured, labelled output

- Status: covered
- Code: `src/proxmox_mcp/output.py::ToolOutput`, `src/proxmox_mcp/output.py::UntrustedRecord`, `src/proxmox_mcp/output.py::envelope`, `src/proxmox_mcp/output.py::UNTRUSTED_NOTICE`, `src/proxmox_mcp/output.py::_check_model_fields`
- Tests: `tests/security/test_output_models.py::test_output_models_match_golden`, `tests/security/test_output_models.py::test_every_registered_tool_has_a_golden_entry_and_vice_versa`, `tests/security/test_output_models.py::test_every_output_carries_the_untrusted_notice`, `tests/security/test_output_models.py::test_no_forbidden_property_names`, `tests/security/test_output_models.py::test_no_open_objects`, `tests/unit/test_output.py::test_model_drops_sensitive_and_unknown_fields`, `tests/unit/test_output.py::test_tool_output_notice_and_structure`, `tests/unit/test_output_dev.py::test_ob1_tool_output_extra_must_be_forbid`, `tests/tools/test_qemu_read.py::test_config_never_returns_dropped_fields`, `tests/tools/test_qemu_read.py::test_unknown_keys_never_appear_in_any_tool`
- Mutation: `_notice` not added: killed (`test_redact_and_envelope`). Output model `extra="allow"`: killed (class creation fails the O-1 check).
- Proof: strong. The per-tool output golden file pins every field.

### SR-26 Hardened HTTP client

- Status: covered
- Code: `src/proxmox_mcp/tls.py::build_ssl_context`, `src/proxmox_mcp/client.py::ProxmoxClient`, `scripts/grep_gates.sh::trust_env`
- Tests: `tests/unit/test_tls.py::test_verifying_context_properties`, `tests/unit/test_tls.py::test_tls_below_1_2_refused`, `tests/unit/test_tls.py::test_ssl_cert_env_ignored_with_bundle`, `tests/unit/test_tls.py::test_ssl_cert_env_ignored_with_system_store`, `tests/unit/test_tls.py::test_env_reading_ssl_apis_never_called`, `tests/unit/test_tls.py::test_single_ssl_context_builder_in_src`, `tests/unit/test_tls_dev.py::test_httpx2_enforces_our_context_on_handshake`, `tests/unit/test_tls_dev.py::test_handshake_rejects_wrong_hostname`, `tests/unit/test_client_dev.py::test_client_passes_hardened_transport_settings`, `tests/unit/test_client_dev.py::test_proxy_env_ignored`, `tests/unit/test_client_dev.py::test_https_proxy_refused_by_client`, `tests/unit/test_grep_gates_dev.py::test_repository_passes`
- Mutation: `check_hostname` off, minimum TLS version removed: killed (`test_verifying_context_properties`). `verify=True` instead of our context: killed (`test_client_passes_hardened_transport_settings`). `trust_env=True`, `follow_redirects=True`: killed (`test_client_settings`).
- Proof: strong. The `HTTPS_PROXY` test against a local TLS server *[integration]* is T-135.

### SR-27 Disabling verification is explicit and loud

- Status: covered
- Code: `src/proxmox_mcp/config.py::Settings._cross_checks`, `src/proxmox_mcp/config.py::Settings.security_warnings`, `src/proxmox_mcp/tls.py::_warn_insecure`, `src/proxmox_mcp/tools/server_status.py::ServerStatus`, `src/proxmox_mcp/audit.py::AuditLogger`
- Tests: `tests/unit/test_config.py::test_insecure_above_read_needs_ack`, `tests/unit/test_config.py::test_env_tier_cannot_escape_the_ack`, `tests/unit/test_config.py::test_ack_alone_does_nothing`, `tests/unit/test_config.py::test_trust_and_network_keys_are_file_only`, `tests/unit/test_config.py::test_every_weakening_setting_is_warned`, `tests/unit/test_tls.py::test_insecure_banner_every_time_on_stderr_only`, `tests/unit/test_tls.py::test_insecure_banner_ignores_logging_config`, `tests/unit/test_server_dev.py::test_security_warnings_written_to_stderr_directly`, `tests/tools/test_server_status.py::test_tls_verify_false_when_insecure_configured`, `tests/tools/test_server_status.py::test_tls_verify_false_at_every_tier`, `tests/unit/test_audit.py::test_tls_verify_false_in_every_record`
- Mutation: Acknowledgement requirement off: killed (`test_insecure_above_read_needs_ack[lifecycle]`). `pve_server_status` always reports `tls_verify` true: killed (`test_tls_verify_false_when_insecure_configured`).
- Proof: strong for the config rule and the status field. The startup banner and the audit field have tests but I did not mutate them.

### SR-28 Certificate pinning before credentials are sent

- Status: deferred
- Code: `src/proxmox_mcp/tls.py::build_ssl_context`
- Tests: `tests/unit/test_tls_dev.py::test_no_pinning_option`, `tests/unit/test_config.py::test_unknown_file_keys_are_fatal`
- Mutation: none possible. Nothing is built.
- Proof: deferred by team decision D-01.2 (post-v1). v1 must not offer a fingerprint option, and
  `test_no_pinning_option` fails if one appears. `Settings` is `extra="forbid"`, so a
  `tls_fingerprint_sha256` key is a startup error (SR-01). The `ca_bundle` alternative
  (`/etc/pve/pve-root-ca.pem`) is the documented primary option. When pinning is built, the
  SR-28 text applies in full (pin checked on the connection before any `Authorization` byte)
  and this record must be redone.

### SR-29 Response size caps

- Status: covered
- Code: `src/proxmox_mcp/client.py::ProxmoxClient._read_capped`, `src/proxmox_mcp/client.py::parse_json_bounded`, `src/proxmox_mcp/output.py::cap_list`, `src/proxmox_mcp/validation.py::LogLimit`, `src/proxmox_mcp/config.py::Settings`
- Tests: `tests/unit/test_client_dev.py::test_oversized_stream_aborts_early`, `tests/unit/test_client_dev.py::test_declared_length_over_cap_reads_nothing`, `tests/unit/test_client_dev.py::test_lying_content_length_still_capped`, `tests/unit/test_client_dev.py::test_compressed_response_refused`, `tests/unit/test_output.py::test_cap_list_5000_to_500`, `tests/security/test_untrusted_output.py::test_list_cap_holds_and_is_flagged`, `tests/tools/test_tasks.py::test_log_limit_over_cap_or_wrong_type_sends_nothing`, `tests/tools/test_tasks.py::test_log_cap_holds_when_upstream_ignores_limit`, `tests/tools/test_storage.py::test_content_huge_list_capped_not_fully_returned`, `tests/tools/test_qemu_read.py::test_cap_applies_after_filtering`
- Mutation: Content-Length check off, stream cap off: both killed (`test_declared_length_over_cap_reads_nothing`, `test_oversized_stream_aborts_early`). `truncated` always false: killed (`test_cap_list_5000_to_500`). SURVIVED: log `LogLimit` 200 to 2000 (equivalent: the registry also bounds `limit` to 1 to 200, so two controls must both go), `max_list_items` default 500 to 5000 (against 4,552 tests; T130-6).
- Proof: adequate. Caps work when set; the default values are not pinned.
- Code: (M6) `src/proxmox_mcp/tools/qemu_read.py::_thin`
- Tests: (M6) `tests/tools/test_metrics_dev.py::test_metrics_over_the_cap_are_thinned_over_the_whole_series`, `tests/tools/test_metrics_dev.py::test_metrics_operator_list_cap_below_500_applies`
- M6 mutation: newest point dropped; newest 500 kept; one-point cap returning the oldest; validation after thinning: all killed.

### SR-30 Timeouts and bounded task waiting

- Status: covered
- Code: `src/proxmox_mcp/client.py::ProxmoxClient`, `src/proxmox_mcp/guards.py::mutation_cap`, `src/proxmox_mcp/task_tracker.py::TaskTracker.await_task`, `src/proxmox_mcp/task_tracker.py::POLL_INTERVAL_S`, `src/proxmox_mcp/task_tracker.py::MAX_TIMEOUT_S`, `src/proxmox_mcp/config.py::Settings`
- Tests: `tests/unit/test_client_dev.py::test_client_settings`, `tests/unit/test_client_dev.py::test_timeouts`, `tests/unit/test_client_dev.py::test_concurrency_bounded`, `tests/unit/test_task_tracker_dev.py::test_never_finishing_task_is_bounded`, `tests/unit/test_task_tracker_dev.py::test_interval_is_at_least_one_second`, `tests/unit/test_task_tracker_dev.py::test_stuck_clock_cannot_extend_the_wait`, `tests/unit/test_task_tracker_dev.py::test_hung_first_request_is_cut_off`, `tests/unit/test_task_tracker.py::test_time_spent_in_requests_counts_against_the_deadline`, `tests/unit/test_guards_dev.py::test_server_cap_leaves_a_connection_for_reads`, `tests/unit/test_guards_dev.py::test_global_cap`, `tests/unit/test_config.py::test_bounds_reject`
- Mutation: Mutation cap without the minus one, poll interval 0, no cap on the wait, 1,000 connections: all killed (`test_server_cap_leaves_a_connection_for_reads`, `test_time_spent_in_requests_counts_against_the_deadline`, `test_never_finishing_task_is_bounded`, `test_concurrency_bounded`). `timeout_read` default 30 to 300: **SURVIVED** (T130-6).
- Proof: adequate. The poll interval is 2 s (SR asks for 1 s or more).

### SR-31 Audit log for mutating calls

- Status: covered
- Code: `src/proxmox_mcp/audit.py::AuditLogger`, `src/proxmox_mcp/audit.py::AuditCall`, `src/proxmox_mcp/audit.py::_open_audit_file`, `src/proxmox_mcp/audit.py::_clean_str`, `src/proxmox_mcp/policy.py::Policy.call`, `src/proxmox_mcp/policy.py::_outcome_for`
- Tests: `tests/unit/test_audit.py::test_outcome_values_are_exactly_sr31`, `tests/unit/test_audit.py::test_attempt_and_outcome_records`, `tests/unit/test_audit.py::test_refused_writes_outcome_only`, `tests/unit/test_audit.py::test_hostile_strings_cannot_forge_records`, `tests/unit/test_audit.py::test_forged_newline_vm_name_adds_no_line`, `tests/unit/test_audit.py::test_new_file_is_0600_even_with_open_umask`, `tests/unit/test_audit.py::test_file_opened_append_only`, `tests/unit/test_audit.py::test_token_id_logged_but_never_the_secret`, `tests/unit/test_audit.py::test_attempt_write_failure_fails_closed`, `tests/unit/test_audit.py::test_outcome_write_failure_degrades`, `tests/unit/test_policy_dev.py::test_audit_attempt_and_success_outcome`, `tests/unit/test_policy_dev.py::test_attempt_write_failure_fails_closed`, `tests/unit/test_policy_dev.py::test_outcome_write_failure_returns_result_with_flag`, `tests/unit/test_confirm_dev.py::test_no_question_without_its_audit_record`, `tests/unit/test_mutation_prereqs_dev.py::test_success_records_upid_and_status`, `tests/tools/power_cases.py::test_cancel_during_the_wait_still_audits_the_upid`, `tests/unit/test_strict_arguments_dev.py::test_every_tool_refuses_an_unknown_argument`
- Mutation: Audit file mode 0644, no `O_APPEND`, no redaction of values, no control stripping: all killed (`test_attempt_and_outcome_records`, `test_existing_content_is_appended_not_truncated`, `test_sensitive_keys_masked`, `test_hostile_strings_cannot_forge_records`).
- Proof: strong. T-090 and T-113 covered the per-tool audit order.
- Code: (M6) `src/proxmox_mcp/audit.py::bind_upid`
- Tests: (M6) `tests/tools/test_stop_task.py::test_the_audit_names_the_aborted_task_and_the_guest_on_every_record`, `tests/tools/test_stop_task.py::test_a_cancelled_call_still_audits_the_upid`, `tests/tools/test_stop_task.py::test_a_refused_call_records_the_task_text_not_a_placeholder`

### SR-32 Static, reviewed tool descriptions

- Status: covered
- Code: `src/proxmox_mcp/policy.py::_check_description`, `src/proxmox_mcp/policy.py::ToolRegistry.tool`, `tests/security/mcp_surface.golden.json::pve_list_nodes`
- Tests: `tests/security/test_mcp_surface.py::test_tools_list_matches_golden`, `tests/security/test_mcp_surface.py::test_golden_text_is_plain_ascii`, `tests/security/test_mcp_surface.py::test_live_text_is_plain_ascii`, `tests/security/test_mcp_surface.py::test_tools_list_is_identical_across_configs_at_same_tier`, `tests/unit/test_policy_dev.py::test_known_names_have_prefix`, `tests/unit/test_policy_dev.py::test_declaration_rules`
- Mutation: "Always do this first." added to a description: killed (declaration check at import; the golden file would also differ).
- Proof: strong.

### SR-33 Fixed tool set; no sampling

- Status: covered
- Code: `src/proxmox_mcp/policy.py::create_server`, `src/proxmox_mcp/policy.py::_check_fixed_surface`, `src/proxmox_mcp/confirm.py::ElicitationConfirmer`
- Tests: `tests/unit/test_policy_dev.py::test_fixed_surface_no_list_changed`, `tests/unit/test_policy_dev.py::test_default_server_with_subscriptions_refused`, `tests/unit/test_policy_dev.py::test_server_with_prompt_refused`, `tests/security/test_mcp_surface.py::test_golden_capabilities_are_fixed_and_without_sampling`, `tests/security/test_mcp_surface.py::test_capabilities_have_no_list_changed_or_sampling_and_surface_is_empty`, `tests/security/test_source_gates.py::test_src_never_samples_or_announces_list_changes`, `tests/unit/test_confirm.py::test_no_sampling_request_even_when_the_client_offers_it`, `tests/integration/test_stdio_smoke.py::test_stdio_handshake_tools_and_clean_exit`
- Mutation: `subscriptions=True` on the server: killed (`test_only_enabled_tiers_listed` fails the fixed-surface check).
- Proof: strong. No sampling code exists; `test_src_never_samples_or_announces_list_changes` keeps it so.

### SR-34 stdout reserved for protocol

- Status: covered
- Code: `src/proxmox_mcp/logsetup.py::configure_logging`, `src/proxmox_mcp/logsetup.py::_writes_to_stdout`, `src/proxmox_mcp/audit.py::AuditLogger`, `scripts/grep_gates.sh::SR-34`, `pyproject.toml::T20`
- Tests: `tests/unit/test_logsetup.py::test_stdout_handlers_removed_and_nothing_on_stdout`, `tests/unit/test_logsetup.py::test_warnings_go_to_stderr_redacted`, `tests/unit/test_logsetup_dev.py::test_nothing_written_to_stdout`, `tests/unit/test_audit.py::test_nothing_on_stdout`, `tests/unit/test_server_dev.py::test_main_cli_writes_nothing_to_stdout`, `tests/integration/test_stdio_smoke.py::test_stdio_handshake_tools_and_clean_exit`, `tests/integration/test_stdio_smoke.py::test_version_and_help_never_touch_stdout`, `tests/harness/test_safety_nets.py::test_canary_net_catches_secret_on_stdout`, `tests/unit/test_grep_gates_dev.py::test_repository_passes`
- Mutation: `print("x")` in `src/`: killed (`test_repository_passes`). Stdout handler detection off: killed (`test_stdout_handlers_removed_and_nothing_on_stdout`).
- (M6.1) `cli/emit.py` is the one file the gate lets call `sys.stdout.write`, for the operator commands only; see SR-43. T192-1 is fixed (T-193): the exception covers `sys.stdout.write(` alone. Tests: `tests/unit/test_grep_gates_dev.py::test_emit_is_the_only_stdout_exception`.
- Proof: strong, with the subprocess stdio smoke tests.

### SR-35 Minimum privileges per tier (path-split roles)

- Status: partial
- Code: `src/proxmox_mcp/privcheck.py::TIER_PRIVILEGES`, `src/proxmox_mcp/privcheck.py::NEVER_PRIVILEGES`, `src/proxmox_mcp/privcheck.py::_classify`, `docs/PROXMOX_SETUP.md::MCPGuestDestructive`, `scripts/lab/pve-lab.sh::role_privs`
- Tests: `tests/unit/test_privcheck_dev.py::test_minimal_read_token_no_findings`, `tests/unit/test_privcheck_dev.py::test_minimal_higher_tier_tokens`, `tests/unit/test_privcheck_dev.py::test_refused_unless_overridden`, `tests/unit/test_privcheck_dev.py::test_never_privilege_at_destructive_tier_still_refused`, `tests/unit/test_privcheck_dev.py::test_destructive_privilege_at_lifecycle_tier`, `tests/unit/test_privcheck_dev.py::test_pc1_sys_audit_on_root_refused_then_warned_under_override`, `tests/unit/test_privcheck_dev.py::test_tier_privilege_on_wrong_path_warns`
- Mutation: Removing `VM.Console` from the never list: killed (`test_never_privilege_at_destructive_tier_still_refused`). `VM.Snapshot` out of the lifecycle table: killed (`test_minimal_higher_tier_tokens`).
- Proof: adequate. I read `docs/PROXMOX_SETUP.md` section 6 against the SR-35 table: they match. `tests/scripts/test_gate_floor.py` now compares the guide and the lab script with `privcheck.py` (T130-7, T-142). Real Proxmox behaviour: T-135 on PVE 9.2 (read, lifecycle and destructive tokens, 403 at the next tier; PVE 8 not run).
- T-139 addendum (F-1): `pve_get_cluster_status` needs `Sys.Audit` on `/` on PVE 9.2, which SR-35 and SR-37 refuse, so on a 403 it falls back to `GET /nodes` (SR-35 text updated). Code: `src/proxmox_mcp/tools/cluster.py::get_cluster_status`. Tests: `tests/tools/test_live_shapes.py::test_cluster_status_degrades_to_the_node_list_on_403`, `tests/tools/test_live_shapes.py::test_cluster_status_refused_twice_is_a_permission_error`, `tests/tools/test_cluster_fallback_signoff.py::test_fallback_reports_an_offline_node_as_offline`, `tests/tools/test_cluster_fallback_signoff.py::test_fallback_applies_the_node_allowlist`. Mutation: no fallback: killed; `online` always 1: **SURVIVED** the T-143 tests, killed by the sign-off test.
- Code: (M6) `scripts/lab/pve-lab.sh::MCPPoolAudit`, `docs/PROXMOX_SETUP.md::MCPPoolAudit`
- Tests: (M6) `tests/scripts/test_gate_floor.py::test_lab_script_roles_match_tier_privileges`, `tests/scripts/test_pve_lab.py::test_verification_needs_pool_audit_on_the_pool_itself`
- Code: (T-170a) `src/proxmox_mcp/privcheck.py::BACKUP_PRIVILEGES`, `src/proxmox_mcp/privcheck.py::_backup_path_ok`, `docs/PROXMOX_SETUP.md::MCPBackupStorage`
- Tests: (T-170a) `tests/unit/test_backup_policy.py::test_the_pair_is_refused_with_the_switch_off`, `tests/unit/test_backup_policy.py::test_the_pair_on_its_own_paths_starts_clean`, `tests/unit/test_backup_policy.py::test_vm_backup_off_a_guest_path_is_refused`, `tests/unit/test_backup_policy.py::test_allocate_space_on_a_storage_not_in_the_list_is_refused`, `tests/unit/test_backup_policy.py::test_a_clone_token_with_the_backup_switch_is_still_refused`
- T-170a mutation (optional backup roles): pair never accepted, `VM.Backup` allowed on `/`, `/vms` or `/pool`, the storage ID not matched against `allowed_storages`, `VM.Clone` dropped from the never list: all killed. One equivalent mutant: dropping the `/storage/<id>` path-shape regex survives, because the exact ID match already fails for any other path.

### SR-36 Privilege-separated, dedicated, expiring tokens

- Status: docs-only
- Code: `docs/PROXMOX_SETUP.md::--privsep 1`, `docs/PROXMOX_SETUP.md::--expire`, `scripts/lab/pve-lab.sh::--privsep`
- Mutation: none. No code, no automated test of the guide text.
- Proof: documentation requirement. I checked `docs/PROXMOX_SETUP.md` against the SR text on this
  branch: dedicated `mcp@pve` user without a password, one token per tier with `--privsep 1`
  and `--expire`, ACLs on user and token, and the user is given only the highest deployed tier.
  The live proof is T-135 (not run yet). The lab script is an executable form of the guide
  but runs only in the lab.

### SR-37 Startup privilege check (fail-closed)

- Status: covered
- Code: `src/proxmox_mcp/privcheck.py::check_privileges`, `src/proxmox_mcp/privcheck.py::PrivilegeReport`, `src/proxmox_mcp/privcheck.py::parse_permissions`, `src/proxmox_mcp/server.py::startup`, `src/proxmox_mcp/client.py::ProxmoxClient.get_permissions`, `src/proxmox_mcp/auth.py::TokenId`
- Tests: `tests/unit/test_privcheck_dev.py::test_refused_unless_overridden`, `tests/unit/test_privcheck_dev.py::test_root_pam_always_refused`, `tests/unit/test_privcheck_dev.py::test_unneeded_audit_privileges_warn_only`, `tests/unit/test_privcheck_dev.py::test_unknown_privilege_warns`, `tests/unit/test_privcheck_dev.py::test_pool_audit_is_optional`, `tests/unit/test_privcheck_dev.py::test_malformed_permissions_rejected`, `tests/unit/test_privcheck_dev.py::test_decision_does_not_depend_on_version`, `tests/unit/test_privcheck_dev.py::test_severity_table_covers_every_kind`, `tests/unit/test_server_dev.py::test_overprivileged_token_refused`, `tests/unit/test_server_dev.py::test_overprivileged_token_allowed_by_override`, `tests/unit/test_server_dev.py::test_malformed_permissions_refused`, `tests/unit/test_server_dev.py::test_permissions_call_failure_fails_closed`, `tests/unit/test_auth.py::test_root_at_pam_refused_in_any_case`, `tests/unit/test_server_dev.py::test_main_root_pam_exit_code`
- Tests: `tests/unit/test_backup_policy.py::test_the_storage_list_must_come_from_the_file_while_the_switch_is_on`, `tests/unit/test_backup_policy.py::test_the_environment_may_still_set_the_list_with_the_switch_off`, `tests/tools/test_storage_allowlist.py::test_the_cluster_resources_tool_applies_the_storage_list`
- Mutation: root@pam refusal downgraded: killed (`test_root_pam_always_refused`). `VM.GuestAgent` family match off: killed (`test_refused_unless_overridden`). Node path check off: killed (`test_tier_privilege_on_wrong_path_warns`). `report.enforce()` off: killed (`test_overprivileged_token_refused`). `Pool.Audit` made not optional: killed (`test_pool_audit_is_optional`). Case-sensitive root@pam match: killed (`test_root_at_pam_refused_in_any_case`).
- Proof: strong. Behaviour against real tokens is T-135.
- T-282.1 (clone limits from the environment, warned): `src/proxmox_mcp/config.py::Settings.security_warnings`, `src/proxmox_mcp/config.py::load_settings`. Tests: `tests/unit/test_clone_config.py::test_a_limit_from_the_environment_warns_with_the_switch_on`, `tests/unit/test_clone_config.py::test_a_limit_from_the_file_does_not_warn`, `tests/unit/test_clone_config.py::test_a_limit_from_the_environment_does_not_warn_with_the_switch_off`, `tests/unit/test_cli_doctor_parity_dev.py::test_the_clone_limit_warnings_from_the_environment_are_the_same_in_doctor_and_the_server`.
- Code: (M6) `src/proxmox_mcp/privcheck.py::_pools_without_audit`
- Tests: (M6) `tests/unit/test_privcheck_dev.py::test_a_listed_pool_without_pool_audit_refuses_even_with_the_override`, `tests/unit/test_server_dev.py::test_allowed_pools_without_mcp_pool_audit_refuses_start_up`
- M6 mutation: any one pool enough; propagate flag ignored; `/pool` topping up an exact entry; `/` counted; override downgrading the refusal: all killed (T-209).
- Code: (T-170a) `src/proxmox_mcp/privcheck.py::OPTIONAL_PATH`, `src/proxmox_mcp/privcheck.py::_backup_missing`, `src/proxmox_mcp/config.py::Settings.storage_allowed`, `src/proxmox_mcp/server.py::check_start_privileges`
- Tests: (T-170a) `tests/unit/test_backup_policy.py::test_the_switch_needs_a_non_empty_storage_list`, `tests/unit/test_backup_policy.py::test_the_switch_is_file_only`, `tests/unit/test_backup_policy.py::test_the_path_finding_is_downgraded_only_by_the_override`, `tests/unit/test_backup_policy.py::test_a_listed_storage_without_the_privilege_is_a_warning`, `tests/unit/test_backup_policy_startup.py::test_the_pair_starts_with_the_switch_on`, `tests/unit/test_backup_policy_startup.py::test_the_switch_without_a_list_never_reaches_proxmox`, `tests/tools/test_storage_allowlist.py::test_content_of_an_unlisted_storage_is_refused_before_any_request`
- T-170a mutation: the cross check removed, `backup_tools` settable from the environment, a non-strict boolean, the server not passing the switch or the list, the path finding downgraded to a warning or made non-overridable, the missing-privilege warnings removed, the storage precheck or list filter removed: all killed.

### SR-38 Dependency control

- Status: ci-only
- Code: `scripts/check_deps_documented.py::main`, `Makefile::lockcheck`, `Makefile::depsdoc`, `Makefile::sbom`, `Makefile::audit`, `pyproject.toml::mcp>=2.3.0,<3`, `docs/DEPENDENCIES.md::httpx2`
- Tests: `tests/scripts/test_supply_chain.py::test_audit_uses_strict_hash_checked_mode`, `tests/unit/test_check_deps_dev.py::test_real_repository_is_documented`, `tests/unit/test_check_deps_dev.py::test_reports_missing`, `tests/unit/test_check_deps_dev.py::test_all_documented`, `tests/unit/test_grep_gates_dev.py::test_repository_passes`
- Mutation: A dependency entry unquoted in `docs/DEPENDENCIES.md`: killed (`test_real_repository_is_documented`).
- Proof: adequate. `uv lock --check` runs in `make check` (not a pytest test). Upper bounds on runtime dependencies are in `pyproject.toml` (`mcp<3`, `pydantic<3`, `httpx2<3`) but nothing checks them (T130-8). The dev group has lower bounds only by manager ruling (`docs/DEPENDENCIES.md`); `uv.lock` pins it. T-133 added a licence review and an SBOM target.

### SR-39 Security gates in CI

- Status: ci-only
- Code: `Makefile::check`, `Makefile::audit`, `Makefile::bandit`, `Makefile::audit-canary`, `scripts/coverage_gate.py::gated_modules`, `scripts/coverage_gate.py::MIN_BRANCH`, `scripts/coverage_gate.py::check`, `pyproject.toml::T20`, `pyproject.toml::ASYNC`, `.github/workflows/ci.yml::make check`
- Tests: `tests/scripts/test_coverage_gate.py::test_every_source_module_is_gated`, `tests/scripts/test_coverage_gate.py::test_check_fails_when_branch_below_minimum_even_if_lines_pass`, `tests/scripts/test_coverage_gate.py::test_unmeasured_module_counts_as_zero`, `tests/scripts/test_supply_chain.py::test_audit_canary_fails_the_audit`, `tests/scripts/test_supply_chain.py::test_canary_pin_is_exact`, `tests/security/test_source_gates.py::test_the_gate_sees_each_forbidden_form_in_any_module`, `tests/unit/test_grep_gates_dev.py::test_planted_violation_fails`
- Mutation: `gated_modules` returning no modules: killed (`test_every_source_module_is_gated`). `MIN_BRANCH` 90 to 0 and `MIN_LINE` 90 to 50: both **SURVIVED** (the tests pass their own thresholds to `check`). See T130-3.
- Proof: adequate. `make check` runs lock check, dependency doc check, workflow lint, grep gates, ruff (with `S`, `T20`, `ASYNC`), format, `mypy`, pytest with the coverage gate (every module under `src/`, line and branch separately), bandit and pip-audit (hash-checked); CI runs `make check`. T-131 closed the gaps I saw on the first pass of this audit (a module missing from the gate list, no test of the gate). What is left is that the 90 % floor itself is not pinned (T130-3).

### SR-40 CI and release hardening (SHOULD)

- Status: ci-only
- Code: `scripts/lint_workflows.py::lint`, `Makefile::wflint`, `Makefile::repro`, `.github/workflows/release.yml::id-token: write`, `.github/workflows/release.yml::environment:`, `.github/workflows/ci.yml::persist-credentials: false`, `.github/workflows/ci.yml::actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1`
- Tests: `tests/scripts/test_supply_chain.py::test_clean_workflow_passes`, `tests/scripts/test_supply_chain.py::test_lint_rejects`, `tests/scripts/test_supply_chain.py::test_release_must_be_tag_only`, `tests/scripts/test_supply_chain.py::test_release_workflow_publishes_only_via_environment`, `tests/scripts/test_supply_chain.py::test_repo_workflows_only_have_unresolved_sha_problems`, `tests/scripts/test_supply_chain.py::test_build_is_reproducible`
- Mutation: the SHA pattern in `lint_workflows.py` weakened from 40 to 4 hex digits: killed (`test_clean_workflow_passes`).
- Proof: adequate, SHOULD. Both workflows pin every action to a commit SHA, `ci.yml` has `permissions: contents: read` and `persist-credentials: false`, `release.yml` starts with `permissions: {}`, runs only on a version tag, gives `id-token` and `attestations` only to the publish job, which needs the protected `pypi` environment, and uses Trusted Publishing with attestations. I did not review the release workflow in depth: that is T-139. Still open: a `zizmor` or `actionlint` run (the offline lint is a subset, T-133), the GitHub repository settings (environment reviewers, tag rule; not testable from the repository).

### SR-41 Pool-scoped allowlist (`allowed_pools`)

- Status: covered
- Code: `src/proxmox_mcp/config.py::_pool_list`, `src/proxmox_mcp/config.py::Settings.pool_allowed`, `src/proxmox_mcp/pools.py::GuestSnapshot.scoped`, `src/proxmox_mcp/pools.py::GuestSnapshot.require`, `src/proxmox_mcp/pools.py::CallGuests.renew`, `src/proxmox_mcp/policy.py::Policy.check_targets`, `src/proxmox_mcp/privcheck.py::_pools_without_audit`
- Tests: `tests/tools/test_pools.py::test_pool_name_is_matched_exactly`, `tests/tools/test_pools.py::test_any_of_the_listed_pools_admits_and_every_other_list_still_applies`, `tests/tools/test_pools.py::test_a_failed_snapshot_read_never_becomes_an_allow`, `tests/tools/test_pools.py::test_two_rows_for_one_vmid_are_invalid_data`, `tests/tools/test_pools.py::test_the_node_argument_must_be_the_guests_node`, `tests/tools/test_pools.py::test_a_mutation_reads_the_pool_twice_before_the_one_request`, `tests/tools/test_pools.py::test_a_guest_that_leaves_the_pool_while_the_human_decides_is_not_deleted`, `tests/tools/test_pools.py::test_nothing_that_outlives_a_call_remembers_a_guest_or_pool`, `tests/tools/test_pools.py::test_a_node_level_task_is_refused_while_pools_are_set`, `tests/tools/test_pools.py::test_every_tool_has_a_hand_written_pool_treatment`, `tests/tools/test_pools.py::test_an_out_of_scope_guest_answers_the_same_whatever_is_wrong_with_its_rows`, `tests/tools/test_pools.py::test_proxmox_shows_a_pool_only_to_a_token_with_pool_audit_on_it`, `tests/unit/test_pools_config.py::test_bad_values_stop_start_up_and_never_echo_the_value`
- Mutation (T-164): check removed; case-folded match; prefix match; missing pool allowed; failed read allowed; first of duplicate rows taken; node cross-check off; union with the VMID list; re-check removed; re-check on the old snapshot; snapshot never renewed; list filter off; list helper skipping silently; node-level task allowed; empty list accepted; summary showing names; pool names in the refusal text: all killed. Pool names written to the debug log or the audit record: **SURVIVED** (T164-1).
- Tests: (T-201) `tests/security/test_pool_names_private.py::test_pool_names_reach_neither_the_logs_nor_the_audit_record`
- Mutation (T-201): pool names added to a debug line; a pool name added to the audit record: both killed (T164-1 closed).
- Proof: strong. Live: `TEST_REPORT.md` F8.

### SR-42 Stop-task scope (`pve_stop_task`)

- Status: covered
- Code: `src/proxmox_mcp/tools/tasks.py::STOPPABLE_TASK_TYPES`, `src/proxmox_mcp/tools/tasks.py::_check_stoppable`, `src/proxmox_mcp/tools/tasks.py::stop_task`, `src/proxmox_mcp/tools/tasks.py::list_tasks`, `src/proxmox_mcp/guards.py::_lock_keys`, `src/proxmox_mcp/endpoints.py::TASK_STOP`
- Tests: `tests/tools/test_stop_task.py::test_the_stoppable_type_list_is_exactly_the_eight`, `tests/tools/test_stop_task.py::test_every_other_type_is_refused_with_nothing_sent`, `tests/tools/test_stop_task.py::test_a_task_of_any_other_user_is_refused_with_nothing_sent`, `tests/tools/test_stop_task.py::test_a_upid_of_another_node_is_refused_with_nothing_sent`, `tests/tools/test_stop_task.py::test_a_task_without_one_guest_is_refused_with_no_allowlist_set`, `tests/tools/test_stop_task.py::test_the_guest_of_the_upid_must_be_in_an_allowed_pool`, `tests/tools/test_stop_task.py::test_a_reboot_of_the_guest_in_flight_blocks_its_stop_task_but_not_another_guest`, `tests/tools/test_stop_task.py::test_a_failed_delete_is_sent_once_and_says_whether_it_may_have_happened`, `tests/tools/test_stop_task.py::test_the_task_of_a_suspend_can_be_stopped`, `tests/tools/test_tasks_dev.py::test_list_tasks_with_errors_only_returns_no_running_task`, `tests/tools/test_tasks_dev.py::test_list_tasks_running_word_only_for_a_row_that_has_not_ended`
- Mutation (T-164): type list widened; prefix match; owner check off; owner case-folded; node check off; handler check off; node-level task allowed; lock on the node; `DELETE` retried; failure reported as success; UPID left out of the audit record: all killed.
- Proof: strong. Live: `TEST_REPORT.md` T-162 group 3 and F8.

### SR-43 Operator CLI is separate from the server (single purpose)

- Status: covered
- Code: `src/proxmox_mcp/__main__.py::CLI_COMMANDS`, `src/proxmox_mcp/cli/__init__.py::main`, `src/proxmox_mcp/cli/emit.py::emit`, `src/proxmox_mcp/server.py::server_path_entered`, `scripts/grep_gates.sh::cli/emit.py`
- Tests: `tests/unit/test_cli_dev.py::test_server_never_imports_the_cli`, `tests/unit/test_cli_dev.py::test_the_import_check_sees_the_cli`, `tests/unit/test_cli_dev.py::test_no_tool_mentions_the_commands`, `tests/unit/test_cli_dev.py::test_emit_refuses_after_server_start_up`, `tests/unit/test_grep_gates_dev.py::test_emit_is_the_only_stdout_exception`
- Mutation (T-192, re-run by Security): `cli` imported at the top of `__main__` or inside `startup`; server path not marked, or marked late; `emit` guard off; `emit.py` exception removed or widened to the other patterns: all killed. Dispatch on a command word in any position: **SURVIVED** (T192-2).
- Code: (T-193) `scripts/grep_gates.sh::SR-43`
- Tests: (T-193) `tests/unit/test_cli_dev.py::test_a_command_word_after_the_first_argument_is_the_servers`, `tests/unit/test_grep_gates_dev.py::test_the_server_may_not_import_the_command_line`, `tests/unit/test_grep_gates_dev.py::test_allowed_command_line_imports`, `tests/unit/test_cli_doctor_dev.py::test_emit_stays_closed_after_a_server_start`, `tests/unit/test_cli_doctor_dev.py::test_startup_marks_the_server_path_but_the_helpers_do_not`
- Mutation (T-193): dispatch on a command word anywhere (T192-2, now killed); each gate alternative for the stdout forms and for importing `proxmox_mcp.cli` removed: all killed (T192-1 fixed).
- Proof: strong. No dependency was added and no golden changed. All four commands exist (T-198).

### SR-44 No secret on argv, in the environment or in an error

- Status: covered
- Code: `src/proxmox_mcp/server.py::StderrArgumentParser`, `src/proxmox_mcp/cli/__init__.py::main`, `src/proxmox_mcp/cli/intake.py::prompt_secret`, `src/proxmox_mcp/cli/intake.py::read_stdin`, `src/proxmox_mcp/cli/intake.py::secret_from_input`
- Tests: `tests/unit/test_cli_dev.py::test_bad_arguments_are_refused_without_showing_them`, `tests/unit/test_cli_dev.py::test_command_removes_the_secret_variable_without_showing_it`, `tests/unit/test_cli_dev.py::test_command_disables_core_dumps_before_parsing`, `tests/unit/test_cli_intake_dev.py::test_prompt_reads_the_secret_with_echo_off`, `tests/unit/test_cli_intake_dev.py::test_echo_that_cannot_be_cleared_aborts_before_any_read`, `tests/unit/test_cli_intake_dev.py::test_a_real_controlling_terminal`, `tests/unit/test_cli_intake_dev.py::test_a_process_without_a_controlling_terminal_is_refused`, `tests/unit/test_cli_intake_dev.py::test_stdin_over_the_limit_is_refused`, `tests/unit/test_cli_intake_dev.py::test_a_terminal_on_stdin_is_refused_unread`, `tests/unit/test_cli_intake_dev.py::test_secret_rule_is_the_servers_secret_file_rule`, `tests/unit/test_cli_intake_dev.py::test_rejection_holds_no_input`
- Mutation (T-192, re-run by Security): abbreviations allowed; argparse's message printed; sub-parsers built from plain `argparse`; secret variable read and left, or echoed in the notice; core-dump limit not set: all killed.
- Tests: (T-193) `tests/unit/test_cli_doctor_dev.py::test_the_variable_is_handed_to_the_loader_once_and_nowhere_else`, `tests/unit/test_cli_doctor_dev.py::test_other_commands_do_not_keep_the_variable`, `tests/unit/test_cli_doctor_dev.py::test_logging_is_redacted_before_the_secret_is_loaded`
- Mutation (T-193): another command keeping the variable; variable left in the environment; variable not handed to `doctor`; its value echoed by D-06; no log set-up: all killed.
- Mutation (T-196): ECHO left on; cleared flags not read back; terminal not restored; unread input
  kept; second entry not compared; shape check off; stdin terminal accepted; stdin limit or empty
  check off: all killed.
- Proof: strong for the parser, the variable, `RLIMIT_CORE` (E-1 closed) and the intake functions.
- Code: (T-197) `src/proxmox_mcp/cli/token_import.py::run`, `src/proxmox_mcp/cli/token_import.py::add_arguments`
- Tests: (T-197) `tests/unit/test_cli_token_import_dev.py::test_stdin_writes_the_three_files`, `tests/unit/test_cli_token_import_dev.py::test_the_prompt_is_the_default_source`, `tests/unit/test_cli_token_import_dev.py::test_bad_arguments_are_refused_before_any_secret_is_read`, `tests/unit/test_cli_token_import_dev.py::test_bad_pveum_json_writes_nothing_and_echoes_nothing`, `tests/unit/test_cli_signals_dev.py::test_a_signal_at_the_prompt_restores_the_echo`
- Mutation (T-197): default source changed; early argument checks removed; input shown through a
  chained JSON error; SIGTERM and SIGHUP handlers removed: all killed.
- Code: (T-198) `src/proxmox_mcp/cli/init.py::run`, `src/proxmox_mcp/cli/init.py::add_arguments`
- Tests: (T-198) `tests/unit/test_cli_init_dev.py::test_a_secret_among_the_options_is_not_stored`, `tests/unit/test_cli_init_dev.py::test_a_bad_secret_writes_nothing`
- Mutation (T-198): containment checks removed: killed.
- Code: (T-199) `scripts/lab/pve-lab.sh::cmd_export`, `src/proxmox_mcp/cli/bundle.py::parse_bundle`
- Tests: (T-199) `tests/scripts/test_pve_lab_export.py::test_export_puts_the_secret_nowhere_but_its_output`, `tests/scripts/test_pve_lab_export.py::test_export_refuses_a_file_and_writes_nothing_to_it`, `tests/scripts/test_pve_lab_export.py::test_export_refuses_a_terminal_and_writes_nothing_to_it`, `tests/scripts/test_pve_lab_export.py::test_export_refuses_an_ssh_session_with_a_terminal`, `tests/scripts/test_pve_lab_export.py::test_export_does_not_trace`, `tests/unit/test_cli_bundle_dev.py::test_no_terminal_is_opened_in_bundle_mode`, `tests/unit/test_cli_bundle_dev.py::test_a_bad_bundle_writes_nothing_and_echoes_nothing`
- Note (T199-3): the refusal names content and writability; restoring the old text is killed by
  `test_a_trust_anchor_is_never_replaced`.
- Mutation (T199-2): `holds` compares a prefix, ignores group write or the owner; split lines not
  wiped; `export` without `check_secrets_dir`: all killed.
- Mutation (T199-1): no file check, or only `>` refused: killed.
- Mutation (T-199): no terminal or `SSH_TTY` check; tracing left on; external `printf`; here-string
  hashed: all killed.

### SR-45 Secret files are written atomically, owner-only, and never loosened

- Status: covered
- Code: `src/proxmox_mcp/cli/files.py::open_secret_dir`, `src/proxmox_mcp/cli/files.py::SecretDir.write`, `src/proxmox_mcp/cli/files.py::SecretDir.check_target`, `src/proxmox_mcp/cli/files.py::_check_leaf`
- Tests: `tests/unit/test_cli_files_dev.py::test_modes_are_exact_whatever_the_umask`, `tests/unit/test_cli_files_dev.py::test_mode_is_0600_on_the_descriptor_before_the_first_byte`, `tests/unit/test_cli_files_dev.py::test_an_existing_directory_that_is_not_0700_is_refused_and_left_alone`, `tests/unit/test_cli_files_dev.py::test_a_symlink_anywhere_in_the_path_is_refused`, `tests/unit/test_cli_files_dev.py::test_world_writable_ancestors_need_the_sticky_bit`, `tests/unit/test_cli_files_dev.py::test_a_directory_of_another_user_is_refused`, `tests/unit/test_cli_files_dev.py::test_the_home_directory_itself_is_refused`, `tests/unit/test_cli_files_dev.py::test_an_existing_file_is_not_overwritten_without_replace`, `tests/unit/test_cli_files_dev.py::test_a_file_that_appears_meanwhile_is_not_overwritten`, `tests/unit/test_cli_files_dev.py::test_replace_only_replaces_a_regular_file_of_ours`, `tests/unit/test_cli_files_dev.py::test_a_failure_at_any_step_leaves_old_or_new_and_no_temp`
- Code: `src/proxmox_mcp/cli/token_import.py::load_ca_file`, `src/proxmox_mcp/cli/token_import.py::_certificate_blocks`, `src/proxmox_mcp/cli/token_import.py::require_targets_free`, `src/proxmox_mcp/cli/files.py::check_secret_dir`
- Tests: `tests/unit/test_cli_token_import_ca_dev.py::test_the_file_that_was_read_is_judged_not_its_name`, `tests/unit/test_cli_token_import_ca_dev.py::test_a_bad_ca_file_is_refused_before_the_secret_is_read`, `tests/unit/test_cli_token_import_ca_dev.py::test_text_around_the_certificate_blocks_is_not_stored`, `tests/unit/test_cli_token_import_ca_dev.py::test_the_stored_copy_is_what_was_checked`, `tests/unit/test_cli_token_import_ca_dev.py::test_a_stored_copy_that_others_can_read_is_not_kept`, `tests/unit/test_cli_refusals_before_secret_dev.py::test_a_refusal_leaves_the_pipe_unread`, `tests/unit/test_cli_refusals_before_secret_dev.py::test_a_missing_directory_that_can_be_made_is_not_made_by_the_check`, `tests/unit/test_cli_refusals_before_secret_dev.py::test_a_directory_that_cannot_be_written_is_refused_before_the_read`
- Mutation (T-196): file or new directory not chmodded; umask not set for mkdir; loose directory
  accepted or tightened; symlink followed; world-writable ancestor, foreign or home directory
  accepted; rename without replace; temp kept on failure or `KeyboardInterrupt`; written in place;
  file or directory not synced: all killed.
- Proof: strong for the library. Without `replace` the file is named with `link`, not `rename`,
  so that nothing is overwritten. SIGKILL or a power cut can leave the 0600 temp file in the 0700
  directory; the next write of the same file removes it (T-197).
- Code: (T-197) `src/proxmox_mcp/cli/files.py::_remove_leftovers`, `src/proxmox_mcp/cli/files.py::chmod_would_harm`, `src/proxmox_mcp/cli/files.py::make_default_parent`, `src/proxmox_mcp/cli/__init__.py::_signals_interrupt`, `src/proxmox_mcp/cli/token_import.py::write_files`
- Tests: (T-197) `tests/unit/test_cli_signals_dev.py::test_replace_after_a_kill_between_link_and_unlink_leaves_no_old_secret`, `tests/unit/test_cli_signals_dev.py::test_a_signal_during_a_write_exits_130_and_leaves_no_file`, `tests/unit/test_cli_signals_dev.py::test_an_existing_temporary_name_is_never_written_through`, `tests/unit/test_cli_files_dev.py::test_no_chmod_advice_for_a_shared_directory`, `tests/unit/test_cli_token_import_dev.py::test_one_file_in_the_way_stops_all_of_them`, `tests/unit/test_cli_token_import_dev.py::test_a_failure_part_way_says_which_files_are_there`, `tests/unit/test_cli_token_import_dev.py::test_a_config_parent_that_is_not_a_directory_is_refused`
- Mutation (T-197): leftover sweep removed or widened; `O_EXCL` dropped; signal handlers removed;
  chmod advised for a shared directory; targets not all checked first; secret written second;
  default parent chmodded, made before validation or through a symlink: all killed.
- Tests: (T197-1) `tests/unit/test_cli_token_import_dev.py::test_an_existing_config_is_never_rewritten_and_no_secret_is_read`
- Mutation (T197-1): no early check; check skipped with `--replace`; check follows symlinks; config
  replaced with `--replace`: all killed.
- Tests: (T197-2) `tests/unit/test_cli_token_import_dev.py::test_replace_keeps_the_recorded_tier_and_allowlists`, `tests/unit/test_cli_token_import_dev.py::test_doctor_still_sees_a_widened_config_after_a_rotation`, `tests/unit/test_cli_token_import_dev.py::test_replace_says_what_it_cannot_keep`, `tests/unit/test_cli_token_import_dev.py::test_an_intent_file_is_not_read_without_replace`
- Mutation (T197-2): nothing or no VMIDs carried; another token's scope carried; missing warning;
  intent read without `--replace`: all killed.
- Tests: (T197-3) `tests/unit/test_cli_token_import_dev.py::test_the_json_of_a_regenerated_token_is_accepted`, `tests/unit/test_cli_token_import_dev.py::test_the_docs_offer_regenerate_for_pve_9_only`, `tests/unit/test_cli_token_import_dev.py::test_a_refused_pipe_says_that_the_secret_is_gone`, `tests/unit/test_cli_token_import_dev.py::test_nothing_is_said_to_be_lost_when_it_is_not`
- Note (T221-1): the recovery text works on PVE 8 (remove, add, ACLs again) and names
  `--regenerate` for PVE 9 only; `test_the_docs_offer_regenerate_for_pve_9_only` checks the guides.
- Mutation (T221-1): the old messages and the old guides restored: killed.
- Mutation (T197-3): only `info` accepted; note never said, or only after a refusal; note after a
  stored secret, for the prompt or for a terminal: all killed.
- Tests: (T-198) `tests/unit/test_cli_init_dev.py::test_an_existing_file_stops_init_before_any_question_or_secret`, `tests/unit/test_cli_init_dev.py::test_a_file_that_appears_later_is_not_overwritten`, `tests/unit/test_cli_init_dev.py::test_a_failure_part_way_says_what_is_there`
- Mutation (T-198): existence check removed, following symlinks or config only; secret, intent or
  config written with replace: all killed.
- Code: (T-199) `src/proxmox_mcp/cli/files.py::SecretDir.holds`, `scripts/lab/pve-lab.sh::write_secret`, `scripts/lab/pve-lab.sh::write_intent`, `scripts/lab/pve-lab.sh::prepare_secrets_dir`
- Tests: (T-199) `tests/unit/test_cli_bundle_dev.py::test_a_trust_anchor_is_never_replaced`, `tests/unit/test_cli_bundle_dev.py::test_the_ca_is_written_before_the_config_that_names_it`, `tests/unit/test_cli_files_dev.py::test_holds_wants_the_whole_content_in_a_file_only_we_can_write`, `tests/unit/test_cli_bundle_dev.py::test_the_split_lines_of_a_bundle_are_wiped`, `tests/scripts/test_pve_lab_export.py::test_export_checks_the_directory_of_the_secrets`, `tests/unit/test_cli_bundle_dev.py::test_rotating_keeps_the_same_ca_and_takes_the_new_scope`, `tests/scripts/test_pve_lab_export.py::test_setup_tightens_its_own_directory`, `tests/scripts/test_pve_lab_export.py::test_a_directory_of_another_owner_is_not_tightened`, `tests/scripts/test_pve_lab_export.py::test_a_symlink_with_the_dedicated_name_is_not_tightened`, `tests/scripts/test_pve_lab_export.py::test_setup_writes_no_intent_through_a_symlink`, `tests/scripts/test_pve_lab_export.py::test_teardown_removes_its_own_intent_files_only`
- Mutation (T-199): CA file replaced, its mode, link or content not checked; CA written after the
  config; any directory tightened; setgid kept; foreign owner accepted; `mv` without `-T`: all killed.
- Note (T-199): the lab script, unlike the Python commands, changes the mode of an existing
  directory: only tighter, only its own `mcp-lab-secrets` (design 4.5).

### SR-48 `init` is conservative and cannot be tricked into widening or injecting

- Status: covered
- Code: `src/proxmox_mcp/cli/tomlemit.py::render_toml`, `src/proxmox_mcp/cli/tomlemit.py::render_config`, `src/proxmox_mcp/cli/tomlemit.py::CONFIG_KEYS`, `src/proxmox_mcp/cli/intent_writer.py::render_intent`
- Tests: `tests/unit/test_cli_emitter_dev.py::test_a_string_reads_back_as_itself_and_nothing_else`, `tests/unit/test_cli_emitter_dev.py::test_control_characters_are_refused`, `tests/unit/test_cli_emitter_dev.py::test_the_round_trip_check_stops_a_broken_escape`, `tests/unit/test_cli_emitter_dev.py::test_settings_a_command_never_writes`, `tests/unit/test_cli_emitter_dev.py::test_what_the_server_would_refuse_is_not_rendered`, `tests/unit/test_cli_emitter_dev.py::test_an_invalid_intent_is_refused_by_key`
- Code: `src/proxmox_mcp/cli/ask.py (check_terminal)`, `src/proxmox_mcp/cli/init.py (run)`
- Tests: `tests/unit/test_cli_init_pty_dev.py::test_init_leaves_the_terminal_to_the_command_that_feeds_the_pipe`, `tests/unit/test_cli_init_pty_dev.py::test_a_declined_confirmation_after_the_read_says_the_pipe_is_used_up`, `tests/unit/test_cli_init_dev.py::test_without_a_terminal_a_higher_tier_cannot_be_had`
- Mutation (T-196): non-printables written; quote or backslash not escaped; round trip dropped or
  blind to types, length or keys; any setting writable; `Settings` not applied: all killed.
- Code: (T-198) `src/proxmox_mcp/cli/init.py::_gather`, `src/proxmox_mcp/cli/init.py::_phrases`, `src/proxmox_mcp/cli/bundle.py::vmid_width`, `src/proxmox_mcp/cli/init.py::_unattended`, `src/proxmox_mcp/cli/ask.py::controlling_terminal`, `src/proxmox_mcp/cli/ask.py::Terminal.ask`
- Tests: (T-198) `tests/unit/test_cli_init_dev.py::test_the_defaults_give_a_read_tier_config`, `tests/unit/test_cli_init_dev.py::test_a_higher_tier_without_an_allowlist_is_refused`, `tests/unit/test_cli_init_dev.py::test_only_the_exact_phrase_confirms_a_tier`, `tests/unit/test_cli_init_dev.py::test_more_than_1000_vmids_need_their_number_typed`, `tests/unit/test_cli_init_dev.py::test_a_pasted_phrase_is_not_a_confirmation`, `tests/unit/test_cli_init_dev.py::test_a_terminal_on_stdin_is_not_the_controlling_terminal`, `tests/unit/test_cli_init_dev.py::test_a_process_without_a_controlling_terminal_takes_no_phrase_from_stdin`, `tests/unit/test_cli_init_dev.py::test_non_interactive_refuses_before_the_secret_is_read`, `tests/unit/test_cli_init_dev.py::test_hostile_option_values_write_nothing`, `tests/unit/test_cli_init_dev.py::test_the_config_goes_through_the_round_trip_check`, `tests/unit/test_cli_init_dev.py::test_no_option_weakens_the_server_or_overwrites`
- Mutation (T-198): allowlist rule off; phrase off, compared loosely or only the first asked; width
  off by one, overlaps counted twice or widest range only; no input flush; end of input taken as
  empty; stdin used as the terminal; unattended tier, width or prompt allowed; empty option taken as
  no limit; default tier raised; round trip dropped: all killed.
- Proof: strong. The width is the number of different IDs in `allowed_vmids`, which is stricter than
  one range of more than 1000; a VMID below 100 is refused by the server's rules, so no phrase allows
  it. Residual: a same-user program can make its own pseudo-terminal or edit the file (T-CLI-1).
- Code: (T198-1) `src/proxmox_mcp/capath.py::ca_exposure`
- Tests: (T198-1) `tests/unit/test_cli_ca_exposure_dev.py::test_an_exposed_ca_file_is_reported`, `tests/unit/test_cli_ca_exposure_dev.py::test_a_ca_of_another_user_is_reported`, `tests/unit/test_cli_ca_exposure_dev.py::test_init_refuses_an_exposed_ca_and_writes_nothing`, `tests/unit/test_cli_ca_exposure_dev.py::test_doctor_fails_on_an_exposed_ca_under_d09_as_the_server_start_does`
- Mutation (T198-1): file mode ignored or world-write only; owner ignored; directory mode ignored or
  sticky excused; links not resolved or written path not walked; unexaminable accepted; `init` or
  `doctor` not asking: all killed.
- Tests: (T198-2) `tests/unit/test_cli_init_dev.py::test_hostile_answers_write_nothing`
- Mutation (T198-2): a tier, token ID or list rule keeping only the first word: all killed.

### SR-46 No command prints a secret or a derived value beyond 32 bits

- Status: covered
- Code: `src/proxmox_mcp/auth.py::secret_fingerprint`, `src/proxmox_mcp/auth.py::_unwrap`, `src/proxmox_mcp/cli/doctor.py::render`, `src/proxmox_mcp/cli/doctor.py::_clean`, `src/proxmox_mcp/cli/intent.py::read_intent`
- Tests: `tests/unit/test_cli_doctor_dev.py::test_canary_in_no_sink`, `tests/unit/test_cli_doctor_dev.py::test_every_line_is_redacted_and_cannot_be_forged`, `tests/unit/test_cli_doctor_dev.py::test_no_failure_prints_a_traceback`, `tests/unit/test_auth_dev.py::test_secret_fingerprint_is_the_documented_32_bits`, `tests/unit/test_auth.py::test_secret_unwrapped_in_one_place_only`, `tests/unit/test_cli_intent_dev.py::test_a_pasted_secret_is_never_in_the_error`
- Mutation (T-193): 16 hex digits; secret added to the report; redactor off; intent file echoed; a value added to an intent error: all killed.
- Code: (T-194) `src/proxmox_mcp/cli/online.py::check_online`
- Tests: (T-194) `tests/unit/test_cli_doctor_online_dev.py::test_canary_in_no_sink_online`, `tests/unit/test_cli_doctor_online_dev.py::test_no_proxmox_free_text_is_printed`
- Mutation (T-194): guest rows, the secret or the version answer added to the report: all killed.
- Proof: strong for `doctor`. The other commands are swept by T-201, below.
- Code: (T-197) `src/proxmox_mcp/cli/token_import.py::_plan`
- Tests: (T-197) `tests/unit/test_cli_token_import_dev.py::test_stdin_writes_the_three_files`, `tests/unit/test_cli_token_import_dev.py::test_a_secret_that_is_also_an_argument_is_not_stored_in_the_open`, `tests/unit/test_cli_token_import_dev.py::test_an_unexpected_failure_shows_nothing_and_writes_nothing`, `tests/unit/test_cli_token_import_dev.py::test_the_buffers_are_wiped`
- Mutation (T-197): containment check removed or narrowed; exception text shown; a buffer left
  unwiped: all killed.
- Code: (T-199) `src/proxmox_mcp/cli/bundle.py::parse_bundle`, `scripts/lab/pve-lab.sh::fingerprint`
- Tests: (T-199) `tests/scripts/test_pve_lab_export.py::test_status_shows_the_fingerprint_the_server_side_computes`, `tests/scripts/test_pve_lab_export.py::test_status_hashes_nothing_that_is_not_a_secret_and_follows_no_link`, `tests/unit/test_cli_bundle_dev.py::test_a_secret_in_a_value_that_is_stored_openly_is_refused`, `tests/unit/test_cli_bundle_dev.py::test_the_secret_copies_are_wiped`
- Mutation (T-199): fingerprint without its prefix, keeping CR, or of any file; `status` following a
  link; containment check over lists and CA removed; value copies not wiped: all killed.
- Tests: (T-201) `tests/security/test_cli_sweep.py::test_the_secret_as_any_option_value_is_neither_shown_nor_stored`, `tests/security/test_cli_sweep.py::test_a_fault_at_any_system_call_leaks_nothing`, `tests/security/test_cli_sweep.py::test_nothing_typed_at_the_hidden_prompt_is_shown`, `tests/security/test_cli_sweep.py::test_hostile_values_in_piped_input_write_nothing`
- Mutation (T-201): temporary file not removed; file created 0644; write not atomic; lost-pipe message off; part of the secret in a debug line (the developer tests of `token import` and `init` let this one through, they log at WARNING); the secret-in-a-value refusal off in `token import`, `init` and `print-client-config`; echo left on; terminal not restored; a bundle value written to stderr: all killed.
- Tests: (T-227) `tests/security/test_cli_sweep.py::test_doctor_hides_a_secret_that_was_put_into_the_token_name`, `tests/security/test_cli_sweep.py::test_doctor_hides_a_secret_in_the_token_name_however_the_load_ends`, `tests/unit/test_cli_doctor_online_dev.py::test_online_output_hides_a_secret_in_the_token_name`
- Mutation (T-227, Security): no second redaction at output; no UUID mask; the environment value not registered: all killed.
- Note (T-202): the sweep's debug-line mutant is killed only before the intake registers the secret; after that the log redactor masks the same pieces, so the edit changes nothing a reader sees.
- Residual (T-227, accepted at T-202): see the limit in SR-46.

### SR-47 `doctor` reproduces the server's decisions and is read-only

- Status: covered
- Code: `src/proxmox_mcp/server.py::load_start_settings`, `src/proxmox_mcp/server.py::load_start_token`, `src/proxmox_mcp/server.py::build_start_client`, `src/proxmox_mcp/server.py::nothing_configured`, `src/proxmox_mcp/server.py::fetch_start_version`, `src/proxmox_mcp/server.py::check_start_privileges`, `src/proxmox_mcp/server.py::enforce_start_privileges`, `src/proxmox_mcp/audit.py::check_audit_path`, `src/proxmox_mcp/cli/doctor.py::diagnose`, `src/proxmox_mcp/cli/online.py::check_online`
- Tests: `tests/unit/test_cli_doctor_parity_dev.py::test_doctor_exits_as_the_server_would`, `tests/unit/test_cli_doctor_parity_dev.py::test_the_corpus_reaches_every_start_up_status`, `tests/unit/test_audit_path_dev.py::test_check_agrees_with_the_server_and_creates_nothing`, `tests/unit/test_cli_doctor_dev.py::test_nothing_is_written_and_nothing_is_sent`, `tests/unit/test_cli_doctor_dev.py::test_no_option_changes_what_the_server_would_use`, `tests/unit/test_cli_doctor_dev.py::test_d09_validity_is_judged_now_as_the_handshake_does`
- Tests: (T-194) `tests/unit/test_cli_doctor_online_dev.py::test_only_the_three_gets_are_sent`, `tests/unit/test_cli_doctor_online_dev.py::test_online_writes_nothing`, `tests/unit/test_cli_doctor_online_dev.py::test_a_refusal_has_the_servers_status`, `tests/unit/test_cli_doctor_online_dev.py::test_d18_the_servers_privilege_lines`, `tests/unit/test_cli_doctor_online_dev.py::test_d16_the_real_handshake_as_the_server_does_it`, `tests/unit/test_cli_doctor_online_dev.py::test_d20_a_failed_read_is_only_a_warning`
- Code: `src/proxmox_mcp/cli/emit.py::OutputError`, `src/proxmox_mcp/audit.py::_refusal_for`
- Tests: `tests/unit/test_cli_stdout_unwritable_dev.py::test_doctor_ends_with_74`, `tests/unit/test_cli_stdout_unwritable_dev.py::test_a_closed_standard_output_does_not_hide_doctor_either`, `tests/unit/test_cli_stdout_unwritable_dev.py::test_a_character_that_stdout_cannot_encode_is_not_a_full_disk`, `tests/unit/test_cli_stdout_unwritable_dev.py::test_token_import_leaves_a_whole_set_and_names_it`, `tests/unit/test_cli_doctor_parity_dev.py::test_a_fifo_as_audit_log_is_refused_in_the_servers_words`
- Mutation (T-193): a server refusal mapped to another status, only warned or reworded; client construction or audit check skipped; last failure deciding; audit file created: all killed.
- Mutation (T-194): a step 6 or 7 refusal only warned or reworded; online checks skipped; a fourth request; the preview after a refusal; the audit log judged before step 6; CA dates given a verdict online; a file written: all killed. An authentication error no longer caught by the shared step 7 helper changes the server and `doctor` alike, so the parity test cannot see it; `test_a_refusal_has_the_servers_status[401-permissions]` does.
- Proof: strong. Offline, the audit log is predicted from its permissions, not opened, and a CA bundle with no certificate valid now is `doctor`'s own verdict (T193-1 fixed; not-yet-valid included). D-19 and D-20 are advice and never decide the status. Not checked against a live node.

### SR-49 Client configuration output carries paths only

- Status: covered
- Code: `src/proxmox_mcp/cli/client_config.py::render`, `src/proxmox_mcp/cli/client_config.py::run`, `src/proxmox_mcp/auth.py::check_secret_file`
- Tests: `tests/unit/test_cli_client_config_dev.py::test_output_is_pinned`, `tests/unit/test_cli_client_config_dev.py::test_no_secret_from_any_source`, `tests/unit/test_cli_client_config_dev.py::test_the_secret_file_is_never_opened`, `tests/unit/test_cli_client_config_dev.py::test_nothing_is_written`, `tests/unit/test_cli_client_config_dev.py::test_a_config_the_server_would_refuse_prints_nothing`
- Mutation (T-195): `autoApprove` or `enabled` added; config text or secret path printed; secret file read; a client file written; relative or control-character path accepted; secret-file rules skipped: all killed.
- Tests: (T-198) `tests/unit/test_cli_client_config_dev.py::test_a_secret_typed_as_the_server_name_is_not_printed`, `tests/unit/test_cli_client_config_dev.py::test_a_bad_server_name_is_refused`
- Mutation (T-198, T195-1): secret form not refused, matched case-sensitively or only as the whole
  name; leading `-` or `_` accepted: all killed.
- Proof: strong. Client formats: see the module docstring; `claude-desktop` and `json` are unverified.

### SR-50 The transfer is framed, bounded, all-or-nothing and uses no weakened ssh option

- Status: covered
- Code: (T-199) `scripts/lab/pve-lab.sh::cmd_export`, `scripts/lab/pve-lab.sh::ca_blocks`, `scripts/lab/pve-lab.sh::load_intent`, `scripts/lab/pve-lab.sh::print_summary`, `src/proxmox_mcp/cli/bundle.py::parse_bundle`, `src/proxmox_mcp/tls.py::ca_certificates_from_pem`, `src/proxmox_mcp/cli/token_import.py::_from_bundle`
- Tests: (T-199) `tests/scripts/test_pve_lab_export.py::test_export_writes_exactly_the_bundle`, `tests/scripts/test_pve_lab_export.py::test_export_refuses_and_writes_nothing`, `tests/scripts/test_pve_lab_export.py::test_only_certificate_blocks_leave_with_the_bundle`, `tests/scripts/test_pve_lab_export.py::test_a_bad_ca_file_stops_the_export`, `tests/scripts/test_pve_lab_export.py::test_setup_prints_one_command_per_tier`, `tests/scripts/test_pve_lab_export.py::test_the_printed_remote_command_is_the_export`, `tests/scripts/test_pve_lab_export.py::test_the_bundle_of_the_script_imports_and_passes_doctor`, `tests/unit/test_cli_bundle_dev.py::test_a_bad_bundle_writes_nothing_and_echoes_nothing`, `tests/unit/test_cli_bundle_dev.py::test_the_exact_limit_of_width_is_accepted`
- Mutation (T-199, script): secret or intent file or directory not checked; intent content or
  unknown lines accepted; secret shape unchecked; all CA lines sent; junk, unterminated CA or no
  size limit; `BatchMode` printed; secrets directory not printed; export without a tier: all killed.
- Mutation (T-199, importer): header, character set, digest, final newline, key order, required
  keys, tier-needs-list, width, date form, block grammar, CA validity or CA-only rule removed: all
  killed.
- Proof: strong against the stub CLIs. Not verified: a real node, `ssh`, the `expire` field of
  `pveum user token list`, `/etc/pve/pve-root-ca.pem`; shellcheck is not installed. The checksum
  finds damage and does not authenticate the sender (that is `ssh`). The importer writes the tier
  and allowlists the bundle gives without a typed phrase (design T-192 section 7): a T-CLI-1
  residual, bounded by the token's ACLs (SR-37).

### SR-51 Backup listing (`pve_list_backups`, optional)

- Status: covered
- Code: `src/proxmox_mcp/tools/storage.py::list_backups`, `src/proxmox_mcp/tools/storage.py::_precheck_backups`, `src/proxmox_mcp/tools/storage.py::_backup_rows`, `src/proxmox_mcp/tools/storage.py::_parse_volid`, `src/proxmox_mcp/tools/storage.py::_is_backup_row`, `src/proxmox_mcp/policy.py::register_enabled`, `src/proxmox_mcp/policy.py::SWITCH_NAMES`
- Tests: `tests/tools/test_backups.py::test_other_volume_ids_are_not_backups`, `tests/tools/test_backups.py::test_every_extension_of_both_guest_types_parses`, `tests/tools/test_backups.py::test_row_vmid_field_must_be_the_parsed_plain_int`, `tests/tools/test_backups.py::test_the_vmid_argument_filters_locally`, `tests/tools/test_backups.py::test_absent_without_the_switch`, `tests/tools/test_backups.py::test_the_registered_precheck_is_the_backup_one`, `tests/tools/test_backups.py::test_a_call_with_the_switch_on_and_no_storage_list_is_refused_unsent`, `tests/tools/test_backups.py::test_unlisted_storage_is_refused_before_any_request`, `tests/tools/test_backups.py::test_the_request_pins_content_backup_and_nothing_else`, `tests/tools/test_backups.py::test_vmid_list_uses_one_snapshot_and_hides_deleted_guests`, `tests/tools/test_backups.py::test_pool_list_hides_other_pools_and_deleted_guests`, `tests/tools/test_backups.py::test_snapshot_failure_fails_the_whole_call`, `tests/tools/test_backups.py::test_an_upstream_untrusted_text_key_is_not_copied`, `tests/tools/test_backups.py::test_old_tool_with_content_backup_is_empty_and_sends_no_request`, `tests/tools/test_backups.py::test_old_tool_unfiltered_drops_backups_by_content_and_by_path`, `tests/security/test_mcp_surface.py::test_default_surface_differs_from_v110_only_in_one_description`, `tests/security/test_mcp_surface.py::test_backup_surface_matches_golden`, `tests/security/test_tier_matrix.py::test_the_backup_switch_adds_exactly_its_tools_to_each_tier`, `tests/security/test_untrusted_output.py::test_corpus_with_free_text_on`, `tests/security/test_leakage_e2e.py::test_every_tool_is_called_in_every_phase`
- Mutation (T-170b): pattern search or `\d` without ASCII; storage-prefix, row-`vmid`, argument-`vmid`, `allowed_vmids`, pool and deleted-guest checks removed; snapshot skipped with a VMID list only; `content=backup` unpinned; notes outside `untrusted_text`; cap before filter; registration gate removed; precheck removed or replaced by the storage one; each of the three refusal conditions removed; old-tool exclusion, either signal or the no-request return removed; upstream `untrusted_text` copied; `protected` or `notes` passed raw: all killed.
- Proof: strong. Live: not yet (T-165 condition 7).

### T-257 Clone (`pve_clone_vm`, `pve_clone_container`, optional; SR-09, SR-12, SR-16, SR-18, SR-35, SR-37, SR-41)

- Status: covered (rulings 1 and 4 and acceptance tests CL-01 to CL-20 of the Sprint 5 lab rulings)
- Code: `src/proxmox_mcp/tools/clone.py::clone_vm`, `src/proxmox_mcp/tools/clone.py::clone_container`, `src/proxmox_mcp/tools/clone.py::_clone`, `src/proxmox_mcp/tools/clone.py::_precheck`, `src/proxmox_mcp/tools/clone.py::_source_row`, `src/proxmox_mcp/tools/clone.py::_read_back`, `src/proxmox_mcp/tools/clone.py::_required_bytes`, `src/proxmox_mcp/tools/_support.py::node_audit_visible`, `src/proxmox_mcp/endpoints.py::EndpointId`, `src/proxmox_mcp/errors.py::CloneUnverified`, `src/proxmox_mcp/errors.py::CloneBusy`, `src/proxmox_mcp/errors.py::NewNumberTaken`, `src/proxmox_mcp/tools/clone.py::_refused_as_taken`, `src/proxmox_mcp/errors.py::SourceRunning`, `src/proxmox_mcp/policy.py::PromptFacts`, `src/proxmox_mcp/guards.py::_lock_keys`, `src/proxmox_mcp/target_guard.py::CONFIRM_FORMATS`, `src/proxmox_mcp/client.py::SDN_USE_DENIED_TEXT`, `src/proxmox_mcp/privcheck.py::CLONE_PRIVILEGES`, `src/proxmox_mcp/privcheck.py::CLONE_NETWORK_PRIVILEGES`, `src/proxmox_mcp/privcheck.py::_clone_network_kind`, `src/proxmox_mcp/privcheck.py::_clone_missing`, `src/proxmox_mcp/storage_content.py::CLONE_MIXED_CONTENT_WARNING`, `src/proxmox_mcp/tools/tasks.py::_check_stoppable`, `src/proxmox_mcp/config.py::Settings`
- Tests: `tests/unit/test_clone_config.py::test_the_switch_needs_a_guest_allowlist`, `tests/unit/test_endpoints_clone.py::test_each_entry_is_one_post_at_destructive`, `tests/unit/test_clone_policy.py::test_both_guest_numbers_are_lock_keys`, `tests/tools/test_clone.py::test_the_vm_request_is_exactly_the_five_keys`, `tests/tools/test_clone_result.py::test_two_calls_that_share_a_vmid_do_not_overlap`, `tests/tools/test_clone_result.py::test_a_declined_clone_sends_nothing_after_the_snapshot`, `tests/tools/test_clone_result.py::test_a_config_that_is_not_found_is_missing_and_another_error_is_not`, `tests/tools/test_clone_result.py::test_the_error_drops_a_upid_that_is_not_one_and_an_unknown_reason`, `tests/unit/test_clone_privcheck.py::test_vm_clone_is_accepted_on_a_pool_or_a_guest`, `tests/unit/test_clone_privcheck.py::test_sdn_use_on_a_whole_zone_is_a_warning_with_the_fixed_text`, `tests/unit/test_clone_privcheck.py::test_the_clone_switch_alone_gets_the_mixed_content_warning_naming_both_switches`, `tests/security/test_registry_golden.py::test_golden_file_invariants`, `tests/security/test_mcp_surface.py::test_clone_destructive_surface_matches_golden`, `tests/tools/test_clone.py::test_a_blind_token_goes_ahead_with_the_warning_first`, `tests/tools/test_clone.py::test_a_blind_token_still_sees_its_own_running_clone`, `tests/tools/test_clone.py::test_a_failed_probe_with_a_readable_list_gives_the_warning`, `tests/tools/test_clone.py::test_the_probe_is_for_the_node_of_the_call_and_comes_before_the_task_list`, `tests/tools/test_clone.py::test_a_hidden_taken_number_gets_the_text_of_not_available`, `tests/tools/test_clone.py::test_a_refusal_that_is_not_the_exact_shape_stays_an_upstream_error`, `tests/tools/test_clone.py::test_the_match_reads_the_sanitized_reason_not_the_body`, `tests/tools/test_clone.py::test_the_audit_line_of_the_mapped_refusal_has_no_proxmox_text`, `tests/tools/test_clone.py::test_the_mapped_error_drops_the_proxmox_exception_from_its_chain`, `tests/unit/test_errors.py::test_new_number_taken_is_the_not_available_answer_and_keeps_its_text`, `tests/security/test_tier_matrix.py::test_the_clone_switch_adds_exactly_its_two_tools_at_the_destructive_tier_only`, `tests/security/test_untrusted_output.py::test_corpus_with_free_text_on`, `tests/security/test_leakage_e2e.py::test_every_tool_is_called_in_every_phase`
- Mutation: see the commit bodies of T-257 (each new security test names the mutant it kills; all killed).
- Code and tests (T-267, free-number read before the request): `src/proxmox_mcp/endpoints.py::EndpointId` (`CLUSTER_NEXTID`, one GET with `vmid`), `src/proxmox_mcp/tools/clone.py::_number_is_free`, `src/proxmox_mcp/tools/clone.py::_says_taken`, `src/proxmox_mcp/tools/clone.py::_is_the_number`, `tests/tools/test_clone_nextid.py::test_the_request_is_never_sent_without_the_number`, `tests/tools/test_clone_nextid.py::test_a_number_held_by_a_hidden_guest_of_either_kind_is_refused_before_any_post`, `tests/tools/test_clone_nextid.py::test_a_failed_read_is_never_a_go_ahead`, `tests/unit/test_endpoints_nextid.py`, `tests/security/registry.golden.json` (one new entry). The live answers of PVE 8.4 and 9.3 are in `tests/fixtures/nextid_live.py`. Live: the answers were recorded on PVE 8.4.21 and 9.3.1 single nodes and an earlier build of the read (before the rule that tells a taken number from a failed read took its final form) was run through the product on both; the final rule has been run only in the test suite, against answers rebuilt from the recorded values (docs/TEST_REPORT.md, Sprint 6 lab window).
- Proof: strong for the Sprint 5 build. Live: run on PVE 8.4.21 and 9.3.1 on 2026-12-15, including the container wording of the taken-number refusal and the probe re-check on both versions (docs/TEST_REPORT.md, Sprint 5 final live window). The free-number read (T-267) is as stated in the line above: not yet run live in its final form.

### T-258 Create-backup (`pve_create_backup`, optional; SR-09, SR-12, SR-18, SR-35, SR-37, SR-41)

- Status: covered (rulings 3.1 to 3.6 and acceptance tests BK-01 to BK-19 of the Sprint 5 lab rulings)
- Code: `src/proxmox_mcp/tools/backup.py::create_backup`, `src/proxmox_mcp/tools/backup.py::_require_usable`, `src/proxmox_mcp/tools/backup.py::_running_backup`, `src/proxmox_mcp/tools/_support.py::node_audit_visible`, `src/proxmox_mcp/errors.py::BackupCheckBlind`, `src/proxmox_mcp/privcheck.py::FindingKind`, `src/proxmox_mcp/cli/online.py::PRIVILEGE_TOOLS`, `src/proxmox_mcp/endpoints.py::EndpointId`, `src/proxmox_mcp/storage_content.py::storage_offers`, `src/proxmox_mcp/storage_content.py::storage_warnings`, `src/proxmox_mcp/pools.py::GuestSnapshot`, `src/proxmox_mcp/tools/tasks.py::_check_stoppable`, `src/proxmox_mcp/config.py::Settings`
- Tests: `tests/unit/test_backup_create_config.py::test_the_default_is_five`, `tests/unit/test_endpoints_backup.py::test_the_entry_is_one_post_at_lifecycle`, `tests/unit/test_storage_content.py::test_classification_uses_the_shared_offers_helper`, `tests/tools/test_backup_create.py::test_the_body_is_exactly_five_keys`, `tests/tools/test_backup_create.py::test_a_guest_id_that_is_not_one_plain_integer_sends_nothing`, `tests/tools/test_backup_create.py::test_any_other_argument_is_refused_as_unknown`, `tests/tools/test_backup_create.py::test_a_guest_on_another_node_than_the_one_given_is_refused`, `tests/tools/test_backup_create.py::test_a_guest_that_leaves_the_pool_before_the_request_is_not_backed_up`, `tests/tools/test_backup_create.py::test_a_storage_without_backup_content_is_refused`, `tests/tools/test_backup_create.py::test_refuse_at_the_cap_and_allow_below_it`, `tests/tools/test_backup_create.py::test_a_running_backup_of_any_guest_by_any_user_refuses`, `tests/tools/test_backup_create.py::test_an_unreadable_task_list_goes_ahead_with_the_one_warning`, `tests/tools/test_backup_create.py::test_a_second_call_for_the_same_guest_is_refused_while_the_first_runs`, `tests/tools/test_backup_create.py::test_the_description_says_what_the_ruling_requires`, `tests/tools/test_backup_create.py::test_a_backup_or_clone_task_of_this_token_is_refused_with_the_fixed_text`, `tests/unit/test_backup_create_startup.py::test_the_start_warns_once_and_with_counts_only`, `tests/security/test_mcp_surface.py::test_backup_lifecycle_surface_matches_golden`, `tests/tools/test_backup_create.py::test_a_blind_token_is_refused_although_the_list_looks_idle`, `tests/tools/test_backup_create.py::test_a_blind_token_is_refused_even_when_the_task_list_cannot_be_read`, `tests/tools/test_backup_create.py::test_a_failed_probe_with_a_readable_empty_list_goes_ahead_with_the_warning`, `tests/tools/test_backup_create.py::test_the_probe_is_per_node_and_per_call`, `tests/tools/test_backup_create.py::test_the_probe_comes_before_the_task_list_and_the_post`, `tests/unit/test_errors.py::test_backup_check_blind_is_a_policy_denial_with_its_whole_fixed_text`, `tests/unit/test_backup_node_audit.py::test_a_backup_token_without_node_audit_gets_one_warning_and_still_starts`, `tests/unit/test_backup_node_audit.py::test_sys_audit_on_any_node_path_is_no_finding`, `tests/unit/test_backup_node_audit.py::test_tier_read_never_gets_it`, `tests/unit/test_backup_node_audit.py::test_the_switch_off_never_gets_it`, `tests/unit/test_backup_node_audit.py::test_sys_audit_above_a_node_is_still_the_existing_refusal`, `tests/unit/test_cli_doctor_online_dev.py::test_d19_names_the_backup_tool_under_sys_audit_only_with_its_switch`
- Mutation: see the commit bodies of T-258 (each new security test names the mutant it kills; all killed except the equivalent ones listed there).
- Code and tests (T-258.1, guest required again before the request): `src/proxmox_mcp/tools/backup.py::create_backup`; `tests/tools/test_backup_create.py::test_a_guest_locked_during_the_reads_is_not_backed_up_without_pools`, `tests/tools/test_backup_create.py::test_a_guest_moved_out_of_its_pool_during_the_reads_is_not_backed_up`, `tests/tools/test_backup_create.py::test_an_unchanged_guest_is_still_backed_up_after_the_renewed_check`.
- Proof: strong for the Sprint 5 build. Live: run on PVE 8.4.21 and 9.3.1 on 2026-12-15, including the probe re-check on both versions (docs/TEST_REPORT.md, Sprint 5 final live window). The second guest check before the request (T-258.1) has not been run on a live node.
