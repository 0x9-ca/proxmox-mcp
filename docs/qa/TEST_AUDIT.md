# Test audit (T-079, batch 1)

Auditor: QA Lead. Scope of this batch: every file under `tests/unit/`, `tests/harness/`,
`tests/security/`, `tests/integration/` and `tests/test_smoke.py`. `tests/tools/` is batch 2.
Criteria are the charter's (D-13, D-15): **vacuous** (cannot fail for a real defect),
**brittle** (breaks on a harmless change, including **order-dependent**: passes only because an earlier test set global state such as logger levels/handlers, env vars, module globals or registries), **irrelevant** (tests nothing in this project's contract),
**duplicate** (an exact subset of another surviving test).

Policy applied:

* Pure duplicates and unrewritable irrelevant/vacuous tests were deleted in this commit.
* Security-relevant weak tests (SR-xx, hostile corpus, canary/egress nets, secrets, TLS,
  allowlists, tiers, audit) were **not** deleted. Each has a work package (WP) with a rewrite brief.
* A deletion was only made when every case of the deleted test is asserted by a surviving test.
* Per-module coverage gates still pass for every non-tools module after the deletions
  (see "Verification"). Nothing had to be restored.

## Baseline defects found while auditing

Baseline run (before any change): `3 failed, 3834 passed, 11 skipped`. All three failures are test
problems, not product bugs:

| Test | Cause | Resolution |
|---|---|---|
| `tests/unit/test_logsetup.py::test_foreign_exc_text_suppressed` | Brittle (order-dependent) and wrong. Fails even alone. It feeds a hand-built `LogRecord` to pytest's `caplog` handler, which has no `RedactingFilter`, so the planted canary is visible. The product behaviour on the configured handler is correct. | assigned: T-080 (dev-m2-logcap) |
| `tests/harness/test_canary.py::test_leaks_are_detected[log_exc]` and `[log_extra]` | Brittle (order-dependent). Passes alone and under `make test` ordering (harness first). After `tests/integration` runs, the in-process `startup()` has installed the global redacting record factory and `debug_tracebacks=False`, so the canary is redacted before `leak_check` sees it and "DID NOT RAISE" results. Reproduce: `pytest tests/integration tests/harness/test_canary.py`, or `pytest -n 4 tests/unit/test_server_dev.py tests/unit/test_server_qa.py tests/harness/test_canary.py tests/integration`. Random order or xdist will break it. | WP-C (conftest isolation; overlaps T-080 logger-state isolation, so coordinate with dev-m2-logcap before starting) |
| `tests/unit/test_server_dev.py::test_startup_failures_never_leak_secret` | Brittle (order-dependent). Reported by the coordinator after the xdist merge (535e115); confirmed here: `pytest tests/unit/test_server_dev.py::test_startup_failures_never_leak_secret` fails alone, passes in a full run. | assigned: T-080 (dev-m2-logcap) |

## Per-file summary

| File | Result |
|---|---|
| `tests/test_smoke.py` | No findings. |
| `tests/harness/test_canary.py` | No findings in the file. Two cases fail by order only (WP-C). |
| `tests/harness/test_safety_nets.py` | No findings. |
| `tests/harness/test_fake_pve.py` | 1 deleted (irrelevant); 1 vacuous kept for rewrite (WP-H). |
| `tests/harness/test_hostile_corpus.py` | 3 findings (2 brittle, 1 vacuous), WP-H. |
| `tests/security/test_registry_golden.py` | 1 duplicate-in-part, WP-S. Rest fine. |
| `tests/integration/test_stdio_smoke.py` | 3 findings (2 vacuous, 1 brittle), WP-I. Rest fine. |
| `tests/unit/test_errors.py` | 8 deleted (duplicate); 2 findings, WP-E1. |
| `tests/unit/test_errors_qa.py` | 4 deleted (duplicate); 1 minor brittle, WP-E1. |
| `tests/unit/test_validation.py` | 2 brittle, WP-V. |
| `tests/unit/test_validation_dev.py` | 6 deleted (duplicate); 6 findings, WP-V. |
| `tests/unit/test_output.py` | 1 brittle, WP-O. |
| `tests/unit/test_output_dev.py` | 4 deleted (duplicate); 2 brittle, WP-O. |
| `tests/unit/test_audit.py` | 1 minor brittle, WP-A. Private fault-injection seams accepted. |
| `tests/unit/test_audit_dev.py` | 23 deleted (duplicate); 3 findings, WP-A. |
| `tests/unit/test_auth.py` | 2 findings (1 weak, 1 irrelevant+brittle), WP-AU. |
| `tests/unit/test_auth_dev.py` | 24 deleted (duplicate); 1 brittle, WP-AU. |
| `tests/unit/test_config.py` | 7 findings (brittle/vacuous), WP-CFG. |
| `tests/unit/test_config_dev.py` | 36 deleted (duplicate); 5 brittle, WP-CFG. |
| `tests/unit/test_logsetup.py` | 1 deleted (vacuous); 2 findings (1 wrong and order-dependent, assigned T-080; 1 brittle, WP-L). |
| `tests/unit/test_logsetup_dev.py` | 10 deleted (duplicate); 5 brittle, WP-L. |
| `tests/unit/test_tls.py` | No findings. Real in-memory handshakes. |
| `tests/unit/test_tls_dev.py` | 14 deleted (duplicate); 4 findings, WP-T. |
| `tests/unit/test_policy_dev.py` | 2 weak (`pytest.raises(Exception)`), WP-P. Otherwise strong. |
| `tests/unit/test_client_qa.py` | 1 deleted (duplicate); 1 brittle (timing), WP-CL. |
| `tests/unit/test_client_dev.py` | 2 deleted (1 duplicate, 1 irrelevant); 6 findings, WP-CL. |
| `tests/unit/test_endpoints_dev.py` | 4 deleted (duplicate of the golden file); 3 findings, WP-EP. |
| `tests/unit/test_privcheck_dev.py` | No findings (one minor note, see "Noted, no action"). |
| `tests/unit/test_check_deps_dev.py` | No findings. |
| `tests/unit/test_grep_gates_dev.py` | No findings. |
| `tests/unit/test_server_dev.py` | 9 findings (log-text coupling, computed expectation, private seam; 1 order-dependent assigned T-080), WP-SRV. |
| `tests/unit/test_server_qa.py` | 3 findings (2 vacuous, 1 brittle), WP-SRV. |

`tests/unit/test_policy_qa.py` does not exist. `tests/integration/fake_upstream_main.py` is a helper, not a test module.

## Findings: tests kept, with a rewrite assigned

| File::test | Category | Reason | Resolution |
|---|---|---|---|
| tests/harness/test_hostile_corpus.py::test_json_files_are_ascii_only | brittle | `len(files)==5` pins the corpus file count. | WP-H |
| tests/harness/test_hostile_corpus.py::test_prompt_injections_cover_fields_and_styles | brittle | Hard-coded id set and `len>=15` break on any corpus addition. | WP-H |
| tests/harness/test_hostile_corpus.py::test_params_helper_ids | vacuous | Tests only the `pytest.param` id helper. | WP-H |
| tests/harness/test_fake_pve.py::test_non_json_bodies | vacuous | Asserts `json.loads` raises on bodies the test itself supplies; never checks what the fake delivers. | WP-H |
| tests/security/test_registry_golden.py::test_dangerous_params_are_pinned | duplicate (in part) | The pin loop repeats `test_golden_file_invariants`. Only the "`start` stays unpinned on task_list/task_log" check is unique. | WP-S |
| tests/integration/test_stdio_smoke.py::test_in_process_handshake_and_tools_per_tier | vacuous | `expected_tools` is computed from `REGISTRY.specs` and `Tier.allows`, the code under test. `read_only_hint` is derived from `spec.tier`. | WP-I |
| tests/integration/test_stdio_smoke.py::test_stdio_handshake_tools_and_clean_exit | vacuous | `tiers_ok = [...]; assert tiers_ok` passes if the served tier exposes the destructive set. A `... not in ... or ... is not None` clause is a tautology. `"registered" in stderr` couples to log text. | WP-I |
| tests/integration/test_stdio_smoke.py::test_startup_failure_exit_codes | brittle | `stderr_has="usage"`, `"correlation_id=" in stderr` and `count("\n") < 200` couple to log text and an arbitrary count. | WP-I |
| tests/unit/test_errors.py::test_every_error_has_stable_code_category_and_default_message | vacuous | Expected code and message are read from the class under test, so stable codes are never pinned to literals. | WP-E1 |
| tests/unit/test_errors.py::test_input_validation_names_field_not_value | brittle | Exact message text. | WP-E1 |
| tests/unit/test_errors_qa.py::test_upstream_excerpt_cap_512 | brittle | Pins the `[truncated]` marker text. | WP-E1 |
| tests/unit/test_validation.py::test_revalidate_upstream_node | brittle | `wrong_type_responses(...)[:2]` slice and `item.data[0]["node"]` depend on corpus layout. | WP-V |
| tests/unit/test_validation.py::test_revalidate_upstream_upid_and_vmid | brittle | `if "pve2" in str(upid)` branch depends on corpus content. | WP-V |
| tests/unit/test_validation_dev.py::test_upid_property_parsed_upids_are_path_safe | vacuous | `st.text(max_size=120)` almost never yields a parseable UPID, so the assertions rarely execute. | WP-V |
| tests/unit/test_validation_dev.py::test_build_path_rejects_bad_templates | brittle + duplicate | Matches message text; overlaps `test_validation.py::test_build_path_programming_errors`. | WP-V |
| tests/unit/test_validation_dev.py::test_build_path_requires_exact_segments | brittle + duplicate | Same as above. | WP-V |
| tests/unit/test_validation_dev.py::test_pydantic_rejects | duplicate (overlap) | Overlaps `test_validation.py::test_pydantic_strict_rejects`. | WP-V |
| tests/unit/test_validation_dev.py::test_node_invalid | brittle | Odd echo assertion `value not in msg or value in ("", ".", "a", "1")`. | WP-V |
| tests/unit/test_output.py::test_sr23_false_inventory | brittle | Pins the exact set of 7 corpus ids; tests the corpus, not behaviour. | WP-O |
| tests/unit/test_output_dev.py::test_envelope | brittle | Pins the exact `UNTRUSTED_NOTICE` wording. | WP-O |
| tests/unit/test_output_dev.py::test_ob1_extra_validators_and_serializers_rejected | brittle | Reads private `_output_module._NAME_V` and `_SHORT_V`. | WP-O |
| tests/unit/test_audit.py::test_shared_parent_directory_warned | brittle | Matches `"directory"` in log text. | WP-A |
| tests/unit/test_audit_dev.py::test_values_capped | brittle | Pins placeholders (`<omitted>`, `[truncated]`, `<int out of range>`) and a size-bound formula. | WP-A |
| tests/unit/test_audit_dev.py::test_unknown_objects_recorded_by_type_only | brittle | Pins the `<Leaky>` placeholder format. | WP-A |
| tests/unit/test_audit_dev.py::test_file_failure_does_not_compensate | vacuous | With a broken fd nothing can be written, so `file == b""` holds regardless of compensation; also uses private `_fd`. Security-relevant (audit), so rewritten, not deleted. | WP-A |
| tests/unit/test_auth.py::test_root_at_pam_refused_in_any_case | weak | Asserts `ConfigError` only; the exit code relies on `TokenRefused`. | WP-AU |
| tests/unit/test_auth.py::test_pickle_is_the_only_way_out | irrelevant + brittle | First half asserts third-party pydantic pickling behaviour. Only the source grep for `pickle` is ours. | WP-AU |
| tests/unit/test_auth_dev.py::test_load_from_file | brittle | Asserts on a list filled by a monkeypatched `register_redaction_literal`; breaks if auth imports the name directly. Behaviour is covered by `test_auth.py::test_secret_registered_with_redactor_at_load`. | WP-AU |
| tests/unit/test_config.py::test_minimal_file_gives_secure_defaults | brittle | Pins numeric tuning defaults (timeouts 5/30/10/5, 4, 500, 10, 100). Security-relevant defaults (verify TLS, tier read, no proxy) must stay pinned. | WP-CFG |
| tests/unit/test_config.py::test_unknown_env_vars_are_fatal | vacuous | The last assertion `"1" not in ... or "PROXMOX" in ...` is near-always true. | WP-CFG |
| tests/unit/test_config.py::test_hostile_node_names_rejected_in_allowlist | brittle | 4 cases `skip` inside the body. | WP-CFG |
| tests/unit/test_config.py::test_url_tricks_rejected | brittle | 3 cases `skip` inside the body. | WP-CFG |
| tests/unit/test_config.py::test_error_mentions_count_of_further_errors | brittle | Matches "more error" text. | WP-CFG |
| tests/unit/test_config.py::test_warnings_and_summary_logged_at_load | brittle | Log text. | WP-CFG |
| tests/unit/test_config.py::test_proxy_is_warned | brittle | Substring of warning text. | WP-CFG |
| tests/unit/test_config_dev.py::test_proxy_warned | brittle | Exact warning counts and wording. | WP-CFG |
| tests/unit/test_config_dev.py::test_every_weakening_setting_has_a_warning | brittle | Exact warning counts (==1, ==2, ==5) and wording. | WP-CFG |
| tests/unit/test_config_dev.py::test_env_value_syntax | brittle | Matches message text. | WP-CFG |
| tests/unit/test_config_dev.py::test_ca_bundle_from_file_reported_in_summary | brittle | Pins an exact log line. | WP-CFG |
| tests/unit/test_config_dev.py::test_required_keys | brittle (minor) | Matches "is required". | WP-CFG |
| tests/unit/test_logsetup.py::test_foreign_exc_text_suppressed | brittle (order-dependent) + wrong | Fails alone (see Baseline). Hand-built record plus `caplog` bypasses the configured handler. | assigned: T-080 |
| tests/unit/test_server_dev.py::test_startup_failures_never_leak_secret | brittle (order-dependent) | Fails in isolation under xdist ordering (coordinator report). | assigned: T-080 |
| tests/unit/test_logsetup.py::test_redaction_is_bounded | brittle | Wall-clock `< 2.0 s`; flaky under load or xdist. | WP-L |
| tests/unit/test_logsetup_dev.py::test_record_capped_before_redaction | brittle | `perf_counter < 0.5 s` on 1M chars. | WP-L |
| tests/unit/test_logsetup_dev.py::test_type_chain_is_bounded_and_cycle_safe | brittle | Calls private `logsetup._type_chain`. | WP-L |
| tests/unit/test_logsetup_dev.py::test_cut_then_redact_keeps_marker | brittle | Private `_cut_redact`, `REDACT_INPUT_MAX` and exact `...[truncated]`. | WP-L |
| tests/unit/test_logsetup_dev.py::test_sys_excepthook_routes_through_logging | brittle | Asserts `sys.excepthook is logsetup._sys_excepthook` and the exact `CRITICAL proxmox_mcp.uncaught:` prefix. | WP-L |
| tests/unit/test_logsetup_dev.py::test_broken_repr_in_extra | brittle (minor) | Exact `<unrepresentable>` placeholder. | WP-L |
| tests/unit/test_tls_dev.py::test_no_pinning_option | brittle | Pins the exact signature `{"ca_bundle","insecure"}`. | WP-T |
| tests/unit/test_tls_dev.py::test_handshake_rejects_untrusted_ca | brittle | Matches OpenSSL text `CERTIFICATE_VERIFY_FAILED`. | WP-T |
| tests/unit/test_tls_dev.py::test_handshake_rejects_wrong_hostname | brittle | Same. | WP-T |
| tests/unit/test_tls_dev.py::test_context_passed_unchanged_to_httpx2 | brittle | Reads httpx2 privates (`_transport._pool._ssl_context`). TLS is security-relevant, so rewritten, not deleted. | WP-T |
| tests/unit/test_policy_dev.py::test_default_server_with_subscriptions_refused | vacuous (weak) | `pytest.raises(Exception, match=...)`. Any exception passes. | WP-P |
| tests/unit/test_policy_dev.py::test_server_with_prompt_refused | vacuous (weak) | Same. | WP-P |
| tests/unit/test_client_qa.py::test_cl1_unterminated_quote_string_body_finishes_under_one_second | brittle | Wall-clock assertion. | WP-CL |
| tests/unit/test_client_dev.py::test_unterminated_escaped_string_is_fast_cl1 | brittle | Wall-clock `< 1.0 s`. | WP-CL |
| tests/unit/test_client_dev.py::test_deep_nesting_is_fast_cl1 | brittle | Wall-clock `< 1.0 s`. | WP-CL |
| tests/unit/test_client_dev.py::test_client_settings | brittle | Reads httpx2 privates (`_transport._pool._ssl_context`, `_max_connections`, `_http2`, `_mounts`). Public attributes in the same test are fine. | WP-CL |
| tests/unit/test_client_dev.py::test_http_proxy_uses_connect_tunnel | vacuous | Asserts only that private `c._http._mounts` is truthy; the name claims a CONNECT tunnel. | WP-CL |
| tests/unit/test_client_dev.py::test_proxy_env_ignored | brittle | Same private `_mounts`. | WP-CL |
| tests/unit/test_client_dev.py::test_compressed_response_refused | brittle | Matches `"compressed"` in the safe message. | WP-CL |
| tests/unit/test_endpoints_dev.py::test_registry_matches_plan_exactly | duplicate (in part) | The 33-tuple EXPECTED set duplicates `registry.golden.json`. | WP-EP |
| tests/unit/test_endpoints_dev.py::test_e2_pinned_table | duplicate (in part) | `actual == PINS` duplicates the golden file. Keep the `MappingProxyType` immutability check. | WP-EP |
| tests/unit/test_endpoints_dev.py::test_denylist_patterns_are_ascii_compiled | brittle | Magic `pattern.flags & 256`. | WP-EP |
| tests/unit/test_server_dev.py::test_startup_success | vacuous/brittle | `expected` tool count is computed from `REGISTRY.specs` and `Tier.allows`; hard-coded log strings. | WP-SRV |
| tests/unit/test_server_dev.py::test_security_warnings_written_to_stderr_directly | brittle | Counts `SECURITY WARNING` lines. | WP-SRV |
| tests/unit/test_server_dev.py::test_overprivileged_token_refused | brittle | `"registered" not in stderr` couples to log text. | WP-SRV |
| tests/unit/test_server_dev.py::test_server_client_locate_guest | vacuous (weak) | `pytest.raises(Exception, match="failed validation")`. | WP-SRV |
| tests/unit/test_server_dev.py::test_serve_closes_client_on_exit | brittle | Private `client._http.is_closed` and `server_mod._serve`. | WP-SRV |
| tests/unit/test_server_dev.py::test_main_unconfigured_prints_usage | brittle | `usage: proxmox-mcp` text; duplicates the integration startup-failure test. | WP-SRV |
| tests/unit/test_server_dev.py::test_main_config_failure_exit_code | brittle | Log text (`startup failed (config)`, `correlation_id=`). | WP-SRV |
| tests/unit/test_server_dev.py::test_main_security_warning_appears_once_on_stderr | brittle | Counts warning lines. | WP-SRV |
| tests/unit/test_server_qa.py::test_permissions_call_transport_failures_use_upstream_codes | vacuous | `exc.exit_code in {code, TOKEN_REFUSED}` accepts either result; the parametrized `code` is never required. `"registered" not in err` is log text. | WP-SRV |
| tests/unit/test_server_qa.py::test_failure_after_registration_closes_audit_and_reraises | vacuous | The name claims audit is closed; it asserts only that `RuntimeError` propagates. | WP-SRV |
| tests/unit/test_server_qa.py::test_main_startup_error_prints_safe_message_only | brittle | Log text (`startup failed (connect)`, `correlation_id=`). | WP-SRV |

## Findings: tests deleted in this commit

| File::test | Category | Reason | Resolution |
|---|---|---|---|
| tests/harness/test_fake_pve.py::test_unencoded_dot_segments_are_collapsed_by_httpx2 | irrelevant | asserts httpx2 URL dot-segment normalisation (third-party). Our side is covered by test_validation.py::test_accepted_paths_survive_httpx2_unchanged and the client raw_path test | deleted (irrelevant) |
| tests/unit/test_errors.py::test_invalid_http_status_dropped | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors.py::test_correlation_ids_are_random_and_well_formed | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors.py::test_correlation_id_passthrough_and_rejection_of_bad_ids | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors.py::test_message_is_forced_to_printable_ascii_and_capped | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors.py::test_upstream_errors_ignore_non_mapping_and_non_str | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors.py::test_from_pydantic_never_contains_input_values | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors.py::test_from_pydantic_reuses_our_validator_reason | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors.py::test_to_client_error_hides_unexpected_exceptions | duplicate | same behaviour asserted by a surviving test in test_errors_qa.py | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_to_client_error_reraises_non_exceptions | duplicate | same behaviour asserted by a surviving test in test_errors.py | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_to_client_error_reraises_cancellation | duplicate | same behaviour asserted by a surviving test in test_errors.py | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_validation_error_is_not_chained | duplicate | same behaviour asserted by a surviving test in test_errors.py | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_undeclared_key_names_are_not_echoed | duplicate | same behaviour asserted by a surviving test in test_errors.py | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_build_path_upid_node_must_match | duplicate | cases are a subset of a surviving test in test_validation.py | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_vmid_property | duplicate | cases are a subset of a surviving test in test_validation.py | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_build_path_property_never_escapes_segment | duplicate | cases are a subset of a surviving test in test_validation.py | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_build_path_rejects_hostile_node | duplicate | cases are a subset of a surviving test in test_validation.py | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_safe_path_not_constructible_directly | duplicate | cases are a subset of a surviving test in test_validation.py | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_pydantic_json_mode | duplicate | cases are a subset of a surviving test in test_validation.py | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_redact | duplicate | cases are a subset of a surviving test in test_output.py | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_cap_list_bounds | duplicate | cases are a subset of a surviving test in test_output.py | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_o1_reviewer_example_now_fails | duplicate | cases are a subset of a surviving test in test_output.py | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_ob1_extra_allow_reviewer_example | duplicate | cases are a subset of a surviving test in test_output.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_attempt_and_outcome_records | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_tls_verify_false_in_every_record | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_outcome_values_match_sr31 | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_error_outcome_takes_status_from_error | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_invalid_http_status_dropped | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_finish_only_once | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_forged_newline_yields_no_extra_line | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_stderr_only_never_stdout | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_no_destination_rejected | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_file_created_0600_and_appended | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_symlink_refused | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_group_readable_existing_file_refused | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_non_regular_file_refused | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_directory_refused | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_foreign_owner_refused | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_write_failure_fails_closed | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_outcome_write_failure_does_not_raise | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_outcome_ok_returns_not_degraded | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_refused_write_failure_still_fails_closed | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_finish_never_raises_au1 | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_huge_int_arg_does_not_break_serialization | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_stderr_failure_closes_attempt_in_file_au2 | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_shared_directory_warning_au3 | duplicate | cases are a subset of a surviving test in test_audit.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_token_id_rejects_non_str | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_modes | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_symlink_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_fifo_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_directory_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_missing | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_relative_path_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_other_owner_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_one_trailing_newline | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_content_rules | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_too_large | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_load_from_env_scrubs_variable | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_load_from_real_os_environ | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_env_scrubbed_even_on_failure | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_env_invalid_secret_scrubbed_and_not_leaked | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_env_secret_one_trailing_newline | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_both_sources_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_no_source_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_invalid_token_id_refused | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_token_repr_str_dump_hide_secret | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_token_is_frozen | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_api_token_validation_error_hides_input | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_authorization_header_value | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_single_unwrap_in_src | duplicate | cases are a subset of a surviving test in test_auth.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_defaults_from_minimal_env | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_defaults_from_minimal_file | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_unknown_key_in_file | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_unknown_table_in_file | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_token_secret_key_rejected_and_not_echoed | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_unknown_env_var | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_unknown_tier | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_tier_wrong_type | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_base_url_error_does_not_echo_value | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_proxy_accepted | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_proxy_rejected | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_allowlists_from_env | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_vmid_allowlist_rejected | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_node_allowlist_rejected | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_allowlist_size_capped | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_env_allowlist_empty_entry | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_settings_frozen | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_insecure_above_read_needs_ack | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_insecure_and_ca_bundle_exclusive | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_file_only_keys_not_from_env | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_all_weakening_settings_warned | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_no_model_copy_needed_in_src | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_bool_keys_are_strict | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_audit_log_path_not_a_directory | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_numeric_bounds | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_numeric_values_accepted | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_path_from_env | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_path_must_be_absolute | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_modes | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_symlink_refused | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_fifo_refused | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_missing | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_other_owner_refused | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_too_large | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_invalid_toml | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_invalid_utf8 | duplicate | cases are a subset of a surviving test in test_config.py | deleted (duplicate) |
| tests/unit/test_logsetup.py::test_forbidden_chars_helper_sanity | vacuous | `isinstance(list)` is always true; tests a test helper only | deleted (vacuous) |
| tests/unit/test_logsetup_dev.py::test_register_requires_str | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_register_rejects_short | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_library_debug_is_silent | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_stdout_root_handler_removed | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_warnings_go_to_stderr | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_ensure_redaction_reinstalls_replaced_factory | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_uncaught_exception_in_subprocess_does_not_leak | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_redaction_is_fast_on_hostile_input | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_logsetup_never_unwraps_secrets | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_writes_to_stdout_detection | duplicate | cases are a subset of a surviving test in test_logsetup.py (some also brittle: timing, private helpers, source grep) | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_ca_bundle_is_the_only_trust | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_no_stderr_output_when_verifying | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_never_uses_env_reading_stdlib_helpers | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_real_system_store_does_not_load_env_ca | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_no_system_store_fails_closed | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_ca_bundle_directory | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_ca_bundle_without_certificates | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_context | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_warns_every_time | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_warning_not_hidden_by_log_level | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_survives_missing_stderr | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_with_ca_bundle_is_rejected | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_partial_chain_cleared | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_leaf_only_bundle_refused | duplicate | cases are a subset of a surviving real-handshake or context test in test_tls.py | deleted (duplicate) |
| tests/unit/test_client_qa.py::test_v4_fullwidth_node_from_upstream_is_rejected | duplicate | subset of test_validation_dev.py::test_v4_upstream_fullwidth_rejected_raw | deleted (duplicate) |
| tests/unit/test_client_dev.py::test_unterminated_string_body_is_fast_cl1 | duplicate | subset of the QA CL-1 test (which stays, WP-CL) | deleted (duplicate) |
| tests/unit/test_client_dev.py::test_595_message | irrelevant | asserts only the word `node` in a message; the 595 mapping is covered by test_status_mapping | deleted (irrelevant) |
| tests/unit/test_endpoints_dev.py::test_no_dangerous_params | duplicate | pure repeat of an invariant in tests/security/test_registry_golden.py | deleted (duplicate) |
| tests/unit/test_endpoints_dev.py::test_lxc_config_update_excludes_network_keys_d04 | duplicate | pure repeat of an invariant in tests/security/test_registry_golden.py | deleted (duplicate) |
| tests/unit/test_endpoints_dev.py::test_qemu_config_update_allowlist | duplicate | pure repeat of an invariant in tests/security/test_registry_golden.py | deleted (duplicate) |
| tests/unit/test_endpoints_dev.py::test_e1_delete_only_on_destructive_endpoints | duplicate | pure repeat of an invariant in tests/security/test_registry_golden.py | deleted (duplicate) |

## Noted, no action

Accepted as written; recorded so a later reviewer does not re-raise them.

* `pytest.raises(match=...)` on programming-error exceptions (`ToolDeclarationError`, class-definition
  `TypeError`/`ValueError`, `ConfigError` raised without a code) is accepted: the match is the only
  way to tell which check fired. **Suggestion for product owners (not a bug):** give
  `ToolDeclarationError` a stable rule code so these tests can match on a code, not prose.
* Fault injection through private seams is accepted where no public seam exists:
  `audit._write`, `audit._fd`, `audit._now_iso`, `AuditLogger._write` (`test_policy_dev._flaky`),
  `mod._check_registry`, `v._VALIDATORS`, `monkeypatch(server_mod, ...)`.
* Numeric config bounds (timeouts, caps) are documented contract and stay pinned.
* `test_client_dev.py::test_concurrency_bounded` and `test_header_set_per_request_not_on_client`
  read our own private `client._http`. Accepted.
* `test_privcheck_dev.py::test_paths_grouped_and_capped_in_log` hard-codes 30 paths and the
  `(+10 more)` text. Minor, left as is.
* `test_hostile_corpus`/`test_fake_pve::test_redirect_not_followed` are fake self-tests; the client's
  own redirect handling is covered by `test_client_dev.py::test_redirect_is_error_and_not_followed`.

## Product observations

None confirmed. No test failure points at a product defect. The only note is the
`ToolDeclarationError` rule-code suggestion above.

## Work packages

Each WP is sized for one worker. Common acceptance for every WP: the listed tests pass,
`make lint` and `scripts/grep_gates.sh` pass, `scripts/coverage_gate.py` still passes for every module
it gates, and the rewritten test **fails when the defect it guards is introduced** (mutation spot
check: revert or weaken the relevant `src/` line locally, see the test fail, restore it). Do not weaken
any security assertion; do not delete a security-relevant test, rewrite it.

### WP-C. Logging global-state isolation (conftest)
* Files: `tests/conftest.py` (owned by dev-m2-testspeed; start after their merge), then
  `tests/unit/test_logsetup.py` and `tests/unit/test_logsetup_dev.py` (remove the two private
  `_restore_logging` fixtures).
* Tests: `tests/harness/test_canary.py::test_leaks_are_detected[log_exc]`, `[log_extra]` (failing by order).
* Wrong: `startup()`/`configure_logging` mutate process-global state that leaks into later tests.
* Rewrite: one autouse fixture that snapshots and restores the record factory, root handlers and
  levels, `sys.excepthook`, `captureWarnings`, `logsetup._debug_tracebacks` and the registered redaction
  literals.
* Acceptance: `pytest tests/integration tests/harness/test_canary.py` and
  `pytest tests/unit tests/integration tests/harness` both pass; passes under `-p randomly` or xdist if installed.
* Model: sonnet.

### WP-L. logsetup tests
* Files: `tests/unit/test_logsetup.py`, `tests/unit/test_logsetup_dev.py`.
* Tests (6, `test_foreign_exc_text_suppressed` is assigned to T-080 and not part of this WP): `test_redaction_is_bounded`, `test_record_capped_before_redaction`,
  `test_type_chain_is_bounded_and_cycle_safe`, `test_cut_then_redact_keeps_marker`,
  `test_sys_excepthook_routes_through_logging`, `test_broken_repr_in_extra` (dev).
* Wrong: see the findings table.
* Rewrite must assert: Timing tests assert boundedness without a wall-clock limit (for
  example a deterministic work counter, or a size limit on the output plus completion of a
  hostile input that would be catastrophic with a backtracking pattern, with a generous
  `pytest.mark.timeout` if the plugin exists). Private helpers are replaced by `log.exception` on a
  cyclic `__context__` chain and on an over-long message, asserting the secret is absent and the
  output is bounded. The excepthook test triggers an uncaught exception in a subprocess and asserts the
  secret is absent from stderr and no traceback contains it.
* Acceptance: `pytest tests/unit/test_logsetup.py tests/unit/test_logsetup_dev.py` alone, and the
  whole `tests/unit` directory, pass; `logsetup.py` stays above 90%.
* Model: sonnet.

### WP-A. audit tests
* Files: `tests/unit/test_audit.py`, `tests/unit/test_audit_dev.py`.
* Tests (4): `test_shared_parent_directory_warned`, `test_values_capped`,
  `test_unknown_objects_recorded_by_type_only`, `test_file_failure_does_not_compensate`.
* Rewrite must assert: caps are enforced (record line length and each value length bounded, no
  oversized value written verbatim) without pinning placeholder text; an object with a leaking
  `__repr__`/`__str__` never has its content in the log line (assert the canary is absent, and that the
  type name is present only if the contract says so); the shared-directory warning is checked via a
  captured warning event, not a substring. For `test_file_failure_does_not_compensate`: file write fails
  while stderr works. Assert the call is refused/the logger degraded per SR-31 and that the failed
  record is not silently reported as logged. Use the public API, no `_fd`.
* Acceptance: both files pass; `audit.py` stays above 90%.
* Model: haiku.

### WP-AU. auth tests
* Files: `tests/unit/test_auth.py`, `tests/unit/test_auth_dev.py`.
* Tests (3): `test_root_at_pam_refused_in_any_case`, `test_pickle_is_the_only_way_out`, `test_load_from_file`.
* Rewrite must assert: root@pam in every case/spacing variant raises `TokenRefused` (not just
  `ConfigError`). Replace the pickle test by the source grep for `pickle` only. `test_load_from_file`
  uses the observable effect (a log call or error containing the secret is redacted afterwards), and the
  autouse `registered` fixture is removed if nothing else uses it.
* Acceptance: both files pass; `auth.py` stays above 90%.
* Model: haiku.

### WP-CFG. config tests
* Files: `tests/unit/test_config.py`, `tests/unit/test_config_dev.py`.
* Tests (12): QA `test_minimal_file_gives_secure_defaults`, `test_unknown_env_vars_are_fatal`,
  `test_hostile_node_names_rejected_in_allowlist`, `test_url_tricks_rejected`,
  `test_error_mentions_count_of_further_errors`, `test_warnings_and_summary_logged_at_load`,
  `test_proxy_is_warned`; dev `test_proxy_warned`, `test_every_weakening_setting_has_a_warning`,
  `test_env_value_syntax`, `test_ca_bundle_from_file_reported_in_summary`, `test_required_keys`.
* Rewrite must assert: the security-relevant defaults (TLS verify on, tier `read`, no proxy,
  `confirm_destructive` default, allowlists empty means unrestricted per the documented rule) stay pinned
  literally; numeric tuning defaults are asserted only as "within the documented bound". Warnings are
  checked through a structured signal (a settings property or warning code list) where one exists; if
  not, by one stable keyword per weakening, never by count. Skips inside the body are filtered at
  parametrization time. Remove the near-tautological `or "PROXMOX" in str(err)` clause.
* Acceptance: both files pass with no body-level skips; `config.py` stays above 90%.
* Model: sonnet.

### WP-V. validation tests
* Files: `tests/unit/test_validation.py`, `tests/unit/test_validation_dev.py`.
* Tests (8): `test_revalidate_upstream_node`, `test_revalidate_upstream_upid_and_vmid` (QA);
  `test_upid_property_parsed_upids_are_path_safe`, `test_build_path_rejects_bad_templates`,
  `test_build_path_requires_exact_segments`, `test_pydantic_rejects`, `test_node_invalid` (dev);
  `test_pydantic_strict_rejects` (QA, merge target).
* Rewrite must assert: the UPID property test uses `st.from_regex`/a builder that always yields a
  parseable UPID, and the path-safety assertion always runs (assert no `/`, `..` or control character in
  any built path, `hypothesis.assume`-free). Corpus-dependent tests iterate the helper without index
  slices or content branches. Merge the unique template cases (`"/nodes/{node}/"`, `"{Node}"`,
  `"%2F"`) into `test_build_path_programming_errors`, then drop the dev tests. Merge the two pydantic
  reject tests into one list. Remove the odd echo clause in `test_node_invalid`.
* Acceptance: both files pass; `validation.py` stays above 90%.
* Model: sonnet.

### WP-O. output tests
* Files: `tests/unit/test_output.py`, `tests/unit/test_output_dev.py`.
* Tests (3): `test_sr23_false_inventory`, `test_envelope`, `test_ob1_extra_validators_and_serializers_rejected`.
* Rewrite must assert: every corpus item with `sr23 == False` contains suspicious characters and is
  stripped (invariant, no id list); the envelope carries an untrusted-data notice that is non-empty and
  precedes the data (no exact wording); the `extra`-validator test derives the validated field types from
  `NameStr`/`ShortStr` annotation metadata, not private `_NAME_V`/`_SHORT_V`.
* Acceptance: both files pass; `output.py` stays above 90%.
* Model: haiku.

### WP-E1. errors tests
* Files: `tests/unit/test_errors.py`, `tests/unit/test_errors_qa.py`.
* Tests (3): `test_every_error_has_stable_code_category_and_default_message`,
  `test_input_validation_names_field_not_value`, `test_upstream_excerpt_cap_512`.
* Rewrite must assert: a literal table `{class_name: (code, category)}` in the test, equal to the
  classes' values, with a check that the table covers every subclass (a new error type forces a decision).
  Messages are checked for properties (printable ASCII, capped, names the field, omits the value),
  not exact text.
* Acceptance: both files pass; `errors.py` stays above 90%.
* Model: haiku.

### WP-EP. endpoints tests
* Files: `tests/unit/test_endpoints_dev.py`.
* Tests (3): `test_registry_matches_plan_exactly`, `test_e2_pinned_table`, `test_denylist_patterns_are_ascii_compiled`.
* Rewrite must assert: keep `set(REGISTRY) == set(EndpointId)`; drop the 33-tuple duplicate of the golden
  file. Keep the `MappingProxyType`/immutability check and the `PINS` constant (the sent-value tests use it).
  Replace `flags & 256` with `re.ASCII`.
* Acceptance: file passes; `endpoints.py` stays above 90%.
* Model: haiku.

### WP-P. policy tests
* Files: `tests/unit/test_policy_dev.py`.
* Tests (2): `test_default_server_with_subscriptions_refused`, `test_server_with_prompt_refused`.
* Rewrite must assert: the exact exception class the policy raises instead of `Exception`.
* Acceptance: file passes; `policy.py` stays above 90%.
* Model: haiku.

### WP-T. tls tests
* Files: `tests/unit/test_tls_dev.py`.
* Tests (4): `test_no_pinning_option`, `test_handshake_rejects_untrusted_ca`,
  `test_handshake_rejects_wrong_hostname`, `test_context_passed_unchanged_to_httpx2`.
* Rewrite must assert: no parameter of the TLS-context builder name-matches `pin|fingerprint|thumbprint`;
  handshake failures are checked with `isinstance(exc.__cause__, ssl.SSLCertVerificationError)` (or the
  project's `TLSError` category) and not OpenSSL text; the pass-through test proves behaviour through
  a real handshake against the test server using the client built from our settings (wrong CA fails,
  right CA works), not httpx2 privates.
* Acceptance: file passes; `tls.py` stays at 100% or above 90%.
* Model: haiku.

### WP-CL. client tests
* Files: `tests/unit/test_client_qa.py`, `tests/unit/test_client_dev.py`.
* Tests (7): `test_cl1_unterminated_quote_string_body_finishes_under_one_second`,
  `test_unterminated_escaped_string_is_fast_cl1`, `test_deep_nesting_is_fast_cl1`, `test_client_settings`,
  `test_http_proxy_uses_connect_tunnel`, `test_proxy_env_ignored`, `test_compressed_response_refused`.
* Rewrite must assert: ReDoS/deep-nesting bodies are rejected with the expected error class and bounded
  work, without a wall-clock limit (assert a bounded number of parser calls or size-capped read, or use a
  generous coarse timeout of 10 s only as a hang guard). `test_client_settings` asserts only public
  attributes plus behaviour (a real handshake test already exists in `test_tls*.py`). The proxy tests run
  the client against a local proxy-like listener (or `httpx2.MockTransport` with a recorded request) and
  assert that the CONNECT request is made when a proxy is configured and is not made from `HTTPS_PROXY`
  in the environment. Compressed-response test checks the error class and category, not the word.
* Acceptance: both files pass; `client.py` stays above 90%.
* Model: sonnet.

### WP-H. harness tests
* Files: `tests/harness/test_hostile_corpus.py`, `tests/harness/test_fake_pve.py`.
* Tests (4): `test_json_files_are_ascii_only`, `test_prompt_injections_cover_fields_and_styles`,
  `test_params_helper_ids`, `test_non_json_bodies`.
* Rewrite must assert: ASCII-only for every `*.json` file under the corpus dir (no count);
  injections cover each field kind and each style by set-inclusion against the corpus' own declared
  kinds, not a literal id set or minimum length. `test_params_helper_ids`: delete if no consumer
  depends on the ids, otherwise assert ids are unique and printable. `test_non_json_bodies` asserts
  what the fake serves (content-type and exact bytes) through a real `httpx2` request, then that the
  client reports a data error.
* Acceptance: both files pass.
* Model: haiku.

### WP-S. registry golden
* Files: `tests/security/test_registry_golden.py`.
* Tests (1): `test_dangerous_params_are_pinned`.
* Rewrite must assert: keep only the unique check ("`start` stays unpinned on task_list and
  task_log"); drop the pin loop that repeats `test_golden_file_invariants`.
* Acceptance: file passes; the golden file is untouched.
* Model: haiku.

### WP-I. integration tests
* Files: `tests/integration/test_stdio_smoke.py`.
* Tests (3): `test_in_process_handshake_and_tools_per_tier`, `test_stdio_handshake_tools_and_clean_exit`,
  `test_startup_failure_exit_codes`.
* Rewrite must assert: independent invariants. At tier `read` no tool name appears from a literal set
  of known mutating tools (power, destroy, config update, snapshot create) and every tool advertises
  `readOnlyHint=True`; at higher tiers the literal sets of tools grow monotonically. For the stdio test,
  `names == expected(tier)` for the tier actually served, where `expected` is a literal set per tier in
  the test (shared with the in-process test). Remove the `or ... is not None` tautology and the
  `"registered" in stderr` check. Exit-code test checks the exit code and "no stdout", not log wording or
  line counts; if `test_server_dev.py::test_main_unconfigured_prints_usage` duplicates it after WP-SRV,
  keep one.
* Acceptance: file passes; a deliberately widened read-tier set (local mutation) makes it fail.
* Model: sonnet.

### WP-SRV. server tests
* Files: `tests/unit/test_server_dev.py`, `tests/unit/test_server_qa.py`.
* Tests (11; `test_startup_failures_never_leak_secret` is assigned to T-080 and excluded): dev `test_startup_success`, `test_security_warnings_written_to_stderr_directly`,
  `test_overprivileged_token_refused`, `test_server_client_locate_guest`, `test_serve_closes_client_on_exit`,
  `test_main_unconfigured_prints_usage`, `test_main_config_failure_exit_code`,
  `test_main_security_warning_appears_once_on_stderr`; QA `test_permissions_call_transport_failures_use_upstream_codes`,
  `test_failure_after_registration_closes_audit_and_reraises`, `test_main_startup_error_prints_safe_message_only`.
* Rewrite must assert: the permissions test requires exactly the mapped code per case (401/403 -> `AUTH`,
  connect failure -> the code the product documents); no `in {code, TOKEN_REFUSED}`. The
  after-registration test spies on `AuditLogger.close` and the client close like its sibling and
  asserts both ran. `locate_guest` expects `UpstreamDataError`. The registered-tool count uses a literal
  per tier or is dropped in favour of WP-I. Log wording is replaced by one stable token (exit code,
  phase name, or a `correlation_id=` presence), and "appears once" tests assert a single warning
  occurrence by a stable code, not a text count.
* Acceptance: both files pass; `server.py` stays above 90%.
* Model: sonnet.

## Counts

| Category | Kept, rewrite assigned | Deleted | Total |
|---|---|---|---|
| vacuous | 16 | 1 | 17 |
| brittle | 54 | 0 | 54 |
| irrelevant | 1 | 2 | 3 |
| duplicate | 4 | 135 | 139 |
| **total** | 75 | 138 | 213 |

"weak" findings are counted as vacuous. Where a test has two categories (for example brittle plus duplicate) the first is counted. Deleted counts are test functions; parametrized functions expand to many pytest cases. Order-dependent tests are counted under brittle.

## Verification

Run in the audit worktree after the deletions:

* `uv run --frozen pytest -q -p no:cacheprovider --no-cov <touched files>`: 1562 passed, 1 failed
  (`test_foreign_exc_text_suppressed`, failing at baseline, WP-L).
* `make lint`: passes. `scripts/grep_gates.sh`: OK.
* `uv run --frozen pytest -q -p no:cacheprovider tests/unit tests/harness tests/security`:
  3535 passed, 9 skipped, 3 failed (the three baseline failures). `scripts/coverage_gate.py`: every gated
  module outside `tools/` is at or above 90% (errors 98.5, validation 96.2, output 98.8, config 97.7, auth
  97.8, tls 100, audit 98.6, logsetup 99.3, policy 94.6, client 97.4, endpoints 98.8, privcheck 100,
  server 99.6). The `tools/` modules fail the gate in this run only because `tests/tools/` was not
  run (identical to the baseline numbers, so the deletions did not change them).

Order-dependence check on m2 at 535e115 (merged into this branch): every audited file was run alone
(`pytest --no-cov <file>`), and the whole audited set was run under `-n 4`. Alone, only
`test_logsetup.py` fails (`test_foreign_exc_text_suppressed`). Under `-n 4` the full set gave one failure
(the same test) because the xdist distribution happened to avoid the canary/server ordering; the
targeted `-n 4` run above reproduces the canary failures. The single test
`test_server_dev.py::test_startup_failures_never_leak_secret` fails alone. No other audited test is
order-dependent.
