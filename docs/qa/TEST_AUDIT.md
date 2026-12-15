# Test audit (T-079, batches 1 and 2)

Auditor: QA Lead. Batch 1 covers every file under `tests/unit/`, `tests/harness/`,
`tests/security/`, `tests/integration/` and `tests/test_smoke.py`. Batch 2 covers `tests/tools/`
(section "Batch 2"). The re-review of the worker branches is at the end ("Re-review of worker branches").
Criteria are the team's decisions D-13 and D-15: **vacuous** (cannot fail for a real defect),
**brittle** (breaks on a harmless change, including **order-dependent**: passes only because an earlier test set global state such as logger levels/handlers, env vars, module globals or registries), **irrelevant** (tests nothing in this project's contract),
**duplicate** (an exact subset of another surviving test).

Policy applied:

* Pure duplicates and unrewritable irrelevant/vacuous tests were deleted in this commit.
* Security-relevant weak tests (SR-xx, hostile corpus, canary/egress nets, secrets, TLS,
  allowlists, tiers, audit) were **not** deleted. Each has a work package (WP) with a rewrite brief.
* A deletion was only made when every case of the deleted test is asserted by a surviving test, and
  every deletion row names that test as `file::name`. Where the check found a case no survivor
  asserts, the row says so and a work package (WP-R1 to WP-R4) restores it.
* Per-module coverage gates still pass for every non-tools module after the deletions
  (see "Verification"). Nothing had to be restored.

## Baseline defects found while auditing

Baseline run (before any change): `3 failed, 3834 passed, 11 skipped`. All three failures are test
problems, not product bugs:

| Test | Cause | Resolution |
|---|---|---|
| `tests/unit/test_logsetup.py::test_foreign_exc_text_suppressed` | Brittle (order-dependent) and wrong. Fails even alone. It feeds a hand-built `LogRecord` to pytest's `caplog` handler, which has no `RedactingFilter`, so the planted canary is visible. The product behaviour on the configured handler is correct. | assigned: T-080 (dev-m2-logcap) |
| `tests/harness/test_canary.py::test_leaks_are_detected[log_exc]` and `[log_extra]` | Brittle (order-dependent). Passes alone and under `make test` ordering (harness first). After `tests/integration` runs, the in-process `startup()` has installed the global redacting record factory and `debug_tracebacks=False`, so the canary is redacted before `leak_check` sees it and "DID NOT RAISE" results. Reproduce: `pytest tests/integration tests/harness/test_canary.py`. Random order or xdist will break it. | WP-C (conftest isolation; overlaps T-080 logger-state isolation, so coordinate with dev-m2-logcap before starting) |
| `tests/unit/test_server_dev.py::test_startup_failures_never_leak_secret` | Brittle (order-dependent), reported by the coordinator after the xdist merge (535e115); fails in isolation. Not re-derived by this audit. | assigned: T-080 (dev-m2-logcap) |

Status: `test_foreign_exc_text_suppressed`, `test_startup_failures_never_leak_secret` and the two canary
cases are fixed by T-080 (autouse `_logging_isolation` in `tests/conftest.py`, merged in m2 at 904550f);
WP-C is closed by it. The full suite on this branch (m2 at 904550f plus the deletions) has no failures.

## Per-file summary (batch 1)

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

## Findings: tests kept, with a rewrite assigned (batch 1)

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

## Findings: tests deleted (batch 1)

| File::test | Category | Surviving test(s) and reason | Resolution |
|---|---|---|---|
| tests/unit/test_errors.py::test_invalid_http_status_dropped | duplicate | Cases asserted by `tests/unit/test_errors_qa.py::test_bad_http_status_dropped`, `tests/unit/test_errors_qa.py::test_http_status_kept`, except: the `.http_status is None` attribute is no longer asserted. | deleted (duplicate); gap restored by WP-R1 |
| tests/unit/test_errors.py::test_correlation_ids_are_random_and_well_formed | duplicate | Cases asserted by `tests/unit/test_errors_qa.py::test_correlation_ids_unique_and_validated`, except: UUID version 4 of generated ids is no longer asserted. | deleted (duplicate); gap restored by WP-R1 |
| tests/unit/test_errors.py::test_correlation_id_passthrough_and_rejection_of_bad_ids | duplicate | Cases asserted by `tests/unit/test_errors_qa.py::test_correlation_ids_unique_and_validated`, except: UUID version 4 of replacement ids is no longer asserted. | deleted (duplicate); gap restored by WP-R1 |
| tests/unit/test_errors.py::test_message_is_forced_to_printable_ascii_and_capped | duplicate | Every case asserted by `tests/unit/test_errors_qa.py::test_message_forced_to_printable_ascii`, `tests/unit/test_errors_qa.py::test_message_cap_boundary`. | deleted (duplicate) |
| tests/unit/test_errors.py::test_upstream_errors_ignore_non_mapping_and_non_str | duplicate | Every case asserted by `tests/unit/test_errors_qa.py::test_upstream_errors_non_mapping_ignored`, `tests/unit/test_errors_qa.py::test_upstream_errors_bounded_in_count_and_types`. | deleted (duplicate) |
| tests/unit/test_errors.py::test_from_pydantic_never_contains_input_values | duplicate | Every case asserted by `tests/unit/test_errors_qa.py::test_pydantic_mapping_never_echoes_input`, `tests/unit/test_errors_qa.py::test_pydantic_mapping_names_field_and_counts`. | deleted (duplicate) |
| tests/unit/test_errors.py::test_from_pydantic_reuses_our_validator_reason | duplicate | Every case asserted by `tests/unit/test_errors_qa.py::test_pydantic_mapping_reuses_our_rule_text`. | deleted (duplicate) |
| tests/unit/test_errors.py::test_to_client_error_hides_unexpected_exceptions | duplicate | Every case asserted by `tests/unit/test_errors_qa.py::test_to_client_error_hides_arbitrary_exceptions`, `tests/unit/test_errors_qa.py::test_to_client_error_keeps_given_correlation_id`. | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_to_client_error_reraises_non_exceptions | duplicate | Every case asserted by `tests/unit/test_errors.py::test_to_client_error_reraises_non_exceptions`. | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_to_client_error_reraises_cancellation | duplicate | Every case asserted by `tests/unit/test_errors.py::test_to_client_error_reraises_non_exceptions`, (its params include CancelledError). | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_validation_error_is_not_chained | duplicate | Every case asserted by `tests/unit/test_errors.py::test_to_client_error_does_not_chain_validation_error_input`. | deleted (duplicate) |
| tests/unit/test_errors_qa.py::test_undeclared_key_names_are_not_echoed | duplicate | Every case asserted by `tests/unit/test_errors.py::test_undeclared_top_level_key_becomes_placeholder`, `tests/unit/test_errors_qa.py::test_pydantic_mapping_never_echoes_input`. | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_build_path_upid_node_must_match | duplicate | Every case asserted by `tests/unit/test_validation.py::test_upid_node_mismatch_rejected_in_build_path`. | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_vmid_property | duplicate | Every case asserted by `tests/unit/test_validation.py::test_vmid_property`, `tests/unit/test_validation.py::test_accepted_paths_survive_httpx2_unchanged`. | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_build_path_property_never_escapes_segment | duplicate | Every case asserted by `tests/unit/test_validation.py::test_accepted_paths_survive_httpx2_unchanged`, `tests/unit/test_validation.py::test_validator_matches_sr07_reference`. | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_build_path_rejects_hostile_node | duplicate | Cases asserted by `tests/unit/test_validation.py::test_build_path_rejects_corpus_node`, `tests/unit/test_validation_dev.py::test_node_invalid`, except: 7 dev-only strings (`pve\x001`, `pve1` + U+202E, fullwidth `100`, `pvé1`, `a?b`, `a#b`, `a:b`) are no longer sent through build_path (NodeName still rejects them in test_node_invalid). | deleted (duplicate); gap restored by WP-R1 |
| tests/unit/test_validation_dev.py::test_safe_path_not_constructible_directly | duplicate | Every case asserted by `tests/unit/test_validation.py::test_safepath_not_constructible`. | deleted (duplicate) |
| tests/unit/test_validation_dev.py::test_pydantic_json_mode | duplicate | Every case asserted by `tests/unit/test_validation.py::test_pydantic_json_mode_and_roundtrip`. | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_redact | duplicate | Every case asserted by `tests/unit/test_output.py::test_redact_and_envelope`. | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_cap_list_bounds | duplicate | Every case asserted by `tests/unit/test_output.py::test_cap_list_bounds`. | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_o1_reviewer_example_now_fails | duplicate | Every case asserted by `tests/unit/test_output_dev.py::test_record_rejects_unsafe_field_types`, (param `str`). | deleted (duplicate) |
| tests/unit/test_output_dev.py::test_ob1_extra_allow_reviewer_example | duplicate | Every case asserted by `tests/unit/test_output_dev.py::test_ob1_record_config_locked`, (first param, extra=allow). | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_attempt_and_outcome_records | duplicate | Cases asserted by `tests/unit/test_audit.py::test_attempt_and_outcome_records`, except: the attempt record's `upid is None` and 'a file-only logger writes nothing to stdout or stderr' are no longer asserted. | deleted (duplicate); gap restored by WP-R2 |
| tests/unit/test_audit_dev.py::test_tls_verify_false_in_every_record | duplicate | Every case asserted by `tests/unit/test_audit.py::test_tls_verify_false_in_every_record`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_outcome_values_match_sr31 | duplicate | Every case asserted by `tests/unit/test_audit.py::test_outcome_values_are_exactly_sr31`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_error_outcome_takes_status_from_error | duplicate | Every case asserted by `tests/unit/test_audit.py::test_error_code_from_error_and_http_status`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_invalid_http_status_dropped | duplicate | Every case asserted by `tests/unit/test_audit.py::test_bogus_http_status_dropped`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_finish_only_once | duplicate | Every case asserted by `tests/unit/test_audit.py::test_finish_is_idempotent`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_forged_newline_yields_no_extra_line | duplicate | Cases asserted by `tests/unit/test_audit.py::test_forged_newline_vm_name_adds_no_line`, `tests/unit/test_audit.py::test_hostile_strings_cannot_forge_records`, except: 'the raw file bytes are all ASCII' (ensure_ascii) is no longer asserted. | deleted (duplicate); gap restored by WP-R2 |
| tests/unit/test_audit_dev.py::test_stderr_only_never_stdout | duplicate | Every case asserted by `tests/unit/test_audit.py::test_stderr_only_logger`, `tests/unit/test_audit.py::test_nothing_on_stdout`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_no_destination_rejected | duplicate | Every case asserted by `tests/unit/test_audit.py::test_no_destination_is_a_config_error`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_file_created_0600_and_appended | duplicate | Every case asserted by `tests/unit/test_audit.py::test_new_file_is_0600_even_with_open_umask`, `tests/unit/test_audit.py::test_existing_content_is_appended_not_truncated`, `tests/unit/test_audit.py::test_close_is_idempotent_and_later_writes_fail_closed`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_symlink_refused | duplicate | Every case asserted by `tests/unit/test_audit.py::test_symlink_rejected`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_group_readable_existing_file_refused | duplicate | Every case asserted by `tests/unit/test_audit.py::test_existing_shared_file_rejected_and_unchanged`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_non_regular_file_refused | duplicate | Every case asserted by `tests/unit/test_audit.py::test_fifo_does_not_hang_startup`, `tests/unit/test_audit.py::test_device_rejected`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_directory_refused | duplicate | Every case asserted by `tests/unit/test_audit.py::test_directory_rejected`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_foreign_owner_refused | duplicate | Every case asserted by `tests/unit/test_audit.py::test_other_owner_rejected`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_write_failure_fails_closed | duplicate | Every case asserted by `tests/unit/test_audit.py::test_attempt_write_failure_fails_closed`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_outcome_write_failure_does_not_raise | duplicate | Every case asserted by `tests/unit/test_audit.py::test_outcome_write_failure_degrades`, `tests/unit/test_audit.py::test_degraded_banner_ignores_logging_config`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_outcome_ok_returns_not_degraded | duplicate | Cases asserted by `tests/unit/test_audit.py::test_attempt_and_outcome_records`, `tests/unit/test_audit.py::test_finish_is_idempotent`, except: `call.audit_degraded is False` on success is no longer asserted. | deleted (duplicate); gap restored by WP-R2 |
| tests/unit/test_audit_dev.py::test_refused_write_failure_still_fails_closed | duplicate | Every case asserted by `tests/unit/test_audit.py::test_refused_write_failure_raises`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_finish_never_raises_au1 | duplicate | Every case asserted by `tests/unit/test_audit.py::test_any_exception_in_finish_degrades`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_huge_int_arg_does_not_break_serialization | duplicate | Every case asserted by `tests/unit/test_audit.py::test_odd_arg_values_never_break_a_record`, `tests/unit/test_audit.py::test_huge_values_are_capped`. | deleted (duplicate) |
| tests/unit/test_audit_dev.py::test_stderr_failure_closes_attempt_in_file_au2 | duplicate | Cases asserted by `tests/unit/test_audit.py::test_two_destinations_partial_write_closes_attempt`, except: the closing outcome's `error_code == internal_error` and `duration_ms is None` are no longer asserted. | deleted (duplicate); gap restored by WP-R2 |
| tests/unit/test_audit_dev.py::test_shared_directory_warning_au3 | duplicate | Every case asserted by `tests/unit/test_audit.py::test_shared_parent_directory_warned`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_token_id_rejects_non_str | duplicate | Every case asserted by `tests/unit/test_auth.py::test_non_string_token_ids_rejected`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_modes | duplicate | Cases asserted by `tests/unit/test_auth.py::test_allowed_modes`, `tests/unit/test_auth.py::test_other_modes_rejected`, except: modes 0o620 and 0o602 are no longer in the rejected list. | deleted (duplicate); gap restored by WP-R2 |
| tests/unit/test_auth_dev.py::test_secret_file_symlink_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_symlink_to_good_file_rejected`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_fifo_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_fifo_rejected_without_blocking`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_directory_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_directory_rejected`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_missing | duplicate | Every case asserted by `tests/unit/test_auth.py::test_missing_file_rejected`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_relative_path_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_relative_path_rejected`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_other_owner_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_other_owner_rejected`, `tests/unit/test_auth.py::test_other_owner_rejected_via_fstat`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_one_trailing_newline | duplicate | Every case asserted by `tests/unit/test_auth.py::test_one_trailing_newline_stripped`, `tests/unit/test_auth.py::test_bad_secret_content_rejected`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_content_rules | duplicate | Every case asserted by `tests/unit/test_auth.py::test_bad_secret_content_rejected`, `tests/unit/test_auth.py::test_bounds_inclusive`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_secret_file_too_large | duplicate | Every case asserted by `tests/unit/test_auth.py::test_bad_secret_content_rejected`, `tests/unit/test_auth.py::test_growth_after_fstat_is_capped`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_load_from_env_scrubs_variable | duplicate | Every case asserted by `tests/unit/test_auth.py::test_env_round_trip_and_scrub`, `tests/unit/test_auth.py::test_env_source_warns_without_leaking`, `tests/unit/test_auth.py::test_secret_registered_with_redactor_at_load`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_load_from_real_os_environ | duplicate | Every case asserted by `tests/unit/test_auth.py::test_real_os_environ_is_scrubbed`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_env_scrubbed_even_on_failure | duplicate | Every case asserted by `tests/unit/test_auth.py::test_env_var_removed_even_when_loading_fails`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_env_invalid_secret_scrubbed_and_not_leaked | duplicate | Every case asserted by `tests/unit/test_auth.py::test_bad_env_secret_rejected_and_scrubbed`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_env_secret_one_trailing_newline | duplicate | Every case asserted by `tests/unit/test_auth.py::test_env_round_trip_and_scrub`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_both_sources_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_env_var_removed_even_when_loading_fails`, `tests/unit/test_auth.py::test_empty_env_value_counts_as_set`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_no_source_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_no_source_is_an_error`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_invalid_token_id_refused | duplicate | Every case asserted by `tests/unit/test_auth.py::test_bad_token_ids_rejected`, `tests/unit/test_auth.py::test_env_var_removed_even_when_loading_fails`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_token_repr_str_dump_hide_secret | duplicate | Cases asserted by `tests/unit/test_auth.py::test_api_token_never_shows_secret`, except: NOT a strict subset: a token built by `load_api_token` and `repr`/`str` of `token.secret` were also covered (found by the coordinator; already in WP-AU) | deleted (duplicate); gap closed by w1 `tests/unit/test_auth.py::test_loaded_token_never_shows_secret` |
| tests/unit/test_auth_dev.py::test_token_is_frozen | duplicate | Every case asserted by `tests/unit/test_auth.py::test_api_token_is_frozen`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_api_token_validation_error_hides_input | duplicate | Every case asserted by `tests/unit/test_auth.py::test_api_token_validation_errors_hide_input`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_authorization_header_value | duplicate | Every case asserted by `tests/unit/test_auth.py::test_secret_file_round_trip`, `tests/unit/test_auth.py::test_secret_registered_with_redactor_at_load`. | deleted (duplicate) |
| tests/unit/test_auth_dev.py::test_single_unwrap_in_src | duplicate | Every case asserted by `tests/unit/test_auth.py::test_secret_unwrapped_in_one_place_only`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_defaults_from_minimal_env | duplicate | Cases asserted by `tests/unit/test_config.py::test_minimal_file_gives_secure_defaults`, `tests/unit/test_config.py::test_minimal_env_only_config`, except: the env-only path asserts only `base_url` and `tier`; the secure defaults are asserted through the file path only. | deleted (duplicate); gap restored by WP-R3 |
| tests/unit/test_config_dev.py::test_defaults_from_minimal_file | duplicate | Cases asserted by `tests/unit/test_config.py::test_minimal_file_gives_secure_defaults`, except: `s.host` for the default URL is no longer asserted. | deleted (duplicate); gap restored by WP-R3 |
| tests/unit/test_config_dev.py::test_unknown_key_in_file | duplicate | Every case asserted by `tests/unit/test_config.py::test_unknown_file_keys_are_fatal`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_unknown_table_in_file | duplicate | Every case asserted by `tests/unit/test_config.py::test_unknown_file_keys_are_fatal`, `tests/unit/test_config.py::test_flat_keys_only`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_token_secret_key_rejected_and_not_echoed | duplicate | Every case asserted by `tests/unit/test_config.py::test_secret_in_unknown_key_is_not_echoed`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_unknown_env_var | duplicate | Cases asserted by `tests/unit/test_config.py::test_unknown_env_vars_are_fatal`, except: that the error names a well-formed unknown variable (`PROXMOX_MCP_TEIR`) is no longer asserted. | deleted (duplicate); gap restored by WP-R3 |
| tests/unit/test_config_dev.py::test_unknown_tier | duplicate | Every case asserted by `tests/unit/test_config.py::test_unknown_tiers_fail`, `tests/unit/test_config.py::test_unknown_tiers_fail_from_env`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_tier_wrong_type | duplicate | Every case asserted by `tests/unit/test_config.py::test_unknown_tiers_fail`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_base_url_error_does_not_echo_value | duplicate | Every case asserted by `tests/unit/test_config.py::test_url_error_does_not_echo_credentials`, `tests/unit/test_config.py::test_url_tricks_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_proxy_accepted | duplicate | Every case asserted by `tests/unit/test_config.py::test_proxy_http_only_accepted`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_proxy_rejected | duplicate | Every case asserted by `tests/unit/test_config.py::test_proxy_rejections`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_allowlists_from_env | duplicate | Every case asserted by `tests/unit/test_config.py::test_allowlists_from_env`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_vmid_allowlist_rejected | duplicate | Every case asserted by `tests/unit/test_config.py::test_bad_allowlists_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_node_allowlist_rejected | duplicate | Every case asserted by `tests/unit/test_config.py::test_bad_allowlists_rejected`, `tests/unit/test_config.py::test_hostile_node_names_rejected_in_allowlist`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_allowlist_size_capped | duplicate | Every case asserted by `tests/unit/test_config.py::test_allowlist_cap`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_env_allowlist_empty_entry | duplicate | Every case asserted by `tests/unit/test_config.py::test_allowlists_from_env`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_settings_frozen | duplicate | Every case asserted by `tests/unit/test_config.py::test_settings_are_frozen`, `tests/unit/test_config.py::test_allowlists_are_enforced_and_immutable`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_insecure_above_read_needs_ack | duplicate | Every case asserted by `tests/unit/test_config.py::test_insecure_above_read_needs_ack`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_insecure_and_ca_bundle_exclusive | duplicate | Every case asserted by `tests/unit/test_config.py::test_insecure_with_ca_bundle_is_a_contradiction`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_file_only_keys_not_from_env | duplicate | Every case asserted by `tests/unit/test_config.py::test_trust_and_network_keys_are_file_only`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_all_weakening_settings_warned | duplicate | Cases asserted by `tests/unit/test_config.py::test_every_weakening_setting_is_warned`, except: `confirm_destructive = "client"` parsing to `ConfirmMode.CLIENT` is no longer asserted. | deleted (duplicate); gap restored by WP-R3 |
| tests/unit/test_config_dev.py::test_no_model_copy_needed_in_src | duplicate | Every case asserted by `tests/unit/test_config.py::test_model_copy_never_used_on_settings_in_src`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_bool_keys_are_strict | duplicate | Every case asserted by `tests/unit/test_config.py::test_booleans_are_strict_in_files`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_audit_log_path_not_a_directory | duplicate | Every case asserted by `tests/unit/test_config.py::test_audit_path_must_not_be_a_directory`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_numeric_bounds | duplicate | Cases asserted by `tests/unit/test_config.py::test_bounds_reject`, `tests/unit/test_config.py::test_env_numbers_strict`, except: a negative `timeout_pool` is no longer in the rejected list. | deleted (duplicate); gap restored by WP-R3 |
| tests/unit/test_config_dev.py::test_numeric_values_accepted | duplicate | Every case asserted by `tests/unit/test_config.py::test_bounds_accept`, `tests/unit/test_config.py::test_zero_mutation_limits_disable_mutations`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_path_from_env | duplicate | Every case asserted by `tests/unit/test_config.py::test_config_path_from_env_variable`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_path_must_be_absolute | duplicate | Every case asserted by `tests/unit/test_config.py::test_relative_config_path_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_modes | duplicate | Every case asserted by `tests/unit/test_config.py::test_config_modes_accepted`, `tests/unit/test_config.py::test_group_or_world_writable_config_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_symlink_refused | duplicate | Every case asserted by `tests/unit/test_config.py::test_symlinked_config_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_fifo_refused | duplicate | Every case asserted by `tests/unit/test_config.py::test_fifo_config_rejected_without_blocking`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_missing | duplicate | Every case asserted by `tests/unit/test_config.py::test_missing_config_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_other_owner_refused | duplicate | Every case asserted by `tests/unit/test_config.py::test_config_owned_by_other_user_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_too_large | duplicate | Every case asserted by `tests/unit/test_config.py::test_oversized_config_rejected`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_invalid_toml | duplicate | Every case asserted by `tests/unit/test_config.py::test_invalid_toml_error_names_position_not_content`. | deleted (duplicate) |
| tests/unit/test_config_dev.py::test_config_file_invalid_utf8 | duplicate | Every case asserted by `tests/unit/test_config.py::test_non_utf8_config_rejected`. | deleted (duplicate) |
| tests/unit/test_logsetup.py::test_forbidden_chars_helper_sanity | vacuous | Every case asserted by (none: tests a test helper; `isinstance(list)` is always true. The helper is exercised by every test that calls `forbidden_chars`). | deleted (vacuous) |
| tests/unit/test_logsetup_dev.py::test_register_requires_str | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_register_rejects_short_and_non_str`. | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_register_rejects_short | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_register_rejects_short_and_non_str`. | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_library_debug_is_silent | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_library_debug_silent`. | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_stdout_root_handler_removed | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_stdout_handlers_removed_and_nothing_on_stdout`. | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_warnings_go_to_stderr | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_warnings_go_to_stderr_redacted`. | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_ensure_redaction_reinstalls_replaced_factory | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_replaced_record_factory_is_reinstalled`. | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_uncaught_exception_in_subprocess_does_not_leak | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_uncaught_exception_never_shows_secret`. | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_redaction_is_fast_on_hostile_input | duplicate | Every case asserted by `tests/unit/test_logsetup.py::test_redaction_is_bounded` ((its payloads are a subset of the QA payloads; both are wall-clock tests, WP-L)). | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_logsetup_never_unwraps_secrets | duplicate | Every case asserted by `tests/unit/test_auth.py::test_secret_unwrapped_in_one_place_only` ((repo-wide `get_secret_value(` gate; the extra `SecretStr` ban was arbitrary)). | deleted (duplicate) |
| tests/unit/test_logsetup_dev.py::test_writes_to_stdout_detection | duplicate | Cases asserted by `tests/unit/test_logsetup.py::test_stdout_handlers_removed_and_nothing_on_stdout`, except: that a handler on a non-stdout stream (StringIO, NullHandler) survives `configure_logging` is no longer asserted; it called a private helper. | deleted (duplicate); gap restored by WP-R3 |
| tests/unit/test_tls_dev.py::test_ca_bundle_is_the_only_trust | duplicate | Every case asserted by `tests/unit/test_tls.py::test_bundle_is_the_only_trust_anchor`, `tests/unit/test_tls.py::test_ssl_cert_env_ignored_with_bundle`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_no_stderr_output_when_verifying | duplicate | Cases asserted by `tests/unit/test_tls.py::test_verifying_context_prints_nothing`, except: the system-store path (`build_ssl_context(None, False)`) is no longer asserted silent. | deleted (duplicate); gap restored by WP-R4 |
| tests/unit/test_tls_dev.py::test_never_uses_env_reading_stdlib_helpers | duplicate | Every case asserted by `tests/unit/test_tls.py::test_env_reading_ssl_apis_never_called`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_real_system_store_does_not_load_env_ca | duplicate | Every case asserted by `tests/unit/test_tls.py::test_ssl_cert_env_ignored_with_system_store`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_no_system_store_fails_closed | duplicate | Every case asserted by `tests/unit/test_tls.py::test_missing_system_store_fails_closed`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_ca_bundle_directory | duplicate | Every case asserted by `tests/unit/test_tls.py::test_directory_bundle`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_ca_bundle_without_certificates | duplicate | Cases asserted by `tests/unit/test_tls.py::test_bad_bundle_content`, except: a well-formed `BEGIN/END CERTIFICATE` block with an invalid body is no longer a case. | deleted (duplicate); gap restored by WP-R4 |
| tests/unit/test_tls_dev.py::test_insecure_context | duplicate | Every case asserted by `tests/unit/test_tls.py::test_insecure_context_properties`, `tests/unit/test_tls.py::test_insecure_banner_every_time_on_stderr_only`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_warns_every_time | duplicate | Every case asserted by `tests/unit/test_tls.py::test_insecure_banner_every_time_on_stderr_only`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_warning_not_hidden_by_log_level | duplicate | Every case asserted by `tests/unit/test_tls.py::test_insecure_banner_ignores_logging_config`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_survives_missing_stderr | duplicate | Every case asserted by `tests/unit/test_tls.py::test_insecure_banner_survives_missing_stderr`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_insecure_with_ca_bundle_is_rejected | duplicate | Every case asserted by `tests/unit/test_tls.py::test_insecure_and_bundle_contradict`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_partial_chain_cleared | duplicate | Every case asserted by `tests/unit/test_tls.py::test_verifying_context_properties`. | deleted (duplicate) |
| tests/unit/test_tls_dev.py::test_leaf_only_bundle_refused | duplicate | Every case asserted by `tests/unit/test_tls.py::test_leaf_as_ca_bundle_rejected_with_guidance`. | deleted (duplicate) |
| tests/unit/test_client_qa.py::test_v4_fullwidth_node_from_upstream_is_rejected | duplicate | Cases asserted by `tests/unit/test_validation_dev.py::test_v4_upstream_fullwidth_rejected_raw`, except: the case `"pve" + fullwidth("1")` is not in the dev parametrization. | deleted (duplicate); gap restored by WP-R1 |
| tests/unit/test_client_dev.py::test_unterminated_string_body_is_fast_cl1 | duplicate | Cases asserted by `tests/unit/test_client_qa.py::test_cl1_unterminated_quote_string_body_finishes_under_one_second`, except: `isinstance(err, UpstreamError)` and `err.http_status == status` are no longer asserted (the QA test only requires `ProxmoxMCPError`). | deleted (duplicate); gap restored by WP-R4 |
| tests/unit/test_client_dev.py::test_595_message | irrelevant | Every case asserted by `tests/unit/test_client_dev.py::test_status_mapping`, (595 maps to UpstreamError) (asserted only the word `node` in a message). | deleted (irrelevant) |
| tests/unit/test_endpoints_dev.py::test_no_dangerous_params | duplicate | Every case asserted by `tests/security/test_registry_golden.py::test_golden_file_invariants`, `tests/security/test_registry_golden.py::test_registry_matches_golden_file`. | deleted (duplicate) |
| tests/unit/test_endpoints_dev.py::test_lxc_config_update_excludes_network_keys_d04 | duplicate | Every case asserted by `tests/security/test_registry_golden.py::test_registry_matches_golden_file`, `tests/security/test_registry_golden.py::test_golden_file_invariants` ((the exact param set is in the golden file; the network keys are in `_NEVER_PARAM_KEYS`)). | deleted (duplicate) |
| tests/unit/test_endpoints_dev.py::test_qemu_config_update_allowlist | duplicate | Every case asserted by `tests/security/test_registry_golden.py::test_registry_matches_golden_file` ((exact param set is in the golden file)). | deleted (duplicate) |
| tests/unit/test_endpoints_dev.py::test_e1_delete_only_on_destructive_endpoints | duplicate | Every case asserted by `tests/security/test_registry_golden.py::test_golden_file_invariants`. | deleted (duplicate) |
| tests/harness/test_fake_pve.py::test_unencoded_dot_segments_are_collapsed_by_httpx2 | irrelevant | Every case asserted by `tests/unit/test_validation.py::test_accepted_paths_survive_httpx2_unchanged`, `tests/unit/test_client_dev.py::test_exact_raw_path_with_percent_encoding` (it asserted httpx2's own dot-segment normalisation (third-party behaviour)). | deleted (irrelevant) |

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

## Batch 2: `tests/tools/`

Same criteria and method as batch 1. A `*_dev.py` test was deleted only when every case it runs is
asserted, with an equal or stronger oracle, by the named surviving test(s). Corpus membership was
checked by script for every "bad argument" case (`tests/fixtures/hostile`), and dev tests that carry
cases outside the corpus, an exact error code where the QA twin accepts two, or a positive-path
assertion were **kept**. Baseline before any change: `tests/tools` 2502 passed (0 failed). After the 48
deletions: 2422 passed. No product defect was found.

### Per-file summary (batch 2)

| File | Result |
|---|---|
| `tests/tools/conftest.py`, `tests/tools/test_support_dev.py` | No findings. |
| `tests/tools/test_package_dev.py` | 1 brittle (hard-coded tool names and a tier literal), WP-TB. |
| `tests/tools/test_server_status.py` | No findings. |
| `tests/tools/test_server_status_dev.py` | 4 deleted (duplicate); 1 brittle (numeric defaults), WP-TB. |
| `tests/tools/test_cluster.py` | 4 weak oracles, WP-TC1. |
| `tests/tools/test_cluster_dev.py` | 3 deleted (duplicate); 1 brittle (pins the `[truncated]` suffix), WP-TC1. |
| `tests/tools/test_snapshots_read.py` | 4 findings (3 weak oracles, 1 hard-coded default cap), WP-TC1. |
| `tests/tools/test_snapshots_dev.py` | 8 deleted (duplicate); 1 brittle (`str(schema)` repr), WP-TC1. |
| `tests/tools/test_storage.py` | 6 findings (4 weak oracles, enum order, hard-coded default cap), WP-TC1. |
| `tests/tools/test_storage_dev.py` | 8 deleted (duplicate). No findings. |
| `tests/tools/test_tasks.py` | 4 weak oracles, WP-TC2. |
| `tests/tools/test_tasks_dev.py` | 16 deleted (duplicate). No findings. |
| `tests/tools/test_qemu_read.py` | 9 findings: 8 weak oracles (WP-TC3), 1 flaky (P1, WP-F1). |
| `tests/tools/test_qemu_read_dev.py` | 5 deleted (duplicate). No findings. |
| `tests/tools/test_lxc_read.py` | 9 findings: 8 weak oracles (WP-TC3), 1 flaky (P1, WP-F1). |
| `tests/tools/test_lxc_read_dev.py` | 4 deleted (duplicate); 1 brittle (`or` of two orderings), WP-TC3. |

### P1: a flaky pattern in `tests/tools` (and one in `tests/unit`)

Every error result carries `correlation_id=<uuid4>` in its text and in `structured_content`. A test that
asserts a **short, hex-looking string is absent** from such text fails at random, because the id can
contain it. Measured: a uuid4 contains `101` in 0.50% of draws and `201` in 0.49% (200000 draws).

Found in `tests/tools` (a script and a grep over every `not in` on a result, and over every needle
loop, both on error and on success outputs; success outputs carry no id and are safe):

* `test_qemu_read.py::test_denied_response_does_not_reveal_guest_existence` (`"101" not in ...`) and
  `test_lxc_read.py::test_denied_response_does_not_reveal_guest_existence` (`"201" not in ...`).
  The first arm of the `or` (`real.structured_content == ghost.structured_content`) can never be true
  because the two results have different ids, so the second arm is the only check. WP-F1.
* No other needle in `tests/tools` is both hex-only and checked against an error result (`vm100`, `pve1`,
  `Traceback`, `db01`, `8006`, `201`/`202` on success outputs are either not hex or only seen on
  success).

Found in `tests/unit` while reviewing the w3 branch: `test_config_dev.py::test_env_value_syntax` asserts
`value.strip() not in str(err)` for the values `-5`, `5e2`, `1e3`. Measured false-failure rate of that
assertion over 3000 draws each: 11.8% (`-5`), 0.67% (`5e2`), 0.2% (`1e3`). It failed 3 of 20 alone runs.
This is the failure the worker saw once after a mutation run and could not reproduce in 6 reruns; it is
not a stale `.pyc`. Sent back (see "Re-review"). The old `"1" not in str(err)...` clause removed from
`test_unknown_env_vars_are_fatal` by the same worker was the same defect.

Rule for every WP: never assert the absence of a short string made of `[0-9a-f-]` from text that
carries a `correlation_id`. Strip the id first (`re.sub(r"\s*\[correlation_id=[^\]]*\]", "", text)` or
compare `to_client()` minus the `correlation_id` key), or use a needle that cannot occur in a uuid.

### Findings: tests kept, with a rewrite assigned (batch 2)

| File::test | Category | Reason | Resolution |
|---|---|---|---|
| tests/tools/test_package_dev.py::test_declared_tools_are_known_read_tools | brittle | Hard-codes four tool names and `spec.tier is Tier.READ  # M2 so far`; breaks when the first lifecycle tool lands. | WP-TB |
| tests/tools/test_server_status_dev.py::test_defaults | brittle | Pins the numeric tuning defaults (10, 100, 500) inside a whole-dict equality. | WP-TB |
| tests/tools/test_cluster.py::test_upstream_errors_are_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. 401 reported as `not_found` passes (6 behaviours x 3 tools). | WP-TC1 |
| tests/tools/test_cluster.py::test_list_nodes_hostile_node_rejected_no_followup | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC1 |
| tests/tools/test_cluster.py::test_cluster_status_hostile_node_rejected_no_followup | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC1 |
| tests/tools/test_cluster.py::test_malformed_bodies_are_safe | vacuous | Accepts an error or clean output, and the error arm accepts nine codes. | WP-TC1 |
| tests/tools/test_cluster_dev.py::test_list_nodes_sanitizes_strings | brittle | Pins the `[truncated]` suffix text. | WP-TC1 |
| tests/tools/test_snapshots_read.py::test_wrong_type_corpus | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC1 |
| tests/tools/test_snapshots_read.py::test_malformed_bodies_fail_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. | WP-TC1 |
| tests/tools/test_snapshots_read.py::test_duplicate_current_entries_fail_closed | vacuous | Accepts both an error and a successful result; the product does one. | WP-TC1 |
| tests/tools/test_snapshots_read.py::test_huge_list_capped | brittle | Hard-codes the default list cap 500. | WP-TC1 |
| tests/tools/test_snapshots_dev.py::test_registered_read_only | brittle | `"'qemu'" in str(schema)` matches a dict repr. | WP-TC1 |
| tests/tools/test_storage.py::test_list_storage_upstream_invalid_ids_rejected_no_partial | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC1 |
| tests/tools/test_storage.py::test_list_storage_wrong_type_corpus | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC1 |
| tests/tools/test_storage.py::test_content_wrong_type_corpus | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC1 |
| tests/tools/test_storage.py::test_list_storage_malformed_bodies_fail_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. | WP-TC1 |
| tests/tools/test_storage.py::test_content_enum_is_exactly_the_registry_set | brittle | Compares the enum as a list, so it pins the order. | WP-TC1 |
| tests/tools/test_storage.py::test_content_huge_list_capped_not_fully_returned | brittle | Hard-codes the default list cap 500. | WP-TC1 |
| tests/tools/test_tasks.py::test_upid_for_other_guest_refused_zero_requests | vacuous | Asserts only `is_error`; a wrong-reason error (for example `invalid_input`) passes. | WP-TC2 |
| tests/tools/test_tasks.py::test_list_tasks_vmid_allowlist_hides_other_and_nodelevel_tasks | vacuous | Accepts `{"100","200","0100"}` or `{"100","200"}`: ambiguous about a leading-zero id. | WP-TC2 |
| tests/tools/test_tasks.py::test_log_response_with_oversized_lines_is_bounded | vacuous | Accepts an error or clean output. | WP-TC2 |
| tests/tools/test_tasks.py::test_malformed_bodies_fail_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. | WP-TC2 |
| tests/tools/test_qemu_read.py::test_upstream_errors_are_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. (6 behaviours x 3 tools). | WP-TC3 |
| tests/tools/test_qemu_read.py::test_404_for_missing_guest_is_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. The expected code is `not_found`. | WP-TC3 |
| tests/tools/test_qemu_read.py::test_malformed_bodies_are_safe | vacuous | Accepts an error or clean output, and the error arm accepts nine codes. | WP-TC3 |
| tests/tools/test_qemu_read.py::test_cluster_list_hostile_node_rejected_no_followup | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC3 |
| tests/tools/test_qemu_read.py::test_cluster_list_hostile_vmid_rejected_no_followup | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC3 |
| tests/tools/test_qemu_read.py::test_per_node_list_hostile_vmid_rejected_no_partial | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC3 |
| tests/tools/test_qemu_read.py::test_fullwidth_node_from_upstream_rejected | vacuous | Under an allowlist it accepts both an error and an empty list. | WP-TC3 |
| tests/tools/test_qemu_read.py::test_second_order_wrong_type_corpus_no_followup | vacuous | Accepts an error from `SAFE_ERRORS` or clean output. | WP-TC3 |
| tests/tools/test_qemu_read.py::test_denied_response_does_not_reveal_guest_existence | brittle | P1 flaky: asserts `"101"`/`"201"` absent from an error result that carries a random uuid4 correlation id (about 0.5% of runs); the `or` leaves the equality arm dead. | WP-F1 |
| tests/tools/test_lxc_read.py::test_upstream_errors_are_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. (6 behaviours x 3 tools). | WP-TC3 |
| tests/tools/test_lxc_read.py::test_404_for_missing_guest_is_safe | vacuous | `error_code in SAFE_ERRORS` accepts nine codes, so a wrong-reason error passes. The expected code is `not_found`. | WP-TC3 |
| tests/tools/test_lxc_read.py::test_malformed_bodies_are_safe | vacuous | Accepts an error or clean output, and the error arm accepts nine codes. | WP-TC3 |
| tests/tools/test_lxc_read.py::test_cluster_list_hostile_node_rejected_no_followup | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC3 |
| tests/tools/test_lxc_read.py::test_cluster_list_hostile_vmid_rejected_no_followup | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC3 |
| tests/tools/test_lxc_read.py::test_per_node_list_hostile_vmid_rejected_no_partial | vacuous | Accepts either `upstream_invalid_data` or `response_too_large`; the product does one of them for a given input. | WP-TC3 |
| tests/tools/test_lxc_read.py::test_fullwidth_node_from_upstream_rejected | vacuous | Under an allowlist it accepts both an error and an empty list. | WP-TC3 |
| tests/tools/test_lxc_read.py::test_second_order_wrong_type_corpus_no_followup | vacuous | Accepts an error from `SAFE_ERRORS` or clean output. | WP-TC3 |
| tests/tools/test_lxc_read.py::test_denied_response_does_not_reveal_guest_existence | brittle | P1 flaky: asserts `"101"`/`"201"` absent from an error result that carries a random uuid4 correlation id (about 0.5% of runs); the `or` leaves the equality arm dead. | WP-F1 |
| tests/tools/test_lxc_read_dev.py::test_get_container_config_drops_lxc_raw_and_secrets | brittle | Compares disk slots with `==` against two literal orderings joined by `or`. | WP-TC3 |

### Findings: tests deleted (batch 2)

| File::test | Category | Surviving test(s) and reason | Resolution |
|---|---|---|---|
| tests/tools/test_server_status_dev.py::test_reflects_settings | duplicate | Every case asserted by `tests/tools/test_server_status.py::test_each_field_reflects_config`, `tests/tools/test_server_status.py::test_tls_verify_false_at_every_tier`, `tests/tools/test_server_status.py::test_no_secrets_urls_or_allowlists_in_output`. | deleted (duplicate) |
| tests/tools/test_server_status_dev.py::test_cached_pve_version_is_sanitized | duplicate | Every case asserted by `tests/tools/test_server_status.py::test_pve_version_hostile_text_sanitized`. | deleted (duplicate) |
| tests/tools/test_server_status_dev.py::test_no_secrets_in_output | duplicate | Every case asserted by `tests/tools/test_server_status.py::test_no_secrets_urls_or_allowlists_in_output`, `tests/tools/test_server_status.py::test_output_has_no_sensitive_looking_keys`. | deleted (duplicate) |
| tests/tools/test_server_status_dev.py::test_is_read_tier_and_listed | duplicate | Every case asserted by `tests/tools/test_server_status.py::test_each_field_reflects_config` (asserted only that the tool is listed; every surviving test calls it through the registry). | deleted (duplicate) |
| tests/tools/test_cluster_dev.py::test_list_nodes_filtered_by_allowlist_before_cap | duplicate | Every case asserted by `tests/tools/test_cluster.py::test_list_cap_applies_after_allowlist` (identical). | deleted (duplicate) |
| tests/tools/test_cluster_dev.py::test_get_node_status_denied_node_sends_no_request | duplicate | Every case asserted by `tests/tools/test_cluster.py::test_node_status_denied_node_sends_nothing` (identical). | deleted (duplicate) |
| tests/tools/test_cluster_dev.py::test_get_cluster_status_filtered_by_allowlist | duplicate | Every case asserted by `tests/tools/test_cluster.py::test_cluster_status_hides_nodes_and_omits_cluster_node_count`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_only_current_is_marked | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_untrusted_text_key_and_unknown_fields_from_upstream_ignored`, `tests/tools/test_snapshots_read.py::test_current_flag_depends_on_exact_name_only`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_hostile_description_sanitized | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_description_opt_in_confined_and_clean`, `tests/tools/test_snapshots_read.py::test_hostile_strings_in_non_name_fields_are_clean`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_untrusted_text_key_from_upstream_ignored | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_untrusted_text_key_and_unknown_fields_from_upstream_ignored`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_cap | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_list_cap_applied`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_invalid_guest_type_sends_nothing | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_invalid_guest_type_sends_no_request`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_allowlist_refusal_sends_nothing | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_vmid_not_allowed_refused_zero_requests`, `tests/tools/test_snapshots_read.py::test_node_not_allowed_refused_zero_requests`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_revalidates_parent | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_parent_must_be_a_valid_snapshot_name`, `tests/tools/test_snapshots_read.py::test_hostile_snapshot_identifier_from_upstream_errors_without_partial_output`. | deleted (duplicate) |
| tests/tools/test_snapshots_dev.py::test_malformed_upstream | duplicate | Every case asserted by `tests/tools/test_snapshots_read.py::test_malformed_payloads_fail_closed`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_storage_hostile_comment_sanitized | duplicate | Every case asserted by `tests/tools/test_storage.py::test_comment_opt_in_confined_and_clean`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_storage_cap | duplicate | Every case asserted by `tests/tools/test_storage.py::test_list_storage_huge_list_capped`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_storage_node_not_allowed_sends_nothing | duplicate | Every case asserted by `tests/tools/test_storage.py::test_node_not_allowed_refused_zero_requests`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_content_bad_enum_sends_nothing | duplicate | Every case asserted by `tests/tools/test_storage.py::test_content_enum_non_member_sends_nothing`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_content_node_not_allowed_sends_nothing | duplicate | Every case asserted by `tests/tools/test_storage.py::test_node_not_allowed_refused_zero_requests`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_content_vmid_filter_not_allowed_sends_nothing | duplicate | Every case asserted by `tests/tools/test_storage.py::test_vmid_filter_outside_allowlist_refused_zero_requests`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_content_vmid_allowlist_filters_before_cap | duplicate | Every case asserted by `tests/tools/test_storage.py::test_vmid_allowlist_applies_before_cap`, `tests/tools/test_storage.py::test_vmid_allowlist_guest_less_volumes_policy`, `tests/tools/test_storage.py::test_content_vmid_field_wrong_type_fails_closed_under_allowlist`. | deleted (duplicate) |
| tests/tools/test_storage_dev.py::test_list_content_cap | duplicate | Every case asserted by `tests/tools/test_storage.py::test_content_cap_applied_with_flags`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_list_tasks_cap | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_list_tasks_cap_and_huge_list`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_list_tasks_node_not_allowed_sends_nothing | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_list_tasks_node_not_allowed_zero_requests`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_list_tasks_vmid_filter_not_allowed_sends_nothing | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_list_tasks_vmid_filter_outside_allowlist_zero_requests`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_list_tasks_vmid_allowlist_filters_before_cap | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_list_tasks_allowlist_applied_before_cap`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_list_tasks_allowlist_hides_foreign_guest_tasks | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_list_tasks_vmid_allowlist_hides_other_and_nodelevel_tasks`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_list_tasks_row_node_must_match | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_list_tasks_row_node_must_equal_requested_node`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_list_tasks_hostile_strings_sanitized | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_status_and_list_text_fields_clean_for_every_payload`, `tests/tools/test_tasks.py::test_list_tasks_returned_upids_are_unchanged_and_reusable`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_get_task_status_node_mismatch_sends_nothing | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_upid_for_another_node_sends_nothing`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_task_log_node_mismatch_sends_nothing | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_upid_for_another_node_sends_nothing`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_get_task_status_node_not_allowed_sends_nothing | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_upid_node_refused_by_allowlist_sends_nothing`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_task_log_node_not_allowed_sends_nothing | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_upid_node_refused_by_allowlist_sends_nothing`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_get_task_status_exitstatus_sanitized_and_capped | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_exitstatus_is_sanitized_and_capped`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_get_task_status_upstream_identity_not_trusted | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_status_identity_not_taken_from_upstream`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_task_log_hostile_lines_sanitized | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_log_text_opt_in_confined_to_untrusted_text_and_clean`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_task_log_hostile_lines_not_returned_by_default | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_log_text_absent_by_default`. | deleted (duplicate) |
| tests/tools/test_tasks_dev.py::test_task_of_allowed_guest_passes | duplicate | Every case asserted by `tests/tools/test_tasks.py::test_upid_for_allowed_guest_is_requested`. | deleted (duplicate) |
| tests/tools/test_qemu_read_dev.py::test_list_vms_denied_node_sends_no_request | duplicate | Every case asserted by `tests/tools/test_qemu_read.py::test_list_denied_node_sends_zero_requests` (identical). | deleted (duplicate) |
| tests/tools/test_qemu_read_dev.py::test_list_vms_malformed_vmid | duplicate | Every case asserted by `tests/tools/test_qemu_read.py::test_cluster_list_wrong_type_vmid_no_partial` (the dev case 1.5 is the same non-integer-float class as the surviving 100.5; every other case is literally present). | deleted (duplicate) |
| tests/tools/test_qemu_read_dev.py::test_get_vm_status_drops_unknown_and_uses_arguments | duplicate | Every case asserted by `tests/tools/test_qemu_read.py::test_status_unknown_keys_dropped_and_identity_from_arguments`. | deleted (duplicate) |
| tests/tools/test_qemu_read_dev.py::test_get_vm_config_description_sanitized | duplicate | Every case asserted by `tests/tools/test_qemu_read.py::test_description_hostile_corpus_sanitized_and_capped`, `tests/tools/test_qemu_read.py::test_config_hostile_strings_in_every_text_field`. | deleted (duplicate) |
| tests/tools/test_qemu_read_dev.py::test_get_vm_config_free_text_gating | duplicate | Every case asserted by `tests/tools/test_qemu_read.py::test_description_absent_by_default`, `tests/tools/test_qemu_read.py::test_description_opt_in_only_under_untrusted_text`. | deleted (duplicate) |
| tests/tools/test_lxc_read_dev.py::test_list_containers_denied_node_sends_no_request | duplicate | Every case asserted by `tests/tools/test_lxc_read.py::test_list_denied_node_sends_zero_requests` (identical). | deleted (duplicate) |
| tests/tools/test_lxc_read_dev.py::test_get_container_status_drops_unknown_and_uses_arguments | duplicate | Every case asserted by `tests/tools/test_lxc_read.py::test_status_unknown_keys_dropped_and_identity_from_arguments`. | deleted (duplicate) |
| tests/tools/test_lxc_read_dev.py::test_get_container_config_sanitizes | duplicate | Every case asserted by `tests/tools/test_lxc_read.py::test_config_hostile_strings_in_every_text_field`, `tests/tools/test_lxc_read.py::test_description_hostile_corpus_sanitized_and_capped`. | deleted (duplicate) |
| tests/tools/test_lxc_read_dev.py::test_get_container_config_free_text_gating | duplicate | Every case asserted by `tests/tools/test_lxc_read.py::test_description_absent_by_default`, `tests/tools/test_lxc_read.py::test_description_opt_in_only_under_untrusted_text`. | deleted (duplicate) |

Dev tests kept on purpose (not strict subsets), for the record:

* `test_snapshots_dev.py`: `test_invalid_vmid_sends_nothing` (1.5 and 10**12 are not in the vmid
  corpus), `test_revalidates_snapshot_name` (exact `upstream_invalid_data`; `1abc`, `Current`, `CURRENT`,
  `x*41` and the fullwidth name are not in the corpus; the QA lookalike accepts two outcomes),
  `test_descriptions_gated` (positive case), `test_list_snapshots_qemu/lxc`.
* `test_storage_dev.py`: `test_list_storage_untrusted_text_key_from_upstream_ignored` (the QA smuggle
  test runs only with the flag off), `test_list_storage_revalidates_storage_id` and
  `test_list_content_bad_storage_id_sends_nothing` (ids `../x`, `1abc`, `x*101`, `a..b`, `a b`, `loc\nal`
  are not in the corpus), `test_list_content_notes_gated_and_hostile`, `test_list_storage_comment_gated`.
* `test_tasks_dev.py`: `test_list_tasks_revalidates_upid` (non-string upstream UPIDs),
  `test_get_task_status_malformed_upid_sends_nothing` and `test_task_log_malformed_upid_sends_nothing`
  (strings outside the corpus), `test_task_log_bounds_send_nothing`, `test_task_log_start_and_limit_required`,
  `test_task_log_200_line_cap_even_if_upstream_ignores_limit` (limit 7), `test_task_of_disallowed_guest_refused_without_request`
  (asserts `target_not_allowed`; the QA twin checks only `is_error`), `test_node_level_task_unaffected_by_vmid_allowlist`.
* `test_qemu_read_dev.py` / `test_lxc_read_dev.py`: `test_list_*_rejects_bad_node` (`pve1/../x` and `5`
  are not in the node corpus), `test_rejects_bad_arguments`, `test_*_hostile_node_in_cluster_resources`
  (exact `upstream_invalid_data` where the QA twin accepts `response_too_large` too),
  `test_list_*_cap` and `test_list_*_allowlists_before_cap` (unfiltered cap and node-plus-vmid filtering
  are not exercised by the QA cap test), `test_denied_target_sends_no_request` (boundary `102` against
  `100-101`, qemu), `test_list_vms_sanitizes_and_drops_extras` (opt-in smuggle key),
  `test_get_container_config_ignores_upstream_untrusted_text_key` (opt-in smuggle key), the
  malformed-payload tests and the happy paths with exact values.
* `test_cluster_dev.py`: the exact error-code tests, which are stronger than the QA tests.

### Noted, no action (batch 2)

* `tests/tools` tests go through the public harness (`ToolHarness`) only; the harness's use of the
  production `tools.REGISTRY` through the policy layer is correct and not a finding.
* Storage content with `allowed_vmids` set silently drops a row whose `vmid` is malformed, where the
  same row raises `upstream_invalid_data` without an allowlist. This is fail-closed and consistent with
  the allowlist design (`test_content_vmid_field_wrong_type_fails_closed_under_allowlist` pins it).


## Work packages

Each WP is sized for one worker. Common acceptance for every WP: the listed tests pass,
`make lint` and `scripts/grep_gates.sh` pass, `scripts/coverage_gate.py` still passes for every module
it gates, and the rewritten test **fails when the defect it guards is introduced** (mutation spot
check: revert or weaken the relevant `src/` line locally, see the test fail, restore it). Do not weaken
any security assertion; do not delete a security-relevant test, rewrite it.


Status of every work package after the re-review (see "Re-review of worker branches"):

| WP | Worker branch | Status |
|---|---|---|
| WP-C | T-080 | Closed (T-080, m2 904550f); the per-file fixtures were removed by w4. |
| WP-A, WP-AU, WP-O, WP-E1 | w1 bef8741 | Accepted. Merged into m2 in 2dabfdc. |
| WP-EP, WP-P, WP-T, WP-H, WP-S | w2 17a1819 | Accepted. Merged into m2 in bdf1b65. |
| WP-CFG | w3 71a144b, 15fc800 | Accepted at 15fc800 (second review). Merged into m2 (ec5cac4). |
| WP-V | w3 11d80c3, 15fc800 | Accepted at 15fc800. Merged into m2 (ec5cac4). |
| WP-L | w4 b088750, 98a4df1 | Accepted. Merged into m2 in 6fefce1. |
| WP-CL | w4 f2de09b, 8b11a35 | Accepted at 8b11a35 (second review, after the send-back). Merged into m2 in 6fefce1. |
| WP-I | w4 5634d0d | Accepted; M3 re-check. Merged into m2 in 6fefce1. |
| WP-SRV | w5 f177233 | Accepted. Merged into m2 in 7ddad13. |
| WP-R2 | qa-w9 475e703 | Accepted (see "w9"). Merged into m2 (ec5cac4). |
| WP-R4 | qa-w10 c9f2f26, 3bbc7e8 | **Closed.** Sent back for one assertion; the coordinator applied it in 3bbc7e8 (`__suppress_context__ is True`) and verified that removing `from None` fails 6 cases. Merged into m2 (ec5cac4). |
| WP-R1, WP-R3 | qa-w3 3fe4925 (68e16ea, 3fe4925) | Accepted (see "w3r"). Merged into m2 (df86279). |
| WP-F1 | qa-w6 0cb0441, 5c5cd43 | Accepted; the P1 flake is closed. Merged into m2 (ec5cac4). |
| WP-TC3 | qa-w6 5c5cd43 | Accepted. Merged into m2 (ec5cac4). |
| WP-TC3b | qa-w6 b860aa3 | Accepted (see "w6b"). Merged into m2 (a679f1a). |
| WP-TC1 | qa-w7 9418d18 | Accepted (see "w7"). Merged into m2 (83cb299). Two pins are pending Security. |
| WP-TB | qa-w8 50ca468 | Accepted (see "w8"). Awaiting merge (w8 head 9519a26). M3 re-check for the lifecycle annotation arm. |
| WP-TC2 | qa-w8 50ca468, 1d6ac9e | Accepted at 1d6ac9e (the tasks malformed-body test was reworked after the send-back). Awaiting merge (w8 head 9519a26). |
| WP-TC4 | qa-w8 9519a26 | Accepted (see "w8", second review). Awaiting merge. |
| WP-CL2 | 3f7eb67 | **Closed.** Merged into m2 (7787f84); the coordinator and I verified that disabling only the in-memory cap fails both new cases. |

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

### WP-R1. Restore errors and validation cases lost with batch-1 deletions
* Start after w1 (errors) and w3 (validation) are merged; they own the same files.
* Files: `tests/unit/test_errors_qa.py`, `tests/unit/test_validation.py`, `tests/unit/test_validation_dev.py`.
* Tests (4): `test_errors_qa.py::test_correlation_ids_unique_and_validated`,
  `test_errors_qa.py::test_bad_http_status_dropped`, `test_validation.py::test_build_path_rejects_corpus_node`,
  `test_validation_dev.py::test_v4_upstream_fullwidth_rejected_raw`.
* Wrong: deleted twins covered cases the survivors do not.
* Rewrite must assert: generated and replacement correlation IDs are UUID version 4
  (`uuid.UUID(cid).version == 4`); a dropped status leaves `.http_status is None`; the node test also
  rejects `pve\x001`, `pve1` + U+202E, fullwidth `100`, `pvé1`, `a?b`, `a#b`, `a:b`; the V-4 test also
  covers `"pve" + fullwidth("1")`.
* Acceptance: both files pass; a mutation that stops generating v4 ids, or lets `a?b` through the node
  validator, fails the matching test.
* Model: haiku.

### WP-R2. Restore audit and auth cases lost with batch-1 deletions
* Start after w1 is merged (it owns the same files).
* Files: `tests/unit/test_audit.py`, `tests/unit/test_auth.py`.
* Tests (4): `test_audit.py::test_attempt_and_outcome_records` (attempt `upid is None`, file-only logger
  silent, `audit_degraded is False`), `test_audit.py::test_hostile_strings_cannot_forge_records`,
  `test_audit.py::test_two_destinations_partial_write_closes_attempt`,
  `test_auth.py::test_other_modes_rejected`.
* Rewrite must assert: the attempt record's `upid is None`; a file-only logger writes nothing to stdout
  or stderr; the raw file bytes are all ASCII after forged input; `call.audit_degraded is False` on
  success; in the partial-write case the closing outcome has `error_code == internal_error` and
  `duration_ms is None`; secret-file modes `0o620` and `0o602` are in the rejected list.
* The auth item "a token built by `load_api_token`, `repr`/`str` of `token.secret`" is **closed** by
  w1's `test_auth.py::test_loaded_token_never_shows_secret` (see "Re-review", w1).
* Acceptance: both files pass; `audit.py` and `auth.py` stay above 90%.
* Model: haiku.

### WP-R3. Restore config and logsetup cases lost with batch-1 deletions
* Start after w3 (config) and w4 (logsetup) are merged.
* Files: `tests/unit/test_config.py`, `tests/unit/test_logsetup.py`.
* Tests (6): `test_config.py::test_minimal_env_only_config`, `test_minimal_file_gives_secure_defaults`,
  `test_unknown_env_vars_are_fatal`, `test_every_weakening_setting_is_warned`, `test_bounds_reject`;
  `test_logsetup.py::test_stdout_handlers_removed_and_nothing_on_stdout`.
* Rewrite must assert: the env-only minimal config yields the secure defaults (tier `read`, TLS verify
  on, no proxy, `confirm_destructive` default, allowlists unrestricted), not just `base_url` and `tier`;
  `s.host` for the default URL; the error for a well-formed unknown variable (`PROXMOX_MCP_TEIR`) names
  it; `confirm_destructive = "client"` parses to `ConfirmMode.CLIENT`; a negative `timeout_pool` is
  rejected; a handler on a non-stdout stream (`StringIO`, `NullHandler`) survives `configure_logging`
  (through the public function, not a private helper).
* Acceptance: the two files pass; `config.py` and `logsetup.py` stay above 90%.
* Model: sonnet.

### WP-R4. Restore tls and client cases lost with batch-1 deletions
* Start after w2 (tls) and w4 (client) are merged.
* Files: `tests/unit/test_tls.py`, `tests/unit/test_client_qa.py`.
* Tests (3): `test_tls.py::test_bad_bundle_content`, `test_tls.py::test_verifying_context_prints_nothing`,
  `test_client_qa.py::test_cl1_unterminated_quote_string_body_is_rejected` (w4's name for
  `test_cl1_unterminated_quote_string_body_finishes_under_one_second`).
* Rewrite must assert: a well-formed `BEGIN/END CERTIFICATE` block with an invalid body is rejected;
  `build_ssl_context(None, False)` prints nothing to stdout or stderr; the CL-1 error is an
  `UpstreamError` with `http_status == status`, not only a `ProxmoxMCPError`.
* Acceptance: both files pass; `tls.py` stays above 90%, `client.py` stays above 90%.
* Model: haiku.

### WP-F1. Flaky `does_not_reveal_guest_existence` tests (P1, fix first)
* Files: `tests/tools/test_qemu_read.py`, `tests/tools/test_lxc_read.py`.
* Tests (2): `test_denied_response_does_not_reveal_guest_existence` in each file.
* Wrong: `"101"` / `"201"` is asserted absent from an error result whose `correlation_id` is a random
  uuid4; it fails about 0.5% of runs per file. The `or` also makes the equality arm dead.
* Rewrite must assert: the denied result for a hidden guest and for a non-existent guest are
  **equal** once the correlation id is removed (compare `structured_content` and the text of
  `res.content` after `re.sub` of the `correlation_id`), with no `or` clause; both carry
  `target_not_allowed`; zero requests were sent.
* Acceptance: both files pass; run each test in a loop of 200 (for example
  `for i in $(seq 200); do pytest -q --no-cov <test> || break; done`) with no failure; a mutation that
  puts the vmid into the denied message fails the test.
* Model: haiku.

### WP-TB. package and server_status brittle tests
* Files: `tests/tools/test_package_dev.py`, `tests/tools/test_server_status_dev.py`.
* Tests (2): `test_declared_tools_are_known_read_tools`, `test_defaults`.
* Rewrite must assert: for every declared tool, annotations are consistent with its tier (a read tool is
  `readOnlyHint=True`, `openWorldHint=False`) with no tier literal and no hard-coded name list; the
  `server_status` defaults keep the security values literal (tier `read`, TLS verify on,
  `confirm_destructive` default, free text off, allowlists unrestricted) and compare tuning numbers to
  `Settings` defaults instead of repeating 10/100/500.
* Acceptance: both files pass with a lifecycle tool registered locally (mutation); `tools/*` gates stay
  above 90%.
* Model: haiku.

### WP-TC1. cluster, snapshots and storage: weak oracles and pinned defaults
* Files: `tests/tools/test_cluster.py`, `tests/tools/test_cluster_dev.py`, `tests/tools/test_snapshots_read.py`,
  `tests/tools/test_snapshots_dev.py`, `tests/tools/test_storage.py`.
* Tests (16): cluster `test_upstream_errors_are_safe`, `test_list_nodes_hostile_node_rejected_no_followup`,
  `test_cluster_status_hostile_node_rejected_no_followup`, `test_malformed_bodies_are_safe`, dev
  `test_list_nodes_sanitizes_strings`; snapshots `test_wrong_type_corpus`, `test_malformed_bodies_fail_safe`,
  `test_duplicate_current_entries_fail_closed`, `test_huge_list_capped`, dev `test_registered_read_only`;
  storage `test_list_storage_upstream_invalid_ids_rejected_no_partial`, `test_list_storage_wrong_type_corpus`,
  `test_content_wrong_type_corpus`, `test_list_storage_malformed_bodies_fail_safe`,
  `test_content_enum_is_exactly_the_registry_set`, `test_content_huge_list_capped_not_fully_returned`.
* Wrong: the error oracle is `in SAFE_ERRORS` (nine codes) or `in {"upstream_invalid_data",
  "response_too_large"}`, so a wrong-reason error passes (for example 401 reported as `not_found`); the
  duplicate-current test accepts both an error and a result; several tests pin the default list cap 500;
  one pins enum order; one pins the `[truncated]` suffix; one searches `str(schema)` for `'qemu'`.
* Rewrite must assert: the exact code per behaviour (401 `auth_failed`, 403 `permission_denied`,
  500 and 595 per the client's documented mapping, read and connect timeouts `upstream_timeout`,
  malformed or wrong-type body `upstream_invalid_data`); the hostile-id tests say which input yields
  which code (overlong input `response_too_large` only if that is what the product does, otherwise
  `upstream_invalid_data`); the duplicate-current test pins the one behaviour the product has; caps use
  `max_list_items` set by the test (for example 7), not the default; the enum is compared as a set; the
  truncation check asserts the cut (length bound, marker constant from `output.py`) not the suffix text;
  the registered-schema check reads the JSON schema's `enum` list, not a repr.
* Acceptance: the five files pass alone and under `-n 4`; mutations: map 401 to `not_found` in
  `client.py`, or drop the duplicate-current guard, and see the matching test fail. `tools/*` gates stay
  above 90%.
* Model: sonnet.

### WP-TC2. tasks: weak oracles
* Files: `tests/tools/test_tasks.py`.
* Tests (4): `test_upid_for_other_guest_refused_zero_requests`,
  `test_list_tasks_vmid_allowlist_hides_other_and_nodelevel_tasks`,
  `test_log_response_with_oversized_lines_is_bounded`, `test_malformed_bodies_fail_safe`.
* Wrong: the first asserts only `is_error` (a wrong-reason error passes); the second accepts
  `{"100","200","0100"}` or `{"100","200"}` (ambiguous about a leading-zero id); the third accepts an
  error or clean output; the fourth accepts nine codes.
* Rewrite must assert: `target_not_allowed` plus zero requests for the other-guest UPID; the exact
  expected set for the allowlist test (decide from the product's documented behaviour for `0100` and
  pin it); one outcome for the oversized-lines test (the product either bounds the lines or errors with
  one code; pin that); exact codes in the malformed-body test.
* Acceptance: file passes alone and under `-n 4`; a mutation that lets the other-guest UPID through
  (drop the allowlist check in `tools/tasks.py`) fails the first test.
* Model: sonnet.

### WP-TC3. qemu and lxc: weak oracles
* Files: `tests/tools/test_qemu_read.py`, `tests/tools/test_lxc_read.py`, `tests/tools/test_lxc_read_dev.py`.
* Do WP-F1 first (same files).
* Tests (17): in each of `test_qemu_read.py` and `test_lxc_read.py`: `test_upstream_errors_are_safe`,
  `test_404_for_missing_guest_is_safe`, `test_malformed_bodies_are_safe`,
  `test_cluster_list_hostile_node_rejected_no_followup`, `test_cluster_list_hostile_vmid_rejected_no_followup`,
  `test_per_node_list_hostile_vmid_rejected_no_partial`, `test_fullwidth_node_from_upstream_rejected`,
  `test_second_order_wrong_type_corpus_no_followup`; and
  `test_lxc_read_dev.py::test_get_container_config_drops_lxc_raw_and_secrets`.
* Wrong: as in WP-TC1 (`in SAFE_ERRORS`, `in {"upstream_invalid_data", "response_too_large"}`); the
  fullwidth-node test under an allowlist accepts both an error and an empty list; the dev test
  accepts two disk orderings with `or`.
* Rewrite must assert: the exact code per behaviour and per hostile input as in WP-TC1; the fullwidth
  node test pins one outcome; the disk slots are compared as a sorted list or the product's documented order.
* Acceptance: the three files pass alone and under `-n 4`; mutation: map 404 to `upstream_error` and
  see the 404 test fail. `tools/qemu_read.py` and `tools/lxc_read.py` stay above 90%.
* Model: sonnet.

### WP-TC3b. qemu and lxc: three remaining tolerant tests (found while reviewing w6)
* Files: `tests/tools/test_qemu_read.py`, `tests/tools/test_lxc_read.py`. Owner: qa-w6 (same files, so after
  w6 is merged).
* Tests (3): `test_qemu_read.py::test_description_wrong_type_is_safe`,
  `test_lxc_read.py::test_description_wrong_type_is_safe`, `test_lxc_read.py::test_config_numeric_fields_wrong_type_safe`.
* Wrong: each is `if res.is_error: assert code in SAFE_ERRORS else: _assert_clean(...)`, so a wrong-type
  description or numeric config value may be refused with any listed code or accepted, and the test cannot
  fail when the behaviour flips between the two.
* Rewrite must assert: the observed outcome per input (`None`, `5`, `["a"]`, `{"a": "b"}`, `True` for the
  description; the 6 bad values for each numeric key), either the exact error code or the exact clean
  output, with the table of outcomes written next to the test as `SECOND_ORDER_OUTCOME` is. Then delete the
  `SAFE_ERRORS` constant from both files. `tests/tools/test_cluster.py` lines 288 and 310 also use
  `SAFE_ERRORS`; those belong to WP-TC1 (w7).
* Acceptance: the two files pass alone and under `-n 4`; a mutation that makes the product accept a wrong
  type it now refuses (or refuse one it accepts) fails the matching case.
* Model: sonnet.

### WP-TC4. One shared classification of the malformed-body corpus (found in w7)
* Files: `tests/fixtures/hostile/` (a helper next to `malformed_json_bodies`), `tests/tools/test_cluster.py`,
  `test_snapshots_read.py`, `test_storage.py`, `test_qemu_read.py`, `test_lxc_read.py`, `test_tasks.py`
  (after the w8 rework).
* Wrong: the split "unparseable body is `upstream_error`, a limit or integrity violation is
  `upstream_invalid_data`" is copied as `SYNTAX_ERROR_BODIES` into three files (w7), as
  `MALFORMED_UPSTREAM_ERROR` and friends into two more (w6), and tasks needs a sixth. A new corpus entry
  has to be classified in each copy.
* Rewrite must assert: nothing new. Move the classification into one function (for example
  `h.malformed_outcome(body_id) -> "syntax" | "limit" | "tolerated"`), with an assertion that every corpus id is
  classified, and have the six tests call it. Keep the "tolerated" set (pending Security) in one place.
* Acceptance: the six files pass alone and under `-n 4`; adding a corpus entry without classifying it fails
  exactly one test.
* Model: haiku.

### WP-CL2. In-memory body-size check in the client (found in w8)
* Files: `tests/unit/test_client_dev.py`.
* Wrong: `client._read_capped` has three size checks (declared `Content-Length`, the in-memory length of an
  already-read body, the streamed total). Each of the three can be disabled alone without any test failing
  except the declared-length and stream ones. With the in-memory `len(content) > cap` check off, all 109
  client tests pass, because a body over the cap also trips the declared length that httpx sets itself.
* Rewrite must assert: a response whose body is over the cap, built so that no `Content-Length` header is sent
  (or a lying small one), and which is read in memory, fails with `response_too_large`.
* Acceptance: the file passes; disabling the in-memory check fails the new case.
* Model: haiku.

## Re-review of worker branches

Method for every branch: read `git diff m2...<branch>`, extract the branch head with `git archive` into a
scratch directory (so nothing in this branch changes), run each touched file alone and the set under
`-n 4`, and run a one-line mutation of `src/` against the rewritten tests (the mutation is applied to the
scratch copy and restored). Nothing was merged. "Rewritten in <commit>" means the finding is closed once
the coordinator merges that commit.

Sign-off summary:

| Branch (head) | WP | Verdict |
|---|---|---|
| m2-T-079-wp-w1 (bef8741) | WP-AU, WP-A, WP-O, WP-E1 | Accepted. Closes the `test_token_repr_str_dump_hide_secret` gap. Merged in 2dabfdc. |
| m2-T-079-wp-w2 (17a1819) | WP-EP, WP-P, WP-T, WP-H, WP-S | Accepted. Merged in bdf1b65. |
| m2-T-079-wp-w3 (15fc800; first reviewed at 11d80c3) | WP-CFG, WP-V | **Accepted at 15fc800.** Sent back at 11d80c3 (one real flake in WP-CFG, one early return in WP-V); both fixed. Merged (ec5cac4). |
| m2-T-079-wp-w4 (8b11a35; first reviewed at 98a4df1) | WP-L, WP-CL, WP-I | All accepted at 8b11a35. WP-CL was sent back at 98a4df1 and reworked in 8b11a35. Merged in 6fefce1. |
| m2-T-079-wp-w5 (f177233) | WP-SRV, WP-C | Accepted. WP-C is closed by T-080. Merged in 7ddad13. |
| m2-T-079-wp-w6 (5c5cd43) | WP-F1, WP-TC3 | **Accepted.** Closes the P1 flake. Merged (ec5cac4). |
| m2-T-079-wp-w9 (475e703) | WP-R2 | Accepted. Merged (ec5cac4). |
| m2-T-079-wp-w10 (c9f2f26, fix 3bbc7e8) | WP-R4 | Accepted after one assertion change, applied by the coordinator. Merged (ec5cac4). |
| m2-T-079-wp-w8 (9519a26; first reviewed at 50ca468) | WP-TB, WP-TC2, WP-TC4 | **Accepted at 9519a26.** WP-TC2's malformed-body test was sent back at 50ca468 and reworked in 1d6ac9e. Awaiting merge. |
| m2-T-079-wp-w7 (9418d18) | WP-TC1 | Accepted. Merged (83cb299). |
| m2-T-079-wp-w6b (b860aa3) | WP-TC3b | Accepted. Merged (a679f1a). |
| m2-T-079-wp-w3r (3fe4925) | WP-R1, WP-R3 | Accepted. Merged (df86279). |
| m2-T-062-untrusted-output (fe1223f) | new file `tests/security/test_untrusted_output.py` | Accepted (see "T-062"). |
| m2-T-068-mcp-surface (d139173, fix 2a8d5e0) | new file `tests/security/test_mcp_surface.py` | Accepted after the SR-33 test was made capability-only (2a8d5e0). Merged (c30f76f). |

All touched files pass alone and under `-n 4` on every branch (counts in the per-branch tables).

### w1: m2-T-079-wp-w1 at bef8741 (WP-AU, WP-A, WP-O, WP-E1)

Alone and under `-n 4`: auth 298 + 26, audit 140 + 18, output 404 + 391, errors 44 + 191 passed (1 skip is
the existing root-only case); the eight files together 1512 passed.

| Finding | Resolution |
|---|---|
| `test_auth.py::test_root_at_pam_refused_in_any_case` (wrong exception class) | Rewritten in 8767939: `TokenRefused`. Mutation (accept `root@pam`) not needed; the class is the contract. |
| `test_auth.py::test_pickle_is_the_only_way_out` | Rewritten in 8767939 as `test_nothing_in_src_pickles`. **Verdict: a useful guard, mildly brittle.** The deleted half tested the `pickle` library (irrelevant), the surviving half is the real contract (nothing in `src/` may pickle a token). The substring match fails on a comment or docstring that merely says "pickle". Accepted; optional later tightening is an `ast` scan for `import pickle`/`pickle.` (low priority). |
| `test_auth_dev.py::test_load_from_file` | Rewritten in 8767939 as `test_load_from_file_redacts_secret_in_later_logs`: behaviour (a log line after the load has no secret). Mutation: removing `logsetup.register_redaction_literal` in `auth.py` fails this test and `test_auth.py::test_secret_registered_with_redactor_at_load`. |
| Batch-1 deletion `test_auth_dev.py::test_token_repr_str_dump_hide_secret` was not a strict subset | **Closed** by `test_auth.py::test_loaded_token_never_shows_secret` (8767939): a token from `load_api_token`, `repr`/`str`/`f"{}"`, `model_dump`, `model_dump_json`, and `repr`/`str` of `token.secret`. |
| `test_audit.py::test_shared_parent_directory_warned` | Rewritten in 817503c: a WARNING record from logger `proxmox_mcp.audit`, no substring. |
| `test_audit_dev.py::test_values_capped` | Rewritten in 817503c: raw size bound (64 KiB for a 4 MB input), every string leaf `<= VALUE_MAX`, nesting beyond the cap dropped, no placeholder text. Mutation (cap set to 10**9) fails it and two QA tests. Note: the `_truncated` marker is no longer asserted; accepted because it is placeholder text and the cap is pinned by size. |
| `test_audit_dev.py::test_unknown_objects_recorded_by_type_only` | Rewritten in 817503c: canary `LEAK-CONTENT-7f3a` absent from the file; the type name is present. |
| `test_audit_dev.py::test_file_failure_does_not_compensate` | Rewritten in 817503c as `test_file_failure_refuses_call_and_reports_nothing`: public `begin`, the write seam `audit._write_all` raises ENOSPC, `InternalError` raised, nothing on stderr. Mutation (swallow the `OSError` in `_emit`) fails it. |
| `test_output.py::test_sr23_false_inventory` | Rewritten in 2e54ad2 as `test_sr23_false_items_are_suspicious_and_stripped`: an invariant over the corpus, no id list. |
| `test_output_dev.py::test_envelope` | Rewritten in 2e54ad2, **split in two**: `test_envelope_notice_is_non_empty_and_precedes_data` and `test_envelope_refuses_data_that_already_has_the_notice_key`. No wording pinned. |
| `test_output_dev.py::test_ob1_extra_validators_and_serializers_rejected` | Rewritten in 2e54ad2: private `_NAME_V`/`_SHORT_V` replaced by `get_args(NameStr)[1]`. The `match=` was dropped; accepted because `test_ob1_constraints_still_allowed` in the same file is the positive control that proves `_define` itself works. |
| `test_errors.py::test_every_error_has_stable_code_category_and_default_message` | Rewritten in bef8741: literal `STABLE_CODES` table plus `test_stable_table_covers_every_error_class`. Mutation (rename the code of `UpstreamDataError`) fails the matching parametrization. |
| `test_errors.py::test_input_validation_names_field_not_value`, `test_errors_qa.py::test_upstream_excerpt_cap_512` | Rewritten in bef8741: properties (printable ASCII, capped, field named) and `UPSTREAM_DETAIL_MAX`; the exact 512 stays pinned by the `exact == "x"*512` case. |

Product observations reported by the worker, not verified by QA and not test defects: the audit `args`
cap is enforced in two places, so neither one alone is observable; the U+3164 entry in
`_INVISIBLE_RANGES` may be redundant after NFKC.

### w2: m2-T-079-wp-w2 at 17a1819 (WP-EP, WP-P, WP-T, WP-H, WP-S)

Alone and under `-n 4`: endpoints_dev 283, policy_dev 82, tls_dev 14, registry golden 3, fake_pve 54,
hostile_corpus 22 passed; the six files together 458 passed.

| Finding | Resolution |
|---|---|
| WP-EP `test_registry_matches_plan_exactly`, `test_e2_pinned_table`, `test_denylist_patterns_are_ascii_compiled` | Rewritten in b447963. The 33-tuple copy is gone (the golden file pins the exact set). `test_e2_pinned_table` became `test_e2_pinned_mapping_is_read_only`; the pin values are still pinned by `test_registry_matches_golden_file` and `test_e2_pinned_values_always_sent`. Mutation `forceStop` 0 to 1: five tests fail. |
| WP-EP caveat: `test_registry_covers_every_endpoint_id` mutation fails at collection, not at the assert | **Accepted.** `endpoints._check_registry` raises at import, so the mutation turns the whole suite red (the same happens when a pin is deleted: the golden file test errors at collection). The assert is a belt-and-braces check; the production guard is the primary one. |
| WP-P `test_default_server_with_subscriptions_refused`, `test_server_with_prompt_refused` assert only `ConfigError` | Rewritten in 9509ee3. **Decision: no distinguishing assertion is needed.** Mutations: removing the `subscriptions/listen` check fails the first test; removing the `resources or templates or prompts` check fails the second. The only other `ConfigError` in `_check_fixed_surface` ("Cannot verify... SDK internals changed") would, if it always fired, fail 38 other tests in the file because every registration would raise. So a wrong-branch pass cannot go unnoticed. |
| WP-T `test_no_pinning_option`, `test_handshake_rejects_untrusted_ca`, `test_handshake_rejects_wrong_hostname`, `test_context_passed_unchanged_to_httpx2` | Rewritten in d647c27: regex over parameter names; `SSLCertVerificationError` found in the cause chain; `verify_code == 62` for the hostname; the pass-through test is now a handshake test (`test_httpx2_enforces_our_context_on_handshake`). Mutation `check_hostname = False`: two tests fail. Minor: the untrusted-CA test asserts `verify_code != HOSTNAME_MISMATCH` rather than a chain-error set; acceptable. |
| WP-H `test_json_files_are_ascii_only`, `test_prompt_injections_cover_fields_and_styles`, `test_params_helper_ids`, `test_non_json_bodies` | Rewritten in 7d9381b (formatting in 17a1819). The declared field kinds are read from the `prompt_injections` docstring (`Fields: ...`), which couples the test to a docstring line; it fails with a clear message and is accepted. `test_non_json_bodies` now proves what the fake serves and that the real client raises `UpstreamError` (code `upstream_error`). |
| WP-S `test_dangerous_params_are_pinned` | Rewritten in 017f822 as `test_task_start_offset_is_not_pinned`. The deleted loop duplicated `test_golden_file_invariants` (lines 198-199 still hold the `_MUST_PIN` loop). Mutation (delete a pin) errors at collection. |

Renames recorded: `test_registry_matches_plan_exactly` to `test_registry_covers_every_endpoint_id`,
`test_e2_pinned_table` to `test_e2_pinned_mapping_is_read_only`, `test_context_passed_unchanged_to_httpx2` to
`test_httpx2_enforces_our_context_on_handshake`, `test_params_helper_ids` to
`test_params_helper_ids_are_unique_and_printable`, `test_dangerous_params_are_pinned` to
`test_task_start_offset_is_not_pinned`.

### w3: m2-T-079-wp-w3 at 11d80c3 (WP-CFG 71a144b, WP-V 11d80c3)

Alone and under `-n 4`: config 581 + 93 (1 root-only skip), validation 211 + 183; the four files together
1068 passed.

| Finding | Resolution |
|---|---|
| WP-CFG item 2 `test_unknown_env_vars_are_fatal` (no mutation proof given) | Rewritten in 71a144b. **Falsifiable, proven here:** making an unknown `PROXMOX_MCP_*` name be skipped instead of refused fails 15 parametrizations. (Replacing only the `if key not in Settings.model_fields` test with `if False` passes, because pydantic's `extra="forbid"` refuses the key one step later. That is defence in depth, not a gap.) |
| WP-CFG item 4 `test_hostile_node_names_rejected_in_allowlist` | Rewritten in 71a144b (non-string payloads filtered at parametrization). **Falsifiable, proven here:** making `NodeName` accept any string fails 69 parametrizations. (Bypassing `NodeName(item)` in `_node_list` passes, again because the field type re-validates.) |
| Other WP-CFG items: defaults to bounds, warnings by keyword not count, no body-level skips, tautological `or "PROXMOX"` removed | Rewritten in 71a144b. The one remaining skip in `test_config.py` is the root-only chown case (environmental, not in the WP). |
| WP-CFG `test_env_value_syntax` (worker saw one failure after a mutation run, 6 reruns clean) | **Sent back. A real flake, not a stale `.pyc`.** The new line `assert value.strip() not in str(info.value) or not value.strip()` checks the values `-5`, `5e2`, `1e3` against a message that ends in `[correlation_id=<uuid4>]`. Measured: 3 failures in 20 alone runs of the test; per-case false-failure rate 11.8% (`-5`), 0.67% (`5e2`), 0.2% (`1e3`) over 3000 draws. **Feedback to relay:** compare against the message with the correlation id removed (`test_config.py::test_error_reports_further_errors_without_leaking`, from the same branch, already has a `report()` helper with the right regex), or drop the check for the three numeric values and keep it for `yes`. Re-run the test 100 times. Same rule applies to every new assertion of this kind. |
| WP-V `test_revalidate_upstream_node`, `test_revalidate_upstream_upid_and_vmid` | Rewritten in 11d80c3: per-row parametrization over the corpus (no index slice), `test_revalidate_upstream_node_corpus_has_rejections` as a guard, the vmid cases split. The node test still has an accept/refuse branch, but both arms assert and the guard keeps the refuse arm alive; accepted. |
| WP-V `test_upid_property_parsed_upids_are_path_safe` ("the property test cannot produce `..`") | **Accepted with one change requested.** The `build_path` forbidden-character check is exercised by `test_second_line_of_defence` (mutation: drop `_FORBIDDEN_SEGMENT_RE.search` fails exactly that test), which is the right layer for it, and `parse_upid` refuses `..` in the free-field example tests. **Feedback to relay:** remove the `try/except InputValidationError: return` around `build_path` in the property test. The generator cannot produce a refusable UPID, so `build_path` must succeed for every example, and the early return lets the path-safety asserts be skipped (the WP asked that they always run). |
| WP-V other items (`test_build_path_rejects_bad_templates`, `test_build_path_requires_exact_segments`, `test_pydantic_rejects`, `test_node_invalid` echo clause, `_Args` model) | Rewritten in 11d80c3. The `_Args` fields `timeout_s` and `guest_type` were added to the QA test model so the merged reject cases run there. The echo clause became `test_node_error_does_not_echo_value` over strings of 4+ characters; the only hex-only string in that corpus is a long run of `a`, which cannot occur in a uuid, so it is not flaky. |

Deletions made by this branch, recorded with survivors:

| File::test | Category | Surviving test(s) | Resolution |
|---|---|---|---|
| tests/unit/test_validation_dev.py::test_build_path_rejects_bad_templates | duplicate | tests/unit/test_validation.py::test_build_path_programming_errors (all 11 templates, plus 5 new) | deleted in 11d80c3 |
| tests/unit/test_validation_dev.py::test_build_path_requires_exact_segments | duplicate | tests/unit/test_validation.py::test_build_path_programming_errors (`/nodes/{node}/qemu/{vmid}` with one segment; `/nodes/{node}` with an extra one) | deleted in 11d80c3 |
| tests/unit/test_validation_dev.py::test_pydantic_rejects | duplicate | tests/unit/test_validation.py::test_pydantic_strict_rejects (every patch present; `node: 5` is covered by `node: 1`) | deleted in 11d80c3 |

**Second review at 15fc800 (accepted).** The commit touches only `test_config_dev.py` and `test_validation_dev.py`.

| Item | Resolution |
|---|---|
| `test_env_value_syntax` flake | Rewritten in 15fc800: the correlation id is stripped with `re.sub(r"\s*\[correlation_id=[^\]]*\]", "", str(info.value))` before the checks; the `PROXMOX_MCP_<KEY>` name must be present and the raw value absent. **Measured here: 50 runs alone and 50 under `-n 4`, 100 of 100 passed** (the old assertion failed 3 of 20). Mutations: an integer error message that echoes the raw value fails `[MAX_LIST_ITEMS-5e2]` and `[MAX_LIST_ITEMS--5]`; dropping `{name}` from the bool error fails `[INCLUDE_UNTRUSTED_TEXT-yes]`. |
| `test_upid_property_parsed_upids_are_path_safe` | Rewritten in 15fc800: the `try/except InputValidationError: return` is gone, so the path-safety asserts always run. Mutation: making `build_path` always refuse (`if not text or True:`) fails this test, which the old early return would have masked. |
| Checks | `ruff check` on both files passes. Alone: test_config_dev 93, test_config 581 (1 root-only skip), test_validation 211, test_validation_dev 183. The four files together under `-n 4`: 1068 passed, 1 skipped. |

WP-R1 and WP-R3 are unblocked once this branch is merged.

### w4: m2-T-079-wp-w4 at 8b11a35 (WP-L b088750, WP-CL f2de09b and 8b11a35, WP-I 5634d0d)

First review (98a4df1), alone and under `-n 4`: logsetup 105 + 41, client_dev 107, client_qa 2, stdio smoke 26;
the five files together 281 passed. Second review (8b11a35, which also merges m2): client_dev 108, client_qa 2,
logsetup 105 + 41, stdio smoke 26 alone; the five files together 282 passed under `-n 4`.

| Finding | Resolution |
|---|---|
| WP-L `test_redaction_is_bounded`, `test_record_capped_before_redaction`, `test_type_chain_is_bounded_and_cycle_safe`, `test_cut_then_redact_keeps_marker`, `test_sys_excepthook_routes_through_logging`, `test_broken_repr_in_extra` | Rewritten in b088750 and 98a4df1. Wall-clock limits replaced by a spy on `redact_text` that bounds the work per pass plus a 60 s `SIGALRM` hang guard. Mutation (remove the cap in `_cut_redact`): 13 tests fail. Private `_type_chain` and `_cut_redact` tests replaced by public `log.error(..., exc_info=...)` cases; the excepthook test runs in a subprocess. Both per-file `_restore_logging` fixtures are removed (T-080's conftest fixture replaces them). |
| WP-CL timing tests | Rewritten in f2de09b: `signal.alarm` hang guard (10 s, a guard and not a speed assertion) plus "at most one `json.loads`". Accepted. The call-count assert is coupled to the parser calling `json.loads` once, which is acceptable for a bounded-work check. |
| WP-CL `test_compressed_response_refused` | Rewritten in f2de09b: valid JSON body, only the header triggers the refusal; asserts `type(err) is UpstreamError` and the category. |
| WP-CL `test_http_proxy_uses_connect_tunnel`, `test_proxy_env_ignored` with `@pytest.mark.allow_network` and a real loopback listener | Sent back at 98a4df1 (`allow_network` is "live PVE tests only" and switches the egress net off for the whole test). **Rewritten in 8b11a35 and accepted:** a `built` fixture spies on `httpx2.AsyncClient` and `build_ssl_context`; both markers and the listener are gone. New `test_http_proxy_is_passed_to_http_client` asserts `proxy == settings.proxy` and `trust_env is False`; `test_proxy_env_ignored` sets `HTTPS_PROXY`, `https_proxy`, `ALL_PROXY`, `all_proxy`, `HTTP_PROXY` and asserts `proxy is None` and `trust_env is False`. No socket is touched. |
| WP-CL `test_client_settings` dropped the private transport/pool checks | Sent back at 98a4df1. **Rewritten in 8b11a35 and accepted:** `test_client_passes_hardened_transport_settings` asserts `verify` is the object `build_ssl_context` returned, an `SSLContext` with `CERT_REQUIRED` and `check_hostname` on, `http2 is False`, `follow_redirects is False` and `limits.max_connections == max_concurrent_requests`. |
| Own mutations against the 8b11a35 tests (each applied to `client.py` in a scratch copy) | `proxy=None`: `test_http_proxy_is_passed_to_http_client` fails. `trust_env=True`: that test and `test_proxy_env_ignored` fail. `verify=True` and `max_connections=1`: `test_client_passes_hardened_transport_settings` fails. `follow_redirects=True`: the redirect tests fail (7). `http2=True`: the client cannot even be built here (the `h2` package is not installed, `ImportError`), so the suite fails on construction; the explicit `http2 is False` assert is still in place. |
| WP-I `test_in_process_handshake_and_tools_per_tier`, `test_stdio_handshake_tools_and_clean_exit`, `test_startup_failure_exit_codes` | Rewritten in 5634d0d: literal tool-name sets per tier (`MAY_EXPOSE`, `MUST_EXPOSE`, `MUTATING_AT_READ_FORBIDDEN`), hints derived from the literal sets, no log wording, the tier actually served is read from the parametrization. Mutation (rename a read tool to `pve_start_vm`): all three tier cases fail. **Limit:** the production registry has no tool above read yet, so the ceiling cannot be proven by mutation of production code. Interim proof is w5's `test_startup_registers_only_tools_at_or_below_tier` (see w5). **Re-check item for M3:** when the first lifecycle tool lands, add its real name to `MAY_EXPOSE`/`LIFECYCLE_TOOLS` and confirm `test_tier_sets_are_nested_and_disjoint` and the tier cases still hold; the guessed future names in the literal sets must be replaced by the real ones. |

### w5: m2-T-079-wp-w5 at f177233 (WP-SRV, WP-C)

Alone and under `-n 4`: server_dev 38, server_qa 32, canary 17, integration 26; 113 together, all passed.

| Finding | Resolution |
|---|---|
| WP-SRV `test_startup_success` (registered-tool count computed from the registry) | Rewritten in 5f5b4d2, 36df246, 2e02640, f177233. The log-text and the computed count are gone; the first tier assertion in `test_startup_success` was flawed (the production registry holds only read tools, so it could not fail) and was replaced by `test_startup_registers_only_tools_at_or_below_tier`, which swaps in a registry holding a read, a lifecycle and a destructive tool and asserts that only the read tool registers at tier read. **Mutation proof, run here:** replacing `if not settings.tier.allows(spec.tier):` in `policy.register_enabled` with `if False:` fails that test and nothing else, so it is the interim proof of the tier gate (and of WP-I's ceiling). `test_startup_success` still compares against `tier.allows`, which is the product's own logic; accepted because the new test carries the literal check. |
| WP-SRV `test_security_warnings_written_to_stderr_directly`, `test_main_security_warning_appears_once_on_stderr` | Rewritten in 5f5b4d2: expectations come from `Settings.security_warnings()`, each warning is written once as a `SECURITY WARNING:` line. The `SECURITY WARNING` prefix remains as the stable token. |
| WP-SRV `test_overprivileged_token_refused`, QA `test_permissions_call_transport_failures_use_upstream_codes` | Rewritten in 5f5b4d2: exact exit code and phase (`ConnectError` maps to `TOKEN_REFUSED`, the documented D-10 fail-closed), and a spy on `register_enabled` proves nothing registered. |
| WP-SRV `test_server_client_locate_guest`, `test_serve_closes_client_on_exit`, `test_main_unconfigured_*`, `test_main_config_failure_exit_code`, QA `test_failure_after_registration_closes_audit_and_reraises`, `test_main_startup_error_prints_safe_message_only` | Rewritten in 5f5b4d2: `UpstreamDataError`; `ProxmoxClient.aclose` spy; the unconfigured test is now `test_main_unconfigured_is_inert`; `correlation_id=` kept as the stable token. Mutations: dropping `audit.close()` or `client.aclose()` from the `startup` failure path each fail `test_failure_after_registration_closes_audit_and_reraises`. |
| WP-C (logging isolation) | **Closed by T-080** (autouse `_logging_isolation` in `tests/conftest.py`, in m2 at 904550f). The two private `_restore_logging` fixtures are removed by w4. Verified here: the full suite, `tests/harness/test_canary.py` and `tests/integration` pass alone and under `-n 4`. |

### w6: m2-T-079-wp-w6 at 5c5cd43 (WP-F1 0cb0441, WP-TC3 5c5cd43)

Based on m2 7ddad13; touches `test_qemu_read.py`, `test_lxc_read.py`, `test_lxc_read_dev.py`. Merge the two commits
together: TC3 fixes a line-length problem that F1 introduced. Alone: qemu_read 226, lxc_read 250, lxc_read_dev 56
passed; the three together under `-n 4`: 532 passed. `ruff check` and `ruff format --check` pass.

| Finding | Resolution |
|---|---|
| WP-F1 `test_denied_response_does_not_reveal_guest_existence` (both files; the P1 flake) | Rewritten in 0cb0441: hidden and absent guests must give identical structured content and text once the uuid is replaced (`_without_correlation_id`); the dead `or` arm is gone. **Run here 200 times in one process (both files, 400 test executions): 0 failures** (the worker ran 100). Mutation: the denied message echoing the vmid (`TargetNotAllowed(f"Target {vmid} ...")` in `policy.py`) fails both tests. |
| WP-TC3 `test_upstream_errors_are_safe` | Rewritten in 5c5cd43: exact code per behaviour (401 `auth_failed`, 403 `permission_denied`, 500 and 595 `upstream_error`, both timeouts `upstream_timeout`). Mutation: mapping 401 to `UpstreamError` fails 8 cases. |
| WP-TC3 `test_404_for_missing_guest_is_safe` | Rewritten in 5c5cd43: one parametrized case per tool, the 404 is injected on the exact path, the code is `not_found`. **The old test could never see a 404** (the fake served 200 or 500 for an absent guest). Mutation: mapping 404 to `UpstreamError` fails the 4 cases. Added `test_pve_style_missing_guest_error_is_upstream_error`, which pins that PVE's real behaviour (500 for a missing guest) maps to `upstream_error`. |
| WP-TC3 hostile list tests (`..._hostile_node_...`, `..._hostile_vmid_...`, `per_node_..._hostile_vmid_...`) | Rewritten in 5c5cd43: `== "upstream_invalid_data"`, the `response_too_large` alternative is gone. Mutation: skipping the node revalidation in `build_page` fails 18 cases across both files. |
| WP-TC3 `test_fullwidth_node_from_upstream_rejected` | Rewritten in 5c5cd43: one outcome (filtered out, `([], 0)`). **Falsifiable, proven here** only by a two-layer mutation: in `filter_by_allowlist`, replacing `NodeName(...)` with an NFKC fold of the raw value fails both tests. Single-layer mutations (folding inside `Settings.node_allowed` alone) pass because `NodeName(...)` already refuses the fullwidth text first: defence in depth, not a gap. |
| WP-TC3 `test_second_order_wrong_type_corpus_no_followup` | Rewritten in 5c5cd43: a table `SECOND_ORDER_OUTCOME` per corpus id. **Found a real vacuity in the lxc copy**: the corpus is qemu-typed and `list_containers` keeps only `type == "lxc"`, so every cluster-resources case was filtered to an empty list and passed; the rewrite retypes the items as `lxc`. Mutation: skipping the node revalidation fails both copies of the test. The `resources_duplicate_vmid` case pins that duplicates are listed, not collapsed (`total == 2`); a tolerant pin, noted for Security with the items below. |
| WP-TC3 `test_malformed_bodies_are_safe` | Rewritten in 5c5cd43: each hostile body is classified exactly (`MALFORMED_INVALID_DATA`, `MALFORMED_UPSTREAM_ERROR`, `MALFORMED_PARSEABLE`), and an unclassified body fails the test, so a new corpus entry cannot go unnoticed. **The `MALFORMED_PARSEABLE` pins (`duplicate_keys`, `duplicate_data_key`, `escaped_lone_surrogate`, `escaped_nul`) accept clean output on the status and config routes. Pending Security decision (T-065 item 1, all single-object routes); do not treat them as settled.** |
| WP-TC3 `test_lxc_read_dev.py::test_get_container_config_drops_lxc_raw_and_secrets` (coordinator: no mutation proof) | Rewritten in 5c5cd43: slot set compared sorted. **Proven here:** the disk pattern `rootfs|mp[0-9]{1,3}` reduced to `rootfs` fails it; making a hook script leak through `features` fails it. A `hwaddr` allowlist mutation in `nic_record` passes: the output model drops unknown NIC keys, so that line is defence in depth (the sibling `test_get_container_config` asserts `hwaddr` and `BC:24` are absent). |
| Coordinator question: `SAFE_ERRORS` users outside this WP | **Yes, a WP is needed: WP-TC3b** (above). `test_qemu_read.py` line 500 and `test_lxc_read.py` lines 487 and 1047 are the same tolerant pattern; `test_cluster.py` lines 288 and 310 belong to WP-TC1. |

### w9: m2-T-079-wp-w9 at 475e703 (WP-R2)

Based on m2 7ddad13; touches `tests/unit/test_audit.py` and `tests/unit/test_auth.py` only. Alone: audit 140,
auth 300 (1 skip); the two files under `-n 4`: 440 passed. The worker was stopped by the coordinator; the branch is final.

| Restored case | Batch-1 deletion row it closes | Mutation evidence |
|---|---|---|
| `test_audit.py::test_attempt_and_outcome_records`: attempt `upid is None`, file-only logger writes nothing (stdout/stderr via `capfd`), `call.audit_degraded is False` | `test_audit_dev.py::test_attempt_and_outcome_records` (and `test_outcome_ok_returns_not_degraded` for the degraded flag) | Hard-wiring the attempt `upid` to `"UPID:x"` fails this test and one more; forcing `duration_ms` to 0 fails 3 tests including this one. |
| `test_audit.py::test_forged_newline_vm_name_adds_no_line`: raw bytes all below 0x80 plus the line count | `test_audit_dev.py::test_forged_newline_yields_no_extra_line` | `ensure_ascii=False` fails `test_hostile_strings_cannot_forge_records[multilingual]` and `[combining_flood]` in the same file. **The worker's caveat is right**: the all-ASCII assert in this test alone cannot be falsified by a single-layer mutation. **Decision: keep it.** It is cheap, documents the ASCII contract, and the contract is guarded by the hostile-strings test, so this is not a vacuity finding. |
| `test_audit.py::test_two_destinations_partial_write_closes_attempt`: outcome `error_code == "internal_error"`, `duration_ms is None` | `test_audit_dev.py::test_stderr_failure_closes_attempt_in_file_au2` | `duration_ms` forced to 0 fails it. |
| `test_auth.py` rejected secret-file modes: `0o620` and `0o602` added | `test_auth_dev.py::test_secret_file_modes` | Not mutation-tested: the mode check is data in a parametrized list; a mode that is not refused fails the case directly. |

### w10: m2-T-079-wp-w10 at c9f2f26 (WP-R4)

Based on m2 3d7202d; touches `tests/unit/test_tls.py` and `tests/unit/test_client_qa.py`. Alone: tls 43, client_qa 2;
together under `-n 4`: 45 passed.

| Restored case | Mutation evidence |
|---|---|
| `test_bad_bundle_content` gains a well-formed PEM block with an invalid body. **Coordinator question: does it add coverage beyond the existing bad-bundle cases?** Yes, as an input class: the truncated, DER and NUL cases are rejected at PEM framing, this one parses the framing and fails inside the certificate decoder. It reaches the same `except` line in `_load_ca_bundle`, so the proof that the test checks the `__cause__` contract is the bare-`raise` mutation. | Replacing `raise TLSError(...) from None` with a bare `raise` in `tls._load_ca_bundle` fails 8 cases including the new PEM one, but only because the exception class changes (the `pytest.raises(TLSError)` fails). **Sent back:** the `assert info.value.__cause__ is None` (it predates this branch and the new PEM case inherits it; one place) cannot detect a missing `from None`, because `raise X` inside an `except` sets `__context__`, not `__cause__`, so `__cause__` is `None` either way (removing only `from None` leaves all 43 tests green). **Feedback to relay:** assert `info.value.__suppress_context__ is True` instead. Checked here: with that assertion, removing `from None` from `_load_ca_bundle` fails 6 cases, including the new PEM one. |
| `test_verifying_context_prints_nothing` now calls `build_ssl_context(None, False)` (with `contextlib.suppress(TLSError)` for hosts without a system CA store, which answers the coordinator's second question: fine) | A `print` on the success path of `_load_system_store` fails it. A print only on the failure path cannot fail it on a host that has a store, so the test is only partly effective on a store-less host; accepted. |
| CL-1 `test_cl1_unterminated_quote_string_body_is_rejected`: `UpstreamError` with `http_status == status` | Passing `status=None` in the `_map_status` error (500 case) fails `[500]`; passing `status=None` in the invalid-JSON branch fails `[200]`. The `JSONLimitError` branch is not reached by any of the three payloads, so it is not covered by this test (it is covered by the JSON-limit tests elsewhere). |

### w8: m2-T-079-wp-w8 at 50ca468 (WP-TC2, WP-TB): WP-TB accepted, WP-TC2 sent back for one test

Based on m2 7ddad13; touches `test_tasks.py`, `test_package_dev.py`, `test_server_status_dev.py`. Alone: tasks 507,
package_dev 6, server_status_dev 1 passed; the three together under `-n 4`: 514 passed. `ruff check` passes.

| Finding | Resolution |
|---|---|
| WP-TC2 `test_malformed_bodies_fail_safe` (3 routes x 31 bodies) | **Sent back.** The rewrite asserts `upstream_error` for every body, but the bodies are injected as `RawBody(body.body)`, whose default content type is `text/html`, so the client refuses every one on the content type and never reaches the JSON parser. **Proof here:** making `parse_json_bounded` return `{"data": []}` for everything passes all 87 cases; disabling the content-type check fails 30 of them (the non-finite, nesting and huge-int bodies then give `upstream_invalid_data`). The old `if res.is_error:` test had the same blind spot. **Feedback to relay:** inject with `RawBody(body.body, content_type="application/json")` and pin the exact code per body as w7 did (syntax errors `upstream_error`, limit and integrity violations `upstream_invalid_data`); the duplicate-key, escaped-NUL and lone-surrogate bodies, if tolerated on these routes, go in a "tolerated" set marked pending Security. Use the shared classification once WP-TC4 exists. The same blind spot was in `test_snapshots_read.py` and `test_storage.py`; w7 fixed both. A grep over `tests/` for `RawBody(` without a content type finds no other case, so no separate sweep WP is needed. |
| WP-TC2 `test_log_response_with_oversized_lines_is_bounded` | Rewritten in 50ca468: `response_too_large` and no `lines` key. Accepted as the end-to-end proof that a 200 MB log is refused. **Coordinator question (in-memory length check):** disabling any one of the three size checks in `client._read_capped` leaves this test green, because the others catch the body; and with the in-memory check off all 109 client tests also pass. So that check has no test of its own: new **WP-CL2** (unit test in `test_client_dev.py`). With the stream check off this test still passes too, but `test_oversized_stream_aborts_early` and `test_lying_content_length_still_capped` fail, so that check is guarded. |
| WP-TC2 `test_list_tasks_vmid_allowlist_hides_other_and_nodelevel_tasks` (`"0100"`) | Rewritten in 50ca468 (one expected set). **Mutation proof, run here:** treating no task id as a vmid, treating a non-numeric id as vmid 100, and removing the list filter each fail it. **Policy question (coordinator):** `"0100"` is kept because both the list filter (`tasks._task_vmid`, `[0-9]{1,9}`) and the UPID path (`validation.upid_guest_vmid`, `[0-9]+` then `VMID(int(...))`) read the id as the integer 100, so the two routes agree and a leading-zero id can never be shown to a caller who may not see guest 100. It is not an allowlist bypass. PVE does not emit leading zeros, so the alternative (refuse a non-canonical id, fail closed) would also be reasonable; **noted for Security as a low-priority question, not a QA defect.** |
| WP-TC2 `test_upid_for_other_guest_refused_zero_requests` | Rewritten in 50ca468: `target_not_allowed` instead of any error. Mutations: ignoring the UPID's guest id fails 8 cases; removing the vmid allowlist check in `policy` fails the same 8. |
| WP-TB `test_defaults` (the worker's only mutation was editing the test's own literal) | Rewritten in 50ca468: the security values stay literal, the three tuning numbers (`mutations_per_minute`, `mutations_per_session`, `max_list_items`) come from `Settings.model_fields[...]`. **Src-side proof, run here:** a default tier of `lifecycle`, a default `include_untrusted_text` of `True`, and `tls_verify` returning `False` each fail it. A changed tuning default does **not** fail it, by design (the number follows `Settings`; the defaults themselves are pinned by the config tests). The OB-1 grep gate on `model_fields[` covers `src/` only, so it does not apply to tests. |
| WP-TB `test_declared_tools_are_known_and_annotated_for_their_tier` | Rewritten in 50ca468. **Src-side proof, run here:** storing `read_only_hint=False`, `destructive_hint=True` on a read tool, or `open_world_hint=True` in `policy.register` fails it (the registration guard `_check_annotations` makes a mismatch impossible to declare, so only a fault in how the hints are stored can fail the test). **M3 re-check:** the lifecycle and destructive arms of the test cannot run until a lifecycle tool exists. |

### w7: m2-T-079-wp-w7 at 9418d18 (WP-TC1)

Based on m2 7ddad13. Alone: cluster 135, cluster_dev 43, snapshots_dev 23, snapshots_read 326, storage 558; the five
together under `-n 4`: 1085 passed. `ruff check` and `ruff format --check` pass.

| Finding | Resolution |
|---|---|
| `test_cluster.py::test_upstream_errors_are_safe`, hostile-node tests, `test_storage.py`/`test_snapshots_read.py` wrong-type corpus tests | Rewritten in 9418d18: exact codes (`auth_failed`, `permission_denied`, `upstream_error`, `upstream_timeout`, `upstream_invalid_data`), `SAFE_ERRORS` and the `response_too_large` alternative removed. Mutation: mapping 401 to `UpstreamError` fails 3 cases. |
| Three malformed-body tests (cluster, snapshots, storage) | Rewritten in 9418d18. **The worker found that `test_snapshots_read.py::test_malformed_bodies_fail_safe` never reached the parser** (`RawBody` defaults to `text/html`); the rewrite sets `content_type="application/json"` in snapshots and storage. **Mutation proof, run here:** `parse_json_bounded` returning `{"data": []}` fails 124 of the 145 cases across the three files. Each body is classified exactly (syntax error `upstream_error`, otherwise `upstream_invalid_data`). The `RawBody` sweep is answered under w8: the only remaining case was tasks. The three copies of `SYNTAX_ERROR_BODIES` become WP-TC4. |
| **Pending Security decision (T-065 item 1):** `test_malformed_bodies_are_safe` pins that `pve_get_node_status` accepts duplicate keys, a duplicate `data` key, an escaped lone surrogate and an escaped NUL (`TOLERATED_BY_NODE_STATUS`), while the other tools refuse them | Accepted as the current behaviour, **not settled**. If Security makes these fail closed, the set empties and the test collapses to the else branch. |
| **Pending Security decision (T-065 item 3):** `test_duplicate_current_entries_are_tolerated_and_flagged_by_exact_name` pins that two `current` rows are returned as sent, both flagged | Accepted as the current behaviour, **not settled**. The old test passed on the wrong error (its `"s"` row was an invalid snapshot name); the rewrite uses a valid name. |
| `test_snapshots_dev.py::test_registered_read_only` (coordinator: no mutation proof) | Rewritten in 9418d18: the `guest_type` enum is read from the schema (through `$defs` if shared) and compared as a set. **Proven here:** adding a member to `GuestType` fails it. |
| `test_cluster_dev.py::test_list_nodes_sanitizes_strings`, `test_snapshots_read.py::test_huge_list_capped`, `test_storage.py::test_content_huge_list_capped...`, `test_storage.py::test_content_enum_is_exactly_the_registry_set` | Rewritten in 9418d18: clip checked as exactly `SHORT_TEXT_MAX` with `TRUNCATION_MARKER`; cap taken from a small `max_list_items` instead of the default 500; enum compared as a set plus a no-duplicates check. Mutations: clipping one character short fails the first; making `cap_list` ignore `max_items` fails 9 cap tests; removing one member from `ContentType` fails the enum test and its parametrized case. |

### w6b: m2-T-079-wp-w6b at b860aa3 (WP-TC3b)

Based on m2 ec5cac4 (w6 already merged); touches `test_qemu_read.py` and `test_lxc_read.py`. Alone: qemu_read 230, lxc_read
254; together under `-n 4`: 484 passed. `ruff check` and `ruff format --check` pass. `SAFE_ERRORS` no longer exists in
either file (the only remaining users are in `test_cluster.py`, which w7 removes).

| Finding | Resolution |
|---|---|
| `test_description_wrong_type_is_safe` (both files), `test_config_numeric_fields_wrong_type_safe` (lxc) | Rewritten in b860aa3: one case per input, with a table of outcomes (`None` stays null, `5` becomes `"5"`, a list, a mapping and a bool give `upstream_invalid_data`; for the numeric keys `None` is absent and every other wrong type gives `upstream_invalid_data`). **Mutations, run here:** removing the int-to-str coercion fails `[5]` in both files; stringifying everything fails `[['a']]`, `[{'a': 'b'}]` and `[True]`; an unshapeable value becoming `""` fails the same three; `Count` without `ge=0` fails the four `-1` cases. |
| **Coordinator question: is int-to-str coercion of upstream free text inconsistent with strict re-validation?** | **No, in my view.** `output._shape_value` documents it ("Proxmox sometimes returns numbers where a string is expected, e.g. a numeric VM name; render plain ints, drop anything else") and applies it to every text field, so the `5` case is the same rule as a numeric VM name, not a special case for description. An int cannot carry injected text, and the rendered value still goes through `sanitize_text_ex`. A list, mapping or bool is refused. The pin is consistent; I would not put it in the T-065 open items. |

### w3r: m2-T-079-wp-w3r at 3fe4925 (WP-R1 68e16ea, WP-R3 3fe4925)

Cut from m2 ec5cac4. Alone: config 584 (1 root-only skip), errors_qa 191, logsetup 106, validation 218, validation_dev 184;
the five together under `-n 4`: 1283 passed, 1 skipped. `ruff check` and `ruff format --check` pass.

| Restored case | Batch-1 deletion row it closes | Mutation evidence |
|---|---|---|
| `test_errors_qa.py::test_correlation_ids_unique_and_validated`: generated and replacement ids are uuid v4 | `test_errors_dev.py` correlation-id twin | **Coordinator question: the v4 check on replacement ids is not isolated.** It is: replacing only the replacement call (`correlation_id = new_correlation_id()` in `errors.py`) with `uuid.uuid1()` fails the test, and so does changing `new_correlation_id` itself. |
| `test_errors_qa.py::test_bad_http_status_dropped`: `exc.http_status is None` | the `http_status` twin | Keeping an invalid status (dropping the reset in `ProxmoxMCPError.__init__`) fails 7 cases. |
| `test_validation.py::test_build_path_rejects_dev_only_nodes` (`pve\x001`, `pve1` + U+202E, fullwidth `100`, `pvé1`, `a?b`, `a#b`, `a:b`) | `test_validation_dev.py` node twin | **Coordinator question: 4 of 7 cannot be broken by a `NodeName` mutation alone.** Confirmed: with `NodeName` accepting anything, only `a?b`, `a#b`, `a:b` fail; with the `_FORBIDDEN_SEGMENT_RE` check off, all 7 still pass. The NUL, right-to-left mark, fullwidth and accented strings are refused by either layer, so each of the two layers alone is covered by the other cases, and the test through the public `build_path` is the right contract. **Accepted as defence in depth**, same as the earlier cases. |
| `test_validation_dev.py` V-4 adds `"pve" + fullwidth("1")` | `test_v4_upstream_fullwidth_rejected_raw` | One more row in the existing parametrization; falsified by the same NFKC-fold mutation as the others. |
| `test_config.py::test_minimal_env_only_config`: `s.host`, then the secure defaults (tier, allowlists, `ca_bundle`, `proxy`, TLS flags, free text, `confirm_destructive`, overprivileged token, no warnings) | `test_minimal_env_only_config` | `Settings.host` returning `base_url` fails this test and the file-based twin. |
| `test_config.py::test_unknown_env_var_well_formed_name_is_named`, `test_confirm_destructive_client_parses` | `test_unknown_env_vars_are_fatal`, `test_every_weakening_setting_is_warned` | Falsifiable; the unknown-variable refusal was proven in w3 (15 cases). |
| `test_config.py` BOUNDS `timeout_pool` gains `-1`. **Coordinator question: not isolated by a mutation (`gt` to `ge` fails only `0`).** | `test_bounds_reject` | **Accepted.** `gt=0` to `gt=-0.5` fails the `0` cases only, but `gt=-5` fails `timeout_pool-0` and `timeout_pool--1`, so a negative bound mutation is caught by `-1` once it is wide enough to admit it. A cheap distinct input class (a negative number), not a vacuous one. |
| `test_logsetup.py::test_non_stdout_handlers_survive_configure` (a `StringIO` handler and a `NullHandler` survive `configure_logging`, through the public function) | `test_stdout_handlers_removed_and_nothing_on_stdout` | Removing every handler in `configure_logging` (`if True:` in place of the stdout/stderr-handler test) fails it. |

### T-068: m2-T-068-mcp-surface at d139173 (new file `tests/security/test_mcp_surface.py`, golden `mcp_surface.golden.json`)

Not an audit WP; reviewed against the D-15 categories. Alone and under `-n 4`: 12 passed. The golden file's approval is a
separate Security step (T-065 list).

| Test(s) | Verdict |
|---|---|
| `test_tools_list_matches_golden` | Sound. Failing diff is shown; the regenerate switch writes the file and then fails on purpose, so a regeneration cannot pass silently. Mutations, run here: a description that embeds `base_url` fails it and the config-independence test; a non-ASCII description fails it and the live ASCII test. |
| Golden invariants (`test_golden_text_is_plain_ascii`, `..._tools_are_well_formed`, `..._lists_no_tool_above_tier_read`, `..._annotations_match_expectation_table`, `..._capabilities_are_fixed_and_without_sampling`) | **Coordinator question: do they check literals rather than `src/`? Yes.** `HINTS_BY_TIER`, `TOOL_TIER` and `ABOVE_READ_TOOLS` are written in the test; the golden file is read from disk; nothing imports a tool, a registry or a tier from `src/`, so regenerating the golden cannot approve a bad surface. One-sided: a tool silently removed from the surface is caught only by the snapshot test (which is correct, since removal needs the golden change), and `test_live_annotations_match_expectation_table` falls back to `"read"` for an unknown tool (masked by `test_every_listed_tool_has_an_expectation_row`, which runs in the same file). Accepted. |
| Live variants (`test_live_text_is_plain_ascii`, `test_live_annotations_match_expectation_table`, `test_no_above_read_tool_is_listed_at_tier_read`) | Largely implied by the snapshot test plus the golden invariants, but they keep working while the golden is being regenerated, which is exactly when they matter. Kept (security-relevant; not deleted). |
| `test_tools_list_is_identical_across_configs_at_same_tier` | **Coordinator question: the `include_untrusted_text`-dependent description is caught only by this test.** Confirmed: adding text to a description when `include_untrusted_text` is on fails only this test (the snapshot test runs with the default config, so it cannot see it). That is the reason the test varies it, and the test asserts the variation took effect (`allowed_nodes` set, `include_untrusted_text is True`). Sound; the one-test dependency is inherent to the check. |
| `test_session_has_no_list_changed_sampling_resources_or_prompts` | **Sent back (partly vacuous); reworked in 2a8d5e0 as `test_capabilities_have_no_list_changed_or_sampling_and_surface_is_empty`, capability-only, with the limits written in the docstring. Closed.** The capability assertions and the empty prompt/resource lists are real. The two "recorder" halves (`sampling_requests == []`, no list-changed notification in `server_messages`) cannot fail in this harness. **Proof here:** (a) a mutation that sends `tools/list_changed` from every tool call (`ctx.session.send_tool_list_changed()` in `policy.make_tool_function`, confirmed to execute) leaves the test green, and `server_messages` is empty even then; (b) a mutation that calls `ctx.session.create_message(...)` raises `NoBackChannelError` ("this transport context has no back-channel for server-initiated requests"), so the SDK refuses to send a sampling request over this transport at all, and the callback can never fire. **Feedback to relay:** either give the check a negative control (a throwaway tool registered in the test that sends `tools/list_changed`, then see whether `message_handler` is called; if this transport cannot deliver it, drop the two recorder halves) or keep the test as a capability-only check and say so in the comment and docstring; the sentence "a late list-changed or sampling request would show up" is false today. The real guard for SR-33 is `_check_fixed_surface` plus the capability assertions in this test and in the golden. The worker's question about the missing sampling mutation proof is answered by (b): there is none to give with this SDK. |
| Tier gate | Removing `tier.allows` in `register_enabled` passes all 12, because the production registry has no tool above read. Same limit as WP-I and WP-SRV; **M3 re-check**: `ABOVE_READ_TOOLS` is a list of guessed future names and `TOOL_TIER`/`HINTS_BY_TIER` need rows for the real lifecycle and destructive tools; the test's own docstring says T-111 extends it. |

### w8, second review at 9519a26 (WP-TC2 rework 1d6ac9e, WP-TC4 9519a26)

Cut from m2 with e5bf535 merged in. Alone: cluster 135, lxc_read 254 (run alone, the worker could not), qemu_read 230,
snapshots_read 326, storage 558, tasks 507, package_dev 6, server_status_dev 1, hostile_corpus 23; all together under
`-n 4`: 2040 passed. `ruff check` and `ruff format --check` pass.

| Finding | Resolution |
|---|---|
| WP-TC2 `test_tasks.py::test_malformed_bodies_fail_safe` (sent back at 50ca468) | **Rewritten in 1d6ac9e and accepted.** Bodies are injected as `application/json`; the tolerated bodies give clean output on the status route and `upstream_invalid_data` on the list and log routes. **Mutation, run here:** `parse_json_bounded` returning `{"data": []}` fails the tasks cases (the coordinator saw 81 of 119; with the same mutation the six malformed-body tests together fail 378 cases). Open nit: the tolerated status case calls `hn.ok(res)` only and does not run the clean-output check the cluster and qemu tests run (`_assert_clean`); low risk because the dedicated status sanitation tests in this file cover it. |
| WP-TC4 shared classification: `h.malformed_outcome` and `h.malformed_error_code` in `tests/fixtures/hostile/`, the six per-file copies removed, `test_every_malformed_body_is_classified` added | **Accepted.** **Coordinator question: for an unclassified id the helper falls back to the limit code instead of raising; strict enough?** Yes. I mutated both ways: dropping `top_level_array` from the syntax set fails the classification test plus its tool cases; dropping `escaped_nul` from the tolerated set fails the classification test plus the two tolerated-route cases. A new body that really is a limit violation fails only the classification test, which is still a failing test that names the id. Raising an `AssertionError` in the helper would make every tool case name it too; optional, not required. |

### T-062: m2-T-062-untrusted-output at fe1223f (new file `tests/security/test_untrusted_output.py`, 65 tests)

Alone 65 passed (4 further repetitions all green, no flake) and 65 under `-n 4`; `ruff check` and `ruff format --check` pass.
The file's own file-level design is sound: a `SCENARIOS` table with a guard in both directions (a tool without a scenario, and a
scenario for a tool that no longer exists, both fail), the whole corpus planted in every upstream string field, free text off
and on, `_plant` clears the fake's injections every time, and the sentinels (`LEAKME`, `FREEMARK`, `QQHOSTILEID`) are not hex,
so the correlation id cannot cause a false failure.

| Point | Verdict |
|---|---|
| **M8: task-log text leaking with the opt-in off is caught only when both guards are removed. Acceptable as defence in depth, or is a single-layer check needed?** | **Acceptable, no single-layer check needed.** The two guards are `from_upstream` stripping `untrusted_text` (`output.py`) and `lines=lines if include else []` in `tasks.py`. With either one alone removed the product still does not leak, so no test can or should fail. Each layer has its own test: removing the strip fails `tests/unit/test_output.py::test_model_untrusted_text_opt_in`, `test_output_dev.py::test_record_allowlists_and_sanitizes` and five cases here; removing the `if include else []` fails 80 cases in `test_tasks.py` (`test_log_text_absent_by_default`, `test_log_cap_holds_when_upstream_ignores_limit[...-False]`). Same rule as WP-R1's dev-only nodes. |
| Reserved snapshot name `current` skipped in the invalid-snapshot corpus | Correct. `current` is the live-state pseudo-entry and legitimate upstream data (the scenario's own `_snapshots` appends it). Near-misses (`Current`, `current ` and so on) stay in the corpus. The duplicate-`current` behaviour is a separate pending-Security pin (w7). |
| Imports the `harness` fixture from `tests/tools/conftest.py` (`harness = tools_conftest.harness`) | Works and is stable, but it is a cross-conftest import. **Proposed WP-INF-1 (optional, low priority, test-infrastructure owner):** move `harness`, `HarnessFactory` and `ToolHarness` to a location both `tests/tools` and `tests/security` can use. I cannot edit conftest files, so this is not mine to do. |
| About 6 s of the 10 s runtime is `pve_server_status` rebuilding the server per plant | Not a defect. The plant is a start-up value (`pve_version`), so the server has to be rebuilt; the whole file stays under 10 s alone and 6 s under `-n 4`, inside the budget (the full suite is 57 s). If it grows, plant a stride of the corpus for this one tool. |
| Mutations run here | Removing the strip in `from_upstream` fails 5 free-text-off cases; removing the FREE_TEXT skip in `project()` is invisible here (no tool calls `project()`) and is caught by `test_output.py::test_project_allowlist_drops_unknown_and_sensitive` and `test_output_dev.py::test_project_allowlist_and_free_text_off_by_default`. |

## FakePVE injection sweep

Question: FakePVE injections stack and the first match wins, so a test that re-plants on the same fake without
`clear_injections()` keeps testing its first plant (a vacuity pattern). **Method:** instead of a grep, which cannot see
loops, parametrized helpers or fixtures, I patched `FakePVE.inject` in a scratch pytest plugin to record every new injection that
is shadowed by an earlier injection which has no `times=` limit, is not a `Delay` and covers the same method and path (a
concrete path counts as covered by a template that matches it). The plugin was checked with a control that stacked two plain
injections and a template followed by a concrete path: it reported both. It was then run on the whole suite on m2 7787f84
(6046 passed, 2 skipped).

**Result: 0 shadowed injections in the whole suite.** Every loop-style test already clears (`clear_injections()` before each
plant: the T-062 helper, the w6 second-order and hostile-list tests, the existing hostile-corpus loops) or uses a new fake per
case. Stacking that is deliberate uses `times=` (a 500 once and then normal responses) or `Delay`, both of which the check
skips. No WP is needed for existing tests.

**Proposed WP-INF-2 (guard in `FakePVE.inject`), warranted but not urgent:** because the suite has zero violations today the guard
can land without changing any test. In `inject`, refuse (raise `AssertionError`) a new injection that is shadowed by an
earlier unlimited, non-`Delay` injection, with a message that says to call `clear_injections()` or to use `times=`; an explicit
`stack=True` keyword is the escape hatch. Add one test in `tests/harness/test_fake_pve.py` for the refusal and one for the
escape hatch. About 15 lines, and it turns a silent vacuity into a loud failure for every future test. The scratch plugin's
shadow rule is the reference implementation. This is a test-infrastructure change, so it needs the coordinator to assign it.

## Closing counts and M3 re-check list

Counts for the whole audit (all numbers are test functions, not parametrized cases):

| | Count |
|---|---|
| Findings (tests flagged) | 302: batch 1 75 kept + 138 deleted, batch 2 41 kept + 48 deleted |
| Deleted (duplicate, irrelevant, vacuous) | 186 by the audit (138 + 48), plus 3 duplicates deleted by w3 in 11d80c3 = 189 |
| Rewritten (kept findings, assigned to a WP) | 116 (75 + 41), all accepted |
| Restored (batch-1 deletions with a gap) | 20 rows, restored by 17 tests in WP-R1 to WP-R4 plus w1's auth test |
| New tests or cases found missing during review | WP-TC3 added one (`test_pve_style_missing_guest_error_is_upstream_error`); w3r added 4 functions and one parametrization row |
| Real flakes fixed | 3 classes: the logging-global order dependence (T-080), `test_env_value_syntax` (w3), `test_denied_response_does_not_reveal_guest_existence` x2 (w6) |
| Vacuous tests found in worker rewrites or their originals | 3 (the parser was never reached or every input was filtered out): `test_malformed_bodies_fail_safe` in snapshots (found by w7) and in tasks (sent back, reworked in 1d6ac9e), the lxc second-order corpus test (found by w6). Also vacuous: the T-068 SR-33 notification and sampling recorders (made capability-only in 2a8d5e0). Sent back once for brittleness: the `allow_network` loopback tests in w4. |
| Pending Security | 4 pins and 1 recorded rule, see below |

Pending Security decisions (current behaviour pinned, not settled):
1. T-065 item 1: duplicate keys, a duplicate `data` key, an escaped lone surrogate and an escaped NUL are accepted
   by every single-object route (node status in w7; qemu and lxc status and config in w6).
2. T-065 item 3: duplicate VMIDs in a cluster listing are returned, not collapsed (w6).
3. Two `current` snapshot rows are returned as sent (w7).
4. Leading-zero numeric task ids (`"0100"`) are read as the guest with that number (w8): low priority; both routes agree.
5. (Not an open item, recorded) int-to-str coercion of upstream free text is the documented rule, so `5` renders as `"5"` (w6b).

M3 re-checks (first lifecycle tool lands):
1. `tests/integration` (WP-I): replace the guessed future names in `MAY_EXPOSE`/`LIFECYCLE_TOOLS` with the real names;
   confirm `test_tier_sets_are_nested_and_disjoint` and the three tier cases still hold.
2. WP-SRV (`test_server_dev.py`): `test_startup_registers_only_tools_at_or_below_tier` is the interim proof of the tier gate
   because the production registry only holds read tools; add a production-registry mutation (remove `tier.allows` in
   `register_enabled`) once a lifecycle tool exists.
3. `test_package_dev.py::test_declared_tools_are_known_and_annotated_for_their_tier` (WP-TB): run it with the real
   lifecycle and destructive tools registered; the non-read arms (`read_only_hint is False`, `destructive_hint is True`
   at the destructive tier) have never run on a real tool.
4. `test_server_status_dev.py::test_defaults`: add a case for a non-default tier and the lifecycle allowlist summary.
5. Allowlists and rate limits (`mutations_enabled`, `mutations_per_minute`): the tests for the SR-17 limiter and the
   confirm modes (SR-16) have no mutating tool to drive; re-check each one against a real call.
6. `tests/security/test_mcp_surface.py` (T-068): replace the guessed names in `ABOVE_READ_TOOLS`, add `TOOL_TIER` rows and
   `HINTS_BY_TIER` entries for the lifecycle and destructive tiers, regenerate the golden for each tier with Security sign-off.
7. Re-run `scripts/coverage_gate.py` and the grep gates with the new `tools/*` modules in place.

## Merge record

* m2 d080a5a: this branch (batches 1 and 2), as handed back at 2e00c00.
* m2 2dabfdc: w1. m2 bdf1b65: w2. m2 7ddad13: w5.
* m2 6fefce1: w4 (accepted at 8b11a35); m2 3d7202d: this branch at 0db142f.
* m2 ec5cac4: w3, w6, w9, w10 (with 3bbc7e8) and this branch at afeed08.
* m2 83cb299: w7. m2 a679f1a: w6b. m2 df86279: w3r. m2 9ec12f4: this branch at 988fcbd. m2 c30f76f: T-068. m2 7787f84: WP-CL2.
* Accepted, awaiting merge: w8 (9519a26: WP-TB, WP-TC2, WP-TC4) and T-062 (fe1223f).
* Packages and owners: qa-w6 WP-F1, WP-TC3 and WP-TC3b; qa-w7 WP-TC1; qa-w8 WP-TC2 and WP-TB; qa-w9 WP-R2 (stopped, final);
  qa-w10 WP-R4; qa-w3 WP-R1 and WP-R3. No package is open.

## Counts

| Category | Batch 1 kept | Batch 1 deleted | Batch 2 kept | Batch 2 deleted | Total |
|---|---|---|---|---|---|
| vacuous | 16 | 1 | 31 | 0 | 48 |
| brittle | 54 | 0 | 10 | 0 | 64 |
| irrelevant | 1 | 2 | 0 | 0 | 3 |
| duplicate | 4 | 135 | 0 | 48 | 187 |
| **total** | 75 | 138 | 41 | 48 | 302 |

"weak" findings are counted as vacuous. Where a test has two categories the first is counted. Deleted counts are test functions; parametrized functions expand to many pytest cases (batch 2: 2502 to 2422 cases). Order-dependent and flaky tests are counted under brittle. Batch-1 deletions with a gap (20 rows) are counted as deleted and restored by WP-R1 to WP-R4. The w3 branch additionally deletes 3 duplicate dev tests (recorded under its re-review), which are not in this table.

## Verification

Batch 1 (run in the audit worktree after the deletions, before the m2 merge that brought T-080):

* `make lint`: passes. `scripts/grep_gates.sh`: OK.
* `uv run --frozen pytest -q -p no:cacheprovider --no-cov <touched files>`: 1562 passed, 1 failed
  (`test_foreign_exc_text_suppressed`, failing at baseline; fixed since by T-080).
* `scripts/coverage_gate.py`: every gated module outside `tools/` at or above 90% (errors 98.5,
  validation 96.2, output 98.8, config 97.7, auth 97.8, tls 100, audit 98.6, logsetup 99.3, policy 94.6,
  client 97.4, endpoints 98.8, privcheck 100, server 99.6).

Batch 2 (this branch = m2 at 904550f + both batches of deletions):

* `uv run --frozen pytest -q -p no:cacheprovider --no-cov -n 4 tests/tools`: 2422 passed (baseline 2502; the
  80 fewer cases are the 48 deleted functions' parametrizations).
* Each of the seven touched `*_dev.py` files passed alone: cluster 43, lxc_read 56, qemu_read 65,
  server_status 1, snapshots 23, storage 37, tasks 101 tests.
* Whole suite under `-n 4` with coverage: 5991 passed, 9 skipped (environmental), 81 s.
* `scripts/coverage_gate.py` with `tests/tools` included: every module ok, including all `tools/*` modules
  (cluster, server_status, storage, tasks, snapshots, lxc_read, and the others 100%; qemu_read 97.9%). No
  deleted test had to be restored.
* `make lint`: passes (ruff import order fixed in two files after the deletions). `scripts/grep_gates.sh`: OK.

Order-dependence: all audited files pass alone and under `-n 4` on this branch, and the same was run for
every worker branch (see the re-review). The only order-dependent tests found, in both batches, were the
ones listed in "Baseline defects"; they are fixed by T-080.

State after the last review: every accepted branch passes alone and under `-n 4`; the full-suite run after the merge of
w3, w6, w9 and w10 (ec5cac4) was 6012 passed, 2 skipped (coordinator, `make check`).

Not done (needs the product to change, so out of QA's remit): a mutation proof of the tier ceiling through
the production registry, because it has no tool above tier read yet. Interim proof is
`test_server_dev.py::test_startup_registers_only_tools_at_or_below_tier` (w5). Re-check at M3.

## M3

### T-094 review (QA Lead; `m3-T-094-qa-ratelimit` at a72da36): ACCEPT

* No vacuous, brittle or irrelevant test found. The concurrency test uses a 50 ms real delay and cannot flake on timing:
  admission is decided before the request is sent.
* Mutations spot-checked, all caught: window boundary `>` for `>=`; refused calls consuming the window; session budget
  off; whole window reset on expiry; limiter run before the allowlist check; check/await/consume race; quota refunded on
  failure; shadow guard off; `times=` ignored by the guard.
* WP-INF-1 is behaviour-preserving: `ToolHarness` and the `harness` fixture are AST-identical to the old definitions,
  and no other fixture of that name exists.

| File | Test | Category | Reason | Resolution |
|---|---|---|---|---|
| `tests/unit/test_policy_dev.py` | `test_rate_limit_per_minute` | duplicate | SR-17: every assertion is covered by `test_ratelimit.py::test_call_over_the_limit_sends_nothing_until_the_window_moves`, `test_refusal_is_audited_as_a_single_rate_limited_outcome` and `test_refused_calls_consume_neither_window_nor_budget` | deleted (this branch) |
| `tests/unit/test_policy_dev.py` | `test_mutations_disabled_by_zero` | duplicate | SR-17: subset of `test_ratelimit.py::test_zero_limit_disables_mutations_but_not_reads[mutations_per_minute]` | deleted (this branch) |

`test_rate_limiter_budget_and_zero` stays: it alone checks that negative limits are rejected.

### T-085 / T-089 / T65-8 review (QA Lead; `m3-T-085-qa-tracker-guards` at 9281409): ACCEPT

* No vacuous or irrelevant test found. The source gate also fails on the word "sampling" in a comment or docstring;
  accepted, because T65-8 asks that `src/` not name it.
* Mutations spot-checked, all caught: deadline break removed; one poll too few; caller's timeout dropped; `follow` or the
  poll loop swallowing `CancelledError`; `follow` catching only `UpstreamDataError`; UPID length and VMID binding; lock
  not taken; no cap; lock taken before the cap check; release no-op or early; node in the lock key; hooks run for reads;
  a `create_message` line in `src/`. (Widening `follow` to `except BaseException` is an equivalent mutant:
  `to_client_error` re-raises.)

| File | Test | Category | Reason | Resolution |
|---|---|---|---|---|
| `tests/unit/test_task_tracker_dev.py` | `test_from_upstream_refuses_a_upid_that_output_would_clip` | duplicate | SR-06: subset of `test_task_tracker.py::test_from_upstream_length_limit_is_the_output_string_limit`, which tests the exact boundary | deleted (this branch) |

### T-086 / T-087 / T-088 review (QA Lead; `m3-T-086-qa-lifecycle` at 7dccab9): ACCEPT

* Mutations spot-checked, all caught: tier re-check removed; T-098 flag ignored; quota taken before the allowlists; 500
  treated as certain and 404 as unknown; UPID not recorded before the wait; hooks run only for destructive tools;
  `nodes_restricted` always false; description cut, logged or unsanitized; guard key per tool.
* The two unknown-argument tests accepted any error; they now require `invalid_input` (and the power one covers
  `vmstate`), so they replace the developer copies below.
* `power_cases.py` asserts are not rewritten by pytest (not a `test_*.py` file): failures show less detail. Harmless.

### M3 developer tests (D-15): task tracker, guards, mutation prerequisites, power, snapshot, unknown arguments

No vacuous or irrelevant test found. Nine duplicates deleted (this branch); security behaviour stays covered by the test
named.

| File | Test | Category | Covered by |
|---|---|---|---|
| `tools/test_power_dev.py` | `test_unwanted_arguments_are_refused` | duplicate | `power_cases.py::test_unknown_argument_is_refused_with_no_request` (SR-09) |
| `tools/test_power_dev.py` | `test_rate_limited_call_sends_nothing` | duplicate | `test_lifecycle_limits.py::test_one_budget_is_shared_by_all_lifecycle_tools`; audit record in `unit/test_ratelimit.py` (SR-17) |
| `tools/test_snapshots_create_dev.py` | `test_unwanted_argument_is_refused` | duplicate | `test_snapshots_create.py::test_unknown_argument_is_refused_with_no_request` (SR-09) |
| `tools/test_snapshots_create_dev.py` | `test_rate_limited_call_sends_nothing` | duplicate | as for power (SR-17) |
| `tools/test_snapshots_create_dev.py` | `test_description_is_omitted_when_not_given` | duplicate | `test_snapshots_create.py::test_valid_boundary_name_is_sent_verbatim` (exact form) |
| `tools/test_snapshots_create_dev.py` | `test_audit_write_failure` | duplicate, brittle | same policy path as `test_power_dev.py::test_audit_write_failure` (D-07); patched a private method |
| `unit/test_task_tracker_dev.py` | `test_documented_reuse_pattern_is_audited_with_its_upid` | duplicate | `test_power_dev.py::test_one_exact_post_and_upid_in_result_and_audit` and `test_wait_returns_the_task_status`, on real tools |
| `unit/test_task_tracker_dev.py` | `test_slow_clock_jump_stops_early` | duplicate, brittle | `test_task_tracker.py::test_time_spent_in_requests_counts_against_the_deadline`; pinned an exact grace-poll count |
| `unit/test_mutation_prereqs_dev.py` | `test_upid_for_another_guest_is_not_recorded` | duplicate | `test_power_dev.py::test_a_task_of_another_guest_is_refused_and_not_recorded` (SR-06, SR-31) |

Accepted as they are: `test_power_dev.py::test_audit_write_failure` and the `fake_time` fixture in `test_tasks_dev.py`
patch private names, because there is no public seam; a rename makes them fail loudly, not pass.

## M4

### T-124 audit (QA Lead): T-106 to T-112, T-117 and the M4 developer tests

Verdict: ACCEPT with the fixes below. No security behaviour lost its test. `m4-T-106-qa-confirm` (e055acc) and
`m4-T-109-qa-config` (708ed76) and `m4-T-111-qa-matrix` (e869daf) are merged into `m4-T-124-qa-audit`, with `m4`
at 2f45562.

Fixed:

| File | Test | Category | Reason | Resolution |
|---|---|---|---|---|
| `unit/test_target_guard.py` | `test_an_over_long_echo_is_stopped_at_the_input_schema` | brittle, duplicate | pinned `CONFIRM_MAX == 128`; failed after T-122 raised it, so the branch did not pass `make check` when merged | deleted; `test_confirm_dev.py::test_over_long_confirm_is_refused_by_its_type` |
| `fakes/destructive.py` | all of `test_confirm.py`, `test_target_guard.py` | irrelevant | a stand-in `pve_delete_vm` replaced the production tool, which now exists | rewritten: production tool on the production start-up |
| `unit/test_confirm.py` | `test_the_largest_question_of_every_tool_fits` | brittle | pinned `PROMPT_MAX == 600` and consequence phrases | rewritten: one keyword per consequence |
| `unit/test_confirm.py` | `test_modern_a_busy_guest_in_round_two_keeps_the_approval` | brittle | took the guard as `pre_mutation[-1]` | selected by type |
| `unit/test_confirm.py` | `test_legacy_a_failed_question_frees_the_guest_and_the_prompt` | brittle | the approving retry had to finish in 0.2 s | time-out 1 s |

Deleted as duplicates (70 cases, counting the one above):

| File | Test or cases | Covered by |
|---|---|---|
| `unit/test_confirm.py` | `test_a_decline_sends_nothing_to_proxmox` | `test_destroy_dev.py::test_declined_call_sends_no_request_at_all` (SR-16, SR-31) |
| `unit/test_confirm.py` | `test_a_target_outside_the_allowlist_asks_nobody` | `test_abuse_cases.py::test_no_mutating_tool_reaches_a_target_outside_the_allowlist` (SR-12) |
| `unit/test_target_guard.py` | `legacy` half of `test_a_near_miss_is_refused_before_the_question` | the echo is compared before the protocol era matters; both eras in `test_confirm_dev.py::test_echo_mismatch_asks_nobody` |
| `unit/test_confirm_dev.py` | `test_legacy_cancelled_while_asking_is_audited_declined` | `test_confirm.py::test_legacy_a_cancelled_call_frees_the_guest_and_the_prompt` (SR-31) |
| `unit/test_confirm_dev.py` | `test_server_installs_the_confirmer` | every approval in `test_confirm.py`, which runs `server.startup` |
| `tools/test_destroy_dev.py` | `test_without_elicitation_the_default_refuses` | `test_destroy.py::test_client_without_elicitation_is_refused_by_default` (SR-16) |
| `tools/test_destroy.py` | `test_longest_valid_target_can_be_confirmed` | delete echoes never neared the cap; `test_target_guard_dev.py::test_the_longest_canonical_string_fits` and the snapshot twin |
| `tools/test_config_update_dev.py` | `test_client_without_elicitation_is_refused` | `config_cases.py::test_a_refused_change_is_audited_with_key_names_only[cannot-ask]` (SR-16) |
| `tools/test_config_update_dev.py` | integer-bound rows of `BAD_VALUES` | `config_cases.py::test_one_step_past_a_bound_is_refused` (SR-09) |
| `tools/config_cases.py` | `None` digest | `test_config_update_dev.py::test_explicit_null_is_refused_for_every_parameter` |
| `tools/test_destroy.py`, `tools/test_snapshots_destructive.py` | `test_direct_call_at_tier_lifecycle_asks_and_sends_nothing` | `test_abuse_cases.py::test_a_registered_tool_above_the_tier_is_still_refused`, which now also checks that no quota is used (SR-11) |
| `tools/test_destroy_dev.py` | `test_allowlist_refusal` | `test_abuse_cases.py` allowlist sweep (SR-12) |
| `tools/test_destroy_dev.py`, `tools/test_config_update_dev.py` | `test_absent_below_tier_destructive`, `test_absent_below_the_destructive_tier` | `test_tier_matrix.py`, registration per tier and hidden-tool calls (SR-10) |
| `tools/test_destroy_dev.py`, `tools/test_config_update_dev.py` | `test_annotations_and_parameters`, `test_declaration` | `test_mcp_surface.py` annotation table and goldens (SR-15, SR-32) |
| `tools/test_config_update_dev.py` | `test_wrong_echo_and_allowlist` | `config_cases.py` `[wrong-echo]` and `[allowlist]`; node allowlist in the abuse sweep |

Mutations spot-checked after the pruning, all caught: URL-only counted as capable; `check_targets` removed;
non-`True` answer accepted; `_asking` never reset; confirmation before the hooks; echo casefolded and stripped; echo
NFKC-normalised; VM name cap 127; digest lowercased; memory minimum 17; swap maximum plus one; stopped check off;
`CONFIRM_MAX` 140; `/wakeonlan` pattern removed; over-long consequence sentence; tier re-check off; tools above the tier
registered; the `(cleared)` marker and the RAM state sentence removed.

Accepted as they are:

* `test_confirm.py::test_a_url_only_client_counts_as_unable_to_ask` patches `ClientSession._build_capabilities`. The SDK
  client has no public way to declare URL mode only, the SDK is pinned by `uv.lock`, and the test cannot pass silently:
  a rename fails the patch, and an unused method leaves a form-capable client that gets asked.
  `test_only_form_capable_clients_count` covers the decision table without it.
* `test_modern_an_approval_cannot_be_moved_to_another_guest` pins the SDK's binding of `requestState`; our own binding
  is covered by `test_state_is_bound_to_tool_and_all_arguments`.
* The two exact-prompt tests in `test_confirm_dev.py`: the prompt is a reviewed, server-authored text (SR-16), so a
  change should be seen. Left alone while its wording is being changed.
* The `Rig`/`build` setup is written twice (`config_cases.py`, `test_config_update_dev.py`), and QA modules import
  helpers from `test_destroy_dev.py`. Code duplication, no duplicated assertions; candidate for M5 test infrastructure.
* T-111 and T-112: no vacuous or irrelevant test. `test_calling_a_tool_of_a_higher_tier_by_name_does_nothing` matches
  the SDK's `Unknown tool` text, which is what tells an unregistered tool from a policy refusal.
  `test_destructive_call_with_unchecked_argument_names_is_refused` extends
  `test_strict_arguments_dev.py::test_an_unchecked_call_is_refused` to valid, approvable calls. The VM privilege list is
  written three times in `tests/security`.
* `test_confirm_dev.py::test_longest_prompts_fit` (T-123) overlaps the largest-question test but alone checks the RAM
  state sentence.

## M5

### T-145 audit (QA Lead): M5 tests (`m5-T-145-qa-audit`)

Verdict: ACCEPT with the fixes below. No security behaviour lost its test. Reviewed: `tests/fuzz/`, `tests/scripts/`
(lab script stubs, supply chain, coverage gate, gate floor), `unit/test_trace_gaps.py`,
`security/test_leakage_e2e.py`, `integration/test_leakage_stdio.py`, `tools/test_live_shapes.py`,
`unit/test_log_correlation_dev.py`, and the structure (not the execution; the lab was not touched) of
`integration/live/`.

| File | Test | Category | Reason | Resolution |
|---|---|---|---|---|
| `fuzz/test_fuzz.py` | `test_json_integer_size_limit_is_exact` | vacuous at the boundary | digits 1..5000 at ~100 examples almost never hit 32/33; the limit moved to 33 and the whole fuzz directory still passed | rewritten: `@example` at the limit and one over, both signs; mutation (limit + 1) now fails |
| `fuzz/test_fuzz.py` | identifier properties | vacuous for one rule | random text almost never makes a grammar-valid ID holding `..`, so removing the `..` rule of `PoolId` or `StorageId` passed | added `test_identifier_with_dot_dot_is_refused_even_when_the_grammar_allows_dots`; both mutations now fail |
| `fuzz/test_fuzz.py` | `test_json_duplicate_key_is_always_refused` | vacuous line | trailing `assert first` is true for any string | deleted the line |
| `fuzz/test_fuzz.py` | `test_config_file_loads_or_raises_config_error` | irrelevant side effect | `tempfile.mkdtemp("qa-m5b-")` at import left a directory in `/tmp` per run | module fixture on `tmp_path_factory` |
| `unit/test_trace_gaps.py` | `test_every_code_point_of_a_removed_category_is_stripped[Cn]` | slow | 830 000 one-character calls, 10 s | one call over the whole category (the removal is per character): 1.3 s for all four, same coverage |
| `scripts/test_supply_chain.py` | `test_project_version_is_1_0_0_and_contact_is_not_personal` | brittle | failed on the next version bump; the tag check is `test_check_release_version` | version assert dropped, renamed `test_package_contact_is_not_personal` |
| `security/test_leakage_e2e.py` | `..._from_any_of_the_32_tools_...`, `test_every_tool_is_called_in_every_phase` | brittle | hard-coded 32 tools and 7 failures per tool | counts removed; every tool must meet every failure the same non-zero number of times |
| `unit/test_log_correlation_dev.py` | `test_the_id_in_a_tool_error_is_on_a_stderr_line` | irrelevant | unused `caplog` fixture | removed |

Accepted as they are: the `IDENTIFIERS` properties read the validators' private `_pattern` (the grammar is the
subject; a rename fails loudly); `test_documented_defaults_for_caps_and_timeouts` pins the documented numbers on
purpose ("change both together" with `CONFIGURATION.md`); `test_gate_floor.py` also holds the SR-35 role and SR-38 range
checks (name only); `test_other_bad_cpu_is_still_refused_or_absent` accepts two outcomes, both documented; the live
tests are skipped without `PROXMOX_MCP_LIVE=1`, run only with `-n0`, one strict `xfail` (F-2) that agrees with
`test_live_shapes.py`. The leakage sieve proves itself (`test_the_sieve_is_not_vacuous`) and the stdio twin catches
the same leak through a real child process.

Mutations spot-checked, all caught: a `logger.debug` of the raw body in `parse_json_bounded` (leakage e2e and stdio);
JSON depth limit + 1; integer limit + 1 (after the fix); `PoolId` and `StorageId` `..` rule off (after the fix);
`UPID` `..` check off; `(cleared)` marker removed; lab script: tag check in teardown removed, range floor lowered.

Runtime (`make check`, 8 logical cores): the time is CPU, not waiting. `tests/scripts/test_pve_lab.py` is about a
quarter of all test CPU: each case runs the bash script, which starts a Python stub (`json`, about 25 ms) per `qm`,
`pct`, `pveum` or `pvesh` call, about 120 calls for a setup plus teardown, and 36 cases repeat the same setup.
`setup_ok` now replays the result of an identical pristine setup (state, call log, secret files, output) inside a
process; anything pre-seeded or run before runs for real, and the cache is keyed on the script, so mutated copies
(`PVE_LAB_SCRIPT`) are unaffected (checked with two mutations). The stub no longer imports `pathlib` and `typing` at run
time. Together with the Cn test: pytest 3:48 to 2:51 (228 s to 171 s), `make check` 2:58 end to end (8 380 passed); the rest is 8 000
small tests (`tools/` about 40 %). Not done: a persistent stub server would save more but changes what the script
runs against.

Ratings (one line each): QA `tests/fuzz` (QA m5b) good, two boundary holes fixed; QA `tests/scripts` supply chain and
gates good; dev `test_pve_lab.py` strong, but slow by construction; dev `test_trace_gaps.py` good, one slow case;
QA `test_leakage_e2e.py` excellent (self-testing sieve); dev `test_leakage_stdio.py` good; `test_live_shapes.py` good;
`test_log_correlation_dev.py` good; `integration/live` well structured and fenced.

## T-201: M6.1 leak sweep, parity and test audit (2026-12-14)

Branch `m6.1-T-201-qa-sweep`, on `m6.1` (`7777d09`). No product code changed. No golden or
dependency change. Not run: anything against a node.

### Added

| File | What it proves that no earlier test did | SR |
|---|---|---|
| `tests/security/test_cli_sweep.py` | every value option of the parser given the secret; every `os` call of `token import` (stdin, pveum JSON, bundle, `--replace`) and `init` failing in turn (OS error, Ctrl-C, unexpected exception) with logs at DEBUG: no leak, whole 0600 files only, no temporary file, the lost-pipe warning; 14 keystroke sequences at the hidden prompt through the command; the `init` answer corpus through pveum JSON and bundle; a directory name full of metacharacters | SR-44 to SR-46, SR-48 |
| `tests/unit/test_cli_doctor_parity_dev.py` (extended) | 12 more start-up situations: audit and CA paths of the wrong shape, an unreadable config, two faults at once | SR-47 |
| `tests/security/test_pool_names_private.py` | T164-1 | SR-41 |
| `tests/harness/test_live_restores.py`, `tests/integration/live/` | T162-6: the live config tests put descriptions back; the live test functions themselves are run against `FakePVE` | |

### Fixed: an order-dependent failure in the suite (test code)

`server.startup` marks the process as a server for good, and `cli.emit` refuses in a server
process. Tests that ran `startup` left the mark set, so a command test given to the same
`xdist` worker afterwards exited 70 (`INTERNAL`). Which tests shared a worker is chance, so
it looked like a flake: seen twice in repeated runs of the terminal tests.
`pytest tests/unit/test_server_dev.py tests/unit/test_cli_init_dev.py -n0` failed 22 tests,
reliably (both files predate this story; `test_pool_names_private.py` added another source).
`tests/conftest.py` now clears the mark around every test
(`_server_path_isolation`), guarded by
`test_safety_nets.py::test_the_server_path_mark_does_not_reach_the_next_test` (fails with the
two `clear()` calls removed). The per-file fixtures that did the same are now redundant.

### Fixed: a test run that hung for ever (test code)

Two of three full `make check` runs on this branch hung near the end. The pty person
(`tests/fakes/terminal.py`) used `select()`, which refuses descriptors from 1024 up; in a
worker that had accumulated that many, its thread died with `ValueError` and the command
waited for ever at the hidden prompt (seen in the new keystroke cases, but any pty test
could land there). The harness now uses `poll()`;
`tests/harness/test_terminal_fds.py` puts the pty above 1100 and fails on the old harness.
The descriptors accumulate across the whole suite (hundreds per worker, much of it from
tests older than this story) and are not fixed. `select()` also remains in
`tests/scripts/test_pve_lab_export.py` and `tests/integration/test_stdio_smoke.py`, where it
would raise rather than hang a command; not changed.

### Runtime

`make check PYTEST_WORKERS=4` on this branch, two clean runs: 189 s and 184 s wall, pytest
178.6 s and 175.9 s, 11668 passed, 60 skipped, 3 xfailed (load average 2 to 5, 8 cores). The
whole target is over the 180 s budget by 4 to 9 s. The baseline before this story was 202 s wall at load about 5, so the figure
depends on load more than on these tests (the new test files take about 10 s on their own).

Mutation proof: the lines in `security/TRACEABILITY.md` (SR-41, SR-46). Parity: audit refusal
downgraded, CA refusal dropped, privilege verdict skipped, secret refusal downgraded: all
killed. Restore test on the previous live tests: 4 of 4 failed.

### Findings (product; not fixed here)

| ID | Sev | Finding | Reproduce |
|---|---|---|---|
| T201-1 | Low | `doctor` (text and `--json`) prints the token secret, exit 0, if it was put into the token name as well as the secret file. D-07 is redacted when it is added, which is before the secret is loaded. Fix idea: redact again when rendering | `token_id = "user@realm!<secret>"` (the secret must start with a letter), `doctor --config` |
| T201-2 | Info | SR-47 "same message": for a FIFO or socket as `audit_log_path`, or a file of another user, `doctor` and the server word the refusal differently. Exit status is the same (3). **Fixed later (T-230):** the server words the refusal by what is at the path, as `doctor` does | `mkfifo`, point `audit_log_path` at it |
| T201-3 | Info | With stdout unwritable (full disk, closed pipe) a command ends with "internal error" and status 120, which is in no table; `token import` has by then stored the files. **Fixed later (T-231):** one message and status 74, which is in the status tables of `CONFIGURATION.md`; the files a command stored are named on stderr | `... >/dev/full` |

Both strict xfails (T201-1, T201-2) turn red when the defect is fixed: remove the marker then.
Both are removed since: T201-1 was fixed before the sign-off below, T201-2 by T-230. The
offline suite has no xfail left.
T-198 Info gap T198-2 is closed (`0aa8102`): the injection is typed into every question.

### Audit of the M6.1 developer tests

371 developer test functions in `tests/unit/test_cli_*.py` and `tests/scripts/test_pve_lab_export.py`:
none without an assertion, no two identical. **Nothing removed.** Limits seen:

* Command-level canary tests see log records of WARNING and above only, because the command
  sets the root level (shown by mutation: a DEBUG line with part of the secret survived the
  `token import`, bundle and `init` tests). The sweep forces DEBUG.
* `test_cli_files_dev.py::test_a_failure_at_any_step_leaves_old_or_new_and_no_temp` skips 6 of
  its combinations by design; not vacuous.

## M6.1 QA sign-off (2026-12-14)

*Later ruling (team decision D-31, 2026-12-14): the 180 s figure below is a target, not a hard gate. A run may exceed it under CPU load if it is not excessive. The wording below is the record at the time.*

*Superseded by the second sign-off after T-229, at the end of this file.*

**Verdict: NOT PASSED.** One Definition of Done item fails, the test runtime budget. Nothing
in the tests, the live results or the open defects blocks. It becomes a pass when the PO
records a new budget with the reason (no further QA work), or when a speed-up is re-timed
under 180 s three times.

Signed by the acting QA Lead for Sprint 2, on `m6.1-qa-signoff` from `7644e1a` (`m6.1` at
`8bbaa6c` plus documents only). **Not independent for T-201:** the same agent wrote T-201. Its
tests had no second QA reader; Security ran a mutation sample on them (T-202).

### Definition of Done

| Item | Result | Evidence |
|---|---|---|
| `make check` green | pass | three runs here: 11697 passed, 59 skipped, 1 xfailed; CI success on `8bbaa6c` |
| Mutation proof per new security test | pass, with a record gap | proofs in `security/TRACEABILITY.md` and the reviews. The commit bodies of T-201, T-223, T-226 and T-227 (and the T-193 test commit) do not note them, as the DoD asks. Run now for T-226 and both T-223 message changes: 3 of 3 killed |
| Duplicate audit | pass | all 28 test files changed since `main` (`de0f734`), 561 test functions: no two identical; the 11 without a plain `assert` check by other means (nested-run outcomes, "raises only", a live record). Nothing removed |
| Security gate | pass | `security/reviews/T-202.md` |
| Docs verified | pass | `security/reviews/T-200.md` |
| No secrets in logs or reports | pass, within the SR-46 limit | T-202 section 3 |
| Goldens | pass | `tests/security/*.golden.json` identical to `de0f734` |
| Runtime budget, 180 s at 4 workers | **fail** | below |

### Live results (`TEST_REPORT.md`, T-221)

Enough for sign-off. PVE 8 full live suite 50 passed, 1 xfailed. PVE 9: 49 passed, 1 failed
(a fault of the test, fixed, that test passed on a rerun; the whole suite was not rerun),
1 xfailed. Pools, stop and suspend of running tasks, `doctor`, `token import`, `init`, the lab
export and `print-client-config` pass on both. V-1, V-4, V-6 and V-7 are answered.

Not shown live: the client programs, a cluster, and the changes made after the live code
(`2eddd3f`): T-226 and T-227 (`doctor` output) and a shellcheck rewrite in `pve-lab.sh`
(T-224; the offline lab tests cover it).

### Open defects

At this sign-off no High, Medium or Low finding was open. T221-1, T221-2, T221-3 and T201-1
are fixed. The Info items that were open here are closed since (Sprint 3): T201-2 and T194-2
(T-230), T201-3 (T-231), T193-5 and T194-1 (T-232). Still open as Info: those accepted earlier
(`T-202.md` section 4). The gap to the sprint goal is closed too (T-228): with a private CA,
`token import --ca-bundle` and `init` store a checked copy of the CA file in the secret
directory (mode 0600) and write `ca_bundle` naming that copy. Findings of the Sprint 3
reviews are kept in those reviews, not here.

### Runtime

`make check PYTEST_WORKERS=4`, three runs in a row, no other pytest run active, 8 cores:

| Run | `uptime` load before (1, 5, 15 min) | Wall | pytest |
|---|---|---|---|
| 1 | 0.70, 3.06, 3.89 | 185.8 s | 177.1 s |
| 2 | 4.08, 3.71, 4.01 | 189.8 s | 182.0 s |
| 3 | 4.45, 4.22, 4.16 | 184.9 s | 175.3 s |

The load before runs 2 and 3 is the previous run. Over budget by 5 to 10 s even from a quiet
start, so the T-201 remark above that load matters more than the new tests is withdrawn.

Slowest (`--durations=25`, ranges over the three runs):

| Test | s |
|---|---|
| `test_leakage_e2e.py::test_no_canary_leaks_from_any_tool_at_debug` (2 cases) | 7.3 to 8.5 |
| `test_pve_lab.py`, the teardown tests (about 15 cases) | 3.9 to 6.4 |
| `test_trace_gaps.py::test_every_code_point_of_a_removed_category_is_stripped[Cn]` | 6.1 to 6.4 |
| `test_leakage_e2e.py::test_no_canary_leaks_when_the_audit_log_goes_to_stderr` | 5.1 to 5.4 |
| `test_pve_lab_export.py::test_a_rerun_keeps_the_expiry_of_a_kept_token` | 4.5 to 5.1 |

New in M6.1 and over 5 s, so named as the DoD asks: the export test above (it runs the lab
script's setup again for real), and `test_cli_sweep.py::test_a_fault_at_any_system_call_leaks_nothing`
(15 cases; 8 took 5 to 9.6 s in a fourth run with `--junitxml`; each runs a command once per
system call, about 60 times).

Test time by file in that fourth run (673 s in all, shared by 4 workers): `test_pve_lab.py`
125 s, `test_cli_sweep.py` 78 s, `test_untrusted_output.py` 47 s, `test_pve_lab_export.py`
46 s, `test_leakage_e2e.py` 26 s, `test_stdio_smoke.py` 23 s, `test_safety_nets.py` 18 s. With
`test_cli_sweep.py` left out, one run took 172.7 s in pytest, about 5 s less than the mean of
the three above; runs differ by as much as 7 s by themselves.

### Cheapest ways under 180 s (proposed, not done)

Needed: 6 s at the median, about 15 s for some margin. Savings are estimates.

| Order | Change | Saves | Cost |
|---|---|---|---|
| 0 | PO records 200 s at 4 workers (M6 and M6.1 grew the suite; 139 s at T-204) | n/a | a line; nothing gets faster |
| 1 | `make check` runs lint, types, bandit and audit beside pytest (`make -j`, `--output-sync`) | up to 8 s (wall minus pytest is 8 to 10 s; half the cores are idle on a quiet machine) | `Makefile` only |
| 2 | Sweep: rotate the error kind per system call instead of all three at each (900 command runs to 300) | 3 to 4 s | loses the full call-by-error product |
| 3 | `test_safety_nets.py`: fewer nested pytest sessions | about 3 s | small test change |
| 4 | `test_pve_lab*.py` (171 s, a quarter of all test time): cheaper stub processes or shared teardown runs | 10 s or more, unmeasured | the most work |

Recommended: 1, then re-time; add 2 and 3 if needed; put 4 in T-229. Dropping coverage would
save far more (132 s against 182 s in one earlier pair of runs) and the DoD forbids it. Temporary
files on `/dev/shm` are no help: 146 lab-script tests fail there and the sweep gains under 2 s.

## M6.1 QA sign-off, second (after T-229, 2026-12-14)

**Verdict: PASSED**, with one new Low finding open (T229-1, below). The one failing item of the
first sign-off, the runtime budget, is met and the other items still hold. This replaces the
first verdict.

Checked on `m6.1-qa-signoff-2` from `4cd53c3` (T-229 merged; `src/` and `scripts/` are unchanged
from the first sign-off, so its tests, live results and duplicate audit stand). Same limit as
before: the acting QA Lead wrote T-201, and T-229 is the developer's.

### Budget

| Run | Load before | Wall | pytest | Result |
|---|---|---|---|---|
| `make check PYTEST_WORKERS=4`, nothing else running | 1.7 (1 min) | 164.9 s | 159.2 s | 11698 passed, 59 skipped, 1 xfailed |
| `make check`, default workers (8), nothing else running | 1.7 | 117.0 s | 111.4 s | the same |
| `make check PYTEST_WORKERS=4`, **another agent's full suite started 47 s in** | 1.9 | 207.4 s | 201.9 s | 1 failed (T229-1), the rest the same; not a valid timing |

Budgets (the team's working agreement): 180 s at 4 workers, 150 s idle with default workers. Both
met. The developer's three runs (162 to 163 s) and the manager's (162.7 s) agree with the 164.9 s
here. Caution: the 180 s row is written for "other agents active". The 207 s run shows that
with a second full suite beside it the budget is not met. I read the budget as the figure with no
other suite running, as the first sign-off did; the PO may wish to say so in the agreement.

### No coverage lost

* Coverage: the same table before (`7644e1a`) and after: 7396 statements, 54 missed, 2064
  branches, 41 partly covered, 99 %, and the same missing lines in all 53 modules (`diff` of the
  two reports is empty; `src/` did not change). All 53 coverage gates pass.
* Tests: compared by name and result with the junit of the first sign-off: 11757 before, 11758
  after; none gone, one new (`test_check_runs_every_gate`, which pins the list of gates).
* The three T-229 changes, each checked by breaking it:
  * `make check` runs the slow gates side by side: `typecheck`, `test`, `bandit` and `audit` all
    ran. A gate that fails fails `make check` (planted failing gate: exit 2, its output printed).
  * One nested pytest session for the nine safety-net self-tests: same nine tests, same plants.
    With the egress check, the canary check or the server-mark reset each disabled in
    `tests/conftest.py`, the matching test fails (3 of 3 killed).
  * `os.fsync` is replaced by an `fstat` in the test process. The product's two calls still run,
    can still be faulted by the sweep and the files tests, and are still seen in order. Removing
    the file sync or the directory sync from `cli/files.py`: both killed. One narrow loss: the
    stand-in accepts a descriptor that real `fsync` refuses (one opened `O_PATH` passes `fstat`
    and fails with `EBADF`). Nothing in the product does that now; the cheapest repair is for the
    stand-in to refuse a descriptor that is not a regular file or a directory opened for reading.
    Not made here. Subprocess tests still use the real `fsync`.

### Finding

| ID | Sev | Finding | Reproduce |
|---|---|---|---|
| T229-1 | Low | `pve-lab.sh teardown` can leave a lab role on the node and still exit 0 with no message. `printf '%s\n' "$rows" \| grep -Fxq -- "$role" \|\| continue` (line 1324) runs under `set -o pipefail`; `grep -q` stops at the first match, `printf` (a builtin that writes line by line) is killed by SIGPIPE, the pipeline reports 141, and `\|\| continue` treats the role as absent. The role has no ACL or user left, so it grants nothing. Since T-140 (also on `main`); not caused by M6.1 or T-229 | Seen once in the invalid 207 s run (`test_a_pool_audit_role_from_the_setup_guide_is_kept`: `MCPLabGuestLifecycle` left). 5 misses in 4000 runs of that line pinned to one CPU, none on eight; with a pause between two writes the status is 141. Fix: read the variable with a here-string, as the line below it does (`grep ... <<<"$acls"`) |

It makes `make check` fail now and then (seen once in about eight full runs since T-201; the
others were green), so it needs the one-line fix soon. It is not caused by a test.
Not fixed here (product code); for the PO to schedule.

### Open defects now

T229-1 (Low, above); the Info items of the first sign-off; T-228 (`ca_bundle` by hand with a
private CA) and T-233 (test harness debt), both backlog. Since then (Sprint 3) T-228 and
T-233 (below) are done and those Info items are closed: see "Open defects" of the first
sign-off.

## T-233 test harness debt (Sprint 3)

* **No `select()` in tests.** The last uses (`tests/integration/test_stdio_smoke.py`, two
  waits; `tests/scripts/test_pve_lab_export.py`, one) now call `tests/fakes/waiting.readable`
  (`poll`, no descriptor limit); the pty person in `tests/fakes/terminal.py` uses the same
  helper. `tests/harness/test_no_select.py` scans every test file and fails on `select.select`
  (checked: a reintroduced call fails it).
* **The descriptor build-up.** Cause: `AuditLogger` keeps its file open until `close()`, and
  nothing in the tests closed it: the `harness` fixture (hundreds of tests) and about forty
  direct uses each left one `audit.jsonl` descriptor open. Measured with a plugin that
  lists descriptors after every test (`-n 4`, old code): one worker held 376 descriptors after
  357 tests, 238 of the new ones were `audit.jsonl`. The autouse `_audit_files_closed` in
  `tests/conftest.py` closes every logger at the end of its test. After: 13 descriptors on every
  worker through 5211 tests (`tests/tools` plus the audit, policy and guard tests), none left
  on `audit.jsonl`. Guard: `test_safety_nets.py::test_a_test_does_not_leave_the_audit_file_open_for_the_next`
  (fails with the `close()` call removed).
* **A stuck test dumps a traceback (RA-16, QS-TEST-18).** `pyproject.toml` sets
  `faulthandler_timeout = 180` and `faulthandler_exit_on_timeout = true`: after 180 s a test
  dumps every thread's stack, the process ends, and under `-n` xdist reports the worker as
  crashed, so the run fails and names the test. `tests/harness/test_stuck_test.py` runs a
  planted `time.sleep(60)` with a 2 s limit, serial and under xdist, and checks the dump and the
  failure; it also pins the two settings (each set the other way: fails). `make fuzz` sets
  `faulthandler_timeout=0` because one property test there runs for minutes.
* **Hang rule.** A test that waits on a descriptor, process or thread uses a bounded wait
  (`readable(fd, seconds)`, `join(timeout)`, `proc.wait(timeout=...)`), never an unbounded
  read; the 180 s limit is the net, not the plan.
