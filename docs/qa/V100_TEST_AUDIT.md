# v1.0.0 test-suite audit (WIP draft)

Auditor: qsec-test. Base: `m6.1` @ `c70431e`. Status: **draft, interrupted**; a successor continues.
Scratch tooling and raw results live in
`/tmp/claude-1001/-home-matt-proxmox-mcp/d83b63fa-933f-5237-bfd6-226a6d8f862b/scratchpad/qt/`
(`mutate.py` AST mutator; `res_<module>.json` results; `scan.py` static scan; `jobs.sh` the run list).

## Findings so far

| ID | Severity | Finding |
|---|---|---|
| QS-TEST-1 | Medium | Runtime budget: `pytest -n 4` alone took 194 s (11,700 passed, 59 skipped, 1 xfailed; machine shared with other agents), over the 180 s budget for the whole `make check PYTEST_WORKERS=4`. Slowest: `tests/scripts/test_pve_lab.py` (many 4 to 8 s teardown tests), `tests/security/test_leakage_e2e.py` (5 to 8 s each), `tests/unit/test_trace_gaps.py` Cn case (6 s). Candidates: speed up or split the `pve_lab` script tests. Not yet re-measured on a quiet machine. |
| QS-TEST-2 | Info | Static scan of 2,252 tests (excluding live): 33 have no direct `assert`/`raises`; the ones read (`test_stop_task`, `test_cli_client_config_dev`, `test_audit::test_sensitive_keys_masked`, `test_logsetup`, `test_guards_dev`) assert through helpers (`refused`, `leak_check.check`, `refused_with_nothing_sent`); none found vacuous. No `assert True`, one broad `pytest.raises(Exception)` (`tests/unit/test_pools_config.py:45`, not yet judged), no `time.sleep` in tests except two harness uses. 198 `monkeypatch.setattr`, mostly seams (TTY path, stdin, euid) and spies; tools run against a real HTTP `FakePVE`, so over-mocking of the request path is low. |
| QS-TEST-3 | Info | Mutation testing (own AST mutator, scratch copy, one edit at a time, focused test subset per module). Partial results at the time of the stop: output.py 39 killed / 2 survived / 19 import-time crash (of 60 sampled), validation.py 39/4/7 (of 50), policy.py 28/6/12 (of 46 so far). Survivors are **not yet triaged** (equivalent or real gap); see `res_*.json`. `rc4` in the results means a crash at import (trivially killed), not a real kill. Security's earlier mutation records are in TRACEABILITY.md; T130-1 and T130-2 are closed. |
| QS-TEST-4 | Low (fixed) | Fuzz gap: `logsetup.redact_text` and `cli.tomlemit.render_toml` had no property test. Added `tests/fuzz/test_fuzz_redaction_files.py` (registered secret never survives in any case or fragment; idempotence; Authorization and `PVEAPIToken` masking without a registered secret; TOML round trip with types and no extra keys). Passes at the default profile (6 tests, 1 s); a 30,000-example run was started and not read. |

## Not done yet

* Triage of mutation survivors; remaining modules (confirm, guards, target_guard, pools, tls, auth, audit, errors,
  logsetup, client, config, privcheck, cli/*) were queued in `jobs.sh`.
* Flaky/random-order runs (no `pytest-randomly` installed; use a shuffle plugin with a fixed seed, repeat runs).
* Gap check of TRACEABILITY.md and SECURITY_REQUIREMENTS.md beyond the reference-exists check.
* Quiet-machine runtime measurement and `--durations` analysis for QS-TEST-1.
