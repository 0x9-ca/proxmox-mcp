# Quality gates for proxmox-mcp. `make check` is what CI runs.
SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

UV ?= uv
RUN := $(UV) run --frozen

.PHONY: fuzz check lockcheck sync lint format-check typecheck test bandit audit format grep-gates depsdoc

check: lockcheck depsdoc grep-gates lint format-check typecheck test bandit audit

sync:
	$(UV) sync --locked

# Fail if uv.lock is out of date with pyproject.toml (SR-38).
lockcheck:
	$(UV) lock --check

# Every direct dependency must be documented in docs/DEPENDENCIES.md (SR-38).
depsdoc:
	$(RUN) python scripts/check_deps_documented.py

# Static grep gates: SR-03, SR-05, SR-20 (D-05), SR-26, SR-34, D-03.
grep-gates:
	scripts/grep_gates.sh

lint:
	$(RUN) ruff check .

format-check:
	$(RUN) ruff format --check .

format:
	$(RUN) ruff format .
	$(RUN) ruff check --fix .

typecheck:
	$(RUN) mypy

# Per-module coverage gates (D-03 F-05) run on the data pytest just wrote.
# Tests run in parallel (pytest-xdist, T-078); pytest-cov combines the worker data
# into .coverage, so the gate reads the same data as a serial run.
test:
	$(RUN) pytest -n logical
	$(RUN) python scripts/coverage_gate.py

bandit:
	$(RUN) bandit -c pyproject.toml -r src

# Audit exactly what uv.lock pins (runtime + dev), hash-checked, without pip resolving.
audit:
	$(UV) export --frozen --all-groups --no-emit-project --format requirements-txt --quiet \
		| $(RUN) pip-audit --strict --disable-pip --require-hashes -r /dev/stdin

# Opt-in long-run property fuzzing (T-132). Not part of `check`. FUZZ_EXAMPLES sets
# examples per test (default 20000). Failing inputs are saved in .hypothesis/; pin each
# one as an @example in tests/fuzz/test_fuzz.py.
fuzz:
	$(RUN) pytest tests/fuzz --hypothesis-profile=fuzz --no-cov -p no:randomly -n logical
