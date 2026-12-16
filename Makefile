# Quality gates for proxmox-mcp. `make check` is what CI runs.
SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

UV ?= uv
RUN := $(UV) run --frozen

.PHONY: fuzz traceability check lockcheck sync lint format-check typecheck test bandit audit format grep-gates depsdoc \
	wflint build repro sbom audit-canary

# The quick gates run first, one by one; the slow ones then run side by side, so
# mypy, bandit and pip-audit cost no wall time beside pytest (T-229). Each output
# is printed in one piece when its gate ends. Any failure fails `check`.
PARALLEL_GATES := typecheck test bandit audit

check: lockcheck depsdoc traceability wflint grep-gates lint format-check
	+$(MAKE) --no-print-directory --jobs=4 --output-sync=target $(PARALLEL_GATES)

sync:
	$(UV) sync --locked

# Fail if uv.lock is out of date with pyproject.toml (SR-38).
lockcheck:
	$(UV) lock --check

# Every direct dependency must be documented in docs/DEPENDENCIES.md (SR-38).
depsdoc:
	$(RUN) python scripts/check_deps_documented.py

# Every reference in docs/security/TRACEABILITY.md exists (T-130, T-142), and every
# "SR-NN item N" pointer in the tree has its numbered item (T-283, RA-38).
traceability:
	$(RUN) python scripts/check_traceability.py
	$(RUN) python scripts/check_sr_items.py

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
# Set PYTEST_WORKERS (e.g. 4) when other test runs share the machine.
PYTEST_WORKERS ?= logical
# Tests run in parallel (pytest-xdist, T-078); pytest-cov combines the worker data
# into .coverage, so the gate reads the same data as a serial run.
test:
	$(RUN) pytest -n $(PYTEST_WORKERS)
	$(RUN) python scripts/coverage_gate.py

bandit:
	$(RUN) bandit -c pyproject.toml -r src

# Audit exactly what uv.lock pins (runtime + dev), hash-checked, without pip resolving.
audit:
	$(UV) export --frozen --all-groups --no-emit-project --format requirements-txt --quiet \
		| $(RUN) pip-audit --strict --disable-pip --require-hashes -r /dev/stdin

# Offline workflow lint: SHA pins, permissions, persist-credentials, triggers (SR-40, D-03 F-06).
wflint:
	$(RUN) python scripts/lint_workflows.py

# Build sdist + wheel into dist/ (T-136).
build:
	SOURCE_DATE_EPOCH=$${SOURCE_DATE_EPOCH:-$$(git log -1 --format=%ct)} \
		$(UV) build --no-sources --clear --out-dir dist

# Build twice in clean directories and compare hashes (T-136, SR-40). KEEP_DIST=1 keeps dist/.
repro:
	scripts/check_reproducible.sh

# CycloneDX SBOM of the locked runtime dependencies (T-133, SR-38). Needs no network.
sbom:
	mkdir -p sbom
	$(UV) export --frozen --no-dev --no-emit-project --format cyclonedx1.5 \
		--preview-features sbom-export --quiet --output-file sbom/sbom.cdx.json

# Prove the audit gate fails on a known-vulnerable pin (SR-39). Needs network.
audit-canary:
	scripts/audit_canary.sh

# Opt-in long-run property fuzzing (T-132). Not part of `check`. FUZZ_EXAMPLES sets
# examples per test (default 20000). Failing inputs are saved in .hypothesis/; pin each
# one as an @example in tests/fuzz/test_fuzz.py.
fuzz:
	$(RUN) pytest tests/fuzz --hypothesis-profile=fuzz --no-cov -p no:randomly -n logical -o faulthandler_timeout=0
