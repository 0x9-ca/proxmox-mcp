# Contributing to proxmox-mcp

proxmox-mcp is a security-first MCP server for the Proxmox VE API. Read
[docs/security/SECURITY_REQUIREMENTS.md](docs/security/SECURITY_REQUIREMENTS.md)
and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before you change code.

The PyPI distribution is `proxmox-mcp-0x9` (the bare `proxmox-mcp` on PyPI is
someone else's). The command stays `proxmox-mcp` and the import package
`proxmox_mcp`. See [docs/RELEASING.md](docs/RELEASING.md).

## What contributions are welcome

Issues and pull requests are welcome. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

- **Features start as an issue.** Open a "Feature request" and agree the design
  before you write code. A request that adds a generic API call, a shell, or a
  privilege the token does not need today is unlikely to be accepted.
- **Bug fixes and documentation changes** may go straight to a pull request.
  Link the issue if there is one.
- **One maintainer reviews every merge**, and changes to `src/`,
  `tests/security/`, `docs/security/` and `.github/` are listed in
  [CODEOWNERS](.github/CODEOWNERS). CODEOWNERS is advisory: the `main` ruleset
  does not require code-owner review, and with one maintainer there is no second
  reviewer. The pull request template lists
  what to check first.
- **Replies are best effort.** No response time is promised.
- Use issues, not GitHub Discussions. Questions about setup are in
  [SUPPORT.md](SUPPORT.md). A suspected vulnerability goes through
  [private reporting](SECURITY.md), never an issue or pull request.
- Never put a secret, token id, address or host name in an issue, pull request,
  test or fixture.

## Dev setup

Python 3.12 is pinned in `.python-version`. Install [uv](https://docs.astral.sh/uv/)
(CI uses 0.11.28), then:

```bash
uv sync --locked      # or: make sync
make check            # the full gate set, same as CI
```

Use `uv sync --locked`. Do not use `--frozen` (it skips the lock check) or a plain
`pip install`. See [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

`make format` runs `ruff format` and `ruff check --fix` for you.

## What `make check` runs

`make check` runs these targets. Any failure fails the build. Steps 1 to 4 and
`traceability` and `wflint` run first, one at a time; `typecheck`, `test`, `bandit`
and `audit` then run side by side, and each prints its output when it ends.

| Step | Target | What it checks |
|---|---|---|
| 1 | `lockcheck` | `uv lock --check`: `uv.lock` matches `pyproject.toml` (SR-38). |
| 2 | `depsdoc` | `scripts/check_deps_documented.py`: every dependency and dependency group in `pyproject.toml` has a backticked entry in `docs/DEPENDENCIES.md` (SR-38). |
| 3 | `grep-gates` | `scripts/grep_gates.sh`: static rules, listed below. Matches in comments and docstrings also fail. |
| 4 | `lint`, `format-check` | `ruff check` and `ruff format --check`. Markdown is excluded. |
| 5 | `typecheck` | `mypy` in strict mode over `src`, `tests` and `scripts`, with the pydantic plugin. |
| 6 | `test` | `pytest -n logical` (parallel via pytest-xdist, with `--cov`, `--strict-markers` and warnings as errors), then `scripts/coverage_gate.py`. |
| 7 | `bandit` | `bandit -c pyproject.toml -r src`. |
| 8 | `audit` | `pip-audit --strict` over the hash-checked export of `uv.lock`. |

The grep gates enforce these rules (the rule IDs are in the script header):

- **SR-05:** no URL paths built with f-strings, `%`, `.format`, `+` or `join` outside
  `validation.py` and `endpoints.py`. `SafePath(` and `_TOKEN` appear only in `validation.py`.
- **SR-20 / G-1:** `get_secret_value` appears exactly once in `src/`, in `auth.py`.
- **SR-03 / G-2:** no subprocesses, `os.system`, `os.exec*`, `os.spawn*`, `os.popen`,
  `pty`, `fork`, asyncio subprocesses, `multiprocessing` or `ctypes`.
- **SR-26 / G-5:** no `verify=False`, `trust_env=True`, `follow_redirects=True`, `CERT_NONE`
  or `CERT_OPTIONAL`. TLS context setup appears only in `tls.py`.
- **SR-34 / G-6:** no `print(`, no writes to `sys.stdout`, no stdout handlers, no `open(1)`.
- **D-03:** no `httpx`, `httpcore` or `respx` imports. `httpx2` is imported only in `client.py`.
- **SEC-CODING 4:** no `eval`, `exec`, `compile`, `pickle`, `marshal`, `shelve`, `yaml.load`,
  `shell=True` or dynamic imports.
- **G-3, G-4, OB-1:** no `urljoin` or `PurePosixPath`, no `object.__new__`, no
  `model_rebuild()` or `model_fields[...]`.

Run `make grep-gates` after any change to `src/`. Rephrase prose that trips a pattern. Do not
weaken the pattern.

## Rules

1. **No new dependency without an entry in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).**
   The `depsdoc` step fails otherwise. Adding one also needs Security review (SR-38).
2. **No generic API passthrough.** Every Proxmox call is an `EndpointId` in
   `src/proxmox_mcp/endpoints.py`. The client accepts only a `PreparedRequest` built from
   that registry, never a path, template or `Endpoint` (SR-19, SR-05). Do not add a tool
   that takes a path, method or raw parameter map.
3. **Endpoint registry changes need Security sign-off.** `tests/security/registry.golden.json`
   is a golden file of the whole registry, owned by Security. To change it, regenerate with
   `PROXMOX_MCP_UPDATE_GOLDEN=1 uv run pytest tests/security/test_registry_golden.py`. That
   run fails on purpose. Put the JSON diff in the pull request and get Security sign-off
   before merging. Do not regenerate it only to make CI pass.
4. **The secret is unwrapped only in `src/proxmox_mcp/auth.py`.** The unwrap is a single call
   (`authorization_header_value`), and it registers the literal with the redaction filter
   (team decision D-05). Do not call `get_secret_value()` anywhere else. Do not log, format or
   return the secret, or any value that contains it.
5. **Nothing writes to stdout.** stdout carries MCP frames (SR-34). Log to stderr through
   `logging`. Do not use `print()`. Ruff rule `T20` and the grep gates also reject it.
6. **Tests are required for every change.** Put unit tests in `tests/unit/`, tool tests in
   `tests/tools/test_<module>_dev.py`, and security tests in `tests/security/` or
   `tests/harness/`. A refusal test must assert that no request reached the fake PVE.
7. **Security review gates each milestone.** A dev task is `done` only after its QA task
   passes and its security gate is `done`. Security reviews are recorded in
   `docs/security/reviews/<task-id>.md`. A failed review reopens the reviewed tasks.

## Task workflow

Tasks, IDs and statuses are kept in the maintainers' internal task list, which is not
part of this repository. Status values are `todo`, `in-progress`, `review` and `done`.
During parallel dispatch only the project manager edits the task list. Report status to
the manager and do not edit it yourself.

## Adding a tool

Follow the **"How to add a tool"** section of the `proxmox_mcp.tools` module docstring,
in [src/proxmox_mcp/tools/__init__.py](src/proxmox_mcp/tools/__init__.py). It covers the
endpoint, the output model, the `@REGISTRY.tool` declaration, the list helper, error
handling and tests. Read the reference modules `tools/cluster.py` and
`tools/server_status.py` first. Tool modules are a fixed list (`TOOL_MODULES`). New
modules need Security review.

## Running tests fast

Coverage branch tracing makes the suite about 5x slower, and the full suite takes
well over an hour in one process. So:

- `make check` runs the test step in parallel (`pytest -n logical`, pytest-xdist).
  pytest-cov combines the worker data into `.coverage`, and `scripts/coverage_gate.py`
  reads that, so the per-module gates are unchanged.
- For a targeted run while you work, skip coverage: `uv run pytest --no-cov tests/tools/test_cluster.py`.
  Plain `pytest <file>` stays serial. Add `-n logical` to a larger selection.
- Tests must not share state across workers. Use `tmp_path`, never a fixed path, and
  do not rely on test order or on another test's side effects.

## Test safety nets

Two autouse fixtures in `tests/conftest.py` run in every test. You do not need to
add them.

- **Egress net (SR-04).** Every request that any `FakePVE` records must match the configured
  scheme, host and port. The check runs at teardown and fails the test on any other origin.
  To opt out, mark the test `@pytest.mark.allow_other_origin`. Only use it for a test that
  sends a request to another origin on purpose, such as `tests/harness/test_fake_pve.py`.
- **Canary net (SR-20, SR-21).** Each test registers a `SecretCanary`. The captured stdout,
  stderr and log output of each phase is scanned for the canary and for the
  `PVEAPIToken=` marker. A hit fails the test. To opt out, mark the test
  `@pytest.mark.allow_secret_output`. Use it only when the test writes the secret on purpose,
  and say why in the test. Use the `secret_canary` and `leak_check` fixtures to write
  leak assertions.

A third autouse fixture blocks outbound IP connections, so no test can reach a real host by
accident. Only the opt-in live suite (`@pytest.mark.allow_network`, T-063) may opt out.

Run tests against `FakePVE` (`tests/fakes/pve.py`, an `httpx2.MockTransport` double)
and the `pve_client` fixture. Do not open sockets in unit tests.

## Hostile corpus

`tests/fixtures/hostile/` holds reusable hostile input for negative and security tests:
prompt-injection strings, Unicode control and bidi characters, traversal and malformed
identifiers, malformed JSON, and wrong-typed PVE responses. Load it through the Python
module, never by opening the JSON files directly:

```python
from tests.fixtures import hostile as h

for s in h.prompt_injections("description"): ...
for bad in h.invalid_identifiers("node"): ...
```

Helpers include `control_strings`, `benign_strings`, `valid_identifiers`,
`overlong_identifiers`, `malformed_json_bodies`, `wrong_type_responses` and the generated
DoS payloads (`huge_string`, `deeply_nested_json`, `big_int_json`, `many_guests`).
Large payloads are generated at runtime and never committed. The JSON is ASCII only, with
`\uXXXX` escapes, so the repository holds no raw Trojan-Source bytes. Put new reusable hostile
input there. `tests/harness/test_hostile_corpus.py` checks it against the SR text. The
[fixture README](tests/fixtures/hostile/README.md) has the full table.
