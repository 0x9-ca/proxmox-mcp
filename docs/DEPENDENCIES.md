# Dependencies

Every direct dependency must be justified here (see SR-38). The CI check `scripts/check_deps_documented.py` (T-009c) fails if
any name in `[project.dependencies]` or the `dev` dependency group is missing
from this file, so each one has its own entry below, in backticks.

Versions in this file are the ones pinned in `uv.lock` as of 2026-12-10
(`uv tree --frozen`). The lock file is the source of truth; this file records
*why* each package is there.

## Policy

- **Lock file.** `uv.lock` is committed and pins every package, runtime and
  dev, with hashes. Install and CI use `uv sync --locked`, which fails if
  `uv.lock` is out of date with `pyproject.toml`. Do not use `--frozen` (it
  skips that check) or plain `pip install`. `make check` runs
  `uv lock --check` first.
- **Upper bounds.** Each runtime range in `pyproject.toml` has an upper bound
  on the major version (`mcp>=2.3.0,<3`, `pydantic>=2.14.4,<3`,
  `httpx2>=2.18.1,<3`). For a 0.x package the bound is the next minor
  (e.g. `>=0.29.0,<0.30`), because 0.x minors may break the API. The lock pins the exact version; the bound stops
  `uv lock --upgrade` from silently crossing a major.
- **Adding a dependency.** Add an entry here with the reason and the
  alternative you rejected, and get Security approval, in the same change
  that edits `pyproject.toml`. Prefer the standard library. A package that
  has to build from source at install time (no wheel for our platforms)
  needs an explicit justification.
- **Removing a dependency.** Remove its entry in the same change, or the
  entry goes stale; mark it "being removed" in the meantime.

## Runtime (direct)

- `mcp` (2.3.0; `>=2.3.0,<3`): the official Model Context Protocol Python
  SDK. It implements the stdio transport and the protocol, including
  elicitation (SR-16), so we don't hand-roll JSON-RPC framing. Note: 2.x
  calls the server class `MCPServer`, not `FastMCP`.
- `pydantic` (2.14.4; `>=2.14.4,<3`): v2 models for strict input validation,
  the frozen config model and `SecretStr` redaction of the token secret.
  `mcp` requires it anyway. `pydantic-settings` is deliberately not a
  dependency; config is loaded with plain pydantic.
- `httpx2` (2.18.1; `>=2.18.1,<3`): the async HTTP client for the Proxmox
  API, used only by `client.py`. See D-03 below. It is already required by
  `mcp`, so making it direct added no new packages.

### D-03: one HTTP stack (`httpx2`)

`mcp` 2.x depends on `httpx2`/`httpcore2`, a separate package line from
`httpx`/`httpcore`. Keeping `httpx` 0.29 as well would mean two HTTP client
stacks in the process, both to patch and audit. Decision D-03 (from finding
F-04 in `docs/security/reviews/T-006.md`): the Proxmox client is built on
`httpx2`, which has the same API including `MockTransport`. T-017 removed
the direct `httpx` and `respx` dependencies, which also dropped `httpx` and
`httpcore` from the lock. `certifi` stays in the lock only as a dev-only
transitive dependency (`requests`, via `pip-audit`); the server does not use
it (`tls.py` loads the OS CA store from OpenSSL's compiled-in paths). A grep
gate (`scripts/grep_gates.sh`, D-03) fails on any `httpx`, `httpcore` or
`respx` import.

`httpx2`'s default TLS context uses the OS trust store (via `truststore`)
and honours `SSL_CERT_FILE`/`SSL_CERT_DIR`. We never rely on that default.
The client always gets an explicit `ssl.SSLContext` built by `tls.py` and
`trust_env=False` (SR-26), so proxy and CA environment variables have no
effect.

### Transitive runtime dependencies pulled in by `mcp`

`mcp` 2.3.0 brings 33 packages into the runtime lock (some only on
particular platforms). It has no "core" extra to opt out of the web-server
side. The notable ones:

Checked against `mcp` 2.3.0: "Loaded" means present in `sys.modules` after
`import mcp.server.mcpserver`.

| Package (locked) | What `mcp` uses it for | Loaded | Used by us over stdio |
|---|---|---|---|
| `uvicorn` 0.56.0 (+ `click` 8.5.1, `h11` 0.16.0) | ASGI server for the HTTP transports | Yes | No |
| `starlette` 1.10.0, `sse-starlette` 3.7.1 | Streamable HTTP and SSE transports, auth routes | Yes | No |
| `python-multipart` 0.0.34 | form parsing for the OAuth endpoints | Yes | No |
| `pyjwt[crypto]` 2.15.1 (+ `cryptography` 51.0.1, `cffi` 2.1.1, `pycparser` 3.12) | client-side OAuth (JWT client credentials) | `cryptography` yes, `jwt` no | No |
| `opentelemetry-api` 1.46.1 | tracing hooks in the JSON-RPC dispatcher (API only, no exporter) | Yes | Called, but a no-op with no SDK configured |
| `jsonschema` 4.26.0 (+ `referencing` 0.37.0, `jsonschema-specifications` 2025.9.1, `rpds-py` 2026.9.1, `attrs` 26.1.0) | client-side validation of tool results; imported lazily | No | No |
| `httpx2` 2.18.1, `httpcore2` 2.18.1, `truststore` 0.10.5 | the SDK's HTTP client transports | `httpx2` yes | Yes, as our Proxmox client (D-03) |
| `anyio` 4.16.0 | async runtime for the SDK | Yes | Yes |
| `mcp-types` 2.3.0, `pydantic-core` 2.50.5, `typing-extensions`, `typing-inspection`, `annotated-types` | protocol types and pydantic internals | Yes | Yes |

Platform-only entries: `pywin32` (Windows), `httpx2-jsfetch` (Emscripten).
Neither is installed on Linux.

`rpds-py`, `cryptography`, `cffi` and `pydantic-core` contain compiled
code. The lock has wheels for all mainstream platforms, so no build runs at
install time.

**Why we accept the unused web-server parts.** This server is stdio only
(v1 non-goals) and never starts `uvicorn`, Starlette or an SSE
endpoint. But they are hard requirements of `mcp`, and importing
`mcp.server.mcpserver` loads most of them. We accept that because:

- the alternative, a hand-written or forked MCP implementation, is a larger
  and less-reviewed risk than mainstream, maintained packages;
- the risk in the web-server packages is in request handling, which only
  runs when a listener is started, and we never start one. T-028 asserts that the process
  opens no listening socket;
- `pip-audit` covers the whole locked set, unused parts included, so a
  vulnerability in any of them still fails CI (SR-39) and gets a lock bump.

We'll reconsider if `mcp` ships a client/server-core package without the web
stack.

## Development (`dev` group)

None of these ship in the wheel.

- `pytest` (9.2.0): test runner.
- `pytest-asyncio` (1.5.0): runs the async client and server code under test
  (`asyncio_mode = auto`).
- `pytest-cov` (7.1.0): coverage measurement and the per-module 90 % gate
  (SR-39, D-03 F-05).
- `pytest-xdist` (3.8.0): runs the test step in parallel worker processes
  (`make test` uses `-n logical`, T-078). pytest-dev project. Its only new
  transitive dependency is `execnet` (2.1.2), the pytest-dev worker transport.
  Dev only.
- `hypothesis` (6.170.36): property-based tests for the input validators,
  path builder and output sanitizer (T-022). Dev only, approved in D-02 Q4.
- `ruff` (0.17.6): linter (including the flake8-bandit `S`, `T20` and
  `ASYNC` rules) and formatter.
- `shellcheck-py` (0.11.0.1): puts the `shellcheck` binary in the venv, so
  `make check` lints the shell scripts on every machine and in CI (T-224: the
  check was skipped where `shellcheck` was not installed, and findings were
  merged). Rejected: relying on a system install (version differs by machine,
  and needs root), and a container or a download script (more to maintain).
  Supply chain: a third-party repackaging (`shellcheck-py`, not the ShellCheck
  authors) of the upstream release binaries; MIT wrapper, GPL-3.0 binary, run
  only as a tool. `uv.lock` pins the wheels and sdist by hash. The sdist is
  never built (`[tool.uv] no-build-package`), because building it downloads the
  binary from GitHub using build requirements (`setuptools`,
  `setuptools-download`) that are neither locked nor hashed. So only the wheels
  are used: Linux x86_64 (glibc), macOS x86_64 and arm64, Windows x86_64. The
  marker leaves the package out on Linux on other architectures: the test there
  uses a system `shellcheck`, and is skipped if there is none. On any other
  platform without a wheel (for example musl Linux x86_64 or Windows on ARM)
  `uv sync` fails instead of building.
  Security (T-224, 2026-12-14): **approved** (re-check of `9a2a245`; both
  required changes, the no-build setting and the marker, are in). Verified:
  the x86_64 wheel and the sdist match the `uv.lock` hashes; the wheel holds
  only the binary and metadata (no Python code, no `.pth`); the binary is
  byte-identical to the one in the upstream `v0.11.0` release archive; PyPI
  shows no provenance for these files, so this comparison is the only tie to
  upstream and is to be repeated on every version bump (the other platforms'
  wheels were not compared). Accepted: `uv sync` fails on musl x86_64 and
  Windows on ARM, since no marker can name the C library and the failure is in
  the development setup only, not for users of the package. On musl, install
  `shellcheck` from the system and use `uv sync --locked --no-install-package
  shellcheck-py`, then `UV_NO_SYNC=1 make check` (not tried on a musl system).
- `mypy` (2.4.1): static type checking in `--strict` mode, with the pydantic
  plugin.
- `bandit` (1.9.4): security static analysis of `src/`.
- `pip-audit` (2.10.1): checks every package pinned in `uv.lock`, runtime and
  dev, against known-vulnerability databases.

The dev group has lower bounds only, by decision (T-009, manager ruling
2026-12-10): SR-38's upper-bound requirement applies to runtime
dependencies. Dev tools never ship in the wheel, `uv.lock` pins their exact
versions with hashes, and any `uv lock --upgrade` that moves them shows up in
the reviewed lock diff.

## Licence review (T-133, 2026-12-11)

Read from the installed package metadata of the locked environment
(`uv sync --locked`). Re-run the check whenever `uv.lock` changes.

- **Runtime (shipped in the dependency tree).** All permissive: MIT
  (`mcp`, `mcp-types`, `pydantic`, `pydantic-core`, `anyio`, `h11`, `attrs`,
  `jsonschema`, `jsonschema-specifications`, `referencing`, `rpds-py`,
  `pyjwt`, `truststore`, `annotated-types`), BSD-3-Clause (`httpx2`, `httpcore2`, `click`, `uvicorn`,
  `starlette`, `sse-starlette`, `idna`, `pycparser`), Apache-2.0
  (`opentelemetry-api`, `python-multipart`), `cffi` (MIT-0),
  `cryptography` (Apache-2.0 OR BSD-3-Clause), `typing-extensions` (PSF-2.0).
  No GPL, LGPL, AGPL or SSPL package, and nothing source-available.
- **Development only, weak copyleft.** `hypothesis` (MPL-2.0), `certifi` and
  `pathspec` (MPL-2.0). MPL-2.0 is file-level copyleft and applies only if we
  modify and redistribute those files; we do neither, and none of them is in
  the sdist or wheel (`uv build` packages only `src/proxmox_mcp`). Accepted.
- **Development only, strong copyleft.** The ShellCheck binary in
  `shellcheck-py` is GPL-3.0. It is run as a separate program, is not linked
  to or shipped with our code, and is in neither the sdist nor the wheel.
- **Development only, other.** `defusedxml` (PSF), `boolean.py` (BSD-2-Clause),
  `license-expression`, `cyclonedx-python-lib`, `pip-audit`, `bandit`,
  `pytest-asyncio`, `coverage` and `requests` (Apache-2.0), the rest MIT or
  BSD. No restriction on our use.
- **This project's own licence is Apache-2.0.** `LICENSE` is in the repository
  and `pyproject.toml` sets `license = "Apache-2.0"`.

## Published name and lookalike risk

This project is published on PyPI as `proxmox-mcp-0x9`. The bare name
`proxmox-mcp` on PyPI belongs to someone else and is **not** this project, so it
is a lookalike (typosquat) risk: install `proxmox-mcp-0x9` only. The command
(`proxmox-mcp`) and the import package (`proxmox_mcp`) keep their names, which
is why the two can be confused. Before you trust a download, check the project
page `https://pypi.org/project/proxmox-mcp-0x9/` and the attestations (PEP 740,
build provenance) on the release files: they must name the repository
`0x9-ca/proxmox-mcp` and its `release.yml` workflow. `scripts/check_release_version.py`
and a test fail the build if `[project].name` is anything else.

## SBOM

`make sbom` writes a CycloneDX 1.5 SBOM of the locked runtime dependencies
(`uv export --format cyclonedx1.5`, no network needed) to `sbom/sbom.cdx.json`.
The release workflow uploads it as a separate artifact; it is not part of the
PyPI upload. `uv` marks this export format experimental, so the uv version is
pinned in CI and the Makefile passes `--preview-features sbom-export`.

## Audit canary

`make audit-canary` (`scripts/audit_canary.sh`) runs the same `pip-audit`
flags as `make audit` against `scripts/audit_canary_requirements.txt`, which
pins a known-vulnerable `urllib3`, and fails unless `pip-audit` rejects it
(SR-39 verify). It needs network access to the vulnerability service, so the
pytest wrapper skips when the service is unreachable. CI and the release
workflow run it. If `urllib3==1.26.4` ever stops being flagged, pick another
old pin; the script says so when the canary passes.

`scripts/audit_canary_requirements.txt` pins a known-vulnerable `urllib3` on
purpose. Dependabot and GitHub security alerts on that file are expected. The
owner dismisses them as "used in tests" or "not used" (a `dependabot.yml` cannot
exclude alerts for one file). Never install the file and never bump the pin to a
fixed version, because the canary would then prove nothing.
