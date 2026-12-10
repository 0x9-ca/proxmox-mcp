# Secure Coding Checklist — proxmox-mcp

Every PR must satisfy this list. Security review uses it item by item. The
`SR-xx` references point to [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md).
If an item cannot be met, say so in the PR description; don't work around it quietly.

## 1. Inputs (anything from the MCP client)
- [ ] Every tool argument goes through a pydantic v2 model with `extra="forbid"` and strict types. No `Any`, no `dict` parameters (SR-09).
- [ ] Identifiers use the shared validators in `validation.py` only: node, vmid, storage, snapshot, UPID, pool. Don't write a new regex inline (SR-07).
- [ ] Regexes use `re.fullmatch` with `re.ASCII`. No `re.match`/`search` for validation.
- [ ] Mutating tools take a single target. No lists, wildcards or "all" (SR-18).
- [ ] Dangerous Proxmox flags (`skiplock`, `force`, `purge`, `destroy-unreferenced-disks`) are hard-coded and never come from arguments (SR-09).

## 2. Building Proxmox requests
- [ ] Requests go only through the client's single request method with a path template from the endpoint registry (SR-05).
- [ ] Don't build any URL path with f-strings, `%`, `.format()`, `+` or `join`.
- [ ] Values from Proxmox responses (a node from `/cluster/resources`, a UPID) are re-validated before they go into a path (SR-06).
- [ ] Request bodies and queries are built from an explicit dict of known keys. Never `model.model_dump()` straight into the request (SR-09).
- [ ] Check the node/VMID allowlist and the tier before the first request that touches the target (SR-11, SR-12).
- [ ] No new endpoint under `/access`, `execute`, `*proxy`, `vncwebsocket`, `agent/exec`, `agent/file-*` or firewall/apt mutation (SR-19).
- [ ] Don't create a new `httpx2` client, and don't change `verify`, `trust_env`, `follow_redirects` or the timeouts outside `client.py` (SR-26).

## 3. Handling Proxmox responses (untrusted)
- [ ] Each tool has an explicit output model listing the fields it returns. Never pass Proxmox's `data` through (SR-25).
- [ ] Every Proxmox string goes through `sanitize_text()` in `output.py` with the correct field cap (SR-23).
- [ ] Free text (descriptions, notes, comments, task logs, guest-agent data) appears only when `include_untrusted_text` is on, and only under `untrusted_text` (SR-24).
- [ ] Don't put Proxmox strings into server-written messages, error messages, elicitation prompts or tool descriptions (SR-16, SR-25, SR-32).
- [ ] Lists are capped and report `truncated` and `total` (SR-29).
- [ ] No loop is driven by response data without a hard limit. Task waits have a time limit and a polling interval (SR-30).
- [ ] Use `.get()` or model validation for missing or unexpected types. A malformed upstream response gives a clean `upstream_error`, not a crash with a traceback.

## 4. Secrets
- [ ] The token secret is only ever a `SecretStr`. `get_secret_value()` is not called outside the header builder (SR-20).
- [ ] Never log, return or `repr` config objects, headers, `httpx2.Request` objects with headers, or exception chains that contain them.
- [ ] New config fields that could hold secrets use `SecretStr`.
- [ ] No `subprocess`, `os.system`, `eval`, `exec`, `pickle`, `yaml.load` (unsafe), `shell=True` or dynamic imports from config (SR-03).

## 5. Errors
- [ ] Tool handlers catch exceptions at one boundary and map them to the standard error categories with a correlation ID (SR-22).
- [ ] Client-facing errors contain no tracebacks, exception reprs, raw upstream bodies or file contents.
- [ ] Fail closed. If validation, the allowlist check, the tier check, TLS or confirmation fails, send no request. Never retry with weaker settings.

## 6. Tools and MCP surface
- [ ] Tools are registered on the `mcp` 2.x `MCPServer` (`mcp.server.mcpserver`; there is no `FastMCP` in 2.x). Never start an HTTP transport (`streamable_http`, `sse`, `uvicorn`); stdio only.
- [ ] A new tool declares exactly one tier, correct annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint=False`) and the `pve_` prefix (SR-10, SR-15, SR-32).
- [ ] The description is a static literal: it says what the tool does and its parameters. It gives no orders to the model, uses only printable ASCII and contains no runtime data (SR-32).
- [ ] `destructive` tools go through the confirmation helper before the request (SR-16), and mutating tools go through the rate limiter (SR-17) and the audit logger (SR-31).
- [ ] Update the golden `tools/list` snapshot and the tier membership test (SR-10, SR-32).
- [ ] No runtime tool registration, no `list_changed`, no sampling, and no resources or prompts without a security review (SR-33).
- [ ] Update the required Proxmox privileges in SR-35 and the user docs if the new tool needs one.

## 7. Logging and output streams
- [ ] Don't use `print`. Nothing writes to stdout except the MCP transport (SR-34).
- [ ] Use the project logger, which has the redaction filter. Log structured fields, not values pasted into message strings.
- [ ] Don't change the log level of `httpx2` or `httpcore2` (SR-21).
- [ ] Audit records include the required fields and no Proxmox free text (SR-31).

## 8. Files and config
- [ ] Any file the server reads that holds secrets has its permissions checked (SR-02). Files it creates use mode `0o600`, set when the file is opened, not changed afterwards.
- [ ] Config models are frozen. Nothing changes tier, allowlists or TLS settings at runtime (SR-14).
- [ ] New security-relevant settings default to the safe value. Insecure values need an explicit flag and a startup warning (SR-01, SR-27).

## 9. Dependencies
- [ ] No new runtime dependency without an entry in `docs/DEPENDENCIES.md` covering purpose, maintainer health, licence and the alternatives considered, plus Security approval (SR-38).
- [ ] `uv.lock` is updated in the same PR, and `pip-audit` is clean (SR-39).

## 10. Tests required with every PR
- [ ] Positive and negative tests for each new validator or argument, using the hostile input corpus from SR-07.
- [ ] Tests for the tier, allowlist and confirmation paths of every new mutating tool, asserting that **no HTTP request** is made when one of them refuses.
- [ ] A canary secret test covering any new logging or error path (SR-21, SR-22).
- [ ] Output-shape snapshot tests for new tools, including the hostile string fixture (SR-23, SR-25).
- [ ] `ruff`, `mypy --strict`, `bandit` and `pytest` all pass, and coverage on core modules is at least 90% (SR-39).
