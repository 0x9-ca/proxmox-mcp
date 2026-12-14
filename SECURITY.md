# Security policy

## Reporting a vulnerability

Report privately through GitHub: on
[0x9-ca/proxmox-mcp](https://github.com/0x9-ca/proxmox-mcp), open the
**Security** tab and choose **Report a vulnerability**
([direct link](https://github.com/0x9-ca/proxmox-mcp/security/advisories/new)).
Do not open a public issue or pull request for a suspected vulnerability.

Include the commit, your configuration (without secrets), steps to reproduce
and the impact. Never send a token secret; if one may have leaked, revoke it in
Proxmox first.

## Supported versions

Version 1.0.0 is the current release. Only the latest release is supported;
there are no backports.

## Published name

The PyPI distribution is **`proxmox-mcp-0x9`**. The project named `proxmox-mcp`
on PyPI belongs to someone else and is not this project: do not install it. Check
the project page and the PEP 740 attestations, which tie each release to the
repository 0x9-ca/proxmox-mcp. See
[docs/DEPENDENCIES.md](docs/DEPENDENCIES.md#published-name-and-lookalike-risk).

## Security model

The server assumes that the AI model can be wrong or manipulated, for example
by text stored in Proxmox. Its aim is to limit what a call can do. The limit
that does not depend on this code is the Proxmox ACL on your API token.

- **Transport:** stdio only. No network listener.
- **Credentials:** Proxmox API tokens only. A secret file must be a regular
  file, owned by the server user, mode `0600` or `0400`. The environment
  variable alternative is weaker (see below).
- **Connection:** HTTPS to the one configured host, TLS verification on, no
  redirects, proxy and CA environment variables ignored. Verification can be
  disabled only in the config file, with a startup warning; above `read` it
  needs a second acknowledgement flag.
- **Tiers:** `read` (default), `lifecycle`, `destructive`. Tools above the
  configured tier are not registered, and the tier is checked again per call.
- **Allowlists:** `allowed_nodes`, `allowed_vmids` and `allowed_pools` apply to reads and
  changes. Without them, everything the token can see is in scope.
- **Fixed API surface:** no generic API call, guest-agent exec, shell or
  console. Inputs are validated and endpoints come from a static registry.
- **Mutation limits:** one guest per call, rate and session limits (default
  10 per minute, 100 per session), one call in flight per guest.
- **Untrusted output:** Proxmox data is filtered to listed fields, sanitized
  and size-capped. Free text (descriptions, notes, task logs) is off unless
  `include_untrusted_text` is set.
- **Audit:** every call to a mutating tool that reaches policy is recorded as
  JSON, without secrets. If the record before a change cannot be written, the
  change is not made. See [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md).
- **Privilege check:** at startup the server reads the token's permissions. It
  always refuses `root@pam` tokens, and refuses dangerous or above-tier
  privileges unless `allow_overprivileged_token` is set.

### Destructive actions

Rollback, snapshot delete, guest delete and config update exist only at the
`destructive` tier. The server asks the human through MCP elicitation; a client
without it is refused unless `confirm_destructive = "client"`, which leaves
approval to the client. The `confirm` argument only guards against a wrong
target. For a config update the question names the changed keys but not a new
name, description or tags. Guest `protection` does not stop snapshot deletion or
config changes. Lifecycle tools, including hard stop, have no server-side
confirmation.
See [docs/TOOLS.md](docs/TOOLS.md#destructive-tools).

Use a dedicated, privilege-separated, expiring token for each tier, with the
roles in [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md).

## Non-goals

- Network transports, or authentication of the MCP client.
- Password or ticket login.
- Guest provisioning, migration, backup and restore, and node, storage,
  network, firewall or access management.
- Defence against a compromised MCP client, root, or malware running as your
  user, or against vulnerabilities in Proxmox itself.

## Residual risks

- **Tested on single nodes only** (Proxmox VE 8.4, 9.2 and 9.3). Clusters and
  HA-managed guests are untested ([docs/TEST_REPORT.md](docs/TEST_REPORT.md)). Try
  it on non-critical guests first.
- **Elicitation does not protect against the client.** It guards against the
  model, not the MCP client or its host: a client may approve automatically or
  let a model answer, and the server cannot tell. A client that abandons a call
  without cancelling it can still have a later approval executed (within 120 s).
- **Checks are not atomic.** The stopped and protection checks can be overtaken
  by another actor before the change is sent.
- **Prompt injection is not solved.** Guest names and other short values still
  reach the model with free text off. A manipulated model can use any enabled
  tool on any allowed target.
- **Snapshot privilege.** Proxmox `VM.Snapshot` also permits rollback and
  snapshot deletion. For a `lifecycle` token only this server prevents them; a
  stolen token is not so limited.
- **Environment-variable secret.** MCP client configs often store it in plain
  text, and `/proc/<pid>/environ` keeps it after the server removes it from its
  environment. Prefer the secret file.
- **Local access and dependencies.** Code running as your user, or a
  compromised dependency, can obtain the token.
- **Limits are per process.** Rate limits and guest locks reset on restart and
  are not shared between servers.
- **Audit log.** It is not signed or `fsync`ed. Without `audit_log_path`,
  keeping it is up to the MCP client.
- **Other MCP servers** in the same client can influence how the model uses
  these tools.
- **Operator commands.** `doctor`, `init`, `token import` and `print-client-config`
  run from the command line only; no MCP tool starts them. `init` and
  `token import --from bundle` can write a configuration above `read`, so do not
  give a coding agent standing permission to run `proxmox-mcp init` or
  `proxmox-mcp token import`
  ([docs/DEPLOYMENT_HARDENING.md](docs/DEPLOYMENT_HARDENING.md)).

Details: [threat model](docs/security/THREAT_MODEL.md) and
[security requirements](docs/security/SECURITY_REQUIREMENTS.md).
