# Security policy

## Reporting a vulnerability

Report privately through GitHub: on
[0x9-ca/proxmox-mcp](https://github.com/0x9-ca/proxmox-mcp), open the
**Security** tab and choose **Report a vulnerability**
([direct link](https://github.com/0x9-ca/proxmox-mcp/security/advisories/new)).
Do not open a public issue or pull request for a suspected vulnerability, and do
not post details in a discussion, a comment or a chat.

Include the version (`proxmox-mcp --version`) or commit, the tier and a
configuration with secrets, token ids, addresses and host names removed, the
steps to reproduce, and the impact. **Never send a token secret.** If one may
have leaked, revoke the token in Proxmox first.

GitHub private vulnerability reporting is the only way to report a
vulnerability for now. Please do not send details by any other route.

### Supported versions

Only the latest release is supported and receives security fixes. There are no
backports to older releases; upgrade to the latest release. See
[docs/VERSIONING.md](docs/VERSIONING.md).

### What to expect

This is a volunteer project, so these are targets, not guarantees:

- **Acknowledgement:** within 7 days.
- **First assessment** (whether we can reproduce it, and how serious we think it
  is): within 14 days of the acknowledgement.
- **Fix:** depends on the severity and the work. We aim to ship a fix for a
  confirmed high-severity issue within 90 days of the report, and we will tell
  you if it will take longer.
- **Disclosure:** coordinated with you. We publish an advisory when a fixed
  release is available, or after 90 days if you ask us to, whichever is first.
  If you want a different date, say so in the report.

When we confirm a vulnerability we publish it as a GitHub security advisory,
request a CVE through GitHub where it applies, fix it in a new release, and
describe it under "Security-relevant" in the [changelog](CHANGELOG.md) and the
release notes. The maintainers' steps are in
[docs/security/DISCLOSURE.md](docs/security/DISCLOSURE.md). Reporters are credited by the name or handle they choose, unless
they ask not to be. There is no bounty.

Hardening changes with no known attack path are listed in [docs/security/SECURITY_NOTES.md](docs/security/SECURITY_NOTES.md).

### Scope

In scope: this repository's code and its published releases, including the
security model below (tiers, allowlists, the privilege check, output handling,
audit log, secret handling) and the build and release workflow.

Out of scope: vulnerabilities in Proxmox VE itself (report them to Proxmox), in
an MCP client or a model, or in a dependency (report those upstream; tell us if
this project is affected); a token you gave more privileges than the
documentation asks for; and the residual risks listed below, which are known and
documented. A way around a documented protection is in scope even if the
residual-risk list is close to it.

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
- Guest provisioning (apart from the optional full clone of one guest, `clone_tools`),
  migration, backup and restore (apart from the optional start of one backup, `backup_tools`),
  and node, storage,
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
- **Backup roles (optional `backup_tools`).** Off by default. With it on, the token
  holds `Datastore.AllocateSpace` on the listed storages and `VM.Backup` on guests.
  In Proxmox that pair also deletes backups, reads their content, starts backups
  (of a list of guests, of all guests or of a pool in one request, and, by leaving out
  the retention switch, with pruning of older backups), restores over the guest and
  fills the storage. The server offers none of these but one: `pve_create_backup`
  (tier `lifecycle`) starts a backup of one guest with `remove=0`, `mode=snapshot` and
  `compress=zstd` fixed, so it never prunes or deletes; it refuses a second backup
  while one runs and a guest over `backup_max_per_guest`. For the other privileges the
  boundary is the server's only. The read
  tool `pve_list_backups` is also registered and lists backups (metadata only). Use a
  storage that holds backups only and a token of its own
  ([docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md) section 13); leave the switch off
  if this is not acceptable.
- **Clone roles (optional `clone_tools`).** Off by default, tier `destructive` only. With it on,
  the token holds `VM.Clone` on guest paths and `Datastore.AllocateSpace` on the listed
  storages, and may hold `SDN.Use` on bridge paths. In Proxmox that lets a token copy any guest
  it holds `VM.Clone` on into any pool it can allocate in, until the storage is full. The server offers one
  full copy of one guest onto one listed storage under a new VMID that passes the allowlists, after
  a question to a human; it cannot stop a clone and never removes a copy. `SDN.Use` (an optional
  separate role, `MCPCloneNetwork`) lets a guest of the token attach to that bridge; the copy appears
  on the same bridge as its source with the same addresses and a new MAC, and a container copy keeps
  the source's host name. A protected source gives a protected copy. A container cloned onto a
  storage that another writer fills during the copy can be reported by Proxmox as successful with an
  unusable root file system, below the 1 percent threshold the server checks: verify a container
  clone before use. Use a small `allowed_vmids` list and a storage of its own
  ([docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md) section 14); leave the switch off if this is not
  acceptable.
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
