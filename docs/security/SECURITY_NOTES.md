# Security notes

Hardening changes that are worth knowing about but have no known attack path. A confirmed vulnerability is published as a GitHub security advisory instead (see SECURITY.md).

## Token secret masking in tool output and error text (1.0.0, fixed in 1.1.0)

- Affected: 1.0.0. Fixed: 1.1.0.
- Severity: Low. Found by the project's own security audit. No exploitation is known.
- What: the server masks its API token secret in the text it writes. In 1.0.0 the masking was complete for the logs but not for tool output and some error text. If a response from Proxmox VE had contained the token secret, 1.0.0 could have passed part of it on to the MCP client, and so to the model.
- Precondition: Proxmox VE, or a proxy in front of it, must return the token secret in a response field or in an error text. We know of no Proxmox VE response that does. Without that there is nothing to show.
- What to do: upgrade to 1.1.0 or later. No setting in 1.0.0 changes this, and only the latest release is supported. If you think a token secret was shown to a client, rotate the token (docs/PROXMOX_SETUP.md, section 11).
- Masking is a second line of defence. It matches the secret as configured, not every possible re-encoding of it.
- Technical detail is not published yet.
