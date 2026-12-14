# Getting help

## Start here

1. Run `proxmox-mcp doctor --online --config PATH`. It runs the server's own
   start-up checks and says what is wrong. The README table
   [If something fails](README.md#if-something-fails) explains each line.
2. Read [Troubleshooting](README.md#troubleshooting),
   [docs/PROXMOX_SETUP.md](docs/PROXMOX_SETUP.md) and
   [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Where to ask

- **A problem with setup:** open an issue with the "Setup help" form and paste the
  redacted `doctor` output.
- **A bug:** open an issue with the "Bug report" form.
- **An idea:** open an issue with the "Feature request" form. Features start as
  an issue, so the design can be agreed before anyone writes code.
- **A security vulnerability:** do not open an issue. Use
  [private reporting](https://github.com/0x9-ca/proxmox-mcp/security/advisories/new)
  and read [SECURITY.md](SECURITY.md).

GitHub Discussions are not used.

## Never paste

Remove these before you post, in any issue, comment or log: the token secret,
the token id (`user@realm!name`), IP addresses, host names, node names, guest
names and anything else that identifies your network. Write `REDACTED`. If a
secret may have leaked, revoke the token in Proxmox first.

## What to expect

This is a volunteer project. Replies are best effort, with no response time
promised. Only the latest release is supported; fixes are not backported. See
[docs/VERSIONING.md](docs/VERSIONING.md) for what a release number means.
The server is tested on single Proxmox VE 8.4 and 9.x nodes
([docs/TEST_REPORT.md](docs/TEST_REPORT.md)); clusters are untested.
It is provided as is, without warranty (see [LICENSE](LICENSE)).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
