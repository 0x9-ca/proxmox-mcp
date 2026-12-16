# Preparing Proxmox VE for proxmox-mcp

This guide sets up the Proxmox side with least privilege: a dedicated user,
one custom role per capability tier, and one privilege-separated, expiring
API token per tier, with ACLs on specific pools, nodes and storages rather
than on `/`. It also covers TLS trust and storing the token secret.

The role definitions follow SR-35 and the token rules follow SR-36 in
[`security/SECURITY_REQUIREMENTS.md`](security/SECURITY_REQUIREMENTS.md).
Commands were checked against the `pveum(1)` man page and the User
Management chapter of the Proxmox VE 9.3 documentation, and privilege checks
against the qemu-server and pve-container sources. Target platforms are
PVE 8.x and 9.x.

Run the `pveum` commands as `root` on any cluster node. The configuration is
cluster-wide, so you only do it once.

## Contents

1. [Overview](#1-overview)
2. [Choose the scope: pool, nodes, storages](#2-choose-the-scope-pool-nodes-storages)
3. [Create the user](#3-create-the-user)
4. [Create the roles](#4-create-the-roles)
5. [Create the tokens](#5-create-the-tokens)
6. [Set the ACLs](#6-set-the-acls)
7. [Verify effective permissions](#7-verify-effective-permissions)
8. [Accepted risk: `VM.Snapshot` allows rollback and delete](#8-accepted-risk-vmsnapshot-allows-rollback-and-delete)
9. [TLS: trust the cluster CA](#9-tls-trust-the-cluster-ca)
10. [Store the token secret](#10-store-the-token-secret)
11. [Rotation and revocation](#11-rotation-and-revocation)
12. [What never to grant](#12-what-never-to-grant)
13. [Optional: the backup roles (`backup_tools`)](#13-optional-the-backup-roles-backup_tools)
14. [Optional: the clone roles (`clone_tools`)](#14-optional-the-clone-roles-clone_tools)

## 1. Overview

| Object | Name used in this guide | Purpose |
|---|---|---|
| User | `mcp@pve` | Service account. No password, never used to log in. |
| Pool | `mcp` | The guests the server may see and act on. |
| Roles | `MCPGuestRead`, `MCPGuestLifecycle`, `MCPGuestDestructive` | Guest privileges, one role per server tier. Granted on the pool. |
| Roles | `MCPNodeAudit`, `MCPStorageAudit` | `Sys.Audit` and `Datastore.Audit`. Granted on nodes and storages, for every tier. |
| Tokens | `mcp@pve!read`, `mcp@pve!lifecycle`, `mcp@pve!destructive` | One per tier, `--privsep 1`, with an expiry. |

For each tier, the privileges a token ends up with are exactly the SR-35
set for that tier. They are split over two or three roles so that each
privilege is granted only on the path that needs it (see
[section 4](#4-create-the-roles) for why `Sys.Audit` must stay off guest
paths).

Create only the tokens you need. If you only ever run the server at the
`read` tier, create only the `read` token and skip the lifecycle and
destructive roles.

Each server deployment runs at one tier and uses the token for that tier.
Even if the server were compromised, or the token stolen, Proxmox would
still refuse anything above that token's role.

### Why privilege-separated tokens

A Proxmox API token is either:

- **privilege-separated** (`--privsep 1`, the default): the token has only
  the ACLs granted to the token itself. Its effective permissions are the
  **intersection** of the user's permissions and the token's.
- **full privilege** (`--privsep 0`): the token has exactly the user's
  permissions.

With privilege separation you can issue several tokens from one user, each
with a different role, and revoke or rotate one without touching the
others. A full-privilege token would carry the user's widest role, so a
`read` deployment would hold `destructive` rights. Never create a
`--privsep 0` token for `mcp@pve`.

Because of the intersection rule, ACLs go on **both** the user and the
token. The user's ACL is the ceiling (the highest tier you issue a token
for); each token's ACL picks its tier.

## 2. Choose the scope: pool, nodes, storages

Grant on the narrowest path that works (SR-35):

| Path | What it covers | Notes |
|---|---|---|
| `/pool/<pool>` | the guests (and storages) in the pool | Recommended for guests. ACLs on a pool are inherited by its members. |
| `/vms/<vmid>` | a single guest | Fine for a handful of guests; one ACL line per guest. |
| `/nodes/<node>` | node status, the node's task list | Needed for `Sys.Audit` (node status, other users' tasks). One line per node. |
| `/storage/<storeid>` | one storage | `Datastore.Audit` to list storage and content. One line per storage. |
| `/vms`, `/storage`, `/` | everything | Avoid. `Sys.Audit` on `/` exposes cluster and access configuration, and the server refuses to start with it (section 12). |

A pool is easiest to maintain: adding a guest to the pool brings it into
scope, and removing it takes it out. Only an account with `Pool.Allocate`
can change pool membership, and `mcp@pve` never gets that.

You can also restrict the server to pools with `allowed_pools` (see
[CONFIGURATION.md](CONFIGURATION.md)). It applies on top of the ACLs and refuses
guests that are in no listed pool. It needs one more privilege: `Pool.Audit` on
`/pool/<pool>` for **every** listed pool, for the user and for each token
(section 6). Without it Proxmox does not say which pool a guest is in, and the
server refuses to start.

```sh
pveum pool add mcp --comment "Guests managed by proxmox-mcp"
pveum pool modify mcp --vms 101,102,103
```

`pveum pool add` takes no `--vms`; members are added with `pool modify`.
To remove a guest later: `pveum pool modify mcp --vms 103 --delete 1`. A
guest can be in only one pool; `--allow-move 1` moves it from another pool.

The server also has its own node and VMID allowlists (configuration). Those
are a second layer; the Proxmox ACL is the backstop.

In the commands below, replace `mcp` (pool), `pve1` (node) and `local-lvm`
(storage) with your own. Repeat the node and storage lines for each node
and storage the server should see.

## 3. Create the user

```sh
pveum user add mcp@pve --comment "proxmox-mcp service account"
```

The user gets no password (no `--password`), so it cannot log in to the web
UI or request a ticket. Only its API tokens are used. Use the `pve` realm
(local to Proxmox), not `pam`: a `pam` user needs a matching Linux account
on the nodes, which this account doesn't need. Never use `root@pam`; the
server refuses root tokens at startup (SR-37).

## 4. Create the roles

Custom role names may not start with `PVE`.

```sh
# Node and storage visibility, used by every tier
pveum role add MCPNodeAudit    --privs "Sys.Audit"
pveum role add MCPStorageAudit --privs "Datastore.Audit"

# Guest roles, one per tier
pveum role add MCPGuestRead \
  --privs "VM.Audit"
pveum role add MCPGuestLifecycle \
  --privs "VM.Audit,VM.PowerMgmt,VM.Snapshot"
pveum role add MCPGuestDestructive \
  --privs "VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback,VM.Allocate,VM.Config.Options,VM.Config.CPU,VM.Config.Memory"

# Only if the server configuration sets allowed_pools
pveum role add MCPPoolAudit --privs "Pool.Audit"
```

Per tier, this adds up to exactly the SR-35 privileges:

| Tier | On `/pool/<pool>` | On `/nodes/<node>` | On `/storage/<id>` | Total |
|---|---|---|---|---|
| `read` | `MCPGuestRead` | `MCPNodeAudit` | `MCPStorageAudit` | `VM.Audit`, `Sys.Audit`, `Datastore.Audit` |
| `lifecycle` | `MCPGuestLifecycle` | `MCPNodeAudit` | `MCPStorageAudit` | read + `VM.PowerMgmt`, `VM.Snapshot` |
| `destructive` | `MCPGuestDestructive` | `MCPNodeAudit` | `MCPStorageAudit` | lifecycle + `VM.Snapshot.Rollback`, `VM.Allocate`, `VM.Config.Options`, `VM.Config.CPU`, `VM.Config.Memory` |

**Why `Sys.Audit` is not in the guest roles.** From PVE 9.0, the QEMU
monitor API (`POST /nodes/<node>/qemu/<vmid>/monitor`) accepts `Sys.Audit`
on `/vms/<vmid>`, and needs no further privilege for the HMP `info` and
`help` commands. A role containing `Sys.Audit` granted on a pool would let
the `read` token run `info` commands against every guest in the pool. That
is far more than the server needs. Keep `Sys.Audit` on `/nodes/<node>` only.
(On PVE 8 the monitor needed `VM.Monitor`, but the split costs nothing
there either.)

`Sys.Audit` on `/nodes/<node>` does disclose something: read-only host
information such as node status, disks, network configuration, installed
package versions and other users' tasks on that node. If a token leaks,
the holder can read that, but can't change anything with it. We accept
this because node status and the task list need it; it is one more reason
to keep token expiry short.

The pool, task and metrics tools (those added in M6) need **no new privilege**: suspend and resume use
`VM.PowerMgmt`, the new read tools use `VM.Audit` (and the ACL filtering above),
and `pve_stop_task` only aborts the token's own tasks, so never grant
`Sys.Modify` for it (on PVE 9.2 a token stopped its own task without it). The one
addition is `Pool.Audit`, and only with `allowed_pools`.

Notes:

- `Pool.Audit` is needed only with `allowed_pools` (role `MCPPoolAudit`).
- `MCPGuestDestructive` has no `VM.Config.Disk`, `VM.Config.Network`,
  `Datastore.AllocateSpace` or `SDN.Use`, because v1 has no disk or NIC
  tools.
- **Container hostname.** Proxmox checks `VM.Config.Network`, not
  `VM.Config.Options`, for the LXC keys `hostname`, `nameserver` and
  `searchdomain`. `pve_update_container_config` therefore doesn't accept
  them (D-04), and the role doesn't need `VM.Config.Network`. Don't add it:
  it also allows changing the guest's network interfaces through the API.
- **Tags.** Changing tags needs `VM.Config.Options`, and also has to pass
  the datacenter tag settings (`user-tag-access`). Tags listed in
  `registered-tags` need `Sys.Modify` on `/`, which this account never
  gets, so the server cannot set or remove those tags.
- Do not use the built-in `Administrator`, `PVEAdmin` or `PVEVMAdmin`
  roles. They carry privileges from the [never list](#12-what-never-to-grant).

## 5. Create the tokens

You can create a token and store its secret in one step, without the secret
ever being on a screen: see [section 10](#10-store-the-token-secret) and use its
pipeline instead of the command below. Otherwise, pick an expiry. 90 days is a
reasonable default; the value is a Unix
timestamp in seconds. `date -d` is GNU date, which Proxmox nodes have.

```sh
EXPIRE=$(date -d '+90 days' +%s)

pveum user token add mcp@pve read        --privsep 1 --expire "$EXPIRE" --comment "proxmox-mcp read tier"
pveum user token add mcp@pve lifecycle   --privsep 1 --expire "$EXPIRE" --comment "proxmox-mcp lifecycle tier"
pveum user token add mcp@pve destructive --privsep 1 --expire "$EXPIRE" --comment "proxmox-mcp destructive tier"
```

Each command prints the full token ID (`mcp@pve!read`) and the secret
(`value`, a UUID). **The secret is shown only once** and cannot be
retrieved later. Give it straight to the hidden prompt of
[section 10](#10-store-the-token-secret). Don't paste it into a chat
window, an MCP client prompt, a ticket or a shell history.

The printed secret also stays in the terminal's scrollback, and in any `tmux`,
`script` or console log of that session. The pipeline of
[section 10](#10-store-the-token-secret) avoids this; after running the command
by hand, clear the scrollback.

`--privsep 1` is the default, but write it anyway so the intent is explicit.
If `--expire` is omitted the token expires with the user, which by default
means never.

Proxmox VE 9 has a datacenter token policy (seen on 9.3; 8.4 has no such
option), which can enforce expiry and privilege separation cluster-wide. For
example, a 90-day maximum lifetime:

```sh
pvesh set /cluster/options --token-policy max-lifetime=7776000
```

The policy is checked only when a token is created or modified.

## 6. Set the ACLs

ACLs go on both the **user** (`--users`) and each **token** (`--tokens`).
Quote token IDs; `!` is special in interactive shells.

```sh
# User ceiling: the guest role of the HIGHEST TIER YOU ACTUALLY DEPLOY.
# This example deploys all three tiers, so it uses MCPGuestDestructive.
# For a read-only deployment, use MCPGuestRead here instead.
pveum acl modify /pool/mcp          --users mcp@pve --roles MCPGuestDestructive
pveum acl modify /nodes/pve1        --users mcp@pve --roles MCPNodeAudit
pveum acl modify /storage/local-lvm --users mcp@pve --roles MCPStorageAudit

# read token
pveum acl modify /pool/mcp          --tokens 'mcp@pve!read' --roles MCPGuestRead
pveum acl modify /nodes/pve1        --tokens 'mcp@pve!read' --roles MCPNodeAudit
pveum acl modify /storage/local-lvm --tokens 'mcp@pve!read' --roles MCPStorageAudit

# lifecycle token
pveum acl modify /pool/mcp          --tokens 'mcp@pve!lifecycle' --roles MCPGuestLifecycle
pveum acl modify /nodes/pve1        --tokens 'mcp@pve!lifecycle' --roles MCPNodeAudit
pveum acl modify /storage/local-lvm --tokens 'mcp@pve!lifecycle' --roles MCPStorageAudit

# destructive token
pveum acl modify /pool/mcp          --tokens 'mcp@pve!destructive' --roles MCPGuestDestructive
pveum acl modify /nodes/pve1        --tokens 'mcp@pve!destructive' --roles MCPNodeAudit
pveum acl modify /storage/local-lvm --tokens 'mcp@pve!destructive' --roles MCPStorageAudit
```

Skip the blocks for tokens you didn't create.

Keep the user's guest role at the highest tier you actually deploy, not
`MCPGuestDestructive` by default. The user's ACL is the ceiling for every
token, and a token created by mistake without privilege separation
(`--privsep 0`) gets exactly the user's rights. If you later add a higher
tier, raise the user's role at the same time:

```sh
pveum acl modify /pool/mcp --users mcp@pve --roles MCPGuestLifecycle
pveum acl delete /pool/mcp --users mcp@pve --roles MCPGuestRead
```

```sh
# Only with allowed_pools. Repeat for every listed pool; skip tokens you did not create.
pveum acl modify /pool/mcp --users  mcp@pve               --roles MCPPoolAudit
pveum acl modify /pool/mcp --tokens 'mcp@pve!read'        --roles MCPPoolAudit
pveum acl modify /pool/mcp --tokens 'mcp@pve!lifecycle'   --roles MCPPoolAudit
pveum acl modify /pool/mcp --tokens 'mcp@pve!destructive' --roles MCPPoolAudit
```

> This adds a role beside the guest role on the same path and replaces nothing. The user needs it
> too: a token never has more than its user. Grant it on the listed pools only, not on `/pool` or
> `/`, which would show the token every pool. With `Pool.Audit` a token can also read the pool's
> comment and member list (`GET /pools`); the server never does, but a stolen token could, so keep
> secrets out of pool comments.

### Protect guests from deletion

The server never lets the model change a guest's `protection` flag. Set it
on every guest you care about. Proxmox then refuses to delete the guest
(and its disks) until someone with the right privileges clears the flag,
which `mcp@pve` can't do:

```sh
qm  set 101 --protection 1   # VM
pct set 102 --protection 1   # container
```

This is a backstop for `pve_delete_vm` and `pve_delete_container`, which
are otherwise allowed by `VM.Allocate` on the destructive token.

Power, snapshot, delete and config operations are all checked against the
guest (`/vms/<vmid>`, inherited from the pool). Nodes and storages only
need read access for every tier.

`--propagate` defaults to `1`. That is what makes the pool ACL reach its
members. `/nodes/<node>` and `/storage/<id>` have no child paths the server
uses, so propagation there changes nothing.

If you don't use a pool, replace the `/pool/mcp` lines with one line per
guest on `/vms/<vmid>`.

## 7. Verify effective permissions

```sh
pveum user token permissions mcp@pve read
pveum user token permissions mcp@pve lifecycle --path /pool/mcp
pveum acl list
```

Check that each token shows only its tier's privileges, and only on the
pool, node and storage paths you chose, and on the `/vms/<vmid>` paths of
the pool's members. `Sys.Audit` should appear only on `/nodes/<node>`.
Nothing should appear on `/`, `/vms`, `/storage` or `/access`.

With `allowed_pools`, `pveum user token permissions mcp@pve read --path /pool/mcp` must list
`Pool.Audit`, for each listed pool.

The server runs the same check at startup (`GET /access/permissions`,
SR-37). The outcomes are listed in [section 12](#12-what-never-to-grant):
it refuses to start for over-privileged tokens (including `Sys.Audit` on
`/`, `/vms` or `/pool`) unless `allow_overprivileged_token = true`, always
refuses a `root@pam` token, a malformed response or a listed pool in
`allowed_pools` without `Pool.Audit`, and only warns for the minor findings.

## 8. Accepted risk: `VM.Snapshot` allows rollback and delete

The server puts `pve_create_snapshot` in the `lifecycle` tier, and snapshot
rollback and delete in `destructive` (D-01.3). Proxmox doesn't split
privileges the same way. In the qemu-server API:

| Operation | Accepted privileges on `/vms/<vmid>` |
|---|---|
| create snapshot | `VM.Snapshot` |
| delete snapshot | `VM.Snapshot` |
| roll back snapshot | `VM.Snapshot` **or** `VM.Snapshot.Rollback` |

So the boundary between "take a snapshot" and "roll back or delete a
snapshot" is enforced by this server, not by Proxmox. Someone who steals
the `lifecycle` token and calls the Proxmox API directly can roll back a
guest, losing everything since the snapshot, or delete its snapshots.

What reduces the risk:

- One token per tier, as above. The `read` token has no `VM.Snapshot`, so
  stealing it doesn't help.
- Keep the pool small, and the `lifecycle` token's expiry short.
- If that risk is unacceptable, leave `VM.Snapshot` out of
  `MCPGuestLifecycle`. The lifecycle tier then can't create snapshots
  (Proxmox returns 403 for `pve_create_snapshot`), but power operations
  still work:

  ```sh
  pveum role modify MCPGuestLifecycle --privs "VM.Audit,VM.PowerMgmt"
  ```

  Without `--append 1`, `role modify --privs` replaces the role's privilege
  list.

`MCPGuestDestructive` needs both: `VM.Snapshot.Rollback` for rollback and
`VM.Snapshot` for snapshot delete (`VM.Snapshot.Rollback` does not allow
delete).

## 9. TLS: trust the cluster CA

Keep TLS verification on. Every Proxmox cluster has its own CA, created at
install time, which signs each node's default certificate
(`/etc/pve/nodes/<node>/pve-ssl.pem`). The CA certificate is
`/etc/pve/pve-root-ca.pem`, which is the same on every node. Give the
server that file as its CA bundle.

Copy it to the machine that runs the server:

```sh
mkdir -p -m 0700 ~/.config/proxmox-mcp && chmod 700 ~/.config/proxmox-mcp
scp root@pve1:/etc/pve/pve-root-ca.pem ~/.config/proxmox-mcp/pve-root-ca.pem
chmod 600 ~/.config/proxmox-mcp/pve-root-ca.pem
```

The modes matter: the commands that write there refuse a secret directory that
is not `0700`, and `init` and `token import --ca-bundle` refuse (and `doctor` warns
about) a CA file that others can write, which a umask of 002 would give you.

The CA certificate is public, so it doesn't need to be secret, but make sure
it is the right one. Compare the fingerprint with the one on the node,
over a channel you already trust (console, existing SSH session):

```sh
# on the node
openssl x509 -in /etc/pve/pve-root-ca.pem -noout -subject -fingerprint -sha256
# on the server host
openssl x509 -in ~/.config/proxmox-mcp/pve-root-ca.pem -noout -subject -fingerprint -sha256
```

Use a hostname or IP address that is in the node certificate's subject
alternative names:

```sh
openssl x509 -in /etc/pve/nodes/pve1/pve-ssl.pem -noout -ext subjectAltName
```

Test the connection without sending a token. A `401` means TLS worked and
the API wants authentication; a certificate error means the CA or hostname
is wrong:

```sh
curl --cacert ~/.config/proxmox-mcp/pve-root-ca.pem -sS -o /dev/null \
  -w '%{http_code}\n' https://pve1.example.lan:8006/api2/json/version
```

If you replaced the node certificate (ACME/Let's Encrypt or your own CA,
stored as `pveproxy-ssl.pem`), `pve-root-ca.pem` is **not** its issuer. Use
the CA that issued that certificate instead. If you leave `ca_bundle`
unset, the server trusts the operating system's CA store (at OpenSSL's
compiled-in paths; `SSL_CERT_FILE` and `SSL_CERT_DIR` are ignored). That
works for a public ACME certificate, or for an internal CA you installed
with `update-ca-certificates`. See
[CONFIGURATION.md](CONFIGURATION.md#tls).

`ca_bundle` must be the **CA** certificate (`pve-root-ca.pem`), not the
node's own certificate (`pve-ssl.pem`). The server does not trust a leaf
certificate on its own (no partial-chain trust), so pointing `ca_bundle` at
`pve-ssl.pem` fails verification.

Server configuration (paths must be absolute; TOML does not expand `~`):

```toml
base_url  = "https://pve1.example.lan:8006"
ca_bundle = "/home/you/.config/proxmox-mcp/pve-root-ca.pem"
```

Don't turn verification off to make an error go away. The server has a
`tls_insecure_skip_verify` flag (SR-27), but it warns on every start and
refuses any tier above `read` without a second acknowledgement flag.
Without verification, anyone on the network path can read the token from
the first request. Certificate fingerprint pinning is not in v1 (D-01.2).

## 10. Store the token secret

The server reads the token secret from either a file or an environment
variable. **Use the file**, and let `proxmox-mcp` write it: no hand-edited
file, no `chmod`, no secret on a command line or in the clipboard. Run these
steps as the user that runs the server (usually your desktop user, because the
MCP client launches the server as a child process). The commands need Linux;
they are not written or tested for macOS or Windows.

### Recommended: create and store in one step

Copy the CA first ([section 9](#9-tls-trust-the-cluster-ca)), and connect to the
node once by hand so that you verify its SSH host key. Then:

```sh
ssh -T root@pve.example.com 'pveum user token add mcp@pve read --privsep 1 --expire "$(date -d "+90 days" +%s)" --output-format json' \
  | proxmox-mcp init --name read --from pveum-json \
      --base-url https://pve.example.com:8006 \
      --ca-bundle "$HOME/.config/proxmox-mcp/pve-root-ca.pem" \
      --dir "$HOME/.config/proxmox-mcp"
```

Without `--dir`, `init` writes to `.config/proxmox-mcp` in the home directory of
your account in the system's user database, which is not `$HOME` when that is
changed (under `sudo`, in some containers).

This replaces the `pveum user token add` line of
[section 5](#5-create-the-tokens); you still set the token's ACLs
([section 6](#6-set-the-acls)). The token ID and expiry come from the JSON, so
neither can be mistyped. [`init`](CONFIGURATION.md#init) asks for the tier and
the allowlists at the terminal and writes `read.toml`, `token-read.secret` and
`read.intent` (mode 0600) in `~/.config/proxmox-mcp`. It never overwrites a
file.

The token is created on the node whether or not the local command succeeds. If
it refuses, the secret is lost, and you make a new one
([rotate](#rotate)). `init` refuses what it can see before it reads the pipe
(the CA file, the directory and its parents, files already there), and then says
that the pipe was not read; it cannot stop `ssh` from having made the token. So
check first that `~/.config/proxmox-mcp` holds no `read.toml`, `token-read.secret`
or `read.intent` already, and that the CA file is yours and not writable by others.

Then check the result, after setting the ACLs:

```sh
proxmox-mcp doctor --online --config ~/.config/proxmox-mcp/read.toml
```

[`doctor`](CONFIGURATION.md#doctor) runs the server's own start-up checks and
only sends `GET` requests. Last, print the entry for your MCP client, which
holds paths only ([`print-client-config`](CONFIGURATION.md#print-client-config)):

```sh
proxmox-mcp print-client-config --client claude-code \
  --config "$HOME/.config/proxmox-mcp/read.toml"
```

The client must find `proxmox-mcp` on its own `PATH`; otherwise add
`--command /absolute/path/to/proxmox-mcp`.

### From a secret you already have

Run `init` without a pipe. It asks its questions, then for the secret twice, at
a hidden prompt:

```sh
proxmox-mcp init --name read
```

To store only the secret, for a config you write yourself, use
[`token import`](CONFIGURATION.md#token-import). With `--base-url` it also
writes a `read`-tier config without allowlists. For a node with its own CA,
copy the CA first ([section 9](#9-tls-trust-the-cluster-ca)) and add
`--ca-bundle`, which writes `ca_bundle` into that config, so no hand edit is
needed:

```sh
proxmox-mcp token import --name read --token-id 'mcp@pve!read' \
  --base-url https://pve.example.com:8006 \
  --ca-bundle "$HOME/.config/proxmox-mcp/pve-root-ca.pem"
```

The CA file is read once and checked before the secret is read (absolute path,
only CA certificates, all valid now, not writable by others), then its certificates are copied to
`read.ca.pem` beside the secret (any other text in the file is not copied), and `ca_bundle` names the copy. TLS verification
stays on.
Without `--base-url` it prints the lines your config needs.

A secret pasted into the prompt has been in your clipboard, and any clipboard
manager may have kept it. The one-step pipeline avoids that.

### From the lab script

For the disposable lab of [`scripts/lab/pve-lab.sh`](../scripts/lab/README.md),
`setup` prints one command per tier. It moves the secret, the tier, the
allowlists, the expiry and the cluster CA from the node into your secret
directory, then checks them, with nothing to copy or edit:

```sh
ssh -T root@pve.example.com 'bash /root/pve-lab.sh export --tier lifecycle' \
  | proxmox-mcp token import --from bundle --name lab-lifecycle --base-url https://pve.example.com:8006 \
  && proxmox-mcp doctor --online --config ~/.config/proxmox-mcp/lab-lifecycle.toml
```

Connect to the node once by hand first and verify its SSH host key: the checksum
in the bundle does not tell you who sent it. `ssh` may ask for the password. Keep
`-T`; `export` refuses a session with a terminal. The host name in `--base-url`
must be one the node's certificate covers ([section 9](#9-tls-trust-the-cluster-ca)).
To rotate, run the same pipeline with `--replace` and without `--base-url`.
The format and its rules are in [CONFIGURATION.md](CONFIGURATION.md#the-bundle).

### By hand, where the commands do not run

```sh
mkdir -p -m 0700 ~/.config/proxmox-mcp
( umask 077 && IFS= read -rsp 'Token secret: ' s && printf '%s' "$s" > ~/.config/proxmox-mcp/token-read.secret )   # bash; paste, Enter
```

`read -s` does not echo the secret, so it does not stay in the scrollback or in a
`tmux` or `script` log, and it stays out of shell history and the process list,
which `echo SECRET > file` would not. The line needs bash. Then name the file in
your config:

```toml
base_url          = "https://pve.example.com:8006"
tier              = "read"
token_id          = "mcp@pve!read"
token_secret_file = "/home/you/.config/proxmox-mcp/token-read.secret"
```

The server requires a regular file owned by the user that runs it, mode `0600`
or `0400` (SR-02). The config file must be owned by you (or root), must not be
group- or world-writable, and must not be a symlink. All keys are in
[CONFIGURATION.md](CONFIGURATION.md).

### Weaker: environment variable

The server also accepts the secret in `PROXMOX_MCP_TOKEN_SECRET`. That is
weaker:

- MCP clients keep `env` values in their JSON config file in plaintext.
  That file is often world-readable by default, synced, backed up, or
  shared when someone posts their config for help.
- The server removes the variable from its own environment after reading
  it (SR-03), but `/proc/<pid>/environ` still holds the initial
  environment for the life of the process, readable by the same user and
  by root.

Use it only where a file isn't possible, such as a container that injects
secrets as environment variables. Then make sure the client config file is
mode `0600`.

## 11. Rotation and revocation

### Rotate

Option A: same token ID, new secret. This works on PVE 8 and 9. Remove the
token and add it again:

```sh
pveum user token remove mcp@pve read
pveum user token add mcp@pve read --privsep 1 --expire "$(date -d '+90 days' +%s)" --comment "proxmox-mcp read tier"
```

**Removing a token drops its ACLs**, so set the token's ACLs again (the
`--tokens` lines of [section 6](#6-set-the-acls) for this token, including
`MCPPoolAudit` if you use `allowed_pools`), then check them
([section 7](#7-verify-effective-permissions), or `proxmox-mcp doctor --online`).
This was confirmed on PVE 8.4 and 9.3 ([TEST_REPORT.md](TEST_REPORT.md)): a
token added again under the same ID has no privileges until its ACLs are set
again. The old secret stops working at the `remove`, so the server fails until
you have stored the new one, set the ACLs and restarted it.

The new secret is shown once, as on creation. Store it with the same
`proxmox-mcp token import` command as before, adding `--replace` and leaving
out `--base-url` (the command does not rewrite a config file). Or remove, add
and store in one step, so that the secret is never on a screen, and then set the
ACLs:

```sh
ssh -T root@pve.example.com 'pveum user token remove mcp@pve read >/dev/null && pveum user token add mcp@pve read --privsep 1 --expire "$(date -d "+90 days" +%s)" --comment "proxmox-mcp read tier" --output-format json' \
  | proxmox-mcp token import --name read --from pveum-json --replace
```

On PVE 9 only, `pveum user token modify mcp@pve read --regenerate 1` replaces
the secret and keeps the token and its ACLs (PVE 8 refuses the option). Its
`--output-format json` output can be piped into the same import.

Option B: no gap. Create a new token (e.g. `read-2027q1`) with the same
ACLs as in [section 6](#6-set-the-acls), switch the server's `token_id` and
secret file to it, restart, then delete the old token.

Rotate on a schedule (before the expiry), and immediately if a secret may
have leaked: in a log, a chat, a screenshot, a backup of the client config.

Extending only the expiry, without a new secret, is
`pveum user token modify mcp@pve read --expire <timestamp>`. Prefer a new
secret.

### Revoke

```sh
pveum user token delete mcp@pve lifecycle    # 'token remove' is an alias
pveum acl list                               # check for leftover entries for the token
```

If a leftover ACL entry for the deleted token remains, remove it with
`pveum acl delete <path> --tokens '<token>' --roles <role>`.

To stop every token of the account at once (for example, while you
investigate), disable the user:

```sh
pveum user modify mcp@pve --enable 0
```

Disabling or deleting the user blocks new requests. Tasks Proxmox has
already started (a running shutdown, a snapshot) are not cancelled.

## 12. What never to grant

None of the v1 tools need these. At startup the server **refuses to
start** if the token holds any of them (SR-35, SR-37), unless
`allow_overprivileged_token = true` turns the refusal into a warning. See
[CONFIGURATION.md](CONFIGURATION.md#allow_overprivileged_token--true).

- Access and users: `Permissions.Modify`, `User.Modify`,
  `Group.Allocate`, `Realm.Allocate`, `Realm.AllocateUser`
- System: `Sys.Modify`, `Sys.PowerMgmt`, `Sys.Console`, `Sys.Syslog`,
  `Sys.Incoming`, `Sys.AccessNetwork`
- Guests: `VM.Console`, `VM.Monitor` (PVE 8 and earlier only),
  `VM.GuestAgent.*`, `VM.Migrate`, `VM.Backup`, `VM.Clone`
  (`VM.Backup` only on the paths of [section 13](#13-optional-the-backup-roles-backup_tools),
  and only with `backup_tools = true`; `VM.Clone` only on the paths of
  [section 14](#14-optional-the-clone-roles-clone_tools), and only with `clone_tools = true`)
- Storage and pools: `Datastore.Allocate`, `Datastore.AllocateTemplate`,
  `Pool.Allocate` (and `Datastore.AllocateSpace`, apart from the case in
  [section 13](#13-optional-the-backup-roles-backup_tools), and on the storages in
  [section 14](#14-optional-the-clone-roles-clone_tools))
- SDN and mappings: `SDN.Allocate`, `Mapping.Modify`, `Mapping.Use` (and `SDN.Use`, apart from
  the bridge paths of [section 14](#14-optional-the-clone-roles-clone_tools))
- Built-in roles: `Administrator`, `PVEAdmin`, `PVEVMAdmin`

Also never grant `Sys.Audit` on `/`, `/vms`, `/vms/<vmid>`, `/pool` or
`/pool/<pool>` (see [section 4](#4-create-the-roles)). **The server
refuses to start when `Sys.Audit` is on `/`** (PC-1), as it does for the
other guest paths: an ACL on `/` is usually propagated, so every guest
inherits it, and on PVE 9 it gives access to the QEMU monitor. The same
override flag applies.

What the startup check does with other findings:

| Finding | Outcome |
|---|---|
| Never-list privilege, privilege above the configured tier, known privilege no tool needs, `Sys.Audit` on `/`, `/vms` or `/pool` | Refuse; warning only with `allow_overprivileged_token = true` |
| `SDN.Audit`, `Mapping.Audit` (the built-in `PVEAuditor` role carries them) | Warning |
| Tier privilege granted on the wrong path | Warning |
| Privilege name the server doesn't recognise | Warning |
| `VM.Backup` or `Datastore.AllocateSpace` with `backup_tools = false` | Refuse (as above) |
| The backup pair with `backup_tools = true`, on its own paths | Allowed; a warning if a listed storage lacks `Datastore.AllocateSpace` or no `VM.Backup` is held |
| The backup pair with `backup_tools = true`, on any other path | Refuse; warning only with `allow_overprivileged_token = true` |
| `VM.Clone`, `SDN.Use` with `clone_tools = false` | Refuse (as above) |
| `VM.Clone` with `clone_tools = true`, on `/pool/<pool>` or `/vms/<id>` | Allowed; a warning if none is held |
| `VM.Clone` with `clone_tools = true`, on any other path | Refuse; warning only with `allow_overprivileged_token = true` |
| `SDN.Use` with `clone_tools = true`, on a bridge or vnet path below a zone | Allowed; one info line if no path holds `SDN.Use` |
| `SDN.Use` with `clone_tools = true`, on a whole zone | Allowed with a warning |
| `SDN.Use` with `clone_tools = true`, on `/`, `/sdn`, `/sdn/zones` or any other path | Refuse; warning only with `allow_overprivileged_token = true` |
| `Pool.Audit` | Allowed silently. **Missing on a pool in `allowed_pools`: refuse, no override** |
| Token of `root@pam`, or a malformed permissions response | Refuse, no override |

Use the custom roles from [section 4](#4-create-the-roles) rather than
`PVEAuditor`, which would add `SDN.Audit` and `Mapping.Audit` and warn on
every start.

PVE 8 and 9 differ here. `VM.Monitor` exists only up to PVE 8; PVE 9.0
removed it and checks QEMU monitor access against `Sys.Audit` instead,
which is why `Sys.Audit` stays off guest paths. `VM.GuestAgent.*` is a
single privilege on PVE 8 and is split on PVE 9 (`VM.GuestAgent.Audit`,
`.FileRead`, `.FileWrite`, `.FileSystemMgmt`, `.Unrestricted`). The
server's startup check matches names as strings and `VM.GuestAgent.*` by
prefix, so it handles both versions.

## 13. Optional: the backup roles (`backup_tools`)

Off by default and not part of any tier. Do this section only if you want the
server to accept a token that can see backups and start them. **The switch adds two tools:
`pve_create_backup` (tier `lifecycle` and up) starts one backup, and `pve_list_backups`** lists the vzdump backups of a listed storage (volume ID,
owner VMID, guest type, file-name time, format, size and, with free text on, notes),
filtered by `allowed_storages`, `allowed_vmids` and `allowed_pools`; with a guest list
set, the guest that has the VMID now must exist and be on an allowed node.
`allowed_nodes` alone does not filter backups by the guest's node: it only applies to
the `node` of the call ([TOOLS.md](TOOLS.md)). It reads no backup content. `pve_list_storage_content` never
returns backup volumes. A token that holds the pair while `backup_tools` is false is
refused at start-up (or warned about with the override), and then cannot list backups
through any tool. Backups on a Proxmox Backup Server storage are not listed; an empty
list for such an operator does not mean there are no backups. With `backup_tools = false` (the
default) the token must hold neither privilege below, and the server refuses to
start if it does (section 12).

Proxmox shows a backup volume only to a caller that holds
`Datastore.AllocateSpace` on the storage **and** `VM.Backup` on the guest the
backup belongs to ([TEST_REPORT.md](TEST_REPORT.md), F-2). Two roles carry
them, path-split like the others:

```sh
pveum role add MCPBackupStorage --privs "Datastore.AllocateSpace"
pveum role add MCPGuestBackup   --privs "VM.Backup"

# On each listed storage only, never on / or /storage
pveum acl modify /storage/<id> --tokens 'mcp@pve!backup' --roles MCPStorageAudit,MCPBackupStorage
# On the guest pool (or /vms/<id>), never on / or /vms
pveum acl modify /pool/<pool> --tokens 'mcp@pve!backup' --roles MCPGuestRead,MCPGuestBackup
# On each node the backup tools are used on (needed by the busy check, see below)
pveum acl modify /nodes/<node> --tokens 'mcp@pve!backup' --roles MCPNodeAudit
```

A token never has more than its user, so grant the same roles on the same paths
to the user, and keep the user's other roles as in [section 6](#6-set-the-acls).

These grants come **in addition to** the roles of the token's tier (for the guest
pool, `MCPGuestLifecycle` or `MCPGuestDestructive` instead of `MCPGuestRead`, because
`pve_create_backup` needs tier `lifecycle` or above) and to `MCPNodeAudit` on
`/nodes/<node>` and `MCPStorageAudit` on the storage from [section 6](#6-set-the-acls).
The node line above is that same `MCPNodeAudit` grant, shown so that following this section
literally gives a complete token. Without `Sys.Audit` on the node Proxmox shows the token
only its own tasks, so the server cannot see a backup that another user is running:
`pve_create_backup` then refuses with `backup_check_blind`, the clone tools carry the
warning `busy_check_unavailable`, and `doctor` warns (D-18, D-19).

Server configuration (file only; an environment variable is refused):

```toml
backup_tools = true
allowed_storages = ["backups"]   # mandatory and non-empty with backup_tools
```

**What the pair allows in Proxmox, whatever this server offers.** A token with
`Datastore.AllocateSpace` on a storage and `VM.Backup` on a guest can, through
direct API calls:

- delete that guest's backups and change their notes;
- read the guest configuration stored in a backup, and read files inside a
  backup on a Proxmox Backup Server storage;
- start new backups of the guest, of a list of guests, of all guests or of a whole pool in
  one request, and, by leaving out the retention switch, make Proxmox prune older backups
  under the storage's own keep-last limit (a deletion the token could not otherwise make);
- restore a backup over the guest;
- allocate disk images on that storage until it is full.

The server offers only the start of one backup of one guest, with `remove=0` fixed (nothing
is pruned or deleted), `mode=snapshot` and `compress=zstd`; the other actions are offered
nowhere. A request with a list, `all` or a pool cannot leave the server. Only the server's own controls stand between
the model and these actions, so the Proxmox ACL no longer backs up the `read`
tier for the guests and storages the roles cover. If you do not accept that,
leave `backup_tools` off.

Recommendations:

- Use a storage that holds backups only, not guest disks, ISO images or
  templates, so that `Datastore.AllocateSpace` there cannot be used against
  them.
- Give the roles to a token of its own, used by a server instance of its own,
  so that a plain `read` deployment keeps a token that can only read.
- Keep `protected` backups and storage-side retention under an administrator.
- Set `backup_max_per_guest` (file only, default 5, 1 to 50) at or below the storage's own
  keep-last limit. At the storage's limit Proxmox fails the job and removes nothing; this
  server has no delete, so free space by removing old backups in the Proxmox web interface.
- The server starts one backup at a time per node (it refuses with `backup_busy` while a backup
  runs) and cannot stop a backup once started; stop it in the web interface.

A failed or stopped backup leaves its log file but no archive. A suspend-mode backup of a
container may leave a temporary directory in the backup storage that only an administrator can
remove (not verified in the lab). With a running guest agent, a snapshot-mode backup freezes and
thaws the guest's file systems (verified on PVE 8.4 and 9.3). On Proxmox 9 the agent may also be
asked to adjust the guest clock, under the guest's own settings; this was not seen in the lab with a
running agent on PVE 9.3. The node's notification setup
runs after each backup, so guest names can appear in notifications that administrators receive.

What the start-up check does with `backup_tools = true`:

- `Datastore.AllocateSpace` is accepted on `/storage/<id>` for an ID in
  `allowed_storages`, and refused on any other path (`/`, `/storage`, an
  unlisted storage, a node).
- `VM.Backup` is accepted on `/pool/<pool>` and `/vms/<id>`, and refused on `/`,
  `/vms` and `/pool`.
- A listed storage without `Datastore.AllocateSpace`, or a token with no
  `VM.Backup` at all, is a warning: the backup tools would list and start nothing.
- A listed storage that holds backups together with guest disks (`images` or `rootdir`), and
  one whose content cannot be read, are warned about at start and by `doctor --online` (D-22),
  with counts and no storage names.
- `backup_tools = true` without a non-empty `allowed_storages` stops the server
  at configuration load, with no override.
- `backup_tools = true` refuses `PROXMOX_MCP_ALLOWED_STORAGES` from the
  environment: the list that decides where `Datastore.AllocateSpace` is accepted
  comes from the file.
- `allowed_storages` also narrows the three existing storage tools to the listed
  storages: `pve_list_storage` and the storage rows of
  `pve_list_cluster_resources` show only the listed ones, and
  `pve_list_storage_content` refuses an unlisted storage.

## 14. Optional: the clone roles (`clone_tools`)

Off by default and only at tier `destructive`. Do this section only if you want the server to
accept a token that can make full copies of guests. **The switch adds two tools, `pve_clone_vm`
and `pve_clone_container`** ([TOOLS.md](TOOLS.md)). Each makes one full copy of one guest onto one
listed storage under a new VMID. With `clone_tools = false` (the default) the token must hold none
of the privileges below on these paths, and the server refuses to start if it does (section 12).

Proxmox needs `VM.Clone` on the source, `VM.Allocate` on the pool or guest path of the new guest
(the destructive role already has it), `Datastore.AllocateSpace` on the target storage and, only
when the source has a network device, `SDN.Use` on the bridge path. Two new small roles carry the
first and the last; the storage privilege is the one `MCPBackupStorage` of
[section 13](#13-optional-the-backup-roles-backup_tools) already carries, and one grant of it
serves both switches (create the role as shown there if you do not use `backup_tools`):

```sh
pveum role add MCPGuestClone    --privs "VM.Clone"
pveum role add MCPBackupStorage --privs "Datastore.AllocateSpace"   # as in section 13
pveum role add MCPCloneNetwork  --privs "SDN.Use"                    # optional, see below

# On the guest pool (or /vms/<id>), never on / or /vms
pveum acl modify /pool/<pool> --tokens 'mcp@pve!clone' --roles MCPGuestRead,MCPGuestLifecycle,MCPGuestDestructive,MCPGuestClone
# On each listed target storage only, never on / or /storage
pveum acl modify /storage/<id> --tokens 'mcp@pve!clone' --roles MCPStorageAudit,MCPBackupStorage
# On the bridge path of each bridge the guests to be cloned use (optional)
pveum acl modify /sdn/zones/<zone>/<bridge> --tokens 'mcp@pve!clone' --roles MCPCloneNetwork
# On each node the clone tools are used on (needed by the busy check, see below)
pveum acl modify /nodes/<node> --tokens 'mcp@pve!clone' --roles MCPNodeAudit
```

Grant the same roles on the same paths to the user as well (a token never has more than its
user). The new guest joins the pool you name in the call (`pool`), so the token also needs
`VM.Allocate` there; `Pool.Allocate` and `VM.Config.*` are not needed.

These grants come **in addition to** the roles of the token's tier (the clone tools need tier
`destructive`, so the guest roles of [section 4](#4-create-the-roles) up to
`MCPGuestDestructive`) and to `MCPNodeAudit` on `/nodes/<node>` and `MCPStorageAudit` on the
storage from [section 6](#6-set-the-acls). The node line above is that same `MCPNodeAudit` grant,
shown so that following this section literally gives a complete token. Without `Sys.Audit` on the
node Proxmox shows the token only its own tasks, so the server cannot see a clone that another
user is running: the clone tools then carry the warning `busy_check_unavailable` and go ahead,
and `doctor` warns (D-18, D-19). The same grant is what lets the backup busy check of
[section 13](#13-optional-the-backup-roles-backup_tools) see other users' backups.

**The network role is optional.** Without it, Proxmox refuses to clone any guest that has a network
device, before anything is created, and the server returns `permission_denied` with a pointer to
this section; guests with no network device clone with no extra grant. `SDN.Use` lets a guest of the
token attach to that bridge. The copy appears on the **same bridge as its source with the same
addresses and a new MAC address**, so a grant adds no reach the source guest does not already have;
still, grant it on the bridge path of each bridge in use and never on a whole zone, `/sdn` or `/`.
`SDN.Use` is never part of `MCPGuestClone`, `MCPGuestDestructive` or the storage roles.

Server configuration (file only; an environment variable is refused):

```toml
clone_tools = true
allowed_storages = ["vmdisks"]   # mandatory and non-empty with clone_tools
allowed_vmids = ["100-299"]      # or allowed_pools; one of them is mandatory
```

What the copy keeps and what the server cannot control:

- It keeps the source's start-at-boot flag, tags, protection, description and network settings. A
  container copy keeps the **host name and the addresses** of the source: do not start both on one
  network before changing them. A protected source gives a protected copy; clear protection in the
  Proxmox web interface before deleting it.
- The copy takes the space of every disk of the source on the target storage. The server refuses
  a storage without enough free space (the larger of `maxdisk` and the sum of the disk sizes, plus
  5 percent of the storage's total) and, after the task, a storage below 1 percent free. A storage
  that another writer fills during the copy can still leave an unusable container copy that
  no field shows, even though Proxmox reports success: **verify a container clone before use.**
- A running container is not cloned (stop it first); a running VM is copied live and the copy is
  crash-consistent. A clone cannot be stopped from the server (`pve_stop_task` refuses it); stop it
  in the web interface. The task appears under the source guest in the Proxmox task views.
- Full clones were tested onto a ZFS pool and a directory storage. Other types pass through
  Proxmox's own checks.
- Use storages that hold only one kind of content. A listed storage that holds backups together
  with guest disks gets a warning at start and from `doctor --online` (D-22), with counts only,
  because `Datastore.AllocateSpace` lets the token write both there.

What the start-up check does with `clone_tools = true`:

- `VM.Clone` is accepted on `/pool/<pool>` and `/vms/<id>`, refused on `/`, `/vms` and `/pool`.
- `Datastore.AllocateSpace` is accepted on `/storage/<id>` for an ID in `allowed_storages`, as for
  `backup_tools`.
- `SDN.Use` is accepted on a bridge or vnet path below a zone (`/sdn/zones/<zone>/<bridge>`).
  On a whole zone it is accepted with the warning "SDN.Use is granted on a whole zone. A cloned
  guest can then use every bridge in that zone. Grant it on the bridge path instead." On `/`, `/sdn`,
  `/sdn/zones` or any other path it is refused ("SDN.Use on this path is not accepted with
  clone_tools. Grant it on a bridge path.").
  A grant on `/`, `/sdn` or `/sdn/zones` that propagates covers every zone below it, and Proxmox
  reports it on those paths too. `doctor` prints the refusal alone for a grant on one of these
  paths, propagated or not (the server refuses to start unless `allow_overprivileged_token` is set;
  `doctor` exits 8). The zone warning line appears with it only when `allow_overprivileged_token` is
  set, where the refusal is a warning. A separate grant on a whole zone next to a wide grant that
  does not propagate therefore shows its warning only once the wide grant is removed.
- With no `SDN.Use` held there is one info line and the server starts.
- `clone_tools = true` without a non-empty `allowed_storages`, or without `allowed_vmids` or
  `allowed_pools`, stops the server at configuration load, with no override.
