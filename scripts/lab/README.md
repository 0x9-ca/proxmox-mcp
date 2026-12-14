# Disposable Proxmox test lab (T-140)

`pve-lab.sh` builds a small, isolated lab on one Proxmox VE 8 or 9 node so the
project owner can run the live suite (T-135) without risking real guests. It
also creates the service user, roles, tokens and ACLs exactly as
[`docs/PROXMOX_SETUP.md`](../../docs/PROXMOX_SETUP.md) describes, so the live
run exercises that guide too.

**Status: `setup`, `status` and `export` have run on PVE 8.4 and 9.3 nodes
([test report](../../docs/TEST_REPORT.md), T-221). Not everything was checked
item by item;** see [Not verified on real PVE](#not-verified-on-real-pve).
Try `--dry-run` first.

## Quick start

On the node, as root:

```sh
scripts/lab/pve-lab.sh setup --dry-run     # prints every command, changes nothing
scripts/lab/pve-lab.sh setup               # asks once, then builds the lab
scripts/lab/pve-lab.sh status              # read-only overview
scripts/lab/pve-lab.sh export --tier read  # one tier's token, to a pipe only
scripts/lab/pve-lab.sh teardown            # prints what it removes, asks, removes
```

`setup` prints, for each tier, the path of its secret file and one command to
run **on the machine that runs the server** (replace `PVEHOST`):

```sh
ssh -T root@PVEHOST 'bash /root/pve-lab.sh export --tier lifecycle' \
  | proxmox-mcp token import --from bundle --name lab-lifecycle --base-url https://PVEHOST:8006 \
  && proxmox-mcp doctor --online --config ~/.config/proxmox-mcp/lab-lifecycle.toml
```

It stores the secret, the tier and allowlists, the expiry and the cluster CA,
writes the config and checks it (`docs/CONFIGURATION.md`, "The bundle").
Connect once by hand first and check the SSH host key. `ssh` may ask for the
password. To rotate, add `--replace` and leave `--base-url` out.

Optionally, for a machine that fetches a token unattended, a dedicated SSH key
can be limited to one export in the node's `authorized_keys`:

```
command="bash /root/pve-lab.sh export --tier lifecycle",restrict ssh-ed25519 AAAA... comment
```

Such a key can do nothing else, but whoever holds it can fetch that token.
This form has not been tried on a node. A password login works without it.

`export` writes the secret to standard output, so it refuses a terminal, a
file (`export > file`) and an `ssh` session with a terminal (use `ssh -T`). It changes nothing, needs root, and reads
`<tier>.intent`, which `setup` writes; for a lab made by an earlier version, run
`setup` once more. It sends the certificates of `/etc/pve/pve-root-ca.pem`
(`PVE_LAB_CA_FILE`). If the node serves a certificate from another CA (for
example ACME), remove `ca_bundle` from the written config.

`status` shows, for each secret file, the fingerprint that `proxmox-mcp doctor`
prints (D-15) and the expiry, so you can compare both ends without seeing the
secret.

Requirements: root on a PVE node; `qm`, `pct`, `pveum`, `pvesh`, `pveam`
(all part of PVE); `perl` (part of PVE, used only to parse JSON); GNU `date`.
No `jq`, no `curl`, nothing is installed.

## Options

| Option (env var) | Default | Meaning |
|---|---|---|
| `--pool` (`PVE_LAB_POOL`) | `mcp-lab` | The pool that holds every lab guest. |
| `--range LO-HI` (`PVE_LAB_RANGE`) | `9100-9199` | VMID range. At least 15 wide, 100 or above. |
| `--node` (`PVE_LAB_NODE`) | `hostname -s` | Node the guests live on. |
| `--storage` (`PVE_LAB_STORAGE`) | `local-lvm` | Storage for disks and root filesystems. Must allow snapshots: LVM-thin, ZFS, btrfs or Ceph RBD. On a file storage (`dir`, NFS, CIFS) containers cannot be snapshotted, so only `--no-lxc --disk-format qcow2` is accepted; thick LVM and iSCSI are refused. `setup` checks this before it makes anything. `local-lvm` does not exist on Proxmox VE installed on Debian: pass `--storage`. |
| `--disk-format` (`PVE_LAB_DISK_FORMAT`) | unset | `raw`, `qcow2` or `vmdk`, appended to the VM disks. |
| `--template-storage` | `local` | Where the Alpine LXC template lives. |
| `--template VOLID` | newest Alpine for this host found | Use this template volume. Refused if its name ends in another architecture than the host's (`dpkg --print-architecture`) or has no architecture suffix. |
| `--download-template` | off | Allow `pveam update` and `pveam download` of the newest Alpine template **for this host's architecture**. This is the only download the script does. `--yes` does **not** imply it. Without the flag an interactive run asks; a non-interactive run stops. |
| `--no-lxc` | off | Create no containers (no template needed). |
| `--iso VOLID` | unset | Attach an ISO you already have to the running VM (see below). Never downloaded. |
| `--user` (`PVE_LAB_USER`) | `mcp-lab@pve` | Service account (pve realm only). |
| `--token-days` | `30` | Token lifetime. |
| `--secrets-dir` (`PVE_LAB_SECRETS_DIR`) | `/root/mcp-lab-secrets` | Mode 0700 directory for the token secrets and intent files. |
| `--tier` | unset | `export` only: `read`, `lifecycle` or `destructive`. |
| `--yes` | off | Skip the confirmation questions. |
| `--dry-run` | off | Print every mutating command and run none of them. Queries still run. |

## What setup creates

All guests are tagged `mcp-lab`, belong to the pool, sit in the VMID range
(offsets from the range start; 9100 by default), have **no network interface
at all**, no PCI or USB devices, 64 MB of RAM (256 MB for the running VM when
`--iso` is used) and a 1 GiB disk or root filesystem.

| VMID | Name | State after setup | Purpose |
|---|---|---|---|
| 9100 | `lab-vm-stopped` | stopped | start, delete, config |
| 9101 | `lab-vm-running` | running | stop and shutdown paths, refusal to delete a running guest |
| 9102 | `lab-vm-protected` | stopped, `protection=1` | delete and rollback refusals |
| 9103 | `lab-vm-snap-ram` | stopped, snapshot `ram` **with RAM state** | rollback starts the guest despite `start=0` |
| 9104 | `lab-vm-snap-noram` | stopped, snapshot `plain` | rollback leaves the guest stopped |
| 9105 | `lab-vm-longsnap` | stopped, a 40-character snapshot name | confirm-string length (PVE's maximum snapshot name length) |
| 9110 | `lab-ct-stopped` | stopped | |
| 9111 | `lab-ct-running` | running | |
| 9112 | `lab-ct-protected` | stopped, `protection=1` | |
| 9113 | `lab-ct-snap-stopped` | stopped, snapshot `plain` | LXC rollback with `start=0` |
| 9114 | `lab-ct-snap-running` | running, snapshot `plain` taken while running | |

Containers have no RAM-state snapshots, so there is no LXC counterpart of
9103.

Access control (`docs/PROXMOX_SETUP.md` sections 3 to 6, all three tiers):

- user `mcp-lab@pve`, no password;
- roles `MCPLabNodeAudit` (`Sys.Audit`), `MCPLabStorageAudit`
  (`Datastore.Audit`), `MCPLabGuestRead`, `MCPLabGuestLifecycle`,
  `MCPLabGuestDestructive` with the privilege lists of that guide, and
  `MCPPoolAudit` (`Pool.Audit`), without which a server configured with
  `allowed_pools` refuses to start;
- tokens `mcp-lab@pve!read`, `!lifecycle`, `!destructive`, each
  `--privsep 1` with an expiry;
- ACLs on the user (ceiling: `MCPLabGuestDestructive` on the pool) and on each
  token: the tier's guest role and `MCPPoolAudit` on `/pool/<pool>`,
  `MCPLabNodeAudit` on `/nodes/<node>`, `MCPLabStorageAudit` on
  `/storage/<storage>`; the user gets `MCPPoolAudit` on `/pool/<pool>` too.
  `Sys.Audit` is never granted on `/vms` or `/pool`.

Deliberate difference from the guide: the roles carry a `Lab` in their names,
so a lab never collides with, modifies or deletes roles you created by
following the guide for real use. The privileges are identical. The exception
is `MCPPoolAudit`, which keeps the guide's name: `setup` uses an existing one
only if it holds exactly `Pool.Audit` (otherwise it refuses and changes
nothing), and `teardown` keeps it if an ACL entry outside the lab uses it or
its privileges differ. An unused `MCPPoolAudit` with exactly `Pool.Audit` is
removed, also if you created it.

After the ACLs, `setup` runs `pveum user token permissions` for each token
and fails if the privileges differ from the tier's set, or sit on a path other
than the pool, the lab guests, the node or the storage.

Token secrets are written once, straight from `pveum` into
`<secrets-dir>/token-<tier>.secret` (directory 0700, files 0600), and are never
printed (except by `export`, into a pipe), logged or passed on a command line.
Beside each, `<tier>.intent` records the token ID, tier, allowlists and expiry
(no secret). If the directory is named `mcp-lab-secrets`, is yours and has
another mode, `setup` changes it to 0700 and says so; any other directory with
another mode is refused. A re-run keeps existing tokens
whose secret file is present. If a token exists but its file is gone (the
secret cannot be read back), that token alone is deleted and recreated.

## Which guests can shut down gracefully

Be careful when testing `pve_shutdown_*`:

- **The VMs have no operating system.** A blank disk means SeaBIOS stops at
  "no bootable device", and nothing in the guest reacts to the ACPI
  power-button event. `qm shutdown` on `lab-vm-running` will therefore time
  out, and only a hard stop works. This is deliberate and useful (it tests
  the timeout and force-stop paths), but a running VM without an OS is **not**
  a test of a graceful shutdown.
- With `--iso VOLID` (an ISO already on one of your storages, for example an
  Alpine "virt" ISO you downloaded yourself), `lab-vm-running` boots it from
  an IDE CD-ROM with 256 MB. Whether that live system shuts down on ACPI
  depends on the ISO (it needs an `acpid`-like service). Not verified. The
  script does not download an ISO.
- **The Alpine containers run a real init.** `pct shutdown` is expected to
  work on them, but that is not verified on a real node either.
- **Template architecture.** `pveam available` lists templates for several
  architectures, and `pct create` accepts a wrong-architecture template
  without complaint (it only says "Detected container architecture: arm64");
  the container then fails to start with "sync_wait ... expected sequence
  number". The script therefore takes the host architecture from `dpkg
  --print-architecture` (`amd64`, `arm64` and `riscv64` are known; anything
  else is refused, use `--no-lxc`), picks only templates whose name ends in
  `_<arch>.tar.*` (cached or downloaded), refuses `--template` of another
  architecture, and after each `pct create` compares `arch` in `pct config`
  with the host and stops with a message. Containers are created before VMs,
  so that stop happens before anything is started. (T-141; found on the first
  real run.)

## Safety rules the script enforces

- Everything is inside one pool and one VMID range. A guest is touched only
  if **all** of these hold (`setup` checks an existing lab guest when it starts
  completing it; `teardown` re-reads and re-checks it immediately before each of
  stop, unprotect and destroy): its VMID is in the range; it exists on this node; it is a
  member of the lab pool; its config carries the tag `mcp-lab` (exact tag,
  not a substring).
- `setup` refuses, and changes nothing, if any VMID in the range belongs to
  something else, and prints which and why. The check uses
  `/cluster/resources`, so on a cluster it covers guests on other nodes
  (which the script could not manage anyway). It also refuses if the user or
  the pool of that name exists and was not created by this script. Existing
  lab guests are fine: that is what makes a re-run safe.
- A clustered node gets a warning: user, roles, pool and ACLs are
  cluster-wide.
- `teardown` prints the full list first, including what it will leave alone
  and why, and asks for `yes` (or `--yes`). It then removes, in this order:
  the lab's ACL entries, tokens, guests (stop, remove protection, `destroy`
  of the guest and its own disks only; never `--force`, `--skiplock`, `--purge` or
  `--destroy-unreferenced-disks`), the
  pool (only if empty), the user (only if created by the script), the roles
  (not those still used by an ACL entry of someone else; see above for
  `MCPPoolAudit`), and the secret
  and intent files by exact name (an intent file only if the script wrote it). The secrets directory is removed only if that leaves it
  empty. A failed command is reported and the rest continues; the exit status
  is then non-zero.
- Tracing is switched off (`bash -x` and `SHELLOPTS=xtrace` have no effect), so a
  token secret can never reach the terminal or a log through the shell.
  The secrets directory must be a canonical, non-hidden absolute path, reached
  without symlinks, whose parent is not world-writable (nor group-writable by another group).
- No `rm -rf`, no `curl`, no `eval`, nothing piped to a shell, no network
  service. Plain bash with `set -euo pipefail`.
- Guest names, comments and other text read from Proxmox are treated as
  untrusted: they are reduced to a safe character set before they are
  compared or printed.

## Tests

`tests/scripts/test_pve_lab.py` runs the real script against stub `qm`,
`pct`, `pveum`, `pvesh` and `pveam` executables (`fake_pve_cli.py`) that keep
state in a JSON file and log every call. It asserts the exact commands, the
refusals (overlap, foreign user or pool, bad settings, loose secrets
directory, missing template), idempotence, dry-run, the secret handling, and
that teardown only touches guests in range, on this node, in the pool and
tagged. Run it with `uv run pytest tests/scripts`. The stubs encode what we
*believe* PVE does; they cannot prove it.

## Not verified on real PVE

The first runs, on fresh PVE 8.4 and 9.3 installs, found the storage problem
above and a dry run that claimed the lab was ready; both are fixed, and the
fixes have not run on a node. What has not been confirmed item by item, to check
on a live run (T-135) and report differences:

1. **Command-line syntax**: `qm create`/`pct create` options (`--tags`,
   `--pool`, `--scsi0 STORAGE:1`, `--rootfs STORAGE:1`, omitting `--net0`
   gives no NIC), `qm snapshot --vmstate 1` on a running VM with no OS,
   `qm destroy`, `pct snapshot` of a
   running container, `pveum acl modify/delete` with `--tokens`, `pveum user
   token delete`, `pveum pool add/delete`.
2. **JSON shapes** parsed from `pvesh get ... --output-format json` and
   `pveum ... --output-format json`: `/cluster/status`, `/cluster/resources`
   (that each guest has a `pool` field), `/pools`, `/storage`, `user list`,
   `user token list` (`tokenid`), `role list` (`privs` as a comma list),
   `acl list`, `user token add` (the secret in `value`), and
   `user token permissions` (path to privilege map). A different shape makes
   the script stop with an error (it does not guess), or refuse to verify.
3. **Guest lookup by tag**: read from `qm config` / `pct config` (`tags:`
   line, separators `;` `,` or space).
4. **Token policy**: the datacenter token policy of your cluster may reject
   `--expire` or `--privsep`; then `setup` stops at the first token.
5. **Deleting a user or token removes its ACLs**: the script deletes ACL
   entries explicitly first, but whether `pveum acl delete` of an absent entry
   is silent is unknown (it only deletes entries it saw in `acl list`).
6. **`qm start` of a VM without an OS**, and whether a stopped guest with
   RAM-state snapshot starts on rollback: that is T-135's question, the lab
   only provides the guest.
7. **Graceful shutdown** of the containers and of any `--iso` guest (above).
8. **The storage types** (`type` in `pvesh get /storage`): a type the script
   does not know gets a warning, and `setup` may then stop half-way.
9. **`export`** (T-199): the pipeline, its refusals of a terminal and a file,
   and `doctor --online` against the CA sent passed on PVE 8.4 and 9.3. The
   printed pipeline with an `ssh` password prompt, and a custom or ACME node
   certificate, have not been recorded as tried.
10. **Cluster behaviour**: on a clustered node the overlap check, pool and ACL
   handling have not been tried.
11. **shellcheck** was not installed on the development machine, so the script
    was reviewed by hand against its usual rules but not linted. Run
    `shellcheck scripts/lab/pve-lab.sh`; the test suite runs it when it is
    installed.

If setup fails half-way, run `teardown` (it removes whatever exists) and fix
the cause; a plain re-run of `setup` completes a half-built lab.
