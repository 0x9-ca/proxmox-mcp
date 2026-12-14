#!/usr/bin/env bash
# pve-lab.sh - disposable Proxmox VE test lab for the proxmox-mcp live run (T-135).
#
# Run as root on ONE Proxmox VE 8 or 9 node:
#
#   pve-lab.sh setup    [options]   create pool, guests, user, roles, tokens, ACLs
#   pve-lab.sh status   [options]   show what exists (read-only)
#   pve-lab.sh teardown [options]   remove exactly what setup created
#   pve-lab.sh export   --tier T    write one tier's token as a bundle, to a pipe
#   --dry-run                       print every mutating command, run none of them
#
# See scripts/lab/README.md for the options, the guest table and what has NOT
# been verified on a real node.
#
# Safety model (all of it is enforced in this file, not by convention):
#   * Everything lives in one pool (default mcp-lab) and one VMID range
#     (default 9100-9199). Every guest carries the tag "mcp-lab".
#   * A guest is touched only if ALL of these hold (lab_guard): VMID inside the
#     range; guest exists on this node; member of the lab pool; tag mcp-lab
#     present in its config. setup checks an existing lab guest once, when it
#     starts completing it; teardown re-reads and re-checks the guest right
#     before each of stop, unprotect and destroy.
#   * setup refuses if any VMID in the range belongs to something else.
#   * No rm -rf anywhere. Secret files are removed one by one, by exact name,
#     inside a directory that is checked first.
#   * Nothing is downloaded except, on request, the Alpine LXC template via
#     pveam. No curl, no pipe to a shell, no network service is started.
#   * The guests have no network interface at all, no PCI/USB, 64-256 MB RAM.
#   * Token secrets go straight from pveum into 0600 files. They are never
#     printed, never passed on a command line, never logged (tracing with
#     "bash -x" is switched off for that reason).
#   * "export" is the one command that writes a secret to standard output, for
#     "proxmox-mcp token import --from bundle" at the other end of "ssh -T". It
#     refuses a terminal and a file, writes with the builtin printf only and makes no
#     temporary file.
#
# Which guests can answer an ACPI/graceful shutdown (be honest about it):
#   * VMs created here have a blank disk and no operating system. SeaBIOS
#     stops at "no bootable device" and nothing in the guest handles the ACPI
#     power-button event, so "qm shutdown" on them WILL time out. Only a hard
#     stop works. That is deliberate: it exercises the timeout path of
#     pve_shutdown_vm and the forced-stop path. A running VM with no OS is
#     NOT a test of graceful shutdown.
#   * If you pass --iso (an ISO you already have on a storage; this script
#     never downloads one) the running VM boots it. Whether that ISO's live
#     system handles the power button (needs acpid) depends on the ISO and is
#     not verified here.
#   * The Alpine containers run a real init. "pct shutdown" is expected to
#     work on them (init receives the halt signal), but this is not verified
#     on a real node either.
#
# Plain bash, no external tools beyond the PVE CLIs, perl (always present on
# PVE; used only to parse JSON) and coreutils.

set -euo pipefail
# Never trace: token secrets pass through shell variables, and "bash -x" or an
# exported SHELLOPTS=xtrace would print them to stderr. Use --dry-run to see the plan.
set +o xtrace
set +o verbose

# ----------------------------------------------------------------- constants
readonly TAG="mcp-lab"
readonly MARK="proxmox-mcp test lab (pve-lab.sh) disposable"
readonly ROLE_NODE="MCPLabNodeAudit"
readonly ROLE_STORAGE="MCPLabStorageAudit"
readonly ROLE_READ="MCPLabGuestRead"
readonly ROLE_LIFECYCLE="MCPLabGuestLifecycle"
readonly ROLE_DESTRUCTIVE="MCPLabGuestDestructive"
# Without Pool.Audit Proxmox does not say which pool a guest is in, and a server
# with allowed_pools refuses to start (T-162). Unlike the roles above this is the
# setup guide's own name, so one that differs is never modified or deleted here.
readonly ROLE_POOL="MCPPoolAudit"
readonly TIERS=(read lifecycle destructive)
# PVE caps snapshot names at 40 characters; this one is exactly 40.
readonly LONG_SNAP="longsnap-0123456789abcdefghijklmnopqrstu"
readonly DEFAULT_SECRETS_DIR="/root/mcp-lab-secrets"
# setup tightens a loose secrets directory only if it has this name.
readonly DEDICATED_DIR_NAME="mcp-lab-secrets"
# Written into each intent file; export and teardown accept only files with it.
readonly ISSUER="pve-lab.sh"
# The bundle of "proxmox-mcp token import --from bundle" (at most 16 KiB).
readonly BUNDLE_HEADER="PROXMOX-MCP-BUNDLE 1"
readonly BUNDLE_MAX=16384

# Guest table: offset|kind|name|power|protection|snapshots
# kind: vm or ct. power: wanted state after setup. snapshots: comma list of
# name or name:ram (":ram" = include RAM state, VMs only).
readonly GUESTS=(
    "0|vm|lab-vm-stopped|stopped|0|"
    "1|vm|lab-vm-running|running|0|"
    "2|vm|lab-vm-protected|stopped|1|"
    "3|vm|lab-vm-snap-ram|stopped|0|ram:ram"
    "4|vm|lab-vm-snap-noram|stopped|0|plain"
    "5|vm|lab-vm-longsnap|stopped|0|${LONG_SNAP}"
    "10|ct|lab-ct-stopped|stopped|0|"
    "11|ct|lab-ct-running|running|0|"
    "12|ct|lab-ct-protected|stopped|1|"
    "13|ct|lab-ct-snap-stopped|stopped|0|plain"
    "14|ct|lab-ct-snap-running|running|0|plain"
)
readonly MIN_RANGE=15

# ------------------------------------------------------------------ settings
POOL="${PVE_LAB_POOL:-mcp-lab}"
RANGE="${PVE_LAB_RANGE:-9100-9199}"
NODE="${PVE_LAB_NODE:-}"
STORAGE="${PVE_LAB_STORAGE:-local-lvm}"
TPL_STORAGE="${PVE_LAB_TEMPLATE_STORAGE:-local}"
SECRETS_DIR="${PVE_LAB_SECRETS_DIR:-$DEFAULT_SECRETS_DIR}"
CA_FILE="${PVE_LAB_CA_FILE:-/etc/pve/pve-root-ca.pem}"
TIER=""
LAB_USER="${PVE_LAB_USER:-mcp-lab@pve}"
TOKEN_DAYS="${PVE_LAB_TOKEN_DAYS:-30}"
DISK_FORMAT="${PVE_LAB_DISK_FORMAT:-}"
TEMPLATE="${PVE_LAB_TEMPLATE:-}"
ISO="${PVE_LAB_ISO:-}"
DRY_RUN=0
ASSUME_YES=0
NO_LXC=0
DOWNLOAD_TEMPLATE=0
CMD=""
RANGE_LO=0
RANGE_HI=0
CLUSTERED=0
FAILS=0
GUARD_REASON=""
TEMPLATE_VOLID=""
HOST_ARCH=""
DISK_OPTS=""

declare -A G_TYPE=() G_NODE=() G_STATUS=() G_NAME=() G_POOL=()
declare -A INTENT=()

# ------------------------------------------------------------------- output
log() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

print_cmd() {
    printf '%q ' "$@"
    printf '\n'
}

# run CMD...: every mutating command goes through here (or run_soft).
run() {
    if ((DRY_RUN)); then
        printf '[dry-run] '
        print_cmd "$@"
        return 0
    fi
    printf '+ '
    print_cmd "$@"
    "$@"
}

# run_soft CMD...: like run, but a failure is counted and reported, not fatal.
run_soft() {
    local rc=0
    run "$@" || rc=$?
    if ((rc != 0)); then
        warn "command failed (exit ${rc}): $*"
        FAILS=$((FAILS + 1))
    fi
    return 0
}

confirm() {
    local prompt=$1 ans=""
    if ((ASSUME_YES)); then
        return 0
    fi
    printf '%s Type "yes" to continue: ' "$prompt" >&2
    read -r ans || ans=""
    [[ $ans == "yes" ]]
}

usage() {
    cat <<'EOF'
Usage: pve-lab.sh COMMAND [OPTIONS]

Commands:
  setup       create the lab (idempotent: safe to re-run)
  status      show what exists (read-only)
  teardown    remove exactly what setup created, after confirmation
  export      write the token of --tier T as a bundle to standard output, for
              "proxmox-mcp token import --from bundle"; never to a terminal or a file

Options (environment variable in brackets):
  --tier TIER            export only: read, lifecycle or destructive
  --dry-run              print mutating commands, run none of them
  --yes                  do not ask for confirmation (does not allow a download)
  --pool NAME            pool for everything               [PVE_LAB_POOL, mcp-lab]
  --range LO-HI          VMID range, at least 15 wide      [PVE_LAB_RANGE, 9100-9199]
  --node NAME            this node's name                  [PVE_LAB_NODE, hostname -s]
  --storage ID           storage for guest disks           [PVE_LAB_STORAGE, local-lvm]
  --disk-format FMT      append ",format=FMT" to VM disks  [PVE_LAB_DISK_FORMAT]
  --template-storage ID  where the Alpine template lives   [PVE_LAB_TEMPLATE_STORAGE, local]
  --template VOLID       use this template volume          [PVE_LAB_TEMPLATE]
  --download-template    allow "pveam download" of Alpine  (the only download)
  --no-lxc               create no containers
  --iso VOLID            attach an ISO you already have to the running VM [PVE_LAB_ISO]
  --user USERID          service user                      [PVE_LAB_USER, mcp-lab@pve]
  --token-days N         token lifetime in days            [PVE_LAB_TOKEN_DAYS, 30]
  --secrets-dir DIR      token secret files (0700)         [PVE_LAB_SECRETS_DIR, /root/mcp-lab-secrets]
                         export also reads                 [PVE_LAB_CA_FILE, /etc/pve/pve-root-ca.pem]
  -h, --help             this text
EOF
}

# --------------------------------------------------------------- validation
valid_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$ ]]; }

parse_args() {
    (($# > 0)) || {
        usage >&2
        exit 2
    }
    while (($# > 0)); do
        case $1 in
        setup | status | teardown | export)
            [[ -z $CMD ]] || die "more than one command given"
            CMD=$1
            ;;
        --dry-run) DRY_RUN=1 ;;
        --yes) ASSUME_YES=1 ;;
        --no-lxc) NO_LXC=1 ;;
        --download-template) DOWNLOAD_TEMPLATE=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        --pool | --range | --node | --storage | --disk-format | --template-storage | \
            --template | --iso | --user | --token-days | --secrets-dir | --tier)
            (($# >= 2)) || die "option $1 needs a value"
            case $1 in
            --pool) POOL=$2 ;;
            --range) RANGE=$2 ;;
            --node) NODE=$2 ;;
            --storage) STORAGE=$2 ;;
            --disk-format) DISK_FORMAT=$2 ;;
            --template-storage) TPL_STORAGE=$2 ;;
            --template) TEMPLATE=$2 ;;
            --iso) ISO=$2 ;;
            --user) LAB_USER=$2 ;;
            --token-days) TOKEN_DAYS=$2 ;;
            --secrets-dir) SECRETS_DIR=$2 ;;
            --tier) TIER=$2 ;;
            *) die "internal error: option $1" ;;
            esac
            shift
            ;;
        *) die "unknown argument: $1 (see --help)" ;;
        esac
        shift
    done
    [[ -n $CMD ]] || die "no command given (setup, status, teardown or export)"
    if [[ $CMD == export ]]; then
        case $TIER in
        read | lifecycle | destructive) ;;
        *) die "export needs --tier read, lifecycle or destructive" ;;
        esac
        ((!DRY_RUN)) || die "export changes nothing and has no --dry-run"
    elif [[ -n $TIER ]]; then
        die "--tier is only for export"
    fi
    validate_settings
}

validate_settings() {
    valid_name "$POOL" || die "invalid pool name: ${POOL}"
    [[ $RANGE =~ ^([0-9]{3,9})-([0-9]{3,9})$ ]] || die "invalid range (want LO-HI): ${RANGE}"
    RANGE_LO=$((10#${BASH_REMATCH[1]}))
    RANGE_HI=$((10#${BASH_REMATCH[2]}))
    ((RANGE_LO >= 100 && RANGE_HI <= 999999999)) || die "range must lie within 100-999999999"
    ((RANGE_HI - RANGE_LO + 1 >= MIN_RANGE)) || die "range must hold at least ${MIN_RANGE} VMIDs"
    ((RANGE_HI - RANGE_LO + 1 <= 1000)) || die "range larger than 1000 VMIDs refused"
    [[ -z $NODE ]] || valid_name "$NODE" || die "invalid node name: ${NODE}"
    valid_name "$STORAGE" || die "invalid storage id: ${STORAGE}"
    valid_name "$TPL_STORAGE" || die "invalid template storage id: ${TPL_STORAGE}"
    [[ $LAB_USER =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,30}@pve$ ]] ||
        die "user must look like name@pve (the pve realm): ${LAB_USER}"
    [[ $TOKEN_DAYS =~ ^[0-9]{1,4}$ ]] || die "invalid --token-days"
    TOKEN_DAYS=$((10#$TOKEN_DAYS))
    ((TOKEN_DAYS >= 1)) || die "invalid --token-days"
    [[ -z $DISK_FORMAT || $DISK_FORMAT =~ ^(raw|qcow2|vmdk)$ ]] || die "invalid disk format"
    [[ -z $DISK_FORMAT ]] || DISK_OPTS=",format=${DISK_FORMAT}"
    [[ -z $TEMPLATE || $TEMPLATE =~ ^[A-Za-z0-9_.-]+:vztmpl/alpine-[A-Za-z0-9_.+-]+$ ]] ||
        die "template must be an Alpine volume like local:vztmpl/alpine-3.20-default_x_amd64.tar.xz"
    [[ -z $ISO || $ISO =~ ^[A-Za-z0-9_.-]+:iso/[A-Za-z0-9_.+-]+\.iso$ ]] ||
        die "invalid ISO volume id: ${ISO}"
    [[ $SECRETS_DIR == /* && $SECRETS_DIR != "/" && $SECRETS_DIR =~ ^[A-Za-z0-9_./-]+$ ]] ||
        die "secrets dir must be an absolute path of plain characters, not /"
    # Canonical form only: no "//", no trailing "/", no "." or ".." or hidden
    # component. Otherwise "/root/" or "/root/.ssh" would slip past the list below.
    if [[ $SECRETS_DIR == *//* || $SECRETS_DIR == */ || $SECRETS_DIR == */.* ]]; then
        die "secrets dir must be a plain canonical path (no //, trailing /, . .. or hidden components): ${SECRETS_DIR}"
    fi
    case $SECRETS_DIR in
    /etc/pve | /etc/pve/* | /proc/* | /sys/* | /dev/* | /boot/* | /usr/* | /bin/* | /sbin/* | /lib/*)
        die "secrets dir must be a dedicated directory, not ${SECRETS_DIR}"
        ;;
    *) ;;
    esac
    case $SECRETS_DIR in
    /bin | /boot | /dev | /etc | /home | /lib | /proc | /root | /run | /sbin | /sys | /usr | /var | /tmp)
        die "secrets dir must be a dedicated directory, not ${SECRETS_DIR}"
        ;;
    *) ;;
    esac
}

in_range() { [[ $1 =~ ^[0-9]+$ ]] && ((10#$1 >= RANGE_LO && 10#$1 <= RANGE_HI)); }

# has_line TEXT LINE: true if LINE is one of the lines of TEXT (no pipe, so no SIGPIPE race).
has_line() { grep -Fxq -- "$2" <<<"$1"; }

# state_word EXISTS ISLAB: words for the status output.
state_word() {
    if (($1 == 0)); then
        printf 'absent'
    elif (($2 == 1)); then
        printf 'present (lab)'
    else
        printf 'present, NOT created by the lab'
    fi
}

# ---------------------------------------------------------------- JSON (perl)
# json_rows FIELD...: stdin is a JSON array of objects; prints the fields of
# each object joined by "|", with anything outside a safe character set
# replaced by "?" (names and comments are untrusted text).
json_rows() {
    # shellcheck disable=SC2016  # the single quotes hold perl code, not shell
    perl -MJSON::PP -e '
        local $/; my $d = decode_json(<STDIN>);
        die "not an array\n" unless ref $d eq "ARRAY";
        for my $r (@$d) {
            next unless ref $r eq "HASH";
            print join("|", map {
                my $v = $r->{$_}; $v = "" unless defined $v && !ref $v;
                $v =~ s/[^A-Za-z0-9._:\/@!;,=() -]/?/g; $v } @ARGV), "\n";
        }' -- "$@"
}

# ----------------------------------------------------------------- preflight
need_tools() {
    local t
    for t in qm pct pveum pvesh pveam perl; do
        command -v "$t" >/dev/null 2>&1 || die "required command not found: ${t} (run this on a Proxmox VE node)"
    done
}

require_root() {
    if [[ ${PVE_LAB_SKIP_ROOT_CHECK:-0} != "1" && ${EUID} -ne 0 ]]; then
        die "run as root on a Proxmox VE node"
    fi
}

preflight() {
    require_root
    need_tools
    local out
    if [[ -z $NODE ]]; then
        NODE=$(hostname -s) || die "cannot determine the node name; use --node"
        valid_name "$NODE" || die "invalid node name from hostname: ${NODE}"
    fi
    out=$(pvesh get /nodes --output-format json) || die "cannot list nodes (is this a PVE node?)"
    has_line "$(printf '%s' "$out" | json_rows node)" "$NODE" ||
        die "node ${NODE} not found in this cluster"
    out=$(pvesh get /cluster/status --output-format json) || die "cannot read cluster status"
    CLUSTERED=0
    if has_line "$(printf '%s' "$out" | json_rows type)" cluster; then
        CLUSTERED=1
    fi
}

# The lab takes snapshots, so refuse before anything is made on a storage that
# cannot (it would otherwise stop half-way, at the first snapshot).
check_snapshots() {
    local type=$1 hint="pass --storage ID with an LVM-thin, ZFS, btrfs or Ceph RBD storage"
    case $type in
    lvmthin | zfspool | rbd | btrfs) ;;
    dir | nfs | cifs | glusterfs | cephfs)
        ((NO_LXC)) ||
            die "storage ${STORAGE} is of type ${type}, which cannot snapshot containers: ${hint} (or use --no-lxc --disk-format qcow2)"
        [[ $DISK_FORMAT == qcow2 ]] ||
            die "storage ${STORAGE} is of type ${type}, where only qcow2 disks can be snapshotted: add --disk-format qcow2, or ${hint}"
        ;;
    lvm | iscsi | iscsidirect)
        die "storage ${STORAGE} is of type ${type}, which cannot take the lab's snapshots: ${hint}"
        ;;
    *) warn "cannot tell whether storage ${STORAGE} (type ${type:-unknown}) can take snapshots; setup may stop half-way" ;;
    esac
}

check_storage() {
    local out rows line content type found=0 found_type="" names=""
    out=$(pvesh get /storage --output-format json) || die "cannot list storages"
    rows=$(printf '%s' "$out" | json_rows storage content type)
    while IFS='|' read -r line content type; do
        names+="${names:+, }${line}"
        if [[ $line == "$STORAGE" ]]; then
            found=1
            found_type=$type
            [[ ",${content}," == *,images,* ]] || die "storage ${STORAGE} does not hold VM disks (content: ${content}); pass --storage ID"
            [[ ",${content}," == *,rootdir,* ]] || ((NO_LXC)) ||
                die "storage ${STORAGE} does not hold container volumes; pass --storage ID or use --no-lxc"
        fi
    done <<<"$rows"
    ((found)) ||
        die "storage ${STORAGE} not found; pass --storage ID (or set PVE_LAB_STORAGE). The default local-lvm does not exist on Proxmox VE installed on Debian. Storages here: ${names:-none}"
    check_snapshots "$found_type"
}

# ------------------------------------------------------------ guest inventory
load_guests() {
    local out rows id type node status name pool
    G_TYPE=()
    G_NODE=()
    G_STATUS=()
    G_NAME=()
    G_POOL=()
    out=$(pvesh get /cluster/resources --type vm --output-format json) || die "cannot list guests"
    rows=$(printf '%s' "$out" | json_rows vmid type node status name pool)
    while IFS='|' read -r id type node status name pool; do
        [[ $id =~ ^[0-9]+$ ]] || continue
        [[ $type == qemu || $type == lxc ]] || continue
        id=$((10#$id))
        G_TYPE[$id]=$type
        G_NODE[$id]=$node
        G_STATUS[$id]=$status
        G_NAME[$id]=$name
        G_POOL[$id]=$pool
    done <<<"$rows"
}

guest_cmd() {
    case ${G_TYPE[$1]:-} in
    qemu) printf 'qm' ;;
    lxc) printf 'pct' ;;
    *) return 1 ;;
    esac
}

# guest_tag_ok ID: true if the guest's config lists the tag exactly.
guest_tag_ok() {
    local cmd conf tags t
    cmd=$(guest_cmd "$1") || return 1
    conf=$("$cmd" config "$1" 2>/dev/null) || return 1
    tags=$(printf '%s\n' "$conf" | sed -n 's/^tags:[[:space:]]*//p' | head -n 1)
    local -a arr=()
    IFS=';, ' read -ra arr <<<"$tags"
    for t in "${arr[@]}"; do
        [[ $t == "$TAG" ]] && return 0
    done
    return 1
}

# guest_conf_value ID KEY: print the value of KEY in the guest's config.
guest_conf_value() {
    local cmd
    cmd=$(guest_cmd "$1") || return 1
    "$cmd" config "$1" 2>/dev/null | sed -n "s/^$2:[[:space:]]*//p" | head -n 1
}

# lab_guard ID: succeed only for a guest that belongs to this lab. On failure
# GUARD_REASON says why. Called before every command that changes a guest.
lab_guard() {
    local id=$1
    GUARD_REASON=""
    if ! in_range "$id"; then
        GUARD_REASON="VMID outside the lab range ${RANGE}"
        return 1
    fi
    if [[ -z ${G_TYPE[$id]:-} ]]; then
        GUARD_REASON="no such guest"
        return 1
    fi
    if [[ ${G_NODE[$id]} != "$NODE" ]]; then
        GUARD_REASON="guest is on node ${G_NODE[$id]}, not ${NODE}"
        return 1
    fi
    if [[ ${G_POOL[$id]} != "$POOL" ]]; then
        GUARD_REASON="not in pool ${POOL}"
        return 1
    fi
    if ! guest_tag_ok "$id"; then
        GUARD_REASON="lacks the tag ${TAG}"
        return 1
    fi
    return 0
}

# ----------------------------------------------------------- access-control state
USER_EXISTS=0
USER_IS_LAB=0
POOL_EXISTS=0
POOL_IS_LAB=0

load_access_state() {
    local out rows id comment
    USER_EXISTS=0
    USER_IS_LAB=0
    POOL_EXISTS=0
    POOL_IS_LAB=0
    out=$(pveum user list --output-format json) || die "cannot list users"
    rows=$(printf '%s' "$out" | json_rows userid comment)
    while IFS='|' read -r id comment; do
        if [[ $id == "$LAB_USER" ]]; then
            USER_EXISTS=1
            [[ $comment == "$MARK" ]] && USER_IS_LAB=1
        fi
    done <<<"$rows"
    out=$(pvesh get /pools --output-format json) || die "cannot list pools"
    rows=$(printf '%s' "$out" | json_rows poolid comment)
    while IFS='|' read -r id comment; do
        if [[ $id == "$POOL" ]]; then
            POOL_EXISTS=1
            [[ $comment == "$MARK" ]] && POOL_IS_LAB=1
        fi
    done <<<"$rows"
    return 0
}

role_privs() {
    case $1 in
    "$ROLE_POOL") printf 'Pool.Audit' ;;
    "$ROLE_NODE") printf 'Sys.Audit' ;;
    "$ROLE_STORAGE") printf 'Datastore.Audit' ;;
    "$ROLE_READ") printf 'VM.Audit' ;;
    "$ROLE_LIFECYCLE") printf 'VM.Audit,VM.PowerMgmt,VM.Snapshot' ;;
    "$ROLE_DESTRUCTIVE")
        printf 'VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback,VM.Allocate,VM.Config.Options,VM.Config.CPU,VM.Config.Memory'
        ;;
    *) return 1 ;;
    esac
}

ALL_ROLES=("$ROLE_POOL" "$ROLE_NODE" "$ROLE_STORAGE" "$ROLE_READ" "$ROLE_LIFECYCLE" "$ROLE_DESTRUCTIVE")

tier_role() {
    case $1 in
    read) printf '%s' "$ROLE_READ" ;;
    lifecycle) printf '%s' "$ROLE_LIFECYCLE" ;;
    destructive) printf '%s' "$ROLE_DESTRUCTIVE" ;;
    *) return 1 ;;
    esac
}

tier_privs() {
    case $1 in
    read) printf 'VM.Audit Pool.Audit Sys.Audit Datastore.Audit' ;;
    lifecycle) printf 'VM.Audit Pool.Audit Sys.Audit Datastore.Audit VM.PowerMgmt VM.Snapshot' ;;
    destructive)
        printf 'VM.Audit Pool.Audit Sys.Audit Datastore.Audit VM.PowerMgmt VM.Snapshot VM.Snapshot.Rollback VM.Allocate VM.Config.Options VM.Config.CPU VM.Config.Memory'
        ;;
    *) return 1 ;;
    esac
}

# acl_plan: one line per ACL, "path|--users or --tokens|ugid|role". Exactly the
# layout of docs/PROXMOX_SETUP.md section 6: guest role and MCPPoolAudit on the
# pool, Sys.Audit only on the node, Datastore.Audit only on the storage; never on
# /vms or /pool.
acl_plan() {
    local tier
    printf '%s\n' "/pool/${POOL}|--users|${LAB_USER}|${ROLE_DESTRUCTIVE}"
    printf '%s\n' "/pool/${POOL}|--users|${LAB_USER}|${ROLE_POOL}"
    printf '%s\n' "/nodes/${NODE}|--users|${LAB_USER}|${ROLE_NODE}"
    printf '%s\n' "/storage/${STORAGE}|--users|${LAB_USER}|${ROLE_STORAGE}"
    for tier in "${TIERS[@]}"; do
        printf '%s\n' "/pool/${POOL}|--tokens|${LAB_USER}!${tier}|$(tier_role "$tier")"
        printf '%s\n' "/pool/${POOL}|--tokens|${LAB_USER}!${tier}|${ROLE_POOL}"
        printf '%s\n' "/nodes/${NODE}|--tokens|${LAB_USER}!${tier}|${ROLE_NODE}"
        printf '%s\n' "/storage/${STORAGE}|--tokens|${LAB_USER}!${tier}|${ROLE_STORAGE}"
    done
}

secret_file() { printf '%s/token-%s.secret' "$SECRETS_DIR" "$1"; }
intent_file() { printf '%s/%s.intent' "$SECRETS_DIR" "$1"; }

# check_own_file FILE: a regular file of the running user, mode 0600 or 0400.
check_own_file() {
    local f=$1 mode
    [[ ! -L $f && -f $f ]] || die "${f} is a symlink or not a regular file; refusing"
    [[ $(stat -c '%u' -- "$f") == "$EUID" ]] ||
        die "${f} is not owned by the user running this script; remove it"
    mode=$(stat -c '%a' -- "$f")
    [[ $mode == 600 || $mode == 400 ]] || die "${f} must have mode 0600 (chmod 600 ${f})"
}

# load_intent FILE: fill INTENT from a file in the form write_intent gives it.
# Returns 1 on any other line.
load_intent() {
    local line re='^([a-z_]+) = \[?"([A-Za-z0-9._@!-]+)"\]?$'
    INTENT=()
    while IFS= read -r line; do
        [[ $line =~ $re ]] || return 1
        INTENT[${BASH_REMATCH[1]}]=${BASH_REMATCH[2]}
    done <"$1"
}

# expiry_date EPOCH: the UTC date as YYYY-MM-DD; nothing for never or unknown.
expiry_date() {
    [[ $1 =~ ^[1-9][0-9]{0,10}$ ]] || return 0
    date -u -d "@$1" +%F
}

# fingerprint FILE: the 8 hex digits proxmox-mcp shows for this secret
# (auth.secret_fingerprint); "-" unless the file holds a token secret.
fingerprint() {
    local value digest
    value=$(<"$1")
    value=${value%$'\r'}
    if [[ ! $value =~ ^[0-9A-Fa-f-]{36}$ ]]; then
        printf '%s' -
        return 0
    fi
    digest=$({
        printf 'proxmox-mcp fp v1\n'
        printf '%s' "$value"
    } | sha256sum)
    printf '%s' "${digest:0:8}"
}

# --------------------------------------------------------------- guest helpers
guest_vmid() { printf '%s' "$((RANGE_LO + $1))"; }

# status_of ID TYPE: "running" or "stopped" etc., from qm/pct status.
status_of() {
    local cmd=qm
    [[ $2 == lxc ]] && cmd=pct
    "$cmd" status "$1" 2>/dev/null | sed -n 's/^status:[[:space:]]*//p' | head -n 1
}

snapshot_names() {
    local kind=qemu out
    [[ $2 == lxc ]] && kind=lxc
    out=$(pvesh get "/nodes/${NODE}/${kind}/${1}/snapshot" --output-format json) || return 1
    printf '%s' "$out" | json_rows name
}

create_vm() {
    local id=$1 name=$2 mem=64
    local -a boot_args=()
    if [[ $name == lab-vm-running && -n $ISO ]]; then
        mem=256
        boot_args=(--ide2 "${ISO},media=cdrom" --boot "order=ide2;scsi0")
    else
        boot_args=(--boot "order=scsi0")
    fi
    # No --net0: the guest has no NIC and cannot reach any network.
    run qm create "$id" --name "$name" --memory "$mem" --cores 1 --ostype l26 \
        --scsihw virtio-scsi-single --scsi0 "${STORAGE}:1${DISK_OPTS}" "${boot_args[@]}" \
        --tags "$TAG" --pool "$POOL" --description "$MARK" --onboot 0
}

create_ct() {
    local id=$1 name=$2
    # No --net0: the container has only the loopback interface.
    run pct create "$id" "$TEMPLATE_VOLID" --hostname "$name" --memory 64 --swap 0 --cores 1 \
        --rootfs "${STORAGE}:1" --unprivileged 1 --tags "$TAG" --pool "$POOL" \
        --description "$MARK" --onboot 0
}

# check_ct_arch ID: the container's architecture (pct config) must be the host's.
check_ct_arch() {
    local id=$1 arch conf
    # An unreadable config must stop the run: an empty answer would otherwise
    # pass as the amd64 default on an amd64 host.
    conf=$(pct config "$id" 2>/dev/null) || die "cannot read the configuration of container ${id}; nothing was started"
    arch=$(sed -n '/^arch:/{s/^arch:[[:space:]]*//p;q}' <<<"$conf")
    # Proxmox treats a missing arch line as the default, amd64.
    if [[ -z $arch && $HOST_ARCH == amd64 ]]; then arch=amd64; fi
    arch=${arch//[^A-Za-z0-9_-]/?}
    if [[ $arch != "$HOST_ARCH" ]]; then
        die "container ${id} has architecture '${arch:-unknown}' but this host is ${HOST_ARCH}; it cannot start. Nothing was started. Run teardown, then use a template for ${HOST_ARCH} (--template VOLID)"
    fi
}

ensure_guest() {
    local spec=$1 off kind name power prot snaps id gtype cmd existing=0 st snap sname ram
    local -a snap_list=()
    IFS='|' read -r off kind name power prot snaps <<<"$spec"
    id=$(guest_vmid "$off")
    gtype=qemu
    cmd=qm
    if [[ $kind == ct ]]; then
        gtype=lxc
        cmd=pct
        if ((NO_LXC)); then return 0; fi
    fi
    if [[ -n ${G_TYPE[$id]:-} ]]; then
        lab_guard "$id" || die "VMID ${id} exists and is not part of the lab (${GUARD_REASON})"
        existing=1
        log "guest ${id} (${name}) exists, completing it if needed"
    else
        if [[ $kind == vm ]]; then create_vm "$id" "$name"; else create_ct "$id" "$name"; fi
    fi

    # A container of the wrong architecture is created fine and then fails to
    # start; stop here, before anything is started.
    if [[ $kind == ct ]] && ((existing || !DRY_RUN)); then check_ct_arch "$id"; fi

    # Current power state (a guest created just now is stopped).
    st=""
    if ((existing)); then st=$(status_of "$id" "$gtype"); fi

    # Power state first: a guest that should run is started before it is
    # snapshotted, so "snapshot of a running guest" is what gets tested. Only
    # ever raise a guest; never stop one that someone started on purpose.
    if [[ $power == running && $st != running ]]; then
        run "$cmd" start "$id"
        st=running
    fi

    # Snapshots.
    if [[ -n $snaps ]]; then
        IFS=',' read -ra snap_list <<<"$snaps"
        local have=""
        if ((existing)); then have=$(snapshot_names "$id" "$gtype") || die "cannot list snapshots of ${id}"; fi
        for snap in "${snap_list[@]}"; do
            sname=${snap%%:*}
            ram=0
            [[ $snap == *:ram ]] && ram=1
            if has_line "$have" "$sname"; then continue; fi
            if ((ram)); then
                # A snapshot with RAM state needs a running VM. The guest has no
                # OS, but QEMU runs and saves its memory and device state.
                if [[ $st != running ]]; then run "$cmd" start "$id"; fi
                run "$cmd" snapshot "$id" "$sname" --vmstate 1 --description "$MARK (with RAM state)"
                if [[ $power == stopped ]]; then
                    run "$cmd" stop "$id"
                    st=stopped
                fi
            else
                run "$cmd" snapshot "$id" "$sname" --description "$MARK"
            fi
        done
    fi

    # Protection last (it blocks deletion, not snapshots).
    if [[ $prot == 1 ]]; then
        if ! ((existing)) || [[ $(guest_conf_value "$id" protection) != 1 ]]; then
            run "$cmd" set "$id" --protection 1
        fi
    fi
}

# ------------------------------------------------------------- LXC template
# detect_arch: the host's Debian architecture, which is also the architecture
# suffix of the matching LXC template ("..._amd64.tar.xz"). pveam lists
# templates of several architectures; a container made from the wrong one is
# created without complaint and then cannot start.
detect_arch() {
    local a
    [[ -z $HOST_ARCH ]] || return 0
    command -v dpkg >/dev/null 2>&1 || die "dpkg not found; cannot determine the host architecture"
    a=$(dpkg --print-architecture) || die "dpkg --print-architecture failed"
    case $a in
    amd64 | arm64 | riscv64) HOST_ARCH=$a ;;
    *) die "unsupported host architecture '${a//[^A-Za-z0-9_-]/?}' (expected amd64, arm64 or riscv64); use --no-lxc" ;;
    esac
}

# template_arch NAME: the architecture suffix of a template file or volume name.
template_arch() {
    local n=${1##*/}
    if [[ $n =~ _([a-z0-9]+)\.tar\.(xz|gz|zst)$ ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    fi
}

find_template() {
    local out
    out=$(pveam list "$TPL_STORAGE" 2>/dev/null) || return 0
    # Only templates built for this host; the newest of those.
    printf '%s\n' "$out" | awk '{print $1}' |
        grep -E "^${TPL_STORAGE}:vztmpl/alpine-[A-Za-z0-9_.+-]+_${HOST_ARCH}\.tar\.(xz|gz|zst)$" |
        sort -V | tail -n 1 || true
}

resolve_template() {
    local name="" ans="" out=""
    if ((NO_LXC)); then return 0; fi
    detect_arch
    if [[ -n $TEMPLATE ]]; then
        local tarch
        tarch=$(template_arch "$TEMPLATE")
        [[ -n $tarch ]] || die "cannot tell the architecture of template ${TEMPLATE} (expected a name ending in _${HOST_ARCH}.tar.xz)"
        [[ $tarch == "$HOST_ARCH" ]] ||
            die "template ${TEMPLATE} is for ${tarch} but this host is ${HOST_ARCH}; containers made from it cannot start"
        out=$(pveam list "${TEMPLATE%%:*}" 2>/dev/null | awk '{print $1}') || out=""
        has_line "$out" "$TEMPLATE" ||
            die "template ${TEMPLATE} not found (pveam list ${TEMPLATE%%:*})"
        TEMPLATE_VOLID=$TEMPLATE
        return 0
    fi
    TEMPLATE_VOLID=$(find_template)
    [[ -z $TEMPLATE_VOLID ]] || return 0
    log "No Alpine LXC template for ${HOST_ARCH} found on storage ${TPL_STORAGE}."
    if ((!DOWNLOAD_TEMPLATE)); then
        if ((DRY_RUN)); then
            log "[dry-run] would need --download-template (or a prompt answer) to run: pveam update; pveam download ${TPL_STORAGE} <latest alpine>"
            TEMPLATE_VOLID="${TPL_STORAGE}:vztmpl/alpine-<latest>"
            return 0
        fi
        if [[ -t 0 ]]; then
            printf 'Download the latest Alpine template with pveam (the only download this script does)? Type "yes": ' >&2
            read -r ans || ans=""
            [[ $ans == "yes" ]] || die "no Alpine template; use --template VOLID, --download-template or --no-lxc"
        else
            die "no Alpine template; use --template VOLID, --download-template or --no-lxc"
        fi
    fi
    run pveam update
    if ((DRY_RUN)); then
        TEMPLATE_VOLID="${TPL_STORAGE}:vztmpl/alpine-<latest>"
        return 0
    fi
    name=$(pveam available --section system | awk '{print $2}' |
        grep -E "^alpine-[0-9][A-Za-z0-9_.+-]*_${HOST_ARCH}\.tar\.(xz|gz|zst)$" |
        sort -V | tail -n 1 || true)
    [[ -n $name ]] || die "pveam lists no Alpine template for ${HOST_ARCH}"
    run pveam download "$TPL_STORAGE" "$name"
    TEMPLATE_VOLID="${TPL_STORAGE}:vztmpl/${name}"
}

check_iso() {
    [[ -n $ISO ]] || return 0
    local st=${ISO%%:*} out
    out=$(pvesh get "/nodes/${NODE}/storage/${st}/content" --content iso --output-format json) ||
        die "cannot list ISOs on ${st}"
    has_line "$(printf '%s' "$out" | json_rows volid)" "$ISO" || die "ISO ${ISO} not found"
}

# ------------------------------------------------------------ setup: overlap
# Refuse if the range holds anything that is not a lab guest. Prints which.
check_range_free() {
    local id bad=0 lines=""
    for id in "${!G_TYPE[@]}"; do
        in_range "$id" || continue
        if ! lab_guard "$id"; then
            bad=1
            lines+="  VMID ${id} (${G_TYPE[$id]}, '${G_NAME[$id]}', node ${G_NODE[$id]}): ${GUARD_REASON}"$'\n'
        fi
    done
    if ((bad)); then
        printf 'ERROR: the VMID range %s overlaps guests that are not part of the lab:\n%s' "$RANGE" "$lines" >&2
        if ((CLUSTERED)); then
            printf 'This node is part of a cluster; the range is checked cluster-wide.\n' >&2
        fi
        die "choose another --range or move those guests first; nothing was changed"
    fi
}

# shared_role_differs: true if MCPPoolAudit exists with other privileges than ours,
# so it is somebody else's.
shared_role_differs() {
    local out rows rid rp
    out=$(pveum role list --output-format json) || die "cannot list roles"
    rows=$(printf '%s' "$out" | json_rows roleid privs)
    while IFS='|' read -r rid rp; do
        if [[ $rid == "$ROLE_POOL" && $rp != "$(role_privs "$ROLE_POOL")" ]]; then
            return 0
        fi
    done <<<"$rows"
    return 1
}

# ----------------------------------------------------------------- setup steps
setup_roles() {
    local out rows role privs have_privs want_sorted have_sorted found rid rp
    out=$(pveum role list --output-format json) || die "cannot list roles"
    rows=$(printf '%s' "$out" | json_rows roleid privs)
    for role in "${ALL_ROLES[@]}"; do
        privs=$(role_privs "$role")
        found=0
        have_privs=""
        while IFS='|' read -r rid rp; do
            if [[ $rid == "$role" ]]; then
                found=1
                have_privs=$rp
            fi
        done <<<"$rows"
        if ((found)); then
            want_sorted=$(printf '%s' "$privs" | tr ',' '\n' | sort | tr '\n' ',')
            have_sorted=$(printf '%s' "$have_privs" | tr ',' '\n' | sort | tr '\n' ',')
            if [[ $want_sorted == "$have_sorted" ]]; then
                log "role ${role} exists with the right privileges"
            else
                # The name is lab-specific; it is ours to bring back to the documented set.
                warn "role ${role} exists with different privileges; resetting it to the documented set"
                run pveum role modify "$role" --privs "$privs"
            fi
        else
            run pveum role add "$role" --privs "$privs"
        fi
    done
}

setup_user_and_pool() {
    if ((USER_EXISTS)); then
        log "user ${LAB_USER} exists (created by this script)"
    else
        # No --password: the account cannot log in, only its tokens are used.
        run pveum user add "$LAB_USER" --comment "$MARK"
    fi
    if ((POOL_EXISTS)); then
        log "pool ${POOL} exists (created by this script)"
    else
        run pveum pool add "$POOL" --comment "$MARK"
    fi
}

# check_secrets_dir: the directory is there, is ours, is reached without a
# symlink and sits where nobody else can swap it. Changes nothing.
check_secrets_dir() {
    local parent=${SECRETS_DIR%/*} pmode
    [[ -n $parent ]] || parent=/
    if [[ -L $SECRETS_DIR ]]; then die "${SECRETS_DIR} is a symlink; refusing"; fi
    [[ $(readlink -f -- "$SECRETS_DIR") == "$SECRETS_DIR" ]] ||
        die "${SECRETS_DIR} goes through a symlink; give the real path"
    [[ -d $SECRETS_DIR ]] || die "${SECRETS_DIR} is not a directory (run setup first)"
    [[ $(stat -c '%u' -- "$SECRETS_DIR") == "$EUID" ]] ||
        die "${SECRETS_DIR} must be owned by the user running this script"
    # Nobody else may be able to swap the directory for a symlink or rename it.
    pmode=$(stat -c '%a' -- "$parent")
    (((8#$pmode & 8#002) == 0)) ||
        die "the parent directory ${parent} is world-writable (mode ${pmode}); use a dedicated directory under /root"
    (((8#$pmode & 8#020) == 0)) || [[ $(stat -c '%g' -- "$parent") == "$(id -g)" ]] ||
        die "the parent directory ${parent} is writable by a group other than yours (mode ${pmode})"
    [[ $(stat -c '%u' -- "$parent") == "$EUID" || $(stat -c '%u' -- "$parent") == 0 ]] ||
        die "the parent directory ${parent} is owned by someone else"
}

prepare_secrets_dir() {
    if ((DRY_RUN)); then return 0; fi
    local mode
    if [[ -L $SECRETS_DIR ]]; then die "${SECRETS_DIR} is a symlink; refusing"; fi
    [[ $(readlink -f -- "$SECRETS_DIR") == "$SECRETS_DIR" ]] ||
        die "${SECRETS_DIR} goes through a symlink; give the real path"
    if [[ -e $SECRETS_DIR && ! -d $SECRETS_DIR ]]; then die "${SECRETS_DIR} exists and is not a directory"; fi
    if [[ ! -d $SECRETS_DIR ]]; then
        install -d -m 0700 -- "$SECRETS_DIR"
    fi
    check_secrets_dir
    mode=$(stat -c '%a' -- "$SECRETS_DIR")
    [[ $mode != 700 ]] || return 0
    # Only a directory with the lab's own name is changed: it is nobody else's.
    [[ ${SECRETS_DIR##*/} == "$DEDICATED_DIR_NAME" ]] ||
        die "${SECRETS_DIR} must have mode 0700 (chmod 700 ${SECRETS_DIR})"
    # Five digits also clear the setuid and setgid bits of a directory.
    chmod 00700 -- "$SECRETS_DIR"
    [[ $(stat -c '%a' -- "$SECRETS_DIR") == 700 ]] || die "cannot set mode 0700 on ${SECRETS_DIR}"
    log "tightened ${SECRETS_DIR} from mode ${mode} to 700"
}

# write_secret FILE VALUE: 0600 from creation, atomic rename, no output.
write_secret() {
    local f=$1 tmp="$1.tmp.$$"
    rm -f -- "$tmp"
    (
        umask 077
        set -C # O_EXCL: never write through something already there
        printf '%s' "$2" >"$tmp"
    )
    chmod 0600 -- "$tmp"
    mv -fT -- "$tmp" "$f"
}

# write_intent TIER EXPIRES: what this token is meant for, for "proxmox-mcp
# doctor" and for export. Every value has passed validate_settings.
write_intent() {
    local body
    body="token_id = \"${LAB_USER}!$1\""$'\n'
    body+="tier = \"$1\""$'\n'
    body+="allowed_nodes = [\"${NODE}\"]"$'\n'
    body+="allowed_vmids = [\"${RANGE_LO}-${RANGE_HI}\"]"$'\n'
    body+="allowed_pools = [\"${POOL}\"]"$'\n'
    [[ -z $2 ]] || body+="expires = \"$2\""$'\n'
    body+="issued_by = \"${ISSUER}\""$'\n'
    write_secret "$(intent_file "$1")" "$body"
}

setup_tokens() {
    local tier out rows tid texp existing=0 file expire secret expires
    local -A tok=() tok_expire=()
    expire=$(date -d "+${TOKEN_DAYS} days" +%s) || die "cannot compute the token expiry"
    if ((USER_EXISTS)); then
        out=$(pveum user token list "$LAB_USER" --output-format json) || die "cannot list tokens"
        rows=$(printf '%s' "$out" | json_rows tokenid expire)
        while IFS='|' read -r tid texp; do
            if [[ -n $tid ]]; then
                tok[${tid##*!}]=1
                tok_expire[${tid##*!}]=$texp
            fi
        done <<<"$rows"
    fi
    for tier in "${TIERS[@]}"; do
        file=$(secret_file "$tier")
        existing=${tok[$tier]:-0}
        if ((existing)); then
            if [[ -f $file && ! -L $file && -s $file ]]; then
                log "token ${LAB_USER}!${tier} exists and its secret file is present; kept"
                if ((!DRY_RUN)); then
                    check_own_file "$file"
                    expires=$(expiry_date "${tok_expire[$tier]:-}")
                    write_intent "$tier" "$expires"
                fi
                continue
            fi
            warn "token ${LAB_USER}!${tier} exists but its secret file is missing; the secret cannot be read back, so the token is recreated"
            run pveum user token delete "$LAB_USER" "$tier"
        fi
        if ((DRY_RUN)); then
            printf '[dry-run] pveum user token add %q %q --privsep 1 --expire %q --comment %q  (secret would go to %s)\n' \
                "$LAB_USER" "$tier" "$expire" "$MARK" "$file"
            continue
        fi
        printf '+ pveum user token add %q %q --privsep 1 --expire %q --comment %q --output-format json  (output not shown: it holds the secret)\n' \
            "$LAB_USER" "$tier" "$expire" "$MARK"
        out=$(pveum user token add "$LAB_USER" "$tier" --privsep 1 --expire "$expire" \
            --comment "$MARK" --output-format json) || die "creating token ${tier} failed"
        # shellcheck disable=SC2016  # perl code, not shell
        # perl's stderr is dropped: its parse errors quote the start of the input.
        secret=$(printf '%s' "$out" | perl -MJSON::PP -e 'local $/; my $d = decode_json(<STDIN>); print $d->{value} // ""' 2>/dev/null) || secret=""
        out=""
        [[ $secret =~ ^[0-9A-Fa-f-]{36}$ ]] ||
            die "pveum returned unexpected output for token ${tier} (not shown, it may contain the secret); delete the token and retry"
        write_secret "$file" "$secret"
        secret=""
        log "secret for ${tier} written to ${file}"
        expires=$(expiry_date "$expire")
        write_intent "$tier" "$expires"
    done
}

setup_acls() {
    local path flag ugid role
    while IFS='|' read -r path flag ugid role; do
        run pveum acl modify "$path" "$flag" "$ugid" --roles "$role"
    done < <(acl_plan)
}

# verify_tier TIER: effective privileges of the token must be exactly the SR-35
# set, on exactly the lab paths. Prints problems; returns non-zero on any.
verify_tier() {
    local tier=$1 perms rows path priv expected bad=0 seen=" " p pool_audit=0
    local -a want=()
    expected=$(tier_privs "$tier")
    perms=$(pveum user token permissions "$LAB_USER" "$tier" --output-format json) ||
        {
            printf 'FAIL %s: pveum could not report permissions\n' "$tier" >&2
            return 1
        }
    # shellcheck disable=SC2016  # perl code, not shell
    rows=$(printf '%s' "$perms" | perl -MJSON::PP -e '
        local $/; my $d = decode_json(<STDIN>);
        die "not an object\n" unless ref $d eq "HASH";
        for my $path (sort keys %$d) {
            my $v = $d->{$path}; next unless ref $v eq "HASH";
            for my $priv (sort keys %$v) {
                (my $p = $path) =~ s/[^A-Za-z0-9._\/-]/?/g;
                (my $q = $priv) =~ s/[^A-Za-z0-9._-]/?/g;
                print "$p|$q\n";
            }
        }') || {
        printf 'FAIL %s: unparsable permissions output\n' "$tier" >&2
        return 1
    }
    while IFS='|' read -r path priv; do
        [[ -n $path ]] || continue
        if [[ " ${expected} " != *" ${priv} "* ]]; then
            printf 'FAIL %s: unexpected privilege %s on %s\n' "$tier" "$priv" "$path" >&2
            bad=1
            continue
        fi
        if [[ $priv == Pool.Audit && $path == "/pool/${POOL}" ]]; then pool_audit=1; fi
        case $priv in
        Sys.Audit)
            [[ $path == "/nodes/${NODE}" ]] || {
                printf 'FAIL %s: Sys.Audit on %s (only /nodes/%s allowed)\n' "$tier" "$path" "$NODE" >&2
                bad=1
            }
            ;;
        Datastore.Audit)
            [[ $path == "/storage/${STORAGE}" ]] || {
                printf 'FAIL %s: Datastore.Audit on %s (only /storage/%s allowed)\n' "$tier" "$path" "$STORAGE" >&2
                bad=1
            }
            ;;
        *)
            if [[ $path == "/pool/${POOL}" ]]; then
                :
            elif [[ $path =~ ^/vms/([0-9]+)$ ]] && in_range "${BASH_REMATCH[1]}"; then
                :
            else
                printf 'FAIL %s: %s on %s (guest privileges only on the pool or lab guests)\n' "$tier" "$priv" "$path" >&2
                bad=1
            fi
            ;;
        esac
        seen+="${priv} "
    done <<<"$rows"
    read -ra want <<<"$expected"
    for p in "${want[@]}"; do
        if [[ $seen != *" ${p} "* ]]; then
            printf 'FAIL %s: privilege %s is missing\n' "$tier" "$p" >&2
            bad=1
        fi
    done
    # On a member guest (/vms/<id>) alone it would not make Proxmox show the pool.
    if ((!pool_audit)); then
        printf 'FAIL %s: privilege Pool.Audit is missing on /pool/%s\n' "$tier" "$POOL" >&2
        bad=1
    fi
    if ((bad == 0)); then log "verified ${tier}: exactly ${expected// /, }"; fi
    return "$bad"
}

verify_all() {
    local tier bad=0
    if ((DRY_RUN)); then
        log "[dry-run] would verify each token with: pveum user token permissions ${LAB_USER} <tier>"
        return 0
    fi
    for tier in "${TIERS[@]}"; do
        verify_tier "$tier" || bad=1
    done
    return "$bad"
}

print_summary() {
    local tier self extra=""
    # The path is printed inside single quotes, so only plain characters.
    self=$(readlink -f -- "${BASH_SOURCE[0]}")
    [[ $self =~ ^[A-Za-z0-9_./-]+$ ]] || self=/path/to/pve-lab.sh
    [[ $SECRETS_DIR == "$DEFAULT_SECRETS_DIR" ]] || extra=" --secrets-dir ${SECRETS_DIR}"
    log ""
    log "Lab ready. Pool ${POOL}, VMIDs ${RANGE}, node ${NODE}, user ${LAB_USER}."
    log "Token secrets (mode 0600, one per tier; the secrets are not shown here):"
    for tier in "${TIERS[@]}"; do
        log "  ${tier}: $(secret_file "$tier")"
    done
    log ""
    log "To use a token, run ONE of these on the machine that runs proxmox-mcp."
    log "Replace PVEHOST with a name or address of this node that its certificate covers."
    log "Connect once by hand first and check the SSH host key; ssh may ask for the password."
    for tier in "${TIERS[@]}"; do
        log ""
        log "# ${tier}"
        log "ssh -T root@PVEHOST 'bash ${self} export --tier ${tier}${extra}' \\"
        log "  | proxmox-mcp token import --from bundle --name lab-${tier} --base-url https://PVEHOST:8006 \\"
        log "  && proxmox-mcp doctor --online --config ~/.config/proxmox-mcp/lab-${tier}.toml"
    done
    log ""
    log "Tear down with: $0 teardown"
}

# -------------------------------------------------------------------- commands
cmd_setup() {
    preflight
    check_storage
    check_iso
    load_guests
    load_access_state
    check_range_free
    if ((USER_EXISTS && !USER_IS_LAB)); then
        die "user ${LAB_USER} exists but was not created by this script; use --user for another name"
    fi
    if ((POOL_EXISTS && !POOL_IS_LAB)); then
        die "pool ${POOL} exists but was not created by this script; use --pool for another name"
    fi
    if shared_role_differs; then
        die "role ${ROLE_POOL} exists with privileges other than $(role_privs "$ROLE_POOL"); it is not changed by this script, fix or remove it first; nothing was changed"
    fi
    resolve_template

    log "Lab plan: node ${NODE}, pool ${POOL}, VMIDs ${RANGE}, storage ${STORAGE}"
    local spec off kind name gk
    for spec in "${GUESTS[@]}"; do
        IFS='|' read -r off kind name _ <<<"$spec"
        [[ $kind == ct && $NO_LXC -eq 1 ]] && continue
        log "  guest $(guest_vmid "$off")  ${kind}  ${name}"
    done
    log "  user ${LAB_USER}, roles ${ALL_ROLES[*]}, tokens read/lifecycle/destructive, secrets in ${SECRETS_DIR}"
    if ((CLUSTERED)); then
        warn "this node is part of a cluster: the user, roles, pool and ACLs are cluster-wide"
    fi
    if ((!DRY_RUN)); then
        confirm "Create the lab?" || die "aborted"
    fi

    prepare_secrets_dir
    setup_roles
    setup_user_and_pool
    # Containers first: their architecture is checked right after creation, so a
    # wrong-architecture template stops the setup before any guest is started.
    for kind in ct vm; do
        for spec in "${GUESTS[@]}"; do
            IFS='|' read -r _ gk _ <<<"$spec"
            if [[ $gk == "$kind" ]]; then ensure_guest "$spec"; fi
        done
    done
    setup_tokens
    setup_acls
    if verify_all; then
        if ((DRY_RUN)); then
            log ""
            log "Dry run: nothing was changed and no lab was made. Run setup without --dry-run to make it."
        else
            print_summary
        fi
    else
        die "a token has permissions other than the documented ones (see FAIL lines); the lab is left in place, run teardown to remove it"
    fi
}

cmd_status() {
    preflight
    load_guests
    load_access_state
    local id spec off kind name tier file intent mode fp expires seen=0 ids
    log "node ${NODE}  clustered: ${CLUSTERED}  pool ${POOL}  range ${RANGE}"
    log "user ${LAB_USER}: $(state_word "$USER_EXISTS" "$USER_IS_LAB")"
    log "pool ${POOL}: $(state_word "$POOL_EXISTS" "$POOL_IS_LAB")"
    printf '%-8s %-5s %-24s %-9s %s\n' VMID TYPE NAME STATE LAB-GUEST
    ids=$(printf '%s\n' "${!G_TYPE[@]}" | sort -n)
    while IFS= read -r id; do
        [[ -n $id ]] || continue
        if in_range "$id" || [[ ${G_POOL[$id]} == "$POOL" ]]; then
            seen=1
            if lab_guard "$id"; then
                printf '%-8s %-5s %-24s %-9s %s\n' "$id" "${G_TYPE[$id]}" "${G_NAME[$id]}" "${G_STATUS[$id]}" yes
            else
                printf '%-8s %-5s %-24s %-9s %s\n' "$id" "${G_TYPE[$id]}" "${G_NAME[$id]}" "${G_STATUS[$id]}" "NO: ${GUARD_REASON}"
            fi
        fi
    done <<<"$ids"
    ((seen)) || log "(no guests in the range or the pool)"
    for spec in "${GUESTS[@]}"; do
        IFS='|' read -r off kind name _ <<<"$spec"
        [[ -n ${G_TYPE[$(guest_vmid "$off")]:-} ]] || log "missing: $(guest_vmid "$off") ${name}"
    done
    for tier in "${TIERS[@]}"; do
        file=$(secret_file "$tier")
        intent=$(intent_file "$tier")
        if [[ -L $file ]]; then
            log "secret file ${file}: a symlink, not read"
        elif [[ -f $file ]]; then
            mode=$(stat -c '%a' -- "$file")
            fp=$(fingerprint "$file")
            expires=unknown
            if [[ -f $intent && ! -L $intent ]] && load_intent "$intent"; then
                expires=${INTENT[expires]:-unknown}
            fi
            log "secret file ${file}: present, mode ${mode}, fp=${fp}, expires=${expires}"
        else
            log "secret file ${file}: absent"
        fi
    done
}

# teardown ----------------------------------------------------------------
TD_GUESTS=()
TD_SKIPPED=()
TD_TOKENS=()
TD_ROLES=()
TD_ROLES_KEPT=()
TD_FILES=()
TD_ACLS=()

teardown_plan() {
    local id out rows tid role ugid rid ids keep apath aflag augid arole
    TD_ACLS=()
    TD_GUESTS=()
    TD_SKIPPED=()
    TD_TOKENS=()
    TD_ROLES=()
    TD_ROLES_KEPT=()
    TD_FILES=()
    ids=$(printf '%s\n' "${!G_TYPE[@]}" | sort -n)
    while IFS= read -r id; do
        [[ -n $id ]] || continue
        if in_range "$id" || [[ ${G_POOL[$id]} == "$POOL" ]]; then
            if lab_guard "$id"; then
                TD_GUESTS+=("$id")
            else
                TD_SKIPPED+=("${id} (${G_NAME[$id]}): ${GUARD_REASON}")
            fi
        fi
    done <<<"$ids"
    if ((USER_EXISTS && USER_IS_LAB)); then
        out=$(pveum user token list "$LAB_USER" --output-format json) || die "cannot list tokens"
        rows=$(printf '%s' "$out" | json_rows tokenid)
        while IFS= read -r tid; do
            [[ -n $tid ]] || continue
            tid=${tid##*!}
            if [[ $tid =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
                TD_TOKENS+=("$tid")
            else
                warn "token name '${tid}' of ${LAB_USER} is not a plain name; it is left for 'pveum user delete' to remove"
            fi
        done <<<"$rows"
    fi
    # Lab roles, unless an ACL entry of someone else uses them (or, for the
    # shared MCPPoolAudit name, unless its privileges are not the ones we set).
    out=$(pveum role list --output-format json) || die "cannot list roles"
    rows=$(printf '%s' "$out" | json_rows roleid)
    local acls
    acls=$(pveum acl list --output-format json) || die "cannot list ACLs"
    acls=$(printf '%s' "$acls" | json_rows ugid roleid path)
    # The ACL entries setup would have made that exist now (only these are deleted).
    while IFS='|' read -r apath aflag augid arole; do
        if grep -Fxq -- "${augid}|${arole}|${apath}" <<<"$acls"; then
            TD_ACLS+=("${apath}|${aflag}|${augid}|${arole}")
        fi
    done < <(acl_plan)
    for role in "${ALL_ROLES[@]}"; do
        # Not `printf | grep -q`: under pipefail, grep stopping at the match kills the writer.
        has_line "$rows" "$role" || continue
        keep=0
        while IFS='|' read -r ugid rid _; do
            [[ -n $rid ]] || continue
            if [[ ",${rid}," == *",${role},"* && $ugid != "$LAB_USER" && $ugid != "${LAB_USER}!"* ]]; then
                keep=1
            fi
        done <<<"$acls"
        if [[ $role == "$ROLE_POOL" ]] && shared_role_differs; then keep=1; fi
        if ((keep)); then TD_ROLES_KEPT+=("$role"); else TD_ROLES+=("$role"); fi
    done
    local tier f
    for tier in "${TIERS[@]}"; do
        f=$(secret_file "$tier")
        if [[ -f $f && ! -L $f ]]; then TD_FILES+=("$f"); fi
        # An intent file is removed only if this script wrote it.
        f=$(intent_file "$tier")
        if [[ -f $f && ! -L $f ]] && grep -Fxq -- "issued_by = \"${ISSUER}\"" "$f"; then
            TD_FILES+=("$f")
        fi
    done
}

# guard_fresh ID: re-read the guest list and re-check the guest. Called right
# before each command that changes a guest during teardown (the plan may be
# minutes old, and a stop can take a while).
guard_fresh() {
    load_guests
    if ! lab_guard "$1"; then
        warn "refusing to touch ${1}: ${GUARD_REASON}"
        FAILS=$((FAILS + 1))
        return 1
    fi
    return 0
}

# remove_guest ID: stop, unprotect, destroy. Re-checks lab_guard before each step.
# Plain "destroy": neither --destroy-unreferenced-disks (it would also delete
# leftover volumes that merely carry this VMID, possibly from a former real
# guest) nor --purge (it would edit backup, replication and HA configuration).
remove_guest() {
    local id=$1 cmd prot
    guard_fresh "$id" || return 0
    cmd=$(guest_cmd "$id")
    if [[ ${G_STATUS[$id]} == running ]]; then run_soft "$cmd" stop "$id"; fi
    prot=$(guest_conf_value "$id" protection || true)
    if [[ $prot == 1 ]]; then
        guard_fresh "$id" || return 0
        run_soft "$cmd" set "$id" --protection 0
    fi
    guard_fresh "$id" || return 0
    run_soft "$cmd" destroy "$id"
}

# remove_lab_file FILE: delete by exact name, only the lab's secret and intent files.
remove_lab_file() {
    local f=$1 tier known=0
    for tier in "${TIERS[@]}"; do
        if [[ $f == "$(secret_file "$tier")" || $f == "$(intent_file "$tier")" ]]; then
            known=1
        fi
    done
    if ! ((known)) || [[ -z $SECRETS_DIR || $SECRETS_DIR != /* ]]; then
        die "internal error: refusing to remove ${f}"
    fi
    [[ ! -L $f && -f $f ]] || return 0
    run rm -f -- "$f"
}

# ---------------------------------------------------------------------- export
# ca_blocks FILE: the certificate blocks of FILE and nothing else, so that no key
# or other text can leave with them.
ca_blocks() {
    local line inside=0 count=0
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        if ((inside)); then
            if [[ $line == "-----END CERTIFICATE-----" ]]; then
                inside=0
                count=$((count + 1))
            else
                [[ $line =~ ^[A-Za-z0-9+/=]+$ ]] || die "${1} is not a PEM certificate file"
            fi
            printf '%s\n' "$line"
        elif [[ $line == "-----BEGIN CERTIFICATE-----" ]]; then
            inside=1
            printf '%s\n' "$line"
        fi
    done <"$1"
    ((!inside && count > 0)) || die "${1} holds no complete certificate"
}

# The bundle goes to standard output and nowhere else; every message goes to
# standard error. The secret is in shell variables and builtins only.
cmd_export() {
    local LC_ALL=C file intent key secret body digest ca=""
    # Refuse before anything is read.
    [[ ! -t 1 ]] ||
        die "export writes a secret and standard output is a terminal; pipe it into 'proxmox-mcp token import --from bundle'"
    # A redirection to a file would keep the secret there with the umask's mode.
    [[ ! -f /dev/stdout ]] ||
        die "export writes a secret and standard output is a file; pipe it into 'proxmox-mcp token import --from bundle'"
    [[ -z ${SSH_TTY:-} ]] || die "this ssh session has a terminal; run export through 'ssh -T'"
    require_root
    check_secrets_dir
    [[ $(stat -c '%a' -- "$SECRETS_DIR") == 700 ]] ||
        die "${SECRETS_DIR} must have mode 0700 (chmod 700 ${SECRETS_DIR})"
    file=$(secret_file "$TIER")
    intent=$(intent_file "$TIER")
    [[ -e $file || -L $file ]] || die "no secret file ${file}; run setup first"
    check_own_file "$file"
    [[ -e $intent || -L $intent ]] || die "no ${intent}; run setup again to write it"
    check_own_file "$intent"
    load_intent "$intent" || die "${intent} is not in the form setup writes; run setup again"
    [[ ${INTENT[issued_by]:-} == "$ISSUER" && ${INTENT[tier]:-} == "$TIER" &&
        ${INTENT[token_id]:-} == *"!${TIER}" && -n ${INTENT[allowed_vmids]:-} &&
        -n ${INTENT[allowed_pools]:-} && -n ${INTENT[allowed_nodes]:-} ]] ||
        die "${intent} does not describe the ${TIER} token; run setup again"
    if [[ -f $CA_FILE ]]; then
        ca=$(ca_blocks "$CA_FILE")$'\n'
    else
        warn "no CA file ${CA_FILE}; the bundle carries no CA certificate"
    fi
    secret=$(<"$file")
    [[ $secret =~ ^[0-9A-Fa-f-]{36}$ ]] || die "${file} does not hold a token secret (not shown)"

    body="${BUNDLE_HEADER}"$'\n'
    for key in token_id tier expires allowed_vmids allowed_pools allowed_nodes; do
        [[ -z ${INTENT[$key]:-} ]] || body+="${key}=${INTENT[$key]}"$'\n'
    done
    body+="secret=${secret}"$'\n'"${ca}"
    # "sha256=", 64 hex digits and a newline are still to come.
    ((${#body} + 72 <= BUNDLE_MAX)) || die "the bundle would be larger than ${BUNDLE_MAX} bytes"
    digest=$(printf '%s' "$body" | sha256sum)
    printf '%s' "$body"
    printf 'sha256=%s\n' "${digest%% *}"
}

cmd_teardown() {
    preflight
    load_guests
    load_access_state
    if ((POOL_EXISTS && !POOL_IS_LAB)); then
        die "pool ${POOL} exists but was not created by this script; refusing to tear anything down"
    fi
    teardown_plan

    local id any=0 tok role f t
    log "Teardown on node ${NODE} (pool ${POOL}, VMIDs ${RANGE}). This will remove:"
    for id in "${TD_GUESTS[@]}"; do
        any=1
        log "  guest ${id}  ${G_TYPE[$id]}  ${G_NAME[$id]}  (${G_STATUS[$id]}); stop, unprotect, destroy with its disks and snapshots"
    done
    for tok in "${TD_TOKENS[@]}"; do
        any=1
        log "  token ${LAB_USER}!${tok}"
    done
    if ((USER_EXISTS && USER_IS_LAB)); then
        any=1
        log "  user ${LAB_USER} and its ACLs"
    fi
    if ((POOL_EXISTS)); then
        any=1
        log "  pool ${POOL} (only if empty afterwards)"
    fi
    for role in "${TD_ROLES[@]}"; do
        any=1
        log "  role ${role}"
    done
    for f in "${TD_FILES[@]}"; do
        any=1
        log "  file ${f} (and the directory ${SECRETS_DIR} if it is then empty)"
    done
    for t in "${TD_ROLES_KEPT[@]}"; do
        log "KEPT role ${t}: an ACL entry outside the lab uses it, or it is not the lab's"
    done
    for t in "${TD_SKIPPED[@]}"; do
        log "LEFT ALONE guest ${t}"
    done
    if ((USER_EXISTS && !USER_IS_LAB)); then
        log "LEFT ALONE user ${LAB_USER}: not created by this script"
    fi
    if ((!any)); then
        log "Nothing to remove."
        return 0
    fi
    if ((!DRY_RUN)); then
        confirm "Remove the items above?" || die "aborted, nothing was changed"
    fi

    # ACLs first, then tokens, guests, pool, user, roles, secret files.
    local line path flag ugid rl
    if ((USER_EXISTS && USER_IS_LAB)); then
        for line in "${TD_ACLS[@]}"; do
            IFS='|' read -r path flag ugid rl <<<"$line"
            run_soft pveum acl delete "$path" "$flag" "$ugid" --roles "$rl"
        done
        for tok in "${TD_TOKENS[@]}"; do
            run_soft pveum user token delete "$LAB_USER" "$tok"
        done
    fi
    for id in "${TD_GUESTS[@]}"; do
        remove_guest "$id"
    done
    if ((POOL_EXISTS)); then
        if ((DRY_RUN)); then
            run_soft pveum pool delete "$POOL"
        else
            load_guests
            local left=0
            for id in "${!G_TYPE[@]}"; do
                [[ ${G_POOL[$id]} == "$POOL" ]] && left=1
            done
            if ((left)); then
                warn "pool ${POOL} still has members that are not lab guests; it is kept"
            else
                run_soft pveum pool delete "$POOL"
            fi
        fi
    fi
    if ((USER_EXISTS && USER_IS_LAB)); then
        run_soft pveum user delete "$LAB_USER"
    fi
    for role in "${TD_ROLES[@]}"; do
        run_soft pveum role delete "$role"
    done
    for f in "${TD_FILES[@]}"; do
        remove_lab_file "$f"
    done
    if ((${#TD_FILES[@]} > 0)) && ((!DRY_RUN)) && [[ -d $SECRETS_DIR && ! -L $SECRETS_DIR ]]; then
        rmdir -- "$SECRETS_DIR" 2>/dev/null || log "secrets directory ${SECRETS_DIR} not empty, kept"
    fi
    if ((FAILS > 0)); then
        die "teardown finished with ${FAILS} problem(s); see the warnings above"
    fi
    log "Teardown complete."
}

main() {
    parse_args "$@"
    case $CMD in
    setup) cmd_setup ;;
    status) cmd_status ;;
    teardown) cmd_teardown ;;
    export) cmd_export ;;
    *) die "internal error: command ${CMD}" ;;
    esac
}

main "$@"
