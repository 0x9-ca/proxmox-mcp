"""Stub of the Proxmox CLIs (qm, pct, pveum, pvesh, pveam) for testing pve-lab.sh (T-140).

Invoked as ``python -I fake_pve_cli.py <tool> <args...>`` by tiny wrapper scripts named
``qm``, ``pct`` and so on. State is a JSON file (``FAKE_STATE``); every call is appended
to ``FAKE_LOG`` as one tab-separated line. The stub knows only the commands the lab
script uses and exits 2 on anything else, so a new or changed command shows up as a
test failure. It is a model of what we believe PVE does, not of PVE itself.

Environment:
    FAKE_STATE   path of the JSON state file
    FAKE_LOG     path of the call log
    FAKE_SECRET  secret returned by ``user token add`` (default: a fixed UUID)
    FAKE_BAD     "sysaudit-pool" makes token permissions report Sys.Audit on the pool;
                 "no-pool-audit" drops Pool.Audit from the pool path (member guests keep it)
    FAKE_HOOK    JSON {"on": call prefix, "set_tags": {vmid: tags}}: retag guests when that call
                 happens (simulates the world changing between plan and action)
    FAKE_DPKG_ARCH  what ``dpkg --print-architecture`` prints (default amd64)
    FAKE_CT_ARCH    force the ``arch`` of every container ``pct create`` makes
    FAKE_FAIL_ON a tab-joined call prefix that fails with exit 1 (after it is logged)
"""

from __future__ import annotations

import json
import os
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # not imported at run time: the stub starts once per CLI call
    from typing import Any

    State = dict[str, Any]

BUILTIN_ROLES = {"Administrator": "Sys.Modify,VM.Allocate", "PVEAuditor": "VM.Audit,Sys.Audit"}


def load() -> State:
    with open(os.environ["FAKE_STATE"], encoding="utf-8") as fh:  # noqa: PTH123
        return json.load(fh)  # type: ignore[no-any-return]


def save(state: State) -> None:
    with open(os.environ["FAKE_STATE"], "w", encoding="utf-8") as fh:  # noqa: PTH123
        fh.write(json.dumps(state))


def fail(msg: str, code: int = 1) -> None:
    sys.stderr.write(f"fake-pve: {msg}\n")
    raise SystemExit(code)


def out(data: object) -> None:
    sys.stdout.write(json.dumps(data) + "\n")


def options(args: list[str]) -> tuple[list[str], dict[str, str]]:
    """Split args into positionals and ``--key value`` options."""
    pos: list[str] = []
    opts: dict[str, str] = {}
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            if i + 1 >= len(args):
                fail(f"option {a} needs a value", 2)
            opts[a[2:]] = args[i + 1]
            i += 2
        else:
            pos.append(a)
            i += 1
    return pos, opts


# --------------------------------------------------------------------------- guests
def guest(state: State, vmid: str, kind: str) -> dict[str, Any]:
    g = state["guests"].get(vmid)
    if g is None or g["type"] != kind:
        fail(f"Configuration file 'nodes/{state['node']}/{kind}/{vmid}.conf' does not exist", 2)
    return g  # type: ignore[no-any-return]


def guest_cmd(tool: str, args: list[str]) -> None:
    kind = "qemu" if tool == "qm" else "lxc"
    state = load()
    sub, rest = args[0], args[1:]
    pos, opts = options(rest)
    if sub == "create":
        vmid = pos[0]
        if kind == "lxc" and pos[1] not in state["templates"]:
            fail(f"no such template {pos[1]}")
        if vmid in state["guests"]:
            fail(f"VM {vmid} already exists", 255)
        if "net0" in opts or "net1" in opts:
            fail("this lab must not create a NIC")
        if opts.get("pool") and opts["pool"] not in state["pools"]:
            fail(f"pool '{opts['pool']}' does not exist")
        name = opts.get("name") or opts.get("hostname", "")
        conf = {k: v for k, v in opts.items() if k not in {"pool"}}
        if kind == "lxc":
            # Like pct: the container's arch comes from the template, whatever the host is.
            tpl = pos[1]
            conf["arch"] = os.environ.get("FAKE_CT_ARCH") or tpl.rsplit("_", 1)[-1].split(".")[0]
        state["guests"][vmid] = {
            "type": kind,
            "node": state["node"],
            "name": name,
            "status": "stopped",
            "pool": opts.get("pool", ""),
            "config": conf,
            "snapshots": [],
        }
        save(state)
        return
    g = guest(state, pos[0], kind)
    if sub == "config":
        lines = {"name": g["name"], **g["config"]}
        lines.pop("hostname", None)
        for k, v in lines.items():
            sys.stdout.write(f"{k}: {v}\n")
    elif sub == "status":
        sys.stdout.write(f"status: {g['status']}\n")
    elif sub == "start":
        g["status"] = "running"
        save(state)
    elif sub == "stop":
        g["status"] = "stopped"
        save(state)
    elif sub == "set":
        if "protection" in opts:
            g["config"]["protection"] = opts["protection"]
        save(state)
    elif sub == "snapshot":
        name = pos[1]
        if opts.get("vmstate") == "1" and g["status"] != "running":
            fail("cannot snapshot RAM state of a stopped guest")
        if kind == "lxc" and "vmstate" in opts:
            fail("containers have no RAM state")
        if len(name) > 40 or name in g["snapshots"]:
            fail("bad snapshot name")
        g["snapshots"].append(name)
        g.setdefault("ram_snapshots", [])
        if opts.get("vmstate") == "1":
            g["ram_snapshots"].append(name)
        save(state)
    elif sub == "destroy":
        if g["status"] == "running":
            fail("VM is running - destroy failed")
        if g["config"].get("protection") == "1":
            fail("unable to remove VM - protection mode is enabled")
        del state["guests"][pos[0]]
        save(state)
    else:
        fail(f"unsupported {tool} subcommand {sub}", 2)


# --------------------------------------------------------------------------- pvesh
def pvesh(args: list[str]) -> None:
    state = load()
    if args[0] != "get":
        fail("pvesh: only get is supported", 2)
    pos, _opts = options(args[1:])
    path = pos[0]
    if path == "/nodes":
        out([{"node": n} for n in state["nodes"]])
    elif path == "/cluster/status":
        rows: list[dict[str, Any]] = [{"type": "node", "name": n} for n in state["nodes"]]
        if state.get("clustered"):
            rows.append({"type": "cluster", "name": "lab"})
        out(rows)
    elif path == "/cluster/resources":
        out(
            [
                {
                    "vmid": int(v),
                    "type": g["type"],
                    "node": g["node"],
                    "status": g["status"],
                    "name": g["name"],
                    "pool": g["pool"],
                }
                for v, g in state["guests"].items()
            ]
        )
    elif path == "/storage":
        types = {"local-lvm": "lvmthin", "local": "dir", **state.get("storage_types", {})}
        out(
            [
                {"storage": s, "content": c, "type": types.get(s, "")}
                for s, c in state["storages"].items()
            ]
        )
    elif path == "/pools":
        out([{"poolid": p, "comment": c} for p, c in state["pools"].items()])
    elif path.startswith("/nodes/") and path.endswith("/snapshot"):
        parts = path.split("/")
        g = guest(state, parts[4], "qemu" if parts[3] == "qemu" else "lxc")
        out([{"name": s} for s in g["snapshots"]] + [{"name": "current"}])
    elif path.startswith("/nodes/") and path.endswith("/content"):
        out([{"volid": v} for v in state.get("isos", [])])
    else:
        fail(f"pvesh: unsupported path {path}", 2)


# --------------------------------------------------------------------------- pveam
def pveam(args: list[str]) -> None:
    state = load()
    if args[0] == "list":
        sys.stdout.write("NAME                                    SIZE\n")
        for t in state["templates"]:
            if t.startswith(args[1] + ":"):
                sys.stdout.write(f"{t}   3.00MB\n")
    elif args[0] == "update":
        return
    elif args[0] == "available":
        for t in state["available"]:
            sys.stdout.write(f"system          {t}\n")
        sys.stdout.write("turnkeylinux   debian-12-turnkey-core_18.0-1_amd64.tar.gz\n")
    elif args[0] == "download":
        state["templates"].append(f"{args[1]}:vztmpl/{args[2]}")
        save(state)
    else:
        fail(f"pveam: unsupported {args[0]}", 2)


# --------------------------------------------------------------------------- pveum
def role_privs(state: State, role: str) -> set[str]:
    raw = state["roles"].get(role) or BUILTIN_ROLES.get(role, "")
    return {p for p in raw.split(",") if p}


def token_permissions(state: State, user: str, token: str) -> dict[str, dict[str, int]]:
    tid = f"{user}!{token}"
    per_path: dict[str, set[str]] = {}
    for kind, ugid in (("token", tid),):
        for a in state["acls"]:
            if a["type"] != kind or a["ugid"] != ugid:
                continue
            user_privs: set[str] = set()
            for u in state["acls"]:
                if u["type"] == "user" and u["ugid"] == user and u["path"] == a["path"]:
                    user_privs |= role_privs(state, u["roleid"])
            per_path.setdefault(a["path"], set()).update(
                role_privs(state, a["roleid"]) & user_privs
            )
    result = {p: dict.fromkeys(sorted(v), 1) for p, v in per_path.items() if v}
    for p, v in list(result.items()):
        if p.startswith("/pool/"):
            for vmid, g in state["guests"].items():
                if f"/pool/{g['pool']}" == p:
                    result[f"/vms/{vmid}"] = dict(v)
    if os.environ.get("FAKE_BAD") == "sysaudit-pool":
        pool = next(iter(state["pools"]), "")
        result.setdefault(f"/pool/{pool}", {})["Sys.Audit"] = 1
    if os.environ.get("FAKE_BAD") == "no-pool-audit":
        for p, v in result.items():
            if p.startswith("/pool/"):
                v.pop("Pool.Audit", None)
    return result


def pveum(args: list[str]) -> None:
    state = load()
    pos, opts = options(args)
    area = pos[0]
    if area == "user" and pos[1] == "list":
        out([{"userid": u, "comment": d["comment"]} for u, d in state["users"].items()])
    elif area == "user" and pos[1] == "add":
        if pos[2] in state["users"]:
            fail("user already exists")
        state["users"][pos[2]] = {"comment": opts.get("comment", ""), "tokens": {}}
        save(state)
    elif area == "user" and pos[1] == "delete":
        state["users"].pop(pos[2])
        state["acls"] = [
            a
            for a in state["acls"]
            if a["ugid"] != pos[2] and not a["ugid"].startswith(pos[2] + "!")
        ]
        save(state)
    elif area == "user" and pos[1] == "token":
        token(state, pos, opts)
    elif area == "role":
        role(state, pos, opts)
    elif area == "pool":
        if pos[1] == "add":
            if pos[2] in state["pools"]:
                fail("pool already exists")
            state["pools"][pos[2]] = opts.get("comment", "")
        elif pos[1] == "delete":
            if any(g["pool"] == pos[2] for g in state["guests"].values()):
                fail("pool is not empty")
            state["pools"].pop(pos[2])
        else:
            fail(f"pveum pool {pos[1]} unsupported", 2)
        save(state)
    elif area == "acl":
        acl(state, pos, opts)
    else:
        fail(f"pveum: unsupported {' '.join(pos)}", 2)


def token(state: State, pos: list[str], opts: dict[str, str]) -> None:
    sub, user = pos[2], pos[3]
    if user not in state["users"]:
        fail(f"no such user '{user}'")
    toks = state["users"][user]["tokens"]
    if sub == "list":
        out(
            [
                {"tokenid": t, "comment": d["comment"], "expire": int(d.get("expire") or 0)}
                for t, d in toks.items()
            ]
        )
    elif sub == "add":
        name = pos[4]
        if name in toks:
            fail("token already exists")
        if opts.get("privsep") != "1":
            fail("lab tokens must be privilege separated")
        toks[name] = {"comment": opts.get("comment", ""), "expire": opts.get("expire", "")}
        save(state)
        secret = os.environ.get("FAKE_SECRET", "12345678-1234-1234-1234-123456789abc")
        out({"full-tokenid": f"{user}!{name}", "info": {"privsep": 1}, "value": secret})
    elif sub == "delete":
        toks.pop(pos[4])
        state["acls"] = [a for a in state["acls"] if a["ugid"] != f"{user}!{pos[4]}"]
        save(state)
    elif sub == "permissions":
        out(token_permissions(state, user, pos[4]))
    else:
        fail(f"pveum user token {sub} unsupported", 2)


def role(state: State, pos: list[str], opts: dict[str, str]) -> None:
    sub = pos[1]
    if sub == "list":
        rows = {**BUILTIN_ROLES, **state["roles"]}
        out([{"roleid": r, "privs": p} for r, p in rows.items()])
    elif sub in {"add", "modify"}:
        name = pos[2]
        if name.startswith("PVE"):
            fail("role names may not start with PVE")
        if sub == "add" and name in state["roles"]:
            fail("role already exists")
        state["roles"][name] = opts["privs"]
        save(state)
    elif sub == "delete":
        state["roles"].pop(pos[2])
        state["acls"] = [a for a in state["acls"] if a["roleid"] != pos[2]]
        save(state)
    else:
        fail(f"pveum role {sub} unsupported", 2)


def acl(state: State, pos: list[str], opts: dict[str, str]) -> None:
    sub = pos[1]
    if sub == "list":
        out(state["acls"])
        return
    path = pos[2]
    kind, ugid = ("user", opts["users"]) if "users" in opts else ("token", opts["tokens"])
    entry = {"path": path, "type": kind, "ugid": ugid, "roleid": opts["roles"], "propagate": 1}
    if sub == "modify":
        if opts["roles"] not in state["roles"] and opts["roles"] not in BUILTIN_ROLES:
            fail("no such role")
        if entry not in state["acls"]:
            state["acls"].append(entry)
    elif sub == "delete":
        state["acls"] = [
            a
            for a in state["acls"]
            if not (a["path"] == path and a["ugid"] == ugid and a["roleid"] == opts["roles"])
        ]
    else:
        fail(f"pveum acl {sub} unsupported", 2)
    save(state)


def main() -> None:
    tool, args = sys.argv[1], sys.argv[2:]
    with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:  # noqa: PTH123
        fh.write("\t".join([tool, *args]) + "\n")
    hook = os.environ.get("FAKE_HOOK")
    if hook:
        spec = json.loads(hook)
        if "\t".join([tool, *args]).startswith(spec["on"]):
            state = load()
            for vmid, tags in spec["set_tags"].items():
                state["guests"][vmid]["config"]["tags"] = tags
            save(state)
    fail_on = os.environ.get("FAKE_FAIL_ON")
    if fail_on and "\t".join([tool, *args]).startswith(fail_on):
        fail("injected failure", 1)
    if tool in {"qm", "pct"}:
        guest_cmd(tool, args)
    elif tool == "pvesh":
        pvesh(args)
    elif tool == "pveam":
        pveam(args)
    elif tool == "pveum":
        pveum(args)
    elif tool == "dpkg":
        if args != ["--print-architecture"]:
            fail("dpkg: only --print-architecture is supported", 2)
        sys.stdout.write(os.environ.get("FAKE_DPKG_ARCH", "amd64") + "\n")
    else:
        fail(f"unknown tool {tool}", 2)


if __name__ == "__main__":
    main()
