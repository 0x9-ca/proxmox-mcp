"""Whether another local user could change a CA file (T198-1, T-245).

Kept outside `proxmox_mcp.cli` so the server's start-up (`proxmox_mcp.tls`) and
``doctor`` and ``token import`` apply one rule without the server importing the
command package. `proxmox_mcp.cli.files` re-exports `ca_exposure`.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

__all__ = ["ca_exposure"]



def _directories_above(path: Path) -> list[Path]:
    """Every directory on the way to *path*, as written and with links resolved."""
    written = Path(os.path.abspath(path))  # noqa: PTH100 - keeps the links, unlike resolve()
    return list(dict.fromkeys([*written.parents, *path.resolve().parents]))


def ca_exposure(path: Path) -> str | None:
    """How another local user could change the CA file *path*, or None (T198-1).

    A file that others can write, or one under a directory where others can
    create names, lets them put their own trust anchor there; with a network
    position they can then read the token. A sticky directory counts too: what
    was cleared out of a temporary directory can be created again by anyone.
    Group-writable directories are not looked at. The answer names no path.
    """
    owners = {0, os.geteuid()}
    try:
        st = path.stat()
        if st.st_mode & 0o022:
            return "it is writable by group or others"
        if st.st_uid not in owners:
            return "it belongs to another user"
        for directory in _directories_above(path):
            above = directory.stat()
            if above.st_mode & stat.S_IWOTH:
                return "it lies under a world-writable directory"
            if above.st_uid not in owners:
                return "it lies under a directory of another user"
    except (OSError, RuntimeError):
        return "its permissions cannot be examined"
    return None
