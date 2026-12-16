"""The answers of ``GET /cluster/nextid?vmid=N`` that the fake serves (T-267).

Recorded on PVE 8.4 and PVE 9.3 (single node each, 2026-12-15) for five identities (root, a token
with no ACL, the clone token with and without sight of the guest, a read-only token). Every
identity got the same answer, stable over three repeats; the numbers, addresses and secrets of
the nodes are not kept here.

* A taken number (visible or hidden, VM or container, just created, template, inside or outside
  the datacenter next-id range): status 400, reason ``Parameter verification failed.``, body
  ``{"data": null, "errors": {"vmid": <text>}}``. Only the text differs by version
  (``TAKEN_TEXT``). Either kind of guest gives the same answer.
* A free number: status 200, ``data`` is the SAME number as a JSON string (never an integer).
* A number outside the schema (99, 1000000000, ``abc``): the same status, reason and key as a
  taken number; only the text differs (``OUT_OF_SCHEMA_TEXT``).
* No privilege is needed beyond a valid token (a token with no ACL gets the normal answer), so
  the read says nothing about what the token may see.
* Wrong secret, no credentials, a removed token: 401 with an empty body. A stopped web service:
  connection refused (no status).
* Without ``vmid`` Proxmox picks the lowest free number (as a string) and changes nothing.

The fake route in ``tests/fakes/pve.py`` builds its answers from these values only, and the
handler tests read the same values, so a live answer of another shape changes this file and
shows exactly which test or which rule has to follow.
"""

from __future__ import annotations

from typing import Final

TAKEN_STATUS: Final = 400
TAKEN_REASON: Final = "Parameter verification failed."
TAKEN_KEY: Final = "vmid"

TAKEN_TEXT: Final = {
    "8.4": "VM {n} already exists",
    "9.3": "guest ID {n} is already in use",
}
"""The ``errors.vmid`` text of a taken number, by version; ``{n}`` is the number asked about. The
8.4 text is the same for a container."""

VERSIONS: Final = tuple(TAKEN_TEXT)

SERVED_VERSION: Final = "8.4"
"""The version the fake imitates unless a test sets another one (monkeypatch this name)."""

OUT_OF_RANGE_TEXT: Final = "invalid format - value does not look like a valid VM ID\n"
NOT_A_NUMBER_TEXT: Final = "type check ('integer') failed - got '{raw}'"

# What the read with no ``vmid`` gives (Proxmox picks the lowest free number). Only used to prove
# that the server never sends the read without ``vmid``.
UNPINNED_ANSWER: Final = "9990"
