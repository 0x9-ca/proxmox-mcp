"""The answers of ``GET /cluster/nextid?vmid=N`` that the fake serves (T-267).

Recorded on PVE 8.4 and PVE 9.3 (single node each, 2026-12-15) for five identities (root, a token
with no ACL, the clone token with and without sight of the guest, a read-only token). Every
identity got the same answer, stable over three repeats; the numbers, addresses and secrets of
the nodes are not kept here.

* A taken number (visible or hidden, VM or container, just created, template, inside or outside
  the datacenter next-id range): status 400, reason ``Parameter verification failed.``, body
  ``{"message": "Parameter verification failed.\n", "data": null, "errors": {"vmid": <text>}}``
  (key order varies between calls). The same sentence travels twice, in the status line
  (``TAKEN_REASON``) and in the body ``message`` (``TAKEN_MESSAGE``, with its newline). Only the
  ``vmid`` text differs by version (``TAKEN_TEXT``). Either kind of guest gives the same answer.
* A free number: status 200, ``data`` is the SAME number as a JSON string (never an integer).
* A number outside the schema (99, 1000000000, ``abc``): the same status, reason, ``message`` and
  key as a taken number; only the text differs (``OUT_OF_RANGE_TEXT``, ``NOT_A_NUMBER_TEXT``).
* No privilege is needed beyond a valid token (a token with no ACL gets the normal answer), so
  the read says nothing about what the token may see.
* Both versions were measured on a direct connection and through a loopback hop that copies the
  status line verbatim. A hop that writes its own status text (or has none, as over HTTP/2) was
  NOT measured; the product therefore reads the status code and the ``vmid`` key of ``errors``,
  which such a hop keeps, and not the reason phrase.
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
TAKEN_MESSAGE: Final = TAKEN_REASON + "\n"
"""The body ``message`` of a taken or out-of-schema answer: the reason sentence and a newline."""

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


# ---------------------------------------------------------------- the full recorded answers (T-276)
# One entry per recorded answer, with the status, the status text and the WHOLE body as it came off
# the wire (compact JSON, ``{n}`` for the number asked about). The replay test in
# ``tests/tools/test_clone_nextid.py`` sends each through the client and the pre-check, and fails
# if a body here is shortened (a key dropped, the ``message`` cut, the 401 body filled in). They
# are served only by that test; the fake route above keeps its own defaults.

TAKEN_BODY_KEYS: Final = frozenset({"data", "errors", "message"})
"""The three keys of every taken or out-of-schema body (their order varies between calls)."""

UNAUTHORIZED_REASONS: Final = ("Authentication failed!", None)
"""The status text of a 401: a wrong secret or a removed token, and no credentials at all (none)."""

RECORDED_ANSWERS: Final = {
    "taken-8.4": (
        400,
        TAKEN_REASON,
        '{"data":null,"errors":{"vmid":"VM {n} already exists"},'
        '"message":"Parameter verification failed.\\n"}',
    ),
    "taken-8.4-message-first": (
        400,
        TAKEN_REASON,
        '{"message":"Parameter verification failed.\\n","errors":{"vmid":"VM {n} already exists"},'
        '"data":null}',
    ),
    "taken-9.3": (
        400,
        TAKEN_REASON,
        '{"data":null,"errors":{"vmid":"guest ID {n} is already in use"},'
        '"message":"Parameter verification failed.\\n"}',
    ),
    "taken-9.3-errors-first": (
        400,
        TAKEN_REASON,
        '{"errors":{"vmid":"guest ID {n} is already in use"},'
        '"message":"Parameter verification failed.\\n","data":null}',
    ),
    "free": (200, "OK", '{"data":"{n}"}'),
    "unauthorized-wrong-secret": (401, UNAUTHORIZED_REASONS[0], ""),
    "unauthorized-no-credentials": (401, UNAUTHORIZED_REASONS[1], ""),
}
"""name -> (status, status text or None, body template)."""
