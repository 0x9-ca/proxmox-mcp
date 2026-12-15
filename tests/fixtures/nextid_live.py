"""The answers of ``GET /cluster/nextid?vmid=N`` that the fake serves (T-267).

PLACEHOLDERS. Nothing here was seen on a real Proxmox. The live table (T-267.1, PVE 8.4 and
PVE 9.3) replaces every value marked PLACEHOLDER, one commit per version, and then sets
``LIVE_VERIFIED`` to ``True``. Until then the branch is not merged
(``test_the_placeholders_are_replaced_by_the_live_answers`` stays skipped and says so).

The fake route in ``tests/fakes/pve.py`` builds its answers from these values only, and the
handler tests read the same values, so a live answer of another shape changes this file and
shows exactly which test or which rule has to follow.
"""

from __future__ import annotations

from typing import Final

LIVE_VERIFIED: Final = False
"""True once the live table exists and every PLACEHOLDER below holds a live answer."""

# PLACEHOLDER: a taken number (any kind, any visibility). The shape is unknown: a parameter
# refusal (400) is assumed; the table may show another status (even 500) or another wording.
TAKEN_STATUS: Final = 400
TAKEN_REASON: Final = "Parameter verification failed."
TAKEN_ERRORS: Final = {"vmid": "VM {n} already exists"}
"""``{n}`` stands for the number asked about."""

# PLACEHOLDER: a free number. Whether ``data`` is the number as text or as an integer is not
# recorded; the handler must accept the one the table shows and refuse everything else.
FREE_AS_TEXT: Final = True

# PLACEHOLDER: what the read with no ``vmid`` gives (Proxmox picks a number). Only used to prove
# that the server never sends the read without ``vmid``.
UNPINNED_ANSWER: Final = "9990"
