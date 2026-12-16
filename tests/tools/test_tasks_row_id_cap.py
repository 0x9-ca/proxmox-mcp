"""A task row whose ``id`` is over its cap fails the list call; it is not left out (T-256).

The rule sentence of SR-23 and the tools reference lists the identifier cases that do not leave
the row out and count it. The task ``id`` of a list row is one of them: it is compared with the
``id`` inside the task ID first, and an ``id`` over 128 characters cannot match, so the whole
call fails as invalid upstream data. This test pins the behaviour the documents now state.
"""

from __future__ import annotations

from pathlib import Path

from tests.fakes.pve import FakePVE, make_upid
from tests.tools.conftest import HarnessFactory

NODE = "pve1"
_ROOT = Path(__file__).resolve().parents[2]
_DOCS = ["docs/TOOLS.md", "docs/security/SECURITY_REQUIREMENTS.md"]


async def test_list_tasks_row_id_over_cap_fails_the_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    good = make_upid(NODE, "qmstart", "100")
    rows = [
        {"upid": good, "node": NODE, "type": "qmstart", "id": "100"},
        {"upid": good, "node": NODE, "type": "qmstart", "id": "L" + "a" * 128},
    ]
    fake_pve.set_json("GET", f"/nodes/{NODE}/tasks", rows)
    hn = harness()
    res = await hn.call("pve_list_tasks", {"node": NODE})
    assert res.is_error
    assert hn.error_code(res) == "upstream_invalid_data"


def test_documents_name_the_fourth_identifier_case() -> None:
    """Both documents count four cases and name the task list row `id` among them."""
    for name in _DOCS:
        text = " ".join((_ROOT / name).read_text(encoding="utf-8").split())
        assert "Three cases differ" not in text, name
        assert "Four cases differ" in text, name
        assert "task list row `id`" in text, name
