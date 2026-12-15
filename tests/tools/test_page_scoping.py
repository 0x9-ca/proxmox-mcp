"""Lists leave out a row whose identifier is over its cap, whole and without a failure (T-256).

The caps used here are literals, not read from ``src/``.
"""

from __future__ import annotations

from typing import Any

import pytest

from proxmox_mcp.config import Settings
from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import NameStr, NodeIdStr, UntrustedRecord, VolidStr
from proxmox_mcp.tools._support import build_page

NODE_CAP = 63
VOLID_CAP = 256


class Row(UntrustedRecord):
    vmid: int
    node: NodeIdStr
    vol: VolidStr | None = None
    name: NameStr | None = None


def settings(**overrides: Any) -> Settings:
    return Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!qa", **overrides}
    )


def _rows(n: int) -> list[dict[str, Any]]:
    return [
        {"vmid": 100 + i, "node": "pve1", "vol": f"s:vol-{i}", "name": f"n{i}"} for i in range(n)
    ]


def test_a_row_with_an_over_long_identifier_is_left_out_whole() -> None:
    rows = _rows(3)
    rows[1]["vol"] = "v" * (VOLID_CAP + 1)
    page = build_page(rows, Row, settings())
    assert [r.vmid for r in page.items] == [100, 102]
    assert [r.vol for r in page.items] == ["s:vol-0", "s:vol-2"]
    assert (page.total, page.truncated, page.dropped) == (3, False, 1)


def test_an_identifier_exactly_at_the_cap_is_kept() -> None:
    rows = _rows(2)
    rows[0]["vol"] = "v" * VOLID_CAP
    page = build_page(rows, Row, settings())
    assert page.items[0].vol == "v" * VOLID_CAP
    assert page.dropped == 0


def test_a_row_with_an_over_long_node_is_left_out_before_it_is_revalidated() -> None:
    rows = _rows(3)
    rows[0]["node"] = "n" * (NODE_CAP + 1)
    page = build_page(rows, Row, settings(), node_key="node", vmid_key="vmid")
    assert [r.vmid for r in page.items] == [101, 102]
    assert (page.total, page.dropped) == (3, 1)


def test_an_over_long_node_with_a_node_allowlist_is_out_of_scope_and_adds_nothing() -> None:
    rows = _rows(2)
    rows[0]["node"] = "n" * 5000
    page = build_page(rows, Row, settings(allowed_nodes=["pve1"]), node_key="node")
    assert [r.vmid for r in page.items] == [101]
    assert (page.total, page.dropped) == (1, 0)


def test_a_row_outside_the_allowlist_is_not_counted_even_when_its_identifier_is_over_the_cap() -> (
    None
):
    rows = _rows(3)
    rows[1]["node"] = "other"
    rows[1]["vol"] = "v" * 300
    rows[2]["vol"] = "v" * 300
    page = build_page(rows, Row, settings(allowed_nodes=["pve1"]), node_key="node")
    assert [r.vmid for r in page.items] == [100]
    assert (page.total, page.dropped) == (2, 1)  # the in-scope over-cap row counts, the other not


def test_rows_the_caller_already_left_out_count_in_total_and_dropped() -> None:
    page = build_page(_rows(2), Row, settings(), left_out_before=3)
    assert (len(page.items), page.total, page.truncated, page.dropped) == (2, 5, False, 3)


def test_one_log_line_gives_the_count_and_no_value(caplog: pytest.LogCaptureFixture) -> None:
    rows = _rows(3)
    rows[0]["vol"] = "SECRETMARK" + "v" * 300
    rows[1]["vol"] = "SECRETMARK" + "v" * 300
    with caplog.at_level("INFO", logger="proxmox_mcp.tools"):
        build_page(rows, Row, settings(), left_out_before=1)
    lines = [r for r in caplog.records if r.name.startswith("proxmox_mcp.tools")]
    assert len(lines) == 1
    assert lines[0].getMessage() == "rows left out for an over-cap identifier: 3"
    assert "SECRETMARK" not in caplog.text


def test_no_log_line_when_no_row_is_left_out(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("INFO", logger="proxmox_mcp.tools"):
        build_page(_rows(3), Row, settings())
    assert not [r for r in caplog.records if r.name.startswith("proxmox_mcp.tools")]


def test_an_invalid_node_of_normal_length_still_fails_the_call() -> None:
    rows = _rows(2)
    rows[0]["node"] = "x/y"
    with pytest.raises(UpstreamDataError):
        build_page(rows, Row, settings(), node_key="node")


def test_another_defect_in_a_row_still_fails_the_call() -> None:
    rows = _rows(3)
    rows[1]["vmid"] = "not a number"
    with pytest.raises(UpstreamDataError):
        build_page(rows, Row, settings())


def test_the_page_is_filled_from_later_rows() -> None:
    rows = _rows(6)
    rows[0]["vol"] = "v" * 300
    rows[2]["vol"] = "v" * 300
    page = build_page(rows, Row, settings(max_list_items=3))
    assert [r.vmid for r in page.items] == [101, 103, 104]
    assert page.truncated is True
    assert (page.total, page.dropped) == (6, 2)


def test_no_row_is_dropped_and_no_flag_changes_without_over_long_identifiers() -> None:
    page = build_page(_rows(5), Row, settings(max_list_items=5))
    assert (len(page.items), page.total, page.truncated, page.dropped) == (5, 5, False, 0)
    page = build_page(_rows(6), Row, settings(max_list_items=5))
    assert (len(page.items), page.total, page.truncated, page.dropped) == (5, 6, True, 0)


def test_every_row_over_the_cap_gives_an_empty_page_not_an_error() -> None:
    rows = _rows(3)
    for r in rows:
        r["vol"] = "v" * 1000
    page = build_page(rows, Row, settings())
    assert (page.items, page.total, page.truncated, page.dropped) == ([], 3, False, 3)


def test_truncated_is_false_when_dropped_rows_leave_no_more_than_the_cap() -> None:
    rows = _rows(4)
    rows[0]["vol"] = "v" * 300
    page = build_page(rows, Row, settings(max_list_items=3))
    assert [r.vmid for r in page.items] == [101, 102, 103]
    # total counts the row that was left out, so a reader sees total (4) above the rows
    # listed (3) while truncated is false.
    assert (page.total, page.truncated, page.dropped) == (4, False, 1)
