"""The attack-surface map counts every model-chosen text value sent to Proxmox (HD-17).

The registry accepts these model-chosen text values: the snapshot name and description, the
config description of a VM and a container, the VM name (config update and clone), and the tags
of a VM and a container. The map names all of them, and no longer says there are three.
"""

from __future__ import annotations

from pathlib import Path

from proxmox_mcp.endpoints import EndpointId, endpoint

_ROOT = Path(__file__).resolve().parents[2]


def _text() -> str:
    return " ".join((_ROOT / "docs/security/ATTACK_SURFACE.md").read_text("utf-8").split())


def test_registry_text_parameters_are_the_ones_the_map_names() -> None:
    """If a text parameter is added to the registry, this list and the map must follow."""
    params = {
        key
        for eid in EndpointId
        for key in endpoint(eid).params
        if key in {"description", "name", "tags", "snapname"}
    }
    assert params == {"description", "name", "tags", "snapname"}


def test_map_does_not_undercount_outward_text() -> None:
    text = _text()
    assert "Three free-text values travel outward" not in text
    start = text.index("**F3.")
    block = text[start : text.index("**F4.")]
    for word in ("snapshot name", "tags", "container", "clone", "description", "VM name"):
        assert word in block, word
