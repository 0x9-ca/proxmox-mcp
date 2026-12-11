"""Compatibility re-export: the tool harness lives in ``tests/fakes/harness.py`` (WP-INF-1).

The ``harness`` fixture itself is defined in ``tests/conftest.py``.
"""

from tests.fakes.harness import HarnessFactory, ToolHarness

__all__ = ["HarnessFactory", "ToolHarness"]
