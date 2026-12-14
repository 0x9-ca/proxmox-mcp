"""proxmox-mcp: a secure-by-default MCP server for the Proxmox VE API."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__: str = version("proxmox-mcp-0x9")
except PackageNotFoundError:  # pragma: no cover - only when running from an uninstalled tree
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
