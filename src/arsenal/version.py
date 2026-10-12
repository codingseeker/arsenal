"""Version resolution for the Arsenal."""

from __future__ import annotations

from importlib import metadata

_DISTRIBUTION_NAME = "arsenal"
__version__ = "0.8.0"


def get_version() -> str:
    """Return the installed distribution version, falling back to the source version."""
    try:
        return metadata.version(_DISTRIBUTION_NAME)
    except metadata.PackageNotFoundError:
        return __version__
