"""Logging configuration with a sensible default verbosity."""

from __future__ import annotations

import logging

LOGGER_NAME = "arsenal"
DEFAULT_VERBOSITY = 0

_VERBOSITY_LEVELS = {
    0: logging.WARNING,
    1: logging.INFO,
    2: logging.DEBUG,
}


def level_for_verbosity(verbosity: int) -> int:
    """Map a `-v` count to a logging level, clamping unknown values."""
    if verbosity <= DEFAULT_VERBOSITY:
        return _VERBOSITY_LEVELS[DEFAULT_VERBOSITY]
    if verbosity >= 2:
        return _VERBOSITY_LEVELS[2]
    return _VERBOSITY_LEVELS[verbosity]


def configure_logging(verbosity: int = DEFAULT_VERBOSITY) -> logging.Logger:
    """Configure and return the toolkit logger for the given verbosity."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level_for_verbosity(verbosity))
    logger.propagate = False
    logger.handlers.clear()
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(handler)
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return the toolkit logger, or a child logger when a name is provided."""
    if name:
        return logging.getLogger(f"{LOGGER_NAME}.{name}")
    return logging.getLogger(LOGGER_NAME)
