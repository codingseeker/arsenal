"""Loading optional user configuration from a documented location.

Configuration migrates safely from the legacy ``security-toolkit`` name: the
new locations are preferred, and the legacy paths are still honoured when no
new configuration exists. Files are only ever read, never created.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

from arsenal.core.errors import ConfigError
from arsenal.core.output import LEGACY_FORMAT_ALIASES, SUPPORTED_FORMATS

CONFIG_ENV_VAR = "ARSENAL_CONFIG"
LEGACY_CONFIG_ENV_VAR = "SECURITY_TOOLKIT_CONFIG"
DEFAULT_CONFIG_DIRNAME = "arsenal"
LEGACY_CONFIG_DIRNAME = "security-toolkit"
DEFAULT_CONFIG_FILENAME = "config.toml"
SUPPORTED_LOG_LEVELS = ("warning", "info", "debug")
_KNOWN_KEYS = frozenset({"output_format", "log_level"})
_ALLOWED_FORMATS = frozenset(SUPPORTED_FORMATS) | set(LEGACY_FORMAT_ALIASES)


@dataclass(frozen=True)
class Config:
    """Validated, immutable configuration with safe defaults."""

    output_format: str = "terminal"
    log_level: str = "warning"


def _config_base() -> Path:
    xdg_config_home = os.environ.get("XDG_CONFIG_HOME")
    return Path(xdg_config_home) if xdg_config_home else Path.home() / ".config"


def default_config_path() -> Path:
    """Return the documented default configuration path."""
    return _config_base() / DEFAULT_CONFIG_DIRNAME / DEFAULT_CONFIG_FILENAME


def legacy_default_config_path() -> Path:
    """Return the legacy default configuration path, if one is configured."""
    return _config_base() / LEGACY_CONFIG_DIRNAME / DEFAULT_CONFIG_FILENAME


def _path_from_env() -> Path | None:
    for variable in (CONFIG_ENV_VAR, LEGACY_CONFIG_ENV_VAR):
        raw = os.environ.get(variable)
        if raw:
            return Path(raw).expanduser()
    return None


def resolve_config_path(path: Path | None = None) -> Path:
    """Resolve the configuration path from an argument, environment, or default.

    The legacy default path is honoured only when the new default does not
    exist, so existing user configuration is found and read but never moved
    or modified.
    """
    if path is not None:
        return Path(path).expanduser()
    from_env = _path_from_env()
    if from_env is not None:
        return from_env
    current = default_config_path()
    if current.exists():
        return current
    return legacy_default_config_path()


def _require_choice(
    value: object,
    name: str,
    choices: tuple[str, ...],
    source: Path,
) -> str:
    if not isinstance(value, str):
        message = f"{source}: {name!r} must be a string, got {type(value).__name__}"
        raise ConfigError(message)
    if value not in choices:
        allowed = ", ".join(repr(choice) for choice in choices)
        raise ConfigError(
            f"{source}: {name!r} must be one of {allowed}, got {value!r}"
        )
    return value


def _from_mapping(raw: dict[str, object], source: Path) -> Config:
    unknown = sorted(set(raw) - _KNOWN_KEYS)
    if unknown:
        allowed = ", ".join(sorted(_KNOWN_KEYS))
        message = (
            f"{source}: unknown configuration key(s): {', '.join(unknown)}; "
            f"allowed keys are {allowed}"
        )
        raise ConfigError(message)
    defaults = Config()
    output_format = _require_choice(
        raw.get("output_format", defaults.output_format),
        "output_format",
        tuple(sorted(_ALLOWED_FORMATS)),
        source,
    )
    if output_format in LEGACY_FORMAT_ALIASES:
        output_format = LEGACY_FORMAT_ALIASES[output_format]
    log_level = _require_choice(
        raw.get("log_level", defaults.log_level),
        "log_level",
        SUPPORTED_LOG_LEVELS,
        source,
    )
    return Config(output_format=output_format, log_level=log_level)


def load_config(path: Path | None = None) -> Config:
    """Load configuration, returning defaults when no file exists.

    Raises ConfigError with an actionable message when the file is unreadable
    or invalid. No file is ever created.
    """
    resolved = resolve_config_path(path)
    if not resolved.exists():
        return Config()
    try:
        contents = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"could not read config file {resolved}: {exc}") from exc
    try:
        parsed = tomllib.loads(contents)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in config file {resolved}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ConfigError(f"{resolved}: expected a top-level TOML table")
    return _from_mapping(parsed, resolved)
