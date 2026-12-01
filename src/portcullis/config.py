"""Runtime configuration, loaded from .env once at import time."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

# Project root = two levels up from src/portcullis/config.py
ROOT = Path(__file__).resolve().parents[2]

load_dotenv(ROOT / ".env")


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "").strip() or default)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    cache_enabled: bool
    cache_path: Path
    max_steps: int
    enable_ollama: bool
    ollama_base_url: str

    #: Absolute paths, resolved once so nothing depends on the cwd.
    root: Path
    corpus_dir: Path
    runs_dir: Path

    def api_key(self, env_name: str) -> str | None:
        val = os.getenv(env_name, "").strip()
        return val or None


@lru_cache(maxsize=1)
def settings() -> Settings:
    cache_path = Path(os.getenv("PORTCULLIS_CACHE_PATH", ".cache/llm.sqlite"))
    if not cache_path.is_absolute():
        cache_path = ROOT / cache_path
    return Settings(
        cache_enabled=_bool("PORTCULLIS_CACHE", True),
        cache_path=cache_path,
        max_steps=_int("PORTCULLIS_MAX_STEPS", 8),
        enable_ollama=_bool("PORTCULLIS_ENABLE_OLLAMA", False),
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1"),
        root=ROOT,
        corpus_dir=ROOT / "corpus",
        runs_dir=ROOT / "runs",
    )


#: Every environment variable that carries a credential. Values are never logged,
#: printed or returned - only whether they are set.
SECRET_ENV_VARS = ("GROQ_API_KEY", "GEMINI_API_KEY", "CEREBRAS_API_KEY")


def provider_status() -> dict[str, bool]:
    """Which providers have credentials configured. Booleans only, never values."""
    cfg = settings()
    status = {name.removesuffix("_API_KEY").lower(): cfg.api_key(name) is not None for name in SECRET_ENV_VARS}
    status["ollama"] = cfg.enable_ollama
    return status


def validate_settings() -> tuple[list[str], list[str]]:
    """(errors, warnings) for the current environment.

    Errors mean a setting is invalid (the process should refuse to start with it).
    Warnings are informational: no provider key is *not* an error - the dashboard,
    the Oracle, the MCP gateway and the whole offline test-suite need none.
    """
    cfg = settings()
    errors: list[str] = []
    warnings: list[str] = []
    if not 1 <= cfg.max_steps <= 50:
        errors.append(f"PORTCULLIS_MAX_STEPS must be between 1 and 50 (got {cfg.max_steps})")
    for var, lo, hi in (("PORT", 1, 65535), ("PORTCULLIS_RATE_LIMIT_PER_MIN", 1, 100_000)):
        raw = os.getenv(var)
        if raw is not None and raw.strip():
            try:
                if not lo <= int(raw) <= hi:
                    raise ValueError
            except ValueError:
                errors.append(f"{var} must be an integer between {lo} and {hi}")
    level = os.getenv("PORTCULLIS_LOG_LEVEL", "INFO").upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        errors.append("PORTCULLIS_LOG_LEVEL must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL")
    if not any(provider_status().values()):
        warnings.append(
            "No model provider configured: live evaluations are disabled. Set GROQ_API_KEY, "
            "GEMINI_API_KEY or CEREBRAS_API_KEY (or PORTCULLIS_ENABLE_OLLAMA=1). "
            "Offline features (dashboard, Oracle, tests, MCP gateway) are unaffected."
        )
    return errors, warnings
