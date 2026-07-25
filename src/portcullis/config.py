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
