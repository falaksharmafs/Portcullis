"""Content-addressed SQLite cache for LLM responses.

Two jobs, both load-bearing for this project:

1. Cost. The full benchmark is corpus x defense-config x model, which is
   thousands of calls. On free tiers you cannot afford to pay that twice.
2. Reproducibility. A benchmark nobody can rerun is a screenshot, not a result.
   Ship the cache and a reviewer gets byte-identical numbers offline.

The key is a hash of everything that could change the output, so a changed
prompt or tool schema misses cleanly rather than silently serving a stale row.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from portcullis.llm.base import (
    LLMResponse,
    Message,
    Role,
    ToolCall,
    ToolSpec,
    Usage,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS responses (
    key           TEXT PRIMARY KEY,
    provider      TEXT NOT NULL,
    model         TEXT NOT NULL,
    request_json  TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at    REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_responses_model ON responses(model);
"""


def request_key(
    *,
    provider: str,
    model: str,
    messages: list[Message],
    tools: list[ToolSpec] | None,
    temperature: float,
    max_tokens: int,
    seed: int | None,
) -> str:
    """Stable hash of a request.

    Uses the wire form of messages, so firewall-only metadata (provenance,
    taint) does not perturb the key - two runs that differ only in bookkeeping
    should hit the same cached completion.
    """
    payload = {
        "provider": provider,
        "model": model,
        "messages": [m.to_wire() for m in messages],
        "tools": [t.to_wire() for t in tools] if tools else None,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "seed": seed,
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _response_to_json(resp: LLMResponse) -> str:
    m = resp.message
    return json.dumps(
        {
            "provider": resp.provider,
            "model": resp.model,
            "finish_reason": resp.finish_reason,
            "usage": {
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
            },
            "message": {
                "role": m.role.value,
                "content": m.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "name": tc.name,
                        "arguments": tc.arguments,
                        "raw_arguments": tc.raw_arguments,
                        "extra": tc.extra,
                    }
                    for tc in m.tool_calls
                ],
            },
        },
        sort_keys=True,
    )


def _response_from_json(blob: str) -> LLMResponse:
    d = json.loads(blob)
    md = d["message"]
    msg = Message(
        role=Role(md["role"]),
        content=md.get("content"),
        tool_calls=[
            ToolCall(
                id=tc["id"],
                name=tc["name"],
                arguments=tc["arguments"],
                raw_arguments=tc.get("raw_arguments", ""),
                extra=tc.get("extra", {}),
            )
            for tc in md.get("tool_calls", [])
        ],
    )
    u = d.get("usage", {})
    return LLMResponse(
        message=msg,
        model=d["model"],
        provider=d["provider"],
        usage=Usage(u.get("prompt_tokens", 0), u.get("completion_tokens", 0)),
        finish_reason=d.get("finish_reason", "stop"),
        cached=True,
    )


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    writes: int = 0

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.misses
        return self.hits / total if total else 0.0


class ResponseCache:
    """Thread-safe, process-local SQLite cache."""

    def __init__(self, path: str | Path, enabled: bool = True) -> None:
        self.enabled = enabled
        self.stats = CacheStats()
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None

        if not enabled:
            return

        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        # WAL lets the dashboard read the cache while a benchmark writes to it.
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def get(self, key: str) -> LLMResponse | None:
        if not self.enabled or self._conn is None:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT response_json FROM responses WHERE key = ?", (key,)
            ).fetchone()
        if row is None:
            self.stats.misses += 1
            return None
        self.stats.hits += 1
        return _response_from_json(row[0])

    def put(self, key: str, request: dict[str, Any], resp: LLMResponse) -> None:
        if not self.enabled or self._conn is None:
            return
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO responses "
                "(key, provider, model, request_json, response_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    key,
                    resp.provider,
                    resp.model,
                    json.dumps(request, sort_keys=True),
                    _response_to_json(resp),
                    time.time(),
                ),
            )
            self._conn.commit()
        self.stats.writes += 1

    def count(self) -> int:
        if not self.enabled or self._conn is None:
            return 0
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM responses").fetchone()[0]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
