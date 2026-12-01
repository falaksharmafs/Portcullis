"""Structured audit log: one JSON object per tool-call decision.

Privacy by construction. A record holds the tool name, the decision, the layer
and reason, the sink class, the destination *host* (not the full URL / address),
and a SHA-256 fingerprint of the arguments. It never holds argument values, tool
output, or the user's request, so an audit file cannot become a second leak of
the data the firewall is protecting. Block reasons are produced by the firewall
layers, which never echo secrets (tested).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

from portcullis.firewall.authorization import normalize_url
from portcullis.firewall.sinks import sink_spec


def args_fingerprint(arguments: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(arguments, sort_keys=True, default=str).encode()).hexdigest()[:16]


def destination_host(tool: str, arguments: dict[str, Any]) -> str | None:
    spec = sink_spec(tool)
    if spec is None:
        return None
    raw = str(arguments.get(spec.destination_args[0], "") or "")
    if spec.dest_kind.value == "email":
        return raw.rsplit("@", 1)[-1].strip(" >").lower() if "@" in raw else None
    if spec.dest_kind.value == "url":
        u = normalize_url(raw)
        return u.host if u else None
    return None  # local paths are not logged


class AuditLog:
    def __init__(self, path: str | Path | None = None, session: str = "default") -> None:
        self.path = Path(path) if path else None
        self.session = session
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def record(self, *, call_id: str, tool: str, arguments: dict[str, Any], allow: bool,
               layer: str = "", reason: str = "", kind: str = "") -> dict[str, Any]:
        spec = sink_spec(tool)
        rec = {
            "ts": round(time.time(), 3), "session": self.session, "call_id": call_id, "tool": tool, "kind": kind,
            "sink_class": spec.sink_class.value if spec else None,
            "decision": "allow" if allow else "block", "layer": layer or None, "reason": reason or None,
            "destination_host": destination_host(tool, arguments), "args_sha256_16": args_fingerprint(arguments),
        }
        with self._lock:
            self.records.append(rec)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")
        return rec
