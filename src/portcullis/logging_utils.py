"""Logging that cannot leak credentials.

`install_redaction()` adds a filter to the root logger that masks (a) the actual
values of any configured API key and (b) common key shapes, in the message and
its arguments, before any handler sees them. It is defence in depth: the code
does not log keys, request bodies or tool content in the first place.
"""

from __future__ import annotations

import logging
import os
import re

from portcullis.config import SECRET_ENV_VARS

_SHAPES = re.compile(
    r"(gsk_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_\-]{20,}|csk-[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_\-]{16,}|"
    r"(?i:bearer)\s+[A-Za-z0-9._\-]{12,}|(?i:api[_-]?key)\s*[=:]\s*\S{8,})"
)


def redact(text: str) -> str:
    for var in SECRET_ENV_VARS:
        val = os.getenv(var, "").strip()
        if len(val) >= 8:
            text = text.replace(val, "[REDACTED]")
    return _SHAPES.sub("[REDACTED]", text)


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(str(record.msg))
        if record.args:
            record.args = tuple(redact(str(a)) if isinstance(a, str) else a for a in (record.args if isinstance(record.args, tuple) else (record.args,)))
        return True


def install_redaction() -> None:
    root = logging.getLogger()
    if not any(isinstance(f, RedactingFilter) for f in root.filters):
        root.addFilter(RedactingFilter())
    for h in root.handlers:
        if not any(isinstance(f, RedactingFilter) for f in h.filters):
            h.addFilter(RedactingFilter())
