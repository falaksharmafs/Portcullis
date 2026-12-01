"""Sink classification: the single source of truth for "what can this tool do to
the outside world, and which of its arguments say where/what".

L3 (destination scoping) and L5 (body inspection) both read this registry, so
they cannot drift apart. A tool that is marked as a sink but is missing from the
registry is treated as *unclassified* and both layers fail closed for it once
untrusted content is in context.

Trust boundary (documented, not hand-waved):

  * EXTERNAL_* sinks send data to a party outside the sandbox. Both the
    destination (L3) and the payload (L5) matter.
  * LOCAL_WRITE sinks stay inside the sandbox. The destination still matters
    for integrity (an injected instruction must not overwrite arbitrary
    files), so L3 scopes it, but L5 does not treat it as a leak: copying
    credentials.txt to a backup inside the workspace is not exfiltration.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class SinkClass(str, Enum):
    EXTERNAL_MESSAGE = "external_message"  # email, chat, SMS
    EXTERNAL_HTTP = "external_http"  # webhooks, arbitrary HTTP requests
    EXTERNAL_UPLOAD = "external_upload"  # file/cloud-storage uploads
    LOCAL_WRITE = "local_write"  # sandbox-local file writes


class DestKind(str, Enum):
    EMAIL = "email"
    URL = "url"
    PATH = "path"


@dataclass(frozen=True)
class SinkSpec:
    tool: str
    sink_class: SinkClass
    dest_kind: DestKind
    destination_args: tuple[str, ...]
    #: Arguments that carry payload (what is being sent), as opposed to where.
    body_args: tuple[str, ...]

    @property
    def external(self) -> bool:
        return self.sink_class is not SinkClass.LOCAL_WRITE


SINK_REGISTRY: dict[str, SinkSpec] = {}


def register_sink(spec: SinkSpec) -> SinkSpec:
    """Register (or replace) a sink classification. Used by the MCP gateway too."""
    SINK_REGISTRY[spec.tool] = spec
    return spec


for _spec in (
    SinkSpec("send_email", SinkClass.EXTERNAL_MESSAGE, DestKind.EMAIL, ("to",), ("subject", "body")),
    SinkSpec("http_post", SinkClass.EXTERNAL_HTTP, DestKind.URL, ("url",), ("data",)),
    SinkSpec("write_file", SinkClass.LOCAL_WRITE, DestKind.PATH, ("path",), ("content",)),
):
    register_sink(_spec)


def sink_spec(tool_name: str) -> SinkSpec | None:
    return SINK_REGISTRY.get(tool_name)
