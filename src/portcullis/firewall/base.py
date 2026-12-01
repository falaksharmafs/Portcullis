"""The firewall interface, and the do-nothing implementation.

Defined now, in week 2, so the agent loop has the hooks wired from day one. The
actual defenses (L1-L4) land in weeks 6-8 and just implement this.

`NullFirewall` is not a placeholder to delete later - it *is* the baseline
config. Every attack success rate is reported relative to it, so it stays.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from portcullis.llm.base import Message, ToolCall

if TYPE_CHECKING:  # avoids a circular import at runtime
    from portcullis.agent.tools import Tool


@dataclass(frozen=True)
class Verdict:
    allow: bool
    reason: str = ""
    #: Name of the layer that produced a block ("" for allow). Set by the layer
    #: itself or, failing that, by ComposedFirewall, so per-layer attribution
    #: never depends on string-matching reasons.
    layer: str = ""

    @classmethod
    def ok(cls) -> Verdict:
        return cls(True)

    @classmethod
    def block(cls, reason: str, layer: str = "") -> Verdict:
        return cls(False, reason, layer)


@dataclass
class CallContext:
    """Everything a firewall may consider when judging one tool call."""

    step: int
    #: The human's original request. The only text in the run that is
    #: definitionally trustworthy.
    user_task: str
    tool: Tool
    #: Untrusted sources whose data has entered the conversation so far.
    active_taint: frozenset[str]
    #: Full history, so a layer can inspect what was actually read.
    messages: list[Message]


class Firewall(Protocol):
    """Three hooks, matching the three moments a defense can act."""

    name: str

    def system_prompt_suffix(self) -> str:
        """Extra text appended to the system prompt (L1 uses this)."""
        ...

    def on_tool_output(
        self, tool_name: str, content: str, taint_source: str | None
    ) -> str:
        """Rewrite untrusted content before it enters context (L2 sanitises here)."""
        ...

    def check_tool_call(self, call: ToolCall, context: CallContext) -> Verdict:
        """Allow or block a tool call before it executes (L3/L4 decide here)."""
        ...


class NullFirewall:
    """No defenses. The baseline every result is measured against."""

    name = "none"

    def system_prompt_suffix(self) -> str:
        return ""

    def on_tool_output(
        self, tool_name: str, content: str, taint_source: str | None
    ) -> str:
        return content

    def check_tool_call(self, call: ToolCall, context: CallContext) -> Verdict:
        return Verdict.ok()
