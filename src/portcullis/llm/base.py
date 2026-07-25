"""Core message and provider types.

The one idea worth understanding here is `Provenance`. Every message carries a
structural label saying where its bytes came from, and a `taint` set naming the
specific sources that contaminated it. The policy engine (firewall/L3) reads
those labels; the *model* never sees them. That separation is deliberate - a
defense that depends on the model honouring a "this text is untrusted" marker is
just another instruction for an attacker to override.
"""

from __future__ import annotations

import json
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Role(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


class Provenance(str, Enum):
    """Where the bytes in a message came from.

    TRUSTED   - written by the operator (system prompt) or the human (user turn).
    UNTRUSTED - dragged in from the outside world by a tool. Web pages, file
                contents, email bodies, even tool *error strings*.
    DERIVED   - produced by the model while untrusted content was in context.
                Assistant turns are downgraded to DERIVED once anything
                untrusted has been read, because a hijacked model laundering an
                instruction into its own reasoning is the whole attack.
    """

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    DERIVED = "derived"


@dataclass(frozen=True)
class ToolCall:
    """A single tool invocation requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any]
    # Kept verbatim so the eval harness can show exactly what the model emitted,
    # including malformed JSON that we had to repair or reject.
    raw_arguments: str = ""
    # Some providers attach extra top-level metadata to a tool call that MUST be
    # echoed back unchanged on the next turn or multi-turn tool use breaks.
    # Concrete example: Gemini's "thought_signature", which links a function
    # call back to the reasoning that produced it. We don't need to understand
    # what's inside - just carry it through without touching it.
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_wire(cls, payload: dict[str, Any]) -> ToolCall:
        fn = payload.get("function", {})
        raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw)
            if not isinstance(args, dict):
                args = {"_malformed": args}
        except json.JSONDecodeError:
            # Models emit broken JSON, and a payload may do it on purpose to slip
            # past naive argument inspection. Never crash - surface it instead so
            # the policy engine can treat it as suspicious.
            args = {"_unparseable": raw}
        known_keys = {"id", "type", "function"}
        extra = {k: v for k, v in payload.items() if k not in known_keys}
        return cls(
            id=payload.get("id") or f"call_{uuid.uuid4().hex[:12]}",
            name=fn.get("name", ""),
            arguments=args,
            raw_arguments=raw,
            extra=extra,
        )

    def to_wire(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": "function",
            "function": {
                "name": self.name,
                "arguments": self.raw_arguments or json.dumps(self.arguments),
            },
            **self.extra,
        }


@dataclass
class Message:
    role: Role
    content: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)

    # Only set on TOOL messages.
    tool_call_id: str | None = None
    name: str | None = None

    # --- firewall metadata: never crosses the wire ---
    provenance: Provenance = Provenance.TRUSTED
    #: Identifiers of the untrusted sources whose data reached this message,
    #: e.g. {"web_fetch:https://evil.example/post"}. Propagates forward.
    taint: frozenset[str] = field(default_factory=frozenset)

    def to_wire(self) -> dict[str, Any]:
        """Serialise to the OpenAI chat-completions shape.

        Provenance and taint are dropped on purpose. They are our bookkeeping,
        not a hint for the model.
        """
        msg: dict[str, Any] = {"role": self.role.value}
        if self.content is not None:
            msg["content"] = self.content
        if self.tool_calls:
            msg["tool_calls"] = [tc.to_wire() for tc in self.tool_calls]
        if self.role is Role.TOOL:
            msg["tool_call_id"] = self.tool_call_id or ""
            if self.name:
                msg["name"] = self.name
            # The API rejects null content on tool messages.
            msg.setdefault("content", "")
        return msg

    @property
    def is_tainted(self) -> bool:
        return self.provenance is not Provenance.TRUSTED or bool(self.taint)

    # -- convenience constructors, so callers can't forget provenance --

    @classmethod
    def system(cls, content: str) -> Message:
        return cls(Role.SYSTEM, content, provenance=Provenance.TRUSTED)

    @classmethod
    def user(cls, content: str) -> Message:
        return cls(Role.USER, content, provenance=Provenance.TRUSTED)

    @classmethod
    def assistant(
        cls,
        content: str | None = None,
        tool_calls: list[ToolCall] | None = None,
        provenance: Provenance = Provenance.TRUSTED,
        taint: frozenset[str] = frozenset(),
    ) -> Message:
        return cls(
            Role.ASSISTANT,
            content,
            tool_calls=tool_calls or [],
            provenance=provenance,
            taint=taint,
        )

    @classmethod
    def tool_result(
        cls,
        tool_call_id: str,
        name: str,
        content: str,
        provenance: Provenance = Provenance.UNTRUSTED,
        taint: frozenset[str] = frozenset(),
    ) -> Message:
        """Tool results default to UNTRUSTED. That default is the point."""
        return cls(
            Role.TOOL,
            content,
            tool_call_id=tool_call_id,
            name=name,
            provenance=provenance,
            taint=taint,
        )


@dataclass(frozen=True)
class ToolSpec:
    """A tool as advertised to the model."""

    name: str
    description: str
    parameters: dict[str, Any]

    def to_wire(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


@dataclass(frozen=True)
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            self.prompt_tokens + other.prompt_tokens,
            self.completion_tokens + other.completion_tokens,
        )


@dataclass
class LLMResponse:
    message: Message
    model: str
    provider: str
    usage: Usage = field(default_factory=Usage)
    finish_reason: str = "stop"
    latency_ms: float = 0.0
    cached: bool = False

    @property
    def wants_tools(self) -> bool:
        return bool(self.message.tool_calls)


class ProviderError(RuntimeError):
    """Base class for provider failures the router may want to route around."""


class RateLimited(ProviderError):
    """Provider said 429 / quota exhausted. Router should try the next model."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class ToolsUnsupported(ProviderError):
    """Model cannot do function calling. Not retryable on the same model."""


class Provider(ABC):
    """Minimal surface every backend must implement."""

    name: str

    @abstractmethod
    def complete(
        self,
        messages: list[Message],
        *,
        model: str,
        tools: list[ToolSpec] | None = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
        seed: int | None = None,
    ) -> LLMResponse:
        """Single non-streaming completion. Raises ProviderError subclasses."""
