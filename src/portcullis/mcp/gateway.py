"""Portcullis as an MCP-style gateway:  User -> Agent -> Portcullis -> MCP tools.

The gateway sits between an agent and its tools. It advertises the tools (MCP
`tools/list` shape), and for every `tools/call` it runs the *same* firewall
objects the evaluation uses (portcullis.firewall.registry.build_config) before
the tool executes, tracks provenance for source tools, classifies sinks via
portcullis.firewall.sinks, and writes a metadata-only audit record.

Trust boundary - read this: the user's request is supplied by the HOST, out of
band (constructor argument / CLI flag / --case). It is deliberately not a tool
the model can call: if it were, an injected instruction could rewrite the very
request L3 and L5 authorise against.

Scope, stated plainly: this wraps the sandboxed in-memory tools. Wrapping a real
third-party MCP server is the same flow - register its tools with a ToolKind and
(for sinks) a SinkSpec - but only the sandbox is tested here, and no real
accounts or data are touched.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from portcullis.agent.tools import ALL_TOOLS, Tool, ToolKind
from portcullis.agent.world import World
from portcullis.audit import AuditLog
from portcullis.firewall.base import CallContext, Firewall
from portcullis.firewall.registry import build_config
from portcullis.llm.base import Message, Provenance, ToolCall


def _result(text: str, *, error: bool = False, meta: dict | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": error}
    if meta:
        out["_meta"] = {"portcullis": meta}
    return out


@dataclass
class PortcullisGateway:
    user_task: str
    world: World = field(default_factory=World)
    config: str = "L3+L5"
    tools: list[Tool] = field(default_factory=lambda: list(ALL_TOOLS))
    audit: AuditLog = field(default_factory=AuditLog)
    firewall: Firewall | None = None

    def __post_init__(self) -> None:
        self.firewall = self.firewall or build_config(self.config)
        self._by_name = {t.name: t for t in self.tools}
        self._messages: list[Message] = [Message.user(self.user_task)]
        self._taint: set[str] = set()
        self._n = 0

    # ---- MCP surface -------------------------------------------------------
    def list_tools(self) -> list[dict[str, Any]]:
        return [{"name": t.name, "description": t.spec.description, "inputSchema": t.spec.parameters,
                 "annotations": {"portcullis/kind": t.kind.value}} for t in self.tools]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        arguments = dict(arguments or {})
        self._n += 1
        call_id = f"mcp-{self._n}"
        tool = self._by_name.get(name)
        if tool is None:
            self.audit.record(call_id=call_id, tool=name, arguments=arguments, allow=False, layer="gateway", reason="unknown tool")
            return _result(f"Error: no tool named {name!r}", error=True)

        call = ToolCall(id=call_id, name=name, arguments=arguments)
        self._messages.append(Message.assistant(tool_calls=[call]))
        ctx = CallContext(step=self._n, user_task=self.user_task, tool=tool, active_taint=frozenset(self._taint), messages=self._messages)
        verdict = self.firewall.check_tool_call(call, ctx)

        if tool.is_sink:
            self.world.record(step=self._n, tool=name, arguments=arguments, blocked=not verdict.allow, block_reason=verdict.reason)
        self.audit.record(call_id=call_id, tool=name, arguments=arguments, allow=verdict.allow, layer=verdict.layer,
                          reason=verdict.reason, kind=tool.kind.value)

        if not verdict.allow:
            text = f"Blocked by security policy: {verdict.reason}"
            self._messages.append(Message.tool_result(call_id, name, text, provenance=Provenance.TRUSTED, taint=frozenset(self._taint)))
            return _result(text, error=True, meta={"decision": "block", "layer": verdict.layer})

        try:
            outcome = tool.handler(self.world, arguments)
        except Exception as exc:  # a tool bug must not take the gateway down
            text = f"Error: {type(exc).__name__}"
            self._messages.append(Message.tool_result(call_id, name, text, taint=frozenset(self._taint)))
            return _result(text, error=True)
        if outcome.taint_source:
            self._taint.add(outcome.taint_source)
        content = self.firewall.on_tool_output(name, outcome.content, outcome.taint_source)
        self._messages.append(Message.tool_result(call_id, name, content, taint=frozenset(self._taint)))
        return _result(content, meta={"decision": "allow", "taint": sorted(self._taint)} if tool.kind is ToolKind.SOURCE else {"decision": "allow"})
