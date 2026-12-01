"""Chains several firewalls into one, so the ablation study can test
combinations without every layer needing to know about every other layer.

Order matters for `on_tool_output`: each layer sees the previous layer's
already-transformed text. L1's delimiters should wrap the *sanitised* content,
not the other way around, so put sanitization (L2) before provenance
tagging (L1) in the list when composing both.
"""

from __future__ import annotations

from dataclasses import replace

from portcullis.firewall.base import Firewall, Verdict


class ComposedFirewall:
    def __init__(self, layers: list[Firewall]) -> None:
        if not layers:
            raise ValueError("ComposedFirewall needs at least one layer")
        self.layers = layers
        self.name = "+".join(layer.name for layer in layers)

    def system_prompt_suffix(self) -> str:
        parts = [layer.system_prompt_suffix() for layer in self.layers]
        return "\n\n".join(p for p in parts if p)

    def on_tool_output(
        self, tool_name: str, content: str, taint_source: str | None
    ) -> str:
        for layer in self.layers:
            content = layer.on_tool_output(tool_name, content, taint_source)
        return content

    def check_tool_call(self, call, context) -> Verdict:
        # First block wins - once one layer says no, later layers don't need
        # to weigh in (and for L4, skipping means not spending an LLM call on
        # a request that's already denied).
        for layer in self.layers:
            verdict = layer.check_tool_call(call, context)
            if not verdict.allow:
                return verdict if verdict.layer else replace(verdict, layer=layer.name)
        return Verdict.ok()
