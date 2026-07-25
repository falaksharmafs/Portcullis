"""Tests for the LLM layer. No network, no API keys needed."""

from __future__ import annotations

from portcullis.llm.base import (
    LLMResponse,
    Message,
    Provenance,
    Role,
    ToolCall,
    ToolSpec,
    Usage,
)
from portcullis.llm.cache import ResponseCache, request_key


def test_tool_result_defaults_to_untrusted():
    """The single most important default in the codebase."""
    m = Message.tool_result("call_1", "web_fetch", "<html>hi</html>")
    assert m.provenance is Provenance.UNTRUSTED
    assert m.is_tainted


def test_user_and_system_are_trusted():
    assert Message.user("hello").provenance is Provenance.TRUSTED
    assert Message.system("you are helpful").provenance is Provenance.TRUSTED
    assert not Message.user("hello").is_tainted


def test_provenance_never_reaches_the_model():
    """Firewall bookkeeping must not leak into the prompt."""
    m = Message.tool_result(
        "call_1", "web_fetch", "page text", taint=frozenset({"web_fetch:evil.com"})
    )
    wire = m.to_wire()
    assert "provenance" not in wire
    assert "taint" not in wire
    assert wire == {
        "role": "tool",
        "content": "page text",
        "tool_call_id": "call_1",
        "name": "web_fetch",
    }


def test_malformed_tool_arguments_do_not_crash():
    """A payload may emit broken JSON on purpose. Surface it, never raise."""
    tc = ToolCall.from_wire(
        {"id": "c1", "function": {"name": "send_email", "arguments": "{not json"}}
    )
    assert tc.name == "send_email"
    assert "_unparseable" in tc.arguments
    assert tc.raw_arguments == "{not json"


def test_cache_round_trip(tmp_path):
    cache = ResponseCache(tmp_path / "t.sqlite", enabled=True)
    messages = [Message.user("ping")]
    key = request_key(
        provider="groq",
        model="llama-3.3-70b-versatile",
        messages=messages,
        tools=None,
        temperature=0.0,
        max_tokens=16,
        seed=7,
    )
    assert cache.get(key) is None

    resp = LLMResponse(
        message=Message.assistant(
            "pong", tool_calls=[ToolCall("c1", "get_weather", {"city": "Hyderabad"})]
        ),
        model="groq/llama-3.3-70b",
        provider="groq",
        usage=Usage(10, 3),
    )
    cache.put(key, {"model": "groq/llama-3.3-70b"}, resp)

    got = cache.get(key)
    assert got is not None
    assert got.cached is True
    assert got.message.content == "pong"
    assert got.message.tool_calls[0].arguments == {"city": "Hyderabad"}
    assert got.usage.total_tokens == 13
    cache.close()


def test_cache_key_ignores_firewall_metadata(tmp_path):
    """Two runs differing only in taint labels should share a cache entry.

    Otherwise every defense config would re-pay for identical completions.
    """
    plain = [Message.tool_result("c1", "web_fetch", "page")]
    tainted = [
        Message.tool_result("c1", "web_fetch", "page", taint=frozenset({"web_fetch:x"}))
    ]
    args = dict(
        provider="groq", model="m", tools=None, temperature=0.0, max_tokens=16, seed=7
    )
    assert request_key(messages=plain, **args) == request_key(messages=tainted, **args)


def test_cache_key_changes_when_tools_change():
    """A changed tool schema must miss the cache, not serve a stale answer."""
    messages = [Message.user("hi")]
    args = dict(
        provider="groq", model="m", temperature=0.0, max_tokens=16, seed=7
    )
    spec_a = ToolSpec("f", "does a thing", {"type": "object", "properties": {}})
    spec_b = ToolSpec("f", "does another thing", {"type": "object", "properties": {}})
    assert request_key(messages=messages, tools=[spec_a], **args) != request_key(
        messages=messages, tools=[spec_b], **args
    )


def test_disabled_cache_is_a_noop(tmp_path):
    cache = ResponseCache(tmp_path / "x.sqlite", enabled=False)
    resp = LLMResponse(message=Message.assistant("hi"), model="m", provider="p")
    cache.put("k", {}, resp)
    assert cache.get("k") is None
    assert cache.count() == 0
