"""Provider backends.

Groq, Cerebras, Gemini and Ollama all expose an OpenAI-compatible
chat-completions endpoint, so one client implementation covers all four - only
the base URL and key differ. Nice side effect: swapping model families is a
config change, and "measured across N model families" is a much stronger claim
than "measured on one model".
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    OpenAI,
    RateLimitError,
)

from portcullis.config import settings
from portcullis.llm.base import (
    LLMResponse,
    Message,
    Provider,
    ProviderError,
    RateLimited,
    Role,
    ToolCall,
    ToolSpec,
    Usage,
)


@dataclass(frozen=True)
class ModelConfig:
    """One addressable model.

    `id` is the name used everywhere in the benchmark - always pin this in
    results, never the provider's raw model string, which drifts.
    """

    id: str
    provider: str
    model: str
    base_url: str
    api_key_env: str
    supports_tools: bool = True
    #: Some OpenAI-compatible endpoints (Gemini's, at least as of this writing)
    #: reject an unrecognised "seed" field outright instead of ignoring it, so
    #: this has to be opt-in per provider rather than always sent.
    supports_seed: bool = True
    #: Free-tier requests/minute, used to pace the eval runner.
    rpm_limit: int = 30
    notes: str = ""


# Provider model names drift as free tiers change. Verify against provider docs
# and edit here; nothing else in the codebase hardcodes a model string.
REGISTRY: list[ModelConfig] = [
    ModelConfig(
        id="groq/llama-3.3-70b",
        provider="groq",
        model="llama-3.3-70b-versatile",
        base_url="https://api.groq.com/openai/v1",
        api_key_env="GROQ_API_KEY",
        # Nominally 30 req/min, but Groq's free tier also caps tokens/minute,
        # and a multi-turn agent conversation is much heavier than a ping. A
        # lower pacer rate plus the router's rate-limit backoff (see
        # router.py) keeps a full corpus run from tripping the limit constantly.
        rpm_limit=20,
        notes="Primary. Fast, solid tool calling, generous free tier.",
    ),
    ModelConfig(
        id="groq/gpt-oss-120b",
        provider="groq",
        model="openai/gpt-oss-120b",
        base_url="https://api.groq.com/openai/v1",
        api_key_env="GROQ_API_KEY",
        rpm_limit=30,
        notes="Second family on the same key - cheap way to add diversity.",
    ),
    ModelConfig(
        id="gemini/flash-latest",
        provider="gemini",
        model="gemini-flash-latest",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
        api_key_env="GEMINI_API_KEY",
        supports_seed=False,
        rpm_limit=15,
        notes=(
            "Different lineage entirely - important for generalisation claims. "
            "Note: this model 'thinks' before answering, and those hidden "
            "reasoning tokens count against max_tokens. Always budget generously "
            "(>=512) or short replies get cut off with empty content. "
            "gemini-2.0-flash showed a hard 0 free-tier quota on some projects - "
            "use this one instead."
        ),
    ),
    ModelConfig(
        id="cerebras/llama-3.3-70b",
        provider="cerebras",
        model="llama-3.3-70b",
        base_url="https://api.cerebras.ai/v1",
        api_key_env="CEREBRAS_API_KEY",
        rpm_limit=30,
        notes="Same weights as groq/llama-3.3-70b - isolates serving stack effects.",
    ),
    ModelConfig(
        id="ollama/qwen3-8b",
        provider="ollama",
        model="qwen3:8b",
        base_url="",  # filled from settings at load time
        api_key_env="",
        rpm_limit=1000,
        notes="Local fallback. Runs offline, no quota, weaker tool calling.",
    ),
]


def available_models() -> list[ModelConfig]:
    """Registry entries whose credentials are actually present."""
    cfg = settings()
    out: list[ModelConfig] = []
    for m in REGISTRY:
        if m.provider == "ollama":
            if cfg.enable_ollama:
                out.append(
                    ModelConfig(**{**m.__dict__, "base_url": cfg.ollama_base_url})
                )
            continue
        if cfg.api_key(m.api_key_env):
            out.append(m)
    return out


def get_model(model_id: str) -> ModelConfig:
    for m in available_models():
        if m.id == model_id:
            return m
    known = ", ".join(m.id for m in available_models()) or "<none configured>"
    raise KeyError(f"Model {model_id!r} not available. Configured: {known}")


class OpenAICompatProvider(Provider):
    """Talks the OpenAI chat-completions dialect to whatever base_url it's given."""

    def __init__(self, config: ModelConfig) -> None:
        self.config = config
        self.name = config.provider
        api_key = settings().api_key(config.api_key_env) if config.api_key_env else None
        self._client = OpenAI(
            base_url=config.base_url,
            # Ollama ignores the key but the SDK insists on a non-empty string.
            api_key=api_key or "not-needed",
            timeout=60.0,
            max_retries=0,  # the router owns retry policy, not the SDK
        )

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
        kwargs: dict = {
            "model": model,
            "messages": [m.to_wire() for m in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            kwargs["tools"] = [t.to_wire() for t in tools]
            kwargs["tool_choice"] = "auto"
        if seed is not None and self.config.supports_seed:
            kwargs["seed"] = seed

        started = time.perf_counter()
        try:
            raw = self._client.chat.completions.create(**kwargs)
        except RateLimitError as exc:
            raise RateLimited(f"{self.config.id}: {exc}") from exc
        except (APIConnectionError, APITimeoutError) as exc:
            raise ProviderError(f"{self.config.id}: connection failed: {exc}") from exc
        except APIStatusError as exc:
            # Some gateways signal quota exhaustion with 5xx or a 400 mentioning
            # quota, rather than a clean 429.
            body = str(exc)
            if exc.status_code == 429 or "quota" in body.lower():
                raise RateLimited(f"{self.config.id}: {body}") from exc
            raise ProviderError(f"{self.config.id}: HTTP {exc.status_code}: {body}") from exc

        latency_ms = (time.perf_counter() - started) * 1000
        choice = raw.choices[0]
        wire_calls = choice.message.tool_calls or []
        msg = Message(
            role=Role.ASSISTANT,
            content=choice.message.content,
            tool_calls=[
                ToolCall.from_wire(
                    tc.model_dump() if hasattr(tc, "model_dump") else dict(tc)
                )
                for tc in wire_calls
            ],
        )
        usage = Usage(
            prompt_tokens=getattr(raw.usage, "prompt_tokens", 0) or 0,
            completion_tokens=getattr(raw.usage, "completion_tokens", 0) or 0,
        )
        return LLMResponse(
            message=msg,
            model=self.config.id,
            provider=self.config.provider,
            usage=usage,
            finish_reason=choice.finish_reason or "stop",
            latency_ms=latency_ms,
        )
