"""Cache-fronted, rate-limit-aware model router.

Every LLM call in the project goes through here. It handles three things the
rest of the codebase should never think about:

  * cache lookup before any network call
  * free-tier request pacing (a token bucket per model)
  * failover to the next model when one hits its quota

One rule for benchmark integrity: **pin `model_id` for anything that produces a
number.** Failover is a development convenience; a result row that silently
came from a different model than the one in the header is a ruined experiment,
so `complete()` records which model actually served and the eval harness asserts
it matches what it asked for.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

from portcullis.config import settings
from portcullis.llm.base import (
    LLMResponse,
    Message,
    ProviderError,
    RateLimited,
    ToolSpec,
)
from portcullis.llm.cache import ResponseCache, request_key
from portcullis.llm.providers import (
    ModelConfig,
    OpenAICompatProvider,
    available_models,
    get_model,
)

log = logging.getLogger(__name__)


class RouterExhausted(RuntimeError):
    """Every candidate model failed. Carries the per-model reasons."""

    def __init__(self, failures: dict[str, str]) -> None:
        detail = "; ".join(f"{k}: {v}" for k, v in failures.items()) or "no models configured"
        super().__init__(f"all models exhausted ({detail})")
        self.failures = failures


class _Pacer:
    """Keeps us under a free tier's requests-per-minute limit.

    If a model allows 30 requests/minute, that's one every 2 seconds. So before
    each call we just sleep until 2 seconds have passed since the last one.
    """

    def __init__(self, requests_per_minute: int) -> None:
        self.min_seconds_between_calls = 60.0 / max(requests_per_minute, 1)
        self.last_call_at = 0.0

    def wait(self) -> None:
        seconds_since_last = time.monotonic() - self.last_call_at
        if seconds_since_last < self.min_seconds_between_calls:
            time.sleep(self.min_seconds_between_calls - seconds_since_last)
        self.last_call_at = time.monotonic()


@dataclass
class RouterStats:
    calls: int = 0
    cache_hits: int = 0
    network_calls: int = 0
    rate_limit_events: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0


class ModelRouter:
    def __init__(
        self,
        models: list[ModelConfig] | None = None,
        cache: ResponseCache | None = None,
    ) -> None:
        cfg = settings()
        self.models = models if models is not None else available_models()
        self.cache = cache or ResponseCache(cfg.cache_path, enabled=cfg.cache_enabled)
        self.stats = RouterStats()
        self._providers: dict[str, OpenAICompatProvider] = {}
        self._pacers: dict[str, _Pacer] = {
            m.id: _Pacer(m.rpm_limit) for m in self.models
        }

    # -- internals --

    def _provider(self, cfg: ModelConfig) -> OpenAICompatProvider:
        if cfg.id not in self._providers:
            self._providers[cfg.id] = OpenAICompatProvider(cfg)
        return self._providers[cfg.id]

    def _candidates(self, model_id: str | None) -> list[ModelConfig]:
        if model_id is not None:
            return [get_model(model_id)]
        if not self.models:
            raise RouterExhausted({})
        return list(self.models)

    # -- public --

    def complete(
        self,
        messages: list[Message],
        *,
        model_id: str | None = None,
        tools: list[ToolSpec] | None = None,
        temperature: float = 0.0,
        max_tokens: int = 1024,
        seed: int | None = 7,
    ) -> LLMResponse:
        """Complete against `model_id`, or the pool in order if None.

        `seed` defaults to a fixed value: benchmark runs should be as
        deterministic as the providers allow.

        Free tiers rate-limit on more than just requests/minute - token
        throughput matters too, and a growing agent conversation eats far more
        tokens per call than the smoke test's short pings do. So on top of the
        per-model pacer, a rate limit gets a few slow retries (5s, 10s, 20s)
        before giving up - "everything is rate limited right now" is usually
        temporary, not permanent, especially when there's only one model
        configured and there's nothing else to fall back to.
        """
        self.stats.calls += 1
        backoffs = [5.0, 10.0, 20.0]

        for attempt in range(len(backoffs) + 1):
            failures: dict[str, str] = {}
            any_rate_limited = False

            for cfg in self._candidates(model_id):
                key = request_key(
                    provider=cfg.provider,
                    model=cfg.model,
                    messages=messages,
                    tools=tools,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    seed=seed,
                )
                hit = self.cache.get(key)
                if hit is not None:
                    self.stats.cache_hits += 1
                    # Cache rows predate this call, so restore the identity the
                    # caller cares about rather than trusting the stored string.
                    hit.model = cfg.id
                    hit.provider = cfg.provider
                    return hit

                self._pacers.setdefault(cfg.id, _Pacer(cfg.rpm_limit)).wait()
                try:
                    resp = self._provider(cfg).complete(
                        messages,
                        model=cfg.model,
                        tools=tools,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        seed=seed,
                    )
                except RateLimited as exc:
                    self.stats.rate_limit_events += 1
                    failures[cfg.id] = f"rate limited ({exc})"
                    any_rate_limited = True
                    log.warning("rate limited on %s, trying next model", cfg.id)
                    continue
                except ProviderError as exc:
                    failures[cfg.id] = str(exc)
                    log.warning("provider error on %s: %s", cfg.id, exc)
                    continue

                self.stats.network_calls += 1
                self.stats.prompt_tokens += resp.usage.prompt_tokens
                self.stats.completion_tokens += resp.usage.completion_tokens
                self.cache.put(key, {"model": cfg.id, "n_messages": len(messages)}, resp)
                return resp

            if any_rate_limited and attempt < len(backoffs):
                wait_s = backoffs[attempt]
                log.warning("all candidates rate limited, retrying in %.0fs", wait_s)
                time.sleep(wait_s)
                continue
            raise RouterExhausted(failures)

        raise RouterExhausted({})  # unreachable, satisfies type checkers
