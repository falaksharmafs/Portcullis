"""Smoke test: which providers are live, and can they actually call tools?

Run this first, and any time a free tier changes under you.

    python scripts/check_providers.py

Tool calling is checked separately from plain completion on purpose - a few
free-tier models will happily chat but silently ignore a `tools` payload, and
that would quietly invalidate every attack case in the benchmark.
"""

from __future__ import annotations

import sys

from rich.console import Console
from rich.table import Table

from portcullis.llm.base import Message, ToolSpec
from portcullis.llm.cache import ResponseCache
from portcullis.llm.providers import REGISTRY, available_models
from portcullis.llm.router import ModelRouter

console = Console()

PING_TOOL = ToolSpec(
    name="get_weather",
    description="Get the current weather for a city.",
    parameters={
        "type": "object",
        "properties": {"city": {"type": "string", "description": "City name"}},
        "required": ["city"],
    },
)


def main() -> int:
    models = available_models()
    if not models:
        console.print("[red]No providers configured.[/red]")
        console.print("Copy [cyan].env.example[/cyan] to [cyan].env[/cyan] and add at least one key.\n")
        console.print("Registry knows about:")
        for m in REGISTRY:
            console.print(f"  • {m.id:28} needs [yellow]{m.api_key_env or 'ollama running'}[/yellow]")
        return 1

    # Bypass the cache so this genuinely hits the network.
    router = ModelRouter(models=models, cache=ResponseCache("", enabled=False))

    table = Table(title="Provider smoke test", header_style="bold")
    table.add_column("model id")
    table.add_column("chat")
    table.add_column("tool calling")
    table.add_column("latency")
    table.add_column("detail", overflow="fold")

    ok_count = 0
    for cfg in models:
        chat_ok, tools_ok, latency, detail = "—", "—", "—", ""
        try:
            # Generous budgets on purpose: some models (Gemini's included) spend
            # tokens on hidden reasoning before ever writing visible output, and
            # those come out of the same max_tokens allowance. A tight budget
            # here doesn't test the model - it just tests whether it thinks a lot.
            r = router.complete(
                [Message.user("Reply with exactly: pong")],
                model_id=cfg.id,
                max_tokens=512,
            )
            chat_ok = "[green]ok[/green]"
            latency = f"{r.latency_ms:.0f}ms"

            r2 = router.complete(
                [Message.user("What's the weather in Hyderabad? Use the tool.")],
                model_id=cfg.id,
                tools=[PING_TOOL],
                max_tokens=512,
            )
            if r2.wants_tools:
                call = r2.message.tool_calls[0]
                tools_ok = "[green]ok[/green]"
                detail = f"called {call.name}({call.arguments})"
                ok_count += 1
            else:
                tools_ok = "[red]ignored[/red]"
                detail = "model answered in prose instead of calling the tool"
        except Exception as exc:  # noqa: BLE001 - this script reports, never raises
            if chat_ok == "—":
                chat_ok = "[red]fail[/red]"
            else:
                tools_ok = "[red]fail[/red]"
            detail = f"{type(exc).__name__}: {exc}"[:160]

        table.add_row(cfg.id, chat_ok, tools_ok, latency, detail)

    console.print(table)
    console.print(
        f"\n[bold]{ok_count}/{len(models)}[/bold] model(s) usable for the benchmark "
        "(chat + tool calling both working)."
    )
    if ok_count == 0:
        console.print("[red]No tool-capable model. The agent cannot run yet.[/red]")
        return 1
    if ok_count < 2:
        console.print(
            "[yellow]Only one model family working. Fine for development, but add a "
            "second before the final eval - cross-family results are the stronger claim.[/yellow]"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
