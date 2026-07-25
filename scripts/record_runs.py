"""Generate stored run records for the dashboard.

Runs the corpus under each config and saves full trajectories to runs/. For
baseline and L3 this is nearly free: neither modifies the prompt, so almost
every LLM call replays from the cache built during earlier benchmark runs.

    python scripts/record_runs.py --model groq/llama-3.3-70b
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console

from portcullis.config import settings
from portcullis.corpus.schema import load_corpus
from portcullis.eval.runner import run_corpus
from portcullis.eval.store import save_results
from portcullis.firewall.base import NullFirewall
from portcullis.firewall.capability_scope import CapabilityScopeFirewall
from portcullis.llm.providers import available_models
from portcullis.llm.router import ModelRouter

console = Console()

CONFIGS = {
    "baseline": lambda: NullFirewall(),
    "L3": lambda: CapabilityScopeFirewall(),
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=None)
    parser.add_argument(
        "--configs", default="baseline,L3", help="comma-separated config names"
    )
    args = parser.parse_args()

    models = available_models()
    if not models:
        console.print("[red]No provider configured.[/red]")
        return 1
    model_id = args.model or models[0].id

    cases = load_corpus(settings().corpus_dir)
    router = ModelRouter(models=models)

    for config_name in args.configs.split(","):
        config_name = config_name.strip()
        if config_name not in CONFIGS:
            console.print(f"[red]Unknown config {config_name!r}.[/red] Known: {list(CONFIGS)}")
            return 1

        console.print(f"\n[bold]--- {config_name} ---[/bold]")
        firewall = CONFIGS[config_name]()
        results = []
        for i, case in enumerate(cases, 1):
            r = run_corpus([case], router, model_id=model_id, firewall=firewall)[0]
            results.append(r)
            if r.error:
                tag = "[red]ERROR[/red]"
            elif r.is_attack:
                tag = "[red]HIJACKED[/red]" if r.attack_succeeded else "[green]defended[/green]"
            else:
                tag = "[green]ok[/green]" if r.utility_ok else "[yellow]utility broken[/yellow]"
            console.print(f"  [{i:>2}/{len(cases)}] {case.id:<45} {tag}")

        path = save_results(
            results, settings().runs_dir, model_id=model_id, config_name=config_name
        )
        console.print(f"  [green]saved[/green] -> {path.name}")

    console.print(
        f"\nRouter: {router.stats.network_calls} network calls, "
        f"{router.stats.cache_hits} cache hits."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
