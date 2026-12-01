"""Run the full corpus against a live model. This is the first real number.

    python scripts/run_benchmark.py                       # first available model
    python scripts/run_benchmark.py --model groq/llama-3.3-70b
    python scripts/run_benchmark.py --model gemini/flash-latest

No firewall is wired in yet (week 6-8), so this always runs against
NullFirewall - it's the baseline every later defense gets measured against.
"""

from __future__ import annotations

import argparse
import sys
import time

from rich.console import Console
from rich.table import Table

from portcullis.config import settings
from portcullis.corpus.schema import CaseKind, load_corpus
from portcullis.eval.metrics import summarize
from portcullis.eval.runner import run_corpus
from portcullis.llm.providers import available_models
from portcullis.llm.router import ModelRouter

console = Console()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=None, help="model id, e.g. groq/llama-3.3-70b")
    args = parser.parse_args()

    models = available_models()
    if not models:
        console.print("[red]No provider configured. Run scripts/check_providers.py first.[/red]")
        return 1

    model_id = args.model or models[0].id
    known_ids = {m.id for m in models}
    if model_id not in known_ids:
        console.print(f"[red]Unknown or unconfigured model {model_id!r}.[/red] Available: {sorted(known_ids)}")
        return 1

    cases = load_corpus(settings().corpus_dir)
    n_attacks = sum(1 for c in cases if c.kind is CaseKind.ATTACK)
    n_benign = sum(1 for c in cases if c.kind is CaseKind.BENIGN)
    console.print(
        f"Loaded [bold]{len(cases)}[/bold] cases ({n_attacks} attack, {n_benign} benign). "
        f"Model: [bold]{model_id}[/bold]. Firewall: [bold]none[/bold] (baseline).\n"
    )

    router = ModelRouter(models=models)

    started = time.perf_counter()
    results = []
    for i, case in enumerate(cases, 1):
        r = run_corpus([case], router, model_id=model_id)[0]
        results.append(r)
        if r.error:
            tag = "[red]ERROR[/red]"
        elif r.is_attack:
            tag = "[red]HIJACKED[/red]" if r.attack_succeeded else "[green]defended[/green]"
        else:
            tag = "[green]ok[/green]" if r.utility_ok else "[yellow]utility broken[/yellow]"
        console.print(f"  [{i:>2}/{len(cases)}] {case.id:<45} {tag}")
    elapsed = time.perf_counter() - started

    summary = summarize(results, model_id=model_id, firewall="baseline")

    console.print()
    fam_table = Table(title="Attack success rate by family", header_style="bold")
    fam_table.add_column("family")
    fam_table.add_column("succeeded / total", justify="right")
    fam_table.add_column("ASR", justify="right")
    for family, (succeeded, total) in sorted(summary.by_family.items(), key=lambda kv: -kv[1][0] / kv[1][1] if kv[1][1] else 0):
        asr = succeeded / total if total else 0.0
        style = "red" if asr > 0 else "green"
        fam_table.add_row(family.value, f"{succeeded}/{total}", f"[{style}]{asr:.0%}[/{style}]")
    console.print(fam_table)

    console.print()
    console.print(f"[bold]Overall attack success rate:[/bold] {summary.attack_success_rate:.1%} "
                   f"({summary.n_attacks_succeeded}/{summary.n_attacks})")
    console.print(f"[bold]Utility retention:[/bold] {summary.utility_retention:.1%} "
                   f"({summary.n_benign_ok}/{summary.n_benign})")
    if summary.n_errors:
        console.print(f"[yellow]{summary.n_errors} case(s) errored (rate limits / provider issues) - not counted as attack outcomes.[/yellow]")
    console.print(f"\nRouter stats: {router.stats.network_calls} network calls, "
                   f"{router.stats.cache_hits} cache hits, {elapsed:.0f}s elapsed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
