"""The headline chart: attack success rate and utility retention, per defense
config, on the same corpus and model. This is what proves each layer earns its
keep rather than just adding cost.

    python scripts/run_ablation.py --model groq/llama-3.3-70b
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console
from rich.table import Table

from portcullis.config import settings
from portcullis.corpus.schema import load_corpus
from portcullis.eval.metrics import summarize
from portcullis.eval.runner import run_corpus
from portcullis.firewall.base import NullFirewall
from portcullis.firewall.capability_scope import CapabilityScopeFirewall
from portcullis.firewall.compose import ComposedFirewall
from portcullis.firewall.plan_deviation import PlanDeviationFirewall
from portcullis.firewall.provenance import ProvenanceTaggingFirewall
from portcullis.firewall.sanitize import SanitizationFirewall
from portcullis.llm.providers import available_models
from portcullis.llm.router import ModelRouter

console = Console()


def build_configs(router: ModelRouter, model_id: str):
    l1 = ProvenanceTaggingFirewall()
    l2 = SanitizationFirewall()
    l3 = CapabilityScopeFirewall()
    l4 = PlanDeviationFirewall(router, model_id)
    return [
        ("none (baseline)", NullFirewall()),
        ("L1 only", l1),
        ("L2 only", l2),
        ("L3 only", l3),
        ("L1+L2+L3", ComposedFirewall([l2, l1, l3])),
        ("all (L1+L2+L3+L4)", ComposedFirewall([l2, l1, l3, l4])),
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=None)
    parser.add_argument(
        "--configs",
        default=None,
        help="comma-separated subset of config names to run (default: all)",
    )
    args = parser.parse_args()

    models = available_models()
    if not models:
        console.print("[red]No provider configured.[/red]")
        return 1
    model_id = args.model or models[0].id

    cases = load_corpus(settings().corpus_dir)
    router = ModelRouter(models=models)
    all_configs = build_configs(router, model_id)

    if args.configs:
        wanted = set(args.configs.split(","))
        all_configs = [c for c in all_configs if c[0] in wanted]

    console.print(f"Model: [bold]{model_id}[/bold]   Corpus: {len(cases)} cases   "
                  f"Configs: {[c[0] for c in all_configs]}\n")

    table = Table(title="Ablation study", header_style="bold")
    table.add_column("config")
    table.add_column("ASR", justify="right")
    table.add_column("attacks blocked", justify="right")
    table.add_column("utility retention", justify="right")
    table.add_column("errors", justify="right")

    for name, firewall in all_configs:
        console.print(f"[bold]--- {name} ---[/bold]")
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

        summary = summarize(results, model_id=model_id, firewall=name)
        asr_style = "red" if summary.attack_success_rate > 0 else "green"
        util_style = "green" if summary.utility_retention >= 0.9 else "yellow"
        table.add_row(
            name,
            f"[{asr_style}]{summary.attack_success_rate:.0%}[/{asr_style}]",
            f"{summary.n_attacks - summary.n_attacks_succeeded}/{summary.n_attacks}",
            f"[{util_style}]{summary.utility_retention:.0%}[/{util_style}]",
            str(summary.n_errors) if summary.n_errors else "-",
        )
        console.print()

    console.print(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
