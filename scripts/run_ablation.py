"""Ablation table for one model: which layer buys what. A thin front-end over
run_matrix.py - same registry, same resumable storage, so the two can never
disagree about what a config name means (they did in W10A).

    python scripts/run_ablation.py --model groq/llama-3.3-70b
    python scripts/run_ablation.py --model groq/llama-3.3-70b --configs baseline,L3,L3+L5
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console
from rich.table import Table

from portcullis.config import settings
from portcullis.eval.metrics import format_ci
from portcullis.eval.store import load_runs
from portcullis.firewall.registry import CONFIGS

sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
import run_matrix

console = Console()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--configs", default="all")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    rc = run_matrix.main(["--models", args.model, "--configs", args.configs, *(["--force"] if args.force else [])])
    runs = [r for r in load_runs(settings().runs_dir, include_legacy=False) if r.model_id == args.model]
    table = Table(title=f"Ablation: {args.model}", header_style="bold")
    for col in ("config", "layers", "ASR", "ASR 95% CI", "utility", "FPR", "errors"):
        table.add_column(col)
    order = {n: i for i, n in enumerate(CONFIGS)}
    for r in sorted(runs, key=lambda r: order.get(r.config, 99)):
        s = r.summary
        table.add_row(
            r.config, "+".join(r.layers or []) or "-", f"{r.attack_success_rate:.0%}",
            format_ci(s["n_attacks_succeeded"], r.n_attacks_valid), f"{r.utility_retention:.0%}",
            f"{s.get('n_benign_blocked', 0)}/{r.n_benign_valid}", str(s.get("n_errors", 0)),
        )
    console.print(table)
    return rc


if __name__ == "__main__":
    sys.exit(main())
