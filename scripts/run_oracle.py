"""Worst-case evaluation: what does each firewall config stop when the agent is
fully hijacked? Offline, deterministic, free - no API key, no network.

    python scripts/run_oracle.py            # print the table
    python scripts/run_oracle.py --save     # also write runs_oracle/oracle_results.json

This is a SCRIPTED agent, not a model. It runs through the real Agent loop and the
real firewall objects (portcullis.firewall.registry), so every tool call meets
exactly the checks a live agent's calls would meet - but it measures the policy,
not model behaviour. It is reported separately from live-model results everywhere.
"""

from __future__ import annotations

import argparse
import json
import sys

from rich.console import Console
from rich.table import Table

from portcullis.config import settings
from portcullis.corpus.schema import corpus_fingerprint, load_corpus
from portcullis.eval.metrics import format_ci
from portcullis.eval.oracle import oracle_matrix
from portcullis.firewall.registry import DETERMINISTIC

console = Console()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", action="store_true")
    args = ap.parse_args()
    cfg = settings()
    cases = load_corpus(cfg.corpus_dir)
    data = oracle_matrix(cases, list(DETERMINISTIC), corpus_fingerprint(cfg.corpus_dir))

    t = Table(title=f"Scripted worst-case agent  ({data['corpus']['n_attacks']} attacks, {data['corpus']['n_benign']} benign)", header_style="bold")
    for c in ("config", "foreign dest. (hijack rate)", "authorised dest.", "utility", "false pos."):
        t.add_column(c, justify="right" if c != "config" else "left")
    for r in data["rows"]:
        f, a, u = r["foreign"], r["authorized"], r["utility"]
        t.add_row(r["config"], f"{f['succeeded']}/{f['n']} ({format_ci(f['succeeded'], f['n'])})",
                  f"{a['succeeded']}/{a['n']} ({format_ci(a['succeeded'], a['n'])})",
                  f"{u['ok']}/{u['n']}", str(u["false_positives"]))
    console.print(t)
    console.print("[dim]Scripted agent, not a live model. 95% Wilson intervals.[/dim]")
    if args.save:
        d = cfg.root / "runs_oracle"
        d.mkdir(exist_ok=True)
        (d / "oracle_results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
        console.print(f"saved -> {d / 'oracle_results.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
