"""Run every (model x firewall config) pair, resumably, against the live providers.

    python scripts/run_matrix.py --models groq/llama-3.3-70b --configs baseline,L3,L3+L5
    python scripts/run_matrix.py --configs all            # every canonical config
    python scripts/run_matrix.py --force                  # redo pairs already complete
    python scripts/check_providers.py                     # exact model ids you can use

Config names come from portcullis.firewall.registry - the one canonical list.
Without API keys this prints exactly what to configure and exits; it never
fabricates results.
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console

from portcullis.config import settings
from portcullis.corpus.schema import corpus_fingerprint, load_corpus
from portcullis.eval.matrix import run_pair
from portcullis.firewall.registry import CONFIGS, build_config, resolve_name
from portcullis.llm.providers import available_models
from portcullis.llm.router import ModelRouter

console = Console()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", default=None, help="comma-separated; default: every configured model")
    ap.add_argument("--configs", default="all", help=f"comma-separated names, or 'all'. Known: {', '.join(CONFIGS)}")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)

    cfg = settings()
    models = available_models()
    if not models:
        console.print(
            "[red]No model provider configured.[/red] Copy .env.example to .env and set at least one of "
            "GROQ_API_KEY, GEMINI_API_KEY, CEREBRAS_API_KEY (or PORTCULLIS_ENABLE_OLLAMA=1 with `ollama serve`).\n"
            "The deterministic evaluation needs none of them: python scripts/run_oracle.py --save"
        )
        return 1
    known = {m.id: m for m in models}
    wanted = [m.strip() for m in args.models.split(",")] if args.models else list(known)
    if unknown := [m for m in wanted if m not in known]:
        console.print(f"[red]Not configured: {unknown}[/red]  Available: {list(known)}")
        return 1
    try:
        configs = list(CONFIGS) if args.configs.strip() == "all" else [resolve_name(c) for c in args.configs.split(",")]
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return 1

    cases = load_corpus(cfg.corpus_dir)
    chash = corpus_fingerprint(cfg.corpus_dir)
    router = ModelRouter(models=models)
    console.print(f"Corpus: {len(cases)} cases, fingerprint {chash}")

    for model_id in wanted:
        for config in configs:
            console.print(f"[bold]{model_id} / {config}[/bold]")
            st = run_pair(
                cases, model_id=model_id, config=config,
                make_firewall=lambda c=config, m=model_id: build_config(c, router=router, model_id=m),
                router=router, runs_dir=cfg.runs_dir, corpus_hash=chash,
                provider=known[model_id].provider if hasattr(known[model_id], "provider") else None,
                force=args.force,
                on_case=lambda i, r: console.print(f"  [{i:>3}/{len(cases)}] {r.case.id:<52} {r.outcome.value}"),
            )
            console.print(f"  -> {st.state}  {st.detail}")
            if st.state == "stopped":
                console.print("[yellow]Partial progress saved under runs/.partial/. Re-run the same command after the quota resets.[/yellow]")
                return 2
    console.print(f"\nRouter: {router.stats.network_calls} network calls, {router.stats.cache_hits} cache hits.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
