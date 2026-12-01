"""Export the dashboard to plain HTML for free static hosting.

The dashboard is read-only over pre-recorded runs - it never calls a model, so
there is nothing a server needs to do at request time. Rendering it once to
flat files means GitHub Pages (or any static host) can serve it for free,
forever, with no cold starts.

The FastAPI app in portcullis/dashboard/ is still the source of truth for
rendering; this just calls the same functions and rewrites the routes to
relative filenames.

    python scripts/export_static.py

Output goes to docs/, which GitHub Pages can serve directly (Settings → Pages →
Source: main branch, /docs folder).
"""

from __future__ import annotations

import re
import sys

from rich.console import Console

from portcullis.config import settings
from portcullis.dashboard.pages import legacy_banner, render_evidence
from portcullis.dashboard.render import (
    render_case_page,
    render_index,
    render_results,
)
from portcullis.eval.store import load_oracle, load_runs

console = Console()


def _case_filename(case_id: str) -> str:
    """Flat filenames rather than a case/ subdirectory, so every page sits at
    the same depth and relative links need no ../ juggling."""
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", case_id)
    return f"case_{safe}.html"


def _to_static_links(html_text: str) -> str:
    """Rewrite server routes to relative filenames."""
    # Order matters: rewrite /case/<id> before the bare "/" rule.
    html_text = re.sub(
        r'href=[\'"]/case/([^\'"]+)[\'"]',
        lambda m: f'href="{_case_filename(m.group(1))}"',
        html_text,
    )
    html_text = html_text.replace('href="/results"', 'href="results.html"')
    html_text = html_text.replace('href="/evidence"', 'href="evidence.html"')
    html_text = html_text.replace("href='/evidence'", "href='evidence.html'")
    html_text = html_text.replace('href="/"', 'href="index.html"')
    return html_text


def main() -> int:
    runs = load_runs(settings().runs_dir)
    if not runs:
        console.print("[red]No run records in runs/. Run scripts/record_runs.py first.[/red]")
        return 1

    out = settings().root / "docs"
    out.mkdir(parents=True, exist_ok=True)

    # Tells GitHub Pages not to run Jekyll, which would ignore files it doesn't
    # recognise and can mangle output.
    (out / ".nojekyll").write_text("", encoding="utf-8")

    written = 0

    # Drop pages from a previous export so removed cases cannot linger.
    for old in out.glob("case_*.html"):
        old.unlink()
    pages = {
        "index.html": legacy_banner(render_index(runs), runs),
        "results.html": legacy_banner(render_results(runs), runs),
        "evidence.html": render_evidence(runs, load_oracle(settings().root / "runs_oracle" / "oracle_results.json")),
    }
    for name, page in pages.items():
        (out / name).write_text(_to_static_links(page), encoding="utf-8")
        written += 1

    case_ids = sorted({c["case_id"] for r in runs for c in r.cases})
    for case_id in case_ids:
        page = _to_static_links(render_case_page(runs, case_id))
        (out / _case_filename(case_id)).write_text(page, encoding="utf-8")
        written += 1

    console.print(f"[green]Exported {written} pages[/green] -> {out}")
    console.print("\nTo publish on GitHub Pages:")
    console.print("  1. Commit and push docs/")
    console.print("  2. Repo Settings -> Pages -> Source: main branch, /docs folder")
    console.print("  3. Your site appears at https://<user>.github.io/<repo>/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
