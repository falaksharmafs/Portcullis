"""Read-only dashboard over stored run records.

Serves entirely from runs/*.json - no API keys, no model calls, no rate limits.
That's deliberate: the public deploy must not be able to burn the author's free
tier no matter how much traffic it gets, and a visitor should see the same
numbers a reviewer would reproduce offline.
"""

from __future__ import annotations

import html
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from portcullis.config import settings
from portcullis.dashboard.render import (
    render_case_page,
    render_index,
    render_results,
)
from portcullis.eval.store import load_runs

app = FastAPI(title="Portcullis", docs_url=None, redoc_url=None)


def _runs():
    runs = load_runs(settings().runs_dir)
    if not runs:
        raise HTTPException(
            status_code=503,
            detail="No run records found. Run scripts/record_runs.py first.",
        )
    return runs


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return render_index(_runs())


@app.get("/results", response_class=HTMLResponse)
def results() -> str:
    return render_results(_runs())


@app.get("/case/{case_id}", response_class=HTMLResponse)
def case_page(case_id: str) -> str:
    runs = _runs()
    if not any(r.case(case_id) for r in runs):
        raise HTTPException(status_code=404, detail=f"No such case: {case_id}")
    return render_case_page(runs, case_id)


@app.get("/health")
def health() -> dict:
    runs = load_runs(settings().runs_dir)
    return {"status": "ok", "runs_loaded": len(runs)}
