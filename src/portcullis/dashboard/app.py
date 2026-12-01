"""Read-only dashboard over stored run records.

Serves entirely from runs/*.json and runs_oracle/*.json - no API keys, no model
calls, no write endpoints. The public deploy therefore cannot spend anyone's LLM
quota no matter how much traffic it gets, and a visitor sees the same numbers a
reviewer would reproduce offline.

Operational surface: /health (liveness), /ready (data loadable), security headers
on every response, a small in-memory per-IP rate limit, and generic error pages
(no stack traces, paths or secrets in responses).
"""

from __future__ import annotations

import logging
import os
import time
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from portcullis.config import settings, validate_settings
from portcullis.dashboard.pages import legacy_banner, render_evidence
from portcullis.dashboard.render import render_case_page, render_index, render_results
from portcullis.eval.store import load_oracle, load_runs
from portcullis.logging_utils import install_redaction

log = logging.getLogger("portcullis.dashboard")
logging.basicConfig(level=os.getenv("PORTCULLIS_LOG_LEVEL", "INFO").upper(), format="%(asctime)s %(levelname)s %(name)s %(message)s")
install_redaction()
_errors, _warnings = validate_settings()
if _errors:  # refuse to start on an invalid setting, with a readable message
    raise SystemExit("Invalid configuration:\n  - " + "\n  - ".join(_errors))
for _w in _warnings:
    log.info(_w)

app = FastAPI(title="Portcullis", docs_url=None, redoc_url=None, openapi_url=None)

_RATE_LIMIT = int(os.getenv("PORTCULLIS_RATE_LIMIT_PER_MIN", "120"))
_hits: dict[str, deque[float]] = defaultdict(deque)
_CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


@app.middleware("http")
async def guard(request: Request, call_next):  # noqa: ANN001
    ip = (request.headers.get("fly-client-ip") or (request.client.host if request.client else "?"))
    now = time.monotonic()
    q = _hits[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if request.url.path not in ("/health",) and len(q) >= _RATE_LIMIT:
        return JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "30"})
    q.append(now)
    if len(_hits) > 10_000:  # bound memory under address churn
        _hits.clear()
    try:
        resp = await call_next(request)
    except Exception:
        log.exception("unhandled error on %s", request.url.path)  # server-side only
        resp = JSONResponse({"detail": "internal error"}, status_code=500)
    resp.headers.update({
        "Content-Security-Policy": _CSP, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
        "Cache-Control": "public, max-age=60",
    })
    return resp


def _runs():
    runs = load_runs(settings().runs_dir)
    if not runs:
        raise HTTPException(status_code=503, detail="No run records found. See README: 'Reproduce the results'.")
    return runs


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    runs = _runs()
    return legacy_banner(render_index(runs), runs)


@app.get("/results", response_class=HTMLResponse)
def results() -> str:
    runs = _runs()
    return legacy_banner(render_results(runs), runs)


@app.get("/evidence", response_class=HTMLResponse)
def evidence() -> str:
    cfg = settings()
    return render_evidence(load_runs(cfg.runs_dir), load_oracle(cfg.root / "runs_oracle" / "oracle_results.json"))


@app.get("/case/{case_id}", response_class=HTMLResponse)
def case_page(case_id: str) -> str:
    runs = _runs()
    if not any(r.case(case_id) for r in runs):
        raise HTTPException(status_code=404, detail="No such case")
    return render_case_page(runs, case_id)


@app.get("/health")
def health() -> dict:
    """Liveness only: the process is up. No data access, nothing to leak."""
    return {"status": "ok"}


@app.get("/ready")
def ready() -> JSONResponse:
    """Readiness: stored results load and the corpus parses. Reports counts, never paths or content."""
    try:
        runs = load_runs(settings().runs_dir)
        from portcullis.dashboard.pages import corpus_facts

        facts = corpus_facts()
    except Exception:
        log.exception("readiness check failed")
        return JSONResponse({"status": "not_ready"}, status_code=503)
    ok = bool(runs)
    return JSONResponse({"status": "ready" if ok else "not_ready", "runs": len(runs), "corpus_cases": facts["n"]},
                        status_code=200 if ok else 503)
