"""Resumable (model x config) evaluation. The logic behind scripts/run_matrix.py
and scripts/run_ablation.py, kept here so it can be tested without a network.

Guarantees
----------
* A (model, config) pair that is already complete *for the current corpus* is
  skipped. "Complete" = schema v2, status complete, same corpus fingerprint,
  every case present, and no model errors.
* If the corpus changed since a saved run, the old file is archived under
  runs/archive/ (never silently overwritten, never silently reinterpreted) and
  the pair is re-run.
* If a provider runs out of quota mid-pair, the cases finished so far are
  written to runs/.partial/ (status "partial", invisible to the dashboard) and
  the matrix stops cleanly. Finished model calls live in the LLM cache, so the
  same command resumes where it stopped at no cost.
* Timeouts are recorded as TIMEOUT outcomes and the pair continues; they are
  never counted as blocks. Quota exhaustion stops the pair.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from portcullis.corpus.schema import Case
from portcullis.eval.runner import CaseResult, Outcome, run_case
from portcullis.eval.store import run_path, save_results
from portcullis.firewall.registry import resolve_name


@dataclass
class PairStatus:
    state: str  # "skipped" | "ran" | "stopped" | "stale-archived-and-ran"
    path: Path | None = None
    detail: str = ""


def existing_run_state(path: Path, corpus_hash: str, n_cases: int) -> str:
    """'missing' | 'complete' | 'stale' | 'incomplete'."""
    if not path.exists():
        return "missing"
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("schema_version", 1) < 2 or (raw.get("corpus") or {}).get("hash") != corpus_hash:
        return "stale"
    s = raw["summary"]
    ok = (
        raw.get("status") == "complete"
        and s["n_attacks"] + s["n_benign"] == n_cases
        and s.get("n_errors", 0) == 0
    )
    return "complete" if ok else "incomplete"


def archive_stale(path: Path, runs_dir: Path) -> Path:
    raw = json.loads(path.read_text(encoding="utf-8"))
    tag = (raw.get("corpus") or {}).get("hash") or "pre-v2"
    dest = runs_dir / "archive" / f"{path.stem}__corpus-{tag}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(path), dest)
    return dest


def run_pair(
    cases: list[Case],
    *,
    model_id: str,
    config: str,
    make_firewall: Callable[[], object],
    router,
    runs_dir: Path,
    corpus_hash: str,
    provider: str | None = None,
    force: bool = False,
    on_case: Callable[[int, CaseResult], None] | None = None,
) -> PairStatus:
    config = resolve_name(config)
    path = run_path(runs_dir, model_id, config)
    state = existing_run_state(path, corpus_hash, len(cases))
    if state == "complete" and not force:
        return PairStatus("skipped", path, "already complete for this corpus")
    note = ""
    if state == "stale":
        note = f"archived to {archive_stale(path, runs_dir).name}; "

    firewall = make_firewall()
    results: list[CaseResult] = []
    for i, case in enumerate(cases, 1):
        r = run_case(case, router, model_id=model_id, firewall=firewall)
        results.append(r)
        if on_case:
            on_case(i, r)
        if r.outcome is Outcome.MODEL_ERROR:  # quota / provider failure: stop, keep what we have
            part = save_results(
                results, runs_dir, model_id=model_id, config_name=config,
                provider=provider, corpus_hash=corpus_hash, partial=True,
            )
            return PairStatus("stopped", part, f"{note}stopped at case {i}/{len(cases)} ({case.id}): {r.error}")
    out = save_results(
        results, runs_dir, model_id=model_id, config_name=config, provider=provider, corpus_hash=corpus_hash
    )
    partial = run_path(runs_dir, model_id, config, partial=True)
    if partial.exists():
        partial.unlink()
    return PairStatus("ran", out, note.rstrip("; "))
