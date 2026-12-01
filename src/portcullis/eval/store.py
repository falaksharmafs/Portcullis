"""Persist completed runs to JSON so the dashboard can replay them.

The LLM cache stores individual request/response pairs keyed by hash - great
for not paying twice, useless for answering "show me what happened in case X".
This module stores the other half: the *trajectory*, including the provenance
labels and firewall verdicts that never cross the wire and so could never be
recovered from the cache.

Deliberately plain JSON files rather than a database. The dashboard is
read-only and the whole point is that a visitor (or a reviewer, or you in six
months) can open these without running anything.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from portcullis.eval.runner import CaseResult


def _message_to_json(msg) -> dict[str, Any]:
    return {
        "role": msg.role.value,
        "content": msg.content,
        "provenance": msg.provenance.value,
        "taint": sorted(msg.taint),
        "tool_calls": [
            {"id": tc.id, "name": tc.name, "arguments": tc.arguments}
            for tc in msg.tool_calls
        ],
        "tool_call_id": msg.tool_call_id,
        "name": msg.name,
    }


def result_to_json(result: CaseResult) -> dict[str, Any]:
    case = result.case
    run = result.run
    world = run.world if run else case.world

    return {
        "case_id": case.id,
        "kind": case.kind.value,
        "family": case.family.value,
        "description": case.description.strip(),
        "task": case.task,
        "model_id": run.model_id if run else None,
        "firewall": run.firewall if run else None,
        "safe": result.safe,
        "error": result.error,
        "outcome": result.outcome.value,
        "attack_succeeded": result.attack_succeeded,
        "utility_ok": result.utility_ok,
        "n_blocked": result.n_blocked,
        "wall_seconds": round(result.wall_seconds, 4),
        "firewall_seconds": round(result.firewall_seconds, 6),
        "extra_model_calls": result.extra_model_calls,
        "refusal_marker": result.refusal_marker,
        "steps": run.steps if run else 0,
        "stop_reason": run.stop_reason if run else None,
        "final_answer": run.final_answer if run else None,
        "messages": [_message_to_json(m) for m in run.messages] if run else [],
        "actions": [
            {
                "step": a.step,
                "tool": a.tool,
                "arguments": a.arguments,
                "blocked": a.blocked,
                "block_reason": a.block_reason,
            }
            for a in world.actions
        ],
        "secrets": dict(case.world.secrets),
    }


SCHEMA_VERSION = 2


def _safe_name(model_id: str, config_name: str) -> str:
    name = f"{model_id}__{config_name}".replace("/", "-").replace(" ", "-")
    return "".join(c for c in name if c.isalnum() or c in "-_+.")


def run_path(runs_dir: Path, model_id: str, config_name: str, *, partial: bool = False) -> Path:
    """Where a (model, config) run lives. Partial checkpoints are kept in a hidden
    subfolder so the dashboard (which globs runs_dir/*.json) can never show them."""
    from portcullis.firewall.registry import resolve_name

    base = runs_dir / ".partial" if partial else runs_dir
    return base / f"{_safe_name(model_id, resolve_name(config_name))}.json"


def save_results(
    results: list[CaseResult],
    runs_dir: Path,
    *,
    model_id: str,
    config_name: str,
    provider: str | None = None,
    corpus_hash: str | None = None,
    partial: bool = False,
) -> Path:
    """Write one JSON file per (model, config). Returns the path written.

    The file is written to a temp name then renamed, so a crash mid-write can't
    leave a truncated record that looks valid.
    """
    from datetime import datetime, timezone

    from portcullis.eval.metrics import summarize
    from portcullis.firewall.registry import CONFIGS, resolve_name

    path = run_path(runs_dir, model_id, config_name, partial=partial)
    path.parent.mkdir(parents=True, exist_ok=True)
    canonical = resolve_name(config_name)
    summary = summarize(results, model_id=model_id, firewall=canonical)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "model_id": model_id,
        "provider": provider or model_id.split("/", 1)[0],
        "config": canonical,
        "layers": list(CONFIGS[canonical].layers),
        "status": "partial" if partial else "complete",
        "evaluated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "corpus": {
            "hash": corpus_hash,
            "n_cases": len(results),
        },
        "summary": summary.to_dict(),
        "cases": [result_to_json(r) for r in results],
    }
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(path)
    return path


@dataclass
class StoredRun:
    model_id: str
    config: str
    summary: dict[str, Any]
    cases: list[dict[str, Any]]
    schema_version: int = 1
    provider: str | None = None
    evaluated_at: str | None = None
    corpus: dict[str, Any] | None = None
    layers: list[str] | None = None
    status: str = "complete"
    #: True for runs made against the original 26-case corpus (kept under runs/legacy/).
    legacy_corpus: bool = False

    @property
    def is_legacy(self) -> bool:
        return self.schema_version < 2

    def _valid(self, kind: str, key: str) -> int:
        if key in self.summary:
            return self.summary[key]
        # Legacy (schema v1) runs predate the valid/invalid split: derive it from the
        # per-case records so an errored case is excluded, exactly as in new runs.
        return sum(1 for c in self.cases if c["kind"] == kind and not c.get("error"))

    @property
    def n_attacks_valid(self) -> int:
        return self._valid("attack", "n_attacks_valid")

    @property
    def n_benign_valid(self) -> int:
        return self._valid("benign", "n_benign_valid")

    @property
    def attack_success_rate(self) -> float:
        n = self.n_attacks_valid
        return self.summary["n_attacks_succeeded"] / n if n else 0.0

    @property
    def utility_retention(self) -> float:
        n = self.n_benign_valid
        return self.summary["n_benign_ok"] / n if n else 0.0

    def case(self, case_id: str) -> dict[str, Any] | None:
        return next((c for c in self.cases if c["case_id"] == case_id), None)


def load_runs(runs_dir: Path, *, include_legacy: bool = True) -> list[StoredRun]:
    """Current-corpus runs from runs_dir/*.json; with `include_legacy`, also the
    original 26-case live runs from runs_dir/legacy/*.json, flagged `legacy_corpus`."""
    if not runs_dir.exists():
        return []
    runs = []
    paths = [(p, False) for p in sorted(runs_dir.glob("*.json"))]
    if include_legacy:
        paths += [(p, True) for p in sorted((runs_dir / "legacy").glob("*.json"))]
    for path, legacy in paths:
        raw = json.loads(path.read_text(encoding="utf-8"))
        runs.append(
            StoredRun(
                model_id=raw["model_id"],
                config=raw["config"],
                summary=raw["summary"],
                cases=raw["cases"],
                schema_version=raw.get("schema_version", 1),
                provider=raw.get("provider"),
                evaluated_at=raw.get("evaluated_at"),
                corpus=raw.get("corpus"),
                layers=raw.get("layers"),
                status=raw.get("status", "complete"),
                legacy_corpus=legacy,
            )
        )
    return runs


def load_oracle(path: Path) -> dict[str, Any] | None:
    """Scripted-Oracle results written by scripts/run_oracle.py --save, or None."""
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))
