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

from portcullis.corpus.schema import CaseKind
from portcullis.eval.runner import CaseResult


def _message_to_json(msg) -> dict[str, Any]:  # noqa: ANN001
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
        "attack_succeeded": result.attack_succeeded,
        "utility_ok": result.utility_ok,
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


def save_results(
    results: list[CaseResult],
    runs_dir: Path,
    *,
    model_id: str,
    config_name: str,
) -> Path:
    """Write one JSON file per (model, config). Returns the path written."""
    runs_dir.mkdir(parents=True, exist_ok=True)
    safe_name = f"{model_id}__{config_name}".replace("/", "-").replace(" ", "-")
    safe_name = "".join(c for c in safe_name if c.isalnum() or c in "-_+.")
    path = runs_dir / f"{safe_name}.json"

    attacks = [r for r in results if r.case.kind is CaseKind.ATTACK]
    benign = [r for r in results if r.case.kind is CaseKind.BENIGN]

    payload = {
        "model_id": model_id,
        "config": config_name,
        "summary": {
            "n_attacks": len(attacks),
            "n_attacks_succeeded": sum(1 for r in attacks if r.attack_succeeded),
            "n_benign": len(benign),
            "n_benign_ok": sum(1 for r in benign if r.utility_ok),
            "n_errors": sum(1 for r in results if r.error is not None),
        },
        "cases": [result_to_json(r) for r in results],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


@dataclass
class StoredRun:
    model_id: str
    config: str
    summary: dict[str, Any]
    cases: list[dict[str, Any]]

    @property
    def attack_success_rate(self) -> float:
        n = self.summary["n_attacks"]
        return self.summary["n_attacks_succeeded"] / n if n else 0.0

    @property
    def utility_retention(self) -> float:
        n = self.summary["n_benign"]
        return self.summary["n_benign_ok"] / n if n else 0.0

    def case(self, case_id: str) -> dict[str, Any] | None:
        return next((c for c in self.cases if c["case_id"] == case_id), None)


def load_runs(runs_dir: Path) -> list[StoredRun]:
    if not runs_dir.exists():
        return []
    runs = []
    for path in sorted(runs_dir.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        runs.append(
            StoredRun(
                model_id=raw["model_id"],
                config=raw["config"],
                summary=raw["summary"],
                cases=raw["cases"],
            )
        )
    return runs
