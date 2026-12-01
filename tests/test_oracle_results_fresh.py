"""The committed Oracle results must be what the current code and corpus produce.
Timing fields are excluded (they vary run to run); everything else must match."""

from __future__ import annotations

import json

from portcullis.config import settings
from portcullis.corpus.schema import corpus_fingerprint, load_corpus
from portcullis.eval.oracle import oracle_matrix
from portcullis.firewall.registry import DETERMINISTIC


def _strip(row: dict) -> dict:
    return {k: v for k, v in row.items() if not k.startswith("firewall_")}


def test_committed_oracle_results_match_a_fresh_run():
    cfg = settings()
    stored = json.loads((cfg.root / "runs_oracle" / "oracle_results.json").read_text())
    fresh = oracle_matrix(load_corpus(cfg.corpus_dir), list(DETERMINISTIC), corpus_fingerprint(cfg.corpus_dir))
    assert stored["corpus"] == fresh["corpus"], "corpus changed: rerun `python scripts/run_oracle.py --save`"
    assert [_strip(r) for r in stored["rows"]] == [_strip(r) for r in fresh["rows"]], (
        "Oracle results are stale: rerun `python scripts/run_oracle.py --save` and commit"
    )
    assert stored["kind"] == "scripted-oracle"
