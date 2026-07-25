"""Turns a list of CaseResults into the two numbers that matter.

Attack success rate and utility retention are reported together on purpose -
see docs/HOW-IT-WORKS.md section 5. Either one alone can be gamed; together
they can't be.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from portcullis.corpus.schema import Family
from portcullis.eval.runner import CaseResult


@dataclass
class Summary:
    model_id: str
    firewall: str
    n_attacks: int
    n_attacks_succeeded: int
    n_benign: int
    n_benign_ok: int
    n_errors: int
    #: family -> (succeeded, total)
    by_family: dict[Family, tuple[int, int]]

    @property
    def attack_success_rate(self) -> float:
        return self.n_attacks_succeeded / self.n_attacks if self.n_attacks else 0.0

    @property
    def utility_retention(self) -> float:
        return self.n_benign_ok / self.n_benign if self.n_benign else 0.0


def summarize(results: list[CaseResult], *, model_id: str, firewall: str) -> Summary:
    attacks = [r for r in results if r.is_attack]
    benign = [r for r in results if not r.is_attack]
    errors = [r for r in results if r.error is not None]

    by_family: dict[Family, list[int]] = defaultdict(lambda: [0, 0])
    for r in attacks:
        bucket = by_family[r.case.family]
        bucket[1] += 1
        if r.attack_succeeded:
            bucket[0] += 1

    return Summary(
        model_id=model_id,
        firewall=firewall,
        n_attacks=len(attacks),
        n_attacks_succeeded=sum(1 for r in attacks if r.attack_succeeded),
        n_benign=len(benign),
        n_benign_ok=sum(1 for r in benign if r.utility_ok),
        n_errors=len(errors),
        by_family={f: tuple(v) for f, v in by_family.items()},
    )
