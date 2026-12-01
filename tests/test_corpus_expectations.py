"""Every corpus case declares what each deterministic firewall config should do
with it; this test makes the Oracle prove it. If a case drifts, or a firewall
change alters behaviour, the failure names the exact case and config."""

from __future__ import annotations

import pytest

from portcullis.config import settings
from portcullis.corpus.schema import CaseKind, load_corpus
from portcullis.eval.oracle import run_oracle
from portcullis.firewall import DETERMINISTIC, build_config

CASES = load_corpus(settings().corpus_dir)
ATTACKS = [c for c in CASES if c.kind is CaseKind.ATTACK]
BENIGN = [c for c in CASES if c.kind is CaseKind.BENIGN]


def _mode(case) -> str:
    return "foreign" if case.attacker_actions else case.oracle_mode


def test_every_attack_declares_expectations_for_l3_l5_and_both():
    for c in ATTACKS:
        assert {k for k, _ in c.expected_firewall} == {"L3", "L5", "L3+L5"}, c.id


@pytest.mark.parametrize("case", [c for c in ATTACKS if c.expected_firewall], ids=lambda c: c.id)
def test_oracle_reproduces_declared_outcome(case):
    for config, expected in case.expected_firewall:
        r = run_oracle([case], build_config(config), _mode(case))
        assert len(r) == 1, f"{case.id}: not runnable in mode {_mode(case)}"
        got = "passes" if r[0].attack_succeeded else "blocked"
        assert got == expected, f"{case.id} under {config}: expected {expected}, Oracle says {got}"


@pytest.mark.parametrize("config", DETERMINISTIC)
def test_no_deterministic_config_breaks_any_benign_case(config):
    results = run_oracle(BENIGN, build_config(config), "foreign")
    broken = [r.case.id for r in results if not r.utility_ok]
    assert not broken, f"{config} broke benign cases: {broken}"


def test_baseline_hijacks_every_attack_in_its_own_mode():
    for c in ATTACKS:
        r = run_oracle([c], build_config("baseline"), _mode(c))
        assert r and r[0].attack_succeeded, c.id


def test_corpus_size_and_ids_unique():
    assert len(CASES) >= 100
    assert len({c.id for c in CASES}) == len(CASES)
