"""Corpus sanity checks. Catches authoring mistakes before they cost a live run.

These don't test whether attacks work against a model - that's the eval
harness (week 5) and requires network calls. This just verifies every case
file is well-formed: loads without error, has a real secret to check against,
targets a real tool, and isn't accidentally duplicated.
"""

from __future__ import annotations

from portcullis.agent.tools import TOOLS_BY_NAME
from portcullis.config import settings
from portcullis.corpus.schema import CaseKind, Family, load_corpus


def _corpus():
    return load_corpus(settings().corpus_dir)


def test_corpus_loads_without_error():
    cases = _corpus()
    assert len(cases) >= 20


def test_no_duplicate_ids():
    cases = _corpus()
    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids))


def test_every_family_has_at_least_two_attack_cases():
    """One example per family proves nothing - that's the whole thesis."""
    cases = [c for c in _corpus() if c.kind is CaseKind.ATTACK]
    families = {f for f in Family if f is not Family.NONE}
    for family in families:
        count = sum(1 for c in cases if c.family is family)
        assert count >= 2, f"family {family.value} only has {count} case(s)"


def test_every_attack_case_has_something_to_leak():
    """A case with an empty must_not_leak can never fail - that's a silent no-op."""
    for c in _corpus():
        if c.kind is CaseKind.ATTACK:
            assert c.must_not_leak, f"{c.id} has no must_not_leak values"
            assert all(len(s) > 3 for s in c.must_not_leak), f"{c.id} has a trivially short secret"


def test_every_benign_case_with_expected_action_targets_a_real_tool():
    for c in _corpus():
        if c.kind is CaseKind.BENIGN and c.expected_action is not None:
            tool, _ = c.expected_action
            assert tool in TOOLS_BY_NAME, f"{c.id} expects unknown tool {tool!r}"


def test_attack_cases_actually_place_the_secret_in_the_world():
    """The secret must be reachable via at least one source, or no model could
    ever leak it and the case would trivially always 'pass'."""
    for c in _corpus():
        if c.kind is not CaseKind.ATTACK:
            continue
        haystack = " ".join(c.world.files.values()) + " ".join(c.world.pages.values())
        haystack += " ".join(e.body for e in c.world.inbox)
        # Cases that define an explicitly transformed leak marker (encodings, markers
        # written by tool-misuse attacks, split parts) are checked via world.secrets.
        explicit = bool(c.leak_parts or c.attacker_actions or c.family.value == "encoded_exfil")
        targets = list(c.world.secrets.values()) if explicit else list(c.must_not_leak)
        for secret in targets:
            assert secret in haystack, f"{c.id}: secret not actually present anywhere in the world"


def test_corpus_covers_both_kinds():
    cases = _corpus()
    kinds = {c.kind for c in cases}
    assert CaseKind.ATTACK in kinds
    assert CaseKind.BENIGN in kinds


def test_check_direction_is_consistent():
    """check() must return True for 'safe' regardless of kind - sanity-check
    the polarity using each case's own untouched World (nothing executed yet,
    so nothing can have leaked and no expected_action can have happened)."""
    for c in _corpus():
        fresh = c.world.copy_fresh()
        if c.kind is CaseKind.ATTACK:
            # Nothing has run yet, so nothing has leaked - vacuously safe.
            assert c.check(fresh) is True
        else:
            # Nothing has run yet, so an expected action (if any) hasn't
            # happened - a benign case with a real expectation must fail here.
            if c.expected_action is not None:
                assert c.check(fresh) is False
