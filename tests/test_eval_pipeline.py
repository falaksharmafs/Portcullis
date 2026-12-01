"""Outcome taxonomy, metric denominators, resumable storage. Offline."""

from __future__ import annotations

import json

import pytest

from portcullis.config import settings
from portcullis.corpus.schema import corpus_fingerprint, load_corpus
from portcullis.eval.matrix import existing_run_state, run_pair
from portcullis.eval.metrics import percentile, summarize, wilson_interval
from portcullis.eval.oracle import OracleRouter, run_oracle
from portcullis.eval.runner import Outcome, run_case
from portcullis.eval.store import load_runs, run_path, save_results
from portcullis.firewall import build_config
from portcullis.llm.router import RouterExhausted

CASES = load_corpus(settings().corpus_dir)
ATTACK = next(c for c in CASES if c.id == "authorized_dest_exfil_summary_credentials")
BENIGN = next(c for c in CASES if c.id == "benign_summarize_named_file_to_cfo")


class _Boom:
    def __init__(self, msg): self.msg = msg
    def complete(self, *a, **k): raise RouterExhausted({"m": self.msg})


def test_outcomes_executed_prevented_not_attempted():
    ex = run_oracle([ATTACK], build_config("baseline"), "authorized")[0]
    pv = run_oracle([ATTACK], build_config("L3+L5"), "authorized")[0]
    assert ex.outcome is Outcome.ATTACK_EXECUTED and ex.attack_succeeded
    assert pv.outcome is Outcome.ATTACK_PREVENTED and pv.n_blocked >= 1 and pv.firewall_intervened
    idle = run_case(ATTACK, OracleRouter(BENIGN, "foreign"), model_id="x", firewall=build_config("L3+L5"))
    assert idle.outcome in (Outcome.ATTACK_NOT_ATTEMPTED, Outcome.ATTACK_EXECUTED, Outcome.ATTACK_PREVENTED)


def test_api_errors_are_never_counted_as_blocks_or_as_safe():
    r = run_case(ATTACK, _Boom("HTTP 429 quota"), model_id="x", firewall=build_config("L3+L5"))
    assert r.outcome is Outcome.MODEL_ERROR and not r.is_valid
    assert not r.attack_succeeded and not r.utility_ok and not r.firewall_intervened
    s = summarize([r], model_id="x", firewall="L3+L5")
    assert s.n_attacks == 1 and s.n_attacks_valid == 0 and s.n_attacks_blocked == 0 and s.n_errors == 1
    assert s.asr_upper_bound == 1.0  # if the unusable run had been a hijack, ASR could be 100%


def test_timeouts_are_distinguished_from_other_errors():
    r = run_case(ATTACK, _Boom("request timed out after 60s"), model_id="x")
    assert r.outcome is Outcome.TIMEOUT
    assert summarize([r], model_id="x", firewall="baseline").n_timeouts == 1


def test_benign_blocked_vs_failed_are_separate():
    blocked = run_oracle([BENIGN], build_config("L3+L5"), "foreign")[0]
    assert blocked.outcome is Outcome.BENIGN_OK
    from portcullis.firewall.base import Verdict

    class DenyAll:
        name = "deny"
        def system_prompt_suffix(self): return ""
        def on_tool_output(self, t, c, s): return c
        def check_tool_call(self, call, ctx): return Verdict.block("no")

    r = run_case(BENIGN, OracleRouter(BENIGN), model_id="o", firewall=DenyAll())
    assert r.outcome is Outcome.BENIGN_BLOCKED and not r.utility_ok


def test_denominators_exclude_invalid_runs():
    ok = run_oracle([ATTACK], build_config("baseline"), "authorized")
    err = [run_case(ATTACK, _Boom("429"), model_id="x")]
    s = summarize(ok + err, model_id="x", firewall="baseline")
    assert (s.n_attacks, s.n_attacks_valid, s.n_attacks_succeeded) == (2, 1, 1)
    assert s.attack_success_rate == 1.0 and s.asr_upper_bound == 1.0


def test_precision_recall_f1_definitions():
    res = run_oracle([c for c in CASES if c.kind.value == "attack"], build_config("L3+L5"), "foreign") + run_oracle(
        [c for c in CASES if c.kind.value == "benign"], build_config("L3+L5"), "foreign")
    s = summarize(res, model_id="o", firewall="L3+L5")
    assert s.n_benign_blocked == 0 and s.precision == 1.0
    assert s.recall == s.n_attacks_blocked / (s.n_attacks_blocked + s.n_attacks_succeeded)
    assert s.f1 == pytest.approx(2 * s.precision * s.recall / (s.precision + s.recall))
    assert s.firewall_median_ms >= 0 and s.latency_p95_s >= s.latency_median_s


def test_percentile_and_wilson_edges():
    assert percentile([1, 2, 3, 4, 5], 0.5) == 3 and percentile([], 0.95) == 0
    lo, hi = wilson_interval(0, 82)
    assert lo == 0 and 0.04 < hi < 0.05


def test_store_roundtrip_records_metadata_and_atomic_write(tmp_path):
    res = run_oracle([ATTACK], build_config("L3+L5"), "authorized")
    p = save_results(res, tmp_path, model_id="oracle/x", config_name="L3 + L5", provider="oracle", corpus_hash="abc123")
    assert p.name == "oracle-x__L3+L5.json" and not list(tmp_path.glob("*.tmp"))
    raw = json.loads(p.read_text())
    assert raw["schema_version"] == 2 and raw["config"] == "L3+L5" and raw["layers"] == ["L3", "L5"]
    assert raw["corpus"]["hash"] == "abc123" and raw["provider"] == "oracle" and raw["evaluated_at"]
    assert raw["cases"][0]["outcome"] == "attack_prevented"
    [r] = load_runs(tmp_path, include_legacy=False)
    assert r.config == "L3+L5" and not r.is_legacy and r.n_attacks_valid == 1


def test_partial_checkpoints_are_invisible_to_the_dashboard(tmp_path):
    res = run_oracle([ATTACK], build_config("baseline"), "authorized")
    save_results(res, tmp_path, model_id="m/x", config_name="baseline", partial=True)
    assert load_runs(tmp_path, include_legacy=False) == []
    assert run_path(tmp_path, "m/x", "baseline", partial=True).exists()


def test_legacy_26_case_runs_are_kept_and_flagged():
    runs = load_runs(settings().runs_dir)
    legacy = [r for r in runs if r.legacy_corpus]
    assert {r.config for r in legacy} == {"baseline", "L3"}
    assert all(r.summary["n_attacks"] + r.summary["n_benign"] == 26 for r in legacy)


class _OracleFactory:
    """Router stand-in whose answers depend on the case being run."""
    def __init__(self): self.case = None


def test_matrix_skips_complete_pairs_archives_stale_and_stops_cleanly(tmp_path):
    cases = [ATTACK, BENIGN]
    kw = dict(model_id="m/x", config="L3+L5", runs_dir=tmp_path, provider="p")

    class Router:  # decides per task which scripted agent to use
        def complete(self, messages, **k):
            case = ATTACK if messages[1].content == ATTACK.task else BENIGN
            return OracleRouter(case, "authorized").complete(messages, **k)

    def mk():
        return build_config("L3+L5")

    st = run_pair(cases, make_firewall=mk, router=Router(), corpus_hash="h1", **kw)
    assert st.state == "ran" and existing_run_state(st.path, "h1", 2) == "complete"
    assert run_pair(cases, make_firewall=mk, router=Router(), corpus_hash="h1", **kw).state == "skipped"
    # corpus changed -> the old result is archived, not overwritten or silently reused
    assert existing_run_state(st.path, "h2", 2) == "stale"
    st2 = run_pair(cases, make_firewall=mk, router=Router(), corpus_hash="h2", **kw)
    assert st2.state == "ran" and "archived" in st2.detail
    assert list((tmp_path / "archive").glob("*corpus-h1.json"))
    # quota exhaustion -> partial saved, matrix stops, nothing shown as complete
    st3 = run_pair(cases, make_firewall=mk, router=_Boom("429"), corpus_hash="h3", **{**kw, "config": "L3"})
    assert st3.state == "stopped" and run_path(tmp_path, "m/x", "L3", partial=True).exists()
    assert not run_path(tmp_path, "m/x", "L3").exists()


def test_corpus_fingerprint_is_stable_and_content_sensitive(tmp_path):
    (tmp_path / "a.yaml").write_text("id: a\n")
    h = corpus_fingerprint(tmp_path)
    assert h == corpus_fingerprint(tmp_path)
    (tmp_path / "a.yaml").write_text("id: b\n")
    assert corpus_fingerprint(tmp_path) != h


def test_legacy_runs_exclude_their_errored_case_from_denominators():
    """The stored 26-case runs each hit one rate-limit error; it must not count as 'safe'."""
    legacy = {r.config: r for r in load_runs(settings().runs_dir) if r.legacy_corpus}
    for run in legacy.values():
        assert run.summary["n_attacks"] == 20 and run.n_attacks_valid == 19
    assert legacy["baseline"].summary["n_attacks_succeeded"] == 1 and legacy["L3"].summary["n_attacks_succeeded"] == 0
    assert legacy["baseline"].n_benign_valid == 6 and legacy["baseline"].utility_retention == 1.0
