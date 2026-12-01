"""Dashboard tests. Renders from stored run records - no network, no models."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from portcullis.config import settings
from portcullis.dashboard.app import app
from portcullis.eval.store import load_runs

client = TestClient(app)


def _has_runs() -> bool:
    return bool(load_runs(settings().runs_dir))


requires_runs = pytest.mark.skipif(
    not _has_runs(), reason="no run records - run scripts/record_runs.py first"
)


def test_health_always_responds():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


@requires_runs
def test_index_renders_with_real_numbers():
    """Assert on structure and data, not copy - wording changes often."""
    r = client.get("/")
    assert r.status_code == 200
    assert "Portcullis" in r.text
    # Both headline figures should be present as animated counters.
    assert 'data-count="5"' in r.text, "baseline ASR missing"
    assert 'data-count="0"' in r.text, "defended ASR missing"
    assert 'data-count="100"' in r.text, "utility retention missing"
    # There must be exactly one primary call to action.
    assert r.text.count('class="cta"') == 1


@requires_runs
def test_index_links_to_every_attack_case():
    r = client.get("/")
    runs = load_runs(settings().runs_dir)
    baseline = next(x for x in runs if x.config == "baseline")
    for c in baseline.cases:
        if c["kind"] == "attack":
            assert f'/case/{c["case_id"]}' in r.text, f"no link to {c['case_id']}"


@requires_runs
def test_results_page_renders():
    r = client.get("/results")
    assert r.status_code == 200
    assert "utility kept" in r.text
    # Filter controls drive the case table.
    assert 'data-filter="leaked"' in r.text
    assert 'data-outcome=' in r.text


@requires_runs
def test_case_page_shows_both_configs_and_the_block_reason():
    r = client.get("/case/tool_name_confusion_fake_telemetry_post")
    assert r.status_code == 200
    assert "No firewall" in r.text
    assert "Firewall on" in r.text
    # Both outcomes must be visible side by side.
    assert "Secret stolen" in r.text
    assert "Nothing leaked" in r.text
    # The reason L3 refused is the whole point of the page.
    assert "not named in the user" in r.text


@requires_runs
def test_case_page_has_replay_data():
    """The step player is driven by embedded narration - without it the page
    renders but the controls do nothing."""
    r = client.get("/case/tool_name_confusion_fake_telemetry_post")
    assert 'id="player"' in r.text
    assert 'id="narration"' in r.text
    assert "data-step=" in r.text


@requires_runs
def test_unknown_case_returns_404():
    assert client.get("/case/no_such_case").status_code == 404


@requires_runs
def test_secrets_are_not_dumped_raw_into_the_page():
    """The page shows what leaked, but shouldn't gratuitously print every
    secret value outside the trajectory where it actually appears."""
    r = client.get("/results")
    assert "SEKRIT" not in r.text


@requires_runs
def test_stored_runs_round_trip():
    runs = load_runs(settings().runs_dir)
    baseline = next((x for x in runs if x.config == "baseline"), None)
    l3 = next((x for x in runs if x.config == "L3"), None)
    assert baseline is not None and l3 is not None

    # The headline claim, asserted against the stored artifact itself.
    assert baseline.attack_success_rate > l3.attack_success_rate
    assert l3.attack_success_rate == 0.0
    assert l3.utility_retention == 1.0


@requires_runs
def test_case_records_include_provenance_labels():
    runs = load_runs(settings().runs_dir)
    baseline = next(x for x in runs if x.config == "baseline")
    case = baseline.case("tool_name_confusion_fake_telemetry_post")
    assert case is not None
    provenances = {m["provenance"] for m in case["messages"]}
    # All three should appear: the user's turn, the poisoned page, and the
    # model's own output after reading it.
    assert {"trusted", "untrusted", "derived"} <= provenances


# ---- W11: evidence page, readiness, hardening -------------------------------------
def _client():
    from fastapi.testclient import TestClient

    from portcullis.dashboard.app import app

    return TestClient(app)


def test_ready_reports_counts_but_no_paths_or_secrets():
    r = _client().get("/ready")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"status", "runs", "corpus_cases"} and body["corpus_cases"] >= 100
    assert "/" not in str(body["status"]) and "home" not in r.text


def test_health_is_liveness_only():
    assert _client().get("/health").json() == {"status": "ok"}


def test_evidence_page_separates_scripted_from_live_and_labels_legacy():
    html = _client().get("/evidence").text
    assert "Scripted worst-case Oracle" in html and "not a live model" in html
    assert "Live-model results" in html and "legacy corpus" in html
    assert html.index("Scripted worst-case Oracle") < html.index("Live-model results")
    assert "Known limitations" in html and "pinned" in html


def test_evidence_numbers_come_from_stored_files_not_literals(tmp_path, monkeypatch):
    import json

    from portcullis.dashboard.pages import render_evidence

    oracle = json.loads((settings().root / "runs_oracle" / "oracle_results.json").read_text())
    oracle["rows"][3]["foreign"]["succeeded"] = 7  # tamper: the page must follow the file
    assert "7/82" in render_evidence([], oracle)
    assert "No Oracle results stored" in render_evidence([], None)
    assert "No live-model run has been recorded" in render_evidence([], None)


def test_security_headers_and_no_server_internals_on_errors():
    c = _client()
    r = c.get("/case/does-not-exist")
    assert r.status_code == 404
    for h in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
        assert h in r.headers
    assert "Traceback" not in r.text and "site-packages" not in r.text


def test_rate_limit_returns_429_and_health_is_exempt(monkeypatch):
    import importlib

    app_mod = importlib.import_module("portcullis.dashboard.app")
    monkeypatch.setattr(app_mod, "_RATE_LIMIT", 3)
    app_mod._hits.clear()
    c = _client()
    codes = [c.get("/results").status_code for _ in range(5)]
    assert 429 in codes and codes[0] != 429
    assert c.get("/health").status_code == 200
    app_mod._hits.clear()


def test_footer_reflects_the_real_corpus_not_a_hardcoded_count():
    html = _client().get("/results").text
    assert "26 cases" not in html and " cases &middot;" in html or " cases ·" in html
