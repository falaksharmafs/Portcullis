"""Startup validation, key handling, log redaction."""

from __future__ import annotations

import logging

import pytest

from portcullis import config
from portcullis.logging_utils import RedactingFilter, redact


@pytest.fixture(autouse=True)
def _fresh_settings():
    config.settings.cache_clear()
    yield
    config.settings.cache_clear()


def test_no_provider_key_is_a_warning_not_an_error(monkeypatch):
    for v in config.SECRET_ENV_VARS:
        monkeypatch.setenv(v, "")
    monkeypatch.setenv("PORTCULLIS_ENABLE_OLLAMA", "0")
    errors, warnings = config.validate_settings()
    assert not errors and any("No model provider" in w for w in warnings)


@pytest.mark.parametrize(
    "var,val",
    [("PORTCULLIS_MAX_STEPS", "0"), ("PORTCULLIS_MAX_STEPS", "999"), ("PORT", "abc"), ("PORT", "70000"),
     ("PORTCULLIS_RATE_LIMIT_PER_MIN", "0"), ("PORTCULLIS_LOG_LEVEL", "LOUD")],
)
def test_invalid_settings_produce_readable_errors(monkeypatch, var, val):
    monkeypatch.setenv(var, val)
    errors, _ = config.validate_settings()
    assert errors and any(var in e for e in errors)


def test_provider_status_exposes_booleans_never_values(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_ABCDEFGHIJKLMNOPQRSTUVWX")
    status = config.provider_status()
    assert status["groq"] is True and all(isinstance(v, bool) for v in status.values())
    assert "gsk_" not in repr(status)


def test_redaction_masks_configured_keys_and_common_shapes(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "my-very-secret-gemini-value")
    out = redact("call failed with key my-very-secret-gemini-value and Bearer abcdefghijklmnop1234 plus sk-ABCDEFGHIJKLMNOPQRST")
    assert "my-very-secret" not in out and "abcdefghijklmnop1234" not in out and "sk-ABCDEF" not in out
    assert out.count("[REDACTED]") == 3


def test_logging_filter_redacts_messages_and_arguments(monkeypatch, caplog):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_ABCDEFGHIJKLMNOPQRSTUVWX")
    logger = logging.getLogger("t.redact")
    logger.addFilter(RedactingFilter())
    with caplog.at_level(logging.INFO, logger="t.redact"):
        logger.info("auth failed for %s", "gsk_ABCDEFGHIJKLMNOPQRSTUVWX")
    assert "gsk_ABCDEF" not in caplog.text and "[REDACTED]" in caplog.text


def test_dashboard_error_responses_do_not_contain_keys(monkeypatch):
    from fastapi.testclient import TestClient

    from portcullis.dashboard.app import app

    monkeypatch.setenv("GROQ_API_KEY", "gsk_ABCDEFGHIJKLMNOPQRSTUVWX")
    r = TestClient(app).get("/case/%00")
    assert "gsk_" not in r.text and r.status_code in (404, 422)
