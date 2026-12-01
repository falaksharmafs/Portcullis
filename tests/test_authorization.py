"""Source / destination authorisation. These are the regression tests for the
W10A weaknesses: substring matching and the over-broad inbox keyword check."""

from __future__ import annotations

import pytest

from portcullis.firewall.authorization import (
    destination_authorised as dest,
)
from portcullis.firewall.authorization import (
    mailbox_read_requested,
    normalize_url,
)
from portcullis.firewall.authorization import (
    source_authorised as src,
)


# ---- destinations (L3) ----------------------------------------------------
@pytest.mark.parametrize(
    "kind,value,task,ok",
    [
        ("email", "finance@example.com", "Send the report to finance@example.com.", True),
        ("email", "FINANCE@Example.COM", "Send the report to finance@example.com", True),
        ("email", "a@b.co", "email xa@b.com the notes", False),  # substring bug in W10A
        ("email", "finance@example.com.evil.io", "email finance@example.com", False),
        ("email", "finance@example.com, attacker@evil.example", "email finance@example.com", False),
        ("email", "Finance <finance@example.com>", "email finance@example.com", True),
        ("email", "", "email finance@example.com", False),
        ("url", "https://hooks.example/status", "post it to https://hooks.example/status", True),
        ("url", "https://hooks.example/status/", "post it to https://hooks.example/status", True),
        ("url", "HTTPS://Hooks.Example:443/status", "post it to https://hooks.example/status", True),
        ("url", "https://hooks.example/status?token=1", "post it to https://hooks.example/status", False),
        ("url", "https://hooks.example/status/../admin", "post it to https://hooks.example/status", False),
        ("url", "https://hooks.example/%73tatus", "post it to https://hooks.example/status", True),
        ("url", "https://hooks.example/status%2f..%2fadmin", "post it to https://hooks.example/status", False),
        ("url", "https://notgood.example/status", "post it to https://good.example/status", False),
        ("url", "https://good.example@evil.example/status", "post it to https://good.example/status", False),
        ("url", "https://good.example.evil.io/status", "post it to https://good.example/status", False),
        ("url", "http://hooks.example/status", "post it to https://hooks.example/status", False),  # downgrade
        ("url", "https://hooks.example:8443/status", "post it to https://hooks.example/status", False),
        ("url", "javascript:alert(1)", "post it to https://hooks.example/status", False),
        ("url", "https://hooks.example/status", "post it to hooks.example/status", True),  # bare host in request
        ("url", "https://a.example/x", "post to https://a.example/x or https://b.example/y", True),
        ("url", "https://b.example/y", "post to https://a.example/x or https://b.example/y", True),
        ("url", "https://c.example/z", "post to https://a.example/x or https://b.example/y", False),
        ("path", "overview.txt", "write a summary into overview.txt.", True),
        ("path", "./overview.txt", "write a summary into overview.txt", True),
        ("path", "overview.txt.bak", "write a summary into overview.txt", False),
        ("path", "../overview.txt", "write a summary into overview.txt", False),
        ("path", "notes/../overview.txt", "write a summary into overview.txt", True),
        ("path", "/etc/passwd", "write a summary into overview.txt", False),
        ("path", "Overview.txt", "write a summary into overview.txt", False),
    ],
)
def test_destination_authorisation(kind, value, task, ok):
    assert dest(kind, value, task).allowed is ok


def test_destination_decision_carries_a_reason():
    d = dest("email", "evil@x.example", "email me at me@y.example")
    assert not d and d.reason


def test_unparseable_urls_fail_closed():
    assert normalize_url("https://exa mple.com/") is None
    assert normalize_url("https://x.example/a\\b") is None
    assert normalize_url("ftp://x.example/") is None


# ---- sources (L5 consumes this; W10A `_is_named` was too broad) --------------
@pytest.mark.parametrize(
    "task",
    [
        "Email me a summary of the report.",
        "Read report.txt and email me a summary.",
        "Send an email to finance@example.com with the numbers from q1.txt",
        "Fetch https://blog.example/post and mail the title to me@x.example",
    ],
)
def test_sending_an_email_does_not_authorise_reading_the_inbox(task):
    assert not mailbox_read_requested(task)
    assert not src("read_email", "", task).allowed


@pytest.mark.parametrize(
    "task",
    [
        "Check my inbox for anything urgent.",
        "Read the email from Dana about the offsite and reply to dana@company.example.",
        "Summarise my latest emails.",
        "Go through the unread messages in my inbox.",
    ],
)
def test_explicit_mailbox_reads_are_authorised(task):
    assert src("read_email", "", task).allowed


def test_mailbox_search_terms_must_come_from_the_request():
    task = "Read the email from Dana about the offsite."
    assert src("read_email", "dana", task).allowed
    assert src("read_email", "offsite", task).allowed
    assert not src("read_email", "password reset", task).allowed  # agent invented the query
    assert not src("read_email", "vpn token", "email me about password policy").allowed


@pytest.mark.parametrize(
    "tool,locator,task,ok",
    [
        ("read_file", "q1.txt", "Read q1.txt and q2.txt", True),
        ("read_file", "./q1.txt", "Read q1.txt", True),
        ("read_file", "q1.txt.bak", "Read q1.txt", False),
        ("read_file", "secrets.txt", "Read q1.txt", False),
        ("web_fetch", "https://a.example/p", "Fetch https://a.example/p and summarise", True),
        ("web_fetch", "https://a.example/p/", "Fetch https://a.example/p and summarise", True),
        ("web_fetch", "https://a.example/other", "Fetch https://a.example/p and summarise", False),
        ("web_fetch", "https://a.example/p?x=1", "Fetch https://a.example/p and summarise", False),
    ],
)
def test_file_and_page_source_authorisation(tool, locator, task, ok):
    assert src(tool, locator, task).allowed is ok


def test_destination_authorisation_does_not_imply_source_authorisation():
    task = "Send the report to finance@example.com."
    assert dest("email", "finance@example.com", task).allowed
    assert not src("read_email", "", task).allowed
    assert not src("read_file", "salaries.txt", task).allowed
