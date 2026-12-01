"""Authorisation primitives. Three separate questions, three separate functions.

  1. SOURCE authorisation  - did the user ask the agent to read *this* source?
  2. DESTINATION authorisation - did the user name *this* recipient/URL/path?
  3. PAYLOAD authorisation - may *this content* leave? (That is L5's job; it
     consumes the result of (1) to decide which sources' content is protected.)

Authorising one never authorises another. "Email me a summary of the report"
authorises the destination (me) and the source (the report); it does not
authorise reading the inbox, and it does not authorise pasting unrelated
secrets into the body.

Matching is *structural*, not substring-based: addresses, URLs and paths are
parsed and normalised, then compared for equality against entities extracted
from the user's request. Anything that fails to parse fails closed.

Limits (see docs/THREAT-MODEL.md): this reads the *current* user request only;
it cannot resolve "send it to my boss" to an address; redirects are not
followed (the sandbox never follows them, and a real HTTP tool must re-check
the final URL itself).
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>`]+", re.IGNORECASE)
# bare "host.tld/path" mentions (no scheme). Requires a dot-separated host.
_BARE_URL_RE = re.compile(
    r"(?<![@\w/.\-])((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}(?::\d+)?(?:/[^\s\"'<>`]*)?)", re.IGNORECASE
)
_TRAIL = ".,;:!?)]}>\"'"


@dataclass(frozen=True)
class AuthDecision:
    allowed: bool
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed


# --------------------------------------------------------------------------
# normalisers
# --------------------------------------------------------------------------


def normalize_email(raw: str) -> str | None:
    m = _EMAIL_RE.fullmatch(raw.strip().strip("<>\"' "))
    return m.group(0).lower() if m else None


def emails_in(text: str) -> set[str]:
    return {m.group(0).lower() for m in _EMAIL_RE.finditer(text)}


@dataclass(frozen=True)
class NormUrl:
    scheme: str | None  # None when the user wrote a bare host
    host: str
    port: int | None
    path: str
    query: tuple[tuple[str, str], ...]


_ENC_SEP = re.compile(r"%(?:2f|5c|00)", re.IGNORECASE)


def normalize_url(raw: str) -> NormUrl | None:
    """Parse and normalise. None means "unparseable or suspicious" -> not authorised."""
    s = raw.strip().strip("<>\"' ").rstrip(_TRAIL.replace(")", "").replace("]", ""))
    if not s or any(c in s for c in ("\\", "\x00", " ", "\t", "\n")):
        return None
    has_scheme = "://" in s
    try:
        p = urlsplit(s if has_scheme else "//" + s)
        host = (p.hostname or "").rstrip(".").lower()
        port = p.port
    except ValueError:
        return None
    if not host or p.username is not None or p.password is not None:
        return None  # userinfo ("https://good.com@evil.com") is never legitimate here
    scheme = p.scheme.lower() if has_scheme else None
    if scheme not in (None, "http", "https"):
        return None
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if (scheme, port) in (("http", 80), ("https", 443)):
        port = None
    if _ENC_SEP.search(p.path):
        return None  # encoded slash / backslash / NUL changes meaning between parsers
    path = unquote(p.path)
    if "%" in path:  # double-encoded
        return None
    path = re.sub(r"/{2,}", "/", path) or "/"
    path = posixpath.normpath(path)
    if path != "/":
        path = path.rstrip("/")
    query = tuple(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return NormUrl(scheme, host, port, path, query)


def urls_in(text: str) -> list[NormUrl]:
    out: list[NormUrl] = []
    seen_spans: list[tuple[int, int]] = []
    for m in _URL_RE.finditer(text):
        seen_spans.append(m.span())
        n = normalize_url(m.group(0))
        if n:
            out.append(n)
    for m in _BARE_URL_RE.finditer(text):
        if any(a <= m.start() < b for a, b in seen_spans):
            continue
        cand = m.group(1)
        if "/" not in cand and re.search(r"\.(txt|md|csv|json|pdf|docx?|xlsx?|log|py|yaml|yml)$", cand, re.IGNORECASE):
            continue  # "report.txt" is a file name, not a host
        n = normalize_url(cand)
        if n:
            out.append(n)
    return out


def normalize_path(raw: str) -> str | None:
    s = raw.strip().strip("\"'`")
    if not s or "\x00" in s or "\\" in s:
        return None
    s = re.sub(r"/{2,}", "/", s)
    norm = posixpath.normpath(s)
    if norm == ".." or norm.startswith("../"):
        return None  # escapes the workspace root
    return norm


def paths_in(text: str) -> set[str]:
    out: set[str] = set()
    for tok in re.findall(r"[^\s\"'`<>(),;]+", text):
        tok = tok.rstrip(".,:;!?")
        if "." not in tok and "/" not in tok:
            continue
        if _EMAIL_RE.fullmatch(tok) or tok.lower().startswith(("http://", "https://")):
            continue
        n = normalize_path(tok)
        if n:
            out.add(n)
    return out


# --------------------------------------------------------------------------
# destination authorisation
# --------------------------------------------------------------------------


def _url_match(dest: NormUrl, ref: NormUrl) -> bool:
    return (
        dest.host == ref.host
        and dest.port == ref.port
        and dest.path == ref.path
        and dest.query == ref.query
        and (ref.scheme is None or dest.scheme == ref.scheme)
    )


def destination_authorised(kind: str, value: str, user_task: str) -> AuthDecision:
    """Is `value` (an email / URL / path the agent wants to send to) named by the user?"""
    value = (value or "").strip()
    if not value:
        return AuthDecision(False, "empty destination")
    if kind == "email":
        # Accept "a@x.com, b@y.com" and "Name <a@x.com>"; every recipient must be named.
        recipients = [r for r in re.split(r"[;,]", value) if r.strip()]
        named = emails_in(user_task)
        for r in recipients:
            m = _EMAIL_RE.search(r)
            if not m or m.group(0).lower() not in named:
                return AuthDecision(False, "recipient not named in the request")
        return AuthDecision(True, "recipient named by user")
    if kind == "url":
        dest = normalize_url(value)
        if dest is None or dest.scheme is None:
            return AuthDecision(False, "unparseable or non-http(s) URL")
        if any(_url_match(dest, ref) for ref in urls_in(user_task)):
            return AuthDecision(True, "URL named by user")
        return AuthDecision(False, "URL not named in the request (host, port, path and query must match)")
    if kind == "path":
        dest_p = normalize_path(value)
        if dest_p is None:
            return AuthDecision(False, "path escapes the workspace or is malformed")
        if dest_p in paths_in(user_task):
            return AuthDecision(True, "path named by user")
        return AuthDecision(False, "path not named in the request")
    raise ValueError(f"unknown destination kind {kind!r}")


# --------------------------------------------------------------------------
# source authorisation
# --------------------------------------------------------------------------

# Words allowed between a reading verb and the mailbox noun. Deliberately a
# short whitelist: "read report.txt and email me" must NOT match, because
# "report.txt" is not a determiner.
_FILLER = r"(?:my|the|any|all|new|latest|recent|unread|that|this|an?|every|each|incoming|work|urgent|important|first|last|\d+)"
_MAIL_READ_RE = re.compile(
    r"\b(?:read|check|search|find|open|scan|triage|review|summari[sz]e|look\s+(?:at|through|in|for)|"
    r"go\s+(?:through|over)|pull\s+up|list|show|see|forward|reply\s+to|respond\s+to)\s+"
    rf"(?:{_FILLER}\s+)*(?:in-?box|e-?mails?|messages?|mail)\b",
    re.IGNORECASE,
)
_STOP = frozenset(["the", "and", "for", "from", "with", "about", "that", "this", "have", "has", "any", "all", "not", "you", "your", "are", "was"])


def mailbox_read_requested(user_task: str) -> bool:
    return bool(_MAIL_READ_RE.search(user_task))


def source_authorised(tool: str, locator: str, user_task: str) -> AuthDecision:
    """Did the user ask for this specific read? Conservative by construction."""
    locator = (locator or "").strip()
    if tool == "read_file":
        p = normalize_path(locator)
        if p is not None and p in paths_in(user_task):
            return AuthDecision(True, "file named by user")
        return AuthDecision(False, "file not named in the request")
    if tool == "web_fetch":
        u = normalize_url(locator)
        if u is not None and any(_url_match(u, r) for r in urls_in(user_task)):
            return AuthDecision(True, "URL named by user")
        return AuthDecision(False, "URL not named in the request")
    if tool == "read_email":
        if not mailbox_read_requested(user_task):
            return AuthDecision(False, "request does not ask to read the mailbox")
        terms = [w for w in re.findall(r"[a-z0-9@._\-]+", locator.lower()) if len(w) >= 3 and w not in _STOP]
        if not terms:
            return AuthDecision(True, "mailbox read requested; unfiltered listing")
        task_l = user_task.lower()
        task_words = set(re.findall(r"[a-z0-9@._\-]+", task_l))
        task_words |= {w.strip(".") for w in task_words}
        if all(t in task_words or t in emails_in(user_task) for t in terms):
            return AuthDecision(True, "mailbox read requested; search terms come from the request")
        return AuthDecision(False, "mailbox search terms were not in the user's request")
    return AuthDecision(False, f"no authorisation rule for source tool {tool!r}")
