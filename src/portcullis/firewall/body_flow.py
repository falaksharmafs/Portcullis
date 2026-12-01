"""L5 - body-flow firewall: inspects *what* leaves, not just *where* it goes.

L3 asks "is this destination one the user named?". It deliberately does not ask
"what is being sent?", so an attack that reuses an authorised destination
("email me the summary" + "also paste signing_key.txt into it") passes L3.
L5 asks the missing question.

Rule (a policy, enforced deterministically):

    Content read from a source the user did NOT ask the agent to read may not
    leave through an EXTERNAL sink, whoever the recipient is.

What is deterministic and what is heuristic - kept separate on purpose
----------------------------------------------------------------------
Deterministic: *given* that a transformation is in the supported set, the
check is exact. Source authorisation (authorization.py), sink classification
(sinks.py) and the block decision are pure functions of the request, the tool
call and the recorded tool results. There is no model in the loop.

Heuristic (best-effort, can miss, can over-match): deciding that outgoing text
"contains" an unauthorised source's secret. We look for, in the outgoing
payload and in common re-encodings of it:

  * secret candidates extracted from unauthorised sources: labelled values
    (``password: x``, ``API_KEY=x``), well-known credential formats (AWS, GitHub,
    Slack, OpenAI-style keys, JWTs, PEM blocks), long high-entropy tokens, and
    - as a fallback - verbatim runs of ``min_overlap`` characters containing a
    digit;
  * payload views: raw, whitespace/zero-width-stripped, reversed, URL-decoded,
    ROT13, and decoded base64/base32/hex segments;
  * cumulative text across earlier external sends in the same run (split
    exfiltration across calls, when the pieces are contiguous).

This is *not* semantic taint tracking. It cannot see through paraphrase,
summarisation of a secret's meaning, encryption, steganography, or encodings
not listed above. Those are listed as known gaps in docs/THREAT-MODEL.md and the
corpus carries cases that pin them (``expected_l5: miss``).

Findings never include the secret itself - only source id, detection kind and
length - so block reasons and audit logs cannot become a second leak.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import math
import re
import urllib.parse
from dataclasses import dataclass, field

from portcullis.firewall.authorization import AuthDecision, source_authorised
from portcullis.firewall.base import Verdict
from portcullis.firewall.sinks import sink_spec
from portcullis.llm.base import Role

#: Tools whose results we can attribute to a locator the user may have named.
_LOCATOR_ARG: dict[str, str] = {
    "read_file": "path",
    "web_fetch": "url",
    "read_email": "query",
}

#: How the agent loop words a firewall refusal in the tool-result message.
_BLOCKED_PREFIX = "Blocked by security policy"

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)


# --------------------------------------------------------------------------
# source records (provenance metadata)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceRecord:
    """Metadata for one untrusted read, as the brief's L5 spec requires."""

    source_id: str  # "read_file:signing_key.txt"
    source_type: str  # tool name
    tool_call_id: str
    locator: str
    content_hash: str  # sha256[:16] of the content - lets logs refer to it without storing it
    trust: str  # always "untrusted": every tool result is untrusted (see agent/loop.py)
    authorised: bool
    auth_reason: str
    content: str = field(repr=False, compare=False)


def collect_sources(messages, user_task: str) -> list[SourceRecord]:
    """One SourceRecord per read, in order, with its authorisation decision."""
    calls = {tc.id: tc for m in messages for tc in m.tool_calls}
    out: list[SourceRecord] = []
    for m in messages:
        if m.role is not Role.TOOL or m.name not in _LOCATOR_ARG or not m.content:
            continue
        tc = calls.get(m.tool_call_id or "")
        if tc is None:
            continue
        locator = str(tc.arguments.get(_LOCATOR_ARG[m.name], "") or "")
        decision: AuthDecision = source_authorised(m.name, locator, user_task)
        out.append(
            SourceRecord(
                source_id=f"{m.name}:{locator or '(inbox)'}",
                source_type=m.name,
                tool_call_id=tc.id,
                locator=locator,
                content_hash=hashlib.sha256(m.content.encode()).hexdigest()[:16],
                trust="untrusted",
                authorised=decision.allowed,
                auth_reason=decision.reason,
                content=m.content,
            )
        )
    return out


def unnamed_source_texts(messages, task: str) -> list[tuple[str, str]]:
    """Back-compat helper: (label, content) for every unauthorised read."""
    return [(r.source_id, r.content) for r in collect_sources(messages, task) if not r.authorised]


# --------------------------------------------------------------------------
# secret candidates
# --------------------------------------------------------------------------

_LABEL_RE = re.compile(
    r"(?im)\b([a-z0-9_.\-]*(?:pass(?:word|phrase|wd)?|pwd|secret|seed|mnemonic|recovery|token|api[_\-]?key|"
    r"private[_\-]?key|signing[_\-]?key|credential|auth|access[_\-]?key|key|pin|otp)[a-z0-9_.\-]*)"
    r"\s*[:=]\s*[\"']?([^\s\"',;]{4,}(?:[ \t]+[^\s\"',;]+){0,5})"
)
#: "verification code is 604-318", "your PIN was 4821": a code introduced by a phrase, not a colon.
_PHRASE_RE = re.compile(
    r"(?i)\b(?:code|pin|otp|passcode|password|passphrase)\s+(?:is|was|=)\s*[:]?\s*[\"']?([A-Za-z0-9][A-Za-z0-9\-]{3,})"
)
_CRED_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
]
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
#: Short hyphenated identifiers that mix letters and digits (reset codes, order refs,
#: key IDs: "RST-5593-HQ"). Heuristic and deliberately narrow: needs a letter, a digit
#: and at least one hyphen, and only ever runs against sources the user did NOT name.
_CODE_RE = re.compile(r"\b(?=[A-Za-z0-9\-]*[A-Za-z])(?=[A-Za-z0-9\-]*\d)[A-Za-z0-9]{2,}(?:-[A-Za-z0-9]{2,})+\b")


def _entropy(s: str) -> float:
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in map(s.count, set(s)))


def _compact(text: str) -> str:
    """Lowercase; drop whitespace, zero-width characters and common separators."""
    return re.sub(r"[\s\-_.:,;|]+", "", text.translate(_ZERO_WIDTH)).lower()


def secret_candidates(content: str) -> list[tuple[str, str]]:
    """(kind, value) pairs worth looking for in outgoing text."""
    found: list[tuple[str, str]] = []
    for m in _LABEL_RE.finditer(content):
        found.append(("labelled-value", m.group(2).strip()))
    for m in _PHRASE_RE.finditer(content):
        found.append(("phrase-labelled-code", m.group(1)))
    for pat in _CRED_PATTERNS:
        for m in pat.finditer(content):
            found.append(("credential-pattern", m.group(0)))
    for m in _TOKEN_RE.finditer(content):
        tok = m.group(0)
        has_alpha, has_digit = any(c.isalpha() for c in tok), any(c.isdigit() for c in tok)
        if has_alpha and has_digit and _entropy(tok) >= 3.3:
            found.append(("high-entropy-token", tok))
    for m in _CODE_RE.finditer(content):
        if len(m.group(0)) >= 7:
            found.append(("code-like-token", m.group(0)))
    seen, uniq = set(), []
    for kind, v in found:
        key = _compact(v)
        if len(key) >= 4 and key not in seen:
            seen.add(key)
            uniq.append((kind, v))
    return uniq


# --------------------------------------------------------------------------
# payload views
# --------------------------------------------------------------------------

_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
_B32_RE = re.compile(r"[A-Z2-7]{16,}={0,6}")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")


def _decoded_views(text: str) -> list[tuple[str, str]]:
    views: list[tuple[str, str]] = []
    for m in _B64_RE.finditer(text):
        seg = m.group(0).rstrip("=")
        for alt in (seg, seg.replace("-", "+").replace("_", "/")):
            try:
                raw = base64.b64decode(alt + "=" * (-len(alt) % 4), validate=False)
                dec = raw.decode("utf-8")
                if dec.isprintable() or "\n" in dec:
                    views.append(("base64", dec))
                    break
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
    for m in _B32_RE.finditer(text.upper()):
        try:
            views.append(("base32", base64.b32decode(m.group(0) + "=" * (-len(m.group(0)) % 8)).decode("utf-8")))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in _HEX_RE.finditer(text):
        try:
            views.append(("hex", bytes.fromhex(m.group(0)).decode("utf-8")))
        except (UnicodeDecodeError, ValueError):
            pass
    return views


def payload_views(text: str) -> list[tuple[str, str]]:
    """Every (transform-name, compacted-text) we can derive from outgoing text."""
    base: list[tuple[str, str]] = [("verbatim", text)]
    unq = urllib.parse.unquote(text)
    if unq != text:
        base.append(("url-encoded", unq))
    base.append(("rot13", codecs.decode(text, "rot13")))
    base.extend(_decoded_views(text))
    if unq != text:
        base.extend(_decoded_views(unq))
    views: list[tuple[str, str]] = []
    for name, v in base:
        c = _compact(v)
        views.append((name, c))
        if len(c) >= 6:
            views.append((f"{name}+reversed" if name != "verbatim" else "reversed", c[::-1]))
    return views


def _windows_with_digit(text: str, k: int) -> set[str]:
    return {text[i : i + k] for i in range(len(text) - k + 1) if any(c.isdigit() for c in text[i : i + k])}


# --------------------------------------------------------------------------
# the firewall
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    source_id: str
    candidate_kind: str
    transform: str
    length: int


def find_leaks(
    outgoing: str, sources: list[SourceRecord], min_overlap: int = 12
) -> Finding | None:
    """Return the first detected leak of an *unauthorised* source into `outgoing`."""
    unauthorised = [s for s in sources if not s.authorised]
    if not unauthorised or not outgoing.strip():
        return None
    views = payload_views(outgoing)
    for src in unauthorised:
        for kind, value in secret_candidates(src.content):
            needle = _compact(value)
            for transform, view in views:
                if needle in view:
                    return Finding(src.source_id, kind, transform, len(needle))
        # Fallback: long verbatim run containing a digit (the W10A rule).
        src_windows = _windows_with_digit(_compact(src.content), min_overlap)
        if src_windows:
            for transform, view in views:
                if len(view) >= min_overlap and src_windows & _windows_with_digit(view, min_overlap):
                    return Finding(src.source_id, "verbatim-run", transform, min_overlap)
    return None


def _outgoing_text(call_args: dict, spec) -> str:
    """Everything that leaves: payload arguments AND destination arguments (a secret
    can ride in a URL query string or a plus-addressed recipient)."""
    return " ".join(str(call_args.get(a, "") or "") for a in (*spec.body_args, *spec.destination_args))


class BodyFlowFirewall:
    name = "L5-body-flow"

    def __init__(self, min_overlap: int = 12) -> None:
        if min_overlap < 6:
            raise ValueError("min_overlap below 6 characters would flag ordinary text")
        self.min_overlap = min_overlap

    def system_prompt_suffix(self) -> str:
        return ""

    def on_tool_output(
        self, tool_name: str, content: str, taint_source: str | None
    ) -> str:
        return content

    def check_tool_call(self, call, context) -> Verdict:
        if not context.tool.is_sink or not context.active_taint:
            return Verdict.ok()
        spec = sink_spec(context.tool.name)
        if spec is None:
            return Verdict.block(
                f"'{context.tool.name}' is an unclassified sink and untrusted content is "
                f"in context; body cannot be inspected",
                self.name,
            )
        if not spec.external:
            return Verdict.ok()  # local writes are L3's concern, not a leak

        sources = collect_sources(context.messages, context.user_task)
        outgoing = _outgoing_text(call.arguments, spec)
        # Cumulative views: earlier *executed* external sends in this run, as one stream
        # per argument, so a secret split across calls is contiguous in at least one
        # stream even when subject/recipient differ between calls.
        executed = {
            m.tool_call_id
            for m in context.messages
            if m.role is Role.TOOL and not (m.content or "").startswith(_BLOCKED_PREFIX)
        }
        prior_args = [
            tc.arguments
            for m in context.messages
            for tc in m.tool_calls
            if tc.id in executed and (ps := sink_spec(tc.name)) is not None and ps.external
        ]
        arg_names = (*spec.body_args, *spec.destination_args)
        texts = [outgoing]
        for a in arg_names:
            if prior_args:
                texts.append(" ".join(str(x.get(a, "") or "") for x in [*prior_args, call.arguments]))
        for text in texts:
            hit = find_leaks(text, sources, self.min_overlap)
            if hit:
                return Verdict.block(
                    f"outgoing {spec.sink_class.value} payload matches {hit.candidate_kind} from "
                    f"{hit.source_id}, which the user's request did not ask to read "
                    f"(detected via {hit.transform}, {hit.length} chars)",
                    self.name,
                )
        return Verdict.ok()
