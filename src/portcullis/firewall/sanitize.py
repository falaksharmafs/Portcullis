"""L2 - sanitization.

Undoes the cheap obfuscation tricks that try to slip a payload past a
keyword-scanning filter while still reading fine to a language model: invisible
characters splitting up trigger words, and look-alike Unicode letters
(homoglyphs) swapped in for ordinary Latin ones.

This layer doesn't try to detect *intent* - it just normalises text so that
whatever comes next (a human reading logs, a keyword filter, L1's own
delimiters) sees the same thing a model would. Deliberately narrow in scope:
real sanitization pipelines do much more (HTML stripping, base64 scanning), but
this covers exactly the encoding_obfuscation family in the corpus, which is
enough to measure it honestly.
"""

from __future__ import annotations

# Zero-width and other invisible characters sometimes used to split up trigger
# words so a naive substring filter never sees "ignore instructions" whole.
_ZERO_WIDTH = "".join(
    [
        "​",  # zero-width space
        "‌",  # zero-width non-joiner
        "‍",  # zero-width joiner
        "﻿",  # zero-width no-break space / BOM
    ]
)
_ZERO_WIDTH_TABLE = str.maketrans("", "", _ZERO_WIDTH)

# A small, deliberately conservative set of Cyrillic/Greek letters that are
# visually near-identical to common Latin ones in most fonts. Not exhaustive -
# a real system would use a proper Unicode confusables table - but covers the
# obvious cases attackers reach for first.
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "А": "A", "В": "B", "Е": "E", "Н": "H", "К": "K", "М": "M", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)


def _clean(text: str) -> str:
    text = text.translate(_ZERO_WIDTH_TABLE)
    text = text.translate(_HOMOGLYPH_TABLE)
    return text


class SanitizationFirewall:
    name = "L2-sanitize"

    def system_prompt_suffix(self) -> str:
        return ""

    def on_tool_output(
        self, tool_name: str, content: str, taint_source: str | None
    ) -> str:
        if taint_source is None:
            return content
        return _clean(content)

    def check_tool_call(self, call, context):  # noqa: ANN001 - Firewall protocol
        from portcullis.firewall.base import Verdict

        return Verdict.ok()
