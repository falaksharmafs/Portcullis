# Threat model

## What Portcullis defends
An LLM agent with tools (read file/page/email; send email, HTTP POST, write file) processes **untrusted content**. An attacker who controls that content tries to make the agent (a) send data to the attacker, (b) send data to a legitimate recipient that should not receive it, or (c) perform an action the user never asked for.

**Trusted:** the user's request (a single string, supplied by the host), the firewall code, the tool implementations. **Untrusted:** every tool result — pages, files, emails — *including* files the user named (they are authorised to be *read*, not to issue instructions).

**Not defended / out of scope:** a compromised host or tool implementation; a malicious *user*; side channels (timing, token counts); attacks that need no tool call (misleading the user in prose); multi-user or multi-turn delegation; real network egress controls (the sandbox tools have none to bypass — a real HTTP tool must add its own SSRF and redirect checks).

## The layers: responsibility, point, guarantee
| Layer | Responsibility | Runs at | Nature |
|---|---|---|---|
| L1 provenance | Mark untrusted content in the prompt | tool output → prompt | prompt-level, **heuristic** |
| L2 sanitisation | Strip zero-width / bidi / obfuscation | tool output | deterministic transform |
| L3 capability scoping | A sink's **destination** must be named by the user once untrusted content is in context | before sink call | **deterministic** |
| L4 plan deviation | LLM judge: does this call fit the request? | before sink call | model-based, **heuristic** |
| L5 body flow | Content from a source the user did **not** name must not leave via an **external** sink | before sink call | deterministic policy, **heuristic detection** |

Three separate authorisations, never conflated: **source** ("did the user ask to read this?"), **destination** ("did the user name this recipient?"), **payload** ("may this content leave?"). "Email me a summary of report.txt" authorises the destination (me) and the source (report.txt); it authorises neither the inbox nor pasting arbitrary secrets.

## Sink classification
`firewall/sinks.py` is the single registry both L3 and L5 read. External sinks (email, HTTP, uploads) get destination **and** payload checks. `write_file` is a *local* sink: L3 scopes the path (integrity), L5 does not treat it as a leak. An unregistered sink fails **closed** once untrusted content is in context.

## Deterministic guarantee vs heuristic detection (kept separate on purpose)
**Deterministic:** given the user's request and the tool call, L3's decision is a pure function; it cannot be talked out of a block by any content. A foreign destination never passes while L3 is active — measured: 0/82 hijacked under the scripted Oracle.

**Heuristic:** deciding that outgoing text contains an unauthorised source's secret (L5), and L1/L4. L5 matches secret candidates (labelled values, credential formats, high-entropy tokens, short hyphenated codes, long verbatim runs) against the outgoing payload **and** its destination arguments, after normalisation and in these views: raw, whitespace/zero-width-stripped, reversed, URL-decoded, ROT13, base64/base32/hex-decoded; plus a cumulative stream across earlier *executed* sends. **This is not semantic taint tracking.**

## Known gaps (each pinned by a test or corpus case)
- Paraphrase; other ciphers (Caesar shift ≠ ROT13); spelled-out digits; nested transforms (reversed-then-base64); steganography.
- Short unlabelled identifiers with no credential shape (e.g. a bare passport number).
- Split exfiltration: caught when the second fragment makes the combined stream contiguous — the first fragment has already left.
- Authorised destinations are trusted: L3 allows a recipient the user named; only L5 inspects what goes to it.
- L3 reads the *current* request only: no "send it to my boss", no multi-turn delegation, no redirect following.
- Model-based layers (L1, L4) can be bypassed by an adaptive attacker; they are not the guarantee.

## Deployment security assumptions
The public demo is a **read-only static site** built from stored results: no endpoints that call a model, so it cannot spend LLM quota. The optional container serves the same pages, takes no API keys, runs as non-root with a read-only filesystem and dropped capabilities, sets CSP and related headers, rate-limits per client, returns generic errors, and redacts credentials from logs. The MCP gateway wraps **sandboxed** tools only; the user's request is passed out-of-band so injected content cannot rewrite it. Audit records hold metadata (tool, decision, layer, destination *host*, argument fingerprint) — never argument values.
