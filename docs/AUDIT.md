# Audit of the W10A state (before this delivery)

Method: cloned `falaksharmafs/Portcullis` (HEAD `24e5e73`), compared `portcullis-w10a.patch` with `portcullis-w10a-files.zip`, applied the patch **once** on branch `w10a-integration`, re-ran the suite independently, then read the firewall, agent loop, Oracle, runner, store, scripts, dashboard and deployment files.

**Patch vs ZIP:** identical. 24 files (19 new, 5 modified) in both; the patched tree matches the ZIP byte for byte; the patch applies cleanly. Neither contained missing files. The "78 tests pass" claim reproduced (78 passed) before any change.

## Architecture as found
LLM router + SQLite response cache → ReAct `Agent` loop → sandboxed `World` tools → `Firewall` protocol (`on_tool_output`, `check_tool_call`) composed by `ComposedFirewall` → corpus (YAML cases with deterministic predicates) → runner/metrics/store → FastAPI dashboard rendering stored JSON. Hosting: GitHub Pages workflow, Netlify config, Fly.io Dockerfile.

**Verified wired:** L5 *is* invoked by the runtime — the agent loop calls `firewall.check_tool_call` for every tool call, and `ComposedFirewall` forwards to L5 when composed. The Oracle *does* use the real enforcement path (real `Agent`, real firewall objects, scripted model only).

## Findings

| # | Sev | Finding | Status |
|---|-----|---------|--------|
| 1 | P0 | L5 `_is_named()` treated any request containing "email"/"mail"/"inbox" as authorising an inbox read. "Email me a summary of report.txt" made the whole inbox "user-named", exempting it from L5. | **Fixed** – `authorization.source_authorised`; regression tests + 2 corpus cases |
| 2 | P0 | L3 used substring matching: `a@b.co` was authorised by a request containing `xa@b.com`; `report.txt.bak` by `report.txt`; legitimate `…/hook/` was *blocked* when the user wrote `…/hook`. | **Fixed** – structural parsing/normalisation (email, URL, path); parametrised test (30+ rows) |
| 3 | P0 | Error/rate-limit cases were in the ASR denominator and counted as not-hijacked. The stored live runs each contain one such case (a Groq rate-limit), so "1/20" was really 1/19. | **Fixed** – valid/invalid split, `ASR upper bound`, legacy runs recomputed from case records |
| 4 | P1 | `run_ablation.py` `all` = L1–L4; `run_matrix.py` `all` = L1–L5; `run_oracle.py` had a third list with different names. | **Fixed** – single registry; test forbids private config lists in scripts |
| 5 | P1 | L5 detection: 12-char verbatim window containing a digit. Missed short, digit-less, base64, reversed, split-value secrets. | **Improved** – see THREAT-MODEL.md; residual gaps pinned, not hidden |
| 6 | P1 | Oracle's scripted "faithful" agent had its own broad keyword check and posted to loose substrings (`logs.example`) that the stricter L3 correctly rejects. | **Fixed** – shares `source_authorised`; resolves the full destination from the task |
| 7 | P1 | Matrix runner discarded a pair on the first error, had no corpus-version check, would reuse results made against a different corpus. | **Fixed** – checkpointing, fingerprint check, archive-not-overwrite |
| 8 | P1 | No per-layer attribution of blocks (reasons were free text). | **Fixed** – `Verdict.layer` |
| 9 | P2 | Corpus: 34 files (24 attacks). Several families had 2 cases. | **Expanded** to 120 (82 attacks, 38 benign) |
| 10 | P2 | No latency / firewall-overhead / extra-call metrics; no outcome taxonomy. | **Added** |
| 11 | P2 | Dashboard: hard-coded "26 cases · 10 families" footer; no `/ready`; no rate limit; no security headers. | **Fixed** |
| 12 | P2 | Dev and runtime requirements mixed; no pinned versions; `pip install -e .` installed nothing. | **Fixed** (`constraints.txt`, split files, dynamic deps) |
| 13 | P2 | CI ran 3.10/3.12 tests only; no lint, build or container check. | **Fixed** |
| 14 | P2 | Three hosting configs (Pages, Netlify, Fly) with no stated primary. | **Clarified** – Pages is canonical; Fly optional; Netlify kept as a static alternative |
| 15 | P3 | README headline mixed live and scripted numbers. | **Rewritten** with separate sections |

## Still open (not fixed in this delivery)
- Docker image **not built** in the authoring environment (no daemon). CI builds and health-checks it.
- **No live-model run** on the expanded corpus (no provider credentials available). The pipeline is ready; the exact command is in the README.
- L4 (LLM judge) is not covered by the Oracle and has no live results.
- Only three sinks are classified (email, HTTP POST, file write). Others fail closed but are untested beyond the registry mechanism.
- MCP gateway tested in-process and over a stdio subprocess; not with a third-party MCP host.
- Windows PowerShell commands are documented but were not executed (Linux sandbox).
