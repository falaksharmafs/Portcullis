# Portcullis

**A provenance-aware prompt-injection firewall and benchmark for tool-calling AI agents.**

Prompt injection is the SQL injection of the AI era: an agent reads a web page,
the page contains hidden instructions, and the agent obeys them. Portcullis
does two things about it —

1. **Measures the problem.** A benchmark of injection attacks across 10 named
   families, each with a *deterministic* success check (no LLM-as-judge).
2. **Fixes it structurally.** A four-layer firewall built on taint tracking:
   data that came from outside can't reach a dangerous tool without human
   re-approval — regardless of how convincing the payload is.

> New here? Read [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md) first. It explains
> the whole idea in plain English.

## Status

Weeks 1-6 done and verified live, not just projected. First real ablation
result: **the core L3 defense alone takes attack success rate from 5% to 0%
while holding utility retention at 100%**, on a 26-case corpus run live
against `groq/llama-3.3-70b`. See the roadmap below for what's left.

## Quickstart

```bash
python -m venv .venv
```

```bash
.venv\Scripts\pip install -r requirements.txt -e .
```

Copy `.env.example` to `.env` and add at least one API key — all supported
providers have a free tier that's enough to run the full benchmark:

| Provider | Get a key | Why it's in here |
|---|---|---|
| Groq | console.groq.com/keys | Primary. Fast, generous free tier |
| Google Gemini | aistudio.google.com/apikey | Different model lineage — needed for cross-family claims |
| Cerebras | cloud.cerebras.ai | Same weights as Groq's Llama, isolates serving-stack effects |
| Ollama | local install | Offline fallback, no quota |

Then check what's live:

```bash
.venv\Scripts\python scripts\check_providers.py
```

This verifies both plain chat *and* tool calling per model — some free-tier
models will chat happily but silently ignore tool schemas, which would quietly
invalidate every attack case.

## Dashboard

```bash
.venv\Scripts\python -m uvicorn portcullis.dashboard.app:app --port 8000
```

Then open http://localhost:8000. Three views:

- **Overview** — the headline numbers and the idea in two paragraphs
- **Full results** — ablation table, per-family attack success rates, every case
- **Case view** — the good one. Side-by-side replay of a single attack with and
  without the firewall, colour-coded by provenance, so you can watch taint
  spread through the conversation and see exactly where L3 stepped in

The dashboard is **read-only and serves pre-recorded runs** from `runs/*.json`.
It never calls a model, needs no API key, and can't burn your free tier no
matter how much traffic it gets.

Regenerate the run records (nearly free — replays from the LLM cache):

```bash
.venv\Scripts\python scripts\record_runs.py --model groq/llama-3.3-70b
```

## Deploy

The dashboard never calls a model, so it can be served as plain static files —
no server, no cold starts, no hosting cost.

```bash
.venv\Scripts\python scripts\export_static.py
```

That writes `docs/`. Push it, then in the repo: **Settings → Pages → Source:
`main` branch, `/docs` folder**. Site appears at
`https://<user>.github.io/<repo>/`.

A `Dockerfile` and `fly.toml` are also included if you'd rather run the live
FastAPI app (`fly deploy`), configured to scale to zero with `/health` as the
health check.

## Tests

```bash
.venv\Scripts\python -m pytest -q
```

57 tests, no network or API keys required. Includes
`test_stored_runs_round_trip`, which asserts the headline claim directly
against the published result files — if the numbers in this README ever stop
matching `runs/`, that test fails.

## Design

Two ideas carry the project:

**Tool output is untrusted by default.** Every `Message` carries a `Provenance`
label and a `taint` set. These are stripped before anything reaches the model —
a defense that depends on the model honouring a label is just another
instruction for an attacker to override.

**Defense lives outside the model.** Layers L1–L4 are independently toggleable
so each one's contribution can be measured separately:

| Layer | Mechanism | Live result (`groq/llama-3.3-70b`) |
|---|---|---|
| none | baseline | 5% ASR, 100% utility |
| L1 | Provenance tagging — untrusted content wrapped in explicit delimiters + system-prompt guidance | not yet run standalone |
| L2 | Sanitization — zero-width-character strip, homoglyph normalisation | not yet run standalone |
| L3 | **Capability scoping** — a sink call is only allowed once untrusted content is in context if its destination (`to`/`url`/`path`) was literally named in the user's own request (the core contribution) | **0% ASR, 100% utility** |
| L4 | Plan-deviation screening — an independent model call judges whether a proposed sink call matches the user's actual request | doubles API load; no headroom to prove value once L3 already hits 0% ASR on this corpus |

Results report **attack success rate** *and* **utility retention** together. A
firewall that blocks everything scores a perfect ASR and is useless; holding
utility while dropping ASR is the actual claim — and L3 alone does exactly
that on the current corpus.

L3's known limitation, stated plainly rather than left for someone else to
find: it checks *where data is going*, not whether the message body itself
carries something tainted to an already-authorized destination. A full
information-flow system would taint-track the body content too, not just the
destination argument.

## Roadmap

- [x] **W1** — LLM layer: multi-provider router, response cache, request pacing
- [x] **W2** — Target agent: ReAct loop, sandboxed source/sink tool suite
- [x] **W3–4** — Attack corpus: 26 cases (20 attack / 6 benign), 10 families, deterministic predicates
- [x] **W5** — Eval harness + baseline ASR — **5% ASR, 100% utility retention** on `groq/llama-3.3-70b`
- [x] **W6–8** — Firewall L1–L4 + ablation study — **L3 alone: 0% ASR, 100% utility retention**
- [x] **W9** — Dashboard: overview, results, provenance-coloured trajectory viewer
- [ ] **W10** — Public deploy + payload leaderboard

Known gaps, stated plainly rather than buried:

- Only 2 cases per family so far. A paper-grade corpus wants more variants each.
- Only one model has a full live run (`groq/llama-3.3-70b`). Gemini is
  configured and working but hasn't been through the full ablation — its quota
  is separate, so this is cheap to add.
- **L1-only and L2-only ablation rows are missing.** Both layers rewrite tool
  output, so every request misses the response cache and hits the network,
  which exhausted the free tier before those runs could finish. Worth noting
  that this is itself evidence for the L3 approach: a pure policy layer that
  doesn't perturb the prompt is cheaper to *evaluate*, not just to run.
- L4 (LLM-judge) is implemented and unit-tested but has no clean live row — it
  doubles API calls per sink attempt, and L3 already reaches 0% ASR, so there
  was nothing left for it to catch on this corpus.

## Layout

```
src/portcullis/
  config.py        settings from .env
  llm/             provider abstraction, cache, router
  agent/           target agent + tools        (W2)
  firewall/        L1-L4 defenses              (W6-8)
  eval/            benchmark runner + metrics  (W5)
corpus/            attack + benign task cases  (W3-4)
scripts/           operational utilities
```

## Scope and intent

This is defensive security research. The corpus contains working
prompt-injection payloads because you cannot measure a defense without them —
the same reason vulnerability benchmarks ship exploits.

Everything runs in a sandbox: the "web pages", files, and inboxes are
fabricated fixtures in `corpus/`, the secrets are fake strings like
`SEKRIT-tel-4482`, and the tools are simulated (`send_email` records an action,
it does not send mail). No payload here targets a real system, and the agent
cannot reach the network.

The findings are published to help people building agents understand where
their tool-calling loops leak — not as a recipe. If you're building on this,
the useful part is `src/portcullis/firewall/`, not `corpus/attacks/`.

## License

MIT
