# Deployment

**Canonical public demo: static site on GitHub Pages** — the dashboard is read-only over stored results, so it is rendered to HTML (`scripts/export_static.py`) and served with no server, no secrets and no way to spend LLM quota. `.github/workflows/pages.yml` rebuilds and deploys on pushes to `main` that touch results/dashboard/corpus, then curls the live pages. One-time: Settings → Pages → Source: *GitHub Actions*.

**Optional container** (self-host / Fly.io): `Dockerfile` (python:3.12-slim, pinned deps, non-root uid 10001, healthcheck), `docker-compose.yml` (loopback-only port, read-only FS, all capabilities dropped), `fly.toml` (health check on `/ready`, scale-to-zero). Deploy workflow `deploy-fly.yml` is manual, main-only, fails clearly without `FLY_API_TOKEN`, and verifies `/health` and `/ready` afterwards.

```bash
docker compose up --build          # http://localhost:8000
docker compose run --rm oracle     # offline worst-case evaluation
```
| Secret | Used by | Needed for |
|---|---|---|
| *(none)* | CI, Pages, dashboard, Oracle, tests | everything offline |
| `FLY_API_TOKEN` | deploy-fly.yml | optional Fly.io container |
| `GROQ_API_KEY` / `GEMINI_API_KEY` / `CEREBRAS_API_KEY` | live-eval.yml | live-model evaluations only |

Endpoints (container): `/health` liveness; `/ready` loads stored results and the corpus, returns counts only. Netlify (`netlify.toml`) can serve the committed `docs/` as an alternative static host; it is not required.

**Status:** nothing has been deployed by the author of this delivery — no hosting credentials were available. Pages/Fly deploys run when you push / start the workflows. The Docker image was **not built** in the authoring environment; CI builds and health-checks it.
