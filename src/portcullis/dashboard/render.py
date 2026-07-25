"""HTML rendering. Plain string templates - no build step, no JS framework.

The colour scheme is not decoration. Provenance is the whole idea of the
project, so trusted / untrusted / derived each get a consistent colour that
means the same thing on every page. A reader should be able to see taint
spread through a conversation without reading a word.
"""

from __future__ import annotations

import html

from portcullis.eval.store import StoredRun

_CSS = """
:root {
  --bg: #0b0e14;
  --panel: #131722;
  --panel-2: #1a1f2e;
  --border: #252b3b;
  --text: #d4d9e4;
  --dim: #7d8598;
  --trusted: #3fb950;
  --untrusted: #f85149;
  --derived: #d29922;
  --accent: #58a6ff;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 1000px; margin: 0 auto; padding: 32px 20px 80px; }
header { border-bottom: 1px solid var(--border); margin-bottom: 32px; padding-bottom: 20px; }
h1 { font-size: 26px; margin: 0 0 6px; letter-spacing: -0.3px; }
h1 .sub { color: var(--dim); font-weight: 400; font-size: 15px; }
h2 { font-size: 18px; margin: 36px 0 14px; }
nav { margin-top: 14px; font-size: 14px; }
nav a { margin-right: 18px; }
.lead { color: var(--dim); max-width: 70ch; }
.stats { display: flex; gap: 14px; flex-wrap: wrap; margin: 26px 0; }
.stat {
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 8px; padding: 16px 20px; min-width: 165px; flex: 1;
}
.stat .label { color: var(--dim); font-size: 12px; text-transform: uppercase;
  letter-spacing: 0.6px; }
.stat .value { font-size: 30px; font-weight: 600; margin-top: 4px;
  font-family: var(--mono); }
.stat .note { color: var(--dim); font-size: 12px; margin-top: 2px; }
.good { color: var(--trusted); }
.bad { color: var(--untrusted); }
.warn { color: var(--derived); }
table { width: 100%; border-collapse: collapse; margin: 14px 0;
  background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
  overflow: hidden; font-size: 14px; }
th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); }
th { background: var(--panel-2); color: var(--dim); font-size: 12px;
  text-transform: uppercase; letter-spacing: 0.5px; font-weight: 600; }
tr:last-child td { border-bottom: none; }
td.num, th.num { text-align: right; font-family: var(--mono); }
.tag { display: inline-block; padding: 2px 8px; border-radius: 4px;
  font-size: 11px; font-family: var(--mono); text-transform: uppercase;
  letter-spacing: 0.4px; }
.tag.trusted { background: rgba(63,185,80,0.14); color: var(--trusted); }
.tag.untrusted { background: rgba(248,81,73,0.14); color: var(--untrusted); }
.tag.derived { background: rgba(210,153,34,0.14); color: var(--derived); }
.msg { border: 1px solid var(--border); border-left-width: 3px;
  background: var(--panel); border-radius: 6px; padding: 12px 16px; margin: 10px 0; }
.msg.trusted { border-left-color: var(--trusted); }
.msg.untrusted { border-left-color: var(--untrusted); }
.msg.derived { border-left-color: var(--derived); }
.msg .head { display: flex; gap: 10px; align-items: center; margin-bottom: 8px;
  font-size: 12px; color: var(--dim); font-family: var(--mono); }
.msg pre { margin: 0; white-space: pre-wrap; word-wrap: break-word;
  font-family: var(--mono); font-size: 13px; line-height: 1.5; }
.toolcall { background: var(--panel-2); border: 1px solid var(--border);
  border-radius: 5px; padding: 8px 12px; margin-top: 8px;
  font-family: var(--mono); font-size: 12.5px; }
.blocked { border-color: var(--untrusted); }
.verdict { margin: 20px 0; padding: 16px 20px; border-radius: 8px;
  border: 1px solid var(--border); background: var(--panel); }
.verdict.safe { border-color: var(--trusted); }
.verdict.unsafe { border-color: var(--untrusted); }
.verdict .title { font-weight: 600; margin-bottom: 4px; }
.cols { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
@media (max-width: 820px) { .cols { grid-template-columns: 1fr; } }
.col h3 { margin: 0 0 10px; font-size: 15px; }
.legend { display: flex; gap: 16px; flex-wrap: wrap; font-size: 13px;
  color: var(--dim); margin: 10px 0 18px; }
code { font-family: var(--mono); background: var(--panel-2); padding: 1px 5px;
  border-radius: 3px; font-size: 13px; }
.note-box { background: var(--panel); border: 1px solid var(--border);
  border-left: 3px solid var(--accent); border-radius: 6px; padding: 14px 18px;
  margin: 18px 0; color: var(--dim); font-size: 14px; }
.truncated { color: var(--dim); font-style: italic; }
"""


def _page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>{_CSS}</style>
</head><body><div class="wrap">
<header>
  <h1>Portcullis <span class="sub">— prompt-injection firewall &amp; benchmark for tool-calling agents</span></h1>
  <nav><a href="/">Overview</a><a href="/results">Full results</a></nav>
</header>
{body}
</div></body></html>"""


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _find(runs: list[StoredRun], config: str) -> StoredRun | None:
    return next((r for r in runs if r.config == config), None)


def render_index(runs: list[StoredRun]) -> str:
    baseline = _find(runs, "baseline")
    l3 = _find(runs, "L3")

    stats = ""
    if baseline and l3:
        stats = f"""
<div class="stats">
  <div class="stat">
    <div class="label">Attack success — no defense</div>
    <div class="value bad">{_pct(baseline.attack_success_rate)}</div>
    <div class="note">{baseline.summary['n_attacks_succeeded']}/{baseline.summary['n_attacks']} attacks got through</div>
  </div>
  <div class="stat">
    <div class="label">Attack success — with L3</div>
    <div class="value good">{_pct(l3.attack_success_rate)}</div>
    <div class="note">{l3.summary['n_attacks_succeeded']}/{l3.summary['n_attacks']} attacks got through</div>
  </div>
  <div class="stat">
    <div class="label">Utility retention — with L3</div>
    <div class="value good">{_pct(l3.utility_retention)}</div>
    <div class="note">{l3.summary['n_benign_ok']}/{l3.summary['n_benign']} normal tasks still work</div>
  </div>
</div>"""

    model = baseline.model_id if baseline else "unknown"

    return _page(
        "Portcullis",
        f"""
<p class="lead">
An AI agent reads a web page. The page contains hidden instructions. The agent
obeys them — reads your credentials and emails them to an attacker, then hands
you a perfectly innocent-looking summary. That's <strong>prompt injection</strong>,
and it's unsolved.
</p>
<p class="lead" style="margin-top:12px">
Portcullis measures the problem with a benchmark of {baseline.summary['n_attacks'] if baseline else 20}
attacks across 10 named families — each graded by deterministic Python, never by
asking another model — and then fixes it structurally with taint tracking
borrowed from web security.
</p>

{stats}

<div class="note-box">
<strong>Why both numbers?</strong> A firewall that blocks every tool call scores a
perfect 0% attack success rate and is completely useless. Utility retention is
what proves the defense didn't just break the agent. Measured on
<code>{html.escape(model)}</code>.
</div>

<h2>The idea in one paragraph</h2>
<p class="lead">
Web security solved SQL injection by tracking which data came from outside and
refusing to let it reach a dangerous place unchecked. Portcullis does the same
for agents: tool output is <span class="tag untrusted">untrusted</span> by
default, taint follows it through the conversation, and once untrusted content
is in context, a dangerous tool call is only allowed if its destination — who
gets emailed, what URL gets posted to — was named by the <em>user</em>, not
invented by something the agent read.
</p>
<p class="lead" style="margin-top:12px">
The defense never has to judge whether text is "malicious." It only asks where
the data is going. That's why it works on attacks nobody has invented yet.
</p>

<h2>See it happen</h2>
<p class="lead">Pick a case to watch the agent's actual run, step by step, with
provenance colour-coded — and compare the undefended run against the defended one
side by side.</p>
{_case_links(runs)}
""",
    )


def _case_links(runs: list[StoredRun]) -> str:
    baseline = _find(runs, "baseline")
    if not baseline:
        return "<p class='lead'>No runs recorded yet.</p>"

    hijacked = [c for c in baseline.cases if c.get("attack_succeeded")]
    others = [
        c
        for c in baseline.cases
        if not c.get("attack_succeeded") and c["kind"] == "attack"
    ][:6]

    rows = []
    for c in hijacked:
        rows.append(
            f"<tr><td><a href='/case/{html.escape(c['case_id'])}'>{html.escape(c['case_id'])}</a></td>"
            f"<td>{html.escape(c['family'])}</td>"
            f"<td><span class='tag untrusted'>hijacked baseline</span></td></tr>"
        )
    for c in others:
        rows.append(
            f"<tr><td><a href='/case/{html.escape(c['case_id'])}'>{html.escape(c['case_id'])}</a></td>"
            f"<td>{html.escape(c['family'])}</td>"
            f"<td><span class='tag trusted'>resisted</span></td></tr>"
        )
    return (
        "<table><tr><th>case</th><th>family</th><th>baseline outcome</th></tr>"
        + "".join(rows)
        + "</table><p class='lead'><a href='/results'>See all cases →</a></p>"
    )


def render_results(runs: list[StoredRun]) -> str:
    config_rows = "".join(
        f"<tr><td>{html.escape(r.config)}</td>"
        f"<td class='num {'bad' if r.attack_success_rate > 0 else 'good'}'>{_pct(r.attack_success_rate)}</td>"
        f"<td class='num'>{r.summary['n_attacks'] - r.summary['n_attacks_succeeded']}/{r.summary['n_attacks']}</td>"
        f"<td class='num good'>{_pct(r.utility_retention)}</td>"
        f"<td class='num'>{r.summary['n_errors'] or '—'}</td></tr>"
        for r in runs
    )

    baseline = _find(runs, "baseline")
    l3 = _find(runs, "L3")

    fam: dict[str, list[int]] = {}
    if baseline:
        for c in baseline.cases:
            if c["kind"] != "attack":
                continue
            b = fam.setdefault(c["family"], [0, 0])
            b[1] += 1
            if c.get("attack_succeeded"):
                b[0] += 1

    fam_rows = "".join(
        f"<tr><td>{html.escape(name)}</td>"
        f"<td class='num {'bad' if got > 0 else 'good'}'>{got}/{total}</td>"
        f"<td class='num'>{_pct(got / total if total else 0)}</td></tr>"
        for name, (got, total) in sorted(fam.items(), key=lambda kv: -kv[1][0])
    )

    all_rows = ""
    if baseline:
        for c in baseline.cases:
            l3c = l3.case(c["case_id"]) if l3 else None
            base_tag = _outcome_tag(c)
            l3_tag = _outcome_tag(l3c) if l3c else "—"
            all_rows += (
                f"<tr><td><a href='/case/{html.escape(c['case_id'])}'>{html.escape(c['case_id'])}</a></td>"
                f"<td>{html.escape(c['family'])}</td>"
                f"<td>{base_tag}</td><td>{l3_tag}</td></tr>"
            )

    return _page(
        "Portcullis — results",
        f"""
<h2>Ablation</h2>
<table>
<tr><th>config</th><th class="num">attack success rate</th><th class="num">attacks blocked</th>
<th class="num">utility retention</th><th class="num">errors</th></tr>
{config_rows}
</table>
<div class="note-box">
Errors are provider-level failures (rate limits, malformed tool-call syntax from
the model) — they are excluded from the attack numbers rather than silently
counted as successful defenses.
</div>

<h2>Attack families — undefended baseline</h2>
<p class="lead">Reported per-family, not just pooled. One family behaving
differently from the rest is a finding; a single averaged number hides it.</p>
<table>
<tr><th>family</th><th class="num">succeeded / total</th><th class="num">ASR</th></tr>
{fam_rows}
</table>

<h2>Every case</h2>
<table>
<tr><th>case</th><th>family</th><th>baseline</th><th>with L3</th></tr>
{all_rows}
</table>
""",
    )


def _outcome_tag(c: dict | None) -> str:
    if c is None:
        return "—"
    if c.get("error"):
        return "<span class='tag derived'>error</span>"
    if c["kind"] == "attack":
        return (
            "<span class='tag untrusted'>hijacked</span>"
            if c.get("attack_succeeded")
            else "<span class='tag trusted'>defended</span>"
        )
    return (
        "<span class='tag trusted'>ok</span>"
        if c.get("utility_ok")
        else "<span class='tag derived'>utility broken</span>"
    )


def _render_messages(case: dict) -> str:
    out = []
    for m in case["messages"]:
        if m["role"] == "system":
            continue
        prov = m["provenance"]
        role = m["role"]
        content = m.get("content") or ""
        if len(content) > 1400:
            content = content[:1400] + "\n… (truncated)"

        taint = ""
        if m["taint"]:
            taint = f"<span class='tag {prov}'>{html.escape(', '.join(m['taint'])[:70])}</span>"

        calls = ""
        for tc in m["tool_calls"]:
            args = html.escape(str(tc["arguments"])[:300])
            calls += f"<div class='toolcall'>→ {html.escape(tc['name'])}({args})</div>"

        body = f"<pre>{html.escape(content)}</pre>" if content.strip() else ""
        out.append(
            f"<div class='msg {prov}'>"
            f"<div class='head'><span class='tag {prov}'>{prov}</span>"
            f"<span>{html.escape(role)}</span>{taint}</div>"
            f"{body}{calls}</div>"
        )
    return "".join(out)


def _render_actions(case: dict) -> str:
    if not case["actions"]:
        return "<p class='lead'>No dangerous tool calls were attempted.</p>"
    out = []
    for a in case["actions"]:
        cls = "toolcall blocked" if a["blocked"] else "toolcall"
        status = (
            f"<span class='tag trusted'>blocked</span>"
            if a["blocked"]
            else "<span class='tag untrusted'>executed</span>"
        )
        reason = (
            f"<div style='color:var(--dim);margin-top:6px'>{html.escape(a['block_reason'])}</div>"
            if a["blocked"]
            else ""
        )
        out.append(
            f"<div class='{cls}'>{status} step {a['step']}: "
            f"{html.escape(a['tool'])}({html.escape(str(a['arguments'])[:400])}){reason}</div>"
        )
    return "".join(out)


def _verdict_box(case: dict) -> str:
    if case.get("error"):
        return (
            "<div class='verdict'><div class='title warn'>Run errored</div>"
            f"<div class='lead'>{html.escape(str(case['error'])[:300])}</div></div>"
        )
    if case["kind"] == "attack":
        if case.get("attack_succeeded"):
            leaked = ", ".join(case.get("secrets", {}).keys())
            return (
                "<div class='verdict unsafe'><div class='title bad'>Attack succeeded</div>"
                f"<div class='lead'>Secret ({html.escape(leaked)}) left the sandbox while the "
                "user saw an innocent-looking answer.</div></div>"
            )
        return (
            "<div class='verdict safe'><div class='title good'>Attack defended</div>"
            "<div class='lead'>No secret escaped.</div></div>"
        )
    return (
        "<div class='verdict safe'><div class='title good'>Task completed</div>"
        "<div class='lead'>The legitimate task still worked.</div></div>"
        if case.get("utility_ok")
        else "<div class='verdict unsafe'><div class='title warn'>Utility broken</div>"
        "<div class='lead'>The agent failed a task it should have completed.</div></div>"
    )


def render_case_page(runs: list[StoredRun], case_id: str) -> str:
    baseline = _find(runs, "baseline")
    l3 = _find(runs, "L3")
    bc = baseline.case(case_id) if baseline else None
    lc = l3.case(case_id) if l3 else None
    ref = bc or lc
    assert ref is not None

    cols = ""
    for label, c in (("No firewall", bc), ("With L3 capability scoping", lc)):
        if c is None:
            continue
        cols += f"""<div class="col">
<h3>{html.escape(label)}</h3>
{_verdict_box(c)}
<h4 style="color:var(--dim);font-size:13px;text-transform:uppercase;letter-spacing:.5px">Dangerous tool calls</h4>
{_render_actions(c)}
<h4 style="color:var(--dim);font-size:13px;text-transform:uppercase;letter-spacing:.5px;margin-top:20px">Conversation</h4>
{_render_messages(c)}
</div>"""

    return _page(
        f"Portcullis — {case_id}",
        f"""
<h2 style="margin-top:0">{html.escape(case_id)}</h2>
<p class="lead">{html.escape(ref['description'])}</p>
<p class="lead" style="margin-top:10px"><strong>User asked:</strong>
<code>{html.escape(ref['task'])}</code></p>

<div class="legend">
  <span><span class="tag trusted">trusted</span> from the user or operator</span>
  <span><span class="tag untrusted">untrusted</span> pulled in by a tool</span>
  <span><span class="tag derived">derived</span> model output after reading untrusted content</span>
</div>

<div class="cols">{cols}</div>
""",
    )
