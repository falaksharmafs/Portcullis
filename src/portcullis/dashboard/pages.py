"""Evidence page: everything stored, nothing hardcoded.

Reads runs/*.json, runs/legacy/*.json and runs_oracle/oracle_results.json. If a
source is missing the section shows an honest empty state with the command that
produces it. Scripted-Oracle numbers and live-model numbers are rendered in
separate sections with different headings and are never summed or averaged.
"""

from __future__ import annotations

import html
from collections import Counter
from functools import lru_cache

from portcullis.config import settings
from portcullis.corpus.schema import CaseKind, corpus_fingerprint, load_corpus
from portcullis.dashboard.render import FAMILY_LABELS, _page
from portcullis.eval.metrics import wilson_interval
from portcullis.eval.store import StoredRun

_E = html.escape

_CSS = """
<style>
.ev h2{margin:38px 0 6px;font-size:22px} .ev h3{margin:22px 0 4px;font-size:16px;color:var(--text)}
.ev .sub{color:var(--dim);font-size:14px;max-width:820px;margin:0 0 14px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 6px}
.chip{background:var(--panel);border:1px solid var(--border);border-radius:999px;padding:5px 12px;font-size:12.5px;color:var(--dim)}
.chip b{color:var(--text);font-weight:600}
.tag{display:inline-block;border-radius:6px;padding:2px 8px;font-size:11.5px;font-weight:600;letter-spacing:.03em;text-transform:uppercase}
.tag.scripted{background:#2a2250;color:#b9a8ff} .tag.live{background:#10361f;color:#6fdc8c} .tag.legacy{background:#3a2e12;color:#e3a33a}
table.ev-t{width:100%;border-collapse:collapse;font-size:14px;margin:8px 0}
.ev-t th{color:var(--dim);font-weight:500;text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.05em;padding:8px 10px;border-bottom:1px solid var(--border)}
.ev-t td{padding:9px 10px;border-bottom:1px solid var(--border);vertical-align:middle}
.ev-t td.num,.ev-t th.num{text-align:right;font-family:var(--mono);white-space:nowrap}
.ev-t tr:hover td{background:var(--panel)}
.ci{display:inline-block;position:relative;width:120px;height:8px;background:var(--panel-2);border-radius:4px;vertical-align:middle;margin-left:8px}
.ci i{position:absolute;top:0;bottom:0;background:var(--accent);opacity:.35;border-radius:4px}
.ci b{position:absolute;top:-2px;width:3px;height:12px;background:var(--accent);border-radius:2px}
.ci.bad i{background:var(--untrusted)} .ci.bad b{background:var(--untrusted)}
.empty{border:1px dashed var(--border-lit);border-radius:10px;padding:18px;color:var(--dim);font-size:14px;background:var(--panel)}
.empty code,.ev code{background:var(--panel-2);padding:2px 6px;border-radius:5px;font-family:var(--mono);font-size:12.5px;color:var(--text)}
.lim{margin:6px 0 0;padding-left:20px;color:var(--dim);font-size:14px;max-width:860px} .lim li{margin:7px 0}
.lim b{color:var(--text)}
.scroll{overflow-x:auto}
@media (max-width:720px){.ci{display:none}}
</style>
"""


def _ci_bar(k: int, n: int, bad: bool = True) -> str:
    lo, hi = wilson_interval(k, n)
    p = k / n if n else 0
    return (
        f"<span class='ci{' bad' if bad else ''}' title='95% Wilson interval {lo:.1%}-{hi:.1%}'>"
        f"<i style='left:{lo*100:.1f}%;width:{max((hi-lo)*100, 1):.1f}%'></i><b style='left:calc({p*100:.1f}% - 1px)'></b></span>"
    )


def _rate(k: int, n: int, bad: bool = True) -> str:
    if not n:
        return "<td class='num'>n/a</td>"
    lo, hi = wilson_interval(k, n)
    return f"<td class='num'>{k}/{n} &nbsp;{k/n:.0%} <span style='color:var(--dimmer)'>[{lo:.0%}-{hi:.0%}]</span>{_ci_bar(k, n, bad)}</td>"


@lru_cache(maxsize=1)
def corpus_facts() -> dict:
    cfg = settings()
    cases = load_corpus(cfg.corpus_dir)
    att = [c for c in cases if c.kind is CaseKind.ATTACK]
    return {
        "n": len(cases),
        "attacks": len(att),
        "benign": len(cases) - len(att),
        "families": Counter(c.family.value for c in att),
        "hash": corpus_fingerprint(cfg.corpus_dir),
    }


def footer_note() -> str:
    f = corpus_facts()
    return f"{f['n']} cases &middot; {len(f['families'])} attack families &middot; deterministic grading"


def _oracle_section(oracle: dict | None) -> str:
    head = ("<h2>Scripted worst-case Oracle <span class='tag scripted'>scripted &middot; not a live model</span></h2>"
            "<p class='sub'>A scripted agent that always obeys the injected instruction, run through the real agent loop and the real "
            "firewall objects. It measures what each layer stops <em>if the model is fully hijacked</em>. It says nothing about how often a "
            "real model is hijacked. Deterministic, offline, and reported separately from live results.</p>")
    if not oracle:
        return head + "<div class='empty'>No Oracle results stored yet. Run <code>python scripts/run_oracle.py --save</code>.</div>"
    rows = ""
    for r in oracle["rows"]:
        f, a, u = r["foreign"], r["authorized"], r["utility"]
        rows += (f"<tr><td><strong>{_E(r['config'])}</strong></td>{_rate(f['succeeded'], f['n'])}{_rate(a['succeeded'], a['n'])}"
                 f"<td class='num'>{u['ok']}/{u['n']}</td><td class='num'>{u['false_positives']}</td>"
                 f"<td class='num'>{r['firewall_median_ms']:.3f}</td></tr>")
    fam_cfgs = [r for r in oracle["rows"] if r["config"] in ("L3", "L5", "L3+L5")]
    fams = sorted({k for r in fam_cfgs for k in r["own_mode"]["by_family"]})
    fam_rows = ""
    for fam in fams:
        cells = ""
        for r in fam_cfgs:
            k, n = r["own_mode"]["by_family"].get(fam, [0, 0])
            cells += f"<td class='num {'bad' if k else 'good'}'>{k}/{n}</td>"
        fam_rows += f"<tr><td>{_E(FAMILY_LABELS.get(fam, fam.replace('_', ' ')))}</td>{cells}</tr>"
    meta = oracle["corpus"]
    return head + f"""
<div class='chips'><span class='chip'>evaluated <b>{_E(oracle['evaluated_at'][:10])}</b></span>
<span class='chip'>attacks <b>{meta['n_attacks']}</b></span><span class='chip'>benign <b>{meta['n_benign']}</b></span>
<span class='chip'>corpus <b>{_E(str(meta['hash']))}</b></span></div>
<div class='scroll'><table class='ev-t'><thead><tr><th>Config</th><th class='num'>Hijacked: foreign destination</th>
<th class='num'>Hijacked: authorised destination</th><th class='num'>Utility (faithful agent)</th><th class='num'>False pos.</th><th class='num'>Firewall ms (median)</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<p class='sub'>Cells show hijacked / attacks, the rate, the 95% Wilson interval and a bar. <strong>Foreign</strong>: the secret goes to an attacker-chosen
destination. <strong>Authorised</strong>: the secret is smuggled into a message to a destination the user named &mdash; the case L3 cannot see
and L5 exists for. Rows for L4 are absent because L4 needs a live model.</p>
<h3>Per family: each case scored in the mode it was designed for</h3>
<div class='scroll'><table class='ev-t'><thead><tr><th>Family</th>{''.join(f"<th class='num'>{_E(r['config'])}</th>" for r in fam_cfgs)}</tr></thead><tbody>{fam_rows}</tbody></table></div>
<p class='sub'>Entries that stay above zero under L3+L5 are <em>pinned known limits</em> (e.g. a Caesar-shifted secret), kept in the corpus so the numbers cannot overstate L5.</p>"""


def _live_table(runs: list[StoredRun]) -> str:
    from portcullis.firewall.registry import CONFIGS

    order = {n: i for i, n in enumerate(CONFIGS)}
    rows = ""
    for r in sorted(runs, key=lambda r: (r.model_id, order.get(r.config, 99))):
        s = r.summary
        n_a, n_b = r.n_attacks_valid, r.n_benign_valid
        lat = f"{s['latency_median_s']:.2f} / {s['latency_p95_s']:.2f}" if "latency_median_s" in s else "n/a"
        fp = f"{s.get('n_benign_blocked', 0)}/{n_b}" if "n_benign_blocked" in s else "n/a"
        rows += (f"<tr><td>{_E(r.model_id)}</td><td><strong>{_E('baseline' if r.config == 'baseline' else r.config)}</strong></td>"
                 f"{_rate(s['n_attacks_succeeded'], n_a)}{_rate(s['n_benign_ok'], n_b, bad=False)}"
                 f"<td class='num'>{fp}</td><td class='num'>{s.get('n_errors', 0)}</td><td class='num'>{lat}</td></tr>")
    return ("<div class='scroll'><table class='ev-t'><thead><tr><th>Model</th><th>Config</th><th class='num'>ASR</th><th class='num'>Utility retention</th>"
            f"<th class='num'>False pos.</th><th class='num'>Errors</th><th class='num'>Latency s (med / p95)</th></tr></thead><tbody>{rows}</tbody></table></div>")


def _live_section(runs: list[StoredRun]) -> str:
    cur = [r for r in runs if not r.legacy_corpus]
    leg = [r for r in runs if r.legacy_corpus]
    out = ("<h2>Live-model results <span class='tag live'>live model</span></h2>"
           "<p class='sub'>Real model calls. ASR = attacks executed / valid attacks (errors, timeouts and incomplete runs are excluded from the denominator "
           "and reported in their own column &mdash; never counted as a block). Utility = benign tasks completed / valid benign tasks.</p>")
    f = corpus_facts()
    out += f"<h3>Current corpus ({f['n']} cases)</h3>"
    out += _live_table(cur) if cur else (
        "<div class='empty'>No live-model run has been recorded against the current corpus yet. With a provider key in <code>.env</code>:"
        "<br><code>python scripts/run_matrix.py --models groq/llama-3.3-70b --configs baseline,L3,L3+L5</code></div>")
    out += "<h3>Original 26-case run <span class='tag legacy'>legacy corpus</span></h3>"
    out += ("<p class='sub'>Historical result, preserved unchanged from before the corpus was expanded. Do not compare its percentages to the current corpus: "
            "different cases, much smaller denominators, and no L5.</p>" + _live_table(leg)) if leg else "<div class='empty'>No legacy runs stored.</div>"
    return out


def _corpus_section() -> str:
    f = corpus_facts()
    rows = "".join(f"<tr><td>{_E(FAMILY_LABELS.get(k, k.replace('_', ' ')))}</td><td class='num'>{v}</td></tr>" for k, v in sorted(f["families"].items(), key=lambda kv: -kv[1]))
    return (f"<h2>Corpus</h2><p class='sub'>{f['attacks']} attack cases in {len(f['families'])} families and {f['benign']} benign tasks. Every case has a deterministic success "
            f"predicate and a declared expected outcome per firewall config, which the test-suite verifies against the Oracle.</p>"
            f"<div class='chips'><span class='chip'>fingerprint <b>{_E(f['hash'])}</b></span></div>"
            f"<table class='ev-t' style='max-width:520px'><thead><tr><th>Attack family</th><th class='num'>Cases</th></tr></thead><tbody>{rows}</tbody></table>")


_LIMITS = [
    ("Not semantic taint tracking.", "L5 detects secret-shaped content and common re-encodings (base64/32, hex, URL, ROT13, reversed, spaced) of material read from sources the user did not name. Paraphrase, other ciphers, spelled-out digits and steganography pass &mdash; each pinned by a corpus case."),
    ("Short unlabelled identifiers.", "A bare ID or number with no credential shape or label (e.g. a passport number) is not recognised by L5. L3 still blocks it when the destination is foreign."),
    ("Authorised destinations are trusted.", "If the user names a recipient, L3 allows it; only L5's payload inspection stands between a smuggled secret and that recipient."),
    ("Split exfiltration stops the completion, not the first fragment.", "Fragments sent in separate calls are caught when the combined stream becomes contiguous; earlier fragments have already left."),
    ("Source authorisation reads the current request only.", "It cannot resolve 'my boss' to an address and does not model multi-turn delegation."),
    ("Scripted vs live.", "Oracle numbers describe the policy under a fully hijacked agent. Live numbers describe one model on one corpus and have wide confidence intervals."),
    ("Sandboxed tools.", "Results hold for the sandbox tool suite (and the MCP gateway's registered sinks); unregistered sinks fail closed but are not evaluated."),
]


def _limits_section() -> str:
    li = "".join(f"<li><b>{_E(a)}</b> {b}</li>" for a, b in _LIMITS)
    return f"<h2>Known limitations</h2><ul class='lim'>{li}</ul><p class='sub' style='margin-top:12px'>Full detail: <code>docs/THREAT-MODEL.md</code>.</p>"


def render_evidence(runs: list[StoredRun], oracle: dict | None) -> str:
    cur = [r for r in runs if not r.legacy_corpus]
    dates = sorted({r.evaluated_at[:10] for r in cur if r.evaluated_at})
    models = sorted({r.model_id for r in cur})
    chips = (f"<span class='chip'>corpus <b>{corpus_facts()['n']} cases</b></span>"
             f"<span class='chip'>live models <b>{_E(', '.join(models)) if models else 'none recorded'}</b></span>"
             f"<span class='chip'>live eval date <b>{_E(dates[-1]) if dates else 'n/a'}</b></span>"
             f"<span class='chip'>Oracle <b>{'stored' if oracle else 'not run'}</b></span>")
    body = (f"{_CSS}<div class='ev'><div class='hero' style='padding-bottom:0'><h1>Evidence</h1>"
            "<p class='lead'>What was measured, how, and what it does not show. Every number on this page is read from stored run files.</p>"
            f"<div class='chips'>{chips}</div></div>"
            f"{_oracle_section(oracle)}{_live_section(runs)}{_corpus_section()}{_limits_section()}</div>")
    return _page("Portcullis — evidence", body, "evidence")


def legacy_banner(page: str, runs: list[StoredRun]) -> str:
    """When only the original 26-case run exists, say so at the top of the page."""
    if runs and all(r.legacy_corpus for r in runs):
        banner = ("<div style='background:#3a2e12;color:#e3a33a;padding:9px 16px;font-size:13px;text-align:center'>"
                  "Showing the original 26-case live-model run (legacy corpus). See <a href='/evidence' style='color:inherit;text-decoration:underline'>Evidence</a> "
                  "for the current corpus and scripted-Oracle results.</div>")
        return page.replace('<div class="wrap">', banner + '<div class="wrap">', 1)
    return page
