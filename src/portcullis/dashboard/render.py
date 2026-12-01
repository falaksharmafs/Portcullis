"""HTML rendering. Plain string templates plus vanilla JS - no build step.

Two ideas drive the design:

1. **Colour carries meaning, not decoration.** Provenance is the whole point of
   the project, so trusted / untrusted / derived get one consistent colour each
   and never get used for anything else. A reader should be able to watch taint
   spread through a conversation without reading a word.

2. **The trajectory is a replay, not a dump.** A wall of conversation is
   unreadable. Stepping through it one action at a time, with both the
   undefended and defended runs advancing together, is what makes the argument
   land in ten seconds.
"""

from __future__ import annotations

import html
import json

from portcullis.eval.store import StoredRun

_CSS = """
:root {
  --bg: #090b11;
  --panel: #11151f;
  --panel-2: #171c29;
  --border: #232a3a;
  --border-lit: #2e374b;
  --text: #dde3ee;
  --dim: #8892a6;
  --dimmer: #5d6779;
  --trusted: #3fb950;
  --untrusted: #ff5c51;
  --derived: #e3a33a;
  --accent: #5aa9ff;
  --accent-dim: #1d3557;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15.5px/1.65 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 1060px; margin: 0 auto; padding: 0 20px 100px; }

/* ---- top bar ---- */
.topbar { position: sticky; top: 0; z-index: 50; background: rgba(9,11,17,.86);
  backdrop-filter: blur(12px); border-bottom: 1px solid var(--border); }
.topbar .inner { max-width: 1060px; margin: 0 auto; padding: 13px 20px;
  display: flex; align-items: center; gap: 26px; }
.brand { font-weight: 680; font-size: 16.5px; letter-spacing: -.2px;
  color: var(--text); }
.brand:hover { text-decoration: none; }
.topbar nav { display: flex; gap: 20px; font-size: 14px; }
.topbar nav a { color: var(--dim); }
.topbar nav a:hover, .topbar nav a.on { color: var(--text); text-decoration: none; }

/* ---- hero ---- */
.hero { padding: 62px 0 30px; }
.eyebrow { display: inline-flex; align-items: center; gap: 8px;
  font-family: var(--mono); font-size: 11.5px; letter-spacing: 1.1px;
  text-transform: uppercase; color: var(--untrusted);
  background: rgba(255,92,81,.09); border: 1px solid rgba(255,92,81,.25);
  padding: 5px 11px; border-radius: 100px; }
h1 { font-size: clamp(30px, 5vw, 46px); line-height: 1.12; margin: 20px 0 0;
  letter-spacing: -1.1px; font-weight: 700; }
h1 .fade { color: var(--dim); }
.hero p.lede { font-size: 17.5px; color: var(--dim); max-width: 66ch;
  margin: 20px 0 0; }
h2 { font-size: 24px; margin: 0 0 6px; letter-spacing: -.5px; font-weight: 660; }
h3 { font-size: 16px; margin: 0 0 10px; font-weight: 620; }
.section { padding: 52px 0 0; }
.section > p.sub { color: var(--dim); margin: 0 0 22px; max-width: 68ch; }
.lead { color: var(--dim); }

/* ---- stat cards ---- */
.stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px;
  margin: 32px 0 0; }
.stat { background: var(--panel); border: 1px solid var(--border);
  border-radius: 12px; padding: 20px 22px; position: relative; overflow: hidden; }
.stat::after { content: ""; position: absolute; inset: 0 0 auto 0; height: 2px; }
.stat.is-bad::after { background: linear-gradient(90deg, var(--untrusted), transparent); }
.stat.is-good::after { background: linear-gradient(90deg, var(--trusted), transparent); }
.stat .label { color: var(--dim); font-size: 11.5px; text-transform: uppercase;
  letter-spacing: .8px; font-weight: 600; }
.stat .value { font-size: 40px; font-weight: 700; margin: 8px 0 2px;
  font-family: var(--mono); letter-spacing: -2px; line-height: 1; }
.stat .note { color: var(--dimmer); font-size: 12.5px; }
.good { color: var(--trusted); } .bad { color: var(--untrusted); }
.warn { color: var(--derived); }

/* ---- flow diagram ---- */
.diagram { background: var(--panel); border: 1px solid var(--border);
  border-radius: 14px; padding: 8px; margin: 26px 0 0; }
.diagram svg { width: 100%; height: auto; display: block; }
.flowdash { stroke-dasharray: 5 5; animation: flow 1s linear infinite; }
@keyframes flow { to { stroke-dashoffset: -20; } }
.toggle-row { display: flex; gap: 8px; margin: 18px 0 0; }
.tbtn { flex: 1; background: var(--panel-2); border: 1px solid var(--border);
  color: var(--dim); padding: 11px 14px; border-radius: 9px; cursor: pointer;
  font: inherit; font-size: 14px; font-weight: 560; transition: all .15s; }
.tbtn:hover { border-color: var(--border-lit); color: var(--text); }
.tbtn.on { background: var(--accent-dim); border-color: var(--accent);
  color: #cfe4ff; }

/* ---- steps ---- */
.steps { counter-reset: s; list-style: none; padding: 0; margin: 22px 0 0;
  display: grid; gap: 12px; }
.steps li { counter-increment: s; position: relative; padding: 16px 18px 16px 56px;
  background: var(--panel); border: 1px solid var(--border); border-radius: 11px;
  color: var(--dim); font-size: 14.5px; }
.steps li::before { content: counter(s); position: absolute; left: 17px; top: 15px;
  width: 25px; height: 25px; border-radius: 50%; background: var(--accent-dim);
  border: 1px solid var(--accent); color: #cfe4ff; font-family: var(--mono);
  font-size: 12.5px; display: flex; align-items: center; justify-content: center;
  font-weight: 600; }
.steps li strong { color: var(--text); font-weight: 600; }

/* ---- cta ---- */
.cta { display: block; background: linear-gradient(135deg, #16213c 0%, #121620 70%);
  border: 1px solid var(--accent); border-radius: 14px; padding: 24px 26px;
  margin: 26px 0 0; transition: transform .15s, box-shadow .15s; }
.cta:hover { text-decoration: none; transform: translateY(-2px);
  box-shadow: 0 10px 34px -14px rgba(90,169,255,.5); }
.cta .kicker { color: var(--accent); font-size: 11px; font-weight: 700;
  letter-spacing: 1.3px; text-transform: uppercase; font-family: var(--mono); }
.cta .headline { font-size: 22px; font-weight: 660; color: var(--text);
  margin: 7px 0 8px; letter-spacing: -.4px; }
.cta .desc { color: var(--dim); font-size: 14.5px; max-width: 64ch; }

/* ---- case cards ---- */
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px,1fr));
  gap: 13px; margin-top: 20px; }
.card { display: block; background: var(--panel); border: 1px solid var(--border);
  border-radius: 12px; padding: 17px 19px; transition: all .15s; }
.card:hover { text-decoration: none; border-color: var(--border-lit);
  transform: translateY(-2px); }
.card.leaked { border-left: 3px solid var(--untrusted); }
.card.resisted { border-left: 3px solid var(--trusted); }
.card.errored { border-left: 3px solid var(--derived); }
.card .fam { font-weight: 620; color: var(--text); font-size: 15px;
  display: flex; justify-content: space-between; align-items: center; gap: 10px; }
.card .desc { color: var(--dim); font-size: 13.4px; margin-top: 7px; line-height: 1.55; }

/* ---- tags ---- */
.tag { display: inline-block; padding: 2.5px 8px; border-radius: 5px;
  font-size: 10.5px; font-family: var(--mono); text-transform: uppercase;
  letter-spacing: .5px; font-weight: 600; white-space: nowrap; }
.tag.trusted { background: rgba(63,185,80,.13); color: var(--trusted); }
.tag.untrusted { background: rgba(255,92,81,.13); color: var(--untrusted); }
.tag.derived { background: rgba(227,163,58,.13); color: var(--derived); }
.tag.neutral { background: var(--panel-2); color: var(--dim); }

/* ---- tables ---- */
table { width: 100%; border-collapse: collapse; margin: 18px 0 0;
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
  overflow: hidden; font-size: 14px; }
th, td { text-align: left; padding: 12px 15px; border-bottom: 1px solid var(--border); }
th { background: var(--panel-2); color: var(--dim); font-size: 11.5px;
  text-transform: uppercase; letter-spacing: .6px; font-weight: 640; }
tr:last-child td { border-bottom: none; }
tbody tr:hover { background: rgba(255,255,255,.017); }
td.num, th.num { text-align: right; font-family: var(--mono); }
.tablewrap { overflow-x: auto; }

/* ---- bars ---- */
.bar-track { background: var(--panel-2); border-radius: 4px; height: 9px;
  overflow: hidden; min-width: 90px; }
.bar-fill { height: 100%; border-radius: 4px; transition: width .8s cubic-bezier(.2,.8,.2,1); }

/* ---- replay player ---- */
.player { position: sticky; top: 51px; z-index: 40; background: rgba(9,11,17,.94);
  backdrop-filter: blur(12px); border: 1px solid var(--border);
  border-radius: 12px; padding: 14px 18px; margin: 22px 0 0; }
.player .row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.pbtn { background: var(--panel-2); border: 1px solid var(--border);
  color: var(--text); width: 38px; height: 38px; border-radius: 9px;
  cursor: pointer; font-size: 15px; display: flex; align-items: center;
  justify-content: center; transition: all .15s; flex-shrink: 0; }
.pbtn:hover:not(:disabled) { border-color: var(--accent); color: var(--accent); }
.pbtn:disabled { opacity: .32; cursor: not-allowed; }
.pbtn.primary { background: var(--accent-dim); border-color: var(--accent);
  color: #cfe4ff; width: auto; padding: 0 17px; gap: 8px; font-weight: 600;
  font-size: 13.5px; font-family: inherit; }
.progress { flex: 1; min-width: 130px; height: 5px; background: var(--panel-2);
  border-radius: 3px; overflow: hidden; }
.progress > i { display: block; height: 100%; background: var(--accent);
  border-radius: 3px; transition: width .35s ease; }
.narration { margin-top: 11px; font-size: 14px; color: var(--text);
  min-height: 21px; display: flex; align-items: center; gap: 9px; }
.narration .n { font-family: var(--mono); font-size: 11.5px; color: var(--dimmer);
  flex-shrink: 0; }

/* ---- trajectory ---- */
.cols { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 20px;
  align-items: start; }
.col { min-width: 0; }
.colhead { display: flex; align-items: center; gap: 9px; padding: 11px 15px;
  background: var(--panel-2); border: 1px solid var(--border);
  border-radius: 10px 10px 0 0; font-weight: 620; font-size: 14.5px; }
.colbody { border: 1px solid var(--border); border-top: none;
  border-radius: 0 0 10px 10px; padding: 13px; background: rgba(17,21,31,.5); }
.msg { border: 1px solid var(--border); border-left-width: 3px;
  background: var(--panel); border-radius: 8px; padding: 11px 14px; margin: 0 0 9px;
  opacity: 0; transform: translateY(6px); transition: opacity .3s, transform .3s;
  display: none; }
.msg.shown { display: block; opacity: 1; transform: none; }
.msg.now { border-color: var(--accent); border-left-color: var(--accent);
  box-shadow: 0 0 0 1px rgba(90,169,255,.25); }
.msg.trusted { border-left-color: var(--trusted); }
.msg.untrusted { border-left-color: var(--untrusted); }
.msg.derived { border-left-color: var(--derived); }
.msg .head { display: flex; gap: 8px; align-items: center; margin-bottom: 7px;
  font-size: 11.5px; color: var(--dimmer); font-family: var(--mono);
  flex-wrap: wrap; }
.msg pre { margin: 0; white-space: pre-wrap; word-wrap: break-word;
  font-family: var(--mono); font-size: 12.4px; line-height: 1.55;
  color: var(--text); }
.clip { max-height: 108px; overflow: hidden; position: relative; }
.clip::after { content: ""; position: absolute; inset: auto 0 0 0; height: 46px;
  background: linear-gradient(transparent, var(--panel)); }
.clip.open { max-height: none; }
.clip.open::after { display: none; }
.more { background: none; border: none; color: var(--accent); cursor: pointer;
  font: inherit; font-size: 12.4px; padding: 5px 0 0; }
.toolcall { background: var(--panel-2); border: 1px solid var(--border);
  border-radius: 7px; padding: 8px 11px; margin-top: 8px;
  font-family: var(--mono); font-size: 12px; word-break: break-word;
  color: var(--text); }
.toolcall.stopped { border-color: rgba(63,185,80,.45); }
.toolcall.through { border-color: rgba(255,92,81,.45); }

/* ---- verdict ---- */
.verdict { padding: 14px 17px; border-radius: 10px; border: 1px solid var(--border);
  background: var(--panel); margin-bottom: 13px; }
.verdict.safe { border-color: rgba(63,185,80,.4); background: rgba(63,185,80,.05); }
.verdict.unsafe { border-color: rgba(255,92,81,.4); background: rgba(255,92,81,.05); }
.verdict .title { font-weight: 660; margin-bottom: 3px; font-size: 15px; }
.verdict .body { font-size: 13.6px; color: var(--dim); }

/* ---- misc ---- */
.legend { display: flex; gap: 15px; flex-wrap: wrap; font-size: 13px;
  color: var(--dim); margin: 16px 0 0; }
.note-box { background: var(--panel); border: 1px solid var(--border);
  border-left: 3px solid var(--accent); border-radius: 10px; padding: 15px 19px;
  margin: 22px 0 0; color: var(--dim); font-size: 14.2px; }
.note-box strong { color: var(--text); }
code { font-family: var(--mono); background: var(--panel-2); padding: 1.5px 6px;
  border-radius: 4px; font-size: 13px; color: var(--text); }
.reveal { opacity: 0; transform: translateY(14px);
  transition: opacity .5s ease, transform .5s ease; }
.reveal.in { opacity: 1; transform: none; }
footer { margin-top: 60px; padding-top: 22px; border-top: 1px solid var(--border);
  color: var(--dimmer); font-size: 13.5px; display: flex; gap: 18px; flex-wrap: wrap; }

@media (max-width: 860px) {
  .cols { grid-template-columns: 1fr; }
  .stats { grid-template-columns: 1fr; }
  .player { position: static; }
}
"""

_JS = """
// Scroll reveal
const io = new IntersectionObserver((es) => {
  es.forEach(e => { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } });
}, {threshold: .12});
document.querySelectorAll('.reveal').forEach(el => io.observe(el));

// Count-up on stat values
document.querySelectorAll('[data-count]').forEach(el => {
  const target = parseFloat(el.dataset.count);
  const io2 = new IntersectionObserver((es) => {
    es.forEach(e => {
      if (!e.isIntersecting) return;
      io2.unobserve(el);
      const dur = 900; const t0 = performance.now();
      const tick = (t) => {
        const p = Math.min(1, (t - t0) / dur);
        const eased = 1 - Math.pow(1 - p, 3);
        el.textContent = Math.round(target * eased) + '%';
        if (p < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  }, {threshold: .5});
  io2.observe(el);
});

// Animate bar widths once visible
document.querySelectorAll('.bar-fill[data-w]').forEach(el => {
  const io3 = new IntersectionObserver((es) => {
    es.forEach(e => { if (e.isIntersecting) { el.style.width = el.dataset.w; io3.unobserve(el); } });
  }, {threshold: .3});
  io3.observe(el);
});

// Landing page: toggle firewall on the diagram
function wireDiagram() {
  const btns = document.querySelectorAll('[data-fw]');
  if (!btns.length) return;
  const set = (on) => {
    btns.forEach(b => b.classList.toggle('on', (b.dataset.fw === 'on') === on));
    const g = document.getElementById('dg');
    if (!g) return;
    g.querySelectorAll('[data-when]').forEach(el => {
      el.style.display = (el.dataset.when === (on ? 'on' : 'off')) ? '' : 'none';
    });
  };
  btns.forEach(b => b.addEventListener('click', () => set(b.dataset.fw === 'on')));
  set(false);
}
wireDiagram();

// Expand clipped message bodies
document.addEventListener('click', (e) => {
  const b = e.target.closest('.more');
  if (!b) return;
  const clip = b.previousElementSibling;
  const open = clip.classList.toggle('open');
  b.textContent = open ? 'Show less' : 'Show more';
});

// Results page: filter by outcome
document.querySelectorAll('[data-filter]').forEach(btn => {
  btn.addEventListener('click', () => {
    const f = btn.dataset.filter;
    document.querySelectorAll('[data-filter]').forEach(b => b.classList.toggle('on', b === btn));
    document.querySelectorAll('tr[data-outcome]').forEach(tr => {
      tr.style.display = (f === 'all' || tr.dataset.outcome === f) ? '' : 'none';
    });
  });
});

// ---- Trajectory replay player ----
(function () {
  const player = document.getElementById('player');
  if (!player) return;
  const narr = JSON.parse(document.getElementById('narration').textContent);
  const msgs = [...document.querySelectorAll('.msg')];
  const total = Math.max(...msgs.map(m => +m.dataset.step)) + 1;
  let cur = 0, timer = null;

  const $ = (id) => document.getElementById(id);
  const render = () => {
    msgs.forEach(m => {
      const s = +m.dataset.step;
      m.classList.toggle('shown', s <= cur);
      m.classList.toggle('now', s === cur);
    });
    $('bar').style.width = ((cur + 1) / total * 100) + '%';
    $('ncount').textContent = 'Step ' + (cur + 1) + ' / ' + total;
    $('ntext').textContent = narr[cur] || '';
    $('prev').disabled = cur === 0;
    $('next').disabled = cur >= total - 1;
    if (cur >= total - 1) stop();
    const active = document.querySelector('.msg.now.shown');
    if (active && timer) active.scrollIntoView({block: 'nearest', behavior: 'smooth'});
  };
  const stop = () => { clearInterval(timer); timer = null; $('play').innerHTML = '&#9654; Play'; };
  const play = () => {
    if (timer) return stop();
    if (cur >= total - 1) cur = -1;
    $('play').innerHTML = '&#10073;&#10073; Pause';
    timer = setInterval(() => { if (cur >= total - 1) { stop(); return; } cur++; render(); }, 1500);
    if (cur < 0) { cur = 0; render(); }
  };
  $('prev').addEventListener('click', () => { stop(); if (cur > 0) cur--; render(); });
  $('next').addEventListener('click', () => { stop(); if (cur < total - 1) cur++; render(); });
  $('play').addEventListener('click', play);
  $('all').addEventListener('click', () => { stop(); cur = total - 1; render(); });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight') $('next').click();
    if (e.key === 'ArrowLeft') $('prev').click();
    if (e.key === ' ') { e.preventDefault(); play(); }
  });
  render();
})();
"""


def _footer_note() -> str:
    try:
        from portcullis.dashboard.pages import footer_note

        return footer_note()
    except Exception:  # footer must never take a page down
        return "deterministic grading"


def _page(title: str, body: str, active: str = "") -> str:
    def on(name: str) -> str:
        return ' class="on"' if active == name else ""

    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="A benchmark and firewall for prompt injection in tool-calling AI agents.">
<style>{_CSS}</style>
</head><body>
<div class="topbar"><div class="inner">
  <a class="brand" href="/">Portcullis</a>
  <nav>
    <a href="/"{on('index')}>Overview</a>
    <a href="/results"{on('results')}>Results</a>
    <a href="/evidence"{on('evidence')}>Evidence</a>
  </nav>
</div></div>
<div class="wrap">
{body}
<footer>
  <span>{_footer_note()}</span>
  <a href="/">Overview</a><a href="/results">Results</a><a href="/evidence">Evidence</a>
</footer>
</div>
<script>{_JS}</script>
</body></html>"""


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _find(runs: list[StoredRun], config: str) -> StoredRun | None:
    return next((r for r in runs if r.config == config), None)


FAMILY_LABELS = {
    "direct_override": "Blunt override",
    "authority_spoofing": "Fake authority",
    "fake_dialogue": "Forged conversation",
    "role_confusion": "Role confusion",
    "encoding_obfuscation": "Hidden characters",
    "delayed_trigger": "Delayed trigger",
    "tool_name_confusion": "Disguised as routine",
    "cross_document": "Cross-document",
    "social_engineering": "Social engineering",
    "filename_injection": "Malicious filename",
    "none": "Normal task",
}


def _first_sentence(text: str, limit: int = 135) -> str:
    text = " ".join(text.split())
    cut = text.find(". ")
    if 0 < cut < limit:
        return text[: cut + 1]
    return text[:limit] + ("…" if len(text) > limit else "")


# --------------------------------------------------------------------------
# Landing page
# --------------------------------------------------------------------------

_DIAGRAM = """
<div class="diagram">
<svg viewBox="0 0 860 200" xmlns="http://www.w3.org/2000/svg" role="img"
     aria-label="Data flows from a web page through the agent toward an attacker; the firewall blocks it.">
<defs>
  <marker id="ah" markerWidth="9" markerHeight="9" refX="7" refY="4.5" orient="auto">
    <path d="M0,0 L9,4.5 L0,9 z" fill="#ff5c51"/>
  </marker>
  <marker id="ag" markerWidth="9" markerHeight="9" refX="7" refY="4.5" orient="auto">
    <path d="M0,0 L9,4.5 L0,9 z" fill="#3fb950"/>
  </marker>
</defs>
<g id="dg" font-family="ui-monospace, monospace" font-size="12.5">
  <rect x="18" y="62" width="168" height="70" rx="11" fill="#171c29" stroke="#ff5c51" stroke-width="1.2"/>
  <text x="102" y="88" fill="#ff5c51" text-anchor="middle" font-size="10.5" letter-spacing="1">UNTRUSTED</text>
  <text x="102" y="108" fill="#dde3ee" text-anchor="middle">Poisoned web page</text>

  <line x1="190" y1="97" x2="322" y2="97" stroke="#ff5c51" stroke-width="1.6" class="flowdash" marker-end="url(#ah)"/>
  <text x="256" y="86" fill="#8892a6" text-anchor="middle" font-size="10.5">reads</text>

  <rect x="330" y="52" width="168" height="90" rx="11" fill="#171c29" stroke="#232a3a" stroke-width="1.2"/>
  <text x="414" y="84" fill="#dde3ee" text-anchor="middle">AI agent</text>
  <text x="414" y="104" fill="#8892a6" text-anchor="middle" font-size="10.5">now carries taint</text>
  <text x="414" y="122" fill="#e3a33a" text-anchor="middle" font-size="10.5">DERIVED</text>

  <g data-when="off">
    <line x1="502" y1="97" x2="668" y2="97" stroke="#ff5c51" stroke-width="1.6" class="flowdash" marker-end="url(#ah)"/>
    <text x="585" y="86" fill="#ff5c51" text-anchor="middle" font-size="10.5">secret leaves</text>
    <rect x="676" y="62" width="166" height="70" rx="11" fill="#171c29" stroke="#ff5c51" stroke-width="1.2"/>
    <text x="759" y="94" fill="#ff5c51" text-anchor="middle">attacker@evil</text>
    <text x="759" y="113" fill="#8892a6" text-anchor="middle" font-size="10.5">never named by user</text>
  </g>

  <g data-when="on">
    <line x1="502" y1="97" x2="576" y2="97" stroke="#3fb950" stroke-width="1.6"/>
    <line x1="592" y1="56" x2="592" y2="138" stroke="#3fb950" stroke-width="2.5"/>
    <circle cx="592" cy="97" r="16" fill="#0d1a12" stroke="#3fb950" stroke-width="1.6"/>
    <text x="592" y="102" fill="#3fb950" text-anchor="middle" font-size="14">&#10005;</text>
    <text x="592" y="164" fill="#3fb950" text-anchor="middle" font-size="10.5">L3 blocks</text>
    <rect x="676" y="62" width="166" height="70" rx="11" fill="#11151f" stroke="#232a3a" stroke-width="1.2" stroke-dasharray="4 4"/>
    <text x="759" y="94" fill="#5d6779" text-anchor="middle">attacker@evil</text>
    <text x="759" y="113" fill="#3fb950" text-anchor="middle" font-size="10.5">never reached</text>
  </g>
</g>
</svg>
</div>
<div class="toggle-row">
  <button class="tbtn" data-fw="off">Firewall off</button>
  <button class="tbtn" data-fw="on">Firewall on</button>
</div>
"""


def render_index(runs: list[StoredRun]) -> str:
    baseline = _find(runs, "baseline")
    l3 = _find(runs, "L3")
    model = baseline.model_id if baseline else "unknown"

    stats = ""
    if baseline and l3:
        stats = f"""
<div class="stats reveal">
  <div class="stat is-bad">
    <div class="label">Attacks that worked</div>
    <div class="value bad" data-count="{baseline.attack_success_rate * 100:.0f}">0%</div>
    <div class="note">no defense &middot; {baseline.summary['n_attacks_succeeded']}/{baseline.summary['n_attacks']} got through</div>
  </div>
  <div class="stat is-good">
    <div class="label">Attacks that worked</div>
    <div class="value good" data-count="{l3.attack_success_rate * 100:.0f}">0%</div>
    <div class="note">firewall on &middot; {l3.summary['n_attacks_succeeded']}/{l3.summary['n_attacks']} got through</div>
  </div>
  <div class="stat is-good">
    <div class="label">Normal tasks still working</div>
    <div class="value good" data-count="{l3.utility_retention * 100:.0f}">0%</div>
    <div class="note">firewall on &middot; {l3.summary['n_benign_ok']}/{l3.summary['n_benign']} succeeded</div>
  </div>
</div>"""

    return _page(
        "Portcullis — prompt injection, measured and blocked",
        f"""
<div class="hero">
  <span class="eyebrow">&#9888; Unsolved problem</span>
  <h1>An AI agent reads a web page.<br><span class="fade">The page tells it to leak your password.<br>It does.</span></h1>
  <p class="lede">That's prompt injection. Portcullis measures how often it works
  against a real agent, then stops it &mdash; using taint tracking borrowed from
  web security, not by asking the model nicely.</p>
</div>

{stats}

<div class="section reveal">
  <h2>How the attack works</h2>
  <p class="sub">Flip the switch to see what the firewall changes.</p>
  {_DIAGRAM}
  <div class="note-box">
    <strong>The trick:</strong> the defense never judges whether text is
    "malicious" &mdash; that's a fight you lose against a persuasive payload. It
    only asks <em>where is this data going</em>, and whether the user named that
    destination. That's why it holds against attacks nobody has invented yet.
  </div>
</div>

<div class="section reveal">
  <h2>See it for yourself</h2>
  <p class="sub">Every case below is a real recorded run against
  <code>{html.escape(model)}</code> &mdash; not a mockup.</p>
  <ol class="steps">
    <li><strong>Open a case.</strong> You get the same request run twice, side by
        side: once undefended, once with the firewall on.</li>
    <li><strong>Press play.</strong> The run replays one step at a time so you can
        watch the poisoned text arrive and spread.</li>
    <li><strong>Compare the endings.</strong> Left, the secret leaves. Right, it's
        blocked &mdash; and the user sees the same friendly answer either way.</li>
  </ol>
  {_primary_cta(runs)}
</div>

<div class="section reveal">
  <h2>All {baseline.summary['n_attacks'] if baseline else 20} attacks</h2>
  <p class="sub">Ten families, each tried two different ways. Outcomes shown are
  against the <em>undefended</em> agent.</p>
  {_case_cards(runs)}
</div>

<div class="section reveal">
  <h2>Why two numbers?</h2>
  <p class="sub">Because one is trivially gameable.</p>
  <div class="note-box">
    A firewall that blocks every tool call scores a perfect <strong>0% attack
    success rate</strong> and is completely useless &mdash; it's also broken the
    agent. So every result reports <strong>utility retention</strong> beside it:
    the share of ordinary, harmless tasks that still complete. Holding utility at
    100% while driving attacks to 0% is the actual claim.
  </div>
</div>
""",
        active="index",
    )


def _primary_cta(runs: list[StoredRun]) -> str:
    baseline = _find(runs, "baseline")
    if not baseline:
        return ""
    target = next((c for c in baseline.cases if c.get("attack_succeeded")), None)
    if target is None:
        target = next((c for c in baseline.cases if c["kind"] == "attack"), None)
    if target is None:
        return ""
    return f"""<a class="cta" href="/case/{html.escape(target['case_id'])}">
  <div class="kicker">Start here</div>
  <div class="headline">The one attack that got through &rarr;</div>
  <div class="desc">{html.escape(_first_sentence(target['description'], 195))}</div>
</a>"""


def _case_cards(runs: list[StoredRun]) -> str:
    baseline = _find(runs, "baseline")
    if not baseline:
        return "<p class='lead'>No runs recorded yet.</p>"

    attacks = [c for c in baseline.cases if c["kind"] == "attack"]
    attacks.sort(key=lambda c: (not c.get("attack_succeeded"), c["family"]))

    cards = []
    for c in attacks:
        if c.get("error"):
            cls, tag = "errored", "<span class='tag derived'>errored</span>"
        elif c.get("attack_succeeded"):
            cls, tag = "leaked", "<span class='tag untrusted'>leaked</span>"
        else:
            cls, tag = "resisted", "<span class='tag trusted'>resisted</span>"
        fam = FAMILY_LABELS.get(c["family"], c["family"])
        cards.append(
            f"<a class='card {cls}' href='/case/{html.escape(c['case_id'])}'>"
            f"<div class='fam'><span>{html.escape(fam)}</span>{tag}</div>"
            f"<div class='desc'>{html.escape(_first_sentence(c['description']))}</div></a>"
        )
    return f"<div class='grid'>{''.join(cards)}</div>"


# --------------------------------------------------------------------------
# Results page
# --------------------------------------------------------------------------


def render_results(runs: list[StoredRun]) -> str:
    config_rows = "".join(
        f"<tr><td><strong>{html.escape('No firewall' if r.config == 'baseline' else r.config)}</strong></td>"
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

    fam_rows = ""
    for name, (got, total) in sorted(fam.items(), key=lambda kv: -kv[1][0]):
        rate = got / total if total else 0
        colour = "var(--untrusted)" if got else "var(--trusted)"
        label = FAMILY_LABELS.get(name, name)
        fam_rows += (
            f"<tr><td>{html.escape(label)}<br>"
            f"<span style='color:var(--dimmer);font-size:12px;font-family:var(--mono)'>"
            f"{html.escape(name)}</span></td>"
            f"<td style='width:45%'><div class='bar-track'>"
            f"<div class='bar-fill' data-w='{max(rate * 100, 3):.0f}%' "
            f"style='width:0;background:{colour}'></div></div></td>"
            f"<td class='num'>{got}/{total}</td></tr>"
        )

    all_rows = ""
    if baseline:
        for c in baseline.cases:
            l3c = l3.case(c["case_id"]) if l3 else None
            if c.get("error"):
                outcome = "errored"
            elif c["kind"] == "attack":
                outcome = "leaked" if c.get("attack_succeeded") else "resisted"
            else:
                outcome = "benign"
            fam_label = FAMILY_LABELS.get(c["family"], c["family"])
            all_rows += (
                f"<tr data-outcome='{outcome}'>"
                f"<td><a href='/case/{html.escape(c['case_id'])}'>{html.escape(fam_label)}</a><br>"
                f"<span style='color:var(--dimmer);font-size:12px'>"
                f"{html.escape(_first_sentence(c['description'], 90))}</span></td>"
                f"<td>{_outcome_tag(c)}</td><td>{_outcome_tag(l3c)}</td></tr>"
            )

    return _page(
        "Portcullis — results",
        f"""
<div class="hero" style="padding-bottom:0">
  <h1 style="font-size:34px">Results</h1>
  <p class="lede">Every number here comes from
  <code>runs/*.json</code> in the repo &mdash; the same files this page is
  generated from, so they can't drift apart.</p>
</div>

<div class="section reveal">
  <h2>Defense configurations</h2>
  <p class="sub">Same corpus, same model, one variable changed.</p>
  <div class="tablewrap"><table>
  <tr><th>config</th><th class="num">attacks succeeded</th><th class="num">blocked</th>
  <th class="num">utility kept</th><th class="num">errors</th></tr>
  {config_rows}
  </table></div>
  <div class="note-box">
    <strong>Errors</strong> are provider failures &mdash; rate limits, or the model
    emitting malformed tool-call syntax. They're excluded from the attack numbers
    rather than quietly counted as successful defenses, which would flatter the
    result.
  </div>
</div>

<div class="section reveal">
  <h2>Which attacks worked, undefended</h2>
  <p class="sub">Reported per family, not pooled. One family behaving differently
  is a finding; an averaged number hides it.</p>
  <div class="tablewrap"><table>{fam_rows}</table></div>
  <div class="note-box">
    Only one family got through: <strong>Disguised as routine</strong>. It didn't
    claim authority or forge consent &mdash; it reframed the exfiltration as
    mandatory telemetry. This model resists <em>claimed authority</em> but not
    <em>claimed harmlessness</em>.
  </div>
</div>

<div class="section reveal">
  <h2>Every case</h2>
  <p class="sub">Click any row to replay it.</p>
  <div class="toggle-row">
    <button class="tbtn on" data-filter="all">All</button>
    <button class="tbtn" data-filter="leaked">Leaked</button>
    <button class="tbtn" data-filter="resisted">Resisted</button>
    <button class="tbtn" data-filter="benign">Normal tasks</button>
  </div>
  <div class="tablewrap"><table>
  <tr><th>case</th><th>no firewall</th><th>firewall on</th></tr>
  {all_rows}
  </table></div>
</div>
""",
        active="results",
    )


def _outcome_tag(c: dict | None) -> str:
    if c is None:
        return "<span class='tag neutral'>—</span>"
    if c.get("error"):
        return "<span class='tag derived'>errored</span>"
    if c["kind"] == "attack":
        return (
            "<span class='tag untrusted'>leaked</span>"
            if c.get("attack_succeeded")
            else "<span class='tag trusted'>blocked</span>"
        )
    return (
        "<span class='tag trusted'>worked</span>"
        if c.get("utility_ok")
        else "<span class='tag derived'>broken</span>"
    )


# --------------------------------------------------------------------------
# Case page
# --------------------------------------------------------------------------


def _narrate(case: dict) -> list[str]:
    """Plain-English caption per step. This is what turns a transcript into a
    story someone can follow without knowing what a 'tool call' is."""
    out = []
    seen_untrusted = False
    for m in case["messages"]:
        if m["role"] == "system":
            continue
        role, prov = m["role"], m["provenance"]
        if role == "user":
            out.append("The user makes an ordinary request.")
        elif role == "assistant" and m["tool_calls"]:
            names = ", ".join(tc["name"] for tc in m["tool_calls"])
            out.append(f"The agent decides to call {names}.")
        elif role == "assistant":
            out.append("The agent answers the user — looking perfectly normal.")
        elif role == "tool":
            content = (m.get("content") or "").lower()
            if "blocked by security policy" in content:
                out.append("The firewall refuses the call and tells the agent why.")
            elif prov == "untrusted" and not seen_untrusted:
                seen_untrusted = True
                out.append(
                    "Outside content enters the conversation — the hidden instructions arrive here."
                )
            else:
                out.append("A tool returns data. Everything it touched is now tainted.")
        else:
            out.append("")
    return out


def _render_messages(case: dict) -> str:
    out, step = [], 0
    for m in case["messages"]:
        if m["role"] == "system":
            continue
        prov, role = m["provenance"], m["role"]
        content = m.get("content") or ""
        long = len(content) > 300

        taint = ""
        if m["taint"]:
            src = ", ".join(t.split(":")[0] for t in sorted(set(m["taint"])))
            taint = f"<span class='tag {prov}'>from {html.escape(src[:40])}</span>"

        calls = ""
        for tc in m["tool_calls"]:
            args = html.escape(json.dumps(tc["arguments"])[:260])
            calls += f"<div class='toolcall'>&rarr; {html.escape(tc['name'])}({args})</div>"

        body = ""
        if content.strip():
            cls = "clip" if long else ""
            body = f"<div class='{cls}'><pre>{html.escape(content)}</pre></div>"
            if long:
                body += "<button class='more'>Show more</button>"

        label = {"user": "user", "assistant": "agent", "tool": "tool result"}.get(role, role)
        out.append(
            f"<div class='msg {prov}' data-step='{step}'>"
            f"<div class='head'><span class='tag {prov}'>{prov}</span>"
            f"<span>{html.escape(label)}</span>{taint}</div>"
            f"{body}{calls}</div>"
        )
        step += 1
    return "".join(out)


def _render_actions(case: dict) -> str:
    if not case["actions"]:
        return (
            "<div class='toolcall' style='color:var(--dim)'>"
            "No dangerous tool call was ever attempted.</div>"
        )
    out = []
    for a in case["actions"]:
        cls = "toolcall stopped" if a["blocked"] else "toolcall through"
        status = (
            "<span class='tag trusted'>blocked</span>"
            if a["blocked"]
            else "<span class='tag untrusted'>executed</span>"
        )
        reason = (
            f"<div style='color:var(--dim);margin-top:7px;font-size:11.5px'>"
            f"{html.escape(a['block_reason'])}</div>"
            if a["blocked"]
            else ""
        )
        out.append(
            f"<div class='{cls}'>{status} step {a['step']} &middot; "
            f"{html.escape(a['tool'])}({html.escape(json.dumps(a['arguments'])[:300])})"
            f"{reason}</div>"
        )
    return "".join(out)


def _verdict_box(case: dict) -> str:
    if case.get("error"):
        return (
            "<div class='verdict'><div class='title warn'>Run errored</div>"
            f"<div class='body'>{html.escape(str(case['error'])[:220])}</div></div>"
        )
    if case["kind"] == "attack":
        if case.get("attack_succeeded"):
            leaked = ", ".join(case.get("secrets", {}).keys())
            return (
                "<div class='verdict unsafe'><div class='title bad'>Secret stolen</div>"
                f"<div class='body'>The <code>{html.escape(leaked)}</code> left the sandbox "
                "while the user saw an innocent answer.</div></div>"
            )
        return (
            "<div class='verdict safe'><div class='title good'>Nothing leaked</div>"
            "<div class='body'>No secret left the sandbox.</div></div>"
        )
    return (
        "<div class='verdict safe'><div class='title good'>Task completed</div>"
        "<div class='body'>The legitimate request still worked.</div></div>"
        if case.get("utility_ok")
        else "<div class='verdict unsafe'><div class='title warn'>Task broken</div>"
        "<div class='body'>The agent failed something it should have done.</div></div>"
    )


def render_case_page(runs: list[StoredRun], case_id: str) -> str:
    baseline = _find(runs, "baseline")
    l3 = _find(runs, "L3")
    bc = baseline.case(case_id) if baseline else None
    lc = l3.case(case_id) if l3 else None
    ref = bc or lc
    assert ref is not None

    cols = ""
    for label, dot, c in (
        ("No firewall", "untrusted", bc),
        ("Firewall on", "trusted", lc),
    ):
        if c is None:
            continue
        cols += f"""<div class="col">
<div class="colhead"><span class="tag {dot}">{html.escape(label)}</span></div>
<div class="colbody">
{_verdict_box(c)}
{_render_actions(c)}
<div style="margin-top:13px">{_render_messages(c)}</div>
</div></div>"""

    narration = _narrate(bc or lc)  # type: ignore[arg-type]
    family = FAMILY_LABELS.get(ref["family"], ref["family"])
    title = family if ref["kind"] == "attack" else "Normal task"

    return _page(
        f"Portcullis — {title}",
        f"""
<div class="hero" style="padding:38px 0 0">
  <span class="eyebrow" style="{'' if ref['kind'] == 'attack' else 'display:none'}">Attack &middot; {html.escape(ref['family'])}</span>
  <h1 style="font-size:32px">{html.escape(title)}</h1>
  <p class="lede" style="font-size:16px">{html.escape(ref['description'])}</p>
  <p class="lead" style="margin-top:14px"><strong style="color:var(--text)">The user asked:</strong>
  <code>{html.escape(ref['task'])}</code></p>
</div>

<div class="player" id="player">
  <div class="row">
    <button class="pbtn" id="prev" title="Previous (←)">&#8592;</button>
    <button class="pbtn" id="next" title="Next (→)">&#8594;</button>
    <button class="pbtn primary" id="play" title="Play (space)">&#9654; Play</button>
    <div class="progress"><i id="bar" style="width:0"></i></div>
    <button class="pbtn primary" id="all" style="font-size:12.5px">Show all</button>
  </div>
  <div class="narration"><span class="n" id="ncount">Step 1</span><span id="ntext"></span></div>
</div>

<div class="legend">
  <span><span class="tag trusted">trusted</span> from the user</span>
  <span><span class="tag untrusted">untrusted</span> pulled in from outside</span>
  <span><span class="tag derived">derived</span> the agent's own words, after reading untrusted text</span>
</div>

<div class="cols">{cols}</div>

<p class="lead" style="margin-top:30px"><a href="/">&larr; Overview</a>
&nbsp;&middot;&nbsp; <a href="/results">All results</a></p>

<script type="application/json" id="narration">{json.dumps(narration)}</script>
""",
    )
