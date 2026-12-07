"""Self-contained HTML report (no external assets, works offline)."""
from __future__ import annotations

from datetime import date
from html import escape

from .analyze import Assessment, rating
from .model import Edge
from .techniques import TECHNIQUES

ICON = {"User": "U", "Group": "G", "Computer": "C", "Domain": "D", "CertTemplate": "T"}


def attack_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def actions(path: list[Edge]) -> list[Edge]:
    """Steps the attacker performs (excludes membership and built-in control)."""
    return [e for e in path if e.fixable]


def fix_text(a: Assessment, e: Edge) -> str:
    n = a.graph.nodes
    return TECHNIQUES[e.rel].action(n[e.src].short, n[e.dst].short, e.note)


def _chip(a: Assessment, nid: str, cls: str = "") -> str:
    node = a.graph.nodes[nid]
    return (f'<span class="chip {cls} t-{node.type.lower()}" title="{escape(nid)}">'
            f'<i>{ICON[node.type]}</i>{escape(node.short)}</span>')


def _chain(a: Assessment, path: list[Edge]) -> str:
    targets = a.graph.targets()
    parts = [_chip(a, path[0].src, "owned")]
    for e in path:
        t = TECHNIQUES[e.rel]
        if e.fixable:
            parts.append(f'<span class="link abuse"><b>{escape(e.rel)}</b><em>{t.attack_id or "&nbsp;"}</em></span>')
        else:
            label = "member of" if e.rel == "MemberOf" else "controls"
            parts.append(f'<span class="link member"><b>{label}</b></span>')
        parts.append(_chip(a, e.dst, "target" if e.dst in targets else ""))
    return '<div class="chain">' + "".join(parts) + "</div>"


def _steps(a: Assessment, path: list[Edge]) -> str:
    rows = []
    n = a.graph.nodes
    for i, e in enumerate(actions(path), 1):
        t = TECHNIQUES[e.rel]
        tech = (f'<a class="mitre" href="{attack_url(t.attack_id)}" target="_blank" rel="noopener">'
                f'{t.attack_id}</a> {escape(t.attack_name)}') if t.attack_id else ""
        note = f" (template <code>{escape(e.note)}</code>)" if e.note else ""
        rows.append(f"""
        <li>
          <div class="step-head"><span class="num">{i}</span>
            <strong>{escape(t.title)}</strong>
            <span class="muted mono">{escape(n[e.src].short)} → {escape(n[e.dst].short)}</span>
            <span class="tech">{tech}</span></div>
          <dl>
            <dt>Abuse</dt><dd>{escape(t.abuse)}{note}</dd>
            <dt>Detect</dt><dd>{escape(t.detect)}</dd>
            <dt>Fix</dt><dd>{escape(fix_text(a, e))}</dd>
          </dl>
        </li>""")
    return '<ol class="steps">' + "".join(rows) + "</ol>"


def _paths(a: Assessment) -> str:
    if not a.paths:
        return '<p class="good">No path from the foothold to domain compromise was found.</p>'
    out = []
    for i, (cost, path) in enumerate(a.paths, 1):
        r = rating(cost)
        body = _steps(a, path) if i == 1 else (
            f'<details><summary>Show {len(actions(path))} steps</summary>{_steps(a, path)}</details>')
        out.append(f"""
      <article class="card path">
        <header>
          <h3>{'Fastest route' if i == 1 else f'Alternative route {i - 1}'}</h3>
          <span class="badge r-{r.lower()}">{r}</span>
          <span class="muted">{len(actions(path))} attacker actions · cost {cost}</span>
        </header>
        {_chain(a, path)}
        {body}
      </article>""")
    return "".join(out)


def _plan(a: Assessment) -> str:
    if not a.exposed:
        return '<p class="good">No standard user has a path to domain compromise.</p>'
    if not a.plan_complete:
        return ('<p class="bad">At least one path consists only of built-in or membership edges and '
                'cannot be closed by removing permissions. Review tier-0 group membership.</p>')
    rows = []
    prev = a.exposed
    for i, s in enumerate(a.plan, 1):
        pct = 100 * s.exposed_after / a.population if a.population else 0
        delta = prev - s.exposed_after
        change = (f'<span class="good">−{delta} users</span>' if delta
                  else '<span class="muted">no change yet: other routes remain</span>')
        rows.append(f"""
        <li>
          <span class="num">{i}</span>
          <div class="fix">
            <strong>{escape(fix_text(a, s.edge))}</strong>
            <span class="muted">Breaks the <b>{escape(TECHNIQUES[s.edge.rel].title)}</b> step
              ({escape(a.graph.nodes[s.edge.src].short)} → {escape(a.graph.nodes[s.edge.dst].short)})</span>
            <div class="meter" role="img" aria-label="{s.exposed_after} of {a.population} users still exposed">
              <span style="width:{pct:.1f}%"></span></div>
            <span class="meter-label"><b>{s.exposed_after}</b> / {a.population} users still exposed · {change}</span>
          </div>
        </li>""")
        prev = s.exposed_after
    flat = len(a.plan) > 1 and a.plan[-2].exposed_after == a.exposed
    insight = (f'<p class="callout">The routes back each other up: fixing any {len(a.plan) - 1} of these '
               f'leaves every exposed user with a path. Only the full set of {len(a.plan)} closes them all.</p>'
               if flat else "")
    return f"""
      <p>Computed with <b>max-flow / min-cut</b> over the attack graph: this is the <b>smallest set of
      changes</b> that removes every path to domain compromise for all {a.exposed} exposed users.
      They are ordered so each step removes as much exposure as possible.</p>
      {insight}
      <ol class="plan">{''.join(rows)}</ol>"""


def _findings(a: Assessment) -> str:
    n = a.graph.nodes
    rows = "".join(
        f"<tr><td class='mono'>{escape(n[r['user']].short)}</td><td>{escape(r['attack'])}</td>"
        f"<td>{r['pwd_age_days'] if r['pwd_age_days'] is not None else '?'} days</td>"
        f"<td>{'<span class=bad>Yes</span>' if r['leads_to_da'] else '<span class=muted>No</span>'}</td></tr>"
        for r in sorted(a.roastable, key=lambda r: (not r["leads_to_da"], -(r["pwd_age_days"] or 0))))
    roast = (f"""<div class="table-wrap"><table><thead><tr><th>Account</th><th>Attack</th><th>Password age</th>
        <th>Own path to DA</th></tr></thead><tbody>{rows}</tbody></table></div>""" if rows
             else '<p class="muted">None found.</p>')
    esc1 = ("".join(f"<li><code>{escape(t)}</code>: enrollee supplies subject, client-auth EKU, "
                    "no manager approval</li>" for t in a.esc1_templates)
            or '<li class="muted">None found.</li>')
    return f"""
      <div class="grid2">
        <section class="card"><h3>Roastable accounts</h3>{roast}</section>
        <section class="card"><h3>ADCS templates vulnerable to ESC1</h3><ul class="plain">{esc1}</ul></section>
      </div>"""


def _method() -> str:
    rows = "".join(
        f"<tr><td>{escape(k)}</td><td>{t.cost}</td>"
        f"<td>{f'<a class=mitre href={attack_url(t.attack_id)} target=_blank rel=noopener>{t.attack_id}</a>' if t.attack_id else '—'}</td></tr>"
        for k, t in TECHNIQUES.items())
    return f"""
      <details class="card"><summary><h3>Methodology &amp; cost model</h3></summary>
        <p>Principals and their relationships form a directed graph where an edge means "control of A
        yields control of B". Each edge carries a cost for operator effort and detection risk. The
        engine finds the cheapest routes with Dijkstra and Yen's k-shortest-paths, measures exposure by
        reverse reachability from the domain, and plans remediation with an Edmonds-Karp minimum cut.
        Kerberoast and AS-REP costs drop for passwords older than one year.</p>
        <div class="table-wrap"><table><thead><tr><th>Relationship</th><th>Cost</th><th>ATT&amp;CK</th></tr></thead>
        <tbody>{rows}</tbody></table></div>
      </details>"""


def render(a: Assessment) -> str:
    g = a.graph
    best = a.paths[0] if a.paths else None
    pct = round(100 * a.exposed / a.population) if a.population else 0
    weak = sum(r["leads_to_da"] for r in a.roastable)
    owned = ", ".join(g.nodes[o].short for o in a.owned)
    if best:
        headline = (f"A single compromised account (<b>{escape(owned)}</b>) reaches full domain control "
                    f"in <b>{len(actions(best[1]))} attacker actions</b>.")
        verdict = f'<span class="badge r-{rating(best[0]).lower()}">{rating(best[0])}</span>'
    else:
        headline = f"No path from <b>{escape(owned)}</b> to domain compromise was found."
        verdict = '<span class="badge r-ok">No path</span>'
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(g.domain)} attack paths</title>
<style>{CSS}</style></head>
<body><main>
  <header class="top">
    <div class="eyebrow">adpath · Active Directory attack path assessment</div>
    <h1>{escape(g.domain)}</h1>
    <p class="lede">{verdict} {headline}</p>
    <p class="muted small">Generated {date.today().isoformat()} · {len(g.nodes)} objects ·
      {len(g.edges)} relationships · source: {escape(g.source)} · foothold: <span class="mono">{escape(owned)}</span></p>
  </header>

  <section class="kpis">
    <div class="kpi"><span class="label">Steps to Domain Admin</span>
      <span class="value">{len(actions(best[1])) if best else "—"}</span>
      <span class="sub">from the foothold, cheapest route</span></div>
    <div class="kpi"><span class="label">Users with a path</span>
      <span class="value">{pct}%</span><span class="sub">{a.exposed} of {a.population} standard users</span></div>
    <div class="kpi"><span class="label">Fixes to close every path</span>
      <span class="value">{len(a.plan) if a.plan_complete else "?"}</span><span class="sub">minimum cut</span></div>
    <div class="kpi"><span class="label">Escalating roastable accounts</span>
      <span class="value">{weak}</span><span class="sub">of {len(a.roastable)} roastable</span></div>
  </section>

  <h2>Attack paths</h2>
  {_paths(a)}

  <h2>Remediation plan</h2>
  <section class="card">{_plan(a)}</section>

  <h2>Supporting findings</h2>
  {_findings(a)}

  {_method()}
  <footer class="muted small">For authorized security testing and defensive review only.</footer>
</main></body></html>"""


CSS = """
:root{--bg:#f6f7f9;--surface:#fff;--ink:#14171c;--muted:#5d6573;--line:#e2e5ea;--accent:#3554d1;
--crit:#c8283c;--high:#d4691b;--med:#b38a00;--ok:#1f8a4c;--chip:#eef1f6;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0e1116;--surface:#161a21;--ink:#e7eaf0;
--muted:#8d96a6;--line:#262c36;--accent:#7f9bff;--crit:#ff5c6f;--high:#ff9a4d;--med:#e6c14a;--ok:#4cd38a;--chip:#1f2530}}
:root[data-theme=dark]{--bg:#0e1116;--surface:#161a21;--ink:#e7eaf0;--muted:#8d96a6;--line:#262c36;--accent:#7f9bff;
--crit:#ff5c6f;--high:#ff9a4d;--med:#e6c14a;--ok:#4cd38a;--chip:#1f2530}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1040px;margin:0 auto;padding:40px 16px 64px}
h1{font-size:clamp(28px,5vw,40px);margin:4px 0 10px;letter-spacing:-.02em}
h2{font-size:20px;margin:40px 0 14px;letter-spacing:-.01em}
h3{font-size:16px;margin:0}
a{color:var(--accent)}
.eyebrow{text-transform:uppercase;letter-spacing:.12em;font-size:12px;color:var(--muted);font-weight:600}
.lede{font-size:18px;margin:0 0 8px}
.muted{color:var(--muted)}.small{font-size:13px}.mono,code{font-family:var(--mono);font-size:.92em}
.good{color:var(--ok)}.bad{color:var(--crit)}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;
  text-transform:uppercase;letter-spacing:.06em;color:#fff;vertical-align:2px}
.r-critical{background:var(--crit)}.r-high{background:var(--high)}.r-medium{background:var(--med)}.r-ok{background:var(--ok)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:28px}
.kpi{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px;display:flex;flex-direction:column}
.kpi .label{font-size:13px;color:var(--muted);font-weight:600}
.kpi .value{font-size:34px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.kpi .sub{font-size:13px;color:var(--muted)}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:14px}
.path header{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:14px}
.chain{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:14px;background:var(--bg);
  border-radius:10px;border:1px dashed var(--line)}
.chip{display:inline-flex;align-items:center;gap:6px;padding:4px 10px 4px 4px;border-radius:8px;
  background:var(--chip);font-family:var(--mono);font-size:13px;font-weight:600;max-width:100%;overflow-wrap:anywhere}
.chip i{font-style:normal;display:inline-grid;place-items:center;width:20px;height:20px;border-radius:5px;
  font-size:11px;color:#fff;background:var(--muted)}
.t-user i{background:#3f7be0}.t-group i{background:#8a5cd6}.t-computer i{background:#1d9a8a}.t-domain i{background:var(--crit)}
.chip.owned{outline:2px solid var(--accent)}.chip.target{outline:2px solid var(--crit)}
.link{display:inline-flex;flex-direction:column;align-items:center;font-size:11px;line-height:1.2;padding:0 2px}
.link::after{content:"→";font-size:16px;line-height:1}
.link b{font-weight:700}.link em{font-style:normal;color:var(--muted);font-family:var(--mono)}
.link.member{color:var(--muted)}.link.member b{font-weight:500}
.link.abuse b{color:var(--crit)}
.steps,.plan{list-style:none;padding:0;margin:16px 0 0}
.steps li{border-top:1px solid var(--line);padding:14px 0}
.step-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:8px 12px}
.num{display:inline-grid;place-items:center;min-width:24px;height:24px;border-radius:50%;background:var(--ink);
  color:var(--bg);font-size:12px;font-weight:700;flex:none}
.tech{font-size:13px;color:var(--muted)}
.mitre{font-family:var(--mono);font-weight:700;text-decoration:none;font-size:12px;padding:1px 6px;border-radius:5px;
  border:1px solid var(--accent)}
dl{display:grid;grid-template-columns:70px 1fr;gap:4px 12px;margin:10px 0 0 36px;font-size:14px}
dt{color:var(--muted);font-weight:600}dd{margin:0}
details summary{cursor:pointer;color:var(--accent);margin-top:12px;font-weight:600}
details.card summary{color:var(--ink);margin:0}details.card summary h3{display:inline}
.plan li{display:flex;gap:14px;padding:14px 0;border-top:1px solid var(--line)}
.fix{display:flex;flex-direction:column;gap:6px;flex:1;min-width:0}
.meter{height:10px;border-radius:999px;background:var(--chip);overflow:hidden}
.meter span{display:block;height:100%;background:var(--crit);border-radius:999px}
.meter-label{font-size:13px;color:var(--muted)}
.callout{border-left:3px solid var(--high);padding:8px 14px;background:var(--bg);border-radius:0 8px 8px 0}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(300px,100%),1fr));gap:14px}
.grid2>*{min-width:0}.chip i{flex:none}
.table-wrap{overflow-x:auto;margin-top:10px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
th{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
ul.plain{padding-left:18px;margin:10px 0 0}
footer{margin-top:32px;text-align:center}
@media (max-width:600px){dl{grid-template-columns:1fr;margin-left:0}dt{margin-top:6px}}
"""
