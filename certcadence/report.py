"""Text and static HTML output. The HTML has no scripts and no external requests."""
from html import escape

from . import CABF_CAPS, LE_CAPS, __version__

LABEL = {"ready": "READY", "at_risk": "AT RISK", "unknown": "UNKNOWN"}


def _verdict(r):
    return LABEL[r["verdict"]] + (f" on {r['at_risk_on']}" if r.get("at_risk_on") else "")


def _live(r):
    lv = r["live"]
    if not lv:
        return "not checked"
    if lv.get("error"):
        return lv["error"]
    return f"{lv['issuer']}, {lv['not_before'][:10]} to {lv['not_after'][:10]}"


def text(results, today):
    out = [f"certcadence {__version__}  (today: {today})", ""]
    for r in results:
        med = r["median_renewal_days"]
        out += [f"{r['domain']}  {_verdict(r)}",
                f"  issuer: {r['issuer'] or '-'}   lifetime: {r['lifetime_days'] or '-'} d   "
                f"median renewal: {f'{med:g} d' if med else '-'}   certs in CT: {r['certs_seen']}   "
                f"automation: {r['automation']}",
                f"  rule: {r['rule']}",
                f"  live: {_live(r)}"]
        if r["ct_error"]:
            out.append(f"  CT: {r['ct_error']}")
        out += [f"  note: {n}" for n in r["notes"]]
        out.append("")
    out.append("Caps: " + "; ".join(f"{d} {n} d ({s})" for d, n, s in sorted(CABF_CAPS + LE_CAPS)))
    return "\n".join(out)


CSS = """
:root{--bg:#f7f7f5;--card:#fff;--fg:#1c1c1a;--muted:#6b6b66;--line:#e4e4df;
--ok:#1f7a4d;--ok-bg:#e3f4ea;--bad:#b42318;--bad-bg:#fdeceb;--unk:#5c5c57;--unk-bg:#ececea}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1e1e1c;--fg:#ecece8;--muted:#a3a39c;
--line:#33332f;--ok:#6fd3a0;--ok-bg:#163326;--bad:#ff8a80;--bad-bg:#3a1a17;--unk:#c4c4bd;--unk-bg:#2c2c29}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 16px 48px}
h1{font-size:1.6rem;margin:0 0 4px;letter-spacing:-.01em}
.sub{color:var(--muted);margin:0 0 24px}
.caps{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 28px;padding:0;list-style:none}
.caps li{border:1px solid var(--line);border-radius:8px;padding:6px 10px;background:var(--card);font-size:.85rem}
.caps b{font-variant-numeric:tabular-nums}
.summary{display:flex;gap:16px;flex-wrap:wrap;margin:0 0 20px;color:var(--muted)}
article{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:0 0 14px}
header{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
h2{font-size:1.1rem;margin:0;overflow-wrap:anywhere}
.pill{font-size:.8rem;font-weight:600;border-radius:999px;padding:2px 10px;white-space:nowrap}
.ready{color:var(--ok);background:var(--ok-bg)}.at_risk{color:var(--bad);background:var(--bad-bg)}
.unknown{color:var(--unk);background:var(--unk-bg)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:12px 0 0}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
@media (max-width:520px){dl{grid-template-columns:1fr}dd{margin-bottom:6px}}
footer{color:var(--muted);font-size:.85rem;margin-top:28px}
"""


def html(results, today):
    e = escape
    counts = {k: sum(r["verdict"] == k for r in results) for k in LABEL}
    caps = "".join(f"<li><b>{d}</b> &rarr; {n} days <span class=sub>({e(s)})</span></li>"
                   for d, n, s in sorted(CABF_CAPS + LE_CAPS))
    cards = []
    for r in sorted(results, key=lambda r: ["at_risk", "unknown", "ready"].index(r["verdict"])):
        med = r["median_renewal_days"]
        rows = [("Issuer", r["issuer"] or "-"), ("Lifetime", f"{r['lifetime_days']} days" if r["lifetime_days"] else "-"),
                ("Median renewal", f"{med:g} days" if med else "-"), ("Certificates in CT", r["certs_seen"]),
                ("Automation", r["automation"]), ("Rule", r["rule"]), ("Live", _live(r))]
        if r["ct_error"]:
            rows.append(("CT", r["ct_error"]))
        rows += [("Note", n) for n in r["notes"]]
        dl = "".join(f"<dt>{e(k)}</dt><dd>{e(str(v))}</dd>" for k, v in rows)
        cards.append(f'<article><header><h2>{e(r["domain"])}</h2>'
                     f'<span class="pill {e(r["verdict"])}">{e(_verdict(r))}</span></header><dl>{dl}</dl></article>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><title>Certificate cadence report</title><style>{CSS}</style></head>
<body><main><h1>Certificate cadence report</h1>
<p class="sub">Which domains renew too slowly for the shrinking TLS certificate caps. Generated {e(str(today))}.</p>
<ul class="caps">{caps}</ul>
<p class="summary"><span>{counts['at_risk']} at risk</span><span>{counts['ready']} ready</span><span>{counts['unknown']} unknown</span></p>
{''.join(cards)}
<footer>certcadence {__version__}. Inferred from Certificate Transparency (crt.sh) issuance history and the live certificate.
CT shows issuance, not deployment; check the verdicts against your own renewal setup.</footer>
</main></body></html>
"""
