"""Risk-ranked migration report (Markdown and standalone HTML).

Sections: executive summary, migration waves, ranked asset table,
quantum-adequate inventory, method and caveats.  Shares its summary and
CSS with the dashboard.
"""

from __future__ import annotations

import html
from collections import Counter
from datetime import UTC, datetime

from .model import CryptoAsset, ScanResult
from .risk import DEFAULT_CRQC_YEAR, ranked

TIERS = ("P0", "P1", "P2", "P3", "OK")
TIER_LABEL = {"P0": "Act now", "P1": "Within 12 months", "P2": "Migration plan (12-36 months)",
              "P3": "Monitor", "OK": "Quantum-adequate / informational"}
TIER_ICON = {"P0": "\u25B2", "P1": "\u25C6", "P2": "\u25CF", "P3": "\u25CB", "OK": "\u2713"}


def summary(result: ScanResult, crqc_year: int) -> dict:
    tiers = Counter(a.risk.tier if a.risk else "OK" for a in result.assets)
    certs_beyond = [a for a in result.assets if a.asset_type == "certificate"
                    and a.status == "shor-broken"
                    and (a.metadata.get("not_valid_after") or "0")[:4] >= str(crqc_year)]
    return {
        "total": len(result.assets),
        "tiers": {t: tiers.get(t, 0) for t in TIERS},
        "types": dict(Counter(a.asset_type for a in result.assets)),
        "statuses": dict(Counter(a.status for a in result.assets)),
        "hndl": sum(1 for a in result.assets if a.risk and a.risk.hndl),
        "certs_beyond_crqc": len(certs_beyond),
        "expired_certs": sum(1 for a in result.assets if a.metadata.get("expired")),
        "crqc_year": crqc_year,
        "scanned_files": result.scanned_files,
        "scanned_targets": result.scanned_targets,
    }


def where(a: CryptoAsset, limit: int = 1) -> str:
    locs = [str(loc) for loc in a.locations[:limit]]
    more = len(a.locations) - limit
    return ", ".join(locs) + (f" (+{more} more)" if more > 0 else "")


# ── Markdown ─────────────────────────────────────────────────────────────
def _md(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ")


def to_markdown(result: ScanResult, crqc_year: int = DEFAULT_CRQC_YEAR, scope: list[str] | None = None,
                generated: str | None = None) -> str:
    s = summary(result, crqc_year)
    gen = generated or datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        "# Cryptographic Inventory & HNDL Migration Report", "",
        (f"Generated {gen} by napqes-cbom. Scope: {', '.join(scope or []) or 'n/a'}. "
         f"Assumed CRQC year: **{crqc_year}**. {s['scanned_files']} files and "
         f"{s['scanned_targets']} network targets scanned."), "",
        "## Executive summary", "",
        "| Tier | Meaning | Assets |", "|---|---|---:|",
    ]
    for t in TIERS:
        out.append(f"| {TIER_ICON[t]} {t} | {TIER_LABEL[t]} | {s['tiers'][t]} |")
    out += ["",
            (f"- **{s['hndl']}** assets carry Harvest-Now-Decrypt-Later exposure "
             "(Shor-vulnerable key establishment protecting confidential data)."),
            f"- **{s['certs_beyond_crqc']}** classical certificates are valid beyond {crqc_year}.",
            f"- **{s['expired_certs']}** certificates are already expired.",
            "- By type: " + ", ".join(f"{k} {v}" for k, v in sorted(s["types"].items())) + ".", ""]

    out += ["## Migration waves", ""]
    for t in ("P0", "P1", "P2", "P3"):
        items = [a for a in ranked(result) if a.risk and a.risk.tier == t]
        if not items:
            continue
        out.append(f"### {t}: {TIER_LABEL[t]} ({len(items)})")
        targets = Counter(a.migration.target for a in items if a.migration)
        for target, n in targets.most_common():
            out.append(f"- {n} x -> {target}")
        out.append("")

    out += ["## Risk-ranked assets", "",
            "| Tier | Score | Type | Asset | Status | Where | Why | Replacement |",
            "|---|---:|---|---|---|---|---|---|"]
    for a in ranked(result):
        if not a.risk or a.risk.tier == "OK":
            continue
        out.append("| " + " | ".join([
            f"{TIER_ICON[a.risk.tier]} {a.risk.tier}", str(a.risk.score), a.asset_type, _md(a.name),
            a.status, _md(where(a)), _md(a.risk.reason), _md(a.migration.target if a.migration else "")]) + " |")

    ok = [a for a in result.assets if a.risk and a.risk.tier == "OK"]
    out += ["", f"## Quantum-adequate / informational ({len(ok)})", ""]
    if ok:
        out.append(", ".join(sorted({_md(a.name) for a in ok})))
    out += ["", "## Method and caveats", "", METHOD_MD]
    caveats = sorted({a.migration.caveat for a in result.assets if a.migration and a.migration.caveat})
    if caveats:
        out += ["", "Caveats attached to recommendations:", ""] + [f"- {c}" for c in caveats]
    if result.errors:
        out += ["", f"{len(result.errors)} files or targets could not be fully parsed (see CLI output)."]
    return "\n".join(out) + "\n"


METHOD_MD = (
    "Discovery combines static analysis (certificates and keys on disk, crypto API calls in source "
    "code, TLS/SSH configuration, dependency manifests, constant and version signatures in binaries) "
    "with live TLS/SSH probing of named targets. Scores follow Mosca's inequality: an asset whose "
    "data must stay secret for x years, whose migration takes y years, with a CRQC expected in z years, "
    "is already exposed when x + y > z. Signatures are scored for forgery risk, not HNDL. Binary "
    "constant hits show an implementation is present, not that it is used. Private keys are never "
    "stored; keys are identified by public-key fingerprint.")


# ── HTML ─────────────────────────────────────────────────────────────────
CSS = """
:root{--surface:#ffffff;--surface-2:#f6f6f6;--border:#e2e2e2;--text:#191919;--text-2:#666666;
--critical:#dc3c3d;--serious:#f18a59;--warning:#fbb315;--neutral:#9c9c9c;--good:#0aac23;
--seq-0:#f0f0f0;--seq-1:#cce3fd;--seq-2:#84b9f3;--seq-3:#338ced;--seq-4:#2370cd;--seq-5:#1757ac;--seq-6:#0e3d7e;
--seq-1-ink:#191919;--seq-2-ink:#191919;--seq-3-ink:#ffffff;--seq-4-ink:#ffffff;--seq-5-ink:#ffffff;--seq-6-ink:#ffffff}
@media (prefers-color-scheme: dark){:root{--surface:#191919;--surface-2:#222222;--border:#383838;
--text:#efefef;--text-2:#9c9c9c;--seq-0:#262626;--seq-1:#0e3d7e;--seq-2:#1757ac;--seq-3:#2370cd;
--seq-4:#338ced;--seq-5:#6aabf1;--seq-6:#b6d5f8;
--seq-1-ink:#ffffff;--seq-2-ink:#ffffff;--seq-3-ink:#ffffff;--seq-4-ink:#ffffff;--seq-5-ink:#191919;--seq-6-ink:#191919}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:var(--surface);color:var(--text)}main{max-width:1280px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}.sub{color:var(--text-2)}
.tiles{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-top:16px}
.tile{border:1px solid var(--border);border-radius:8px;padding:12px 14px;background:var(--surface)}
.tile .n{font-size:28px;font-weight:600}.tile .l{color:var(--text-2);font-size:12px}
.badge{display:inline-flex;align-items:center;gap:6px;font-weight:600;white-space:nowrap}
.badge i{font-style:normal;font-size:11px}
.t-P0 i{color:var(--critical)}.t-P1 i{color:var(--serious)}.t-P2 i{color:var(--warning)}
.t-P3 i{color:var(--neutral)}.t-OK i{color:var(--good)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;
border-bottom:1px solid var(--border);vertical-align:top}th{color:var(--text-2);font-weight:600;
position:sticky;top:0;background:var(--surface)}td.num{text-align:right;font-variant-numeric:tabular-nums}
td .loc{color:var(--text-2);font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
.waves li{margin:2px 0}.facts li{margin:3px 0}.method{color:var(--text-2);max-width:900px}
@media (max-width:800px){.tiles{grid-template-columns:repeat(2,1fr)}}
"""


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""))


def badge(t: str) -> str:
    return f'<span class="badge t-{t}"><i aria-hidden="true">{TIER_ICON[t]}</i>{t}</span>'


def tiles_html(s: dict) -> str:
    return '<div class="tiles">' + "".join(
        f'<div class="tile">{badge(t)}<div class="n">{s["tiers"][t]}</div>'
        f'<div class="l">{_e(TIER_LABEL[t])}</div></div>' for t in TIERS) + "</div>"


def row_html(a: CryptoAsset) -> str:
    t = a.risk.tier if a.risk else "OK"
    return (f"<tr><td>{badge(t)}</td><td class=num>{a.risk.score if a.risk else ''}</td>"
            f"<td>{_e(a.asset_type)}</td><td><b>{_e(a.name)}</b><div class=loc>{_e(where(a, 2))}</div></td>"
            f"<td>{_e(a.status)}</td><td>{_e(a.risk.reason if a.risk else '')}</td>"
            f"<td>{_e(a.migration.target if a.migration else '')}</td></tr>")


def to_html(result: ScanResult, crqc_year: int = DEFAULT_CRQC_YEAR, scope: list[str] | None = None,
            generated: str | None = None) -> str:
    s = summary(result, crqc_year)
    gen = generated or datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    rows = "".join(row_html(a) for a in ranked(result) if a.risk and a.risk.tier != "OK")
    waves = []
    for t in ("P0", "P1", "P2", "P3"):
        items = [a for a in result.assets if a.risk and a.risk.tier == t]
        if items:
            targets = Counter(a.migration.target for a in items if a.migration)
            lis = "".join(f"<li>{n} &times; {_e(k)}</li>" for k, n in targets.most_common())
            waves.append(f"<h3>{badge(t)} {_e(TIER_LABEL[t])} ({len(items)})</h3><ul class=waves>{lis}</ul>")
    ok = sorted({a.name for a in result.assets if a.risk and a.risk.tier == "OK"})
    caveats = sorted({a.migration.caveat for a in result.assets if a.migration and a.migration.caveat})
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cryptographic Inventory &amp; HNDL Migration Report</title><style>{CSS}</style></head>
<body><main>
<h1>Cryptographic Inventory &amp; HNDL Migration Report</h1>
<div class="sub">Generated {_e(gen)} by napqes-cbom &middot; Scope: {_e(', '.join(scope or []) or 'n/a')}
&middot; Assumed CRQC year <b>{crqc_year}</b> &middot; {s['scanned_files']} files, {s['scanned_targets']} targets</div>
{tiles_html(s)}
<h2>Key facts</h2><ul class="facts">
<li><b>{s['hndl']}</b> assets carry Harvest-Now-Decrypt-Later exposure.</li>
<li><b>{s['certs_beyond_crqc']}</b> classical certificates are valid beyond {crqc_year}.</li>
<li><b>{s['expired_certs']}</b> certificates are already expired.</li>
<li>By type: {_e(', '.join(f'{k} {v}' for k, v in sorted(s['types'].items())))}.</li></ul>
<h2>Migration waves</h2>{''.join(waves) or '<p>No at-risk assets found.</p>'}
<h2>Risk-ranked assets</h2>
<table><thead><tr><th>Tier</th><th>Score</th><th>Type</th><th>Asset / where</th><th>Status</th><th>Why</th>
<th>Replacement</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Quantum-adequate / informational ({len(ok)})</h2><p class="sub">{_e(', '.join(ok))}</p>
<h2>Method and caveats</h2><p class="method">{_e(METHOD_MD)}</p>
<ul class="method">{''.join(f'<li>{_e(c)}</li>' for c in caveats)}</ul>
</main></body></html>"""
