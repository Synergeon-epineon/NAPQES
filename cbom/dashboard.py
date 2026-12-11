"""Local web dashboard over a saved CBOM (FastAPI).

    python -m cbom serve --in cbom.cdx.json      # http://127.0.0.1:8020

GET /             dashboard: tier tiles, primitive x tier heatmap, filterable table
GET /api/assets   flat asset list used by the page
GET /api/cbom     the CycloneDX document
GET /report.html  the static HTML report
"""

from __future__ import annotations

import json

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from . import cyclonedx, report
from .model import ScanResult
from .risk import DEFAULT_CRQC_YEAR, ranked


def _flat(result: ScanResult) -> list[dict]:
    out = []
    for a in ranked(result):
        out.append({
            "ref": a.bom_ref, "type": a.asset_type, "name": a.name, "status": a.status,
            "primitive": a.primitive or "unknown", "scanner": a.scanner, "confidence": a.confidence,
            "tier": a.risk.tier if a.risk else "OK", "score": a.risk.score if a.risk else 0,
            "hndl": bool(a.risk and a.risk.hndl), "reason": a.risk.reason if a.risk else "",
            "target": a.migration.target if a.migration else "",
            "caveat": a.migration.caveat if a.migration else "",
            "where": [str(loc) for loc in a.locations[:20]], "n_locations": len(a.locations),
            "exposure": a.metadata.get("exposure"), "data_class": a.metadata.get("data_class"),
        })
    return out


def create_app(result: ScanResult, info: dict | None = None) -> FastAPI:
    info = info or {}
    crqc = info.get("crqc_year") or DEFAULT_CRQC_YEAR
    app = FastAPI(title="NAPQES CBOM dashboard", docs_url=None, redoc_url=None)
    assets = _flat(result)
    doc = cyclonedx.to_cyclonedx(result, crqc_year=crqc, scope=info.get("scope"))
    summary = report.summary(result, crqc)

    @app.get("/api/assets")
    def api_assets():
        return JSONResponse({"summary": summary, "assets": assets, "info": info})

    @app.get("/api/cbom")
    def api_cbom():
        return JSONResponse(doc)

    @app.get("/report.html", response_class=HTMLResponse)
    def report_html():
        return report.to_html(result, crqc, info.get("scope"), info.get("timestamp"))

    @app.get("/", response_class=HTMLResponse)
    def index():
        return PAGE.replace("/*CSS*/", report.CSS + EXTRA_CSS).replace(
            "/*TIERLABELS*/", json.dumps(report.TIER_LABEL)).replace(
            "/*TIERICONS*/", json.dumps(report.TIER_ICON)).replace(
            "__SUB__", report._e(f"{summary['total']} assets · {summary['scanned_files']} files · "
                                 f"{summary['scanned_targets']} targets · CRQC assumed {crqc}"
                                 + (f" · scanned {info['timestamp']}" if info.get("timestamp") else "")))

    return app


def serve(result: ScanResult, info: dict, host: str = "127.0.0.1", port: int = 8020) -> None:
    import uvicorn
    print(f"NAPQES CBOM dashboard on http://{host}:{port}")
    uvicorn.run(create_app(result, info), host=host, port=port, log_level="warning")


EXTRA_CSS = """
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:18px 0 6px}
.filters select,.filters input[type=search]{font:inherit;color:var(--text);background:var(--surface);
border:1px solid var(--border);border-radius:6px;padding:5px 8px}.filters input[type=search]{min-width:220px}
.filters label{display:inline-flex;align-items:center;gap:4px;color:var(--text-2)}
.filters button{font:inherit;background:none;border:1px solid var(--border);color:var(--text-2);
border-radius:6px;padding:5px 10px;cursor:pointer}
.grid2{display:grid;grid-template-columns:minmax(0,1fr);gap:16px}
.heat{display:grid;gap:2px;align-items:stretch;font-size:12px}
.heat .h{color:var(--text-2);font-weight:600;padding:4px 6px;display:flex;align-items:center;gap:4px}
.heat .rl{color:var(--text);padding:6px;white-space:nowrap}
.heat .c{border-radius:4px;min-height:34px;display:flex;align-items:center;justify-content:center;
font-variant-numeric:tabular-nums;cursor:pointer;border:2px solid transparent}
.heat .c:hover,.heat .c.sel{border-color:var(--text)}
.heat .c.zero{color:var(--text-2);cursor:default}
.legend{display:flex;align-items:center;gap:6px;color:var(--text-2);font-size:12px;margin-top:8px}
.legend span.sw{width:22px;height:12px;border-radius:3px;display:inline-block}
#tip{position:fixed;pointer-events:none;background:var(--surface);color:var(--text);border:1px solid var(--border);
border-radius:6px;padding:6px 9px;font-size:12px;box-shadow:0 2px 8px rgba(0,0,0,.15);display:none;z-index:9}
.count{color:var(--text-2);font-size:12px;margin:6px 0}
.hndl{font-size:11px;border:1px solid var(--border);border-radius:4px;padding:0 4px;color:var(--text-2);margin-left:4px}
nav a{color:var(--text-2);margin-right:14px;font-size:13px}
"""

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NAPQES CBOM dashboard</title><style>/*CSS*/</style></head><body><main>
<h1>Cryptographic inventory &amp; HNDL risk</h1>
<div class="sub">__SUB__</div>
<nav style="margin-top:8px"><a href="/report.html">Static report</a><a href="/api/cbom">CycloneDX CBOM (JSON)</a></nav>
<div class="filters" role="group" aria-label="Filters">
  <select id="f-tier" aria-label="Tier"><option value="">All tiers</option></select>
  <select id="f-type" aria-label="Asset type"><option value="">All types</option></select>
  <select id="f-status" aria-label="Quantum status"><option value="">All statuses</option></select>
  <select id="f-scanner" aria-label="Scanner"><option value="">All scanners</option></select>
  <select id="f-prim" aria-label="Primitive"><option value="">All primitives</option></select>
  <label><input type="checkbox" id="f-hndl"> HNDL only</label>
  <input id="f-q" type="search" placeholder="Search name, location, reason…" aria-label="Search">
  <button id="f-reset" type="button">Reset</button>
</div>
<div id="tiles"></div>
<h2>Assets by primitive and tier</h2>
<div id="heat" class="heat" role="table" aria-label="Asset count by primitive and tier"></div>
<div class="legend" aria-hidden="true">Fewer <span id="legend-sw"></span> More &nbsp;·&nbsp; click a cell to filter</div>
<h2>Risk-ranked assets</h2>
<div class="count" id="count"></div>
<table><thead><tr><th>Tier</th><th>Score</th><th>Type</th><th>Asset / where</th><th>Status</th><th>Why</th>
<th>Replacement</th></tr></thead><tbody id="rows"></tbody></table>
<div id="tip" role="tooltip"></div>
</main>
<script>
const TL=/*TIERLABELS*/, TI=/*TIERICONS*/, TIERS=["P0","P1","P2","P3","OK"];
const SEQ=["--seq-1","--seq-2","--seq-3","--seq-4","--seq-5","--seq-6"];
let A=[], F={tier:"",type:"",status:"",scanner:"",prim:"",hndl:false,q:""};
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const badge=t=>`<span class="badge t-${t}"><i aria-hidden="true">${TI[t]}</i>${t}</span>`;
function opts(id,vals){const s=$(id);[...new Set(vals)].sort().forEach(v=>{const o=document.createElement("option");o.value=o.textContent=v;s.appendChild(o)})}
function match(a,skip){
  if(F.tier&&skip!=="tier"&&a.tier!==F.tier)return false;
  if(F.type&&a.type!==F.type)return false;
  if(F.status&&a.status!==F.status)return false;
  if(F.scanner&&!a.scanner.split(",").includes(F.scanner))return false;
  if(F.prim&&skip!=="prim"&&a.primitive!==F.prim)return false;
  if(F.hndl&&!a.hndl)return false;
  if(F.q){const q=F.q.toLowerCase();if(!(a.name+" "+a.where.join(" ")+" "+a.reason+" "+a.target).toLowerCase().includes(q))return false}
  return true}
function tiles(list){
  const c={};TIERS.forEach(t=>c[t]=0);list.forEach(a=>c[a.tier]++);
  $("tiles").innerHTML='<div class="tiles">'+TIERS.map(t=>`<div class="tile">${badge(t)}<div class="n">${c[t]}</div><div class="l">${esc(TL[t])}</div></div>`).join("")+"</div>"}
function heat(){
  const list=A.filter(a=>{const t=F.tier,p=F.prim;F.tier="";F.prim="";const ok=match(a);F.tier=t;F.prim=p;return ok});
  const prims=[...new Set(list.map(a=>a.primitive))];
  const cnt={};list.forEach(a=>{const k=a.primitive+"|"+a.tier;cnt[k]=(cnt[k]||0)+1});
  prims.sort((x,y)=>TIERS.reduce((s,t,i)=>s+(cnt[y+"|"+t]||0)*(10**(4-i)),0)-TIERS.reduce((s,t,i)=>s+(cnt[x+"|"+t]||0)*(10**(4-i)),0));
  const max=Math.max(1,...Object.values(cnt));
  const h=$("heat");h.style.gridTemplateColumns=`minmax(110px,max-content) repeat(${TIERS.length},minmax(60px,1fr))`;
  let html='<div class="h" role="columnheader">Primitive</div>'+TIERS.map(t=>`<div class="h" role="columnheader">${badge(t)}</div>`).join("");
  prims.forEach(p=>{html+=`<div class="rl" role="rowheader">${esc(p)}</div>`;
    TIERS.forEach(t=>{const n=cnt[p+"|"+t]||0;
      if(!n){html+=`<div class="c zero" role="cell" style="background:var(--seq-0)">·</div>`;return}
      const i=Math.min(SEQ.length-1,Math.floor(Math.log(n)/Math.log(max+1)*SEQ.length));
      const sel=F.tier===t&&F.prim===p?" sel":"";
      html+=`<div class="c${sel}" role="cell" tabindex="0" data-p="${esc(p)}" data-t="${t}" data-n="${n}" style="background:var(${SEQ[i]});color:var(${SEQ[i]}-ink)">${n}</div>`})});
  h.innerHTML=prims.length?html:'<p class="sub">No assets match the filters.</p>';
}
function rows(list){
  const shown=list.slice(0,500);
  $("count").textContent=`Showing ${shown.length} of ${list.length} assets`+(list.length>500?" (refine filters to see more)":"");
  $("rows").innerHTML=shown.map(a=>`<tr><td>${badge(a.tier)}</td><td class="num">${a.score}</td><td>${esc(a.type)}</td>
<td><b>${esc(a.name)}</b>${a.hndl?'<span class="hndl">HNDL</span>':""}<div class="loc">${esc(a.where.slice(0,2).join(", "))}${a.n_locations>2?` (+${a.n_locations-2} more)`:""}</div></td>
<td>${esc(a.status)}</td><td>${esc(a.reason)}</td><td>${esc(a.target)}${a.caveat?`<div class="loc">${esc(a.caveat)}</div>`:""}</td></tr>`).join("")}
function render(){const list=A.filter(a=>match(a));tiles(list);heat();rows(list)}
function bind(){
  [["f-tier","tier"],["f-type","type"],["f-status","status"],["f-scanner","scanner"],["f-prim","prim"]].forEach(([id,k])=>$(id).addEventListener("change",e=>{F[k]=e.target.value;render()}));
  $("f-hndl").addEventListener("change",e=>{F.hndl=e.target.checked;render()});
  $("f-q").addEventListener("input",e=>{F.q=e.target.value;render()});
  $("f-reset").addEventListener("click",()=>{F={tier:"",type:"",status:"",scanner:"",prim:"",hndl:false,q:""};
    ["f-tier","f-type","f-status","f-scanner","f-prim","f-q"].forEach(id=>$(id).value="");$("f-hndl").checked=false;render()});
  const h=$("heat"),tip=$("tip");
  const pick=c=>{if(F.tier===c.dataset.t&&F.prim===c.dataset.p){F.tier="";F.prim=""}else{F.tier=c.dataset.t;F.prim=c.dataset.p}
    $("f-tier").value=F.tier;$("f-prim").value=F.prim;render()};
  h.addEventListener("click",e=>{const c=e.target.closest(".c[data-n]");if(c)pick(c)});
  h.addEventListener("keydown",e=>{const c=e.target.closest(".c[data-n]");if(c&&(e.key==="Enter"||e.key===" ")){e.preventDefault();pick(c)}});
  h.addEventListener("mousemove",e=>{const c=e.target.closest(".c[data-n]");if(!c){tip.style.display="none";return}
    tip.innerHTML=`<b>${esc(c.dataset.p)}</b> · ${badge(c.dataset.t)}<br>${c.dataset.n} asset${c.dataset.n==="1"?"":"s"} — ${esc(TL[c.dataset.t])}`;
    tip.style.display="block";tip.style.left=Math.min(e.clientX+14,innerWidth-260)+"px";tip.style.top=(e.clientY+14)+"px"});
  h.addEventListener("mouseleave",()=>tip.style.display="none");
  $("legend-sw").innerHTML=SEQ.map(v=>`<span class="sw" style="background:var(${v})"></span>`).join(" ")}
fetch("/api/assets").then(r=>r.json()).then(d=>{A=d.assets;
  opts("f-tier",TIERS);opts("f-type",A.map(a=>a.type));opts("f-status",A.map(a=>a.status));
  opts("f-scanner",A.flatMap(a=>a.scanner.split(",")));opts("f-prim",A.map(a=>a.primitive));
  $("f-tier").innerHTML='<option value="">All tiers</option>'+TIERS.map(t=>`<option value="${t}">${t}</option>`).join("");
  bind();render()});
</script></body></html>"""
