"""Local dashboard (stdlib http.server, no external assets).

Mirrors the reference scanner layout: Targets / Payloads / Engine tabs,
live counters (targets, injection points, requests, reflected, confirmed,
WAF, elapsed), Findings table and Live log.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .config import InjectionFlags, ScanConfig
from .discovery import Crawler, passive_from_files
from .models import Finding
from .payloads import all_base_payloads, payload_counts
from .ratelimit import PerHostLimiter
from .scanner import Scanner
from .scope import Scope
from .urls import normalize_url


class BotState:
    def __init__(self, config: ScanConfig | None = None):
        self.config = config or ScanConfig()
        self.targets: list[str] = []
        self.logs: list[dict] = []
        self.findings: list[dict] = []
        self.stats: dict = {}
        self.running = False
        self.scanner: Scanner | None = None
        self.lock = threading.RLock()
        self.discovered: dict = {"urls": [], "form_params": {}, "js_params": []}
        self.started_at = ""
        self.discover_note = ""
        self.alerts: list[dict] = []

    def log(self, level: str, msg: str) -> None:
        with self.lock:
            self.logs.append({"ts": time.strftime("%H:%M:%S"), "level": level, "msg": msg})
            if len(self.logs) > 1200:
                self.logs = self.logs[-900:]

    def on_event(self, event: dict) -> None:
        if event.get("type") == "log":
            with self.lock:
                self.logs.append({"ts": event.get("ts"), "level": event.get("level"), "msg": event.get("msg")})
                if len(self.logs) > 1200:
                    self.logs = self.logs[-900:]
        elif event.get("type") == "finding":
            f = event["finding"]
            with self.lock:
                self.findings.append(f)
                if f.get("type") in ("Confirmed", "Dom"):
                    self.alerts.append({
                        "ts": time.strftime("%H:%M:%S"),
                        "parameter": f.get("parameter", ""),
                        "context": f.get("context", ""),
                        "payload": f.get("payload", ""),
                        "url": f.get("url", ""),
                    })
        elif event.get("type") == "stats":
            with self.lock:
                self.stats = event.get("stats") or {}

    def add_targets(self, urls: list[str]) -> int:
        added = 0
        with self.lock:
            for raw in urls or []:
                u = normalize_url(str(raw))
                if u and u not in self.targets:
                    self.targets.append(u)
                    added += 1
        return added

    def start_scan(self) -> bool:
        with self.lock:
            if self.running:
                return False
            self.running = True
            self.findings = []
            self.alerts = []
            self.stats = {}
            self.started_at = datetime.now(timezone.utc).strftime("%H:%M:%S")
            discovery = dict(self.discovered)
            targets = list(self.targets)
        thread = threading.Thread(target=self._run, args=(targets, discovery), daemon=True)
        thread.start()
        return True

    def _run(self, targets: list[str], discovery: dict) -> None:
        try:
            scanner = Scanner(self.config, log=self.log, on_event=self.on_event)
            self.scanner = scanner
            scanner.run(targets, discovered=discovery)
        except Exception as exc:  # noqa: BLE001 - surface to UI
            self.log("ERR", f"scan crashed: {str(exc)[:200]}")
        finally:
            self.running = False
            self.scanner = None

    def stop_scan(self) -> None:
        if self.scanner is not None:
            self.scanner.stop()
            self.log("WARN", "stop requested")

    def start_discovery(self, mode: str, files: list[str] | None = None) -> str:
        thread = threading.Thread(target=self._discover, args=(mode, files or []), daemon=True)
        thread.start()
        return "started"

    def _discover(self, mode: str, files: list[str]) -> None:
        with self.lock:
            targets = list(self.targets)
        try:
            scope = Scope(self.config.scopes, self.config.exclusions)
            limiter = PerHostLimiter(self.config.rps_per_host)
            if mode == "passive":
                urls = passive_from_files(files, scope, self.config.skip_static, log=self.log)
                added = self.add_targets(urls)
                self.discover_note = f"passive: {added} URL(s) imported from {len(files)} file(s)"
                self.log("DONE", self.discover_note)
                return
            crawler = Crawler(self.config, scope, limiter)
            got = crawler.active(targets, log=self.log)
            added = self.add_targets(got.urls)
            with self.lock:
                self.discovered["urls"] = list(dict.fromkeys(self.discovered["urls"] + got.urls))
                self.discovered["js_params"] = list(dict.fromkeys(self.discovered["js_params"] + got.js_params))
                for k, v in got.form_params.items():
                    cur = self.discovered["form_params"].get(k, [])
                    self.discovered["form_params"][k] = list(dict.fromkeys(cur + v))
            self.discover_note = f"active: {got.pages_crawled} page(s) crawled, {added} URL(s) added"
            self.log("DONE", self.discover_note)
        except Exception as exc:  # noqa: BLE001
            self.log("ERR", f"discovery error: {str(exc)[:160]}")

    def snapshot(self) -> dict:
        with self.lock:
            cfg = self.config.to_dict()
            return {
                "running": self.running,
                "startedAt": self.started_at,
                "config": cfg,
                "targetCount": len(self.targets),
                "targets": self.targets[-200:],
                "stats": self.stats,
                "findings": list(self.findings),
                "alerts": list(self.alerts[-50:]),
                "logs": self.logs[-300:],
                "discoverNote": self.discover_note,
                "payloadCounts": payload_counts(),
            }


# --------------------------------------------------------------------------
# HTML page
# --------------------------------------------------------------------------
HTML_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>xss-hackbot</title>
<style>
:root{--bg:#0a0f1e;--panel:#101a2f;--panel2:#0d1526;--line:#1d2b45;--txt:#dbe5f5;--dim:#7d8ba6;--pink:#ff57c7;--green:#8de6a3;--amber:#ffc861;--red:#ff6b6b;--blue:#6fb9ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}
header{display:flex;align-items:center;gap:10px;padding:10px 16px;border-bottom:1px solid var(--line);background:#080d1a}
header h1{font-size:15px;margin:0;letter-spacing:.4px}
header .sub{color:var(--dim);font-size:11px}
header .sp{flex:1}
button{background:#16233d;color:var(--txt);border:1px solid #2a3c5e;border-radius:6px;padding:5px 12px;font:inherit;cursor:pointer}
button:hover{background:#1e3052}button.primary{background:var(--pink);color:#14031e;border-color:var(--pink);font-weight:700}
button.small{padding:2px 8px;font-size:11px}
.counters{display:flex;flex-wrap:wrap;gap:8px;padding:10px 16px}
.counter{flex:1 1 110px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.counter .k{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.6px}
.counter .v{font-size:19px;font-weight:700;margin-top:2px}
.progress{height:4px;background:#16233d;margin:0 16px;border-radius:3px;overflow:hidden}
.progress>div{height:100%;background:linear-gradient(90deg,var(--pink),#9b6dff);width:0%}
.main{display:grid;grid-template-columns:360px 1fr;gap:12px;padding:12px 16px;align-items:start}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.panel .ph{padding:8px 12px;border-bottom:1px solid var(--line);font-weight:700;color:#e9f0ff;background:#0f1930}
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);padding:6px 8px 0}
.tabs button{border:0;border-bottom:2px solid transparent;border-radius:6px 6px 0 0;background:transparent;padding:6px 10px;color:var(--dim)}
.tabs button.on{color:var(--pink);border-bottom-color:var(--pink);background:#13203a}
.tab{display:none;padding:10px 12px}
.tab.on{display:block}
label.row{display:flex;align-items:center;gap:6px;margin:4px 0}
label.chk{display:flex;align-items:center;gap:5px;font-size:12px;width:48%}
.chks{display:flex;flex-wrap:wrap;gap:2px 4px;margin:6px 0 8px}
input[type=text],input[type=number],textarea,select{background:#0b1324;color:var(--txt);border:1px solid #293a5a;border-radius:6px;padding:5px 7px;font:inherit;width:100%}
textarea{min-height:64px;resize:vertical}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.lbl{font-size:11px;color:var(--dim);margin:6px 0 2px;display:block}
table{width:100%;border-collapse:collapse;font-size:12px}
th{text-align:left;color:var(--dim);font-weight:600;font-size:10px;text-transform:uppercase;letter-spacing:.5px;padding:6px 8px;border-bottom:1px solid var(--line)}
td{padding:5px 8px;border-bottom:1px solid #16233d;vertical-align:top;word-break:break-all}
.sev-high,.sev-critical{color:var(--red);font-weight:700}.sev-medium,.sev-low{color:var(--amber)}.sev-info{color:var(--dim)}
.type-Confirmed{color:var(--green);font-weight:700}.type-DOM,.type-Dom{color:var(--blue);font-weight:700}.type-Reflected{color:var(--amber)}
.tblwrap{max-height:330px;overflow:auto}
.log{padding:8px 12px;max-height:300px;overflow:auto;font-size:12px;background:#080d1a}
.log div{white-space:pre-wrap;word-break:break-word;padding:1px 0}
.log .ts{color:#5a6a85;margin-right:6px}
.lvl-INFO{color:#c2d1ea}.lvl-DONE{color:var(--green)}.lvl-VULN{color:var(--pink);font-weight:700}.lvl-WARN{color:var(--amber)}.lvl-ERR{color:var(--red)}
.note{color:var(--dim);font-size:11px;margin-top:6px}
pre{background:#0b1324;border:1px solid #1f2f4e;border-radius:6px;padding:8px;max-height:260px;overflow:auto;margin:6px 0;font-size:11px}
.badge{display:inline-block;background:#16233d;border:1px solid #2a3c5e;border-radius:10px;padding:1px 8px;font-size:10px;color:var(--dim)}
.rightcol{display:flex;flex-direction:column;gap:12px}
.warn{color:var(--amber)}
</style></head>
<body>
<header>
  <h1>xss-hackbot</h1>
  <span class="sub">context-aware reflection analysis · headless-browser proof · WAF bypass · authorised targets only</span>
  <span class="sp"></span>
  <span id="statusBadge" class="badge">idle</span>
  <button class="small primary" onclick="startScan()">▶ Start scan</button>
  <button class="small" onclick="stopScan()">■ Stop</button>
</header>
<div class="counters" id="counters"></div>
<div class="progress"><div id="progressBar"></div></div>
<div class="main">
  <div class="panel">
    <div class="tabs">
      <button class="on" data-tab="targets" onclick="showTab('targets',this)">Targets</button>
      <button data-tab="payloads" onclick="showTab('payloads',this)">Payloads</button>
      <button data-tab="engine" onclick="showTab('engine',this)">Engine</button>
      <button data-tab="network" onclick="showTab('network',this)">Network</button>
      <button data-tab="alerts" onclick="showTab('alerts',this)">Alerts</button>
    </div>
    <div class="tab on" id="tab-targets">
      <div class="ph" style="margin:-10px -12px 8px;background:#0f1930">Find URLs</div>
      <textarea id="urlInput" placeholder="https://target.example/?q=1  (one URL per line)"></textarea>
      <div class="grid2" style="margin-top:6px">
        <button onclick="addTargets()">Add targets</button>
        <button onclick="clearTargets()">Clear</button>
        <button onclick="discover('active')">Active discovery</button>
        <button onclick="discover('passive')">Passive (HAR/txt)</button>
      </div>
      <label class="lbl">Passive files (HAR or URL text files, comma separated)</label>
      <input type="text" id="passiveFiles" placeholder="C:\path\browsing.har, C:\path\urls.txt"/>
      <div class="note" id="targetNote">0 targets</div>
      <div class="lbl">Injection points</div>
      <div class="chks" id="injChecks"></div>
      <label class="lbl">Extra params to inject (comma separated, e.g. q, search, redirect, callback)</label>
      <input type="text" id="extraParams"/>
      <label class="lbl">Wordlist: built-in (376 names)</label>
      <label class="lbl">Scopes and URL clean-up (one glob per line; prefix ! for out-of-scope)</label>
      <textarea id="scopes" placeholder="*.target.tld&#10;!out-of-scope.target.tld"></textarea>
      <label class="row"><input type="checkbox" id="skipStatic"/> Skip static files and look-alike URLs</label>
      <label class="row"><input type="checkbox" id="onlyWithParams"/> Only URLs with parameters</label>
      <div class="note"><button class="small" onclick="saveConfig()">Save settings</button></div>
    </div>
    <div class="tab" id="tab-payloads">
      <div class="ph" style="margin:-10px -12px 8px;background:#0f1930">Payloads</div>
      <div class="note" id="payloadCounts"></div>
      <pre id="payloadList"></pre>
      <div class="note">Context-aware sets + WAF-bypass mutations + alternate event handlers are selected automatically per reflection context.</div>
    </div>
    <div class="tab" id="tab-engine">
      <div class="ph" style="margin:-10px -12px 8px;background:#0f1930">Engine</div>
      <div class="grid2">
        <div><span class="lbl">Threads</span><input type="number" id="threads" min="1" max="64"/></div>
        <div><span class="lbl">Req/s per host</span><input type="number" id="rps" step="0.5" min="0.5" max="50"/></div>
        <div><span class="lbl">Browser proof pages</span><input type="number" id="browserPages" min="1" max="4"/></div>
        <div><span class="lbl">Hidden params / target</span><input type="number" id="hiddenLimit" min="1" max="376"/></div>
      </div>
      <label class="row"><input type="checkbox" id="browserOn"/> Headless Chromium proof (dialogs)</label>
      <label class="row"><input type="checkbox" id="domRedirectOn"/> DOM redirect probe (URL-parser quirk payloads)</label>
      <label class="row"><input type="checkbox" id="wafOn"/> WAF bypass mutations + alternate events</label>
      <label class="row"><input type="checkbox" id="aiOn"/> AI assist (model proposals when nothing runs)</label>
      <span class="lbl">AI model id (or XSS_HACKBOT_AI_MODEL env; key in ANTHROPIC_API_KEY)</span>
      <input type="text" id="aiModel" placeholder="provider-model-id"/>
      <div class="grid2">
        <div><span class="lbl">Auth header name (traffic tagging)</span><input type="text" id="authName" placeholder="X-Bug-Bounty"/></div>
        <div><span class="lbl">Auth header value</span><input type="text" id="authValue" placeholder="researcher-tag"/></div>
      </div>
      <div class="grid2" style="margin-top:8px">
        <div><span class="lbl">Results dir</span><input type="text" id="resultsDir"/></div>
        <div><span class="lbl">Proof dir (optional screenshots)</span><input type="text" id="proofDir"/></div>
        <div><span class="lbl">Proxy (Burp) e.g. http://127.0.0.1:8080</span><input type="text" id="proxy"/></div>
        <div><span class="lbl">Reports dir (auto drafts)</span><input type="text" id="reportsDir"/></div>
        <div><span class="lbl">Telegram bot token (or env)</span><input type="text" id="tgToken"/></div>
        <div><span class="lbl">Telegram chat id (or env)</span><input type="text" id="tgChat"/></div>
      </div>
      <label class="row"><input type="checkbox" id="telegramOn"/> Telegram alert on confirmed finding</label>
      <label class="row"><input type="checkbox" id="reportsOn"/> Write a report draft per confirmed finding</label>
      <div class="note"><button class="small" onclick="saveConfig()">Save settings</button></div>
    </div>
    <div class="tab" id="tab-network">
      <div class="ph" style="margin:-10px -12px 8px;background:#0f1930">Network / stats</div>
      <pre id="netDump">{}</pre>
      <div class="note">All requests are rate-limited per host and in scope. Redirects are only followed inside scope.</div>
    </div>
    <div class="tab" id="tab-alerts">
      <div class="ph" style="margin:-10px -12px 8px;background:#0f1930">Alerts — confirmed findings</div>
      <pre id="alertsDump">[]</pre>
      <div class="note">Telegram alert status is reported in the live log when enabled (--telegram / env TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID).</div>
    </div>
  </div>
  <div class="rightcol">
    <div class="panel">
      <div class="ph">Findings <span id="findingCount" class="badge">0</span></div>
      <div class="tblwrap"><table>
        <thead><tr><th>Severity</th><th>Type</th><th>Parameter</th><th>Payload</th><th>HTTP</th><th>Context</th><th>URL</th></tr></thead>
        <tbody id="findingsBody"></tbody>
      </table></div>
    </div>
    <div class="panel">
      <div class="ph">Live log</div>
      <div class="log" id="logDump"></div>
    </div>
  </div>
</div>
<script>
var INJ = [
 ["query","Query parameters"],["path","Path segments + append"],["extension","File extension"],
 ["fragment","#Fragment (DOM)"],["headers","Request headers"],["postmessage","postMessage (DOM)"],
 ["cookies","Cookie values"],["forms","Discover params from page forms"],
 ["hidden_params","Find hidden params (wordlist + site JS)"]
];
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c];});}
function showTab(name,btn){document.querySelectorAll(".tab").forEach(function(t){t.classList.remove("on")});document.getElementById("tab-"+name).classList.add("on");document.querySelectorAll(".tabs button").forEach(function(b){b.classList.remove("on")});btn.classList.add("on");}
function buildInjections(){
  var box=document.getElementById("injChecks");box.innerHTML="";
  INJ.forEach(function(p){
    var l=document.createElement("label");l.className="chk";
    l.innerHTML='<input type="checkbox" data-inj="'+p[0]+'" checked/>'+p[1];
    box.appendChild(l);
  });
}
buildInjections();
function collectConfig(){
  var inj={};
  document.querySelectorAll("[data-inj]").forEach(function(c){inj[c.getAttribute("data-inj")]=c.checked;});
  return {
    threads:parseInt(document.getElementById("threads").value||10,10),
    rps_per_host:parseFloat(document.getElementById("rps").value||5),
    browser:document.getElementById("browserOn").checked,
    dom_redirect_probe:document.getElementById("domRedirectOn").checked,
    browser_pages:parseInt(document.getElementById("browserPages").value||1,10),
    waf_bypass:document.getElementById("wafOn").checked,
    ai:document.getElementById("aiOn").checked,
    ai_model:document.getElementById("aiModel").value,
    hidden_param_limit:parseInt(document.getElementById("hiddenLimit").value||25,10),
    injection:inj,
    extra_params:document.getElementById("extraParams").value.split(",").map(function(s){return s.trim()}).filter(Boolean),
    scopes:document.getElementById("scopes").value.split(/\n+/).map(function(s){return s.trim()}).filter(Boolean),
    skip_static:document.getElementById("skipStatic").checked,
    only_with_params:document.getElementById("onlyWithParams").checked,
    auth_header_name:document.getElementById("authName").value,
    auth_header_value:document.getElementById("authValue").value,
    results_dir:document.getElementById("resultsDir").value||"results",
    proof_dir:document.getElementById("proofDir").value||"",
    proxy:document.getElementById("proxy").value||"",
    reports_dir:document.getElementById("reportsDir").value||"reports",
    telegram_bot_token:document.getElementById("tgToken").value||"",
    telegram_chat_id:document.getElementById("tgChat").value||"",
    telegram_on_confirmed:document.getElementById("telegramOn").checked,
    auto_reports:document.getElementById("reportsOn").checked
  };
}
function applyConfig(c){
  document.getElementById("threads").value=c.threads;
  document.getElementById("rps").value=c.rps_per_host;
  document.getElementById("browserOn").checked=!!c.browser;
  document.getElementById("domRedirectOn").checked=c.dom_redirect_probe!==false;
  document.getElementById("browserPages").value=c.browser_pages;
  document.getElementById("wafOn").checked=!!c.waf_bypass;
  document.getElementById("aiOn").checked=!!c.ai;
  document.getElementById("aiModel").value=c.ai_model||"";
  document.getElementById("hiddenLimit").value=c.hidden_param_limit;
  document.getElementById("extraParams").value=(c.extra_params||[]).join(", ");
  document.getElementById("scopes").value=(c.scopes||[]).concat((c.exclusions||[]).map(function(x){return "!"+x;})).join("\n");
  document.getElementById("skipStatic").checked=!!c.skip_static;
  document.getElementById("onlyWithParams").checked=!!c.only_with_params;
  document.getElementById("authName").value=c.auth_header_name||"";
  document.getElementById("authValue").value=c.auth_header_value||"";
  document.getElementById("resultsDir").value=c.results_dir||"results";
  document.getElementById("proofDir").value=c.proof_dir||"";
  document.getElementById("proxy").value=c.proxy||"";
  document.getElementById("reportsDir").value=c.reports_dir||"reports";
  document.getElementById("tgToken").value=c.telegram_bot_token||"";
  document.getElementById("tgChat").value=c.telegram_chat_id||"";
  document.getElementById("telegramOn").checked=!!c.telegram_on_confirmed;
  document.getElementById("reportsOn").checked=!!c.auto_reports;
  if(c.injection){document.querySelectorAll("[data-inj]").forEach(function(ch){if(ch.getAttribute("data-inj") in c.injection) ch.checked=!!c.injection[ch.getAttribute("data-inj")];});}
}
function saveConfig(){fetch("/api/config",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(collectConfig())}).then(function(){load();});}
function addTargets(){
  var lines=document.getElementById("urlInput").value.split(/\n+/).map(function(s){return s.trim()}).filter(Boolean);
  fetch("/api/targets",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({urls:lines})}).then(function(){document.getElementById("urlInput").value="";load();});
}
function clearTargets(){fetch("/api/targets/clear",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}).then(load);}
function discover(mode){
  var files=document.getElementById("passiveFiles").value.split(",").map(function(s){return s.trim()}).filter(Boolean);
  fetch("/api/discover",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({mode:mode,files:files})}).then(load);
}
function startScan(){fetch("/api/scan/start",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}).then(load);}
function stopScan(){fetch("/api/scan/stop",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"}).then(load);}
var lastLog=0;
function fmt(n){return (n==null?0:n).toString();}
function render(s){
  var st=s.stats||{};
  var cards=[["Targets",s.targetCount],["Injection points",st.injection_points||0],["Requests",st.requests||0],["Reflected",st.reflected||0],["Confirmed",st.confirmed||0],["WAF",st.waf_blocked||0],["Elapsed",(st.elapsed||0)+"s"]];
  document.getElementById("counters").innerHTML=cards.map(function(c){return '<div class="counter"><div class="k">'+c[0]+'</div><div class="v">'+fmt(c[1])+'</div></div>';}).join("");
  document.getElementById("statusBadge").textContent=s.running?"running":(st.elapsed?"done":"idle");
  document.getElementById("progressBar").style.width=(st.injection_points?Math.min(100,Math.round(100*(st.points_done||0)/st.injection_points)):0)+"%";
  document.getElementById("targetNote").textContent=s.targetCount+" target(s)  "+(s.discoverNote||"");
  document.getElementById("payloadCounts").textContent="baseline: "+s.payloadCounts.base+" · waf bypass: "+s.payloadCounts.waf_bypass+" · alt events: "+s.payloadCounts.alt_events+" · all: "+s.payloadCounts.all;
  document.getElementById("findingCount").textContent=(s.findings||[]).length;
  var fb=document.getElementById("findingsBody");
  fb.innerHTML=(s.findings||[]).slice().reverse().map(function(f){
    return '<tr><td class="sev-'+esc(f.severity)+'">'+esc(f.severity)+'</td><td class="type-'+esc(f.type)+'">'+esc(f.type)+'</td><td>'+esc(f.parameter)+'</td><td>'+esc(f.payload)+'</td><td>'+esc(f.http)+'</td><td>'+esc(f.context)+'</td><td>'+esc(f.url)+'</td></tr>';
  }).join("");
  var lg=document.getElementById("logDump");var logs=s.logs||[];
  lg.innerHTML=logs.map(function(l){return '<div class="lvl-'+esc(l.level)+'"><span class="ts">'+esc(l.ts)+'</span>'+esc(l.level)+'  '+esc(l.msg)+'</div>';}).join("");
  lg.scrollTop=lg.scrollHeight;
  document.getElementById("netDump").textContent=JSON.stringify(st,null,1);
  document.getElementById("alertsDump").textContent=JSON.stringify(s.alerts||[],null,1);
  if(!window.__cfgLoaded&&s.config){applyConfig(s.config);window.__cfgLoaded=true;}
}
function load(){fetch("/api/state").then(function(r){return r.json()}).then(render).catch(function(){});}
fetch("/api/payloads").then(function(r){return r.json()}).then(function(p){document.getElementById("payloadList").textContent=(p.all||[]).join("\n");});
setInterval(load,1000);load();
</script>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "xss-hackbot/0.1"

    def log_message(self, *args):
        pass

    @property
    def state(self) -> BotState:
        return self.server.state  # type: ignore[attr-defined]

    def _json(self, status: int, payload) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _html(self, status: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > 2_000_000:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8", "replace")) or {}
        except Exception:
            return {}

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._html(200, HTML_PAGE)
        if path == "/api/state":
            return self._json(200, self.state.snapshot())
        if path == "/api/payloads":
            return self._json(200, {"all": all_base_payloads()})
        if path == "/api/status":
            st = self.state.snapshot()
            return self._json(200, {"running": st["running"], "stats": st["stats"]})
        return self._json(404, {"error": "not found"})

    def _is_same_origin(self) -> bool:
        """Reject cross-origin browser POSTs (CSRF against the local dashboard)."""
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        host = (self.headers.get("Host") or "").strip()
        return origin in (f"http://{host}", f"https://{host}")

    def _is_json_request(self) -> bool:
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        return ctype == "application/json"

    def do_POST(self):  # noqa: N802
        if not self._is_same_origin() or not self._is_json_request():
            return self._json(403, {"error": "forbidden"})
        path = urlparse(self.path).path
        body = self._read_json()
        if path == "/api/targets":
            urls = body.get("urls") or [line for line in str(body.get("text", "")).splitlines()]
            added = self.state.add_targets(urls)
            return self._json(200, {"added": added, "targetCount": len(self.state.targets)})
        if path == "/api/targets/clear":
            with self.state.lock:
                self.state.targets.clear()
            return self._json(200, {"ok": True})
        if path == "/api/config":
            with self.state.lock:
                self.state.config = ScanConfig.from_dict(body)
            with self.state.lock:
                flags = self.state.config.injection
                self.state.config.injection = flags
            return self._json(200, {"ok": True, "config": self.state.config.to_dict()})
        if path == "/api/discover":
            mode = str(body.get("mode") or "active")
            files = body.get("files") or []
            note = self.state.start_discovery(mode, files)
            return self._json(200, {"ok": True, "mode": mode, "note": note})
        if path == "/api/scan/start":
            started = self.state.start_scan()
            code = 200 if started else 409
            return self._json(code, {"ok": started, "running": self.state.running})
        if path == "/api/scan/stop":
            self.state.stop_scan()
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "not found"})


class BotHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, state: BotState):
        super().__init__(addr, _Handler)
        self.state = state


def create_ui_server(host: str = "127.0.0.1", port: int = 8777, state: BotState | None = None):
    state = state or BotState()
    srv = BotHTTPServer((host, port), state)
    return srv, state


def serve_ui(host: str = "127.0.0.1", port: int = 8777, config: ScanConfig | None = None) -> None:
    srv, _state = create_ui_server(host, port, BotState(config))
    print(f"xss-hackbot dashboard on http://{host}:{port}")
    srv.serve_forever()
