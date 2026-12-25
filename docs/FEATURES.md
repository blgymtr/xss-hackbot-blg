# Feature map — what was integrated from the reference XSS scanner screenshots

The ten screenshots show "XSS Scanner by Lostsec" (headless Chromium proof ·
context-aware reflection analysis · WAF bypass). No public source exists for it,
so every visible capability was re-implemented here on top of our own xsslab
payload/WAF study (`battery.py`, `server.py`, `report.md`, `waf_results*.json`).

| Screenshot capability | Where it lives | Notes |
|---|---|---|
| Find URLs: `Active` button | `discovery.Crawler.active` + `cli --active`, UI **Active discovery** | Bounded same-scope live crawl (links, forms, inline/external scripts read **in memory**). Unlike the reference tool it does **not** shell out to `katana`; our canon bans URL-harvesting tools. |
| Find URLs: `Passive` button | `discovery.passive_from_files`, `--file`, `--har`, UI **Passive (HAR/txt)** | Imports URLs from authorised browser observations (HAR export) or a saved URL list. Nothing is sent to the site. No `gau`. |
| `targets: 145 → 144 (1 no_params dropped)` | `injection.prepare_targets`, scanner log line | `--only-params` / "Only URLs with parameters". |
| Injection points checkboxes | `config.InjectionFlags` + `injection.build_injection_points` | Query parameters · Path segments + append · File extension · #Fragment (DOM) · Request headers · postMessage (DOM) · Cookie values · Discover params from page forms · Find hidden params (wordlist + site JS). |
| `wordlist: built-in (376 names)` | `wordlists.HIDDEN_PARAMS` (376 unique) + `CORE_HIDDEN_PARAMS` | `hidden_param_limit` per target keeps traffic bounded (default 25). |
| `extra params to inject` (`q, s, search, redirect, callback`) | `ScanConfig.extra_params`, `--extra-param`, UI field | Tried before the built-in wordlist on every URL. |
| Scopes and URL clean-up (`*.target.tld`, `!out-of-scope.target.tld`) | `scope.Scope` + `--scope/--exclude`, UI textarea | `*.x` matches subdomains **and** apex. Deny wins. |
| `Skip static files and look-alike URLs` | `urls.is_static_url` | Static extension list + look-alike host keywords + non-http schemes. |
| Payloads tab (58 payloads) | `payloads.BASE_PAYLOADS` (75) · `WAF_BYPASS_PAYLOADS` (31) · `ALT_EVENT_PAYLOADS` (20) | Total 98 de-duplicated; baseline 75 includes the 68 from `tools/xsslab/battery.py`. |
| WAF bypass mutations (`<ScRiPt>`, whitespace, alternate events, `window['al'+'ert']`, `oncontentvisibilityautostatechange`, `oninterest`, `onpagereveal`, `&#40;`, …) | `payloads.waf_variants`, `ALT_EVENTS`, `WAF_BYPASS_PAYLOADS` | From our xsslab `report.md` findings + the screenshots' log lines. |
| `10 threads \| 10.0 req/s per host` | `ScanConfig.threads`, `rps_per_host`, `ratelimit.PerHostLimiter` | Default rate is **5 req/s** (canon); raise/lower per program. |
| `browser: on (1)` | `ScanConfig.browser`, `browser_pages`, `browser.BrowserVerifier` | Headless Chromium via Playwright; dialog capture + DOM sink instrumentation (innerHTML/outerHTML/document.write/insertAdjacentHTML/eval/Function/setTimeout). |
| `WAF bypass, AI` engine flags | `waf_bypass`, `ai`, `ai_model` | AI sends only a redacted reflection snippet (host, URLs, cookies, auth headers stripped) to the configured Anthropic-compatible API and asks for up to N new payloads. Off unless `--ai` and `ANTHROPIC_API_KEY` + model id exist. |
| `AI: where nothing runs, parts of the page's code go to <model>; host name, cookies and headers are taken out` | `ai_assist.redact_snippet` | Implemented verbatim in spirit; only the reflection snippet is sent. |
| Reflection context tag (`reflection [script + script, inside " ' >]` → `query:dept @ URL`) | `reflection.classify_context` + `find_reflection` | Contexts: `html`, `script`, `attr-dq`, `attr-sq`, `attr`, `url`, `comment`, `dom`. |
| Findings table `Severity \| Type \| Parameter \| Payload \| HTTP \| Context \| URL` | `models.Finding`, `scanner._phase2` | Types: `Reflected` (medium), `Confirmed` (high), `Dom` (high). |
| `VULN CONFIRMED query:dept payload=…` | `scanner._phase3` | Dialog message is correlated with the per-attempt `alert(<uid>)` (6-digit number) chosen by `personalize()`. |
| `results auto-saved → …/results/scan_YYYYMMDD_HHMMSS.json` | `report.save_results`, `report.to_markdown` | JSON auto-saved after every scan (unless `--no-save`). |
| `finished in 107.6s \| 1092 requests \| 2 reflected \| 2 confirmed \| 0 skipped payloads \| 0 blocked \| 0 rate-limited \| 0 errors` | `report.summary_line` + `models.ScanStats` | Live counters: Targets, Injection points, Requests, Reflected, Confirmed, WAF, Elapsed + progress bar. |
| Live log & Alerts/Network tabs | `scanner.log` events → `webui` dashboard `/api/state` | Dashboard refreshes 1×/s; log keeps last 300 entries. |

## Explicitly NOT integrated

* `katana` / `gau` / `waybackurls` / `hakrawler` / `gospider` / `xurls` — banned by the workspace canon
  ("URL HARVESTING BANNED"). Active discovery is our own same-scope crawler; passive discovery only
  reads files the researcher already captured from an authorised browser session.
* No automatic submissions, no external transmission except the optional, explicitly-enabled AI call
  (which is redacted and can be disabled with `--no-ai` / by not setting the API key).

## Relationship to our xsslab

`tools/xsslab` was the first prototype:

* `battery.py` (68 payloads) → `payloads.BASE_PAYLOADS`
* `server.py` (multi-context lab) → `xss_hackbot/lab.py` (extended: `/waf`, `/dom`, `/pm`, `/header`, `/cookie`, `/json`, `/forms`, `/search`)
* `report.md` WAF matrix (case, whitespace, alternate events, entities, tag splits) → `payloads.waf_variants`, `WAF_BYPASS_PAYLOADS`, `ALT_EVENTS`
