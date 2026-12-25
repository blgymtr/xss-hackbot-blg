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

* `battery.py` (68 payloads) -> `payloads.BASE_PAYLOADS`
* `server.py` (multi-context lab) -> `xss_hackbot/lab.py` (extended: `/waf`, `/dom`, `/pm`, `/header`, `/cookie`, `/json`, `/forms`, `/search`)
* `report.md` WAF matrix (case, whitespace, alternate events, entities, tag splits) -> `payloads.waf_variants`, `WAF_BYPASS_PAYLOADS`, `ALT_EVENTS`

## Video-only capabilities (no source available)

Video: https://www.youtube.com/watch?v=z5I_oLwOM50
("I Built the Best XSS Hackbot for Bug Bounty", Lostsec / Coffinxp, 7:02, 3955 views).
There is **no public repository** for this tool (the author's GitHub only lists
`loxs`, `payloads`, `scripts`, … — not this hackbot). The channel's auto-caption
track returned empty and the transcript endpoint answered 400, so the feature
list below comes from the video's screenshots plus the author's public tweet
(https://x.com/lostsec_/status/2136096870309273954): "built-in WAF bypass,
multi-target scanning, Telegram alerts, Burp Suite support, automatic bug
bounty reports, AI-powered".

| Video-only capability | Implementation here |
|---|---|
| Telegram alerts | `notify.TelegramNotifier` + `notify.format_finding_alert`; hooks in `scanner._notify` for `Confirmed`/`Dom` findings; config `telegram_bot_token`, `telegram_chat_id`, `telegram_on_confirmed`; env `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`; CLI `--telegram [--telegram-token --telegram-chat]`; dashboard **Alerts** tab |
| Burp Suite support | `--proxy http://127.0.0.1:8080` routes both HTTP requests (`requests.Session.proxies`) and headless Chromium (`BrowserVerifier` launch proxy) through Burp; `--burp-xml FILE` imports URLs from a Burp XML export (`discovery.load_burp_xml_urls`), also accepted by Passive discovery (`.xml`) |
| Automatic bug bounty reports | `report.build_finding_report` + `report.write_finding_drafts`; one markdown draft per `Confirmed`/`Dom` finding under `reports/` (summary, affected, PoC payload, steps, impact, remediation); CLI `--reports [--reports-dir]`; also saves `report_drafts` paths in the JSON report |
| Multi-target scanning | accept any number of targets (CLI positional, URL file, HAR, Burp XML); all injection points share the thread pool and per-host limiter |
| AI-powered | `ai_assist.ask_for_payloads` (opt-in, redacted snippet, model id from `--ai-model` / `XSS_HACKBOT_AI_MODEL`, key `ANTHROPIC_API_KEY`) |
| Built-in WAF bypass | `payloads.waf_variants` + `WAF_BYPASS_PAYLOADS` + `ALT_EVENT_PAYLOADS`; per-host rate limiter and WAF-block detection in `scanner._http`/`_phase2` |

## URL-parser quirk DOM XSS (writeup integration)

Source: https://mushroom.cat/bugbounty/one-link-account-takeover-url-parser-xss
("One Link to Account Takeover via a URL Parser Quirk", MushroomWasp).

| Technique from the writeup | Implementation |
|---|---|
| Redirect helper `toRelativeUrl` keeps only `new URL(value, origin).pathname + search` (rejects path starting with `//`) and sets `location.href` | `payloads.redirect_payloads(uid)`: direct `javascript:alert(uid)` and non-special-scheme wrappers `lol:javascript:alert(uid)` / `x:javascript:...` / `a:javascript:...` (for `lol:` the `.pathname` becomes `javascript:alert(uid)`, so stripping the outer scheme yields the inner javascript URL) |
| WAF blocked `alert`, `confirm`, `prompt`, `fetch`, `document.write`, `String.fromCharCode`, parentheses, square brackets, backticks, `onerror=`, `<`, `data:` (decoded before checking) | `payloads.redirect_waf_bypass_payloads(uid)`: a `javascript:` URL expression that concatenates `<script src="data:text/javascript;base64,<b64>"></script>` at runtime using `'\x3c'` / `'\x3e'` hex escapes and `'dat' + 'a:'` string splitting — the payload text contains no literal `data:`, `alert`, parentheses, brackets or backticks |
| The blocked direct `?next_url=...` must not stop the test | phase-3 DOM redirect probe tries the parser-quirk payload first, then the direct `javascript:` payload, then the WAF-evasion loader |
| Redirect parameter surface | `payloads.REDIRECT_PARAMS` (`next_url`, `next`, `redirect`, `redirect_uri`, `return`, `return_to`, `goto`, `dest`, `target`, `to`, `link`, `continue`, `back`, `callback`, ...) — each target's own query params are tried first, then this list, capped by `dom_redirect_max_params` |
| Headless proof | `scanner._dom_redirect_probe(verifier)` runs inside phase 3 when `browser` is on; a dialog carrying the uid becomes a `Dom` finding with parameter `dom-redirect:<param>` (budget `dom_redirect_max_checks`, default 24 browser opens) |
| Regression lab | `lab.py` exposes `/redirect?next_url=...`, an exact port of the `toRelativeUrl` helper; the browser test (`tests/test_browser_confirm.py::test_redirect_url_parser_quirk`, `test_scanner_detects_dom_redirect`) proves dialog execution end-to-end |
| Post-XSS impact escalation | The writeup chains DOM XSS -> JS-readable bearer token from the page bootstrap (`/api/me/bootstrap`) -> a credential-adding endpoint that requires no old password (`POST /api/v4/me/accounts`) -> the new address becomes primary -> `PUT /api/account` (change email using the password just set) -> `DELETE /api/social_accounts?type=google` = permanent ATO. Checklist: (1) read tokens the page JS can access; (2) look for "add login / link account" flows that accept a new password without re-auth; (3) change login email; (4) remove the victim's original login method. |
| Severity lesson | The writeup notes the rating was bumped from High to Critical (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H` = 9.6) after finding an availability/integrity vector; map every functionality before settling the CVSS. |


