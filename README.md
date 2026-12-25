# xss-hackbot

Context-aware XSS reflection scanner: live-surface discovery, reflection-context
analysis, WAF-bypass payload mutations, optional headless Chromium confirmation
(dialog + DOM sink proof) and a local dashboard.

> **Authorised targets only.** Every scan is rate-limited per host (default
> **5 req/s**) and constrained to the scope you pass. The tool never submits
> reports and never talks to third-party URL archives.

## Feature overview

| Area | What you get |
|---|---|
| Targets | URL box, **Active discovery** (bounded same-scope live crawl + JS/forms in memory), **Passive** import (HAR export / URL text list), scope globs (`*.target.tld`, `!out-of-scope.target.tld`), skip-static / only-with-parameters toggles |
| Injection points | query params · path segments + append · file extension · `#fragment` (DOM) · request headers · `postMessage` (DOM) · cookie values · form params · hidden params (376-name wordlist + params found in page JavaScript) |
| Payloads | 98 de-duplicated payloads: 75 baseline (our xsslab battery) + 31 WAF-bypass + 20 alternate event-handler payloads; context-aware sets for html / attr-dq / attr-sq / script / comment / url / dom; per-payload `waf_variants()` mutations |
| Engine | threads · req/s per host · WAF bypass · AI assist (optional, redacted) · headless Chromium proof (`browser: on (N)`) · DOM redirect probe with URL-parser-quirk payloads (`dom_redirect_probe`) |
| Findings | `Severity | Type | Parameter | Payload | HTTP | Context | URL` — `Reflected`, `Confirmed`, `Dom` |
| Output | live log, counters (Targets, Injection points, Requests, Reflected, Confirmed, WAF, Elapsed), progress bar, ETA, auto-saved `results/scan_YYYYMMDD_HHMMSS.json` + markdown summary |
| Dashboard | `python -m xss_hackbot ui` → localhost:8777 (stdlib only, no external assets) |
| Integrations | Burp Suite: `--proxy http://127.0.0.1:8080` (all HTTP + browser traffic through Burp) and `--burp-xml` (import URLs from a Burp sitemap/items export) · Telegram alert on confirmed findings (`--telegram`, `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`) · auto bug-bounty report drafts (`--reports`, one markdown per confirmed finding) · multi-target scans (URL list, file or Burp XML) |

Screenshot-by-screenshot feature map: [`docs/FEATURES.md`](docs/FEATURES.md).

## Install

```bash
python -m pip install requests
python -m pip install playwright && python -m playwright install chromium   # only for --browser
```

(Within the rig, `requests` and `playwright` are already present.)

## Quick start

```bash
# 1) scan a target (reflection only, no browser)
python -m xss_hackbot scan "https://target.example/search?q=1" --scope "*.target.example"

# 2) full scan: active discovery + waf bypass + browser proof, 1 req/s, tagged traffic
python -m xss_hackbot scan "https://target.example/" --scope "*.target.example" \
  --active --browser --rps 1 --header X-Bug-Bounty HackerOne-researcher

# 3) local lab (self-test target, 127.0.0.1 only)
python -m xss_hackbot lab --port 8927
python -m xss_hackbot scan "http://127.0.0.1:8927/search?q=1" --browser --no-save

# 3b) Burp support + Telegram alerts + automatic report drafts
python -m xss_hackbot scan "https://target.example/?q=1" --scope "*.target.example" \
  --proxy http://127.0.0.1:8080 --burp-xml burp-sitemap.xml \
  --telegram --reports --browser --rps 1

# 4) end-to-end self test (starts its own lab on an ephemeral port)
python -m xss_hackbot self-test

# 5) dashboard
python -m xss_hackbot ui --port 8777
```

### Useful flags

| Flag | Meaning |
|---|---|
| `--scope GLOB` / `--exclude GLOB` | allow / deny host globs (repeatable); `*.x` covers subdomains and apex |
| `--rps N` | requests per second **per host** (default 5) |
| `--threads N` | worker threads |
| `--browser` / `--no-browser` | headless Chromium confirmation phase |
| `--browser-pages N` | browser page budget shown in the log (`browser: on (N)`) |
| `--waf-bypass` / `--no-waf-bypass` | payload mutation + alternate event handlers |
| `--ai --ai-model ID` | AI payload proposals when nothing runs (`ANTHROPIC_API_KEY` env; snippet redacted) |
| `--active` | bounded same-scope live discovery before scanning |
| `--har FILE` | passive URL import from authorised browser observations |
| `--burp-xml FILE` | import targets from a Burp Suite XML export (sitemap items) |
| `--proxy URL` | route HTTP(S) and headless-browser traffic through a proxy (e.g. Burp `http://127.0.0.1:8080`) |
| `--telegram` | send a Telegram alert on each confirmed finding (token/chat from flags or `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`) |
| `--reports` / `--reports-dir DIR` | write a bug-bounty report draft (markdown) per confirmed finding (default `reports/`) |
| `--extra-param NAME` | extra parameter names to inject first |
| `--inject-header NAME` | header used as injection point (default `Referer`) |
| `--header NAME VALUE` | traffic-tagging header sent on every request (other than `User-Agent`) |
| `--results-dir DIR` / `--proof-dir DIR` | where JSON results / confirmation screenshots go |
| `--json-out FILE` | extra copy of the report |
| `--quiet` | hide INFO lines |

## How the scan works

1. **Phase 1 — canary.** One unique probe (`xsshb<token>"'>`) per injection point;
   responses are analysed for reflection and the reflection **context** is classified
   (`html`, `script`, `attr-dq`, `attr-sq`, `attr`, `url`, `comment`).
2. **Phase 2 — payloads.** On every reflected point: context-tuned payloads, baseline
   payloads, WAF-bypass payloads and alternate event handlers. Each payload embeds a
   unique numeric id (`alert(<uid>)`). If the WAF blocks a payload (403 + WAF marker),
   mutations (`waf_variants`) are tried. If nothing runs and AI is enabled, a redacted
   snippet goes to the configured model and its proposed payloads are tested.
3. **Phase 3 - browser proof.** Headless Chromium opens candidate URLs
   (fragment / postMessage points included); a dialog (`alert`) carrying the uid
   upgrades `Reflected` to `Confirmed`, and DOM sinks are instrumented. Optional
   screenshots go to `--proof-dir`.
4. **Phase 3b - DOM redirect probe (URL-parser quirk).** For each target, redirect-style
   parameters (`next_url`, `redirect`, `return`, `goto`, ...) get parser-quirk payloads
   (`lol:javascript:alert(<uid>)`, direct `javascript:`, plus a WAF-evasion loader built with
   `\x3c`/`\x27`-style escapes and split `'dat'+'a:'`) and are opened in Chromium:
   a dialog = `Dom` finding `dom-redirect:<param>`. Bounded by `dom_redirect_max_checks`
   and `dom_redirect_max_params`.

### URL-parser quirk DOM XSS (redirect sinks)

Based on the writeup "One Link to Account Takeover via a URL Parser Quirk" (MushroomWasp):

```js
const toRelativeUrl = value => {
  const parsed = new URL(value, "https://target.com");
  return parsed.pathname.startsWith("//") ? undefined
       : parsed.pathname + parsed.search;
};
window.location.href = toRelativeUrl(new URLSearchParams(location.search).get("next_url")) ?? "/app/home";
```

`new URL("lol:javascript:alert(1)", origin)` => `protocol: "lol:"`, `pathname: "javascript:alert(1)"`.
Keeping only pathname+search exposes a new `javascript:` URL -> DOM XSS.

* `payloads.redirect_payloads(uid)` — `javascript:`, `lol:javascript:`, `x:javascript:`, `a:javascript:`, ...
* `payloads.redirect_waf_bypass_payloads(uid)` — when the WAF blocks `alert`, parentheses,
  quotes, `<`, `data:` etc.: a `javascript:` URL whose expression builds
  `<script src="data:text/javascript;base64,..."></script>` at runtime from
  `'\x3c'` / `'\x3e'` escapes and `'dat' + 'a:'` concatenation (no literal `data:`,
  no `alert`, no parentheses/brackets/backticks in the payload text).
* `REDIRECT_PARAMS` — parameter names the DOM probe uses on every target.

Rate limiting is enforced by a thread-safe per-host reservation limiter
(`ratelimit.PerHostLimiter`) so worker count never exceeds `--rps`.

## Dashboard

![tabs: Targets | Payloads | Engine | Network; counters: Targets, Injection points, Requests, Reflected, Confirmed, WAF, Elapsed; Findings table; Live log]

* Targets tab: URL box, Add targets, **Active discovery**, **Passive (HAR/txt)**, injection point
  checkboxes, extra params, scopes textarea, skip-static / only-with-params toggles.
* Payloads tab: counters and the full payload list.
* Engine tab: threads, req/s per host, browser proof, WAF bypass, AI + model, hidden-param limit,
  auth/tagging header, results/proof dirs.
* Network tab: live stats JSON.
* Findings table and Live log refresh once per second from `/api/state`.

## Layout

```
xss_hackbot/
  cli.py         scan / ui / lab / payloads / self-test
  scanner.py     three-phase engine, stats, live log
  injection.py   injection points + RequestSpec.apply()
  payloads.py    baseline, WAF-bypass, alternate events, context sets, mutations
  reflection.py  context classifier + raw/encoded reflection detection
  discovery.py   active crawler, HAR/text passive import, JS param extraction
  browser.py     Playwright dialog capture + DOM sink instrumentation
  ai_assist.py   optional redacted snippet + candidate payloads
  scope.py       allow/deny host globs
  urls.py        URL normalisation, static detection, injection helpers
  wordlists.py   376 hidden-param names
  ratelimit.py   per-host pacing
  report.py      JSON auto-save + markdown summary + per-finding report drafts
  notify.py      Telegram alert on confirmed findings (opt-in)
  webui.py       local dashboard (stdlib HTTP)
  lab.py         vulnerable multi-context lab for tests/self-test
tests/           47 unittest cases (scope/urls/payloads/reflection/injection/discovery/scanner/webui/browser/integrations)
docs/FEATURES.md screenshot → feature mapping and "not integrated" notes
```

## Tests

```bash
python -m unittest discover -s tests -v
```

* `tests/test_browser_confirm.py` is skipped automatically when Playwright/Chromium is unavailable.

## Safety & scope notes

* Default rate limit is **5 req/s per host**; set lower per program instructions.
* Scope allow list + `!exclude` patterns are enforced for targets, discovery links
  and redirects (redirects are only followed inside scope).
* No URL-harvesting tooling (katana/gau/waybackurls/hakrawler/gospider) is invoked
  — discovery is live-surface only or from files you already captured.
* JavaScript is analysed in memory; target JS/JSON is never written to disk.
  Only derived URL/param lists are kept.
* Payloads are non-destructive canaries (`alert(1)` style). AI is opt-in; it only
  receives redacted snippets (host name, URLs, cookies, headers removed).
* You are responsible for having authorisation for every target you scan.

## Relationship to the old xsslab prototype

`tools/xsslab` (battery.py / server.py / report.md) is the origin of the payload
sets, the multi-context lab and the WAF-bypass rules that now live in this package
(see `docs/FEATURES.md`).
