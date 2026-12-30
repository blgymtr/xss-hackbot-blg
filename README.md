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
| Payloads | 98 unique payloads after de-duplication (75 baseline from our xsslab battery, 31 WAF-bypass, 20 alternate event-handler payloads — 126 entries before de-dup); context-aware sets for html / attr-dq / attr-sq / script / comment / url / dom; per-payload `waf_variants()` mutations |
| Engine | threads · req/s per host · WAF bypass · AI assist (optional, redacted) · headless Chromium proof (`browser: on (N)`) · DOM redirect probe with URL-parser-quirk payloads (`dom_redirect_probe`) |
| Findings | `Severity | Type | Parameter | Payload | HTTP | Context | URL` — `Reflected`, `Confirmed`, `Dom` |
| Output | live log, counters (Targets, Injection points, Requests, Reflected, Confirmed, WAF, Elapsed), progress bar, ETA, auto-saved `results/scan_YYYYMMDD_HHMMSS.json` + markdown summary |
| Dashboard | `python -m xss_hackbot ui` → localhost:8777 (stdlib only, no external assets) |
| CLI modes | Existing subcommands (`scan`, `ui`, `lab`, `payloads`, `self-test`) unchanged · **Lostsec-style flat CLI** via `cli` subcommand or bare flags (`python -m xss_hackbot -u URL --scope '*.tld' --no-browser`) |
| Integrations | Burp Suite: `--proxy http://127.0.0.1:8080` (all HTTP + browser traffic through Burp) and `--burp-xml` (import URLs from a Burp sitemap/items export) · Telegram & Discord alerts on confirmed findings (opt-in via flags or env) · auto bug-bounty report drafts (`--reports`, one markdown per confirmed finding) · multi-target scans (URL list, file, Burp XML, stdin, state/resume) |

Screenshot-by-screenshot feature map: [`docs/FEATURES.md`](docs/FEATURES.md).

## Install

```bash
python -m pip install -e .                 # core: installs requests from pyproject.toml
python -m pip install playwright && python -m playwright install chromium   # only for --browser
# or: python -m pip install -r requirements.txt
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

## Lostsec-style flat CLI mode

The reference `lostsec-xss` `xss_engine.py -h` flag surface is available as a flat
mode — either explicitly through the `cli` subcommand or by passing flags directly
with no subcommand. The existing `scan|ui|lab|payloads|self-test` parsers are
unchanged.

```bash
# explicit cli subcommand
python -m xss_hackbot cli -u "https://target.example/search?q=1" --scope "*.target.example" --no-browser

# bare flags (no subcommand) — HTTP-only scan, results JSON + state
python -m xss_hackbot -u "https://target.example/search?q=1" --scope "*.target.example" \
  --no-browser -t 8 --rps 2 --timeout 15 -o results/report.json --state results/state.json

# target list + passive allow-domain; opt-in header/cookie/DOM/postMessage points
python -m xss_hackbot cli -l urls.txt --passive target.example \
  --headers --inject-headers "Referer,X-Forwarded-For" --cookies --dom --postmessage

# piped stdin when no -u / -l / --active is given (stdin must not be a tty)
cat urls.txt | python -m xss_hackbot --scope "*.target.example" --no-browser

# bounded active discovery + param mining + resume + verbose + markdown output
python -m xss_hackbot -u "https://target.example/" --scope "*.target.example" \
  --discover --mine --mine-list js-params.txt --state results/state.json --resume \
  -o results/report.md -v

# notification setup helpers: print instructions / validate env, never send anything
python -m xss_hackbot --setup-telegram
python -m xss_hackbot --setup-discord

# payload selection: set names, 1-based ids or literal payloads (comma list)
python -m xss_hackbot -u "https://target.example/?q=1" --no-browser -p "base,waf_bypass,12"
python -m xss_hackbot -u "https://target.example/?q=1" --no-browser --all-payloads --max-checks 20
```

Flat-mode defaults (when no `--config` base file is passed) mirror the reference:

* headless browser proof is **on** unless `--no-browser` (if Playwright/Chromium is
  unavailable the browser phase is skipped with a WARN, the HTTP scan still runs);
* query, path, extension, hidden-param and form points are on;
  header (`--headers`), cookie (`--cookies`), fragment/DOM (`--dom`) and
  postMessage (`--postmessage`) points are opt-in;
* `--dom` also enables the DOM redirect-sink probe;
* Telegram/Discord alerts are enabled when credentials are present (flags or
  `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`, `DISCORD_WEBHOOK_URL`) unless
  `--no-telegram` / `--no-discord` is passed — alerts only fire on **confirmed**
  findings, and the `--setup-*` helpers never send anything;
* default rate limit stays **5 req/s per host**.

### Flat flags

**Targets, input & scope**

| Flag | Meaning |
|---|---|
| `-u`, `--url URL` | target URL (repeatable) |
| `-l`, `--list`, `--file LIST` | URL list file: plain text, HAR export or Burp XML (repeatable) |
| `--har FILE`, `--burp-xml FILE` | explicit HAR / Burp XML URL imports (repeatable) |
| `--active [TARGET]` | bounded same-scope active discovery before scanning; optional seed `TARGET` URL |
| `--passive DOMAIN` | allow-domain added to the scope (`*.DOMAIN`) for passive list import; accepts a URL too |
| `--scope GLOB`, `--exclude GLOB` | allow / deny host globs (repeatable) |
| `--discover` | enable bounded same-scope active discovery (links, forms, JS in memory) |
| `--params PARAMS` | extra parameter names to inject, comma-separated (repeatable) |
| `--extra-param NAME` | extra parameter name to inject (repeatable, existing alias) |
| `--mine` | mine extra parameter names from the given URLs, `-l` files and their query/JS text |
| `--mine-list FILE` | mine parameter names from URL/JS text in `FILE` (repeatable; local text only) |
| stdin | when no `-u`/`-l`/`--active`/`--har`/`--burp-xml`/`--mine-list` is given and stdin is not a tty, absolute http(s) URLs are read from stdin |

**URL filters & injection points**

| Flag | Meaning |
|---|---|
| `--no-filter` | disable URL clean-up filters (`skip_static` off; keeps static-looking URLs unless `--only-params` is also set) |
| `--only-params` | only scan URLs that already contain query parameters |
| `--no-query`, `--no-path`, `--no-ext` | do not inject into query parameters / path segments / file-extension position |
| `--headers` | enable request-header injection points |
| `--inject-headers NAME[,NAME]` / `--inject-header` | header name(s) used as injection points (implies `--headers`; repeatable/comma list; default `Referer`) |
| `--cookies` | enable cookie-value injection points (`xsshb`) |
| `--dom` | enable `#fragment` DOM injection point and the DOM redirect-sink probe |
| `--postmessage` | enable the `postMessage` DOM injection point |
| `-p`, `--payloads PAYLOADS` | payload filter, comma list of set names (`all`, `base`, `waf_bypass`, `alt_events`, `context`, `html`, `script`, …), 1-based ids in the combined list, or literal payloads |
| `--all-payloads` | test every payload in every battery (ignores the per-point cap) |
| `--max-per-point N`, `--payload-limit N` | per-point caps (existing engine knobs) |
| `--fixed-u` | documented as "keep URL as-is / do not synthesise variants"; accepted and stored as `fixed_url` in config, injection behaviour stays conservative (unchanged) |

**Engine & browser**

| Flag | Meaning |
|---|---|
| `-t`, `--threads N` | worker threads |
| `-b`, `--browsers LIST` | browser engine preference list: `chromium`, `firefox`, `webkit` (comma list, repeatable; default `chromium`; the first engine that launches is used) |
| `--rps N` | requests per second per host (default 5) |
| `--timeout N` | HTTP timeout in seconds |
| `--delay N` | extra seconds to sleep before each logical request |
| `--wait N` | seconds to wait after browser page load before reading dialogs/sinks (stored as ms) |
| `--browser` / `--no-browser` | enable / disable the browser confirmation phase (`--no-browser` = HTTP-only) |
| `--show-browser` | launch the browser visibly (headless off; implies browser on) |
| `--browser-pages N` | browser page budget shown in the engine log |
| `--no-adapt` | disable adaptive WAF-variant retries on blocked payloads |
| `--waf-bypass` / `--no-waf-bypass` | enable (default) / disable WAF-bypass payload mutations + alternate events |
| `--waf-max N` | max WAF-bypass mutations tried per blocked payload (default 6) |
| `--ai`, `--ai-model MODEL` | optional AI payload proposals (redacted snippet; existing behaviour) |
| `--ai-points N` | max injection points sent to AI per scan (`0` = unlimited) |
| `--ai-rounds N` | AI follow-up rounds per point (default 1) |
| `--max-checks N` / `--max-browser-checks N` | max browser confirmation checks per scan |
| `--keep-going` | continue past target/request errors and keep partial state/results |
| `--no-skip-blocked` | also analyse WAF-blocked (403) responses for raw reflection instead of skipping them |
| `--no-screenshots` | never save browser proof screenshots |
| `--screens-dir DIR` | directory for proof screenshots (enables screenshots; equivalent to `--proof-dir`) |

**Transport, session, output & notifications**

| Flag | Meaning |
|---|---|
| `-c`, `--cookie COOKIE` | raw `Cookie` header value sent on requests |
| `-H`, `--header HEADER` | extra header, e.g. `-H "X-Bug-Bounty: researcher"` (repeatable; `User-Agent`/`Cookie` recognised, sent via `extra_headers`) |
| `--proxy URL` | route HTTP(S) and browser traffic through a proxy (e.g. Burp) |
| `--state FILE` | scan state JSON (default `xss_hackbot_state.json` when `--resume` is used) |
| `--resume` | skip targets already marked `done` in the state file; scans the rest |
| `-o`, `--output FILE` | write full report: JSON, or markdown when `FILE` ends with `.md` |
| `--json-out FILE` | extra copy of the report JSON (existing `scan` style) |
| `-v`, `--verbose` | verbose logging (effective config, resolved targets, finding counts) |
| `--quiet` | hide INFO lines |
| `--config FILE` | JSON `ScanConfig` base file; explicit flags override it |
| `--out-dir DIR`, `--no-save` | results auto-save directory / disable auto-save |
| `--proof-dir DIR` | proof screenshot directory (existing alias) |
| `--reports`, `--reports-dir DIR` | report draft per confirmed finding and its folder |
| `--max-targets N`, `--crawl-depth N`, `--hidden-limit N` | engine limits (existing knobs) |
| `--telegram` / `--no-telegram` | enable / disable Telegram alerts on confirmed findings |
| `--tg-token TOKEN`, `--tg-chat CHAT` | Telegram bot token / chat id (aliases `--telegram-token`, `--telegram-chat`; env `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`) |
| `--setup-telegram` | print Telegram setup instructions and validate env/flags; sends nothing |
| `--discord-webhook URL` | Discord webhook URL (or env `DISCORD_WEBHOOK_URL`) |
| `--no-discord` | disable Discord alerts even if a webhook is configured |
| `--setup-discord` | print Discord setup instructions and validate env/flags; sends nothing |

Note: `-H/--header` supports `"Name: Value"` and `"Name Value"` forms. Multiple
extra headers are stored in `extra_headers`; the last non-`User-Agent`/non-`Cookie`
header is also mirrored to `auth_header_name`/`auth_header_value` for parity with
the `scan` subcommand.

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
  cli.py         scan / ui / lab / payloads / self-test (+ flat-mode dispatch)
  cli_flat.py    lostsec-style flat CLI (cli subcommand + bare flags), input resolution, flag mapping
  session.py     --state / --resume scan state JSON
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
  notify.py      Telegram + Discord webhook alerts on confirmed findings (opt-in)
  webui.py       local dashboard (stdlib HTTP)
  lab.py         vulnerable multi-context lab for tests/self-test
tests/           77 unittest cases (scope/urls/payloads/reflection/injection/discovery/scanner/webui/browser/integrations/flat-cli)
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
  and redirects (redirects are only followed inside scope, including discovery fetches).
* The local dashboard API rejects cross-origin and non-JSON POST requests.
* Add `.gitignore` entries cover `results/`, `reports/`, `proof/`, `shots/`,
  `*.har`, `.env` and `xss_hackbot_state.json` so scan artefacts are not committed by accident.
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
