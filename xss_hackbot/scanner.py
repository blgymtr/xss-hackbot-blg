"""Scan engine.

Three phases:
  1. canary probe — one unique probe per injection point, detect raw reflection
     and classify the reflection context;
  2. payload phase — on reflected points, try context-aware payloads, the
     baseline battery, WAF-bypass mutations and alternate event handlers
     (optionally AI-proposed payloads when nothing runs);
  3. browser phase — headless Chromium dialog proof for candidate payloads and
     for DOM injection points (fragment / postMessage).
"""
from __future__ import annotations

import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin

import requests

from .ai_assist import ask_for_payloads
from .config import ScanConfig
from .injection import InjectionPoint, build_injection_points, prepare_targets
from .models import Finding, ScanStats
from .payloads import (
    ALT_EVENT_PAYLOADS, BASE_PAYLOADS, WAF_BYPASS_PAYLOADS, all_base_payloads,
    context_payloads, payload_counts, personalize, waf_variants,
)
from .ratelimit import PerHostLimiter
from .reflection import Reflection, find_reflection
from .report import save_results, summary_line
from .scope import Scope
from .urls import host_of, inject_fragment

_BLOCK_TOKENS = (
    "attention required", "request blocked", "sorry, you have been blocked",
    "web application firewall", "access denied", "cf-error", "cloudflare ray id",
    "incident id", "request unsuccessful",
)


@dataclass
class ReflectionProbe:
    index: int
    point: InjectionPoint
    context: str
    snippet: str
    status: int


@dataclass
class ConfirmCandidate:
    point: InjectionPoint
    url: str
    payload: str
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    context: str = ""
    http: int = 0


class Scanner:
    def __init__(self, config: ScanConfig, log=None, on_event=None):
        self.config = config
        self._log_fn = log or (lambda level, msg: None)
        self._on_event = on_event or (lambda event: None)
        self.stats = ScanStats()
        self.findings: list[Finding] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._local = threading.local()
        self.scope = Scope(config.scopes, config.exclusions)
        self.limiter = PerHostLimiter(config.rps_per_host)
        self._finding_keys: set[tuple] = set()
        self._finding_seq = 0
        self._targets: list[str] = []
        self._notifier = None
        self._discord_notifier = None
        self._ai_points_used = 0
        if getattr(config, "telegram_on_confirmed", False):
            from .notify import TelegramNotifier, telegram_config_from_env
            tok, chat = telegram_config_from_env(config.telegram_bot_token, config.telegram_chat_id)
            notifier = TelegramNotifier(tok, chat)
            if notifier.enabled:
                self._notifier = notifier
        if getattr(config, "discord_on_confirmed", False):
            from .notify import DiscordNotifier
            dnotifier = DiscordNotifier(getattr(config, "discord_webhook_url", ""))
            if dnotifier.enabled:
                self._discord_notifier = dnotifier

    # ------------------------------------------------------------------ utils
    def log(self, level: str, msg: str) -> None:
        self._log_fn(level, msg)
        self._on_event({"type": "log", "ts": time.strftime("%H:%M:%S"), "level": level, "msg": msg})

    def stop(self) -> None:
        self._stop.set()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def _emit_finding(self, finding: Finding) -> None:
        with self._lock:
            self._finding_seq += 1
            finding.id = self._finding_seq
            self.findings.append(finding)
        self._on_event({"type": "finding", "finding": finding.to_dict()})

    def _emit_stats(self) -> None:
        self._on_event({"type": "stats", "stats": self.stats.to_dict()})

    def _bump(self, **kwargs) -> None:
        with self._lock:
            for k, v in kwargs.items():
                setattr(self.stats, k, getattr(self.stats, k) + v)

    def _session(self) -> requests.Session:
        sess = getattr(self._local, "session", None)
        if sess is None:
            sess = requests.Session()
            if self.config.proxy:
                sess.proxies = {"http": self.config.proxy, "https": self.config.proxy}
            self._local.session = sess
        return sess

    def _notify(self, finding: Finding) -> None:
        """Send alerts for a confirmed finding (Telegram / Discord, both opt-in)."""
        if self._notifier is None and self._discord_notifier is None:
            return
        try:
            from .notify import format_finding_alert
            text = format_finding_alert(finding.to_dict())
            if self._notifier is not None:
                ok = self._notifier.send(text)
                self.log("INFO", "telegram alert sent" if ok else "telegram alert failed")
            if self._discord_notifier is not None:
                ok = self._discord_notifier.send(text)
                self.log("INFO", "discord alert sent" if ok else "discord alert failed")
        except Exception as exc:
            self.log("WARN", f"alert error: {str(exc)[:120]}")

    def _headers(self, extra: dict | None = None) -> dict:
        headers = {"User-Agent": self.config.user_agent, "Accept": "*/*"}
        if self.config.auth_header_name and self.config.auth_header_value:
            headers[self.config.auth_header_name] = self.config.auth_header_value
        if getattr(self.config, "cookie_header", ""):
            headers["Cookie"] = self.config.cookie_header
        for k, v in (getattr(self.config, "extra_headers", None) or {}).items():
            if k:
                headers[str(k)] = str(v)
        if extra:
            headers.update(extra)
        return headers

    # ------------------------------------------------------------------ HTTP
    def _http(self, url: str, headers: dict | None = None, cookies: dict | None = None) -> dict:
        """One logical request with manual same-scope redirects (max 3)."""
        current = url
        started = time.time()
        delay = float(getattr(self.config, "delay", 0.0) or 0.0)
        if delay > 0:
            time.sleep(delay)
        for _hop in range(4):
            self.limiter.acquire(host_of(current))
            try:
                self._bump(requests=1)
                resp = self._session().get(
                    current, headers=self._headers(headers), cookies=cookies or None,
                    timeout=self.config.timeout, allow_redirects=False,
                )
            except requests.RequestException as exc:
                self._bump(errors=1)
                return {"status": 0, "body": "", "blocked": False, "rate_limited": False,
                        "error": str(exc)[:150], "url": current, "elapsed": round(time.time() - started, 2)}
            if resp.status_code in (301, 302, 303, 307, 308) and "Location" in resp.headers:
                nxt = self.urljoin(current, resp.headers.get("Location", ""))
                if nxt and self.scope.allows_url(nxt):
                    current = nxt
                    continue
            body = resp.text[:1_000_000] if resp.content else ""
            blocked = resp.status_code in (403, 406, 501) and (
                any(t in body[:4000].lower() for t in _BLOCK_TOKENS) or "cf-ray" in {k.lower() for k in resp.headers.keys()}
            )
            rate_limited = resp.status_code == 429
            if blocked:
                self._bump(waf_blocked=1)
            if rate_limited:
                self._bump(rate_limited=1)
            return {"status": resp.status_code, "body": body, "blocked": blocked,
                    "rate_limited": rate_limited, "error": "", "url": current,
                    "elapsed": round(time.time() - started, 2)}
        self._bump(errors=1)
        return {"status": 0, "body": "", "blocked": False, "rate_limited": False,
                "error": "redirect loop", "url": current, "elapsed": round(time.time() - started, 2)}

    @staticmethod
    def urljoin(base: str, location: str) -> str:
        return urljoin(base, location)

    def _attempt(self, point: InjectionPoint, payload: str) -> tuple[dict, dict]:
        spec = point.apply(payload, self.config)
        res = self._http(spec["url"], spec.get("headers"), spec.get("cookies"))
        return res, spec

    # ---------------------------------------------------------------- phases
    def _phase1(self, points: list[InjectionPoint]) -> list[ReflectionProbe]:
        cfg = self.config
        token = f"{random.getrandbits(24):06x}"
        canary = f"xsshb{token}\"'>"
        http_points = [(i, p) for i, p in enumerate(points) if p.kind not in ("fragment", "postmessage")]
        total = len(http_points)
        probes: list[ReflectionProbe] = []
        done = 0

        def work(idx: int, point: InjectionPoint):
            if self._stop.is_set():
                return None
            res, _spec = self._attempt(point, canary)
            refl = find_reflection(res["body"], canary) if res["body"] else Reflection()
            self._bump(points_done=1)
            return idx, point, res, refl

        def report_progress():
            nonlocal done
            done += 1
            if done % 25 == 0 or done == total:
                self._emit_stats()

        with ThreadPoolExecutor(max_workers=max(1, cfg.threads)) as pool:
            futures = [pool.submit(work, i, p) for i, p in http_points]
            for fut in as_completed(futures):
                try:
                    out = fut.result()
                except Exception as exc:  # worker crash must not kill the scan
                    self._bump(errors=1)
                    self.log("WARN", f"canary worker error: {str(exc)[:120]}")
                    out = None
                if out is not None:
                    idx, point, res, refl = out
                    if refl.reflected:
                        probes.append(ReflectionProbe(idx, point, refl.context, refl.snippet, res["status"]))
                        self.log("INFO", f"reflection [{refl.context}] -> {point.label} @ {res['url'][:110]}")
                report_progress()
        self._emit_stats()
        self.log("INFO", f"phase 1 done: {len(probes)} reflected of {total} point(s)")
        return probes

    def _phase2_payloads(self, context: str) -> list[str]:
        cfg = self.config
        filtered = list(getattr(cfg, "payload_filter", None) or [])
        all_mode = bool(getattr(cfg, "all_payloads", False))
        if filtered:
            from .payloads import resolve_payload_filter
            deduped = resolve_payload_filter(filtered, context)
            cap = len(deduped)
        elif all_mode:
            batch: list[str] = []
            batch += context_payloads(context)
            batch += WAF_BYPASS_PAYLOADS
            batch += ALT_EVENT_PAYLOADS
            batch += BASE_PAYLOADS
            deduped = list(dict.fromkeys(batch))
            cap = len(deduped)
        else:
            batch = []
            batch += context_payloads(context)[:4]
            if cfg.waf_bypass:
                batch += WAF_BYPASS_PAYLOADS[:4]
                batch += ALT_EVENT_PAYLOADS[:2]
                batch += BASE_PAYLOADS[:2]
            else:
                batch += BASE_PAYLOADS[:4]
            deduped = list(dict.fromkeys(batch))
            cap = max(1, int(cfg.max_payloads_per_point))
        if cfg.payload_limit and cfg.payload_limit > 0:
            cap = min(cap, int(cfg.payload_limit))
        return deduped[:max(0, cap)]

    def _phase2(self, probes: list[ReflectionProbe]) -> list[ConfirmCandidate]:
        cfg = self.config
        candidates: list[ConfirmCandidate] = []
        reflected_keys: set[tuple] = set()
        total = len(probes)
        if not total:
            return candidates
        self.log("INFO", f"phase 2: context payloads on {total} reflected point(s)")

        def record(point: InjectionPoint, res: dict, spec: dict, payload: str, refl: Reflection, uid: int) -> None:
            key = (point.label, res["url"], refl.context)
            with self._lock:
                is_new = key not in reflected_keys
                if is_new:
                    reflected_keys.add(key)
            if is_new:
                self._bump(reflected=1)
                self._emit_finding(Finding(
                    id=0, severity="medium", type="Reflected", parameter=point.label,
                    payload=payload, http=res["status"], context=refl.context,
                    url=res["url"], note=refl.snippet[:200],
                ))
            candidates.append(ConfirmCandidate(
                point=point, url=res["url"], payload=payload,
                headers=spec.get("headers") or {}, cookies=spec.get("cookies") or {},
                context=refl.context, http=res["status"],
            ))
            if cfg.browser:
                self.log("INFO", f"candidate confirmed? {point.label} [{refl.context}] payload={payload[:50]}")

        def work(probe: ReflectionProbe):
            if self._stop.is_set():
                return
            point = probe.point
            uid_base = random.randint(100000, 999999)
            tried: list[str] = []
            found_raw = False

            for i, payload in enumerate(self._phase2_payloads(probe.context)):
                if self._stop.is_set():
                    break
                uid = uid_base + i
                pers = personalize(payload, uid)
                tried.append(pers)
                res, spec = self._attempt(point, pers)
                if res["blocked"] and self.config.waf_bypass:
                    # retry with a few WAF-evasion mutations of this payload
                    if getattr(cfg, "adaptive", True):
                        for j, variant in enumerate(waf_variants(pers, self.config.waf_variants_per_payload)):
                            if self._stop.is_set():
                                break
                            res2, spec2 = self._attempt(point, variant)
                            if res2["blocked"]:
                                continue
                            refl2 = find_reflection(res2["body"], variant)
                            if refl2.reflected and refl2.raw:
                                record(point, res2, spec2, variant, refl2, uid + 1000 + j)
                                found_raw = True
                            break
                    if getattr(cfg, "skip_blocked", True):
                        continue
                if not res["body"]:
                    continue
                refl = find_reflection(res["body"], pers)
                if refl.reflected and refl.raw:
                    found_raw = True
                    record(point, res, spec, pers, refl, uid)

            # AI assist: only when nothing raw ran for this point
            if self.config.ai and not found_raw and not self._stop.is_set():
                rounds = max(1, int(getattr(cfg, "ai_rounds", 1) or 1))
                max_points = int(getattr(cfg, "ai_max_points", 0) or 0)
                use_ai = True
                if max_points > 0:
                    with self._lock:
                        if self._ai_points_used >= max_points:
                            use_ai = False
                        else:
                            self._ai_points_used += 1
                if not use_ai:
                    self.log("INFO", f"AI ({point.label}): skipped (ai-points budget {max_points} reached)")
                else:
                    for rnd in range(rounds):
                        if self._stop.is_set() or found_raw:
                            break
                        candidates_ai, note = ask_for_payloads(
                            probe.snippet, probe.context, tried, n=self.config.ai_max_payloads,
                            model=self.config.ai_model, url=point.url,
                        )
                        self.log("INFO", f"AI ({point.label}) round {rnd + 1}/{rounds}: {note}")
                        if not candidates_ai:
                            break
                        for k, cand in enumerate(candidates_ai):
                            if self._stop.is_set():
                                break
                            pers = personalize(cand, uid_base + 500 + rnd * 100 + k)
                            tried.append(pers)
                            res, spec = self._attempt(point, pers)
                            if not res["body"]:
                                continue
                            refl = find_reflection(res["body"], pers)
                            if refl.reflected and refl.raw:
                                record(point, res, spec, pers, refl, uid_base + 500 + rnd * 100 + k)
                                found_raw = True

        with ThreadPoolExecutor(max_workers=max(1, cfg.threads)) as pool:
            list(pool.map(work, probes))
        self.log("INFO", f"phase 2 done: {len(candidates)} reflected candidate(s)")
        return candidates

    def _phase3(self, candidates: list[ConfirmCandidate], points: list[InjectionPoint]) -> None:
        cfg = self.config
        try:
            from .browser import BrowserVerifier, parse_cookie_header
        except Exception as exc:
            self.log("WARN", f"browser unavailable: {str(exc)[:120]}")
            return
        if not BrowserVerifier.available():
            self.log("WARN", "playwright not installed — skipping browser phase")
            return

        engines = list(getattr(cfg, "browsers", None) or ["chromium"])
        headless = bool(getattr(cfg, "browser_headless", True))
        proof_dir = cfg.proof_dir if getattr(cfg, "screenshots", True) else ""
        wait_ms_val = getattr(cfg, "browser_wait_ms", 1800)
        wait_ms = 1800 if wait_ms_val is None else int(wait_ms_val)
        base_headers = self._headers()
        user_agent = base_headers.pop("User-Agent", cfg.user_agent)
        base_headers.pop("Cookie", None)
        base_cookies = parse_cookie_header(getattr(cfg, "cookie_header", ""))
        verifier = None
        last_error = ""
        for engine in engines:
            candidate_verifier = BrowserVerifier(
                timeout_ms=cfg.browser_timeout_ms, proof_dir=proof_dir, proxy=cfg.proxy,
                headless=headless, engine=engine, wait_ms=wait_ms,
                default_headers=base_headers, default_cookies=base_cookies,
                user_agent=user_agent,
            )
            try:
                candidate_verifier.start()
                verifier = candidate_verifier
                break
            except Exception as exc:
                last_error = str(exc)[:140]
                try:
                    candidate_verifier.close()
                except Exception:
                    pass
        if verifier is None:
            self.log("WARN", f"browser start failed: {last_error}")
            return
        self.log("INFO", f"browser ready ({verifier.engine}, {cfg.browser_pages} page slot, "
                         f"{'headless' if headless else 'visible'})")
        seen_confirm: set[tuple] = set()
        try:
            # 1) candidate reflections from phase 2
            for cand in candidates[: max(0, int(getattr(cfg, "max_browser_checks", 30)))]:
                if self._stop.is_set():
                    break
                key = (cand.point.label, cand.url, cand.context)
                if key in seen_confirm:
                    continue
                result = verifier.confirm(
                    cand.url, headers=cand.headers, cookies=cand.cookies,
                    payload_for_name=cand.payload,
                )
                if result["confirmed"]:
                    seen_confirm.add(key)
                    self._bump(confirmed=1)
                    dialog = (result["dialogs"] or [""])[0]
                    finding = Finding(
                        id=0, severity="high", type="Confirmed", parameter=cand.point.label,
                        payload=cand.payload, http=cand.http, context=cand.context,
                        url=cand.url, note=f"dialog: {dialog}"[:200], proof=str(result.get("screenshot", "")),
                    )
                    self._emit_finding(finding)
                    self._notify(finding)
                    self.log("VULN", f"CONFIRMED {cand.point.label} payload={cand.payload[:60]}")

            # 2) DOM injection points (fragment + postMessage)
            dom_payloads = list(dict.fromkeys(context_payloads("dom") + ["<svg onload=alert(1)>", "\"><svg onload=alert(1)>"]))
            typed_points = [p for p in points if p.kind in ("fragment", "postmessage")]
            dom_budget = max(0, int(getattr(cfg, "max_browser_checks", 30)) - len(candidates))
            spent = 0
            for point in typed_points:
                if self._stop.is_set() or spent >= dom_budget:
                    break
                for raw in dom_payloads:
                    if spent >= dom_budget:
                        break
                    pers = personalize(raw, random.randint(100000, 999999))
                    spent += 1
                    if point.kind == "fragment":
                        url = inject_fragment(point.url, pers)
                        result = verifier.confirm(url, payload_for_name=pers)
                    else:
                        result = verifier.confirm(point.url, postmessage_payload=pers, payload_for_name=pers)
                    if result["confirmed"]:
                        key = (point.label, point.url, "dom", pers)
                        if key in seen_confirm:
                            continue
                        seen_confirm.add(key)
                        self._bump(confirmed=1)
                        dialog = (result["dialogs"] or [""])[0]
                        finding = Finding(
                            id=0, severity="high", type="Dom", parameter=point.label,
                            payload=pers, http=result.get("http", 200), context="dom",
                            url=point.url, note=f"dialog: {dialog}"[:200],
                            proof=str(result.get("screenshot", "")),
                        )
                        self._emit_finding(finding)
                        self._notify(finding)
                        self.log("VULN", f"CONFIRMED DOM {point.label} payload={pers[:60]}")
                        break
            # 3) DOM redirect-sink probe (URL parser quirk)
            self._dom_redirect_probe(verifier)
        finally:
            try:
                verifier.close()
            except Exception:
                pass

    def _dom_redirect_probe(self, verifier) -> None:
        """Probe redirect-style parameters for DOM XSS via the URL-parser quirk.

        Sends values such as `lol:javascript:alert(uid)` into query params
        (next_url, redirect, return, ...) and opens the URL in Chromium. A
        dialog confirms that a client-side redirect helper (e.g. keeping only
        `new URL(value, origin).pathname + search`) re-exposed a javascript: URL.
        """
        cfg = self.config
        if not getattr(cfg, "dom_redirect_probe", True):
            return
        total_budget = int(getattr(cfg, "dom_redirect_max_checks", 24) or 0)
        max_params = max(1, int(getattr(cfg, "dom_redirect_max_params", 8)))
        if total_budget <= 0:
            return

        from .payloads import REDIRECT_PARAMS, redirect_payloads, redirect_waf_bypass_payloads
        from .urls import inject_query, query_names

        budget = total_budget
        tried = 0
        targets = list(self._targets) or []
        for target in targets:
            if budget <= 0 or self._stop.is_set():
                break
            tbudget = max(1, total_budget // max(1, len(targets)))
            names = list(query_names(target))
            for p in REDIRECT_PARAMS:
                if p not in names:
                    names.append(p)
            names = names[:max_params]
            for pname in names:
                if budget <= 0 or tbudget <= 0 or self._stop.is_set():
                    break
                uid = random.randint(100000, 999999)
                direct = redirect_payloads(uid)
                waf_payloads = redirect_waf_bypass_payloads(uid)
                # parser-quirk payload first, then direct javascript:, then WAF evasion
                attempts = [direct[1], direct[0], waf_payloads[0]]
                for payload in attempts:
                    if budget <= 0 or tbudget <= 0 or self._stop.is_set():
                        break
                    url = inject_query(target, pname, payload)
                    budget -= 1
                    tbudget -= 1
                    tried += 1
                    result = verifier.confirm(url, payload_for_name=payload)
                    if result.get("confirmed"):
                        dialog = (result.get("dialogs") or [""])[0]
                        self._bump(confirmed=1)
                        finding = Finding(
                            id=0, severity="high", type="Dom",
                            parameter=f"dom-redirect:{pname}", payload=payload,
                            http=int(result.get("http", 0) or 0), context="dom", url=url,
                            note=f"dialog: {dialog}"[:200],
                            proof=str(result.get("screenshot", "")),
                        )
                        self._emit_finding(finding)
                        self._notify(finding)
                        self.log("VULN", f"CONFIRMED DOM redirect {pname} payload={payload[:80]}")
                        return
        self.log("INFO", f"dom redirect probe: {tried} check(s)")

    # ------------------------------------------------------------------- run
    def run(self, urls: list[str], discovered: dict | None = None) -> dict:
        cfg = self.config
        self.stats = ScanStats()
        self.stats.started_at = time.time()
        self.findings = []
        self._ai_points_used = 0
        self.log("INFO", "xss-hackbot ready. Authorised targets only.")
        before = len(urls or [])
        targets = prepare_targets(urls or [], cfg, self.scope)
        self._targets = list(targets)
        self.log("INFO", f"targets: {before} -> {len(targets)} ({max(0, before - len(targets))} dropped)")
        points = build_injection_points(targets, cfg, discovered or {})
        self.stats.targets = len(targets)
        self.stats.injection_points = len(points)
        counts = payload_counts()
        self.log("INFO",
                 f"{len(targets)} target(s) | {counts['all']} payloads | {cfg.threads} threads | "
                 f"{cfg.rps_per_host} req/s per host | browser: {'on (' + str(cfg.browser_pages) + ')' if cfg.browser else 'off'} | "
                 f"WAF bypass {'on' if cfg.waf_bypass else 'off'}, AI {'on' if cfg.ai else 'off'}")
        if cfg.ai:
            self.log("INFO", f"AI: where nothing runs, parts of the page's code go to {cfg.ai_model or 'XSS_HACKBOT_AI_MODEL'}; host name, cookies and headers are taken out")
        self.log("INFO", f"{len(points)} injection point(s) to test")

        if not targets:
            self.log("WARN", "no targets in scope — nothing to scan")
        else:
            probes = self._phase1(points)
            if not self._stop.is_set():
                candidates = self._phase2(probes)
                if cfg.browser and not self._stop.is_set():
                    self._phase3(candidates, points)

        self.stats.finished_at = time.time()
        report = {
            "tool": "xss-hackbot",
            "started_at": datetime.fromtimestamp(self.stats.started_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if self.stats.started_at else "",
            "finished_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "targets": targets,
            "stats": self.stats.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }
        if cfg.save_results:
            try:
                path = save_results(report, cfg.results_dir)
                report["saved_to"] = path
                self.log("INFO", f"results auto-saved -> {path}")
            except Exception as exc:
                self.log("WARN", f"could not save results: {str(exc)[:120]}")
        if cfg.auto_reports:
            try:
                from .report import write_finding_drafts
                draft_paths = write_finding_drafts(report, cfg.reports_dir)
                if draft_paths:
                    report["report_drafts"] = draft_paths
                    self.log("INFO", f"report drafts -> {cfg.reports_dir} ({len(draft_paths)} file(s))")
            except Exception as exc:
                self.log("WARN", f"report drafts failed: {str(exc)[:120]}")
        self._emit_stats()
        self.log("DONE", summary_line(self.stats.to_dict()))
        return report


def scan(urls: list[str], config: ScanConfig | None = None, discovered: dict | None = None,
         log=None, on_event=None) -> dict:
    """Convenience wrapper used by the CLI and the web UI."""
    cfg = config or ScanConfig()
    sc = Scanner(cfg, log=log, on_event=on_event)
    return sc.run(urls, discovered=discovered)
