"""Alerts: Telegram notification on confirmed findings (opt-in).

Credentials come from the config fields or the TELEGRAM_BOT_TOKEN /
TELEGRAM_CHAT_ID environment variables. Nothing is sent unless a token, a chat
id and `telegram_on_confirmed` are all present.
"""
from __future__ import annotations

import json
import os
import urllib.request

import requests

TELEGRAM_API = "https://api.telegram.org/bot{token}/sendMessage"


def telegram_config_from_env(token: str = "", chat: str = "") -> tuple[str, str]:
    tok = (token or os.environ.get("TELEGRAM_BOT_TOKEN", "")).strip()
    cid = str(chat or os.environ.get("TELEGRAM_CHAT_ID", "")).strip()
    return tok, cid


def format_finding_alert(finding: dict) -> str:
    """Short, secret-free alert text for one confirmed finding."""
    f = finding or {}
    lines = [
        "[xss-hackbot] CONFIRMED " + str(f.get("type", "XSS")),
        "parameter: " + str(f.get("parameter", "")),
        "context:   " + str(f.get("context", "")),
        "http:      " + str(f.get("http", "")),
        "url:       " + str(f.get("url", ""))[:300],
        "payload:   " + str(f.get("payload", ""))[:240],
    ]
    note = str(f.get("note", "")).strip()
    if note:
        lines.append("proof:     " + note[:160])
    return "\n".join(lines)


class TelegramNotifier:
    def __init__(self, token: str = "", chat_id: str = "", timeout: float = 10.0):
        self.token = (token or "").strip()
        self.chat_id = str(chat_id or "").strip()
        self.timeout = timeout

    @property
    def enabled(self) -> bool:
        return bool(self.token and self.chat_id)

    def send(self, text: str) -> bool:
        """Send *text* to the configured chat. Never raises."""
        if not self.enabled or not text:
            return False
        try:
            r = requests.post(
                TELEGRAM_API.format(token=self.token),
                json={"chat_id": self.chat_id, "text": text[:3900], "disable_web_page_preview": True},
                timeout=self.timeout,
            )
            return bool(r.ok)
        except Exception:
            return False


# ---------------------------------------------------------------------------
# Discord webhook notifications (stdlib urllib only — no extra dependency)
# ---------------------------------------------------------------------------
DISCORD_CONTENT_LIMIT = 1900


def discord_config_from_env(webhook: str = "") -> str:
    return (webhook or os.environ.get("DISCORD_WEBHOOK_URL", "")).strip()


def send_discord_webhook(webhook_url: str, text: str, timeout: float = 10.0) -> bool:
    """POST *text* to a Discord webhook using stdlib urllib. Never raises."""
    url = (webhook_url or "").strip()
    if not url or not text:
        return False
    try:
        body = json.dumps({"content": str(text)[:DISCORD_CONTENT_LIMIT]}).encode("utf-8")
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "xss-hackbot/0.1"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 0)
            return 200 <= status < 300
    except Exception:
        return False


class DiscordNotifier:
    """Opt-in Discord alert channel (webhook URL from config or env).

    *sender* may be injected for tests; it receives (webhook_url, text, timeout)
    and returns bool. By default `send_discord_webhook` (stdlib urllib) is used.
    """

    def __init__(self, webhook_url: str = "", timeout: float = 10.0, sender=None):
        self.webhook_url = discord_config_from_env(webhook_url)
        self.timeout = timeout
        self._sender = sender

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    def send(self, text: str) -> bool:
        if not self.enabled or not text:
            return False
        try:
            if self._sender is not None:
                return bool(self._sender(self.webhook_url, str(text)[:DISCORD_CONTENT_LIMIT], self.timeout))
            return send_discord_webhook(self.webhook_url, text, self.timeout)
        except Exception:
            return False
