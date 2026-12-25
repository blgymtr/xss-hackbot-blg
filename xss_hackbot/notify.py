"""Alerts: Telegram notification on confirmed findings (opt-in).

Credentials come from the config fields or the TELEGRAM_BOT_TOKEN /
TELEGRAM_CHAT_ID environment variables. Nothing is sent unless a token, a chat
id and `telegram_on_confirmed` are all present.
"""
from __future__ import annotations

import os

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
