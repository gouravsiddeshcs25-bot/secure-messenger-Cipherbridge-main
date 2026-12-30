"""
Sending email (step 10a): "verify your email", "reset your password", "your password was changed".

Three modes, chosen from the environment:
- BREVO_API_KEY set  -> real email through Brevo's API (POST https://api.brevo.com/v3/smtp/email, header `api-key`).
- no key, laptop      -> the email is written as a text file to backend/data/outbox/ (git-ignored), so the attack
                         tests can read the link. Never used in public mode.
- no key, PUBLIC_MODE -> nothing is sent (a warning without the address or the link is logged).

Never logged: the link, the token, the email address, the API key. Emails carry only a link; no message content ever.
"""

import logging
import os
import secrets
import time

import requests

from .database import DB_PATH

log = logging.getLogger("cipherbridge")
OUTBOX = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "outbox")
BREVO_URL = "https://api.brevo.com/v3/smtp/email"


def app_base_url() -> str:
    """Where links point. Never taken from the request's Host header: an attacker could set that to their own site
    and receive the victim's reset link ("password reset poisoning")."""
    url = os.environ.get("APP_BASE_URL", "").strip().rstrip("/")
    if url:
        return url
    mini = os.environ.get("MINIAPP_URL", "").strip()
    if os.environ.get("PUBLIC_MODE") == "1" and mini.startswith("https://"):
        return mini[:-4] if mini.endswith("/tg/") else mini.rstrip("/")
    return "http://127.0.0.1:8000"


DAILY_CAP = 250            # Brevo's free plan allows 300 a day: keep room so one flood can't use them all
_sent_today = {"day": "", "count": 0}


def _under_daily_cap() -> bool:
    today = time.strftime("%Y-%m-%d")
    if _sent_today["day"] != today:
        _sent_today.update(day=today, count=0)
    if _sent_today["count"] >= DAILY_CAP:
        return False
    _sent_today["count"] += 1
    return True


def send(to: str, subject: str, text: str):
    if not _under_daily_cap():
        log.warning("Email not sent: the daily limit of %d emails is reached", DAILY_CAP)
        return
    key = os.environ.get("BREVO_API_KEY", "").strip()
    if key:
        sender = os.environ.get("MAIL_FROM", "").strip()
        try:
            resp = requests.post(BREVO_URL, timeout=15, headers={"api-key": key, "accept": "application/json"}, json={
                "sender": {"name": "Secure Messenger", "email": sender},
                "to": [{"email": to}],
                "subject": subject,
                "textContent": text,
            })
            if resp.status_code >= 300:
                log.warning("Email not sent: Brevo answered %s", resp.status_code)
        except requests.RequestException as e:
            log.warning("Email not sent: %s", type(e).__name__)
        return
    if os.environ.get("PUBLIC_MODE") == "1":
        log.warning("Email not sent: BREVO_API_KEY is not set")
        return
    os.makedirs(OUTBOX, exist_ok=True)
    name = f"{time.time():.6f}-{secrets.token_hex(4)}.txt"
    with open(os.path.join(OUTBOX, name), "w", encoding="utf-8") as f:
        f.write(f"To: {to}\nSubject: {subject}\n\n{text}\n")


def send_verify(to: str, token: str):
    send(to, "Confirm your email for Secure Messenger",
         "Open this link to confirm your email address (it works once, for 24 hours):\n\n"
         f"{app_base_url()}/v2/#verify={token}\n\n"    # after '#': browsers never send it to a server or into logs
         "If you didn't add this email to a Secure Messenger account, ignore this message.")


def send_reset(to: str, token: str):
    send(to, "Reset your Secure Messenger password",
         "Someone asked to reset the password of the Secure Messenger account linked to this email.\n"
         "Open this link to choose a new password (it works once, for 30 minutes):\n\n"
         f"{app_base_url()}/v2/#reset={token}\n\n"
         "If it wasn't you, ignore this message: your password stays the same.\n"
         "Note: your messages are end-to-end encrypted with keys locked by your old password. After a reset your\n"
         "browser makes new keys, your contacts see that your key changed, and older messages can't be reopened.")


def send_email_changed(to: str, username: str):
    send(to, "The email of your Secure Messenger account was changed",
         f"Someone signed in to the account '{username}' with its password and asked to move it to another email address.\n"
         "If this wasn't you, your password is known to someone else: change it now, and tell your contacts.")


def send_password_changed(to: str, username: str):
    send(to, "Your Secure Messenger password was changed",
         f"The password of the account '{username}' was just changed and every device was signed out.\n"
         "If this wasn't you, reset it again right away with 'Forgot password?' and tell your contacts.")
