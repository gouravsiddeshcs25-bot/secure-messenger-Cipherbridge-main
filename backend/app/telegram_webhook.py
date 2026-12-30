"""
Telegram webhook (public deployment only). On the laptop the bot asks Telegram for new messages (polling, bot.py).
On the internet there is no always-on laptop, so Telegram instead POSTs every new message to this server:

    Telegram  --POST /api/tg/webhook + secret header-->  this route  -->  the same bot handlers as bot.py

Why it is safe to leave open to the internet:
- Telegram echoes back the `secret_token` we gave it in setWebhook, in the header X-Telegram-Bot-Api-Secret-Token.
  We compare it in constant time and answer 401 to anything else. Without TELEGRAM_WEBHOOK_SECRET the route is 404.
- The bot only ever sees ciphertext and button taps; it has no keys (see bot.py).
- Bodies over 1 MB are refused (a real update is a few KB).
"""

import hmac
import json
import logging
import os
import re
from contextlib import asynccontextmanager

from fastapi import APIRouter, HTTPException, Request

log = logging.getLogger("cipherbridge")
router = APIRouter()
_state = {"bot_app": None}
MAX_BODY = 1_000_000
STRONG_SECRET = re.compile(r"^[A-Za-z0-9_-]{32,256}$")   # secrets.token_urlsafe(32) gives 43 such characters


def public_base_url() -> str:
    """https://host (no /tg/): the MINIAPP_URL without its /tg/ ending."""
    url = os.environ.get("MINIAPP_URL", "").strip()
    return url[:-4] if url.endswith("/tg/") else url.rstrip("/")


@router.post("/api/tg/webhook", include_in_schema=False)
async def telegram_webhook(request: Request):
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "")
    if not secret:
        raise HTTPException(status_code=404, detail="Not Found")        # webhook mode is off: act as if it doesn't exist
    got = request.headers.get("x-telegram-bot-api-secret-token", "")
    if not hmac.compare_digest(got.encode("utf-8"), secret.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Unauthorized")
    bot_app = _state["bot_app"]
    if bot_app is None:
        raise HTTPException(status_code=503, detail="Bot is not running")
    try:
        declared = int(request.headers.get("content-length", "0"))
    except ValueError:
        raise HTTPException(status_code=400, detail="Bad request")
    if declared > MAX_BODY:
        raise HTTPException(status_code=413, detail="Too large")
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(status_code=413, detail="Too large")
    try:
        data = json.loads(body)
    except ValueError:
        raise HTTPException(status_code=400, detail="Bad request")
    from telegram import Update
    update = Update.de_json(data, bot_app.bot)
    if update is not None:
        await bot_app.update_queue.put(update)
    return {"ok": True}


@asynccontextmanager
async def lifespan(app):
    """Start the bot inside the web server when PUBLIC_MODE=1 and the Telegram settings are present."""
    started = None
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "")
    base = public_base_url()
    if os.environ.get("PUBLIC_MODE") == "1" and secret and not STRONG_SECRET.match(secret):
        log.error("TELEGRAM_WEBHOOK_SECRET is too weak (need 32+ characters of A-Z a-z 0-9 _ -): bot off")
        secret = ""
    if os.environ.get("PUBLIC_MODE") == "1" and token and secret and base.startswith("https://"):
        try:
            from telegram import Update
            from telegram.ext import Application
            from ..bot import bot as cipherbridge
            bot_app = Application.builder().token(token).updater(None).build()
            cipherbridge.register_handlers(bot_app)
            await bot_app.initialize()
            await bot_app.start()
            await cipherbridge.post_init(bot_app)   # menu button; post_init only runs by itself in run_polling
            await bot_app.bot.set_webhook(url=base + "/api/tg/webhook", secret_token=secret,
                                          allowed_updates=Update.ALL_TYPES)
            _state["bot_app"] = started = bot_app
            log.info("CipherBridge bot is on webhook mode at %s", base)
        except Exception as e:      # never stop the website because Telegram is unreachable; never log the token
            log.error("Could not start the Telegram webhook (%s)", type(e).__name__)
    elif os.environ.get("PUBLIC_MODE") == "1":
        log.warning("PUBLIC_MODE is on but TELEGRAM_BOT_TOKEN, TELEGRAM_WEBHOOK_SECRET or an https MINIAPP_URL is missing: bot off")
    yield
    if started is not None:
        _state["bot_app"] = None
        await started.stop()
        await started.shutdown()
