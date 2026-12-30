"""
FastAPI route handlers for Secure Messenger.

Two separate routers:
- `router` at /api: the secure v2 API. Every route except register/login needs a session
  (Depends(require_user)), and the caller's identity always comes from that session.
- `v1_router` at /api/v1: the deliberately insecure v1 API used by the attack lab. No auth, no checks.
  Do NOT add security to it; the lab exists to show the difference.
"""

import os
import secrets
from typing import List, Optional

import requests
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from . import auth, database, mailer, telegram_auth
from .auth import require_user
from .telegram_auth import TELEGRAM_PREFIX

SM2_PREFIX = "\U0001F512SM2:"   # "🔒SM2:", the start of every sealed message shared through Telegram

router = APIRouter(prefix="/api")
v1_router = APIRouter(prefix="/api/v1")

MAX_TTL_SECONDS = 7 * 24 * 60 * 60   # one week
MAX_PAYLOAD_CHARS = 64 * 1024        # 64 KB envelope is plenty for a chat message

# ======================================================================
# v2 (secure)
# ======================================================================

EMAIL_PATTERN = r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$"   # a light check; the verify link is the real proof

class AccountRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50, pattern=r"^[a-z0-9_-]+$")
    password: str = Field(..., min_length=8, max_length=128)
    email: Optional[str] = Field(default=None, max_length=254, pattern=EMAIL_PATTERN)

# Built-in names of JavaScript objects: an account called "constructor" could confuse the apps of everyone it writes to.
RESERVED_NAMES = {"constructor", "__proto__"}

class EmailRequest(BaseModel):
    email: str = Field(..., max_length=254, pattern=EMAIL_PATTERN)

B64_PATTERN = r"^[A-Za-z0-9+/_=-]+$"

class RecoveryRequest(BaseModel):
    salt: str = Field(..., min_length=8, max_length=64, pattern=B64_PATTERN)
    nonce: str = Field(..., min_length=8, max_length=64, pattern=B64_PATTERN)
    ciphertext: str = Field(..., min_length=16, max_length=4096, pattern=B64_PATTERN)

class TokenRequest(BaseModel):
    token: str = Field(..., min_length=20, max_length=100)

class ResetRequest(BaseModel):
    token: str = Field(..., min_length=20, max_length=100)
    new_password: str = Field(..., min_length=8, max_length=128)

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    password: str = Field(..., min_length=1, max_length=128)

class KeyPublishRequest(BaseModel):
    identity_pubkey: str = Field(..., max_length=200)
    exchange_pubkey: str = Field(..., max_length=200)
    key_signature: str = Field(..., max_length=200)

class MessageSendRequest(BaseModel):
    recipient: str = Field(..., min_length=1, max_length=50)
    payload: str = Field(..., min_length=1, max_length=MAX_PAYLOAD_CHARS)
    is_sensitive: Optional[bool] = False
    ttl_seconds: Optional[int] = Field(default=None, ge=0, le=MAX_TTL_SECONDS)


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(req: AccountRequest, request: Request, background: BackgroundTasks):
    """Creates an account with an Argon2id password hash and logs it in."""
    if auth.PUBLIC_MODE:
        # Only real new accounts count (see auth.py): failed tries can't use up everyone's sign-ups.
        if auth.register_total_limiter.full("all"):
            auth.register_total_limiter.hit("all")      # raises the 429
    else:
        auth.register_limiter.hit(auth.client_ip(request))
    if req.username.startswith(TELEGRAM_PREFIX):
        raise HTTPException(status_code=400, detail="Names starting with tg_ are reserved for Telegram accounts")
    if req.username in RESERVED_NAMES:
        raise HTTPException(status_code=400, detail="That username is reserved. Pick another one")
    if not database.create_account(req.username, auth.hash_password(req.password)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username is taken")
    if auth.PUBLIC_MODE:
        auth.register_total_limiter.hit("all")
    if req.email:
        _start_email_verify(req.username, req.email, background)
    return auth.new_session(req.username)

@router.post("/login")
def login(req: LoginRequest, request: Request):
    """Same 401 text for an unknown user and a wrong password, so attackers can't find valid usernames."""
    username = req.username.strip().lower()
    auth.login_limiter.hit(f"{auth.client_ip(request)}|{username}")
    if auth.PUBLIC_MODE:
        auth.login_user_limiter.hit(username)     # no address involved: can't be dodged with a fake header
    if username.startswith(TELEGRAM_PREFIX):
        # Telegram accounts have no password; they sign in only through /api/tg/auth.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=auth.INVALID_LOGIN)
    if not auth.check_login(username, req.password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=auth.INVALID_LOGIN)
    return auth.new_session(username)

@router.post("/logout")
def logout(user: str = Depends(require_user), token: str = Depends(auth.bearer_token)):
    auth.end_session(token)
    return {"status": "ok"}

# ---------- Email and password reset (step 10a) ----------
# Tokens: secrets.token_urlsafe(32) (256 random bits) in the link, only the SHA-256 hash in the database, one use each.
# Emails go out in a background task AFTER the answer, so "email exists" and "email unknown" answer equally fast.
VERIFY_SECONDS = 24 * 60 * 60
RESET_SECONDS = 30 * 60
BAD_LINK = "This link is invalid or has expired"
email_change_limiter = auth.RateLimiter(limit=5, window=3600)     # per account
verify_mail_limiter = auth.RateLimiter(limit=3, window=3600)      # confirm emails per address (no mail-bombing via sign-ups)
forgot_email_limiter = auth.RateLimiter(limit=3, window=3600)     # per email address (stops mail-bombing one inbox)
forgot_total_limiter = auth.RateLimiter(limit=30, window=60)      # everyone together

class EmailChangeRequest(BaseModel):
    email: str = Field(..., max_length=254, pattern=EMAIL_PATTERN)
    password: str = Field(..., min_length=1, max_length=128)

def _norm_email(email: str) -> str:
    return email.strip().lower()

def _start_email_verify(username: str, email: str, background: BackgroundTasks):
    email = _norm_email(email)
    database.set_email(username, email)          # also cancels open confirm and reset links of this account
    try:
        verify_mail_limiter.hit(email)
    except HTTPException:
        return                                   # too many for this inbox: save the email, but send nothing (same answer)
    token = secrets.token_urlsafe(32)
    database.store_email_token(auth._hash_token(token), username, "verify", email, VERIFY_SECONDS)
    background.add_task(mailer.send_verify, email, token)

# ---------- Recovery copy of the keys (step 10b) ----------
recovery_put_limiter = auth.RateLimiter(limit=10, window=3600)    # per account
recovery_get_limiter = auth.RateLimiter(limit=30, window=3600)    # per account

@router.put("/recovery")
def put_recovery(req: RecoveryRequest, user: str = Depends(require_user)):
    """Stores YOUR recovery copy (the user comes from the session, never from the request)."""
    if user.startswith(TELEGRAM_PREFIX):
        raise HTTPException(status_code=400, detail="Telegram accounts have no password to reset")
    recovery_put_limiter.hit(user)
    database.store_recovery(user, req.salt, req.nonce, req.ciphertext)
    return {"status": "ok"}

@router.get("/recovery")
def get_recovery(user: str = Depends(require_user)):
    recovery_get_limiter.hit(user)
    row = database.get_recovery(user)
    if not row:
        raise HTTPException(status_code=404, detail="No recovery copy")
    return row

@router.get("/email")
def get_email(user: str = Depends(require_user)):
    return database.get_email(user)

@router.post("/email")
def set_email(req: EmailChangeRequest, background: BackgroundTasks, user: str = Depends(require_user)):
    """Needs the current password: a stolen session alone must not be able to move the account to the thief's inbox.
    Always the same answer: it never says whether another account already uses this email."""
    if user.startswith(TELEGRAM_PREFIX):
        raise HTTPException(status_code=400, detail="Telegram accounts sign in through Telegram and have no password to reset")
    email_change_limiter.hit(user)
    if not auth.check_login(user, req.password):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Wrong password")
    old = database.get_email(user)
    new = _norm_email(req.email)
    _start_email_verify(user, new, background)
    if old["email"] and old["verified"] and old["email"] != new:
        background.add_task(mailer.send_email_changed, old["email"], user)   # warn the old confirmed inbox
    return {"status": "sent"}

@router.post("/email/verify")
def verify_email(req: TokenRequest):
    row = database.use_email_token(auth._hash_token(req.token), "verify")
    if not row or not database.mark_email_verified(row["username"], row["email"]):
        raise HTTPException(status_code=400, detail=BAD_LINK)
    return {"status": "verified"}

@router.post("/password/forgot")
def forgot_password(req: EmailRequest, background: BackgroundTasks):
    """Same answer, same speed, whether the email belongs to an account or not (no account discovery)."""
    email = _norm_email(req.email)
    forgot_total_limiter.hit("all")
    forgot_email_limiter.hit(email)
    background.add_task(_send_reset_if_account, email)   # the lookup too, so a known email isn't slower to answer
    return {"status": "sent"}

def _send_reset_if_account(email: str):
    username = database.find_verified_user(email)
    if username:
        token = secrets.token_urlsafe(32)
        database.store_email_token(auth._hash_token(token), username, "reset", email, RESET_SECONDS)
        mailer.send_reset(email, token)

@router.post("/password/reset")
def reset_password(req: ResetRequest, background: BackgroundTasks):
    row = database.use_email_token(auth._hash_token(req.token), "reset")
    if not row:
        raise HTTPException(status_code=400, detail=BAD_LINK)
    database.reset_password(row["username"], auth.hash_password(req.new_password))   # also ends every session
    background.add_task(mailer.send_password_changed, row["email"], row["username"])
    return {"status": "reset"}

@router.get("/users", response_model=List[str])
def list_users(user: str = Depends(require_user)):
    return database.get_all_users()

@router.post("/keys")
def publish_keys(req: KeyPublishRequest, user: str = Depends(require_user)):
    """Saves public keys for the logged-in user only. Nobody can overwrite someone else's keys."""
    database.store_keys(
        username=user,
        identity_pubkey=req.identity_pubkey,
        exchange_pubkey=req.exchange_pubkey,
        key_signature=req.key_signature,
    )
    return {"status": "ok", "message": "Keys registered successfully"}

@router.get("/keys/{username}")
def retrieve_keys(username: str, user: str = Depends(require_user)):
    keys = database.get_keys(username)
    if not keys:
        raise HTTPException(status_code=404, detail="Public keys not found for user")
    return keys

@router.post("/messages", status_code=status.HTTP_201_CREATED)
def send_message(req: MessageSendRequest, user: str = Depends(require_user)):
    """The sender is the session user. The server never decrypts the payload."""
    auth.message_send_limiter.hit(user)        # same 60 per minute as channel messages
    if not database.user_exists(req.recipient):
        raise HTTPException(status_code=404, detail="Recipient not found")
    if database.inbox_is_full(req.recipient):
        raise HTTPException(status_code=429, detail="This person has too many unread messages. Try again later.")
    expires_at = database.ttl_to_expiry(req.ttl_seconds)
    msg_id = database.store_message(
        sender=user,
        recipient=req.recipient,
        payload=req.payload,
        is_sensitive=False,  # audit fix: the flag lives only in the signed header of the envelope (signed, but the server can read it); the old field is ignored
        expires_at=expires_at,
        rough_time=True,  # step 11.4: v2 stores only the hour
    )
    return {"status": "ok", "message_id": msg_id, "expires_at": expires_at}

@router.get("/messages/{username}")
def get_messages(username: str, user: str = Depends(require_user)):
    """You can only read your own inbox."""
    if username != user:
        raise HTTPException(status_code=403, detail="You can only read your own messages")
    return {"messages": database.get_messages_for_recipient(user, limit=database.INBOX_PAGE)}

@router.delete("/messages/{message_id}")
def delete_message(message_id: int, user: str = Depends(require_user)):
    """Only the recipient can delete. 'Not yours' and 'does not exist' give the same 404."""
    if not database.delete_message(message_id, recipient=user):
        raise HTTPException(status_code=404, detail="Message not found or already deleted")
    return {"status": "ok", "deleted": True}

# ---------- Telegram (CipherBridge Mini App) ----------

class TelegramAuthRequest(BaseModel):
    init_data: str = Field(..., min_length=1, max_length=telegram_auth.MAX_INIT_DATA_CHARS)

class TelegramShareRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=4096)

def _bot_token() -> str:
    # Read on every call; after editing secrets/.env only a restart is needed. Never logged or returned.
    return os.environ.get("TELEGRAM_BOT_TOKEN", "")

@router.post("/tg/auth")
def telegram_login(req: TelegramAuthRequest, request: Request):
    """
    Logs in a Telegram user. The Mini App sends the raw Telegram.WebApp.initData string. The server checks
    Telegram's signature (telegram_auth.py) and takes the user id ONLY from that signed data.
    """
    token = _bot_token()
    if not token:
        raise HTTPException(status_code=503, detail="Telegram login is not set up on this server")
    try:
        tg_user = telegram_auth.validate_init_data(req.init_data, token)
    except telegram_auth.InvalidInitData as e:
        # Only bad signatures count against the address, and only bad requests are ever refused by it (429 instead of
        # 401 once there are too many). A good signature never looks at this limit, so junk can't lock real users out.
        auth.telegram_bad_limiter.hit(auth.client_ip(request))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    auth.telegram_user_limiter.hit(str(tg_user["id"]))

    username = telegram_auth.username_for(tg_user["id"])
    new_account = False
    if not database.is_v2_account(username):
        # First visit: create the account. It gets a random password that nobody ever sees, and
        # /api/login refuses tg_ names anyway, so the only way in is a valid Telegram signature.
        if database.user_exists(username):
            raise HTTPException(status_code=409, detail="This Telegram name is blocked by an old v1 account")
        if not database.create_account(username, auth.hash_password(secrets.token_urlsafe(32))):
            raise HTTPException(status_code=409, detail="Account is being created, try again")
        new_account = True
    session = auth.new_session(username)
    session["first_name"] = str(tg_user.get("first_name", ""))[:64]
    session["new_account"] = new_account
    return session

@router.post("/tg/share")
def telegram_share(req: TelegramShareRequest, user: str = Depends(require_user)):
    """
    Lets the Mini App share a sealed message into any Telegram chat (Telegram.WebApp.shareMessage).
    The server asks Telegram to keep a prepared message (Bot API savePreparedInlineMessage) and returns its id.
    Only 🔒SM2 ciphertext is accepted, so nobody can use our bot to post readable text.
    """
    if not user.startswith(TELEGRAM_PREFIX):
        raise HTTPException(status_code=403, detail="Only Telegram accounts can share through the bot")
    if not req.text.startswith(SM2_PREFIX):
        raise HTTPException(status_code=400, detail="Only sealed 🔒SM2 messages can be shared")
    token = _bot_token()
    if not token:
        raise HTTPException(status_code=503, detail="Telegram is not set up on this server")
    auth.share_limiter.hit(user)
    body = {
        "user_id": int(user[len(TELEGRAM_PREFIX):]),
        "result": {
            "type": "article",
            "id": secrets.token_hex(16),
            "title": "Encrypted message",
            "description": "Only the person it was sealed for can open it",
            "input_message_content": {"message_text": req.text},
        },
        "allow_user_chats": True,
        "allow_bot_chats": True,
        "allow_group_chats": True,
        "allow_channel_chats": True,
    }
    try:
        # https://core.telegram.org/bots/api#savepreparedinlinemessage
        r = requests.post(f"https://api.telegram.org/bot{token}/savePreparedInlineMessage", json=body, timeout=10)
        data = r.json()
    except Exception:
        # Don't pass the exception on: its text can contain the URL, and the URL contains the bot token.
        raise HTTPException(status_code=502, detail="Couldn't reach Telegram. Use Copy instead.")
    if not data.get("ok"):
        raise HTTPException(status_code=502, detail="Telegram refused the share: " + str(data.get("description", ""))[:120])
    return {"prepared_id": data["result"]["id"]}

@router.get("/dump/messages", include_in_schema=False)
def dump_messages():
    """
    Lab-only "database breach" view for demos. Off unless the server runs with LAB_MODE=1 in secrets/.env.
    When it is off, it looks like the endpoint does not exist (404).
    """
    # PUBLIC_MODE=1 (the internet deployment) switches the lab pages off for good, even if LAB_MODE was left on by mistake.
    if os.environ.get("LAB_MODE") != "1" or os.environ.get("PUBLIC_MODE") == "1":
        raise HTTPException(status_code=404, detail="Not Found")
    return {"stored_messages": database.raw_dump_messages()}

# ======================================================================
# v1 (INSECURE ON PURPOSE - attack-lab target, do not fix)
#
# Among v1 users it stays fully open. The only rule: v1 routes can't touch v2 accounts,
# otherwise /api/v1 would be a back door around all the v2 checks above.
# ======================================================================

def _not_v2(*usernames: str):
    for name in usernames:
        if database.is_v2_account(name):
            raise HTTPException(status_code=404, detail="Not a v1 user")

class V1RegisterRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)

class V1MessageSendRequest(BaseModel):
    sender: str
    recipient: str
    payload: str
    is_sensitive: Optional[bool] = False
    ttl_seconds: Optional[int] = None

@v1_router.post("/register", status_code=status.HTTP_201_CREATED)
def v1_register(req: V1RegisterRequest):
    """No password. Anyone can claim any name (except tg_ names, which are reserved for Telegram accounts)."""
    if req.username.strip().startswith(TELEGRAM_PREFIX):
        # Not a v1 security fix: it stops v1 from squatting a name a real Telegram user will get later.
        raise HTTPException(status_code=400, detail="Names starting with tg_ are reserved")
    database.register_user(req.username.strip())
    return {"status": "ok", "username": req.username}

@v1_router.post("/messages", status_code=status.HTTP_201_CREATED)
def v1_send_message(req: V1MessageSendRequest):
    """Trusts the sender field from the body, so anyone can send as anyone."""
    _not_v2(req.sender, req.recipient)
    expires_at = database.ttl_to_expiry(req.ttl_seconds)
    msg_id = database.store_message(
        sender=req.sender,
        recipient=req.recipient,
        payload=req.payload,
        is_sensitive=bool(req.is_sensitive),
        expires_at=expires_at,
    )
    return {"status": "ok", "message_id": msg_id, "expires_at": expires_at}

@v1_router.get("/messages/{username}")
def v1_get_messages(username: str):
    """Anyone can read anyone's inbox."""
    _not_v2(username)
    return {"messages": database.get_messages_for_recipient(username)}

@v1_router.delete("/messages/{message_id}")
def v1_delete_message(message_id: int):
    """Anyone can delete any message."""
    if not database.delete_v1_message(message_id):
        raise HTTPException(status_code=404, detail="Message not found or already deleted")
    return {"status": "ok", "deleted": True}
