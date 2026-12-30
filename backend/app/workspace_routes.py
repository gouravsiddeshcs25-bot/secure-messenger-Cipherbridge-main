"""
Workspace and channel routes (step 11): "encrypted Slack for colleges".

Every route needs a login (Depends(require_user)); the caller always comes from the session.
The server never decrypts anything here either: names, rosters, payloads and files are opaque.
"Doesn't exist" and "you're not a member" always give the same 404, so ids can't be probed.
See contracts/API.md ("Workspaces and channels").
"""

import hashlib
import hmac
import re
import secrets
from typing import List, Optional

from fastapi.concurrency import run_in_threadpool
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from . import auth, database, storage
from . import workspace_db as wdb
from .auth import require_user

router = APIRouter(prefix="/api")
store = storage.make_storage()

MAX_TTL_SECONDS = 7 * 24 * 60 * 60
MAX_PAYLOAD_CHARS = 64 * 1024
MAX_MEMBERS = 50
MAX_FILE_BYTES = 10 * 1024 * 1024 + 4096     # 10 MB padded file + encryption overhead
ID = r"^[A-Za-z0-9_-]{8,64}$"
USERNAME = r"^[a-z0-9_-]{1,50}$"

channel_send_limiter = auth.RateLimiter(limit=60)
upload_limiter = auth.RateLimiter(limit=20)
join_limiter = auth.RateLimiter(limit=10)
invite_limiter = auth.RateLimiter(limit=20)
create_limiter = auth.RateLimiter(limit=10)

MAX_ADMIN_WORKSPACES = 20
MAX_CHANNELS = 100
MAX_REQUEST_PAYLOAD_CHARS = 1024 * 1024   # all items of one channel send together

NOT_FOUND = "Not found"


def _404():
    return HTTPException(status_code=404, detail=NOT_FOUND)


def _need_member(ws_id: str, user: str) -> str:
    role = wdb.member_role(ws_id, user)
    if role is None:
        raise _404()
    return role


def _need_admin(ws_id: str, user: str):
    if wdb.member_role(ws_id, user) != "admin":
        raise _404()


def _need_channel_member(ch_id: str, user: str):
    if not wdb.is_channel_member(ch_id, user):
        raise _404()


# ---------- request bodies ----------

class NameRequest(BaseModel):
    name_enc: str = Field(..., min_length=1, max_length=512)

class JoinRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=64)

class RosterRequest(BaseModel):
    version: int = Field(..., ge=1, le=2**31)
    roster: str = Field(..., min_length=1, max_length=262144)
    signature: str = Field(..., min_length=1, max_length=200)

class ChannelRosterRequest(RosterRequest):
    members: List[str] = Field(..., min_length=1, max_length=MAX_MEMBERS)

class ChannelItem(BaseModel):
    recipient: str = Field(..., min_length=1, max_length=50)
    payload: str = Field(..., min_length=1, max_length=MAX_PAYLOAD_CHARS)

class ChannelSendRequest(BaseModel):
    items: List[ChannelItem] = Field(..., min_length=1, max_length=MAX_MEMBERS)
    ttl_seconds: Optional[int] = Field(default=None, ge=0, le=MAX_TTL_SECONDS)


# ---------- workspaces ----------

@router.post("/ws", status_code=status.HTTP_201_CREATED)
def create_workspace(req: NameRequest, user: str = Depends(require_user)):
    create_limiter.hit(user)
    if wdb.count_admin_workspaces(user) >= MAX_ADMIN_WORKSPACES:
        raise HTTPException(status_code=400, detail="You already run the maximum number of workspaces")
    return {"id": wdb.create_workspace(user, req.name_enc)}


@router.get("/ws")
def my_workspaces(user: str = Depends(require_user)):
    return {"workspaces": wdb.list_workspaces(user)}


@router.get("/ws/{ws_id}/members")
def ws_members(ws_id: str, user: str = Depends(require_user)):
    _need_member(ws_id, user)
    return {"members": wdb.list_members(ws_id)}


@router.post("/ws/{ws_id}/invites", status_code=status.HTTP_201_CREATED)
def create_invite(ws_id: str, user: str = Depends(require_user)):
    _need_admin(ws_id, user)
    invite_limiter.hit(user)
    code = secrets.token_urlsafe(9)      # 12 characters, about 72 bits of randomness
    expires_at = wdb.create_invite(ws_id, hashlib.sha256(code.encode()).hexdigest())
    return {"code": code, "expires_at": expires_at}


@router.post("/ws/join")
def join_workspace(req: JoinRequest, user: str = Depends(require_user)):
    join_limiter.hit(user)
    ws_id = wdb.redeem_invite(hashlib.sha256(req.code.strip().encode()).hexdigest(), user)
    if not ws_id:
        raise HTTPException(status_code=404, detail="This invite code is wrong, used up or expired")
    return {"id": ws_id}


@router.delete("/ws/{ws_id}/members/{username}")
def remove_member(ws_id: str, username: str, user: str = Depends(require_user)):
    _need_admin(ws_id, user)
    if username == user:
        raise HTTPException(status_code=400, detail="The admin can't remove themselves")
    if not wdb.remove_member(ws_id, username):
        raise _404()
    return {"status": "ok"}


@router.put("/ws/{ws_id}/roster")
def put_ws_roster(ws_id: str, req: RosterRequest, user: str = Depends(require_user)):
    _need_admin(ws_id, user)
    if not wdb.put_ws_roster(ws_id, req.version, req.roster, req.signature):
        raise HTTPException(status_code=409, detail="Roster version must be higher than the stored one")
    return {"status": "ok"}


@router.get("/ws/{ws_id}/roster")
def get_ws_roster(ws_id: str, user: str = Depends(require_user)):
    _need_member(ws_id, user)
    roster = wdb.get_ws_roster(ws_id)
    if not roster:
        raise _404()
    return {**roster, "admin": wdb.workspace_admin(ws_id)}


# ---------- channels ----------

@router.post("/ws/{ws_id}/channels", status_code=status.HTTP_201_CREATED)
def create_channel(ws_id: str, req: NameRequest, user: str = Depends(require_user)):
    _need_admin(ws_id, user)
    create_limiter.hit(user)
    if wdb.count_channels(ws_id) >= MAX_CHANNELS:
        raise HTTPException(status_code=400, detail="This workspace already has the maximum number of channels")
    return {"id": wdb.create_channel(ws_id, user, req.name_enc)}


@router.get("/ws/{ws_id}/channels")
def list_channels(ws_id: str, user: str = Depends(require_user)):
    _need_member(ws_id, user)
    return {"channels": wdb.list_channels(ws_id, user)}


@router.put("/channels/{ch_id}/roster")
def put_channel_roster(ch_id: str, req: ChannelRosterRequest, user: str = Depends(require_user)):
    ws_id = wdb.channel_ws(ch_id)
    if not ws_id:
        raise _404()
    _need_admin(ws_id, user)
    members = req.members
    if len(set(members)) != len(members):
        raise HTTPException(status_code=400, detail="Duplicate member")
    if user not in members:
        raise HTTPException(status_code=400, detail="The admin must stay in the channel")
    ws_members = {m["username"] for m in wdb.list_members(ws_id)}
    if not set(members) <= ws_members:
        raise HTTPException(status_code=400, detail="Every channel member must be in the workspace")
    if not wdb.put_channel_roster(ch_id, req.version, members, req.roster, req.signature):
        raise HTTPException(status_code=409, detail="Roster version must be higher than the stored one")
    return {"status": "ok"}


@router.get("/channels/inbox")
def channel_inbox(user: str = Depends(require_user)):
    return {"messages": wdb.channel_inbox(user)}


@router.get("/channels/{ch_id}/roster")
def get_channel_roster(ch_id: str, user: str = Depends(require_user)):
    _need_channel_member(ch_id, user)
    roster = wdb.get_channel_roster(ch_id)
    if not roster:
        raise _404()
    return {**roster, "admin": wdb.workspace_admin(wdb.channel_ws(ch_id))}


@router.post("/channels/{ch_id}/messages", status_code=status.HTTP_201_CREATED)
def send_channel_message(ch_id: str, req: ChannelSendRequest, user: str = Depends(require_user)):
    """The sender must be a channel member. Their name is checked here and then not stored."""
    channel_send_limiter.hit(user)
    _need_channel_member(ch_id, user)
    recipients = [it.recipient for it in req.items]
    if len(set(recipients)) != len(recipients) or user in recipients:
        raise HTTPException(status_code=400, detail="Each recipient once, and not yourself")
    if not set(recipients) <= wdb.channel_member_set(ch_id):
        raise HTTPException(status_code=400, detail="Every recipient must be a channel member")
    if sum(len(it.payload) for it in req.items) > MAX_REQUEST_PAYLOAD_CHARS:
        raise HTTPException(status_code=413, detail="Message too big")
    if wdb.inbox_would_overflow(recipients):
        raise HTTPException(status_code=429, detail="A member has too many unread channel messages. Try again later.")
    expires_at = database.ttl_to_expiry(req.ttl_seconds)
    count = wdb.store_channel_messages(ch_id, [it.model_dump() for it in req.items], expires_at)
    return {"count": count}


@router.delete("/channels/messages/{msg_id}")
def delete_channel_message(msg_id: int, user: str = Depends(require_user)):
    if not wdb.delete_channel_message(msg_id, user):
        raise HTTPException(status_code=404, detail="Message not found or already deleted")
    return {"status": "ok", "deleted": True}


# ---------- encrypted files ----------

@router.post("/files", status_code=status.HTTP_201_CREATED)
async def upload_file(request: Request, channel: str = Query(..., pattern=ID), user: str = Depends(require_user)):
    """Stores an already-encrypted file for a channel. Read with a size cap, so a huge body can't fill memory."""
    upload_limiter.hit(user)
    _need_channel_member(channel, user)
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File too big (max 10 MB)")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_FILE_BYTES:
            raise HTTPException(status_code=413, detail="File too big (max 10 MB)")
        chunks.append(chunk)
    if size == 0:
        raise HTTPException(status_code=400, detail="Empty file")
    await run_in_threadpool(_purge_expired_files)          # old files free their space before the limit is checked
    if wdb.channel_file_bytes(channel) + size > wdb.MAX_CHANNEL_FILE_BYTES:
        raise HTTPException(status_code=413, detail="This channel has reached its file storage limit")
    delete_token = secrets.token_urlsafe(32)
    file_id = await run_in_threadpool(wdb.add_file, channel, size, hashlib.sha256(delete_token.encode()).hexdigest())
    await run_in_threadpool(store.put, file_id, b"".join(chunks))   # disk write off the event loop
    # The delete token goes only to the uploader (it is never put in the members' envelopes).
    return {"id": file_id, "size": size, "delete_token": delete_token, "keep_days": wdb.FILE_KEEP_DAYS}


def _purge_expired_files():
    for file_id in wdb.take_expired_files():
        try:
            store.delete(file_id)
        except Exception:            # a blob that is already gone must not stop the rest
            pass


@router.delete("/files/{file_id}")
def delete_file(file_id: str, user: str = Depends(require_user),
                x_delete_token: str = Header(default="", max_length=100)):
    """Only the uploader (who holds the delete token) can delete. Wrong token and unknown file give the same 404."""
    if not re.match(ID, file_id):
        raise _404()
    stored = wdb.file_delete_hash(file_id)
    given = hashlib.sha256(x_delete_token.encode()).hexdigest()
    if not stored or not x_delete_token or not hmac.compare_digest(stored, given):
        raise _404()
    if wdb.remove_file(file_id):
        store.delete(file_id)
    return {"status": "ok", "deleted": True}


@router.get("/files/{file_id}")
def download_file(file_id: str, user: str = Depends(require_user)):
    _purge_expired_files()
    ch_id = wdb.file_channel(file_id)
    if not ch_id or not wdb.is_channel_member(ch_id, user):
        raise _404()
    try:
        data = store.get(file_id)
    except (FileNotFoundError, ValueError):
        raise _404()
    return Response(content=data, media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store"})
