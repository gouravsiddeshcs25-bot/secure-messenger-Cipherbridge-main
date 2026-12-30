# API contract

The handshake between `backend/` and `frontend/`. **Change this file first**, then the backend, then the frontend.
Base URL: `http://127.0.0.1:8000`. All bodies are JSON. Examples live in `contracts/examples/`.

There are two separate API paths:
- **v2 (secure)** at `/api/...`. Used by `frontend/web/` and the Telegram Mini App (`frontend/telegram-miniapp/`). Needs a login.
- **v1 (insecure on purpose)** at `/api/v1/...`. Used by `frontend/legacy-insecure/`. No login, no checks. It is the attack-lab target. **Never add security to it.**

## Auth (v2)
- `POST /api/register` or `POST /api/login` returns a session token. Telegram users get one from `POST /api/tg/auth` instead.
- Send it on every other v2 call: `Authorization: Bearer <token>`.
- The token lasts 24 hours. The server stores only its SHA-256 hash.
- Keep the token in memory in the browser (a JS variable), never in localStorage.

Error codes: `401` = missing, wrong or expired token (or wrong username/password), `403` = not yours, `404` = not found,
`409` = username taken, `422` = bad body, `429` = too many attempts (login: 5/min per IP + username; register: 30/min per IP;
Telegram login: 10/min per Telegram account, and bad signatures 30/min per IP (only bad ones are ever refused by that);
Telegram share: 20/min per user; PUBLIC_MODE adds login 10/min per username and 60 NEW accounts/min in total, where
failed sign-ups don't count and the per-IP register limit is skipped because behind the host's proxy it is shared), `502` = Telegram refused or couldn't be reached, `503` = Telegram not set up.

Names starting with `tg_` are reserved for Telegram accounts (`tg_<telegram user id>`), and `constructor` and `__proto__` are refused by `/api/register` (400) because they are
built-in names in JavaScript. For `tg_` names, `/api/register` and `/api/v1/register` refuse them (400)
and `/api/login` always answers 401 for them.

## v2 endpoints (`/api`)
| Method | Path | Auth | Body | Response |
|---|---|---|---|---|
| POST | `/api/register` | no | `{"username": str(1..50, a-z 0-9 _ -), "password": str(8..128)}` | 201 `{"token","expires_at","username"}` / 409 / 429 |
| POST | `/api/login` | no | `{"username","password"}` | 200 `{"token","expires_at","username"}` / 401 `Invalid username or password` (same for both cases) / 429 |
| POST | `/api/logout` | yes | none | 200 `{"status":"ok"}` (the session is deleted) |
| GET | `/api/users` | yes | none | 200 `["alice","bob",...]` |
| POST | `/api/keys` | yes | `{"identity_pubkey","exchange_pubkey","key_signature"}` (base64) | 200 `{"status":"ok"}`. Saved under the **session** user. |
| GET | `/api/keys/{username}` | yes | none | 200 key bundle / 404 |
| POST | `/api/messages` | yes | `{"recipient","payload","is_sensitive"?:bool,"ttl_seconds"?:int(0..604800)}` | 201 `{"status":"ok","message_id","expires_at"}` / 404 unknown recipient / 429 after 60 a minute per sender, or when the recipient already has 1000 messages waiting. The **sender is the session user**. |
| GET | `/api/messages/{username}` | yes | none | 200 `{"messages":[...]}` (oldest first, at most 500 per call: delete what you handled, then fetch again) / 403 if `username` is not you |
| DELETE | `/api/messages/{message_id}` | yes | none | 200 `{"status":"ok","deleted":true}` / 404 if missing **or not addressed to you** |
| POST | `/api/tg/auth` | no | `{"init_data": str(1..4096)}`: the raw `Telegram.WebApp.initData` | 200 `{"token","expires_at","username":"tg_<id>","first_name","new_account":bool}` / 401 bad, tampered or expired (over 1 hour) signature / 409 / 429 / 503 no bot token. The account is created on first login. |
| POST | `/api/tg/share` | yes (tg_ accounts only) | `{"text": str(1..4096)}`, must start with `🔒SM2:` | 200 `{"prepared_id"}` for `Telegram.WebApp.shareMessage` / 400 not a 🔒SM2 text / 403 not a Telegram account / 502 / 503 |
| GET | `/api/dump/messages` | no | none | 404 unless the server runs with `LAB_MODE=1` in `secrets/.env`. Then 200 `{"stored_messages":[...]}` (simulated DB breach for demos). |

Example:
```
POST /api/login
{"username": "alice", "password": "correct horse battery"}
-> 200 {"token": "Vt3...", "expires_at": "2026-11-28 10:00:00", "username": "alice"}

GET /api/messages/alice
Authorization: Bearer Vt3...
-> 200 {"messages": [...]}
```

## Workspaces and channels (step 11, all need a login)
A workspace (for example "BMSCE exam cell") has one **admin** (its creator) and members who join with an invite code.
Channels live inside a workspace and have their own member list. Rules the server enforces:
- IDs are random strings (not counters). "Doesn't exist" and "you're not a member" give the **same 404**.
- Names are **encrypted by the client** (`name_enc`, opaque to the server, max 512 chars).
- **Rosters** (member lists) are written by the admin's app and **signed with the admin's identity key**. The server stores
  `roster` + `signature` as opaque text; apps verify them and only encrypt for members listed in a valid roster. The server
  only uses the plain `members` list of a channel roster to decide who may read and post.
- Channel messages are stored **without a sender**. The server checks the sender is a member at upload time, then forgets
  who it was. `created_at` is rounded down to the hour. The `payload` is the same opaque envelope as `/api/messages`.

| Method | Path | Auth | Body | Response |
|---|---|---|---|---|
| POST | `/api/ws` | yes | `{"name_enc": str(1..512)}` | 201 `{"id"}`. The caller becomes admin. 400 if you already run 20 workspaces / 429 (10 creations/min) |
| GET | `/api/ws` | yes | none | 200 `{"workspaces":[{"id","name_enc","role":"admin"\|"member","admin"}]}` (only yours) |
| GET | `/api/ws/{ws_id}/members` | member | none | 200 `{"members":[{"username","role"}]}` / 404 |
| POST | `/api/ws/{ws_id}/invites` | admin | none | 201 `{"code","expires_at"}` (7 days, 50 uses, stored only as a SHA-256 hash) / 404 |
| POST | `/api/ws/join` | yes | `{"code": str(1..64)}` | 200 `{"id"}` / 404 unknown, used-up or expired code, banned user or full workspace (200 members) (same answer) / 429 (10/min per user) |
| DELETE | `/api/ws/{ws_id}/members/{username}` | admin | none | 200 `{"status":"ok"}`. Also removes them from every channel in the workspace, deletes channel messages waiting for them, **bans them from rejoining** and cancels all open invite codes. The signed rosters still list them until the admin's app uploads new versions (it does this right after removing). 400 if the admin removes themselves / 404 |
| PUT | `/api/ws/{ws_id}/roster` | admin | `{"version": int(1..), "roster": str(1..262144), "signature": str(1..200)}` | 200 / 409 if `version` isn't higher than the stored one / 404 |
| GET | `/api/ws/{ws_id}/roster` | member | none | 200 `{"version","roster","signature","admin"}` / 404 (also when none uploaded yet) |
| POST | `/api/ws/{ws_id}/channels` | admin | `{"name_enc"}` | 201 `{"id"}`. The admin is the first member. 400 at 100 channels / 429 |
| GET | `/api/ws/{ws_id}/channels` | member | none | 200 `{"channels":[{"id","name_enc"}]}` (only channels you are in) |
| PUT | `/api/channels/{ch_id}/roster` | admin of its workspace | `{"version", "members": [usernames](1..50), "roster", "signature"}` | 200. Every member must be in the workspace, the admin must be included. The server's channel member list becomes `members`; messages waiting for removed members are deleted. 400 / 409 / 404 |
| GET | `/api/channels/{ch_id}/roster` | channel member | none | 200 `{"version","roster","signature","admin"}` / 404 |
| POST | `/api/channels/{ch_id}/messages` | channel member | `{"items":[{"recipient","payload": str(1..65536)}](1..50), "ttl_seconds"?: int(0..604800)}` | 201 `{"count"}`. Every recipient must be a channel member, not you, no duplicates. 400 / 404 / 413 if all payloads together are over 1 MB / 429 (60/min per user, or a recipient already has 1000 unread channel messages) |
| GET | `/api/channels/inbox` | yes | none | 200 `{"messages":[{"id","channel_id","payload","created_at"}]}` (yours, from channels you are still in, expired ones removed) |
| DELETE | `/api/channels/messages/{id}` | recipient | none | 200 `{"status":"ok","deleted":true}` / 404 if missing or not yours |
| POST | `/api/files?channel={ch_id}` | channel member | raw bytes, `Content-Type: application/octet-stream`, max 10 MB (already encrypted by the app) | 201 `{"id","size","delete_token","keep_days":30}` (the token goes only to the uploader; the server keeps its SHA-256) / 404 / 413 too big, or the channel's 200 MB file limit is reached / 429 (20/min per user) |
| GET | `/api/files/{file_id}` | member of the file's channel | none | 200 raw bytes (`application/octet-stream`) / 404 |
| DELETE | `/api/files/{file_id}` | yes + header `X-Delete-Token` from the upload | none | 200 `{"status":"ok","deleted":true}` / 404 for a wrong token or unknown file (same answer). Files are also deleted automatically after 30 days. |

## v1 endpoints (`/api/v1`, insecure on purpose)
| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/api/v1/register` | `{"username"}` | 201 `{"status","username"}` / 400 for reserved `tg_` names |
| POST | `/api/v1/messages` | `{"sender","recipient","payload","is_sensitive"?,"ttl_seconds"?}` | 201 `{"status":"ok","message_id","expires_at"}` |
| GET | `/api/v1/messages/{username}` | none | 200 `{"messages":[...]}` (anyone can read anyone's inbox) |
| DELETE | `/api/v1/messages/{message_id}` | none | 200 / 404 (anyone can delete anything) |

v1 routes only work on v1 users (users with no password). If any username in the request, or the recipient of the message being deleted, is a v2 account, the answer is 404. Without this, `/api/v1` would be a back door around every v2 check.

## Email and password reset (step 10a)
Email is optional (the attack suite and Telegram accounts have none). One-time tokens are `secrets.token_urlsafe(32)`;
the server stores only their SHA-256 hash, with a purpose, an expiry and a used flag. Links point to `APP_BASE_URL`
(public mode: the `MINIAPP_URL` host), never to the request's `Host` header.

| Method | Path | Auth | Body | Response |
|---|---|---|---|---|
| POST | `/api/register` | none | `{"username","password","email"?}` | as before; with `email`, a verify link is sent |
| GET | `/api/email` | yes | none | 200 `{"email": str or null, "verified": bool}` |
| POST | `/api/email` | yes **+ current password** | `{"email","password"}` (email max 254, one `@`) | 200 `{"status":"sent"}` (always the same, also if another account uses it; the old confirmed address gets a "your email was changed" notice) / 403 `Wrong password` / 400 for Telegram accounts / 422 / 429 (5 per hour per user) |
| POST | `/api/email/verify` | none (the token is the proof) | `{"token"}` | 200 `{"status":"verified"}` / 400 `This link is invalid or has expired` (unknown, used, expired, or the email is verified on another account) |
| POST | `/api/password/forgot` | none | `{"email"}` | 200 `{"status":"sent"}` **always the same, whether the email exists or not**; the email is sent after the answer, so timing doesn't tell either / 429 (3 per hour per email, 30 per minute in total) |
| POST | `/api/password/reset` | none (the token is the proof) | `{"token","new_password"}` (8–128) | 200 `{"status":"reset"}`: new Argon2id hash, **every session of the account ended**, other reset links cancelled, a "your password was changed" email sent / 400 same text for unknown, used or expired / 422 |

Verify links live 24 hours, reset links 30 minutes, and each works once. Only a **verified** email can receive a reset link.
Links look like `/v2/#verify=<token>` and `/v2/#reset=<token>`: the part after `#` is never sent to a server, so tokens
don't end up in access logs; the page removes it from the address bar at once and sets `no-referrer`. Changing the email
cancels every open link of the account. At most 3 confirm emails per address per hour (more are silently not sent),
250 emails per day in total, and a confirmed email can belong to one account only (unique index).
On the laptop without `BREVO_API_KEY`, emails are written to `backend/data/outbox/` (git-ignored) for the attack tests;
in public mode without a key no email is sent at all.

## Recovery copy of the keys (step 10b)
The browser locks the user's private keys with an 8-word recovery phrase (Argon2id + XChaCha20-Poly1305, see PROTOCOL.md)
and stores only that locked copy here. The phrase never leaves the browser; the server can't open the copy. Own copy only:
the user always comes from the session.

| Method | Path | Auth | Body | Response |
|---|---|---|---|---|
| PUT | `/api/recovery` | yes | `{"salt","nonce","ciphertext"}` (base64 strings, whole body max 4 KB) | 200 `{"status":"ok"}` (replaces the old copy: the old phrase stops working) / 400 for Telegram accounts / 422 / 429 (10 per hour per user) |
| GET | `/api/recovery` | yes | none | 200 `{"salt","nonce","ciphertext","updated_at"}` of **your** copy / 404 if you have none / 429 (30 per hour per user) |

## Public deployment (step 9, `PUBLIC_MODE=1`)
With `PUBLIC_MODE=1` (the internet server on Render) the whole `/api/v1/...` group and the `/v1/` page are **not served** (404),
and `/api/dump/messages` is 404 even if `LAB_MODE=1`. The lab setup on the laptop is unchanged.

| Method | Path | Auth | Body | Response |
|---|---|---|---|---|
| POST | `/api/tg/webhook` | header `X-Telegram-Bot-Api-Secret-Token` = `TELEGRAM_WEBHOOK_SECRET` (constant-time compare) | a Telegram `Update` JSON, max 1 MB | 200 `{"ok":true}` / 401 missing or wrong secret / 404 when `TELEGRAM_WEBHOOK_SECRET` is not set / 503 bot not running / 400 bad JSON / 413 too big |

Only Telegram calls the webhook. The server registers it itself on start-up (`setWebhook` with the secret) when
`PUBLIC_MODE=1`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET` and an https `MINIAPP_URL` are all set. `X-Forwarded-For` is never read (a visitor can fake it). In public mode, logins are also limited per username (10 a minute,
429) and sign-ups in total (60 a minute, 429), neither of which uses an address.

`payload` is opaque to the server: plaintext for v1, and a base64 ciphertext envelope for v2 (see `docs/PROTOCOL.md`).

Static: `/` (home page), `/v1/` (frontend/legacy-insecure), `/v2/` (frontend/web), `/tg/` (frontend/telegram-miniapp), `/shared/` (frontend/shared).

`/v2/?m=<sealed>` and `/tg/?m=<sealed>` open a 🔒SM2 message (the part after `SM2:`) right after sign-in. The bot's Decrypt button uses this.

## The 🔒SM2 text (Telegram)
Not an endpoint: a sealed message that users paste into Telegram chats. It never goes through `/api/messages`.
`🔒SM2:` + base64url (no padding) of the v2 envelope JSON `{header, nonce, ciphertext, signature}`, where
`header.channel = "telegram"`. Clients refuse a `channel` header in the server inbox, and refuse anything without it
when pasted. Full format in `docs/PROTOCOL.md`.
