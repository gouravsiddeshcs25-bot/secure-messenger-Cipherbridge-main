# AI log

What the AI did, which files it touched, and what was verified. Newest first.

## 2026-12-01: step 8 dry run and screenshots (Claude Code)
- Cloned `upgrades` into a temp folder, followed START-HERE (venv, requirements, .env from the example, run_demo.py
  --no-telegram on port 8005): suite 15/15 PASS, e2e_one_to_one / e2e_workspace / e2e_pwa pass, no stray files.
- Fixed: START-HERE attack count, empty FILE_STORAGE treated as local (storage.py), 1:1 test server address argument,
  chat.js ciphertext label mentions padding, DEMO fallback rows.
- Screenshots: 4 rendered from real outputs (suite run, DB rows, HTTP answers, Floci bucket) + 8 from the browser tests,
  in docs/screenshots/ with a README.
- Verified: repo suite 15/15 PASS and 1:1 browser test after the fixes. Human: not yet (recording, printing).

## 2026-12-01: step 11.6 installable app, docs, regression, merge (Claude Code)
- Installable app: `frontend/web/manifest.webmanifest`, `sw.js` (offline page only; never caches code/API/keys),
  `offline.html`, icons (PNG rendered from `icons/icon.svg` with Playwright), manifest link in `index.html`, registration
  in `web/js/app.js`, `build_miniapp.py` strips the manifest lines. New `scripts/browser-tests/e2e_pwa.py`.
- docs-writer agent: README, THREAT_MODEL, REPORT §7, DEMO 4b, VIVA Q14-21, PROTOCOL workspace section, "forward secrecy"
  wording removed. Claude: PROJECT-CONTEXT wording, README Python version, PROGRESS stale lines.
- Fixes: `storage.py` S3 bucket checked lazily (server starts with Floci down); attack 11 uploads real ciphertext.
- Verified: clean-DB regression with Floci: suite 15/15 PASS; e2e_one_to_one, e2e_workspace, e2e_pwa pass, no console
  errors; /tg/ 200; server starts with an unreachable S3 endpoint. 11.5 skipped with the user's agreement.
- Human: user agreed to the plan; install-as-app not yet tried by hand.

## 2026-11-29: step 11.4 metadata pack (Claude Code)
- crypto.js: text padding (`pad` in the signed header, libsodium pad/unpad, 256 B), file padding (64 KB, AD "sm2-file-v2",
  v1 files still open). chat.js/workspace.js set `pad`. database.py/routes.py: v2 1:1 times rounded to the hour.
  main.py: uvicorn access log off. run_demo.py: tunnel error lines without URL paths. workspace.js/app.css: image stamp
  readable on thin images, one full stamp across the middle, click to zoom.
- Attack 15 `attacks/test_metadata.py`; crypto_helper reads input from stdin (Windows command-line limit), legacy file builder.
- Verified: suite 15/15 PASS on temp servers; attack 15 fails 6 checks on the old code; both browser tests pass
  (also with a 1200x110 image); crypto-auditor + security-reviewer: no critical/high, low findings fixed.
- Human: user opened images in a channel and reported the thin-image stamp problem (fixed).
- Kept on purpose: exact `expires_at` for timer messages (documented in THREAT_MODEL/PROTOCOL).

## 2026-11-29: step 11.3 Floci check (Claude Code)
- Started the Floci container (`floci/floci:latest`, port 4566) with Docker; installed requirements (boto3 was missing in .venv).
- User added the S3 settings to `secrets\.env` and started the server.
- Verified: suite 14/14 PASS; boto3 listing shows bucket `secure-messenger-files` with 3 objects (written by attack 13).
- Files touched: plan/TASKS.md, plan/PROGRESS.md, plan/AI-LOG.md only. No code changes.

## 2026-11-29: step 11.3 encrypted files and leak marks (Claude Code)
- crypto.js (additive): encryptFile/decryptFile (XChaCha20-Poly1305, key per file, BLAKE2b hash of the blob),
  watermarkTag/addWatermark/readWatermark(s)/stripWatermark. workspace.js: paperclip upload (ciphertext only), file cards,
  image view with the viewer's name stamped on a canvas, download for other files, per-member invisible marks on every
  channel text, receiver accepts only its own mark, "Check a leaked text". api.js: raw byte uploads.
- storage.py: S3Storage (boto3 1.44.13) for Floci now / AWS later. Floci details checked and noted in docs/API-NOTES.md.
- Attacks 13 (steal stored files) and 14 (trace a leaked copy). client_sim waits out the sign-up limit instead of failing.
- Verified: suite 14/14 PASS on a temp server; browser test (image + name stamp, text-file download, leak traced to the
  right member, plus everything from 11.2) passes; old 1:1 browser test passes; security review findings fixed.
- Not verified yet: FILE_STORAGE=s3 against Floci (Docker Desktop not installed).

## 2026-11-29: step 11.2 workspace web UI (Claude Code)
- New `frontend/web/js/workspace.js`: sidebar Workspaces, create / join (code.tag) / invite / approve / remove, admin-signed
  member lists (rosters) with rollback and fork checks, encrypted workspace and channel names (workspace key handed out in
  sealed boxes inside the signed list), channel conversations sharing the chat pane, fan-out send, receive checks.
- `frontend/shared/crypto.js` (additive): deriveGroupMessageKey, signText/verifyText, sealToKey/openSealed, sealText/openText,
  verifyRoster, keyTag, hashText. `attacks/crypto_helper.js`: sign_text, verify_roster, key_tag, group_encrypt/decrypt.
- Small hooks in chat.js (exports loadPeer/contactStatus, delegates send/chip when a channel is open, hides "#" keys from
  the chat list, DLP note for channels), vault.js (ws, gout, gseen), index.html (sprite icons, two dialogs), app.css.
  Mini App page regenerated.
- New attack 12 `attacks/test_roster_forgery.py` (5 server tricks). Mutation check: fails with the signature check removed.
- Reviews: security-reviewer (2 medium fixed: URL ids, vanished channel) and crypto-auditor (1 high fixed: admin pinning).
- Verified: suite 12/12 PASS; browser test with 3 users (create, join, approve, channel, fan-out, reply, DLP block, remove,
  stale list retry, 1:1 next to channels) passes; old 1:1 browser test passes; no console errors except the expected 400
  from the stale-list retry.

## 2026-11-29: step 11.1 workspace backend (Claude Code)
- Safety net: tag `review-2026-11-28` on f71b38c (the presented version), new branch `workspace`. `plan/IDEAS.md` (4 use cases),
  TASKS step 11 with sub-steps, DECISIONS (fan-out, signed rosters, no sender column, Floci now / AWS later).
- Contract first: "Workspaces and channels" section in `contracts/API.md`.
- New files only: `backend/app/workspace_db.py` (9 new tables, parameterised SQL, random ids, invite codes as SHA-256,
  hour-rounded times, channel messages without sender), `workspace_routes.py` (all `require_user`, same 404 for missing and
  not-a-member, rate limits, 10 MB streamed upload cap), `storage.py` (blobs next to the DB). `main.py`: 3 lines to create the
  tables and mount the router. 1:1 tables and routes untouched.
- New attack 11 `attacks/test_channel_removed_member.py` (+ runner entry and RESULTS paragraph).
- Verified: API smoke test of every new route (31 checks) and the full suite on a temp server: 11/11 PASS.

## 2026-11-27: docs and demo prep (Claude Code)
- `scripts/run_demo.py`: starts server, `cloudflared --protocol http2` and the bot; reads the tunnel address and passes it
  to the bot as MINIAPP_URL (env overrides .env), never reads or prints the token. Tested server-only mode and tunnel detection.
- `scripts/demo_seed.py`: plaintext v1 messages (card, OTP) for the "v1 falls" part. v2 accounts are not seeded because
  their keys must be made in the browser.
- Docs: THREAT_MODEL rewritten (11 adversaries, each linked to a test; limits incl. no forward secrecy, tunnel transport),
  new REPORT.md, DEMO.md (timed script + troubleshooting), VIVA.md (13 questions); README (threat table, tree, Windows and
  bash quickstart, launcher, "what each attack proves", limits); START-HERE (10 attacks).
- Corrected an old README claim that private keys are never in localStorage (they are, sealed under the password).
- Dry run: fresh clone of `upgrades` + its own database on another port: 10/10 PASS with no extra files.

## 2026-11-27: feat: new attack tests (Claude Code)
- `attacks/test_session_theft.py`: v1 reads an inbox with no session; v2 refuses a logged-out token, an expired one (expiry moved
  into the past in the SQLite file), a made-up one and the stored SHA-256 hash; checks the DB holds no raw token; dump endpoint 404.
- `attacks/test_xss.py`: v1 stores an `<img onerror>` sender name and draws it with innerHTML (script runs); v2 refuses HTML
  usernames, an HTML message arrives as plain text, and no HTML sink exists in v2/Mini App/landing code (static scan).
  Checked that adding an innerHTML line to `frontend/web/js` turns the test red.
- Runner, RESULTS commentary and README updated. Suite 10/10 PASS on a test server with its own database.

## 2026-11-27: step 5 checked on a real phone, phone layout fix (Claude Code)
- **User check:** bot created with BotFather (inline mode on), tunnel via `cloudflared --protocol http2` (QUIC blocked on their
  network), Mini App opened in Telegram, safety numbers matched between the Mini App and the web app, a sealed message sent through
  WhatsApp opened in the web app as the other user. Step 5 ticked.
- **Fix:** auto-sized grid tracks grew to the textarea width and pushed Send / the trust chip off phone screens. Tracks pinned to the
  screen width, long words wrap, compact composer and dialogs under 480px. Checked with Playwright at 320/360/412 px; desktop test 8/8.
- **Plan:** added step 9 (public deployment) and the smoother-Telegram ideas to PROGRESS "Ideas / later".

## 2026-11-27: feat: CipherBridge Telegram bot and Mini App (Claude Code)
- **Checked first:** the initData rules on core.telegram.org/bots/webapps (secret key = HMAC-SHA256 of the bot token keyed with
  "WebAppData"; every field except `hash`, sorted, `key=value`, joined with newlines; `signature` stays in) and the
  python-telegram-bot 22.8 signatures in the installed package.
- **Backend:** `telegram_auth.py` (validator + a signer used only by tests), `POST /api/tg/auth` (creates `tg_<id>` on first login),
  `POST /api/tg/share` (only 🔒SM2 text, only tg_ accounts, never passes the token-bearing URL into errors), `tg_` names reserved in
  v2 register, v1 register and login, `/tg` static mount, new rate limiters.
- **Bot:** `backend/bot/bot.py`: /start with the Mini App button, sets the menu button, Decrypt button for forwarded 🔒SM2 text
  (opens `/tg/?m=...`), inline-mode button, warns against sending readable text. httpx logging muted so the token never hits a log.
- **Frontend:** the Mini App is the v2 client: `scripts/build_miniapp.py` generates `frontend/telegram-miniapp/index.html` from
  `frontend/web/index.html` with a Telegram sign-in + PIN block (`auth.html`); `app.js` there handles login/PIN and imports `/v2/js/*`.
  `chat.js` got Seal for Telegram and Open a 🔒SM2 message (both in the web app too), `sm2.js` holds the format; the inbox refuses
  `channel` envelopes and the paste box requires `channel: "telegram"`; tamper check before the replay check.
- **Attacks:** `test_telegram_auth.py` (forged/missing/odd hash, edited user id, expired, future, repeated field, non-number id, live
  server refuses, tg_ names blocked, share endpoint 401/403) and `test_telegram_view.py` (no plaintext in the Telegram text, other keys
  can't open it, edited text/header fail, second open is a replay, cut-off copy refused). Both go red when the validator is weakened.
- **Verified:** suite 8/8 PASS on a test server with a made-up bot token; Mini App browser test with a stubbed Telegram script
  (outside-Telegram hint, PIN create/mismatch/wrong PIN, seal, share link, open in the web app, replay, tamper, wrong recipient,
  inbox delivery, `?m=` link, dark theme, sensitive refused) and the web regression test, no console errors.
- **Human check needed:** real bot token + cloudflared tunnel, then the steps in README "CipherBridge: Telegram Setup".

## 2026-11-27: fix: messages lost with the same account open in two tabs; landing polish (Claude Code)
- **Bug (reported by the user):** a message sent to `harshitt` never showed up. The DB showed it had been delivered and deleted,
  and `harshitt` had overlapping sessions. Reproduced with Playwright: tab B received and stored the message and deleted it from the
  server; the older tab A still had its stale vault in memory and overwrote it on its next save (opening a chat).
- **Fix:** `vault.js` keeps a version number and refuses to overwrite a newer copy (the stale tab signs out instead);
  `chat.js` writes the message to the vault *before* deleting it from the server; `app.js` uses a BroadcastChannel so the newest
  tab for an account wins and older tabs sign out (and end their server session). Chats with held/unread messages now show in the list.
- **Landing:** header links, tighter headline, "How a message travels" 4-step sequence.
- **Verified:** suite 6/6 PASS; two-user browser run (8 steps) with no console errors; the two-tab repro now keeps the message,
  also with BroadcastChannel disabled (version check alone).

## 2026-11-27: feat: redesigned v2 client with persisted keys and key-change warning (Claude Code)
- **Did:** built a clickable design preview first; the user approved it. Then: `frontend/shared/ui.css` (design system),
  new `frontend/web/index.html` + `app.css` + `js/{app,chat,vault,api,dom}.js` (old `app.js`/`style.css` removed),
  `crypto.js` additions (`sealLocal`/`openLocal` XChaCha20-Poly1305, `exportKeys`/`importKeys`) and honest comments,
  trust-on-first-use in the web client and in `attacks/client_sim.py`, real server-side key swap in `test_mitm_key_swap.py`,
  landing page `frontend/landing/index.html` served at `/`, wording fixes in README/PROTOCOL/THREAT_MODEL, frontend docs.
- **Verified:** suite 6/6 PASS; the MITM test fails with TOFU disabled ("undetected") and passes with it. Node round-trip test
  of sealLocal/openLocal (wrong password rejected). Playwright + Edge two-user run, 8 steps, no console errors.
  Screenshots checked for light, dark and phone width.
- **Human check needed:** two browsers on `/v2/`, the key-change flow with a private window, and the home page at `/`.

## 2026-11-27: feat: argon2id login, sessions and access control (Claude Code)
- **Did:** new `backend/app/auth.py` (Argon2id via PyNaCl, dummy-hash timing equaliser, token_urlsafe sessions stored as SHA-256,
  `require_user`, in-memory rate limiter). `database.py`: `password_hash` column migration, `sessions` table, TTL now a `?` parameter.
  `routes.py`: v2 routes authenticated, sender/key owner from the session, 403/404 ownership checks, dump behind `LAB_MODE=1`,
  v1 moved to `/api/v1` and blocked from touching v2 accounts. v2 client: register/login/logout, Bearer token in memory,
  all `innerHTML` replaced. v1 client: URL paths only. Attacks: client_sim uses tokens and reads the DB file for the breach
  simulation; new `test_unauthorized_access.py`. Contract, examples, `.env.example`, `docs/API-NOTES.md` updated.
- **Verified:** suite 6/6 PASS on a fresh server and on the user's restarted server. The new test failed against the old server.
  `/api/dump/messages` -> 404, `/api/users` without token -> 401, short password -> 422.
- **Human check:** the user registered and logged in two accounts in `/v2/` and confirmed it works.

## 2026-11-27: chore: team folder structure (Claude Code)
- **Did:** used `git mv` to move `server/` to `backend/app/` (`app.py` became `main.py`), `client_v2/` to `frontend/web/`,
  `client_v1/` to `frontend/legacy-insecure/`, and crypto.js, dlp.js and vendor/libsodium.js to `frontend/shared/`.
  Fixed the static mounts (`/v1`, `/v2`, the new `/shared`), the v2 script tags, the default DB path (`backend/data/`),
  the `attacks/crypto_helper.js` requires, the runner start command (`backend.app.main:app`, with `cwd` set to the repo root) and the README.
  Added secrets/.env loading via python-dotenv. Added `.claude/` (settings, 3 hooks, 6 agents, 7 commands, 5 skills),
  `secrets/`, `plan/`, `contracts/`, `prompts/`, `scripts/` and the CLAUDE.md, AGENTS.md and START-HERE.md files.
- **Bug fixed:** the runner wrote RESULTS.md with the cp1252 codec, which crashed on emoji and truncated the file. It now uses UTF-8.
- **Verified:** `/`, `/v1/`, `/v2/`, `/shared/crypto.js`, `/shared/dlp.js` and `/shared/vendor/libsodium.js` all return 200.
  `python attacks/run_all_attacks.py` gives 5/5 PASS. Hooks were tested with sample stdin: the guard blocks a fake bot token and overclaiming
  words, skips docs/, and exits 0 on garbage input. plan-sync exits 0 when `stop_hook_active` is set.
- **Human check needed:** open `/v2/` in two tabs and do the Alice/Bob walkthrough in the README.
- **2026-12-28 (steps 12.2, 12.3):** Claude built the chosen design and the curtain in the web app and Mini App, and wrote `e2e_curtain.py`.
  Checked with the attack suite, 8 browser tests and screenshots at laptop and phone width. **Human check needed:** two browsers, one phone, the Mini App.
- **2026-12-28 (steps 12.4, 12.5):** Claude built the "Try to break it" page, replies, reactions and attack 20, and started two review agents.
  **Human check needed:** react and reply between two browsers and on a phone; try all four attacks on `/v2/lab/`.
