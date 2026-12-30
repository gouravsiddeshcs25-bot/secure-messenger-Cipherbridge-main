# Progress

## Current state
- Branch: `workspace` (step 11), to be merged into `upgrades`
- Step 3 (A) done: Argon2id accounts, hashed session tokens, `require_user`, ownership checks, rate limits, dump behind `LAB_MODE=1`,
  v1 on `/api/v1` (can't touch v2 accounts).
- Step 4 (B) done together with a full frontend redesign:
  - New design system `frontend/shared/ui.css` (light + dark, tokens, SVG icon sprite, no emoji/gradients), approved by the user via a preview.
  - v2 rewritten as ES modules in `frontend/web/js/` (app, chat, vault, api, dom). Sidebar chats, user search, safety-number dialog,
    "How this message was protected" dialog, sensitive cards with countdown ring / reveal / burn, toasts and dialogs instead of alerts.
  - Keys persist per browser, sealed with Argon2id + XChaCha20-Poly1305 (`vault.js`); contacts, counters and history too.
  - Trust on first use: key change -> red banner, sending blocked, incoming held until the user reviews; "Verified" only after confirming.
  - Home page at `/` (`frontend/landing/index.html`).
  - Honest wording: "per-message keys", not forward secrecy; nonce is 12 bytes.
- Step 5 (C) done, checked by the user on a real phone (2026-11-27): `/api/tg/auth` (initData HMAC check), `/api/tg/share`, bot in `backend/bot/bot.py`,
  Mini App at `/tg/` = the v2 client signed in through Telegram with a PIN. "Seal for Telegram" / "Open a 🔒SM2 message" in both apps.
  Real run: sealed in the Mini App, sent through WhatsApp, opened in the web app as another user; safety numbers matched.
- Phone layout fixed (chat no longer runs off the right edge; checked at 320/360/412 px).
- Step 6 done: attack suite **10/10 PASS**. New: Reuse old/stolen session (`test_session_theft.py`: logout, expiry, made-up token,
  stolen hash, dump endpoint locked) and Script injection (`test_xss.py`: HTML names refused, no HTML sinks in v2/Mini App code;
  a code check, not a real-browser run). IDOR and brute force were already in `test_unauthorized_access.py`. Earlier: 8/8. MITM test now does a real server-side key swap after first contact.
- Browser end-to-end check (Playwright + Edge, two users): register, chat both ways, verify, reload keeps history,
  sensitive reveal/burn, key change blocks sending, accept and deliver again. No console errors.

## Last checkpoint
- 2026-12-01 · `upgrades` · docs: step 8 clean-clone dry run + screenshots. Clean clone 15/15 PASS, 3 browser tests pass; repo 15/15 PASS.
- 2026-12-01 · `workspace` → `upgrades` · docs: step 11 docs + storage starts without Floci + attack 11 real ciphertext. Suite 15/15 PASS, 3 browser tests pass.
- 2026-12-01 · `workspace` · feat: installable app (manifest, offline-only service worker). Suite 15/15 PASS.
- 2026-11-29 · `workspace` · feat: 11.4 metadata pack (padding, rough times, no access log) + attack 15 + image stamp fix. Suite 15/15 PASS.
- 2026-11-29 · `workspace` · 11.3 ticked: Floci verified (FILE_STORAGE=s3). Suite 14/14 PASS; bucket `secure-messenger-files` holds 3 ciphertext objects.
- 2026-11-27 · `upgrades` · docs: report, demo script, viva answers; launcher. Suite 10/10 PASS (also from a clean clone).
- 2026-11-27 · `upgrades` · feat: new attack tests (session reuse, XSS). Suite 10/10 PASS.
- 2026-11-27 · `upgrades` · step 5 ticked after the phone check, phone layout fix. Suite 8/8 PASS.
- 2026-11-27 · `upgrades` · feat: CipherBridge Telegram bot and Mini App. Suite 8/8 PASS (step 5 not ticked until tested in real Telegram).
- 2026-11-27 · `upgrades` · fix: two-tab message loss + landing polish. Suite 6/6 PASS.
- 2026-11-27 · `upgrades` · feat: redesigned v2 client with persisted keys and key-change warning. Suite 6/6 PASS.

## Next step
Step 11 (Campus Secure Workspace) started 2026-11-29 on branch `workspace` (restore point: tag `review-2026-11-28`).
Current sub-step: 11.1 contract + backend. Plan and reasons: `plan/IDEAS.md`, DECISIONS 2026-11-29.
- 11.1 backend written: `backend/app/workspace_db.py` (new tables only), `workspace_routes.py` (workspaces, invites, signed rosters,
  channels, channel inbox without sender, encrypted file upload/download), `storage.py` (local blobs next to the DB; S3/Floci in 11.3).
  Contract section "Workspaces and channels" in `contracts/API.md`. New attack 11 (removed member / outsider locked out).
  Suite on a temp server: **11/11 PASS** (old 10 unchanged). No UI yet: next is 11.2 (workspace.js, signed roster, fan-out).
  Security review fixes: removal bans the user and cancels invite codes; caps on workspaces (20/admin), channels (100),
  members (200), unread channel messages (1000 per person), 1 MB per send, 200 MB files per channel; atomic invite redemption;
  upload disk write off the event loop. Later: delete blobs when a channel/workspace is deleted (no delete route yet).
- 11.2 done: `frontend/web/js/workspace.js` (sidebar Workspaces, create/join/invite/approve/remove,
  admin-signed member lists, encrypted names, fan-out send, receive with roster + key + replay checks), small hooks in
  `chat.js`/`vault.js`/`index.html`/`app.css`, new crypto.js helpers (group key context, signText/verifyText, sealed box,
  sealText/openText, verifyRoster). Attack 12 (server adds fake member, 4 tricks). Suite 12/12 PASS; browser test with
  3 users passes; old 1:1 browser test passes; mutation check: attack 12 fails if the roster signature check is removed.
  Frontend review fixed: ids from the server are format-checked and URL-encoded; a vanished channel restores the 1:1
  buttons; the trust chip resets when leaving a channel; the sensitive toggle never carries into a channel; one reload per
  poll for unknown channels; sender timestamps must be numbers.
  Crypto audit fixed: the admin key is pinned without trusting the server (invite code is "code.tag" with a tag of the admin's
  key, or a verified safety number); a different admin/key later blocks the workspace; same-version-but-different member
  lists are refused; channel names are decrypted only after their list checks out; honest wording in comments and UI.
  Attack 12 now also covers "server names a fake admin". Suite 12/12 PASS, both browser tests pass.
  Known limits (documented, not fixed): the workspace key isn't changed on removal; a server can freeze or withhold lists;
  1:1 and channel keys are the same in both directions of a pair (random nonces keep this safe; per-direction keys = later).
- 11.3 done (Floci run verified 2026-11-29: suite 14/14 PASS with FILE_STORAGE=s3, 3 ciphertext objects in the bucket): encrypted files in channels (paperclip; XChaCha20-Poly1305 per file, only ciphertext uploaded, key +
  BLAKE2b hash inside each member's envelope); images open on a canvas with the viewer's name stamped across them; other
  files download as plain bytes (no watermark); every channel text gets an invisible per-member mark, and "Check a leaked text"
  names whose copy it was. `storage.py` has an S3 backend for Floci/AWS (boto3 pinned); tested against Floci on
  2026-11-29. Attacks 13 (stored files) and 14 (leak trace). Tests now wait out the sign-up rate limit
  (30/min) instead of failing. Suite 14/14 PASS; browser test incl. image, download and leak check passes; old 1:1 test passes.
  Review fixes: a received text must carry exactly one mark and it must be the receiver's own (stops framing); leak check
  says "evidence, not proof" and also knows past members; marks use their own subkey; only exact mark sequences are
  stripped; file names lose direction-changing characters; programs/scripts ask before saving; images over 40 MP refused;
  file size checked; S3 bucket errors no longer hidden, new real-AWS buckets get public-access block + encryption at rest.

- 11.4 done 2026-11-29 (user opened images in channels by hand; image viewer then improved: stamp size follows the
  shorter side, one full straight stamp across the middle of every image, click to zoom): texts padded to 256-byte
  blocks (`pad` in the signed header, libsodium pad/unpad), files to 64 KB (AD "sm2-file-v2", v1 files still open),
  v2 1:1 times rounded to the hour, uvicorn access log (IPs) off in main.py. Attack 15 `test_metadata.py`; helper input
  now via stdin (padded files are too long for a Windows command line). Suite 15/15 PASS on a temp server; attack 15
  fails 6 checks on the old code; both browser tests pass. Docs: PROTOCOL "Size padding", THREAT_MODEL limit 4.
  Reviews (crypto + security): no critical/high. Fixed: BAD_HEADER keeps its own error, padded file buffer wiped,
  honest comments, tunnel error lines no longer print URL paths; attack 15 now also checks old v1 files open and a
  changed padded file is refused (no fallback). Kept on purpose + documented: exact `expires_at` for timer messages
  (deletes on time, but reveals send time). Accepted: dedup key id@hour could skip a message after a DB reset in the
  same hour (lab only).
- 11.5 sealed sender skipped (2026-12-01, user agreed): it needs an unauthenticated send route (against rule 6) and the
  server would still see the logged-in browser, IP and time. Goes under future work in the report.
- 11.6 part 1 done 2026-12-01: installable app at /v2/ (manifest, icons, service worker that only serves an offline page
  and never caches code/API/keys; Mini App excluded). New browser test `e2e_pwa.py` (6 steps) passes; 1:1 and workspace
  tests pass (1:1 had one timing failure in 5 runs, not reproduced); suite 15/15 PASS.
- 11.6 done 2026-12-01 (step 11 complete): docs updated by docs-writer (README features/architecture/Floci/install/15-row
  results/limits; THREAT_MODEL workspace STRIDE + limits 10-15; REPORT section 7; DEMO part 4b; VIVA Q14-21; PROTOCOL
  "Workspaces and channels"; no "forward secrecy" left outside the banned-words list). Fixes: server starts even if
  Floci/S3 is down (bucket checked on first file use); attack 11 uploads real ciphertext instead of dummy bytes.
  Full regression on a clean DB with Floci: suite 15/15 PASS, all 3 browser tests pass, /tg/ loads. Merged into `upgrades`.
  Open (not checked in code): receivers carry but don't check `header.group.rv` (list version a message was sent with).

Presentation on 2026-11-28: `python scripts\run_demo.py`, then follow `docs/DEMO.md`. User still to do: one rehearsal,
a screen recording as backup, print `docs/RESULTS.md`. After the presentation: step 9 (public deployment).

## Known issues
- In-memory rate limiter resets on restart; behind cloudflared all users share one IP (per-username login limit still protects accounts).
- Keys live in one browser. Signing in on another browser makes new keys (with a warning), and contacts see "key changed".
- Sensitive messages not opened before a reload are lost on this device (they still expire on the server).
- The cloudflared quick-tunnel address changes on every restart (`run_demo.py` passes the new one to the bot). Browser storage is
  per address, so the Mini App on the phone loses its vault and asks for a new PIN = new keys; contacts see "key changed".
  Real fix: a fixed address (own domain + named tunnel, or the public deployment in step 9).
  QUIC (UDP) is blocked on the user's network: use `--protocol http2`.
- A copied initData string works for up to 1 hour (documented in THREAT_MODEL).
- Only one tab per account at a time: opening a second tab signs the first one out (by design, keeps the vault consistent).

- 2026-12-28 step 12 started (plan/STEP-12.md). 12.1: three clickable design samples in `design/mockups/` (sealed.html, night.html,
  campus.html; fake data, not committed, OFL fonts stored locally). Clicked through in Edge, no page errors. App code not touched.
  User asked for something more minimal, as easy as WhatsApp: 4th sample `clean.html` (one list for chats and channels, security in the
  contact panel, one accent colour).
  User likes `clean.html`; v2 adds: a sign-in page with a live 'you write / server gets / Bob reads' demo, drafts, message search,
  new-message line, emoji panel, new-chat screen, and two touches of our own: the curtain (drag to see the server's copy; replaces
  the Server view switch) and a chat background drawn from the safety number (an extra hint, never a replacement for comparing it).
  Next: the user picks a look, then tag `before-redesign` and start 12.2.
  v3 (28 Dec, still a sample): each chat has four named signs picked from the safety number (Plane, Moon, Bell...), an
  interactive server side behind the curtain (Who / When / Size / Words), 'Be the attacker' on the sign-in page, pinning.
  Click-through checks pass. Waiting for the user's final OK before 12.2.

## Ideas / later
- One-tap "Open" button under every sealed Telegram message: the server keeps the sealed text under a short id (still only
  ciphertext), the button opens the Mini App with that id and decrypts on the receiver's phone. No forwarding or pasting.
- Seal from inside any chat: `@botname` -> Seal a message -> the sealed text is posted back into that same chat.
  The text is still typed in the Mini App, never in Telegram's own box (an inline query reaches Telegram and the bot as plaintext).
- Bigger: an Android keyboard or a browser extension (WhatsApp Web / Telegram Web) that seals before the app sees the text.
- Public deployment (TASKS step 9): an always-on host (Render/Railway/Fly), not Vercel; v1 and lab endpoints off.

## Handoff
2026-12-01, step 11 finished and merged into `upgrades` (work continues on `upgrades`). Nothing pushed.
- Floci: `docker start floci` before the server (start Docker Desktop first). If Floci is down the server still starts,
  only file upload/download fail.
- Step 8 (Claude's part) done 2026-12-01: clean clone of `upgrades` set up from START-HERE only: 15/15 PASS and all 3
  browser tests pass. Found + fixed: START-HERE still said 10 attacks; an empty `FILE_STORAGE=` now means local disk;
  1:1 browser test takes an optional server address; "How this message was protected" mentions padding.
  12 screenshots in `docs/screenshots/` (real outputs; index in its README); DEMO points to them as a fallback.
  User still to do: rehearsal + screen recording, print RESULTS.md, 2 hand screenshots (Telegram Web + Mini App, installed app).
  User to add to `secrets/.env.example` (Claude can't edit secrets/): the 6 optional S3/Floci keys from docs/API-NOTES.md, empty.
- Next: step 9 (public deployment), then step 10 (email + reset). Push only when the user asks.
Tip for testing: use separate Chrome profiles or browsers, not private windows (they delete keys when closed).

## Step 9 in progress (2026-12-03)
Decision: hosting on Render free (Docker, no disk), keep SQLite and back it up with Litestream into a Neon Object
Storage bucket (restore at start); NOT the Postgres port (650 lines of SQLite SQL, 4 attacks open the DB file).
Vercel rejected (read-only disk, no SQLite). Neon project + Render service created by the user (secrets only in
Render's settings page / a Notepad file outside the repo). Verified in docs: Neon storage is S3-compatible (path-style,
multipart, list, batch delete); encryption-config calls return 501 (our code ignores that); DeleteObject soft-deletes.
Added `scripts/check_s3.py` (user runs it; prints OK/FAIL only). Next: Litestream test in Docker, PUBLIC_MODE (no v1,
no lab pages), Telegram webhook route with secret header, Dockerfile/start.sh/render.yaml, attack 16, docs.
- 2026-12-03 code part of step 9 built (not committed/pushed yet): PUBLIC_MODE=1 drops /v1 + /api/v1, forces the lab dump
  off, hides the v1 link on the home page; rate limits use the last X-Forwarded-For entry in public mode; new
  `/api/tg/webhook` (secret header, constant-time compare, 1 MB cap) with the bot started inside the server and
  `setWebhook` on start-up; bot handlers shared via `register_handlers`. Dockerfile (python 3.12-slim, Litestream
  0.5.19, non-root user), start.sh (restore if missing, then `litestream replicate -exec uvicorn`), litestream.yml,
  .dockerignore (no secrets/tests/docs), .gitattributes LF for .sh. Attack 16 `test_public_mode.py`: suite 16/16 PASS;
  the lab server (no public mode) answers /v1/ and /api/v1 with 200, so attack 16's v2 checks fail there. Docker
  image built and run locally: /, /v2/, /tg/ 200; /v1, /api/v1, dump 404; v2 register 201; runs as uid 10001.
  Neon bucket check (`scripts/check_s3.py`, run by the user): head/put/get/list/delete all OK.
  NOT yet verified: Litestream restore from the Neon bucket (the user's key file was deleted) -> test it on Render:
  sign up, Manual Deploy/Restart, sign in again. Note: running `run_demo.py` on the laptop (polling) removes the
  public webhook; redeploy/restart on Render to set it again.
- 2026-12-03 security review of step 9: no critical/high. Fixed: webhook secret must be 32+ chars of [A-Za-z0-9_-]
  (else bot off), Content-Length checked before reading the body, /docs /redoc /openapi.json off in public mode
  (attack 16 checks it), dump hidden from the API map, Litestream download checked against the release sha256,
  app user can't write /app (only /data), menu button set in webhook mode (post_init called by hand), warning if the
  home page's v1 link pattern stops matching. Open (check on the live site): is the LAST X-Forwarded-For entry the real
  visitor on Render? Suite 16/16 PASS after the fixes.
- 2026-12-03 first Render deploy: image built, start failed: Litestream restore got 404 on ListObjectsV2 from Neon.
  Cause: Litestream only uses path-style addresses for providers it recognises (Floci worked because its address has
  a port); Neon needs path-style. Fix: `force-path-style: true` in litestream.yml. Proved on Floci: sign up in
  container A, stop it, fresh container B restores from the bucket and the same login works (200). start.sh now
  prints a clear error and stops (never starts empty) if the bucket can't be read.
- 2026-12-03 LIVE on Render (https://secure-messenger-cipherbridge.onrender.com): deploy worked after two fixes
  (Litestream path-style; then a wrong `AWS_ENDPOINT_URL_S3` value on Render, found with the [diag] lines). Verified
  live: /, /v2/, /tg/ 200; /v1/, /api/v1, dump, /docs, /openapi.json 404; fake webhook 401. User signed up, restarted the
  service and signed in again: the Neon backup restores the database.
  Live rate-limit test FAILED: 8 wrong logins in a row (fake header or none) were never limited, so per-address
  limits don't work behind Render (header contents unknown). Fix: X-Forwarded-For no longer read; public mode adds a
  per-username login limit (10/min) and a total sign-up limit (60/min). Attack 16 now sends 14 wrong logins with
  fake headers and needs a 429. Suite 16/16 PASS. README "Deploy online", THREAT_MODEL limits 6 and 16-19, API.md,
  results counts updated (README/START-HERE/DEMO/REPORT 16/16). Still to check by hand: bot /start + Mini App on the
  phone, two accounts chatting on the live site. Then tick step 9.
- 2026-12-03 STEP 9 DONE. Live: https://secure-messenger-cipherbridge.onrender.com (v2 /v2/, Mini App /tg/, bot webhook).
  Verified by hand by the user: sign-up, Render restart, sign-in again (Neon backup restores the DB); Mini App on the phone
  opens and unlocks with the PIN; laptop opens the live site. Live rate-limit re-test after the fix: 429s appear within 13
  wrong logins (per-username limit holds; per-address buckets are uneven behind Render's proxies). Suite 16/16 PASS.
  Not tested live (do before the demo): sealing in the Mini App and opening in the other account.
  Free plan sleeps after 15 min idle. Neon + Render keys live only on Render's settings page; the user deleted the Notepad key file.
  Handoff: render deploys are manual (auto-deploy off): push to `mine upgrades`, then Manual Deploy.
  Next: step 10 (email + forgot password), or finish the user's step 8 tasks (recording, printing, 2 screenshots).
- 2026-12-03 step 10a built (not committed yet, security review running): optional email at sign-up + envelope button
  (not in the Mini App), confirm link (24 h, once), "Forgot password?" -> reset link (30 min, once, only to a CONFIRMED
  email, same answer + speed for unknown emails via BackgroundTasks, link from APP_BASE_URL/MINIAPP_URL never Host),
  reset ends every session + "password changed" email. Tokens: token_urlsafe(32), SHA-256 hash stored, used flag,
  single-use UPDATE. mailer.py: Brevo API (BREVO_API_KEY, MAIL_FROM) or laptop outbox folder (never in public mode).
  Attack 17 test_password_reset.py: suite 17/17 PASS; fails on the previous commit. Browser test e2e_reset.py passes,
  e2e_one_to_one passes (1 timing flake, then 3 passes). Limit: reset gives new keys until 10b (recovery phrase).
  User to do later: Brevo account + sender + API key -> Render env BREVO_API_KEY, MAIL_FROM; add both (empty) to
  secrets/.env.example.
- 2026-12-03 10a security review: no critical/high. Fixed the 3 mediums + cheap lows: email change needs the current
  password (403) and warns the old confirmed inbox; confirm emails max 3/hour per address + 250 emails/day cap;
  forgot-password lookup moved after the answer (no timing gap); email change cancels open reset links; unique index on
  confirmed emails; tokens in the '#' part of links (never in server logs) + no-referrer. Attack 17 now also checks a
  stolen session can't change the email, the old inbox is warned, and the link uses '#'. Suite 17/17 PASS; browser tests
  e2e_reset (now also wrong password), e2e_one_to_one, e2e_pwa pass with no console errors. Accepted: global 30/min
  forgot limit, in-memory limiter keys.
- 2026-12-03 (night) 10a LIVE and confirmed by the user: Brevo key (Transactional email = All, everything else None, MCP key
  off) + MAIL_FROM on Render; confirmation/reset emails work on https://secure-messenger-cipherbridge.onrender.com.
  User to do: delete the old full-access Brevo key; add BREVO_API_KEY=, MAIL_FROM=, APP_BASE_URL= (empty) to secrets/.env.example.
  Handoff for tomorrow: start 10b (8-word recovery phrase so a reset keeps the keys; wordlist.js with a public 2048-word
  list, crypto.js phrase->key via Argon2id + XChaCha20, vault with one inner key locked twice, server stores only the
  recovery-locked copy, crypto-auditor must review, attack test). Plan was approved in chat; present file list first.
  Then: user's step 8 tasks (recording, printing, 2 screenshots), delete OneDrive key file, consider new Neon keys.
- 2026-12-04 step 10b built (not committed yet, crypto-auditor + security-reviewer running): 8-word recovery phrase (BIP-39
  English list, MIT, 88 bits, randombytes_uniform), Argon2id + XChaCha20-Poly1305 (AD "sm2-recovery-v1"), server stores only
  {salt, nonce, ciphertext} per user (PUT/GET /api/recovery, own copy, 4 KB cap, rate limits, Telegram accounts refused).
  UI: phrase dialog at sign-up (Copy/Download/Print, type back 2 words, Skip), shield button for existing accounts,
  restore dialog after a reset ("Make new keys instead" still there). Restored vault starts counters from the time
  (outFloor): without it Bob blocks Carol's new messages as replays (proved by turning it off). Attack 18 test_recovery.py:
  suite 18/18 PASS, fails on the previous commit. New browser test e2e_recovery (passes; fails without outFloor); the
  other 4 browser tests updated to skip the phrase dialog and pass. Docs: PROTOCOL "Recovery phrase", THREAT_MODEL 21, API.md.
  Limits: only keys recovered (not history/trust pins); whoever has the words has the keys; phrase is a JS string.
- 2026-12-04 10b reviews (crypto-auditor + security-reviewer): no critical/high. Applied: UI says saved contacts/verified
  ticks/old chats start empty after a restore, restore dialog shows when the copy was saved, attack 18 also checks a
  local-vault ciphertext is refused as a recovery copy (domain separation), comment reworded. Documented limits: stolen
  session can replace the copy, server can withhold/roll back the copy, device clock behind = replay blocks, TOFU pins
  lost. Not done (judged low): password on PUT /api/recovery, Argon2id MODERATE for the recovery key. Final run: suite
  18/18 PASS; browser tests recovery, reset, 1:1, pwa pass; workspace passed 14 of 15 runs, the one failure was a single
  400 in Bob's console that could not be reproduced or traced (13 runs with every HTTP answer logged were clean): rare
  timing quirk in that test, not caused by 10a/10b code.
- 2026-12-04 FINAL PASS docs: START-HERE, README, REPORT (new section 8: steps 9-10, attacks 16-18, live rate-limit finding,
  limits, future work), VIVA Q22-29, DEMO (live site is the main path, laptop the fallback, optional recovery part),
  PROJECT-CONTEXT, API-NOTES (verified vendor facts), new ARCHITECTURE.md (Mermaid), screenshots README counts -> 18.
  Checked against the code by Claude; Brevo key wording softened (not verified that it is restricted). 18/18 PASS.
  Clean-clone dry run: see the entry below once finished.
- 2026-12-04 FINAL PASS findings: (1) clean-clone dry run from START-HERE with a fresh venv: suite 18/18 PASS, recovery/reset/
  workspace/pwa browser tests pass. (2) The 1:1 browser test failed 5 of 8 runs, before step 10 too (commit 6664bdf: 3 of 8):
  a REAL multi-device bug, not only a test quirk: when Bob signs in on a new browser, his OLD browser (still open) polls the
  same inbox, can't open a message locked to the new keys, calls it a tamper failure and DELETES it from the server, so the
  new browser may never get it. Fix (chat.js `takenOverByAnotherBrowser`): before dropping an unreadable 1:1 message, ask the
  server which keys are published for the account; if they aren't ours, sign this browser out (event `sm-taken-over`, handled
  in web app.js and the Mini App) and leave the message. The test now sends while only the old browser polls: fails without
  the fix (2/2), passes with it (8/8). Suite 18/18 PASS, all 5 browser tests pass on a fresh server. Not covered: workspace
  channel messages (documented in THREAT_MODEL limit 9). Leftover: the dry-run server from the clone may still run on port 8000
  (Claude's command to stop it was denied): close it before the next run (or `Get-NetTCPConnection -LocalPort 8000`).
- 2026-12-05 live finding (user): harshit11 accepted tg_8548694678's new key (the Mini App on another device made new keys),
  then its first message was blocked as "replayed (number 1 was already used)" and deleted. Cause: only restored vaults
  started counters from the time; accepting a new key kept the old seen counter. Fix: every new vault starts counters from
  the time (vault.js), accepting a new key clears that contact's seen counter (chat.js; old envelopes can't open with the
  new keys anyway). Browser test e2e_one_to_one step 9 (new browser replies, no replay warning): fails 3/3 without the
  fix, passes 4/4 with it. Suite 18/18 PASS; reset, recovery, workspace, pwa browser tests pass. Also found: the user's
  installed app came from the LAPTOP server (account harshit_khetan104 is only in the local DB) -> reinstall from the live
  site. The 404 on GET /api/recovery for accounts with no copy shows as a console error in the browser (harmless).
- 2026-12-04 user finding: PDFs (and any non-image file) in channels downloaded with no name stamp. Fix (user chose
  "images + stamped PDFs"): channels accept only PNG/JPEG/GIF/WebP and PDF; refused on send and again on open (a modified
  app can't slip one in); PDFs must start with %PDF-, password-protected ones are refused; on open the viewer's name + time
  are stamped on every page (diagonal lines, middle line, footer) with vendored pdf-lib 1.17.1 (MIT, sha512 matched npm,
  loaded only on first PDF open) and saved as "<name> (<user>).pdf". Browser test e2e_workspace 7b: .txt refused, fake PDF
  refused, saved PDF contains "Copy for <user>" and the original text; fails on the previous commit, passes now (rendered
  page checked by eye). Suite 18/18 PASS, 1:1 + pwa browser tests pass. Docs: README limit 6, PROTOCOL, REPORT, THREAT_MODEL
  13, API-NOTES. Limit: a PDF editor can remove the stamp. Old non-image files already sent can no longer be opened.
  Audit (security-reviewer) found 5 more gaps of the same shape, waiting for the user's OK: 1:1 send has no rate limit /
  inbox cap (channels do); files never deleted (messages are); /api/tg/auth + register limited per proxy IP only in public
  mode; 1:1 rows store is_sensitive in the clear; 🔒SM2 replay list capped at 1000 and wiped on a new vault; Mini App PIN 6 vs
  password 8.
- 2026-12-04 audit fix 3 (Telegram + sign-up limits): /api/tg/auth checks the signature first; only bad signatures count
  against the address (30/min, and only bad requests get the 429); good ones are limited 10/min per Telegram account.
  PUBLIC_MODE sign-up: per-IP limit skipped (shared proxy), the 60/min total counts only real new accounts. Attack 16
  (test_public_mode) adds: 35 junk Telegram logins then a real one gets in; one account spamming gets 429; 35 failed
  sign-ups then a real sign-up works. Fails on the previous commit, passes now. Suite 18/18 PASS. Limit: a script making
  60 real accounts a minute still blocks sign-up for that minute (CAPTCHA = future work).
- 2026-12-04 audit fix 1 (1:1 flood): POST /api/messages now has the channel limits: 60/min per sender, 429 when the
  recipient has 1000 unexpired messages waiting; GET inbox returns at most 500 (v1 unchanged on purpose). New attack 19
  test_inbox_flood.py (fills the inbox to 995 directly in the DB to test the cap fast): fails on the previous commit,
  passes now. Suite 19/19 PASS, 1:1 browser test passes. Doc counts 18 -> 19 still to update after the remaining fixes.
- 2026-12-04 audit fix 2 (files never deleted): files expire after 30 days (rows + blobs purged on upload/download, before
  the 200 MB channel cap is checked) and the uploader can delete one (DELETE /api/files/{id} with the delete token from
  the upload; only its SHA-256 is stored, the uploader's name is not; wrong token = 404). App: "Delete" button on your
  own files, "Deleted from the server" afterwards, members see "file is gone". Attack 13 extended (token, other member
  can't delete, blob gone, 31-day-old file purged): fails on the previous commit, passes now. Browser test e2e_workspace
  deletes a PDF and checks the member can't open it. Suite 19/19 PASS. Also explained the "rare 400" in the workspace
  test: it is the server's expected "member list changed" answer in step 9b, which the app handles by reloading.
- 2026-12-04 audit fix 4 (readable "sensitive" flag): v2 POST /api/messages ignores is_sensitive and stores 0 (v1
  unchanged); the web app stops sending it (the flag is in the encrypted header). Attack 15 (metadata) checks no row
  has the mark even when an app sends it: fails on the previous commit, passes now. Honest limit added to THREAT_MODEL 4:
  the exact delete time still shows which messages have a timer (only sensitive ones do). THREAT_MODEL 6 and 17 updated
  for fixes 1-3.
- 2026-12-04 audit fix 5 (🔒SM2 replay memory): openSm2 refuses texts whose signed timestamp is over 30 days old or over
  an hour in the future; tgSeen keeps [number, time] for 30 days (old number-only entries migrate), max 5000 per contact
  with a time floor for dropped ones (was: last 1000 numbers, then forgotten). New browser test e2e_sm2.py (open once,
  replay blocked, a 31-day-old genuine text refused): fails on the previous commit, passes now. PROTOCOL updated with
  the limit: a new vault can open a genuine text from the last 30 days once more.
- 2026-12-04 audit fix 6 (Mini App PIN): new PINs need 8+ characters like the web password; existing 6-7 character
  PINs still unlock. New browser test e2e_miniapp_pin.py (own throwaway server with a made-up bot token, stand-in
  telegram-web-app.js with a signed initData): 6 refused, 8 creates keys. Fails on the previous commit, passes now.
- 2026-12-04 audit wrap-up: all 6 audit fixes + PDF fix committed. Final run on a fresh server: suite 19/19 PASS (RESULTS.md
  written by that run), browser tests one_to_one, reset, recovery, workspace (3 clean runs), pwa, sm2, miniapp_pin all
  pass. e2e_workspace allows the 2 HTTP errors it causes on purpose (deleted-file 404, member-list-changed 400) at the
  exact step. Docs: counts 18 -> 19 (README, START-HERE, DEMO, PROJECT-CONTEXT, REPORT, screenshots README), README and
  PROJECT-CONTEXT attack tables + row 19, REPORT new 8.8 "Final audit" table (future work is now 8.9).
  User to do: push, Render Manual Deploy, re-check live (channel PDF stamp + Delete button, Mini App), then step 8 items
  (recording, print RESULTS.md, 2 screenshots); the attack-table screenshot must be retaken (19 rows).
- 2026-12-04 LIVE: 3e374e4 deployed on Render and checked by the user (PDF stamp, file Delete, refused .txt, Mini App PIN):
  all working. Open: step 8 (user: recording, print RESULTS.md, screenshots incl. a new 19-row attack table).
- 2026-12-28 step 12.2 + 12.3: the "Clean chat" design is in the web app, home page and Mini App (no server, crypto or format change).
  New modules: look.js (colours, four signs, bubbles), hero.js (sign-in demo with real crypto.js and throwaway keys), curtain.js
  (drag the line: the same chat as our server had it, built from the real stored envelopes; tap one = one guessed key, refused).
  Channel messages now keep one sealed copy (last 50 per channel, max 8 KB each) for that view. New browser test e2e_curtain.
  Restore point: git tag `before-redesign`. Next: 12.4 Try-to-break-it page at /v2/lab/.
- 2026-12-28 LIVE: aad81a9 on Render (new design + curtain). After the first deploy browsers mixed old saved styles with the new page;
  fixed with `Cache-Control: no-cache` on all page files. All 17 live files compared with the commit: identical.
- 2026-12-28 steps 12.4 + 12.5 built and reviewed: `/v2/lab/` (four attacks by hand, real crypto.js and message.js), replies and
  reactions in 1:1 chats and channels (`frontend/shared/message.js`, `web/js/reply.js`, header field `fmt`), attack 20
  `test_reactions.py`, browser tests `e2e_replies` and `e2e_lab`. Crypto audit and security review done, findings fixed (see
  LESSONS). After the fixes: suite 20/20, all browser tests pass (11 with e2e_theme, after merging the light / dark button). Next: push to `mine upgrades`, Manual Deploy, live check.
  Still open in 12.6: new screenshots, presentation PDF.
- 2026-12-28 light / dark button: it was only inside You > settings, so the user couldn't find it. Now also on the home page, the
  sign-in page and above the chat list (`frontend/shared/theme.js`, loaded in <head> so there is no flash of the wrong
  colours). Not in the Mini App: Telegram picks the theme. New browser test e2e_theme. Suite 19/19 PASS. Next: the user picks a logo.
- 2026-12-28 new logo, picked by the user from five: the "talking lock" (padlock whose body is a speech bubble; dots = typing and a hidden
  password). One drawing for all pages: `frontend/shared/logo.svg`; browser tab: `web/icons/favicon.svg` (bigger dots); phone icons are drawn
  from `web/icons/icon.svg`. Suite 20/20 PASS; browser tests theme, pwa, lab, miniapp_pin, one_to_one pass. Older screenshots
  still show the old logo.
- 2026-12-28 easier to find: "Open a Telegram message" is back above the chat list (was in You > settings), and a workspace's admin has a
  "New channel" button under its channels (was only inside the Manage panel). Members are told only the admin can add channels.
  No server or crypto change. New browser test e2e_channels; channels, sm2, workspace, replies, theme, miniapp_pin pass. Suite 20/20.
