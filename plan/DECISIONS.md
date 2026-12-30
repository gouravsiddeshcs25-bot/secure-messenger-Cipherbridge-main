# Decisions

Format: date, decision, why, alternatives considered.

- **2026-11-27: Team layout with backend/ and frontend/ split.** Two people can work in parallel, and each half has its own CLAUDE.md.
  Moves were done with `git mv` to keep history. Alternative: keep `server/` and `client_v*/`, rejected because it mixes concerns.
- **2026-11-27: Shared crypto in `frontend/shared/`, served at `/shared/`.** v2, the future Mini App and the attack suite
  (`attacks/crypto_helper.js`) all use the same `crypto.js`, so there is one implementation to audit.
- **2026-11-27: URLs `/v1/` and `/v2/` unchanged.** Demos, docs and tests depend on them.
- **2026-11-27: DB in `backend/data/` (git-ignored), with the `MESSENGER_DB_PATH` override kept.** Runtime data stays out of git.
- **2026-11-27: Secrets only in `secrets/.env`, loaded by python-dotenv in `backend/app/main.py`.** Claude is denied
  Read/Edit on `secrets/**`, and guard.mjs blocks token patterns in code.
- **2026-11-27: guard.mjs exempts `frontend/legacy-insecure/` from the innerHTML check.** v1 is deliberately insecure.
  v2's existing innerHTML uses stay as they are for now and are fixed in step 4.
- **2026-11-27: Python packages are `backend/` and `backend/app/` (with `__init__.py`).** The server starts with
  `python -m uvicorn backend.app.main:app` from the repo root.
- **2026-11-29: Next direction = Campus Secure Workspace (TASKS step 11).** Answers the teacher's "how is it useful?" with a
  real campus problem (exam papers and marks shared on WhatsApp/Drive). Alternatives (anonymous complaints, keyboard, clinic)
  kept in `plan/IDEAS.md`. Built on branch `workspace`; tag `review-2026-11-28` is the restore point; additive-only changes.
- **2026-11-29: Channel messages use fan-out over the existing pairwise keys.** Each message is encrypted once per member,
  reusing the tested 1:1 envelope, signatures and TOFU. Group messages use their own key context and counters, so 1:1 counters,
  replay checks and keys are untouched. Fine up to ~50 members; Sender Keys / MLS are future work.
- **2026-11-29: Member lists are signed by the workspace admin.** The server stores and serves the signed roster but can't
  change it: clients only encrypt to members listed (with their identity keys) in a roster signed by the admin key they trust.
  New members join with an invite code, then wait for the admin's app to approve and re-sign.
- **2026-11-29: Separate `channel_messages` table without a sender column.** The server checks the sender's session at upload
  time but doesn't store who sent it (metadata minimisation, and the base for sealed sender). The 1:1 `messages` table is unchanged.
- **2026-11-29: Floci now, real AWS later.** File storage has a local-disk backend and an S3 backend tested against Floci;
  the real AWS free tier comes with the public launch by changing only the endpoint.
- **2026-11-29: The admin key is pinned from the invite code, not from the server.** Invite codes are `code.tag`: the server
  only sees `code`; `tag` is the first 16 base64url characters of BLAKE2b(admin identity key). A new member's app accepts the
  admin only if the key matches the tag (or the admin's safety number was verified by hand), then pins (admin, key).
  Found by the crypto audit; alternative (plain trust on first use) let a malicious server name its own admin.
- **2026-11-29: Not done in 11.2, documented as limits:** no workspace-key rotation on removal (names can't be re-encrypted
  without a rename route), no per-direction keys (pre-existing in 1:1 too; random nonces keep it safe), server can freeze lists.
- **2026-12-28: "Clean chat" is the final design.** One list for chats and channels (no left bar), quiet colours, green/amber/red only
  for security states. The four signs per chat come from the safety number but there are only 43,680 combinations, so the app calls
  them a quick hint; the 24-digit number stays the real check.
- **2026-12-28: The planned "Server view" switch became a draggable curtain.** It shows only what this browser already has (nothing
  new is asked from the server), and never the text of a sensitive message.
- **2026-12-28: Replies and reactions live inside the encrypted body.** No new endpoint or column, so the server can't tell them from
  messages. Quotes send only an id and are looked up in the receiver's own history, so nobody can fake a quote.
