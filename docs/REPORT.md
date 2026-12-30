# Project Report: Secure Messenger and CipherBridge

## 1. Problem
Messengers usually protect messages on the wire. The weak spots are the places a message rests: the server's
database, the chat platform, a session token someone copied, and the person or device at the other end. We wanted to
show, with working code and repeatable attacks, what goes wrong in a naive messenger and what each defense stops.

The project has two clients on one server:
- **v1 (insecure target):** plaintext messages, no login, the server trusts every field it is sent. It is kept broken on purpose.
- **v2 (hardened):** end-to-end encryption in the browser, password accounts with sessions, keys kept on the device,
  a key-change warning, sensitive messages that expire. **CipherBridge** runs the same v2 client inside Telegram as a
  Mini App, and can seal a message into a `🔒SM2:` text that is safe to post in any chat (Telegram, WhatsApp).

## 2. Threat model (summary)
Full version with every adversary and the test that checks it: [THREAT_MODEL.md](THREAT_MODEL.md).

| Adversary | Defense in v2 |
| :--- | :--- |
| Someone in the middle (network or server) swapping keys | Signed keys, trust on first use, blocking key-change warning, safety numbers |
| Replay and tampering | Signed counters; ChaCha20-Poly1305 tag with the header as associated data; Ed25519 signature |
| Breached database | Only ciphertext, Argon2id password hashes, SHA-256 token hashes |
| Users without the right account; password guessing; stolen tokens | Session on every call, user from the token, ownership checks, 429 rate limit, logout and expiry |
| Script injection | Strict usernames, text only through `textContent` |
| Telegram reading chats; forged Telegram login | 🔒SM2 sealing on the phone; `initData` HMAC check with a 1-hour limit |
| Stolen device | Keys and history sealed with Argon2id + XChaCha20-Poly1305 under the password or PIN |

## 3. Design

### 3.1 Cryptography (libsodium only, no hand-made crypto)
Details and packet formats: [PROTOCOL.md](PROTOCOL.md).
- Each user has an **Ed25519** identity key (signing) and an **X25519** exchange key, made in the browser at sign-up.
  The public halves are signed and published; the private halves never leave the device.
- Two users get a shared secret with X25519. Each message key is derived from it and the message counter with
  `crypto_kdf_derive_from_key`, so every message has its own key (per-message keys, no Double Ratchet yet: stealing the shared secret exposes the
  whole conversation; see limits).
- Messages are encrypted with **ChaCha20-Poly1305** (random 12-byte nonce). The header (sender, recipient, counter,
  time, sensitive flags) is the associated data, and the sender signs header and ciphertext with Ed25519.
- The **safety number** is a BLAKE2b hash of both identity keys, shown as 6 groups of 4 digits.

### 3.2 Accounts and sessions (server)
- Passwords are hashed with **Argon2id** (PyNaCl). Unknown users and wrong passwords get the same answer, and a dummy
  hash keeps the timing the same.
- Login returns a random 32-byte token. The database stores only its **SHA-256 hash** and an expiry (24 h).
- Every v2 route takes the user from the token, never from the request body, and checks that the user owns what they touch.
- Login is limited to 5 tries per minute per IP and username (HTTP 429). On the public site the visitor's address can't be
  trusted, so logins are limited per username instead (section 8.4).

### 3.3 Keys on the device
The v2 client keeps a "vault" in browser storage: private keys, the identity key first seen for each contact,
counters and normal message history. It is sealed with **XChaCha20-Poly1305** under a key from **Argon2id** of the
password (in the Mini App: of a PIN of at least 8 characters; PINs made before the audit fix may be 6). Sensitive messages are never saved.

### 3.4 Trust on first use
The first identity key seen for a contact is remembered. If the server later hands out a different key, the chat
turns red, sending is blocked and incoming messages are held until the user reviews the change and compares safety
numbers again.

### 3.5 Sensitive messages
A sensitive message carries a time limit (30 s to 5 min), can be view-once, and can ask for the password again before
opening. The client shows a countdown, wipes the message key with `sodium.memzero` and deletes the envelope from the
server. The server also deletes expired envelopes. A client-side **DLP** check (card numbers with the Luhn check,
Aadhaar-like numbers, API keys) switches sensitive mode on by itself.

### 3.6 CipherBridge (Telegram)
- **Login:** the Mini App sends Telegram's signed `initData` to `/api/tg/auth`. The server recomputes Telegram's
  HMAC-SHA256 with a key derived from the bot token, compares in constant time, and refuses data older than one hour.
  Each Telegram user gets the reserved name `tg_<id>`, which can't be registered or used with a password.
- **Sealing:** the message is encrypted on the phone exactly like a v2 message, with `channel: "telegram"` in the signed
  header, and written as `🔒SM2:` + base64url. Telegram, the bot and our server see only that text.
- **Opening:** paste the text, or forward it to the bot and tap **Decrypt**. The client checks the recipient, the key,
  the signature and tag, and then that this copy was not opened before.
- The bot never encrypts or decrypts: it has no keys. Typing a message to the bot would send it to Telegram as plain
  text, which is why sealing happens inside the Mini App.

## 4. Attacks and results
Twenty attack modules in `attacks/` run each attack against v1 and v2 (`python attacks\run_all_attacks.py`).
Latest run (also in [RESULTS.md](RESULTS.md)): **20/20 PASS**. Attacks 11–15 belong to the workspace extension (section 7),
attacks 16–19 to public deployment, password reset, recovery and flooding (section 8), attack 20 to replies and reactions.

| Attack | v1 result | v2 result |
| :--- | :--- | :--- |
| MITM swaps keys | succeeds silently | key change detected |
| Replay captured message | accepted twice | rejected |
| Tamper with ciphertext | altered text shown | auth tag fails |
| Dump server database | plaintext readable | only ciphertext |
| Open expired message | still readable | key gone, undecryptable |
| Unauthorized access | all succeed | blocked (401/403/404/429) |
| Forged Telegram login | any name accepted | forged login rejected |
| Telegram reads the chat | Telegram reads it | only ciphertext, tamper caught |
| Reuse old/stolen session | no session needed | old/stolen token refused |
| Script injection (XSS) | script runs | shown as text |
| Removed member reads channel | outsider reads it | locked out (404) |
| Server adds fake member | fake member reads it | fake member refused |
| Steal stored files | plaintext readable | only ciphertext, tamper caught |
| Trace a leaked copy | can't tell who leaked | leaker identified |
| Server learns metadata | exact size and time | sizes padded, rough times |
| Attack the public site | v1 client and API open | v1, lab dump and fake webhook refused |
| Take over via reset link | account taken over | takeover blocked |
| Steal the recovery copy | plaintext readable | recovery copy protected |

How we know the tests are real:
- Each test must see v1 fail *and* v2 hold; a test that only checks v2 could pass for the wrong reason.
- We weakened the code on purpose and checked that the matching test turns red: removing the `initData` age check or the
  hash check, and adding an `innerHTML` line to the v2 code.
- The Telegram tests sign with a bot token made up inside the test, never the real one.
- Browser checks (Playwright) covered both clients: sign-up, chatting both ways, verification, reload keeping history,
  sensitive reveal and burn, key change blocking sending, the Mini App PIN flow, sealing and opening, phone widths.
- CipherBridge was also tried on a real phone: sealed in the Mini App, sent through WhatsApp, opened in the web app.

## 5. Limitations
Full list: [THREAT_MODEL.md, section 5](THREAT_MODEL.md#5-known-limits-honest-boundary).
1. **Per-message keys, no Double Ratchet yet:** message keys come from one long-term shared secret. Saved ciphertext
   plus a later-stolen private key reveals those messages.
2. **Trust in served code:** the web app and Mini App are JavaScript from our server; a compromised server could change it.
3. **Recipients can keep a copy:** expiry and view-once are enforced by the recipient's app; screenshots always work.
4. **Metadata:** the server and Telegram see who talks to whom and roughly when. Since step 11.4 sizes are padded
   and times rounded (section 7), which reduces this but doesn't remove it.
5. **Hosting and demo setup:** on the laptop it is plain http (and a Cloudflare quick tunnel for the phone); on the live site
   Render and Neon can see metadata, and rate limits are in memory (section 8.6).
6. **XSS check** is a code scan plus server checks, not an attack run in a real browser.
7. **One device per account:** keys live in one browser; another browser means new keys and a key-change warning.

## 6. Future work
1. **Double Ratchet** (as in Signal), so a key stolen today doesn't open old messages, and the chat recovers after a key leak.
2. **Smoother Telegram flow:** a one-tap **Open** button under every sealed message, and sealing straight back into the
   chat it was started from.
3. **Seal in any app:** an Android keyboard or a browser extension (WhatsApp Web, Telegram Web) that encrypts before the
   app sees the text.
4. **Content-Security-Policy header** and Subresource Integrity (the public deployment itself is done: section 8).
5. **Multi-device:** move keys to a second device safely (for example with a QR code).
6. **Post-quantum key agreement** (hybrid X25519 + ML-KEM-768) and **sealed sender** to hide who sent a message from
   the server (see 7.6 for why it was skipped in step 11).
7. **Workspace key rotation** when a member is removed, and separate keys for each direction of a pair (section 7.5).

## 7. Extension: Campus Secure Workspace (step 11)

### 7.1 Problem
After the first review the question was: "How would this actually be useful?" In colleges, exam papers, internal marks
and student data move through personal WhatsApp groups and shared drives. Leaks happen, the college has no control,
and team-chat providers such as Slack or Google Chat can read everything by default. An exam cell needs a team chat
where the server can't read the papers, a removed person loses access, and a leak can be traced.

### 7.2 Solution
- **Workspaces and channels.** The admin (for example the exam cell) creates a workspace and shares an invite code
  `code.tag`. The tag is a hash of the admin's identity key, so a new member's app can check the admin's key without
  trusting the server. The admin approves each person; the app then hands them the workspace key in a sealed box
  (`crypto_box_seal`). Workspace and channel names are encrypted with that key.
- **Signed member lists.** Every member list is signed by the admin's Ed25519 key and carries a version number. Apps
  refuse a list with a bad signature, an older version (rollback), or a different list with the same version (fork),
  and they check that each member's public keys match the signed list.
- **Fan-out.** A channel message is encrypted separately for each member with the existing pairwise keys (a separate
  KDF context, `GrpKey__`, so channel keys never equal 1:1 keys). The server stores channel messages without a sender
  and with the time rounded to the hour. Removed members are locked out by the server and get nothing new from the apps.
- **Encrypted files.** A file is encrypted on the device with XChaCha20-Poly1305 and its own random key; only the
  ciphertext is uploaded (to local disk, or to an S3 bucket: Floci, a local AWS emulator in Docker, now; real AWS
  later by changing the endpoint). The file key and a BLAKE2b hash of the stored blob travel inside each member's
  encrypted message.
- **Leak tracing.** Images open on a canvas with the viewer's name stamped across them (click to zoom). Every channel
  text carries an invisible per-member mark (zero-width characters encoding a tag keyed with the workspace key);
  "Check a leaked text" says whose copy it was, as evidence, not proof.
- **Less metadata.** Texts are padded to 256-byte blocks and files to 64 KB blocks (the padding flag is in the signed
  header); v2 times are stored rounded down to the hour; the server keeps no access log with IP addresses.
- **Installable app.** `/v2/` has a manifest and a service worker, so it can be installed on a laptop or phone. The
  service worker only shows an offline page and never caches code, API answers or keys.

### 7.3 Security testing
Each test runs the same attack against v1 and v2 and passes only if v1 breaks and v2 holds.
| # | Attack (file) | What the attacker tries |
| :- | :--- | :--- |
| 11 | `test_channel_removed_member.py` | A removed member (and an outsider) reads waiting and new messages, the member list and files, posts, and rejoins with an old or new invite code. |
| 12 | `test_roster_forgery.py` | The server adds Mallory to the signed list, replaces the list with one Mallory signed, swaps Cat's keys for Mallory's, serves an old list that still had Mallory, and names Mallory as admin to a new member. |
| 13 | `test_file_storage.py` | A thief reads a stored file (disk or S3 bucket), changes one byte, and swaps it for another file. |
| 14 | `test_leak_trace.py` | A member forwards a channel text, hoping every copy looks the same. |
| 15 | `test_metadata.py` | With the database and storage, the server tries to learn text lengths, file sizes, exact send times and IP addresses. |

We also checked that the tests can fail: attack 12 fails if the member-list signature check is removed, and attack 15
fails 6 checks on the code from before padding. Attack 13 passed with both storage types (local disk and Floci S3).
Browser tests (Playwright, three users) cover create, invite, approve, remove, channel messages, images, downloads and the leak check.

### 7.4 Results
From [RESULTS.md](RESULTS.md) (all PASS):
| Attack | v1 result | v2 result |
| :--- | :--- | :--- |
| Removed member reads channel | outsider reads it | locked out (404) |
| Server adds fake member | fake member reads it | fake member refused |
| Steal stored files | plaintext readable | only ciphertext, tamper caught |
| Trace a leaked copy | can't tell who leaked | leaker identified |
| Server learns metadata | exact size and time | sizes padded, rough times |

### 7.5 Limitations
Full list: [THREAT_MODEL.md, section 5](THREAT_MODEL.md#5-known-limits-honest-boundary), limits 4 and 10–15.
1. The workspace key isn't changed when a member is removed: they keep that key and the names they already saw.
2. The server can freeze or withhold member lists and messages (it can't forge a list), and sees who is in which channel.
3. Keys for a pair of users are the same in both directions (random nonces keep this safe).
4. Padding hides the exact size, not the size bucket. Timer messages keep an exact delete time (`expires_at`), which
   reveals when they were sent. The server still sees IP addresses while handling requests.
5. Leak tracing is evidence, not proof: every member holds the mark key, retyping removes the mark, and the visible
   stamp on a saved PDF can be removed with a PDF editor. Channels accept only images and PDFs.
6. Installing the app doesn't remove the need to trust the code our server sends.

### 7.6 Future work for workspaces
1. **Group key rotation on removal**, with a rename route so names can be re-encrypted under the new key.
2. **Sealed sender.** Planned as step 11.5 and skipped on purpose: it needs a send route without a login (against our
   rule that the sender always comes from the session), and the server would still see the logged-in browser, the IP
   address and the time, so it would hide little.
3. Per-direction keys, **Double Ratchet** and a **post-quantum hybrid** (X25519 + ML-KEM-768) for channels too.
4. Real AWS S3 at the public launch (only the endpoint and credentials change), and a delete route that also removes stored files.

## 8. Public deployment, email reset and recovery phrase (steps 9 and 10)

### 8.1 Problem
A demo that needs a laptop, a tunnel whose address changes (so the Mini App asks for a new PIN every time) and plain http
is not a product. And a messenger whose keys live only in one browser has a hard edge: a forgotten password means a lost
account. We wanted a fixed https address, a database that survives restarts, a password reset that does not give an
attacker an easy way in, and a way to keep the keys through a reset without trusting the server with them.

### 8.2 Deployment architecture (step 9, live since 2026-12-03)
Diagram: [ARCHITECTURE.md](ARCHITECTURE.md). Live site: https://secure-messenger-cipherbridge.onrender.com
- **Render** (free web service) builds the repo's `Dockerfile`. The container runs as a normal (non-root) user.
- **`PUBLIC_MODE=1`** removes everything that is only there for the lab: v1 (`/v1/`, `/api/v1`), the lab database dump and
  the `/docs` and `/openapi.json` pages all answer 404 (attack 16).
- **Telegram bot on a webhook** (`/api/tg/webhook`): Telegram calls us with a secret header (`X-Telegram-Bot-Api-Secret-Token`,
  32+ characters, compared in constant time); without it the route answers 401. The laptop demo (polling) and the public
  site (webhook) share one bot, so only one of them has the bot at a time.
- **SQLite + Litestream (v0.5.19, checksum-pinned):** Render's free disk is wiped on every restart, so Litestream copies each
  database change into a **Neon Object Storage** bucket about once a second and restores it when the server starts.
  A crash can lose roughly the last second of changes.
- **Encrypted files** go to the same bucket (`FILE_STORAGE=s3`; Neon is S3-compatible). Neon's delete is a soft delete, so a
  removed file may linger there as ciphertext.
- **Deploys are manual:** push to the private GitHub repository, then press Manual Deploy on Render.
- The free plan sleeps after 15 minutes idle; the first request then takes about a minute.

### 8.3 Email, confirmation and password reset (step 10a)
- Email is optional: at sign-up, or later through the envelope button (changing it needs the current password).
- A **confirm link** is valid for 24 hours and works once. **Forgot password?** sends a **reset link**, valid for 30 minutes,
  once, and only to a confirmed email. Unknown emails get the same answer at the same speed, so the form does not reveal
  who has an account.
- Tokens are `secrets.token_urlsafe(32)`, stored only as SHA-256 hashes. The link is built from a configured address, never
  from the `Host` header, and the token sits after `#` so it never reaches server logs.
- A reset ends **every** session and sends a "password changed" email.
- Mail goes through the Brevo API (the key lives only on Render's settings page, with the transactional-email permission only as the aim; 250 emails a day). On the laptop, mails are
  written to an outbox folder so the tests can read the links.
- Weak point, said plainly: whoever controls the user's email inbox can reset the password. The reset is exactly as strong
  as the email account. Mails from a Gmail sender may land in spam until the project has its own domain.

### 8.4 Finding from the live test: rate limits and the visitor's address
Before step 9 the login limit was 5 tries a minute per visitor address and username. On Render we sent 8 wrong logins in a row,
with a fake address header and with none, and **none was limited**: we could not confirm which address Render's proxy passes
on, and the header can be faked. **Fix:** on the public site we use no address at all. Logins are limited per username
(10 a minute, from anywhere) and sign-ups 60 a minute in total; attack 16 checks this. The price: someone can slow down a
victim's sign-in for a minute, and a very busy sign-up minute can be refused. We accepted that: it is the smaller harm.

### 8.5 Recovery phrase (step 10b)
- At sign-up the browser makes an **8-word phrase** from the standard BIP-39 English word list (2048 words, 88 bits, chosen
  with libsodium's `randombytes_uniform`), shown once.
- The private keys are locked with it (Argon2id + XChaCha20-Poly1305, associated data `sm2-recovery-v1`). The server stores only
  salt, nonce and ciphertext (`PUT/GET /api/recovery`, each user can reach only their own copy). The server cannot reset or
  recover your keys, because it never has the words.
- After a password reset the phrase restores the **same** keys, so contacts see no "key changed" warning. Without it, a reset
  makes new keys and every contact sees the red warning, which is also the signal that an account may have been taken over.
- Only the **keys** come back, not chat history, saved contacts or verified ticks. A restored vault starts its message counters
  from the current time, because otherwise contacts would reject new messages as replays.

### 8.6 Security testing for steps 9 and 10
| # | Attack (file) | What the attacker tries |
| :- | :--- | :--- |
| 16 | `test_public_mode.py` | Finds v1, `/api/v1`, the lab dump or the API docs on the public setup; sends a fake Telegram update without or with a wrong secret; guesses passwords with fake addresses. A throwaway server is started with `PUBLIC_MODE=1` and the bot token blanked. |
| 17 | `test_password_reset.py` | Guesses reset links, reuses used or expired links, fakes the `Host` header, resets an unconfirmed email, moves a confirmed email to a second account, probes whether an email has an account (answer and timing), and keeps using a stolen session after the reset. |
| 18 | `test_recovery.py` | Reads the database for keys or words, reads or replaces someone else's copy, uses a wrong or someone else's phrase, changes the copy, sends oversized or malformed copies, floods the upload, and controls the email to reset a password. |
| 19 | `test_inbox_flood.py` | Sends 1:1 messages as fast as possible from one account, fills one inbox to its cap, and fetches a huge inbox (audit fix, section 8.8). |
| 20 | `test_reactions.py` | Reads, changes, forges and replays reactions and replies, and sends odd bodies from a modified app (step 12.5). |

Alongside the 20 attack tests there are browser tests in `scripts/browser-tests` (`e2e_one_to_one`, `e2e_workspace`,
`e2e_pwa`, `e2e_reset`, `e2e_recovery`, `e2e_sm2`, `e2e_miniapp_pin`, `e2e_curtain`, `e2e_replies`, `e2e_lab`). Results: 16 to 20 are PASS in [RESULTS.md](RESULTS.md), 20/20 in total.
Limit of attack 16: it checks our server's answers, not Render or Telegram themselves.

### 8.7 Limitations of steps 9 and 10
Full list: [THREAT_MODEL.md, limits 16 to 21](THREAT_MODEL.md#5-known-limits-honest-boundary).
1. Render and Neon can see metadata (who signs up, who talks to whom, when, sizes) like our own server; they hold only password
   hashes, public keys and ciphertext. Email addresses are stored readable, and Brevo sees address, time and link.
2. Whoever has the 8 words has the keys. If a user loses both the words and the password, the keys are gone.
3. A stolen session can replace the stored recovery copy (this locks the owner out of recovery; it reads nothing). The server
   can withhold the copy or serve an older one.
4. After a restore every contact is trusted on first use again (a key swapped during that gap would go unnoticed).
   A device clock far behind makes the app's message counters too low, so new messages can be refused.
5. Telegram (Mini App) accounts get neither email nor recovery: they have only the PIN.
6. Rate limits are in memory and reset on restart; the free plan sleeps; the last second of changes can be lost in a crash.
7. Nobody has audited the code independently.

### 8.8 Final audit: the same protection on every path
A team member sent a PDF in a channel and noticed it had no name stamp, though images get one. That is a pattern: a
protection added for one kind of content or one route, silently missing on a sibling. We then had the whole product
checked for the same pattern and fixed every finding, each with a test that fails on the old code and passes on the new.

| Found | Fix | Test |
| :--- | :--- | :--- |
| Only images got a name stamp; other files downloaded unmarked | Channels accept only images and PDFs (refused on send and on open); PDFs are saved with the viewer's name and time on every page (pdf-lib 1.17.1) | `e2e_workspace` 7b |
| 1:1 messages had no send limit and no inbox cap (channels did) | 60 a minute per sender, 1000 waiting per inbox, 500 per fetch | attack 19 |
| Files were never deleted (messages were) | Files expire after 30 days; the uploader can delete with a token only they hold | attack 13 |
| Telegram login and sign-up were limited per address, which is shared behind the host's proxy: junk could lock everyone out | Signature checked first; only bad requests count per address; good ones per Telegram account; only real new accounts count for sign-up | attack 16 |
| 1:1 rows kept a readable "sensitive" flag (channels and 🔒SM2 don't) | Flag only inside the encrypted header (the timer still hints, see limit 4) | attack 15 |
| 🔒SM2 replay list forgot after 1000 texts | Texts over 30 days old are refused; opened numbers kept for 30 days | `e2e_sm2` |
| Mini App PIN needed 6 characters, the web password 8 | New PINs need 8 | `e2e_miniapp_pin` |

The live site also showed two multi-device bugs that were fixed the same way: an old browser deleted messages meant for
a new browser's keys, and a contact's first messages from a new device were blocked as replays.

### 8.9 Future work (all steps)
1. **Double Ratchet**, so a stolen key does not open old messages.
2. **Post-quantum hybrid** key agreement (X25519 + ML-KEM-768).
3. **Our own domain for email**, so reset mails do not come from a free address and land in spam.
4. **Recovery for Telegram accounts** (today a lost PIN means new keys).
5. **WhatsApp Web extension** or an Android keyboard that seals text before the app sees it.
6. **Group chats** beyond the workspace channels, and **group key rotation** when a member is removed.
7. **Sealed sender** (see 7.6 for why it was skipped).
