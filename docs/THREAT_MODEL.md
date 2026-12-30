# Threat Model and Security Architecture: Secure Messenger

Every claim below names the attack test that checks it (`attacks/test_*.py`, run all of them with
`python attacks/run_all_attacks.py`; latest results in [RESULTS.md](RESULTS.md)).

## 1. Problem statement
Most messengers protect messages on the wire, but the server, a stolen database, a hostile recipient or the chat
platform itself (for example a normal Telegram chat) can still read or keep them. This project shows the difference
with two clients on one server:

- **v1, the insecure target:** plaintext, no login, trusts every field in the request. It stays broken on purpose so
  each attack can be shown working.
- **v2, the hardened client:** end-to-end encryption in the browser, password login with sessions, keys that stay on
  the device, a key-change warning, and sensitive messages that expire. The same client runs inside Telegram as the
  CipherBridge Mini App.

What the server stores for v2: usernames, Argon2id password hashes, SHA-256 hashes of session tokens, public keys, and
message envelopes (ciphertext plus a readable header: sender, recipient, counter, time, sensitive flags). Never
plaintext, never a private key.

For workspaces (step 11) it also stores: encrypted workspace and channel names, admin-signed member lists (as opaque
text), who is in which workspace and channel, channel messages without a sender, and encrypted files (on local disk
or in an S3 bucket: Floci locally, real AWS later).

## 2. Assets
- Message content (normal and sensitive).
- Each user's private keys (Ed25519 identity, X25519 exchange).
- Accounts: passwords and session tokens.
- The link between a Telegram account and its CipherBridge account.
- Workspace content: channel messages, shared files (for example exam papers), workspace and channel names.
- Who is allowed in a channel: the admin-signed member list, and the admin's identity key that members trust.

## 3. Adversaries and defenses

| # | Adversary | What they can do | v2 defense | Checked by |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Network or server man-in-the-middle** | Swap a user's public keys for their own. | Ed25519-signed key bundles; trust on first use (the client remembers the first identity key per contact); a changed key raises a red warning and blocks sending until the user reviews it; safety numbers to compare out of band. | `test_mitm_key_swap.py` |
| 2 | **Replay** | Re-send a captured message. | Signed, increasing counter per contact; anything at or below the last seen counter is dropped. For 🔒SM2 texts, the client remembers opened counters. | `test_replay_attack.py`, `test_telegram_view.py` |
| 3 | **Tampering** (network, server, Telegram) | Change bytes in a message or its header. | ChaCha20-Poly1305 tag over the ciphertext with the header as associated data, plus an Ed25519 signature over the header and ciphertext (the nonce is covered by the tag, since a changed nonce makes decryption fail). | `test_tamper_ciphertext.py`, `test_telegram_view.py` |
| 4 | **Database breach** | Copy the whole SQLite file. | Only ciphertext, Argon2id password hashes and SHA-256 token hashes are stored. The lab dump endpoint is off unless `LAB_MODE=1`. | `test_database_dump.py`, `test_session_theft.py` |
| 5 | **Someone without an account (IDOR)** | Read, send as, or delete for another user; guess passwords. | Every v2 call needs a session; the user comes from the token, never the request body; ownership checks (403/404); 5 login tries per minute per IP and username, then 429; same error for unknown users and wrong passwords. | `test_unauthorized_access.py` |
| 6 | **Stolen or old session token** | Reuse a token after logout or expiry, or use what's in a stolen DB. | Logout deletes the session; sessions expire after 24 hours and are checked on every request; the DB holds only SHA-256 hashes of tokens. | `test_session_theft.py` |
| 7 | **Script injection (XSS)** | Put HTML/JS in a name or message so it runs in the victim's page, where it could read keys. | v2 usernames only allow `a-z 0-9 _ -`; v2 and Mini App pages put text on the page only with `textContent` (no `innerHTML` anywhere). | `test_xss.py` (code scan + live server) |
| 8 | **Expired or one-time message** | Read a sensitive message after its time is up. | The server deletes expired envelopes; the client wipes the per-message key (`sodium.memzero`) after display and never saves sensitive text to history. | `test_expired_message.py` |
| 9 | **Telegram (or anyone inside Telegram)** | Read and change every normal chat and bot chat. | CipherBridge seals the message on the phone before it reaches Telegram (`🔒SM2` text): Telegram only stores ciphertext; tag and signature catch changes; a copy opened before is refused. | `test_telegram_view.py` |
| 10 | **Forged Telegram login** | Send made-up, copied or edited `initData` to sign in as another Telegram user. | The server checks Telegram's HMAC-SHA256 over all fields (key derived from the bot token), compares in constant time, refuses data older than 1 hour; `tg_` names can't be registered or used with a password. | `test_telegram_auth.py` |
| 11 | **Stolen or unlocked device** | Open the browser storage. | Private keys, contacts and history are sealed with XChaCha20-Poly1305 under a key from Argon2id of the password (Mini App: of the PIN). Sensitive messages can also require the password again before opening. | Manual check (see `docs/PROTOCOL.md`) |
| 12 | **Removed member or outsider** | Keep reading a channel after removal, download its files, post, or rejoin with an old code. | Server: same 404 for "not a member" and "doesn't exist"; removal deletes messages waiting for them, bans them and cancels open invite codes. Apps encrypt only for members in the current signed list. | `test_channel_removed_member.py` |
| 13 | **Hacked server adds a member** | Edit the member list, replace it with a self-signed one, swap a member's keys, serve an older list (rollback), or name a fake admin to a new member. | Lists are signed with the admin's Ed25519 key and checked with `Crypto.verifyRoster`; older versions and different lists with the same version are refused; each member's keys must match the signed list; a new member pins the admin's key from the tag in the invite code (`code.tag`). | `test_roster_forgery.py` |
| 14 | **File storage thief** (disk or S3 bucket) | Read a stored file, change a byte, or swap one file for another. | Files are encrypted on the device (XChaCha20-Poly1305, own random key per file); the key and a BLAKE2b hash of the stored blob travel inside each member's encrypted message, so a changed or swapped blob is refused. | `test_file_storage.py` |
| 15 | **Leaking member** | Forward a channel text or paper outside, hoping every copy looks the same. | Each member's text carries an invisible mark (a tag keyed with the workspace key, so the server can't forge or strip it); images open with the viewer's name stamped across them. "Check a leaked text" names whose copy it was: evidence, not proof. | `test_leak_trace.py` |
| 16 | **Server studying metadata** | Learn message lengths, file sizes, exact send times and visitors' IPs. | Texts padded to 256-byte blocks, files to 64 KB (padding flag in the signed header); v2 times rounded down to the hour; no access log with IPs. | `test_metadata.py` |

### STRIDE view of the workspace (step 11)
| STRIDE | Threat | Defense | Left open |
| :--- | :--- | :--- | :--- |
| **S**poofing | The server tells a new member that its own account is the admin. | Invite code carries a tag of the real admin's key; the app checks it before trusting any signature (attack 12). | Someone who gets the full invite code from a wrong source trusts the wrong admin. |
| **T**ampering | The server adds a member, rolls back a list, or swaps a stored file. | Signed, versioned lists; BLAKE2b hash + Poly1305 tag on files (attacks 12, 13). | The server can freeze or withhold a list (it can't change one). |
| **R**epudiation | A member leaks a paper and denies it. | Per-member invisible text marks and image name stamps (attack 14). | Evidence, not proof: every member holds the mark key; retyping, stripping invisible characters or retouching a photo removes the trace. |
| **I**nformation disclosure | The server, a storage thief or a removed member reads content. | End-to-end encryption per member; files stored as ciphertext; removed members locked out (attacks 11, 13). | Metadata (limit 4); the workspace key isn't changed on removal (limit 10). |
| **D**enial of service | Spam a channel or fill the storage. | Caps: 1 MB per send, 10 MB per file, 200 MB per channel, 1000 unread per person, rate limits (429). | A hacked server can always drop messages. |
| **E**levation of privilege | A member acts as admin (approve, remove, change lists). | Admin-only routes check the session user; apps accept only lists signed by the pinned admin key (attacks 11, 12). | One admin per workspace; losing the admin's device means losing control of the lists. |

In the STRIDE table, "limit 4" and "limit 10" refer to section 5 below.

## 4. Cryptography used (all from libsodium, never hand-made)
- **Identity and signatures:** Ed25519 (`crypto_sign`).
- **Key agreement:** X25519 (`crypto_kx_keypair`, `crypto_scalarmult`). These are long-term keys, not fresh keys per session.
- **Per-message keys:** `crypto_kdf_derive_from_key` (BLAKE2b) from the shared secret and the message counter.
- **Message encryption:** ChaCha20-Poly1305 IETF, random 12-byte nonce, header as associated data.
- **On-device storage:** Argon2id (`crypto_pwhash`) + XChaCha20-Poly1305.
- **Workspaces:** Ed25519-signed member lists; workspace key handed over with `crypto_box_seal`; names and files with
  XChaCha20-Poly1305 (own random key per file); BLAKE2b file hash and keyed BLAKE2b leak marks; `sodium.pad` padding.
- **Server side:** Argon2id password hashes (PyNaCl), session tokens from `secrets.token_urlsafe(32)` stored as SHA-256,
  Telegram `initData` checked with HMAC-SHA256 and `hmac.compare_digest`.

## 5. Known limits (honest boundary)
1. **Per-message keys (no Double Ratchet yet).** Message keys come from one long-term shared secret per contact, so
   stealing that secret exposes the whole conversation. Someone who saved the
   ciphertext *and* later steals a private key can read those messages. A Double Ratchet would fix this (future work).
   The expiry defense relies on the server really deleting the envelope.
2. **Trusting the served code.** The web app and the Mini App are JavaScript sent by our server. A compromised
   server could send code that leaks keys. The Mini App also loads Telegram's `telegram-web-app.js`.
3. **Recipients can always keep a copy.** Expiry and view-once are enforced by the recipient's app; a modified client,
   a debugger or a photo of the screen gets around them.
4. **Metadata is visible.** The server (and Telegram, for 🔒SM2 texts) sees who talks to whom, when, and roughly how long
   the messages are. Step 11.4 reduces this, it doesn't remove it: texts are padded to 256-byte blocks and files to
   64 KB blocks (so only a size bucket shows), v2 message times are stored rounded down to the hour, and the server
   doesn't write an access log with IP addresses. The server still sees the IP address while handling a request, who
   sends to whom, the rough send time, and big size differences (a 3 KB essay is still bigger than "ok").
   Messages with a timer are an exception: their server-side delete time (`expires_at`) is kept exact, so the server
   deletes them on time, and send time = delete time minus the timer. We chose on-time deletion over hiding the time.
   The same delete time also shows WHICH 1:1 messages have a timer (in the app only sensitive ones do). The
   server's own "sensitive" column stays empty, but the envelope's header is signed, not encrypted, and it carries the
   sensitive, timer and view-once settings. So a stolen database still tells timed messages from normal ones.
   Replies and reactions (step 12.5) don't show there: they look like any other encrypted message.
5. **Transport.** On a laptop the server runs on plain `http://localhost`. Through the cloudflared tunnel the phone talks
   HTTPS to Cloudflare, which forwards to the laptop. Cloudflare could see the (already encrypted) traffic and the
   session tokens. A public deployment needs HTTPS end to end.
6. **Rate limits live in memory.** They reset when the server restarts, and behind the tunnel all users share one IP
   (the per-username login limit still protects each account). On the public site (step 9) we could not confirm what
   address Render's proxy passes on, and a live test showed per-address limits did not trigger (8 wrong logins in a
   row), so we don't trust any address there: logins are limited per username (10 a minute, from anywhere) and
   sign-ups in total (60 a minute, only real new accounts count). Telegram login checks the signature first and limits
   per Telegram account, so junk can't lock real users out. 1:1 and channel messages: 60 a minute per sender and at most
   1000 waiting per inbox. The price: someone can slow down a victim's sign-in for a minute, a script making 60 real
   accounts a minute blocks sign-up for that minute (a CAPTCHA would fix it), and many accounts together can fill one
   inbox up to the cap (new messages then wait).
7. **Copied initData** works for up to 1 hour; it is only handed to the Mini App, so copying it needs the user's device.
8. **XSS check is a code scan**, not a run in a real browser. It proves there is no HTML sink in our code today; a
   Content-Security-Policy header would be a second line of defense (future work).
9. **Keys live in one browser.** Signing in on another browser creates new keys, and contacts see "key changed".
   The older browser notices when it receives a message it can't read (the server now lists other keys for the account), signs
   itself out and leaves that message on the server for the browser that holds the new keys, instead of deleting it as "tampered".
   Workspace channel messages are not covered by this check yet.
10. **The workspace key isn't changed when a member is removed.** They keep that key and the names they already saw.
    They get no new messages (the server locks them out and apps stop encrypting for them). Changing the key would
    need every name re-encrypted, which needs a rename route (future work).
11. **The server can freeze or withhold.** It can't forge a member list, but it can keep serving the last valid one,
    hold back a newer one, or drop messages. It also sees who is in which workspace and channel.
12. **Same key in both directions.** For a pair of users, 1:1 and channel message keys are derived the same way in
    both directions. Random nonces keep this safe; separate keys per direction are future work.
13. **Leak tracing is evidence, not proof.** Every member holds the key that makes the invisible marks, retyping or a
    "remove invisible characters" tool removes them, and channels accept only images and PDFs: images are stamped on
    screen, PDFs get the name on every page of the saved copy, which a PDF editor could remove. A photo of the screen can be cropped or retouched.
14. **Installed app (PWA).** Installing `/v2/` doesn't change limit 2: the service worker only shows an offline page
    and never caches code, API answers or keys, so every start loads the code our server sends. That also means a fix
    reaches users on their next load.
15. **No sealed sender.** For 1:1 messages the server knows the sender (it takes it from the session). Channel messages
    are stored without a sender, but the server sees who was logged in when the upload arrived. A sealed-sender route
    was skipped on purpose: it needs a send route without a login, and the server would still see the browser, IP and time.
16. **Public hosting (step 9).** The site runs on Render's free plan and the database backup and encrypted files sit in
    Neon Object Storage. Both can see metadata (who signs up, who talks to whom, when, sizes), like our own server,
    and both only ever hold password hashes, public keys and ciphertext. Render and Cloudflare also see visitors' IP
    addresses (we don't log them). The free plan sleeps after 15 minutes without visitors (the first request takes
    about a minute), and the database lives on a disk that is wiped on every restart: Litestream copies each change to
    the bucket about once a second and restores it at start, so a crash can lose roughly the last second of changes.
17. **Deleted files may linger.** Channel files are deleted after 30 days, or earlier by their uploader (who holds a
    delete token). Members who already opened a file keep their copy. Neon's `DeleteObject` is a soft delete, so a file
    removed or expired in the app may stay in the bucket for a while. It is ciphertext, and its key is gone with the message.
18. **The Telegram bot webhook is open to the internet** but needs a secret header (32+ random characters, checked in
    constant time): without it the route answers 401. Whoever learns that secret could make the bot post messages,
    never read any (the bot has no keys and only sees ciphertext).
19. **One bot, one place.** The laptop demo (polling) and the public site (webhook) share one Telegram bot: running
    `run_demo.py` switches the bot to the laptop, and restarting the Render service switches it back.
20. **Email and password reset (step 10a).** Email addresses are stored readable, because the server has to send to
    them; a database thief learns them (and which account each belongs to). Emails go through Brevo, which sees the
    address, the time and the link. Whoever controls a user's **confirmed email inbox** can reset that account's
    password: the reset flow is exactly as strong as the email account. A reset cannot unlock the old keys (they were
    locked with the old password on the device), so the account gets new keys and contacts see "key changed"; that
    warning is the signal that someone may have taken an account over. A recovery phrase that keeps the keys is step 10b (limit 21).
    Reset emails sent from a free address (Gmail) may land in spam until the project has its own domain.
    Changing the email needs the current password and warns the old confirmed inbox, so a stolen session alone can't
    move an account to a thief's inbox. Limits live in memory (reset on restart); one flood of "forgot password"
    requests can make everyone wait a minute (30 per minute in total).
21. **Recovery phrase (step 10b).** The server now stores a copy of each user's private keys, locked with an 8-word phrase
    (88 bits, Argon2id, XChaCha20-Poly1305) that it never sees. A database thief gets ciphertext that can't be guessed offline;
    an attacker who takes over the email and resets the password gets a session and that ciphertext, but not the words.
    The weak points are human: the words can be lost (then a reset means new keys) or stolen (then the keys are stolen).
    Only keys are recovered, not history or contact trust pins (see PROTOCOL.md, "Recovery phrase"). A stolen session can
    replace the stored copy (locking the owner out of recovery, never reading anything); the server can withhold or
    roll back the copy; a restored device starts with no saved contacts, so each contact is trusted on first use again.

