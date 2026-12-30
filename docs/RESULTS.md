# Cybersecurity Skill Lab Attack Verification Results

This report records the automated attack tests executed against **Client v1** (Naive Insecure) and **Client v2** (Hardened Zero-Knowledge E2EE).

## 1. Attack Verification Matrix

| Attack | v1 Expected | v1 Actual | v2 Expected | v2 Actual | Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| MITM swaps keys | succeeds silently | succeeds silently | key change detected | key change detected | **✅ PASS** |
| Replay captured message | accepted twice | accepted twice | rejected | rejected | **✅ PASS** |
| Tamper with ciphertext | altered text shown | altered text shown | auth tag fails | auth tag fails | **✅ PASS** |
| Dump server database | plaintext readable | plaintext readable | only ciphertext | only ciphertext | **✅ PASS** |
| Open expired message | still readable | still readable | key gone, undecryptable | key gone, undecryptable | **✅ PASS** |
| Unauthorized access | all succeed | all succeed | blocked (401/403/404/429) | blocked (401/403/404/429) | **✅ PASS** |
| Forged Telegram login | any name accepted | any name accepted | forged login rejected | forged login rejected | **✅ PASS** |
| Telegram reads the chat | Telegram reads it | Telegram reads it | only ciphertext, tamper caught | only ciphertext, tamper caught | **✅ PASS** |
| Reuse old/stolen session | no session needed | no session needed | old/stolen token refused | old/stolen token refused | **✅ PASS** |
| Script injection (XSS) | script runs | script runs | shown as text | shown as text | **✅ PASS** |
| Removed member reads channel | outsider reads it | outsider reads it | locked out (404) | locked out (404) | **✅ PASS** |
| Server adds fake member | fake member reads it | fake member reads it | fake member refused | fake member refused | **✅ PASS** |
| Steal stored files | plaintext readable | plaintext readable | only ciphertext, tamper caught | only ciphertext, tamper caught | **✅ PASS** |
| Trace a leaked copy | can't tell who leaked | can't tell who leaked | leaker identified | leaker identified | **✅ PASS** |
| Server learns metadata | exact size and time | exact size and time | sizes padded, rough times | sizes padded, rough times | **✅ PASS** |
| Attack the public site | v1 client and API open | v1 client and API open | v1, lab dump and fake webhook refused | v1, lab dump and fake webhook refused | **✅ PASS** |
| Take over via reset link | account taken over | account taken over | takeover blocked | takeover blocked | **✅ PASS** |
| Steal the recovery copy | plaintext readable | plaintext readable | recovery copy protected | recovery copy protected | **✅ PASS** |
| Flood a 1:1 inbox | flood accepted | flood accepted | flood limited | flood limited | **✅ PASS** |
| Spy on or fake a reaction | server reads it | server reads it | hidden, fakes refused | hidden, fakes refused | **✅ PASS** |

---

## 2. Attack Analysis & Technical Findings

### Attack 1: Man-In-The-Middle (MITM) Key Swap
- **Client v1 Result**: `succeeds silently`. Because Client v1 lacks public-key cryptographic binding, an attacker can register a handle or substitute endpoints without alerting either user.
- **Client v2 Defense**: `key change detected`. In this test the server itself swaps Bob's public keys for Mallory's after Alice has already talked to Bob. Mallory's keys carry a valid signature, so a signature check alone would not notice. Client v2 remembers the first identity key it saw for each contact (trust on first use), raises `KEY_CHANGED`, and refuses to encrypt anything to the new key until the user compares the safety number again (the safety number is a BLAKE2b hash of both identity keys).

### Attack 2: Replay Captured Message
- **Client v1 Result**: `accepted twice`. Client v1 does not maintain monotonic counters or nonces. Re-posting an intercepted ciphertext causes it to be rendered again in the UI.
- **Client v2 Defense**: `rejected`. Client v2 enforces strict session sequence counters. If an incoming message has a counter less than or equal to the recipient's high-water mark (`counter <= lastSeenCounter`), the packet is immediately dropped with `REPLAY_ATTACK_REJECTED`.

### Attack 3: Tamper with Ciphertext
- **Client v1 Result**: `altered text shown`. Plaintext payloads can be modified in transit or in the database; Client v1 renders the corrupted text with zero warnings.
- **Client v2 Defense**: `auth tag fails`. Client v2 encrypts payloads using **ChaCha20-Poly1305 (AEAD)**. Modifying even 1 bit in the ciphertext or associated metadata breaks the 128-bit Poly1305 authentication tag, causing immediate decryption failure.

### Attack 4: Dump Server Database
- **Client v1 Result**: `plaintext readable`. A database breach directly exposes sensitive message contents, passwords, and PII in plain text.
- **Client v2 Defense**: `only ciphertext`. The server is strictly zero-knowledge. The `messages` table contains only base64 ciphertext envelopes, nonces, and sender/recipient handles. Even with complete database exfiltration, contents remain undecryptable.

### Attack 5: Open Expired Message
- **Client v1 Result**: `still readable`. Messages persist forever in the database.
- **Client v2 Defense**: `key gone, undecryptable`. Client v2 sets server TTL purge timestamps, deletes one-time view records from the server immediately upon viewing, and explicitly wipes in-memory per-message keys using `sodium.memzero()`.

### Attack 6: Unauthorized Access
- **Client v1 Result**: `all succeed`. The v1 API (`/api/v1/...`) has no login, so Mallory can read Bob's inbox, send a message as Alice and delete Bob's messages.
- **Client v2 Defense**: `blocked (401/403/404/429)`. Every v2 call needs a session token (Argon2id password login, token stored only as a SHA-256 hash, 24h expiry). The server takes the user from the token, so Mallory can't overwrite Bob's keys, read his inbox (403), send as Alice or delete his messages (404). Six wrong passwords in a minute get HTTP 429, and logout ends the session.

### Attack 7: Forged Telegram Login
- **Client v1 Result**: `any name accepted`. v1 has no login, so Mallory just uses the victim's name and sends messages as them.
- **Client v2 Defense**: `forged login rejected`. The Mini App sends Telegram's signed `initData` to `/api/tg/auth`. The server recomputes Telegram's HMAC-SHA256 (secret key = HMAC-SHA256 of the bot token keyed with `WebAppData`) over the sorted fields and compares it in constant time. A made-up hash, a missing hash, a user id changed after signing, a repeated field, and data older than one hour are all refused. Names starting with `tg_` can't be registered or used with a password, so the only way into a Telegram account is a genuine Telegram signature. The test signs with its own made-up bot token, never the real one.

### Attack 8: Telegram Reads the Chat
- **Client v1 Result**: `Telegram reads it`. Normal Telegram chats are not end-to-end encrypted, so plain text pasted there is readable on Telegram's servers.
- **Client v2 Defense**: `only ciphertext, tamper caught`. CipherBridge seals the message as a `🔒SM2:` text (the signed v2 envelope with `channel: telegram`). The text Telegram stores has no plaintext; Mallory's keys can't open it; a changed character or header fails the Poly1305 tag and the Ed25519 signature; and opening the same copy twice is refused as a replay. Telegram still sees who is in the chat and when (metadata).

### Attack 9: Reuse an Old or Stolen Session
- **Client v1 Result**: `no session needed`. v1 has no sessions: anyone reads Bob's inbox just by putting his name in the URL.
- **Client v2 Defense**: `old/stolen token refused`. A token stops working the moment Bob logs out and once it expires (checked on every request). The database keeps only a SHA-256 hash of each token, so a stolen copy of the sessions table gives Mallory nothing she can log in with; sending the hash itself is refused. A made-up token is refused. The lab dump endpoint answers 404 unless the server was started with `LAB_MODE=1`.

### Attack 10: Script Injection (XSS)
- **Client v1 Result**: `script runs`. v1 accepts any sender name, so Mallory calls herself `<img src=x onerror=alert(1)>`, and the v1 page draws the sender with `innerHTML`, which runs her script in the victim's page.
- **Client v2 Defense**: `shown as text`. v2 usernames may only contain a-z, 0-9, `_` and `-`, so HTML names are refused at sign-up. An HTML message arrives as exactly the characters that were typed. The test also scans every v2 and Mini App page script and finds no HTML sink (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`): all text goes on the page with `textContent`. This is a check of the code, not a run in a real browser.

### Attack 11: Removed Member Reads a Channel
- **Client v1 Result**: `outsider reads it`. v1 has no channels or access control, so anyone who knows a name reads that person's inbox; removing someone from a group means nothing.
- **Client v2 Defense**: `locked out (404)`. Workspace channels have a member list set only by the workspace admin. After Mallory is removed she can't read the channel inbox (messages waiting for her are deleted), the roster or the encrypted files, and can't post or upload. Removal cancels open invite codes and bans her from the workspace, so neither the old code nor a new one lets her back in. An outsider with the ids gets the same 404, and a request without a login gets 401. Members who stayed are unaffected.

### Attack 12: Server Adds a Fake Member
- **Client v1 Result**: `fake member reads it`. v1 has no protected member list: the client sends to whatever names the server says are in the group, in plain text, so the server's own account (Mallory) reads it.
- **Client v2 Defense**: `fake member refused`. Every member list is signed by the workspace admin's Ed25519 identity key and checked with `Crypto.verifyRoster` (the same code the browser runs) against the admin key the member trusts. The server tried five tricks: adding Mallory to the signed list (signature fails, nothing is sent), replacing the list with one Mallory signed herself (refused), swapping Cat's public keys for Mallory's (the keys no longer match the signed list, so Cat is skipped and nothing is encrypted for Mallory), serving an older signed list that still had Mallory (refused as a rollback), and telling a new member that Mallory is the admin (refused: the invite code carries a tag of the real admin's key, and the app checks it before trusting any signature). Mallory can't decrypt anything, while the real admin still decrypts Bob's messages.

### Attack 13: Steal the Stored Files
- **Client v1 Result**: `plaintext readable`. v1 has no attachments, so people paste the content as a message, and it sits in the database as plain text.
- **Client v2 Defense**: `only ciphertext, tamper caught`. The app encrypts each file on the device with its own random key (XChaCha20-Poly1305) and uploads only the ciphertext. The key and a BLAKE2b hash of the stored blob travel inside each member's end-to-end encrypted message. Reading the stored file (disk, or the S3 bucket in Floci) shows no plaintext; one changed byte, a swapped file and a wrong key are all refused; the member still opens the real file. Files are also not kept for ever: the upload gives only the uploader a delete token (the server keeps its SHA-256), another member can't delete with no token or a guessed one (404), the uploader's delete makes the download 404 and removes the blob, and a file older than 30 days is deleted with its blob. Which storage was tested depends on `FILE_STORAGE` (local disk by default, `s3` for Floci).

### Attack 14: Leak a Channel Message Without Being Caught
- **Client v1 Result**: `can't tell who leaked`. Every member gets exactly the same text, so a forwarded copy points to no one.
- **Client v2 Defense**: `leaker identified`. Each member's copy carries an invisible mark (zero-width characters) encoding a tag that only workspace members can compute (BLAKE2b keyed with the workspace key over channel and member). The marks travel inside the end-to-end encrypted message, so the server can't strip or forge them. The leaked copy is traced to Mallory, every copy to its owner, and a clean text accuses nobody. Limit: retyping the text or an app that strips invisible characters removes the mark; images get a visible name stamp instead.

### Attack 15: The Server Learns Metadata
- **Client v1 Result**: `exact size and time`. The text sits in the database as it was typed, so a short and a long message have different sizes, and the exact second is stored.
- **Client v2 Defense**: `sizes padded, rough times`. Texts are padded inside the encryption to 256-byte blocks and files to 64 KB blocks (libsodium ISO/IEC 7816-4 padding), so "ok" and a long paragraph, or a 1 KB and a 50 KB file, look the same size in the database and in storage. 1:1 message times are stored rounded down to the hour, like channels. uvicorn's access log (IP address, time and URL of every request) is switched off. Removing the padding flag from the signed header is caught, old unpadded messages still open, and the database keeps no readable "sensitive" mark even when an app sends one. Limit: padding hides the exact length, not the rough size; the server still sees who talks to whom, roughly when, and the IP address while a request is being handled.

### Attack 16: Attack the Public Site
- **Client v1 Result**: `v1 client and API open`. On the lab setup the insecure v1 client and its `/api/v1` endpoints answer anyone, which is what the other attacks use as their target.
- **Client v2 Defense**: `v1, lab dump and fake webhook refused`. With `PUBLIC_MODE=1` (the internet deployment) the test starts a throwaway server with a temporary database and checks that `/v1/` and `/api/v1/...` do not exist (404), the lab dump is 404 even when `LAB_MODE=1` was left on, the home page has no link to v1, and a fake Telegram update to `/api/tg/webhook` gets 401 with no secret header or a wrong one (the secret is compared in constant time). Normal v2 pages and sign-up still work. Junk Telegram logins (35 from one address) don't stop a real Telegram user from signing in, one Telegram account that logs in endlessly gets 429, and 35 failed sign-ups don't block a real visitor's sign-up. The test uses a made-up bot token and the bot stays off, so it never touches the real bot. Limit: it checks our server's answers, not the host (Render) or Telegram themselves.

### Attack 17: Take Over an Account Through a Reset Link
- **Client v1 Result**: `account taken over`. v1 has no passwords, so using someone's name is enough to act as them.
- **Client v2 Defense**: `takeover blocked`. Reset and confirm links carry a 256-bit random token (`secrets.token_urlsafe(32)`); the server stores only its SHA-256 hash, with a purpose, a used flag and an expiry (reset 30 minutes, confirm 24 hours). The test checks: the same answer and about the same speed for a known and an unknown email (the email is sent after the answer), 20 guessed links refused, a used link and an expired link refused, the link in the email ignores a fake `Host` header, only a confirmed email can reset, an email confirmed on one account can't be confirmed on a second one, and the reset ends every session (a stolen token stops working). Emails are read from the laptop's outbox folder. Limit: the reset is only as strong as the user's email inbox, and a reset gives new keys (contacts see "key changed").

### Attack 18: Steal or Abuse the Recovery Copy of the Keys
- **Client v1 Result**: `plaintext readable`. v1 has no keys; its messages sit in the database as plain text, so a stolen database already says everything.
- **Client v2 Defense**: `recovery copy protected`. The browser locks the private keys with an 8-word recovery phrase (2048-word list, 88 bits, chosen with libsodium's `randombytes_uniform`) using Argon2id and XChaCha20-Poly1305, and the server stores only that ciphertext. The test checks: the database holds neither the private key nor the phrase words; no login gets 401; Mallory's login can only read and write her own copy, never Alice's; a wrong phrase, someone else's phrase and a changed copy all fail; after a password reset (through the email link) the phrase gives back the SAME public keys the server already has, so contacts see no "key changed"; an attacker who controls the email still can't open the copy without the phrase; oversized or malformed copies are refused (422) and uploads are rate-limited (429). Limits: whoever has the words has the keys; the chat history is not part of the copy; the browser's code is served by our server (limit 2).

### Attack 19: Flood a 1:1 Inbox
- **Client v1 Result**: `flood accepted`. v1 stores every message anyone sends, with no limit, and returns the whole inbox at once.
- **Client v2 Defense**: `flood limited`. The server can't read messages, so it limits volume instead, the same way channels already did: 60 1:1 messages a minute per sender (429 after that), at most 1000 messages waiting in one inbox (429 for new ones, other inboxes unaffected), and one inbox fetch returns at most 500 (the app deletes what it handled and fetches the rest). To test the 1000 cap quickly, the test first writes 995 junk rows straight into the database. Limit: many accounts together can still fill one inbox up to the cap; new messages then wait, old ones are not lost.

### Attack 20: Spy on or Fake a Reaction
- **Client v1 Result**: `server reads it`. v1 has no reactions; sent the way a simple app would, as a readable message, the server sees who reacted to what.
- **Client v2 Defense**: `hidden, fakes refused`. Replies and reactions travel inside the normal encrypted, signed envelope, so a reaction, a reply and a short text look alike in the database. Changed, relabelled, forged and replayed copies are refused, and so is every body that isn't exactly in the expected format. A reaction counts only for its checked sender, and quoted text is looked up in the receiver's own history, never taken from the sender. Limit: the server still sees that something was sent, and when.
