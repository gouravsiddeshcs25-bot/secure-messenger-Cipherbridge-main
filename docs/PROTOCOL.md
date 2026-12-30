# Cryptographic Protocol Specification: Secure Messenger v2

## 1. Cryptographic Primitives
The cryptographic design uses standardized, proven algorithms provided by **libsodium**:
- **Identity & Signatures**: `Ed25519` (`crypto_sign`)
- **Key Agreement (Diffie-Hellman)**: `X25519` (`crypto_scalarmult`)
- **Per-Message Key Derivation (KDF)**: `BLAKE2b`-based KDF (`crypto_kdf_derive_from_key`)
- **Authenticated Encryption with Associated Data (AEAD)**: `ChaCha20-Poly1305 (IETF)` (`crypto_aead_chacha20poly1305_ietf`)
- **Safety Number / Fingerprint**: Lexicographically sorted concatenated identity public keys hashed via `crypto_generichash` (BLAKE2b) and rendered as a 24-digit / 6-group number.
- **Passphrase Hashing**: `Argon2id` (`crypto_pwhash`) for client re-authentication.

---

## 2. Key Registration & Out-of-Band Fingerprint Handshake

1. **User Key Generation**:
   - Each client generates:
     - Long-term identity signing keypair: $(ID_{pub}, ID_{priv}) \leftarrow \text{Ed25519\_Keypair}()$
     - Exchange keypair: $(X_{pub}, X_{priv}) \leftarrow \text{X25519\_Keypair}()$
   - Client signs their exchange key with their identity key:
     $$\sigma_{key} = \text{Ed25519\_Sign}(ID_{priv}, X_{pub})$$
   - Client publishes $(ID_{pub}, X_{pub}, \sigma_{key})$ to the server via `POST /api/keys`.

2. **Peer Key Verification**:
   - When Alice wants to message Bob, she queries `GET /api/keys/bob`.
   - Alice verifies:
     $$\text{Ed25519\_Verify}(ID_{pub}^{bob}, X_{pub}^{bob}, \sigma_{key}^{bob}) \stackrel{?}{=} \text{True}$$
   - If invalid, Alice rejects the key bundle immediately (MITM attack detected).

3. **Out-of-Band Safety Number (Fingerprint)**:
   - Alice and Bob derive a shared fingerprint:
     $$FP = \text{GenericHash}(\min(ID_{pub}^{alice}, ID_{pub}^{bob}) \mathbin{\Vert} \max(ID_{pub}^{alice}, ID_{pub}^{bob}))$$
   - Users compare this fingerprint out-of-band to ensure no rogue identity was injected.

4. **Shared Secret Derivation**:
   - Both parties compute the identical 32-byte shared master secret:
     $$K_{shared} = \text{X25519}(X_{priv}^{alice}, X_{pub}^{bob}) = \text{X25519}(X_{priv}^{bob}, X_{pub}^{alice})$$

---

## 3. Per-Message Keys

Each message gets its own key, derived from the shared secret and the message counter. These are per-message keys with **no Double Ratchet yet**: anyone who steals $K_{shared}$ (or a private key) can derive every message key of that conversation. A Double Ratchet would fix this (future work).

For every outgoing message $i \in \{1, 2, 3, \dots\}$:
1. Sender increments their sequence counter: $C \leftarrow C + 1$.
2. Sender derives an isolated 256-bit message key using libsodium KDF:
   $$MKey_C = \text{crypto\_kdf\_derive\_from\_key}(32, C, \text{"MsgKey\_\_"}, K_{shared})$$
3. Sender generates a 12-byte random nonce (`crypto_aead_chacha20poly1305_ietf_NPUBBYTES` = 12): $N \leftarrow \text{randombytes}(12)$. Each message key is used once, so a nonce never repeats under the same key.
4. Sender constructs an unencrypted Header $H$:
   ```json
   {
     "version": 2,
     "sender": "alice",
     "recipient": "bob",
     "counter": C,
     "timestamp": 1711200000,
     "is_sensitive": true,
     "ttl_seconds": 60,
     "one_time_view": true,
     "require_passphrase": false
   }
   ```
5. Sender encrypts plaintext $P$ with ChaCha20-Poly1305 AEAD, binding $H$ as Associated Data (AD):
   $$CT, Tag = \text{AEAD\_Encrypt}(MKey_C, N, P, AD=H)$$
6. Sender signs the serialized $(H \mathbin{\Vert} CT)$ with their identity private key:
   $$\sigma_{msg} = \text{Ed25519\_Sign}(ID_{priv}^{alice}, H \mathbin{\Vert} CT)$$
7. Sender scrubs $MKey_C$ from memory: $\text{memzero}(MKey_C)$.
8. Ciphertext envelope is transmitted to the server:
   $$\text{Envelope} = \{ H, N, CT, \sigma_{msg} \}$$

---

## 4. Recipient Decryption & Verification

Upon receiving $\text{Envelope} = \{ H, N, CT, \sigma_{msg} \}$:
1. **Signature Verification**:
   $$\text{Ed25519\_Verify}(ID_{pub}^{sender}, H \mathbin{\Vert} CT, \sigma_{msg}) \stackrel{?}{=} \text{True}$$
   If false, reject as forged.
2. **Replay Defense**:
   Check if $H.counter > \text{LastSeenCounter}[sender]$.
   If false, abort immediately with `REPLAY_ATTACK_DETECTED`.
   Update $\text{LastSeenCounter}[sender] \leftarrow H.counter$.
   Every new vault (sign-up, a new browser, the Mini App on another device, a recovery restore) starts its counters from
   the current time in seconds (`outFloor`), and accepting a contact's new key clears that contact's `LastSeenCounter`
   (old envelopes can't be opened with the new keys anyway). Without both, a contact's first messages from a new device
   were blocked as replays.
3. **Key Derivation**:
   $$MKey_C = \text{crypto\_kdf\_derive\_from\_key}(32, H.counter, \text{"MsgKey\_\_"}, K_{shared})$$
4. **AEAD Integrity & Decryption**:
   $$P = \text{AEAD\_Decrypt}(MKey_C, N, CT, AD=H)$$
   If the Poly1305 tag check fails, abort immediately with `INTEGRITY_CHECK_FAILED`.
5. **Memory Scrubbing**:
   $\text{memzero}(MKey_C)$.

---

## 5. Sensitive Ephemeral Message Protocol

When `is_sensitive == true`:
1. **Server Expiration**: The server sets `expires_at = datetime('now', +ttl)` and drops the record once expired.
2. **Client Expiration**: The client verifies $(Now - H.timestamp) \le H.ttl\_seconds$. If expired, the message is unviewable and purged.
3. **One-Time View**:
   - The message payload is unlocked in memory only upon user confirmation.
   - The client immediately issues `DELETE /api/messages/{id}` to erase server storage.
   - A local countdown timer (e.g. 15s) starts.
   - Upon timer expiry or user clicking "Burn Now", the decrypted text is wiped from the DOM and all key buffers zeroized.
4. **Passphrase Protection**:
   - If `require_passphrase == true`, recipient must provide their local passphrase.
   - Argon2id verifies recipient presence before unlocking the decrypted buffer in memory.

## Replies and reactions (step 12.5)
They travel **inside** the normal encrypted envelope; the server gets no new endpoint and no new column. The format and
its rules are in one file, `frontend/shared/message.js`, used by the app, the `/v2/lab/` page and attack 20.
- **Header:** a normal 1:1 text now carries `"fmt": 1`, which says the plaintext is a JSON body. The header is signed and
  is the AEAD associated data, so removing or adding `fmt` is refused. Without `fmt` the plaintext is plain text: older
  messages, sensitive messages and 🔒SM2 texts for Telegram.
- **Bodies:** `{"t":"text","mid","text","re"?,"rh"?}` and `{"t":"react","to","h","e"}`. `mid` is 16 random bytes (22 base64url
  characters), `re` and `to` are the `mid` of an earlier message, `rh` and `h` are that message's print (the first 22 base64url
  characters of BLAKE2b over its words without the leak mark, or over the file hash), `e` is one of six fixed emoji or `""` to take it back.
  Channel texts and files gain the same `mid` and `re`; the leak-mark check on channel texts is unchanged.
- **Strict check:** unknown types, extra fields, bad ids and other emoji are refused, and so is a message that reuses an
  id already in the chat.
- **Same id, other words:** a dishonest channel member could send people different texts under one id. The print must match
  too, so a reaction or answer to one text is never shown under another.
- **Message numbers** must be 1 to 2^31-1 (libsodium's key derivation throws above that). Outgoing messages leave one at a
  time in number order, so a quick reaction can't overtake a text and get it refused as a replay.
- **Quotes:** only the id and print are sent. The quoted words are looked up in the receiver's own history, so nobody can put words
  in someone's mouth. If the message isn't there, the app says so.
- **Who reacted** is the sender whose signature was checked, never a name in the body. One reaction per person and message.
- A reaction uses its own message number, so the replay, signature, key-change and member-list checks apply unchanged.
- **Limits:** the server still sees that something was sent, when, and to whom. Sensitive messages can't be quoted or reacted to.

## Size padding and rough times (step 11.4)
- **Texts:** the header carries `pad: 256`. Before encryption the text is padded with libsodium's `sodium.pad`
  (ISO/IEC 7816-4: a 0x80 byte, then zeros) up to a multiple of 256 bytes; after decryption `sodium.unpad` removes it.
  The flag is inside the header, which is both the AEAD associated data and part of the signed data, so removing it is
  caught. Allowed values: whole numbers 16 to 4096. A header without `pad` (messages from before 11.4) is not padded.
- **Files:** padded to a multiple of 64 KB before XChaCha20-Poly1305, associated data `"sm2-file-v2"`. Files from
  before 11.4 used `"sm2-file-v1"` without padding; the receiver tries v2 first, then v1. The tag only checks out under
  the label the sender used, and only someone with the file key can make either kind.
- **Times:** v2 1:1 messages are stored with the time rounded down to the hour (channels already were). Order uses the
  message id. v1 keeps exact times on purpose. Exception: a message with a timer keeps an exact `expires_at` so the
  server deletes it on time, which also gives away its send time (delete time minus the timer).
- **No access log:** `backend/app/main.py` turns off uvicorn's access log (IP, time and URL of every request).
- **Limit:** only the exact size is hidden, not the size bucket. Attack 15 (`attacks/test_metadata.py`) checks all four.

## Workspaces and channels (step 11)
Code: `frontend/shared/crypto.js` (helpers) and `frontend/web/js/workspace.js` (the flow). Endpoints: `contracts/API.md`,
section "Workspaces and channels". Tests: attacks 11–14.

**Signed member list ("roster").** The admin's app builds a JSON text, signs it with `Crypto.signText` (Ed25519
detached signature over the UTF-8 text, admin identity key) and uploads `{version, roster, signature}` with
`PUT /api/ws/{id}/roster` or `PUT /api/channels/{id}/roster` (`putRoster` in `workspace.js`):
```
{ "type": "sm2-roster", "scope": "ws" | "ch", "id": <workspace or channel id>, "version": <int, starts at 1>,
  "admin": <username>, "adminIdentity": <admin Ed25519 public key, base64>,
  "members": [ { "u": <username>, "id": <Ed25519 public key>, "x": <X25519 public key> }, ... ],
  "issued": <ms time>,
  workspace lists also: "nameEnc": <encrypted workspace name>, "keys": { <username>: <sealed workspace key> }
  channel lists also:   "ws": <workspace id>, "nameEnc": <encrypted channel name> }
```
Every change (approve, remove, channel members) uploads a new list with `version + 1`. For a channel the body also
carries a plain `members` list: the server uses only that to decide who may read and post, and keeps the signed text
as opaque data. Each app then checks:
- `Crypto.verifyRoster(text, signature, trustedAdminKey, scope, id)`: the signature is valid for the admin key *this
  device pinned* (not the one the server names); `type`, `scope` and `id` match the place it was fetched for;
  `adminIdentity` equals the pinned key; `version` is a whole number ≥ 1; each member has `u`, `id`, `x`, no duplicates.
- `checkVersion` in `workspace.js` remembers, in the encrypted vault, the highest version seen and a fingerprint of
  that text (`Crypto.hashText`, BLAKE2b). A lower version is refused (`ROSTER_ROLLBACK`); the same version with a
  different text is refused (`ROSTER_FORKED`).
- `nameEnc` in the list must equal the server's `name_enc` (`NAME_SWAPPED`), and a channel list's `ws` must be its workspace.
- Before encrypting for (or accepting from) a member, the keys the server returns for that user must equal `id` and
  `x` in the signed list, and the contact must not be in "key changed" state. Otherwise that member is skipped.

**Invite code and admin-key pinning.** The server returns a random `code` (stored as a SHA-256 hash). The admin's app
shows `code.tag`, where `tag = Crypto.keyTag(adminIdentity)` = the first 16 base64url characters (96 bits) of
BLAKE2b-256 of the admin's identity key. The joining app sends only `code` to `/api/ws/join` and keeps `tag`.
`trustedAdminKey` accepts the admin's key only if `Crypto.keyTag(key)` equals that tag, or the user has verified the
admin's safety number. The pair (admin name, admin key) is then pinned; if the server later names a different admin
or key, the workspace is blocked (`ADMIN_SWAPPED`).

**Workspace key and encrypted names.** At creation the admin's app makes a 32-byte random key (`Crypto.randomKey`).
It is handed out *inside the signed workspace list*: `keys[u] = Crypto.sealToKey(member.x, wsKey)`, a libsodium sealed
box (`crypto_box_seal`) to the member's X25519 key. A member opens their entry with `Crypto.openSealed` once the list
verifies. Names are encrypted with `Crypto.sealText(wsKey, name, context)`: XChaCha20-Poly1305, random 24-byte nonce,
output `base64(nonce || ciphertext)`, with associated data `"ws-name"` for workspace names and `"ch-name"` for channel
names, so a name can't be moved to the other kind. `Crypto.openText` reverses it.

**Channel messages (fan-out).** `fanOut` encrypts one envelope per member of the verified channel list (not for
yourself), using the same pairwise shared secret as 1:1 chats but `Crypto.deriveGroupMessageKey(shared, counter)`
(`crypto_kdf_derive_from_key` with context `"GrpKey__"` instead of `"MsgKey__"`). The envelope is the normal v2
envelope (`Crypto.encryptEnvelope`: ChaCha20-Poly1305 with the header as associated data, Ed25519 signature over
header and ciphertext). Header:
```
{ "version": 2, "sender", "recipient", "counter", "timestamp",
  "group": { "ws": <workspace id>, "ch": <channel id>, "rv": <channel list version> }, "pad": 256 }
```
- **Counters:** one outgoing counter per recipient (`gout`) and one last-seen counter per sender (`gseen`), separate
  from 1:1 counters. A new counter is `max(last + 1, current time in seconds)`, so it keeps rising even if the browser
  lost its saved counters. The counters are saved before anything is sent. The receiver drops any counter ≤ `gseen`.
- **Body** (the encrypted plaintext, JSON): `{"t": "text", "mid", "text": <text with leak mark>, "re"?, "rh"?}`, `{"t": "react", "to", "h", "e"}` or
  `{"t": "file", "mid", "id", "name", "size", "mime", "key", "hash"}`.
- All envelopes go in one `POST /api/channels/{id}/messages` as `items: [{recipient, payload}]`. The server stores
  them without the sender and with the time rounded down to the hour.
- **Receiving** (`handleIncoming`): the envelope is dropped if `group.ws`/`group.ch` don't match the channel it arrived
  in, if `recipient` isn't me, if the sender isn't in the signed channel list, if the sender's keys don't match that
  list, if the counter was already used, or if the signature or tag fails. The signature is checked against the key
  in the admin-signed list.

**Files.** `Crypto.encryptFile(bytes)` pads the file to a multiple of 64 KB (`sodium.pad`), encrypts it with
XChaCha20-Poly1305 under a fresh random key and a random 24-byte nonce, associated data `"sm2-file-v2"`, and returns
`blob = nonce || ciphertext` (size = padded size + 40 bytes) plus `hash = BLAKE2b-256(blob)`. Only `blob` is uploaded
(`POST /api/files`, stored on disk or in S3). The file `key` and `hash` travel only in the encrypted body above, once per
member. `Crypto.decryptFile` first compares the hash (`FILE_SWAPPED`), then tries `"sm2-file-v2"` and unpads; files from
before step 11.4 (`"sm2-file-v1"`, no padding) still open. A failed tag gives `FILE_TAMPERED`. Images are drawn on a
canvas with the viewer's name stamped across them. PDFs are opened with the bundled pdf-lib 1.17.1 (MIT,
`/shared/vendor/pdf-lib.min.js`, loaded on first use) and saved with the viewer's name and time on every page; files
that don't start with `%PDF-` and password-protected PDFs are refused. Every other file type is refused when sending
and again when opening (a modified app could still send one, so the receiving app is the real check).

**Leak marks.** For each recipient `u`, the sender's app computes
`wmKey = BLAKE2b-256(message "sm2-watermark-key", key = wsKey)` and
`tag = BLAKE2b-32bit(message "wm|<channel id>|<u>", key = wmKey)` (`Crypto.watermarkTag`), then
`Crypto.addWatermark` inserts, after the first character of the text, U+2060 + 32 characters (U+200B for 0, U+200C for 1,
highest bit first) + U+2060. The receiver accepts a text only if it carries exactly one mark and that mark is its own
tag (otherwise someone could frame another member). **Check a leaked text** (`traceLeak`) reads the single mark
(`Crypto.readWatermark`) and compares it with the tag of every current member, contact and past sender of the channel.
Every member holds `wsKey`, so a match is evidence, not proof. `Crypto.stripWatermark` removes only exact mark sequences.

## Keys stored on the device (v2 web client)

- At sign-up the browser generates the Ed25519 identity key pair and the X25519 exchange key pair.
- The password is turned into a 32-byte storage key with Argon2id (`crypto_pwhash`, INTERACTIVE limits, random 16-byte salt).
- Private keys, contacts, counters and chat history are encrypted with XChaCha20-Poly1305 (`crypto_aead_xchacha20poly1305_ietf`, random 24-byte nonce, associated data `sm2-local-v1`) and only that ciphertext is written to `localStorage["sm2.vault.<username>"]`.
- New keys are made only at sign-up, or when the user signs in on a browser that has no keys and confirms it.

## Trust on first use and key changes

- The first identity key the client sees for a contact is remembered (inside the encrypted vault).
- Before every send, and every ~10 s for the open chat, the client fetches the contact's keys again.
- If the identity key is different, the chat shows "security key changed", **sending is blocked** and incoming messages from that contact are held, until the user compares the new safety number and accepts it. Accepting resets the contact to "not verified".
- "Verified" is shown only after the user confirms that the safety numbers match.
- `attacks/test_mitm_key_swap.py` checks this with a real server-side key swap.

## CipherBridge: messages through Telegram (🔒SM2)

Telegram's normal chats and bot chats are not end-to-end encrypted. CipherBridge adds our encryption on top:
the user writes the message in our app, the app seals it, and only the sealed text goes into Telegram.

**Sealing** (`sealForTelegram()` in `frontend/web/js/chat.js`, format in `frontend/web/js/sm2.js`):
1. Same steps as a normal v2 message: re-check the contact's keys (trust on first use), take the next message number
   for that contact, derive the per-message key, encrypt with ChaCha20-Poly1305 and sign with Ed25519.
2. The header gets one extra field, `channel: "telegram"`. It is inside the signed and authenticated header.
3. The text is `🔒SM2:` + base64url (no padding) of the envelope JSON `{header, nonce, ciphertext, signature}`.
   It must fit in one Telegram message (4096 characters), so the message itself is limited to 1500 characters.
4. Sensitive messages can't be sealed for Telegram: a pasted text can't disappear on a timer.

**Opening** (`openSm2()` in `chat.js`), in this order:
1. Decode the text. Refuse it if it isn't version 2 with `channel: "telegram"`.
2. Refuse it if `recipient` isn't me ("sealed for someone else") or `sender` is me.
3. Fetch the sender's keys and apply trust on first use. A changed key means: review it first, nothing is opened.
4. Check the Ed25519 signature and the Poly1305 tag. Any change to the text fails here ("tamper check").
5. Replay check: Telegram messages can be opened in any order, so the client keeps the list of message numbers
   it has already opened from each contact (`tgSeen` in the encrypted vault). A number seen before is refused.
   Since the audit fix a text is also refused when its signed `timestamp` is more than 30 days old (or more than an hour
   in the future), and the list keeps each number with its time for those 30 days, so it no longer forgets after 1000
   messages. Limit: a NEW vault (another device, or keys restored from the phrase) starts with an empty list, so a
   genuine text from the last 30 days can be opened once more there; older ones can't.

The two routes can't be mixed up: the inbox refuses any envelope with a `channel` field, and the paste box refuses
any envelope without `channel: "telegram"`. Both routes share one counter per contact, so a message number, and so
a message key, is never used twice.

## Telegram login (Mini App)

1. Telegram opens the Mini App at `/tg/` and gives it `Telegram.WebApp.initData`, signed by Telegram.
2. The Mini App sends that string to `POST /api/tg/auth`. The server (`backend/app/telegram_auth.py`) checks it
   as described at https://core.telegram.org/bots/webapps ("Validating data received via the Mini App"):
   - `secret_key = HMAC-SHA256(key = "WebAppData", message = bot_token)`
   - `data_check_string` = every field except `hash`, sorted by name, as `key=value`, joined with `\n`
   - accept only if `hex(HMAC-SHA256(key = secret_key, message = data_check_string)) == hash`
     (compared with `hmac.compare_digest`), and `auth_date` is less than 1 hour old.
3. The user id is read only from the checked data. The account is `tg_<telegram id>`. `tg_` names can't be
   registered or used with a password, so a valid Telegram signature is the only way in.
4. The private keys are made on the phone and kept in the same encrypted vault as the web app, locked with a
   PIN (Argon2id) instead of a password. The PIN never leaves the device.
5. The bot only ever handles 🔒SM2 ciphertext (its Decrypt button opens `/tg/?m=<sealed text>`). It never decrypts.

## Recovery phrase (step 10b)

**Why.** The private keys live in the browser, locked with a key made from the password. After a forgotten-password
reset (step 10a) the new password can't unlock them. A recovery phrase lets the user get the *same* keys back, so contacts
see no "security key changed" warning.

**Phrase.** 8 words from the 2048-word BIP-39 English list (MIT licence; used only as a word list), each chosen with
libsodium's `randombytes_uniform` (no modulo bias, never `Math.random`). 8 x 11 bits = **88 bits**. It is shown once with
Copy, Download and Print, and the user types back 2 random words before it counts as saved. It is never stored and never
sent: the page clears the words when the dialog closes.

**Locked copy.** `normalize(phrase)` (lowercase, single spaces, every word must be in the list) goes through Argon2id
(`crypto_pwhash`, interactive limits, random 16-byte salt) to a 32-byte key. The exported private keys (identity and
exchange private keys, the public keys, the signature) are sealed with XChaCha20-Poly1305: random 24-byte nonce, associated
data `sm2-recovery-v1` (the local vault uses `sm2-local-v1`, so one kind of ciphertext is never accepted as the other).
The server stores `{salt, nonce, ciphertext}` per user (`PUT/GET /api/recovery`, own copy only). It can't open it.

**Restore.** After a reset the user signs in with the new password. The saved vault can't be opened, the browser finds a
recovery copy, asks for the phrase, opens the copy, and builds a **new vault under the new password** from the same keys.
The public keys on the server are unchanged, so nothing is republished and contacts see no change.

**Message numbers.** Contacts block any number at or below the highest they saw from us ("replay"). A rebuilt vault has lost
its counters, so it starts every counter from the current time in seconds (`outFloor`), like channels already do. The
browser test fails without this. (Since the final pass this applies to every new vault, not only restored ones.)

**Limits (honest).**
1. Whoever has the 8 words has the keys. A stolen database alone is not enough (88 bits, Argon2id), but the words are the weak spot: store them privately.
2. Lose the words **and** the password and the keys are gone for good; the server can't help.
3. Only the keys are recovered. Chat history, contact trust pins and "verified" marks stay only on the device that had them, so after a restore every contact is trusted on first use again (a key swapped during that gap would go unnoticed).
4. The phrase is a JavaScript string and can't be wiped from memory like a byte buffer; the page clears it from the screen.
5. Creating a new phrase replaces the old copy; a stolen session could replace it too (it can only lock the owner out of recovery, not read anything).
6. Mini App (Telegram) accounts have a PIN and no password reset, so they don't get this feature.
7. A malicious server can withhold the copy (the user then only gets new keys and contacts see the warning) or serve an older copy after the phrase was changed (it opens only with the old phrase). The restore dialog shows when the copy was saved.
8. A new or restored vault's message numbers start from the device clock. A clock that runs far behind would make contacts reject new messages as replays until the clock is fixed.
9. After a reset, an attacker who controls the email can still download the locked copy; without the 8 words it is useless to them.

