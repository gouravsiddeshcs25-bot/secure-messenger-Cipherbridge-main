# 🛡️ Secure Messenger: Cybersecurity Skill Lab

A cybersecurity skill lab and proof-of-concept secure messenger demonstrating end-to-end encryption (E2EE), zero-knowledge server storage, ephemeral sensitive messaging, and client-side Data Loss Prevention (DLP). 

The system compares a **deliberately insecure baseline (Client v1)** against a **hardened cryptographic client (Client v2)** and provides automated Python attack scripts proving how each holds up under active adversarial attacks.

Step 11 adds a **Campus Secure Workspace**: an end-to-end encrypted team chat (think "Slack for an exam cell") with
channels, encrypted files and leak tracing, where the server stores only ciphertext. Steps 9 and 10 put the app on the
internet and add email password reset and a recovery phrase for the keys.

**Live site:** https://secure-messenger-cipherbridge.onrender.com/v2/ (free plan: the first request after 15 idle minutes takes about a minute).
v1 and the lab pages are switched off there, so the attack suite and the v1 demo run on the laptop.

---

## ✨ Features
- **1:1 chats (v2):** end-to-end encrypted in the browser, signed keys, safety numbers, a blocking key-change warning,
  sensitive messages with a timer and view-once, and a DLP check that spots card numbers and API keys.
- **Workspaces and channels:** an admin creates a workspace, shares an invite code (`code.tag`, where the tag is a hash
  of the admin's key) and approves each person who joins. Member lists are signed by the admin (Ed25519), and apps
  refuse an older or changed list. Workspace and channel names are encrypted. A channel message is encrypted
  separately for each member with the existing pairwise keys, so the server can't add itself as a reader.
  A removed member is locked out (attacks 11 and 12).
- **Encrypted files in channels:** each file is encrypted on the device (XChaCha20-Poly1305, its own random key), and
  only ciphertext is stored: on local disk, or in an S3 bucket (Floci on the laptop, real AWS later). The key and a
  BLAKE2b hash of the stored file travel inside each member's encrypted message (attack 13).
- **Leak tracing:** images open with the viewer's name stamped across them (click to zoom). Every channel text carries
  an invisible per-member mark, and **Check a leaked text** says whose copy it was. This is evidence, not proof (attack 14).
- **Less metadata:** texts are padded to 256-byte blocks and files to 64 KB blocks, v2 message times are stored rounded
  down to the hour, and the server keeps no access log with IP addresses (attack 15).
- **Installable app:** `/v2/` can be installed like an app (Chrome/Edge, or "Add to home screen" on a phone). Its
  service worker only shows an offline page and never stores code, API answers or keys.
- **CipherBridge (Telegram):** the same v2 client as a Telegram Mini App, plus `🔒SM2:` sealed texts for any chat.
- **Email, password reset and recovery phrase (step 10):** optional email with a confirm link (24 h) and a "Forgot password?"
  link (30 min, once, confirmed emails only; a reset ends every session). An 8-word recovery phrase locks a copy of the keys
  that the server cannot open, so after a reset the same keys come back and contacts see no "key changed" (attacks 17 and 18).
  Only the keys are recovered, not chat history. Whoever has the words has the keys. Telegram accounts get neither.
- **Public deployment (step 9):** Render + Litestream + Neon Object Storage, Telegram bot on a webhook (attack 16).
- **Replies and reactions (step 12.5):** in 1:1 chats and channels, inside the encrypted message. The server sees one more
  message, not that it is a reaction (attack 20).
- **Our server's side (step 12.3):** drag the line across any chat to see the same messages as the server stored them.
- **Try to break it (`/v2/lab/`, step 12.4):** visitors attack a message themselves, without an account.
- **Attack lab:** 20 attacks run against v1 and v2; latest run 20/20 PASS ([docs/RESULTS.md](docs/RESULTS.md)).

## 🧭 Architecture
```mermaid
flowchart LR
    subgraph Devices["User devices: private keys never leave here"]
        V2["v2 web app or installed app (/v2/)"]
        TG["CipherBridge Mini App (/tg/)"]
        V1["v1 insecure client (/v1/)"]
    end
    V2 -- "ciphertext + session token" --> API["FastAPI server (backend/app)"]
    TG -- "ciphertext + session token" --> API
    V1 -- "plaintext, no login (attack target)" --> API
    API --> DB[("SQLite: password and token hashes, public keys, ciphertext, signed member lists")]
    API --> FS[("File storage: local disk, S3 (Floci), or Neon Object Storage on the live site; ciphertext only")]
    TG -- "🔒SM2 text only" --> TGS["Telegram servers and bot"]
    API -- "confirm / reset links" --> MAIL["Brevo email API (laptop: outbox folder)"]
    TGS -- "live site: webhook with secret header" --> API
    API -. "live site: Litestream backup and restore" .-> FS
    ATK["attacks/run_all_attacks.py"] -. "same attacks on v1 and v2" .-> API
```
Live site vs laptop, with Render, Neon, Brevo and the webhook drawn out: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 📑 Table of Contents
1. [Problem Statement](#-problem-statement)
2. [Threat Model & Security Design](#-threat-model--security-design)
3. [Cryptographic Architecture](#-cryptographic-architecture)
4. [Tech Stack](#-fixed-tech-stack)
5. [Directory Layout](#-project-structure)
6. [Quickstart & Setup](#-quickstart--setup)
7. [Running the Web Clients](#-running-the-web-clients)
8. [CipherBridge: Telegram Setup](#-cipherbridge-telegram-setup-windows)
9. [Data Loss Prevention (DLP) Subsystem](#-data-loss-prevention-dlp-subsystem)
10. [Automated Attack Lab & Results](#-automated-attack-lab--results)
11. [Honest Security Limitations](#-honest-security-limitations)
12. [Future Work](#-future-work)

---

## 🎯 Problem Statement
Most modern messaging applications protect data in transit (via TLS) and end-to-end between active endpoints. However, they leave sensitive data vulnerable post-delivery:
- Messages persist indefinitely in plaintext on servers or client databases.
- Breached server operators can dump message histories.
- Recipients can retain, screenshot, or leak confidential credentials.
- Lost or stolen unlocked devices expose long-term private keys and histories.

**Secure Messenger v2** enforces a zero-knowledge architecture where the server cannot decrypt messages, every message gets its own key derived from a shared secret and a counter, and sensitive messages self-destruct upon reading or expiration.

---

## 🥋 Threat Model & Security Design
The full table (each adversary linked to the test that checks it) is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

| Adversary | What they try | Defense in v2 |
| :--- | :--- | :--- |
| **Network or server in the middle** | Swap public keys, replay or change messages | Ed25519-signed keys, trust on first use with a blocking key-change warning, safety numbers; signed counters; ChaCha20-Poly1305 tag + Ed25519 signature |
| **Breached server / stolen database** | Read the database file | Only ciphertext, Argon2id password hashes and SHA-256 token hashes are stored |
| **Someone without the right account** | Read, send as, or delete for another user; guess passwords; reuse old tokens | Session on every call, user taken from the token, ownership checks, login rate limit (429), logout and 24h expiry |
| **Script injection (XSS)** | HTML/JS in a name or message | Strict username rule; all text drawn with `textContent` |
| **Telegram** | Read or change chats; forge a Telegram login | 🔒SM2 sealed text (only ciphertext reaches Telegram); `initData` HMAC check with 1-hour limit |
| **Stolen device** | Open browser storage | Keys and history sealed with Argon2id + XChaCha20-Poly1305 under the password (Mini App: PIN) |
| **Hacked server in a workspace** | Add itself to a channel, roll back a member list, swap a stored file | Admin-signed member lists with version checks; invite code pins the admin's key; files checked by a BLAKE2b hash and Poly1305 tag |
| **Removed or leaking member** | Keep reading after removal; forward a paper | Server lockout and ban; nothing new is encrypted for them; per-member marks and name stamps point to whose copy leaked |

---

## 🔐 Cryptographic Architecture
Detailed cryptographic formulas and packet diagrams are in [docs/PROTOCOL.md](docs/PROTOCOL.md).

All cryptographic primitives are provided client-side by **libsodium** (`libsodium-wrappers-sumo` bundled locally in `frontend/shared/vendor/libsodium.js` without any external CDN dependencies):
- **Identity & Signatures**: `Ed25519` (`crypto_sign`)
- **Key Exchange**: `X25519` Diffie-Hellman (`crypto_scalarmult`)
- **Per-Message Keys** (no Double Ratchet yet: all keys come from one shared secret, so stealing it exposes the whole conversation): `BLAKE2b`-based KDF (`crypto_kdf_derive_from_key`)
- **Authenticated Encryption with Associated Data**: `ChaCha20-Poly1305 (IETF)` (`crypto_aead_chacha20poly1305_ietf`)
- **Out-of-Band Fingerprint**: 24-digit formatted Safety Number derived via `crypto_generichash` over lexicographically sorted public keys
- **Local Passphrase Protection**: `Argon2id` (`crypto_pwhash`) memory-hard key derivation
- **Workspaces (step 11)**: member lists signed with `Ed25519`; the workspace key handed to each approved member with `crypto_box_seal`; names and files encrypted with `XChaCha20-Poly1305`; channel message keys from the pairwise secret with a separate KDF context (`GrpKey__`); padding with `sodium.pad` (ISO/IEC 7816-4)

---

## 🛠️ Fixed Tech Stack
- **Backend**: Python 3.10+ (tested with 3.13) + FastAPI + SQLite (standard `sqlite3` module)
- **Clients**: Plain HTML5 + Vanilla ES6 JavaScript + CSS3 (no external frontend frameworks)
- **Cryptography**: `libsodium.js` (bundled locally, strictly zero-knowledge server)
- **Attack Automation**: Python 3 (`requests`, `pynacl`, `cryptography`)
- **Transport**: REST API with real-time HTTP polling

---

## 📂 Project Structure
```text
secure_messenger/
├── backend/
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py             # FastAPI app; serves / (landing), /v1, /v2, /tg, /shared
│   │   ├── routes.py           # v2 API (/api/...), Telegram (/api/tg/...), insecure v1 API (/api/v1/...)
│   │   ├── auth.py             # Argon2id passwords, sessions, require_user, rate limits
│   │   ├── telegram_auth.py    # Telegram Mini App initData check (HMAC-SHA256)
│   │   ├── database.py         # SQLite tables and queries (? parameters only)
│   │   ├── workspace_routes.py # workspaces, invites, signed member lists, channels, encrypted files
│   │   ├── workspace_db.py     # the workspace tables
│   │   └── storage.py          # file storage: local disk (default) or S3 (Floci / AWS)
│   ├── bot/bot.py              # CipherBridge Telegram bot
│   └── data/                   # git-ignored; holds messenger.db and blobs/ (encrypted files)
├── frontend/
│   ├── shared/                 # /shared/: crypto.js (libsodium wrapper), dlp.js, ui.css, vendor/libsodium.js
│   ├── landing/                # / : home page
│   ├── legacy-insecure/        # /v1/: deliberately insecure client (the attack target)
│   ├── web/                    # /v2/: hardened client; js/ = app, chat, vault, api, dom, sm2, workspace;
│   │                           #       manifest.webmanifest + sw.js + offline.html (installable app)
│   └── telegram-miniapp/       # /tg/: the v2 client signed in through Telegram (index.html is generated)
├── attacks/                    # 18 attack modules + run_all_attacks.py (see the table below)
├── docs/                       # THREAT_MODEL, PROTOCOL, ARCHITECTURE, RESULTS, REPORT, DEMO, VIVA, API-NOTES, PROJECT-CONTEXT
├── contracts/                  # API.md: the frontend/backend contract
├── scripts/                    # run_demo.py, demo_seed.py, build_miniapp.py, check.ps1 / check.sh
├── secrets/                    # git-ignored except .env.example and README.md
├── plan/ · prompts/ · .claude/ # project plan, step prompts, Claude Code setup
└── README.md · START-HERE.md · CLAUDE.md
```

---

## 🚀 Quickstart & Setup

### 1. Prerequisites
- Python 3.10+ (tested with 3.13)
- Node.js 18+ (the attack suite uses it to run the same crypto code as the browser)

### 2. Install and start (Windows PowerShell)
```powershell
cd Secure_Messenger
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python scripts\run_demo.py --no-telegram      # server only; or: python -m uvicorn backend.app.main:app --port 8000
```

### 2. Install and start (bash: macOS, Linux, Git Bash)
```bash
cd Secure_Messenger
python -m venv .venv
source .venv/bin/activate            # Git Bash on Windows: source .venv/Scripts/activate
python -m pip install -r backend/requirements.txt
python scripts/run_demo.py --no-telegram
```

### 3. Run the attack suite (second terminal)
```powershell
python attacks\run_all_attacks.py    # expect 20/20 PASS
```
```bash
python attacks/run_all_attacks.py    # expect 20/20 PASS
```

### 4. Optional: keep files in S3 (Floci, a local AWS emulator)
Without this step, encrypted files go to `backend\data\blobs\`. Floci runs the AWS S3 API on your laptop in Docker
(same API, free, offline, but not Amazon's servers). Needs Docker Desktop.
```powershell
docker run -d --name floci -p 4566:4566 floci/floci:latest    # later: docker start floci
```
Then open `secrets\.env` yourself (`notepad secrets\.env`) and add these six lines. `test` is a dummy value that
Floci accepts; never put real AWS keys anywhere except this file.
```text
FILE_STORAGE=s3
S3_ENDPOINT_URL=http://localhost:4566
S3_BUCKET=secure-messenger-files
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=test
AWS_SECRET_ACCESS_KEY=test
```
Restart the server. The bucket is created on first start. Attack 13 then reads the bucket instead of the disk.
For real AWS later: remove `S3_ENDPOINT_URL` and use real credentials (still only in `secrets\.env`).
Remove the lines to go back to local disk. bash: the same `docker run` command; edit the file with any editor.

### 5. Optional: install the app
- **Chrome or Edge on the laptop:** open http://127.0.0.1:8000/v2/ and click the install icon at the right end of the
  address bar (or the browser menu → install / "Apps").
- **Phone:** open the `/v2/` page over HTTPS (for example the cloudflared address + `/v2/`), then browser menu →
  **Add to home screen** / **Install app**. Browsers only allow installing from HTTPS or `localhost`.
- What it does: the app opens in its own window. Its service worker only shows an "offline" page when there is no
  network; it never stores the app's code, API answers or keys, so every start loads the current code from the
  server (you still trust the code the server sends, and a fix reaches you on the next load). The Mini App is not installable.

---

## 🖥️ Running the Web Clients

Open your browser to:
- **Lab Switchboard**: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
- **Client v1 (Insecure Target)**: [http://127.0.0.1:8000/v1/](http://127.0.0.1:8000/v1/)
- **Client v2 (Hardened E2EE)**: [http://127.0.0.1:8000/v2/](http://127.0.0.1:8000/v2/)
- **CipherBridge Mini App** (open it from Telegram): [http://127.0.0.1:8000/tg/](http://127.0.0.1:8000/tg/)

### Walkthrough: End-to-End Encrypted Exchange in Client v2
1. Open [http://127.0.0.1:8000/v2/](http://127.0.0.1:8000/v2/) in two different browsers (or a normal and a private window).
   One account per browser: keys live in the browser that created them.
2. **Create account** as `alice` in one and `bob` in the other. Keys are made in the browser and locked with the password.
3. As alice, search `bob` and open the chat. Click **Not verified**: both sides show the same safety number. Compare and
   press **Numbers match** on both.
4. Send a message. Click the lock line under it (**Sent encrypted**) to see the counter, cipher and the exact JSON the server got.
5. Turn on **Sensitive**, pick 30 s, **View once**, and optionally **Ask for password to open**. Bob sees a locked card,
   reveals it, and it burns when the timer ends.
6. Typing something like `4111 1111 1111 1111` switches Sensitive on by itself (DLP).

### Walkthrough: a workspace channel
Use three browsers or Chrome profiles (private windows delete keys when closed): `examcell` (admin), `bob`, `mallory`.
1. As `examcell`, next to **Workspaces** click **New** and name it. Open the workspace, click **Invite** and copy the
   code (it has a dot in it).
2. As `bob` and `mallory`, click **Join** and paste the code. As `examcell`, open the workspace and **Approve** each of them.
3. As `examcell`, click **New channel** and pick the members. Post a text, and attach an image with the paperclip.
4. As `bob`, open the image: it shows with `bob`'s name stamped across it (click to zoom).
5. As `examcell`, **Remove** `mallory`. Nothing new is encrypted for her, and the server answers 404 to her channel requests.
6. Copy a channel text from `bob`'s screen. In the channel, click the member chip at the top, then
   **Check a leaked text** and paste it: it names `bob`'s copy (evidence, not proof).

---

## 📨 CipherBridge: Telegram Setup (Windows)

CipherBridge is the v2 messenger inside Telegram. Write a message, tap **Seal for Telegram**, and paste the
`🔒SM2:...` text into any Telegram chat. Telegram only stores the scrambled text; the receiver opens it with
**Open a Telegram message** (in the Mini App or at `/v2/`). The bot never sees readable text.

1. **Create the bot.** In Telegram, open @BotFather, send `/newbot`, pick a name and a username ending in `bot`.
   Copy the token it gives you. Also send `/setinline`, tap your bot (or type its name with `@`), and type `Seal a message`.
2. **Install cloudflared** (laptop demo only: gives the laptop a public https address, because Telegram only opens https pages. The live site already has one):
   `winget install --id Cloudflare.cloudflared`, then open a new terminal.
3. **Put the token in `secrets\.env`** (`copy secrets\.env.example secrets\.env`, then `notepad secrets\.env`):
   `TELEGRAM_BOT_TOKEN=<token from BotFather>`. Never commit or share this file.
4. **Start everything with one command:** `python scripts\run_demo.py`. It starts the server, the tunnel
   (`--protocol http2`, because some networks block QUIC) and the bot, and passes the new tunnel address to the bot,
   so you never copy it by hand. Ctrl+C stops all three.
5. In Telegram, open your bot and press **Start**, then **Open CipherBridge**. Choose a PIN; your keys are made on the phone.
6. To receive: forward a `🔒SM2:` message to the bot and tap **Decrypt**, or paste it into **Open a Telegram message**
   (Mini App or `/v2/`).

Manual way (three terminals): server, `cloudflared tunnel --protocol http2 --url http://localhost:8000`, then set
`MINIAPP_URL=https://<tunnel>/tg/` in `secrets\.env` and run `python backend\bot\bot.py`. The quick-tunnel address
changes on every cloudflared restart. Telegram (and our server) still see who talks to whom and when; only the content is hidden.

---

## 🌍 Deploy online (Render + Neon, free)

The same app runs publicly with a fixed address, so the Mini App no longer loses its keys when a tunnel address changes.

- **Render** runs the `Dockerfile` (web service, free plan, Docker). With `PUBLIC_MODE=1` the insecure v1 client, `/api/v1`,
  the lab dump and the API docs pages are not served, and the bot works through a webhook (`/api/tg/webhook`, secret header).
- **Litestream** (inside the image) backs up the SQLite database into a **Neon Object Storage** bucket about once a second
  and restores it when the server starts, because Render's free plan wipes the disk on every restart. Encrypted files go to
  the same bucket (`FILE_STORAGE=s3`).
- **Settings** (typed on Render's *Environment* page, never in the repo, no quotes around values): `PUBLIC_MODE=1`,
  `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET` (`python -c "import secrets; print(secrets.token_urlsafe(32))"`, 32+
  characters), `MINIAPP_URL` (`https://<your-service>.onrender.com/tg/`), `FILE_STORAGE=s3`, `AWS_ENDPOINT_URL_S3`,
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `S3_BUCKET`, `AWS_REGION=us-east-2`. Do not set `LAB_MODE`.
- **Check:** `python scripts\check_s3.py <file with the storage keys>` tests the bucket without printing a key. Restart the
  service and sign in again to prove the backup restores. If the start log says it could not read the backup bucket, the
  `[diag]` lines under it say which setting is wrong.
- **Email (step 10a):** add `BREVO_API_KEY` and `MAIL_FROM` (the sender address you verified in Brevo) on Render for
  confirmation and reset emails. On the laptop leave them out: emails are then written to `backend\data\outbox\` so the
  attack suite can read the links (attack 17). Mails from a Gmail sender may land in spam.
- **Limits:** the free plan sleeps after 15 minutes idle (first request ~1 minute). The laptop demo and the public site share
  one bot: `run_demo.py` moves the bot to the laptop, a Render restart moves it back. See limits 16-19 in
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## 🔍 Data Loss Prevention (DLP) Subsystem

Client v2 includes a pre-transmission Data Loss Prevention (DLP) engine in [frontend/shared/dlp.js](frontend/shared/dlp.js):
- **Aadhaar-like 12-digit IDs**: Matches `XXXX XXXX XXXX` or contiguous digits starting with `[2-9]`.
- **Credit Card Numbers**: Scans 13–19 digit card numbers and validates them with the **Luhn algorithm (Mod 10)**. Fake numbers or order IDs failing Luhn are ignored.
- **API Keys & Credentials**: Detects AWS Access Keys (`AKIA...`), GitHub Tokens (`ghp_...`), OpenAI keys (`sk-...`), Slack tokens (`xox...`), private key headers, and password assignments.

**Behavior**: When sensitive content is typed:
1. An amber DLP banner identifies the exact pattern.
2. **Sensitive Mode is locked ON** so the message is guaranteed ephemeral delivery with server TTL and one-time viewing.

---

## 🧪 Automated Attack Lab & Results

The attack lab executes the identical attack vectors against both **Client v1** and **Client v2**.

### Run the Entire Attack Suite
```powershell
python attacks\run_all_attacks.py
```
```bash
python attacks/run_all_attacks.py
```

### Latest results (copied from [docs/RESULTS.md](docs/RESULTS.md), which the suite writes): 20/20 PASS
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

Detailed technical explanations are preserved in [docs/RESULTS.md](docs/RESULTS.md).

### What each attack proves
| # | Attack (file) | v1 shows | v2 proves |
| :- | :--- | :--- | :--- |
| 1 | MITM key swap (`test_mitm_key_swap.py`) | a swapped key goes unnoticed | a changed key is caught and sending is blocked until reviewed |
| 2 | Replay (`test_replay_attack.py`) | the same message is accepted twice | counters stop re-sent messages |
| 3 | Tamper (`test_tamper_ciphertext.py`) | changed text is shown | one flipped bit fails the Poly1305 tag |
| 4 | Database dump (`test_database_dump.py`) | messages readable in the DB file | the DB holds only ciphertext |
| 5 | Expired message (`test_expired_message.py`) | old messages stay readable | expired envelopes are gone and the key is wiped |
| 6 | Unauthorized access (`test_unauthorized_access.py`) | anyone reads, spoofs, deletes | 401/403/404, and 429 after 5 wrong passwords |
| 7 | Forged Telegram login (`test_telegram_auth.py`) | any name is accepted | only Telegram-signed, fresh `initData` logs in |
| 8 | Telegram reads the chat (`test_telegram_view.py`) | Telegram can read plain text | Telegram stores only ciphertext; changes and re-opens are caught |
| 9 | Old/stolen session (`test_session_theft.py`) | no session needed at all | logged-out, expired, made-up and DB-stolen tokens all fail |
| 10 | Script injection (`test_xss.py`) | an HTML name runs script (innerHTML) | HTML names refused; all text drawn as text (code scan) |
| 11 | Removed member (`test_channel_removed_member.py`) | no channels; anyone reads by name | a removed member or outsider gets 404 on inbox, list, files, posting and rejoining |
| 12 | Server adds a fake member (`test_roster_forgery.py`) | the server's own account reads the group | five server tricks (edited list, self-signed list, swapped keys, old list, fake admin) all refused |
| 13 | Steal stored files (`test_file_storage.py`) | the pasted content sits in the DB as plain text | disk or S3 bucket holds only ciphertext; a changed byte, a swapped file and a wrong key are refused; only the uploader can delete a file, and files are deleted after 30 days |
| 14 | Trace a leaked copy (`test_leak_trace.py`) | every copy is identical | the invisible mark names whose copy leaked; a clean text accuses nobody |
| 15 | Server learns metadata (`test_metadata.py`) | exact length and exact second stored | texts padded to 256 bytes, files to 64 KB, times rounded to the hour, no IP access log, no readable "sensitive" mark |
| 16 | Attack the public site (`test_public_mode.py`) | v1 client, `/api/v1` and the lab dump answer anyone | with `PUBLIC_MODE=1`: v1, `/api/v1`, the dump and the API docs pages are 404, a fake Telegram webhook call is 401, password guessing with fake addresses hits a per-username limit (429), and junk Telegram logins or failed sign-ups can't lock real users out |
| 17 | Take over via reset link (`test_password_reset.py`) | v1 has no passwords: using a name is enough | same answer and speed for every email, 20 guessed links refused, used and expired (30 min) links refused, links ignore a fake Host header, only confirmed emails reset, an email confirmed on one account can't move to another, a reset ends every session |
| 18 | Steal or abuse the recovery copy (`test_recovery.py`) | v1 has no keys; messages are plain text in the database | the database holds neither the private keys nor the phrase words, each user can only read and write their own copy, a wrong or someone else's phrase and a changed copy fail, after a password reset the phrase gives back the same keys (no "key changed"), oversized or malformed copies are refused, uploads are rate-limited |
| 19 | Flood a 1:1 inbox (`test_inbox_flood.py`) | v1 stores and returns everything anyone sends | 60 messages a minute per sender (429), at most 1000 waiting per inbox (429), one fetch returns at most 500 |
| 20 | Spy on or fake a reaction (`test_reactions.py`) | v1 has none; sent as a normal message, the server reads it | Replies and reactions are inside the encrypted, signed message; changed, forged, replayed or odd ones are refused |

---

## ⚠️ Honest Security Limitations
Full list in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#5-known-limits-honest-boundary). The main ones:
1. **Per-message keys, but no Double Ratchet yet.** All message keys come from one long-term shared secret per pair; a stolen private key plus saved ciphertext reveals old messages.
2. **The served code is trusted.** A compromised server could send JavaScript that leaks keys (true for any web app). Installing the app doesn't change this: the service worker never caches code.
3. **Recipients can keep a copy.** Expiry and view-once run in the recipient's app; a modified app or a photo of the screen gets around them.
4. **Metadata is reduced, not hidden.** Our server (and Telegram, for 🔒SM2 texts) sees who talks to whom and who is in a channel. Padding hides the exact size but not the size bucket; times are rounded to the hour, except that a timer message keeps an exact delete time (`expires_at`); the server sees IP addresses while handling requests, it just doesn't log them.
5. **Workspace limits.** The workspace key isn't changed when a member is removed: they keep that key and the names they already saw (they get no new messages). A hacked server can freeze or withhold member lists and messages (it can't forge a list), and it sees who is in which channel. Channel keys are the same in both directions of a pair (random nonces keep this safe).
6. **Leak tracing is evidence, not proof.** Retyping the text or an app that strips invisible characters removes the mark; every member holds the key that makes marks. Channels share only images and PDFs: images are shown with the viewer's name stamped on them, and PDFs are saved with the viewer's name and the time on every page. A PDF stamp is part of a file on disk, so someone with a PDF editor could remove it; it deters and traces casual leaks.
7. **Transport and hosting.** Locally it is plain http, and through the tunnel Cloudflare is in the path. The live site uses https, but Render, Neon and Brevo can see metadata (Brevo also the reset links). The free plan sleeps and a crash can lose about the last second of database changes.
8. **Email reset and recovery phrase.** Whoever controls your confirmed email inbox can reset your password (not open old messages without the 8 words). Whoever has the 8 words has the keys; lose the words and the password and the keys are gone. Only keys are recovered, not history; a stolen session can replace the stored copy; the server can withhold it. Telegram accounts have neither feature.
9. **Public rate limits.** The visitor address can't be trusted behind Render's proxy (a live test showed 8 wrong logins never limited), so logins are limited per username (10 a minute) and sign-ups 60 a minute in total: someone can slow down a victim's sign-in for a minute.

---

## 🔮 Future Work

(Built since this list was first written: per-member invisible marks (attack 14), public deployment, email reset and a recovery phrase (attacks 16 to 18).)

1. **Double-Ratchet Key Agreement**:
   - Upgrading from per-message keys (one shared secret + counter) to the full Signal Double-Ratchet protocol (combining asymmetric DH ratchet with symmetric KDF chains), so a key stolen today doesn't open old messages and the chat recovers after a leak.
2. **Post-Quantum Cryptography (PQ-KEM)**:
   - Integrating hybrid post-quantum key encapsulation (X25519 + ML-KEM-768) to guard against "store now, decrypt later" attackers with future quantum computers.
3. **Group key rotation on removal**:
   - Make a new workspace key when a member is removed and hand it only to the people who stay (names then need re-encrypting, which needs a rename route); also per-direction channel keys.
4. **Sealed sender**:
   - Hide who sent a message from the server. Tried as step 11.5 and skipped on purpose: it needs a send route without a login (against our rule that the sender always comes from the session), and the server would still see the logged-in browser, the IP address and the time.
5. **Our own domain for email**, so reset mails stop landing in spam.
6. **Recovery for Telegram accounts** (today a lost PIN means new keys).
7. **WhatsApp Web extension** (or an Android keyboard) that seals text before the app sees it, and **group chats** beyond workspace channels.
