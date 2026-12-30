# Architecture

How the parts fit together, on the public site and on the laptop. Crypto details: [PROTOCOL.md](PROTOCOL.md). What each
part can see: [THREAT_MODEL.md](THREAT_MODEL.md).

## Public site (step 9)
```mermaid
flowchart LR
    subgraph Devices["User devices: private keys never leave here"]
        V2["v2 web app / installed app (/v2/)"]
        TG["CipherBridge Mini App (/tg/)"]
    end
    subgraph Render["Render free web service (Docker, non-root user, PUBLIC_MODE=1)"]
        API["FastAPI server (backend/app)"]
        DB[("SQLite file on a disk that is wiped on restart")]
        LS["Litestream (continuous backup, restore at start)"]
        API --> DB
        DB --- LS
    end
    subgraph Neon["Neon Object Storage bucket (S3-compatible)"]
        BK[("database backup")]
        FS[("encrypted files, ciphertext only")]
    end
    V2 -- "https: ciphertext + session token" --> API
    TG -- "https: ciphertext + session token" --> API
    LS -- "about once a second / restore" --> BK
    API -- "FILE_STORAGE=s3" --> FS
    API -- "confirm and reset links (Brevo API)" --> BR["Brevo (transactional email)"]
    TGS["Telegram servers and bot"] -- "POST /api/tg/webhook with secret header" --> API
    TG -- "🔒SM2 text only" --> TGS
```
- v1 (`/v1/`, `/api/v1`), the lab dump and the `/docs` pages are not served here (404).
- The server holds only usernames, password hashes, token hashes, public keys, ciphertext, signed member lists, email
  addresses (readable) and the locked recovery copy of each user's keys.
- Render, Neon and Brevo can see metadata. They hold no keys that open a message.

## Laptop (lab and fallback demo)
```mermaid
flowchart LR
    subgraph Devices["User devices"]
        V2["v2 (/v2/)"]
        TG["Mini App (/tg/)"]
        V1["v1 insecure client (/v1/)"]
    end
    V2 --> API["FastAPI on 127.0.0.1:8000"]
    TG -- "via cloudflared tunnel" --> API
    V1 -- "plaintext, no login (attack target)" --> API
    API --> DB[("SQLite backend/data/messenger.db")]
    API --> FS[("backend/data/blobs or Floci S3")]
    API -- "no Brevo key: mails written to backend/data/outbox" --> OB[("outbox folder")]
    BOT["bot.py (polling)"] --> TGS["Telegram servers"]
    ATK["attacks/run_all_attacks.py"] -. "same attacks on v1 and v2" .-> API
```
- The laptop demo (polling) and the public site (webhook) share one Telegram bot; `run_demo.py` moves the bot to the laptop.
- `PUBLIC_MODE` is off here, so the attack suite can use v1 and the lab dump.

## Request path in words
1. The browser makes keys, encrypts, signs, and sends only ciphertext with a session token.
2. The server checks the token (hash lookup), takes the user from it, checks ownership, and stores the ciphertext.
3. The receiver's browser checks the signature and tag, then decrypts.
4. Password reset and recovery: the server mails a one-time link (token after `#`) and stores only the locked key copy; the
   words that unlock it stay with the user.
