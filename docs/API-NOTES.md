# API notes (things we checked before using them)

## PyNaCl Argon2id (`nacl.pwhash.argon2id`): checked 2026-11-27 with PyNaCl 1.6.2
Checked by running it in the project `.venv`:
- `nacl.pwhash.argon2id.str(password: bytes, opslimit=..., memlimit=...)` returns `bytes` like
  `b'$argon2id$v=19$m=65536,t=2,p=1$<salt>$<hash>'`. The string carries its own random salt and settings, so we store it as is.
- `nacl.pwhash.argon2id.verify(hash: bytes, password: bytes)` returns `True` on a match and **raises
  `nacl.exceptions.InvalidkeyError`** on a wrong password (it does not return False).
- We use `OPSLIMIT_INTERACTIVE` / `MEMLIMIT_INTERACTIVE` (64 MiB, 2 passes), which is libsodium's preset for online logins.
- Used in `backend/app/auth.py`.

## Python stdlib used for sessions
- `secrets.token_urlsafe(32)`: 32 random bytes from the OS, encoded as about 43 URL-safe characters.
- `hashlib.sha256(...).hexdigest()`: only this hash of the token is stored in the `sessions` table.
- `hmac.compare_digest(a, b)`: constant-time string comparison.

## SQLite read-only open (attack lab)
- `sqlite3.connect(Path(p).resolve().as_uri() + "?mode=ro", uri=True)` opens the DB read-only (on Windows the URI
  is `file:///D:/...`). Used by `read_db_messages()` in `attacks/client_sim.py` to simulate a stolen database.

## libsodium for workspaces (step 11, checked in node with the vendored libsodium.js)
- `crypto_box_seal(msg, x25519Pub)` / `crypto_box_seal_open(ct, pub, priv)` work with the keys from `crypto_kx_keypair()`
  (both are X25519). A different key pair can't open the box. Used to hand the workspace key to each approved member.
- `crypto_kdf_derive_from_key(32, n, "GrpKey__", shared)` gives a different key than the `"MsgKey__"` context for the same
  shared secret and counter, so channel and 1:1 message keys never collide.
- `crypto_aead_xchacha20poly1305_ietf_*` with associated data `"ws-name"` / `"ch-name"` refuses a name opened under another context.
- `crypto_generichash(32, bytes)` + base64url (no padding) for `Crypto.keyTag` (first 16 chars, 96 bits) and `Crypto.hashText`.

## Floci (local AWS emulator) and boto3 (step 11.3)
- Checked 2026-11-29 (web search, Floci README / pkg pages): image `floci/floci:latest` (the older `hectorvent/floci`
  name is no longer updated); every AWS service on one port, `http://localhost:4566`; S3 is included.
  Run: `docker run -d --name floci -p 4566:4566 floci/floci:latest`.
- boto3 1.44.13 (pinned): `boto3.client("s3", endpoint_url=..., region_name=...)`; `head_bucket`, `create_bucket`,
  `put_object`, `get_object(...)["Body"].read()`, `delete_object`; missing key -> `client.exceptions.NoSuchKey`.
  Credentials come from `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (Floci accepts any value, e.g. `test`).
- Server settings (in `secrets/.env`, all optional): `FILE_STORAGE=s3`, `S3_ENDPOINT_URL=http://localhost:4566`,
  `S3_BUCKET=secure-messenger-files`, `AWS_REGION=us-east-1`, `AWS_ACCESS_KEY_ID=test`, `AWS_SECRET_ACCESS_KEY=test`.
  Without `FILE_STORAGE`, files go to `backend/data/blobs/`. Real AWS later: drop `S3_ENDPOINT_URL`, use real credentials.

## Hosting and services for the public site (steps 9 and 10): what we checked in the vendors' docs
Read in each vendor's documentation, then confirmed by the live deployment (2026-12-03). Not independently re-tested for every limit.
- **Render free web service:** builds from the repo's Dockerfile; passes the port in `$PORT`; the free plan sleeps after
  15 minutes without traffic (the first request then takes about a minute); the instance disk is not persistent, so files
  written to it are lost on restart or sleep. Deploys here are manual (Manual Deploy).
- **Neon Object Storage:** S3-compatible, so boto3 and Litestream work with an endpoint URL; **path-style** addressing is
  needed; `DeleteObject` is a **soft delete** (the object may linger); the S3 encryption calls return **501** (not
  implemented), so we don't use bucket-side encryption (our files are already encrypted on the device).
- **Litestream 0.5.19:** replicates a SQLite file to S3-style storage continuously and restores it with `litestream restore`;
  for a non-AWS endpoint the replica needs `force-path-style: true`. The Dockerfile checks the download's SHA-256.
- **Brevo send API:** `POST https://api.brevo.com/v3/smtp/email` with the key in the `api-key` header (and JSON body with
  sender, to, subject, content). The key lives only on Render's settings page and should be created with the Transactional email permission only (least privilege).
- **Telegram `setWebhook` `secret_token`:** 1 to 256 characters (`A-Z a-z 0-9 _ -`); Telegram then sends it back on every
  update in the header `X-Telegram-Bot-Api-Secret-Token`, and we compare it in constant time. Our own rule: 32+ characters.

## pdf-lib 1.17.1 (PDF name stamp in channels, checked 2026-12-04)
- Downloaded from the npm registry; the tarball's sha512 matched npm's published `integrity`. MIT licence
  (`frontend/shared/vendor/pdf-lib.LICENSE.md`). We serve `dist/pdf-lib.min.js` (UMD, sets `window.PDFLib`).
- Checked in the package source: `PDFDocument.load(bytes)` throws `EncryptedPDFError` for encrypted PDFs unless
  `ignoreEncryption` is set (we don't set it, we refuse them); `page.drawText(text, { x, y, size, font, color, opacity,
  rotate })`; `page.getMediaBox()`; `font.widthOfTextAtSize()`; `StandardFonts.HelveticaBold` draws WinAnsi text only, so
  the stamp is ASCII (usernames are `a-z 0-9 _ -`).
- Rendered a stamped page with PyMuPDF (test only, not a dependency): the original text stays readable, the stamp is on top.
