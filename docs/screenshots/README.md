# Screenshots for the report and slides

Taken on 2026-12-01 from a **fresh clone** of the `upgrades` branch (the step 8 dry run). The terminal-style images show
real output from that run, drawn as an image: nothing in them was typed by hand.

| File | What it shows | Use it for |
|---|---|---|
| `attack-table.png` | `python attacks\run_all_attacks.py`: 20/20 PASS, v1 falls and v2 holds | Results slide, REPORT §4 |
| `db-ciphertext.png` | A copy of the server database: a v1 row with readable text next to a v2 row with only nonce, ciphertext and signature (padded, time rounded to the hour) | "The server can't read it" |
| `unauthorized-401.png` | Calling the v2 API directly: no token → 401, someone else's token → 403, lab dump → 404 | Access control (step A) |
| `floci-bucket.png` | The S3 bucket in Floci: files are 64 KB blocks + 40 bytes of random-looking bytes | Encrypted files, cloud storage |
| `app-sign-in.png` | v2 sign-in screen | App overview |
| `app-how-protected.png` | "How this message was protected": encryption, signature, replay check, the exact JSON the server saw | Explaining one message end to end |
| `app-sensitive-message.png` | A sensitive message with timer / reveal | Sensitive messages |
| `app-key-change.png` | Red "security key changed" banner, sending blocked | MITM defence (trust on first use) |
| `app-phone-layout.png` | Phone-width layout | Mobile / installable app |
| `workspace-admin.png` | Admin view of the `#Exam papers` channel: signed member list, encrypted files, "Encrypted for N members" | Workspace overview |
| `workspace-members.png` | The members panel of the channel | Signed member lists |
| `workspace-image-stamp.png` | A member opening an image with their name and time stamped across it | Leak tracing |

The app screenshots come from the Playwright browser tests (`scripts/browser-tests/`) with throwaway test users,
so names look like `alicef497d`.

**Still to take by hand (needs your phone or Telegram):**
- Telegram Web showing a `🔒SM2:...` message next to the Mini App showing the same message opened.
- The app installed (its own window with the lock icon), on the laptop or a phone home screen.
