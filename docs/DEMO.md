# Demo Script (about 6 minutes; about 7.5 with the workspace part, plus about 1 minute for the recovery part)

The story: **v1 falls to each attack, v2 holds, and CipherBridge brings the same protection into Telegram.**
Part 4b (Campus Secure Workspace, about 90 s) and the recovery part (about 60 s) are optional: skip them if time is short.

## Main path: the live site (step 9). Fallback: the laptop

The messenger runs on the internet at **https://secure-messenger-cipherbridge.onrender.com/v2/** (Mini App at `/tg/`,
the bot works through a webhook). Parts 3, 4, 4b and the recovery part work there with no laptop server and no tunnel.
v1 and the lab pages are switched off on the public site (that is attack 16), so **part 2 (v1 falls) needs the laptop
setup below**, and part 5 (the attack table) is shown from the laptop or from [RESULTS.md](RESULTS.md) and the screenshots.
The laptop is also the fallback for everything else if the live site is down.
- Open the site once **about 5 minutes before** you start: the free plan sleeps after 15 minutes idle and the first request
  takes about a minute.
- Don't run `run_demo.py` on the laptop while you want the bot on the live site: it moves the bot to the laptop. Afterwards,
  restart the service on Render (**⋯ → Restart service**) to move it back. If you only need the laptop for part 2 and the attack
  table, start it with `python scripts\run_demo.py --no-telegram` (server only, the bot stays on the live site).
- The phone keeps its PIN and keys for this address, so the Mini App only asks to unlock.
- If the live site is down: use the laptop setup below, or the recording and the screenshots.

### Optional part: forgot password without losing your keys (about 60 s, needs Brevo on the live site; on the laptop the reset mail is a file in `backend\data\outbox\`)
Sign up with an email and save the 8-word phrase, chat once, then "Forgot password?", open the reset email, set a new
password, sign in: the app asks for the phrase and restores the same keys; the other person sees no "key changed". Without
the phrase the same reset ends in "Make new keys" and a red warning for the contact. Say the limit: whoever has the 8 words
has the keys, and chat history is not part of the recovery.

## Before the presentation (15 minutes before)

Checklist for the live site (main path):
- [ ] Open the site about 5 minutes before (the free plan sleeps; first request about a minute). Sign in on both accounts.
- [ ] Phone: Telegram -> your bot -> **Open CipherBridge**, unlock with the PIN. Do not run `run_demo.py` (it moves the bot away).
- [ ] If you show the recovery part: an email address you can open, and the 8 words saved from the rehearsal.

Checklist for the laptop (needed for part 2 and part 5, and as the fallback):

1. **Laptop:** plugged in, and set to never sleep (Settings → System → Power → "When plugged in, put my device to
   sleep after: Never"). `secrets\.env` has `TELEGRAM_BOT_TOKEN` and **no** `LAB_MODE=1`.
2. **Start everything** in one terminal from the project folder:
   ```powershell
   cd D:\Secure_Messenger
   python scripts\run_demo.py
   ```
   Wait for `[demo] all running`. Leave this window open for the whole presentation.
3. **Seed the v1 example** in a second terminal: `python scripts\demo_seed.py`.
4. **Open these, ready to switch between:**
   - Browser 1: http://127.0.0.1:8000/ (home page), plus a tab with http://127.0.0.1:8000/api/v1/messages/bob_v1demo
   - Browser 1, another tab: http://127.0.0.1:8000/v2/ signed in as **ishan**
   - Browser 2 (or a private window): http://127.0.0.1:8000/v2/ signed in as a second account, for example **harshit_khetan**
   - Phone: Telegram → your bot → **Open CipherBridge**, PIN entered, chat with **ishan** open
   - WhatsApp Web on the laptop (to receive the sealed text)
5. **Run the attack suite once** (second terminal) so you know it is green: `python attacks\run_all_attacks.py` → 20/20 PASS (needs the laptop server, not the live site).
6. Have [RESULTS.md](RESULTS.md) printed or open as a backup, the [screenshots](screenshots/README.md) ready in a folder,
   and your screen recording of one full rehearsal (Win+Alt+R records with the Xbox Game Bar; Win+Shift+R uses Snipping Tool).
7. **For part 4b (workspace):**
   - If you show Floci: start Docker Desktop, run `docker start floci`, and check `secrets\.env` has the six S3 lines
     (README, "Optional: keep files in S3") **before** step 2, because the server connects to the bucket when it starts.
   - Three separate Chrome profiles (not private windows) at `/v2/`, signed in as **examcell**, **bob** and **mallory**.
   - An image of a (fake) question paper saved on the laptop, for example `question_paper.png`.

## The demo
On the live site use its address instead of `127.0.0.1` in parts 3 to 4b; part 2 uses the laptop.

### 1. The idea (30 s) — home page
"Two messengers on one server. v1 is how a naive app works. v2 is what we built. We attack both with the same scripts."

### 2. v1 falls (1 min) — tab with `/api/v1/messages/bob_v1demo`
- Refresh the tab. "No login, no password. Anyone who knows Bob's name gets his inbox: the wifi password, a full card
  number, a bank OTP. And it's stored like this in the database too."

### 3. v2 holds (2 min) — the two v2 browsers
1. Send a message from one account to the other. It appears on the other side.
2. Press the **server button** at the top right (or drag the line). "This is the same chat as our server sees it: who, when
   and how big, but not the words." Tap an envelope: "I try a guessed key. Refused." Close it again.
3. Click the **Not verified** chip. "Both screens show the same safety number. If someone swapped keys in the middle,
   the numbers would differ, and our app would turn the chat red and block sending."
4. Press **+**, then **Sensitive message**, choose **30 s**, send it. Reveal it on the other side and let it burn. "View once, a timer,
   and the key is wiped. The server deletes it as well."
5. React to a message and reply to one. "These are encrypted too. The server can't tell a reaction from a message."
6. Optional: open `/v2/lab/` and let a reviewer attack a message with their own hands (four attacks, no account).
7. Optional: type `4111 1111 1111 1111` — Sensitive switches on by itself (DLP).

### 4. CipherBridge (1.5 min) — phone + laptop
1. On the phone, in the chat with ishan, type a message and tap **+**, then **Seal for Telegram**. Tap **Copy**.
2. Send it to yourself on **WhatsApp**. Show it on WhatsApp Web: "WhatsApp only sees `🔒SM2:` gibberish."
3. On the laptop as **ishan**: **Open a Telegram message** (above the chat list) → paste → **Open**. The real message appears.
4. Paste the **same** text again → *"Replay blocked: you already opened message number …"*.
5. Change one letter in the middle of the text and paste → refused (*"failed its tamper check"* or *"damaged"*,
   depending on where the change lands). "Nobody can change a sealed message without us noticing."
6. One line: "The bot never sees the message. It has no keys; the phone locks the message before Telegram gets it."

### 4b. Campus Secure Workspace (90 s, optional) — three Chrome profiles
"After the first review we asked who would really use this. Answer: an exam cell sharing question papers."
1. **examcell:** choose **Workspaces**, then **New workspace** ("Exam cell"), open it, **Invite**, copy the code. "The part after
   the dot is a fingerprint of my key, so a new member's app can check it's really me, not the server."
2. **bob** and **mallory:** **Workspaces**, then **Join with a code**. **examcell:** **Approve** both, then **New channel** ("Papers") with both.
3. **examcell:** press **+**, **Photo or PDF**, choose `question_paper.png` and send. **bob:** open it: his name is stamped across
   it. "If this photo leaks, it says whose copy it was."
4. **examcell:** **Remove** mallory. Post one more message. "Mallory's app gets nothing, and the server answers 404."
5. Show storage: "The server holds only gibberish." Local disk (PowerShell):
   ```powershell
   Get-ChildItem backend\data\blobs | Sort-Object LastWriteTime | Select-Object -Last 1 | Format-Hex | Select-Object -First 4
   ```
   Or the Floci bucket (prints the 3 newest objects: name, size, first bytes; `test` is Floci's dummy login):
   ```powershell
   python -c "import boto3; s3=boto3.client('s3',endpoint_url='http://localhost:4566',region_name='us-east-1',aws_access_key_id='test',aws_secret_access_key='test'); objs=sorted(s3.list_objects_v2(Bucket='secure-messenger-files').get('Contents',[]),key=lambda o:o['LastModified'])[-3:]; [print(o['Key'], o['Size'], s3.get_object(Bucket='secure-messenger-files',Key=o['Key'])['Body'].read()[:40]) for o in objs]"
   ```
   "A file from the app is a multiple of 64 KB plus 40 bytes (24-byte nonce + 16-byte tag), so the size shows only a
   rough bucket." (Attack 11 also uploads small encrypted test files; they look the same.)
6. Then part 5: the suite shows the five workspace rows (11–15) next to the first ten.

### 5. All twenty attacks (1 min) — laptop terminal, or RESULTS.md
Run `python attacks\run_all_attacks.py`, or show the result you ran before. Point at two rows:
- **MITM swaps keys:** v1 "succeeds silently", v2 "key change detected".
- **Reuse old/stolen session:** v1 "no session needed", v2 "old/stolen token refused".
- **Attack the public site:** v1 "v1 client and API open", v2 "v1, lab dump and fake webhook refused" (this is why part 2 needs the laptop).
- (If you showed 4b) **Server adds fake member:** v1 "fake member reads it", v2 "fake member refused".

"Each row runs a real attack against both versions. A test only passes if v1 breaks *and* v2 holds."

### 6. Limits and next steps (30 s)
- "Per-message keys, but no Double Ratchet yet: a stolen key today could open saved old messages."
- (If you showed 4b) "A removed member keeps the old workspace key; changing it on removal is next."
- "Telegram still sees who talks to whom, just not what."
- "It is already live on the internet. Next: Double Ratchet, a one-tap Open button in Telegram, and a keyboard or browser extension that seals in any app."

## If something goes wrong
| Problem | Fix |
| :--- | :--- |
| Mini App won't load | The tunnel or laptop stopped. Ctrl+C the launcher and run `python scripts\run_demo.py` again (the bot gets the new address by itself). Reopen the Mini App. |
| "Telegram login is not set up" | The token is missing in `secrets\.env`. Add it and restart the launcher. |
| No internet at all | Skip part 4: show the web parts on `127.0.0.1` (they don't need the internet), the printed RESULTS.md, and `docs\screenshots\`. |
| Live site is slow or shows an error | It was asleep (free plan): wait a minute and reload. On Render check **Logs** for `[start] server + continuous backup`; a `[diag]` block means a bucket setting is wrong. |
| Laptop or app fails completely | Play the screen recording, then walk through `docs\screenshots\` (attack table, database, 401, key change, image stamp). |
| Port 8000 already in use | An old server is still running. Close that terminal, or restart the laptop's terminal windows, then start again. |
| Attack suite shows a FAIL for the dump endpoint | `LAB_MODE=1` is set in `secrets\.env`. Remove it and restart. |
| Black screen / endless loading in Telegram | You tapped an old button with a dead tunnel address. Send `/start` to the bot and use the new button (or the menu button). |
| Mini App asks to create a new PIN | (Laptop setup only: the live address is fixed.) The tunnel address changed, and the phone keeps the keys per address. Create a PIN (new keys), then in the web app accept the key change for your Telegram account and compare safety numbers again. To avoid it: don't restart `run_demo.py` between the rehearsal and the presentation. |
| Phone layout looks old | Close Telegram fully and reopen it (it keeps an old copy). |
| Server won't start, error mentions `localhost:4566` | `FILE_STORAGE=s3` is set but Floci isn't running. Start Docker Desktop, run `docker start floci`, start the server again. Or remove the six S3 lines from `secrets\.env` to use the local disk. |
| Joined member sees "Waiting for … to approve you" | The admin hasn't approved yet: as examcell, open the workspace and press **Approve**. |
