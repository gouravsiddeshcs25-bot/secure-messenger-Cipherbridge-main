# Start here (10 minutes)

## 1. What this is (1 min)
A cybersecurity lab: an **insecure** messenger (v1) and a **hardened end-to-end encrypted** one (v2) share the same server.
Eighteen automated attacks (MITM key swap, replay, tamper, DB dump, expired message, unauthorized access, forged Telegram login,
Telegram reading the chat, stolen sessions, script injection, five on the workspace: removed member, fake member,
stolen files, leak tracing, metadata, and three on the public site: attacking the public deployment, taking over an
account through a reset link, stealing the recovery copy of the keys) show that v1 falls and v2 holds.
v2 has accounts, keys stored on the device, optional email with password reset, an 8-word recovery phrase that keeps
your keys through a reset, encrypted workspaces with channels and files, installs as an app, and runs inside Telegram
as the CipherBridge Mini App. It also runs publicly on Render (see section 3b).

## 2. Set up (4 min) from the repo root
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1            # bash: source .venv/Scripts/activate (Windows) or .venv/bin/activate
python -m pip install -r backend/requirements.txt
node --version                         # needs Node 18+ for the attack suite
copy secrets\.env.example secrets\.env # fill only when you reach the Telegram step (see secrets/README.md)
```

## 3. Prove it works (2 min)
```powershell
python scripts\run_demo.py --no-telegram   # starts the server; leave it running
python attacks\run_all_attacks.py          # in a second terminal: expect 20/20 PASS
```
Open http://127.0.0.1:8000/v1/ and /v2/. Try the Alice/Bob walkthrough in `README.md`. For the presentation follow `docs/DEMO.md` (live site first, laptop as the fallback). Likely viva questions: `docs/VIVA.md`.

## 3b. The live site (optional)
https://secure-messenger-cipherbridge.onrender.com/v2/ runs the same v2 app with `PUBLIC_MODE=1` (v1 and the lab pages are
switched off there, so the v1 parts of the demo and the attack suite need the laptop). The free plan sleeps after 15
minutes idle: the first request takes about a minute. Deploy steps: README, "Deploy online".

## 4. Find your work (2 min)
- `plan/PROGRESS.md` shows where we are, `plan/TASKS.md` shows the next unticked step, and `prompts/NN-*.md` has the ready prompt for it.
- Backend person: `backend/` + `contracts/` and read `backend/CLAUDE.md`.
- Frontend person: `frontend/` and read `frontend/CLAUDE.md`.
- API changes go to `contracts/API.md` first.

## 5. Working with Claude Code (1 min)
`/start` begins a session. `/task` does a step. `/review` checks your diff. `/checkpoint "feat: ..."` tests, updates the plan and commits (no push).
`/handoff` writes the next prompt before a break.

Rules you must not break: v1 stays insecure, crypto is libsodium only, secrets only in `secrets/.env`, and attacks pass before every commit.
