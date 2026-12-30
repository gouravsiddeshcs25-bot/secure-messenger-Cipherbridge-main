# Step 12: new design + three demo features

## Context
The presentation is on 4 or 5 January 2027. The app works (19/19 attacks pass in the last recorded run, live on Render), but the user feels the interface looks plain. Goal: a new interface that is attractive, interactive and easy to use, plus features that make the demo stronger, without weakening any security.

User decisions so far:
- Look: not decided. **Build all three as clickable samples first; the user picks one.**
- Features: Server view switch, Try-to-break-it page, replies and reactions.
- About 5-6 days of work. Code stops changing on 2 January.

## Schedule
The dates are set by the user's checking, not by typing speed.

| Date | Step | User does |
|---|---|---|
| 28 Dec | 12.1 Three clickable samples | **Pick one** (mixing parts is fine) |
| 29-30 Dec | 12.2 New design in the real app | Try it on laptop and phone |
| 31 Dec | 12.3 Server view + 12.4 Try-to-break-it page | Try both |
| 1 Jan | 12.5 Replies and reactions | Test with two browsers |
| 2 Jan | 12.6 Docs, screenshots, full test. **Code freeze** | Push + Render deploy, check live |
| 3 Jan | Rehearsal, screen recording, printed RESULTS.md | Rehearse twice |

If late, drop 12.5 first (reactions, then replies). It is the only feature that touches the message format.

## 12.1 Three samples
Standalone pages in `design/mockups/` (local only, not committed), opened by double-click. Same fake content in all three so the comparison is fair: sign-in, chat list, open chat, a sensitive message, the key-change warning, a workspace channel, phone width, light and dark. Buttons and the send animation work; there is no real crypto or server.

1. **Sealed envelope:** cool white, deep violet ink, the fine printed pattern found inside bank envelopes; messages visibly seal when sent. Light first.
2. **Night vault:** deep plum, lilac highlights. Dark first.
3. **Bright campus:** a colour per person, large bubbles, playful motion. Person colours avoid green, amber and red.

I take screenshots of each and fix what looks wrong before showing them. **Stop here until the user picks.**

## 12.2 New design in the real app
Tag `before-redesign` first (restore point); stay on `upgrades`.

**Layout, whichever look wins**
- Slim left bar (bottom bar on phones): Chats, Workspaces, You.
- "You" collects what are now unlabelled icons: theme, email, recovery phrase, sign out, each with a text label.
- Chat list: clear "New chat" button, unread marks, better empty screens with one obvious next action.
- Composer: message box and Send stay in front. A "+" menu holds Sensitive, Attach and Seal for Telegram, with names.
- Safety number, protection details and message warnings keep their meaning and wording; only the look changes.
- Landing page redone in the same style, with a link to the Try-to-break-it page.

**Files**
- `frontend/shared/ui.css` (tokens, components), `frontend/web/app.css` (layout; merge the piled-up override sections)
- `frontend/web/index.html`, `frontend/web/js/app.js`, `chat.js`, `workspace.js` (view switching and markup only)
- `frontend/landing/index.html`, `frontend/web/offline.html`, `manifest.webmanifest`, `icons/`
- `frontend/telegram-miniapp/auth.html`, `miniapp.css`, then run `scripts/build_miniapp.py` (its exact-match strings for the theme colour, email and recovery buttons need updating)

**Must not break**
- `/v1/` is not touched. No CDN; if the look needs a font, store it locally after checking its licence.
- Reuse `el()`, `icon()`, `toast()`, `scramble()` and the dialogs in `frontend/web/js/dom.js`. No `innerHTML`.
- Green, amber and red stay reserved for security states. Keyboard focus and reduced motion keep working.
- Keep element ids and the classes the browser tests use (`#sendBtn`, `#trustChip`, `.msg.in .bubble`, `.chat-item`, `.panel-row`...). Where a button moves into a menu, the test gets one extra click, never a weaker check.
- The landing page keeps the exact v1 link pattern that `backend/app/main.py` removes in public mode (attack 16 checks it).

## 12.3 Server view switch
- A "Chat / Server view" switch in the chat header. Server view flips each bubble, with the existing `scramble()` animation, to the stored envelope: who, when, size, scrambled text. It also states what the server **can** see.
- 1:1 messages already keep the envelope (`item.wire`). Channel messages start keeping one (for sent messages, one member's copy, labelled that way). Items without one say "not kept on this device".
- Sensitive messages never show their text here. The view resets to Chat when another chat is opened.
- Files: `chat.js`, `workspace.js`, `app.css`, `index.html`. No server change.

## 12.4 Try-to-break-it page
- New page `frontend/web/lab/` at `/v2/lab/` (the existing static mount serves it). Works on the public site, needs no account, sends nothing to the server.
- The visitor types a message, it is encrypted with temporary keys, then they try four attacks: change one character, send it twice, swap Bob's key, open it with the wrong key. Each shows what was tried, which check stopped it and why, in plain words.
- An "insecure app" column shows the same trick working without the checks, labelled as a simulation.
- It uses the real `frontend/shared/crypto.js`. The replay and key-change rules move from `chat.js` into small pure functions in a new `frontend/shared/message.js`, used by both, so the page runs the same rules as the app.
- Honest note on the page: this is a demonstration; the measured results come from `attacks/run_all_attacks.py`.

## 12.5 Replies and reactions (1:1 chats and channels)
- Everything goes **inside** the encrypted text: a random message id, "reply to id", or a reaction from a fixed set of six. The server sees one more encrypted message, not that it is a reaction. It still sees that something was sent, and when.
- 1:1 text becomes a small JSON body, marked by a signed header field `fmt`; messages without it still open as plain text. 🔒SM2 Telegram texts keep today's format. Channels already use a JSON body, so they only gain fields.
- `frontend/shared/message.js` builds and strictly checks bodies: known types, id format, length limits, allowed reactions.
- The quoted text is looked up in the receiver's **own** history, never taken from the sender, so nobody can fake a quote. An unknown id shows "original message not on this device".
- No replies or reactions on sensitive messages or on old messages without an id. A reaction uses a normal message number, so replay and signature checks apply unchanged.
- Update `docs/PROTOCOL.md` first, then code, then run `crypto-auditor` and `security-reviewer`.
- **New attack 20**, `attacks/test_reactions.py`: the database shows no reply or reaction; changed, replayed and outsider reactions are refused; malformed bodies are refused. `attacks/crypto_helper.js` gains the matching actions. v1 has no such feature, so its column shows readable plaintext.

## 12.6 Finish
- Update README, REPORT, DEMO, VIVA, START-HERE, THREAT_MODEL, frontend conventions, test counts (19 to 20), and every screenshot in `docs/screenshots/`.
- `docs/Presentation-Guide.pdf` shows the old screens: rebuild it with the `project-explainer-pdf` skill.
- Add step 12 to `plan/TASKS.md`; update PROGRESS, DECISIONS, AI-LOG and the saved presentation date (it still says 28 November). One commit per sub-step. Push only when the user asks.

## Checking (after every sub-step)
1. `python attacks\run_all_attacks.py`: all pass, table shown.
2. All seven tests in `scripts/browser-tests/` against a throwaway database, plus new ones for Server view, the lab page and replies/reactions.
3. Screenshots at laptop, projector (1280x720) and phone width, light and dark, checked by eye; text contrast at least 4.5:1.
4. User by hand: two browsers chatting, one phone, the Mini App in Telegram.
5. Last run on a fresh clone, then on the live site after deploy.

## Later, not now
Security check-up page, QR code for safety numbers, files in 1:1 chats, one-tap Open in Telegram, Double Ratchet. The last one replaces the core encryption, which is too risky days before a presentation.
