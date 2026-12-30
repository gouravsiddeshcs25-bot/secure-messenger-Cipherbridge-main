# Tasks

Tick a step only when it is fully done and `python attacks/run_all_attacks.py` passes. `/checkpoint` does this.
Each step has a ready prompt in `prompts/`.

- [x] 1. Base project runs and 5 attacks pass (`prompts/01-base-project.md`)
- [x] 2. Folder structure (`prompts/02-folder-structure.md`)
- [x] 3. Argon2id login, session tokens, ownership checks, rate limiting, locked dump endpoint (`prompts/03-auth-sessions.md`)
- [x] 4. Persisted keys, key-change warning, fix green tick, honest wording (`prompts/04-keys-and-honesty.md`)
- [x] 5. Telegram bot + Mini App + initData check (`prompts/05-telegram.md`)
- [x] 6. New attack tests (`prompts/06-attack-tests.md`)
- [x] 7. Docs and report (`prompts/07-docs-report.md`)
- [ ] 8. Demo prep (`prompts/08-demo-prep.md`): launcher, seed, DEMO.md, VIVA.md done; clean-clone dry run redone 2026-12-01 with the workspace (15/15, 3 browser tests); screenshots in `docs/screenshots/`; left for the user: screen recording of a rehearsal, printed RESULTS.md, 2 hand screenshots (Telegram, installed app)
- [x] 9. Public deployment, DONE 2026-12-03 at https://secure-messenger-cipherbridge.onrender.com (Render free + Litestream backup in Neon storage; see PROGRESS). Plan was: v2 + Mini App + bot online for anyone (after 6-8). v1 and lab endpoints off in public; real database with backups; bot in webhook mode; hosting choice TBD (Render/Railway/Fly vs Vercel + hosted Postgres); teacher suggested Floci (free local AWS emulator, Docker, port 4566) to build and test the AWS parts locally first: S3 for encrypted backups, DynamoDB for sessions/rate limits, Secrets Manager for the bot token, SES for reset emails
- [x] 11. Campus Secure Workspace ("encrypted Slack for colleges"), on branch `workspace`; restore point tag `review-2026-11-28`.
  Plan: `plan/IDEAS.md` + DECISIONS 2026-11-29. Nothing that works today may break: old 10 attacks keep passing after every sub-step.
  - [x] 11.1 Contract + backend: workspaces, invites, signed rosters, channels, channel inbox, encrypted file storage (local) + test 11 server side
  - [x] 11.2 Web UI: workspace.js, admin approval + signed roster, fan-out send/receive in channels + tests 11/12
  - [x] 11.3 Encrypted files, Floci S3 storage, image watermark, hidden per-member text marks + tests 13/14
  - [x] 11.4 Metadata pack: encrypted names, padding, rough times, no IP logs + test 15
  - [-] 11.5 (stretch) Sealed sender: skipped on purpose 2026-12-01 (needs an unauthenticated send route; see REPORT future work)
  - [x] 11.6 PWA install, docs, full regression, merge into `upgrades`
- [x] 10. (10a email + reset live 2026-12-03; 10b recovery phrase done 2026-12-04, push + deploy pending) Email + forgot password: verified email at sign-up, single-use hashed reset links (30 min), same answer for unknown accounts, all sessions ended on reset, optional recovery key so a reset keeps keys/history; attack tests for token guessing/reuse/expiry/enumeration (after the presentation, with step 9)
- [ ] 12. New design + demo features (full plan: `plan/STEP-12.md`; presentation 4 or 5 January 2027, code freeze 2 January)
  - [x] 12.1 Clickable samples in `design/mockups/` (local only): the user picked "Clean chat" (2026-12-28)
  - [x] 12.2 Chosen design in the real app (web, landing page, Mini App)
  - [x] 12.3 Server view: a draggable curtain in every chat (`curtain.js`, test `e2e_curtain`)
  - [x] 12.4 Try-to-break-it page at `/v2/lab/`
  - [x] 12.5 Replies and reactions, attack 20
  - [ ] 12.6 Docs, screenshots, presentation PDF, full test
