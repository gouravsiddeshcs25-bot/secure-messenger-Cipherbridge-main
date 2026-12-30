# Use-case ideas (after the 2026-11-28 review)

The teacher asked: "How would this actually be useful?" and suggested a mobile app or a Slack / Google Chat style product.
We compared four ideas. **Chosen (2026-11-29): Idea 1, Campus Secure Workspace** → `plan/TASKS.md` step 11.
Mobile app = reuse the v2 web code (installable PWA; Android APK wrapper later). Deadline about 15 days.

## Market gap
| App | End-to-end encrypted? | Gap |
|---|---|---|
| WhatsApp / Signal | Yes | No workspace or admin control, no sensitive-data guard, can't self-host |
| Telegram | Only opt-in 1:1 Secret Chats | Groups and normal chats readable by Telegram |
| Slack / Google Chat / Teams | Not by default (enterprise key add-ons cost extra) | Provider and admins can read exam papers, salaries, medical data |
| Element, Wire, Threema Work | Yes | Complex or paid, not built for Indian colleges or clinics |

Gap: institutions need a self-hostable, end-to-end encrypted team chat that also stops sensitive data from leaking, and still
works with WhatsApp/Telegram where people already are.

## 1. Campus Secure Workspace ("encrypted Slack for colleges") — CHOSEN
- **Problem:** exam papers, internal marks and student data move through personal WhatsApp groups and Google Drive. Leaks
  happen, the college has no control, and Slack/Google Chat providers can read everything.
- **Users:** exam cell, HoDs, faculty, placement cell; students in announcement channels.
- **How:** workspaces with channels; each message encrypted once per member with the existing pairwise keys (fan-out);
  files encrypted on the device and stored as ciphertext (Floci S3); member list signed by the admin so the server can't add
  itself; per-member watermark to trace a leak; metadata minimised (encrypted names, padding, no IP logs); sealed sender as a stretch.
- **Demo moment:** exam cell posts a paper → each faculty phone opens it with their own name stamped on it → a removed
  member gets nothing → the S3 bucket holds only gibberish.

## 2. Anonymous complaint channel (anti-ragging / grievance)
- Students report without an account; reports are encrypted to the committee's keys; a random case code lets the student
  read replies without a name; evidence photos encrypted in S3.
- Limits: the server still sees IP and time; spam control vs anonymity is hard; never claim "fully anonymous".
- Could come back later as a special channel type inside Idea 1.

## 3. Seal-anywhere keyboard (CipherBridge for every app)
- An Android keyboard seals text before WhatsApp/Instagram sees it; receivers select the text → "Open with CipherBridge".
- Most unique, but the keyboard must be native Kotlin (doesn't fit "reuse web code"), a keyboard sees everything typed
  (huge trust), and it is high risk in 15 days.

## 4. Clinic–patient secure messaging
- Patients join a clinic by QR; reports encrypted to the patient with expiry; one-time share links whose key sits after `#`
  so the server never sees it; ABHA/Aadhaar detection.
- Lowest risk, but less relatable for a college review and only fake data can be used. Say "helps protect health data",
  never "DPDP compliant".

## Comparison
| | 1 Campus | 2 Complaints | 3 Keyboard | 4 Clinic |
|---|---|---|---|---|
| Teacher relatability | Very high | High | Medium | Medium |
| Uniqueness | High | High | Very high | Medium |
| Reuses current code | High | Medium | Low (Kotlin) | High |
| Floci usage | Strong | Good | Weak | Good |
| Risk in 15 days | Medium | Medium | High | Low |

## Cloud and metadata answers (for the viva)
- **Floci** is a local emulator of AWS (Docker, port 4566): same API, free, offline, but not Amazon's servers. We build and
  test on it, then switch to the real AWS free tier at the public launch by changing only the endpoint address.
- **Metadata** can be reduced, not removed: names encrypted, sizes padded, rough times, no IP logs, sealed sender for who-sent.
  Who is in a channel and IP addresses stay visible to the server (hiding those needs research-level crypto or Tor).
