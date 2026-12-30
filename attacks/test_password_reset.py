#!/usr/bin/env python3
"""
Attack Lab 17: Take over an account through "forgot password".

Story: Mallory wants Alice's account. She can't guess the password, so she goes after the reset flow:
  1. she asks for resets of many emails to find out which ones have an account (enumeration),
  2. she guesses reset links,
  3. she reuses an old reset link, or one older than 30 minutes,
  4. she sends a reset request with her own site in the Host header, hoping the email links to her site,
  5. she adds Alice's email to her OWN account (not verified) and asks for a reset,
  6. she stole Alice's session earlier and hopes it still works after Alice resets her password.

v1: there are no passwords at all, so "taking over" an account is just using its name.
v2 (step 10a): 256-bit random one-time tokens, only their SHA-256 hash stored, 30-minute reset links, single use,
same answer for every email, links built from the configured address (not the Host header), only VERIFIED emails can
reset, and a reset ends every session of the account.

How the test reads the emails: on the laptop, without BREVO_API_KEY, the server writes each email as a text file to
backend/data/outbox/ (never in public mode). Leave BREVO_API_KEY out of secrets/.env on the laptop for this test.
"""

import glob
import os
import re
import secrets
import sqlite3
import time
import uuid

import requests
from client_sim import ClientV1, DB_PATH, SERVER_BASE

OUTBOX = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "outbox")
LINK = re.compile(r"[?&#](verify|reset)=([A-Za-z0-9_-]{20,100})")
S = SERVER_BASE


def _mails_to(address):
    out = []
    for path in sorted(glob.glob(os.path.join(OUTBOX, "*.txt"))):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if text.startswith(f"To: {address}\n"):
            out.append(text)
    return out


def _wait_link(address, kind, before):
    """The newest `kind` link sent to `address` after `before` emails already there. Emails go out just after the answer."""
    for _ in range(50):
        mails = _mails_to(address)[before:]
        for text in reversed(mails):
            m = LINK.search(text)
            if m and m.group(1) == kind:
                return m.group(2), text
        time.sleep(0.1)
    return None, None


def test_v1():
    uid = uuid.uuid4().hex[:6]
    alice, mallory = ClientV1(f"alice_rs_v1_{uid}"), ClientV1(f"mallory_rs_v1_{uid}")
    alice.register()
    mallory.register()
    # No password: Mallory just sends as Alice.
    r = requests.post(f"{S}/api/v1/messages", json={"sender": alice.username, "recipient": mallory.username, "payload": "hi"})
    return "account taken over" if r.status_code in (200, 201) else "not taken over"


def test_v2():
    uid = uuid.uuid4().hex[:8]
    alice, a_mail = f"alice_rs_{uid}", f"alice_{uid}@example.test"
    mallory = f"mallory_rs_{uid}"
    old_pw, new_pw = "alice old password 1", "alice NEW password 2"
    checks = {}

    r = requests.post(f"{S}/api/register", json={"username": alice, "password": old_pw, "email": a_mail})
    r.raise_for_status()
    stolen_session = r.json()["token"]          # Mallory copied this earlier (attack 9 shows how)
    verify_tok, _ = _wait_link(a_mail, "verify", 0)
    if verify_tok is None:
        print("  [reset] no email in backend/data/outbox: is BREVO_API_KEY set for the lab server?")
        return "no email outbox"
    checks["verify link works once"] = requests.post(f"{S}/api/email/verify", json={"token": verify_tok}).status_code == 200
    checks["verify link can't be reused"] = requests.post(f"{S}/api/email/verify", json={"token": verify_tok}).status_code == 400

    # 1. Enumeration: a real email and an unknown one get the same answer, about as fast.
    seen = len(_mails_to(a_mail))
    t0 = time.perf_counter()
    real = requests.post(f"{S}/api/password/forgot", json={"email": a_mail})
    t_real = time.perf_counter() - t0
    t0 = time.perf_counter()
    fake = requests.post(f"{S}/api/password/forgot", json={"email": f"nobody_{uid}@example.test"})
    t_fake = time.perf_counter() - t0
    checks["same answer for known and unknown email"] = (real.status_code, real.text) == (fake.status_code, fake.text) == (200, real.text)
    checks["same speed (< 0.3 s apart)"] = abs(t_real - t_fake) < 0.3
    reset_tok, mail = _wait_link(a_mail, "reset", seen)
    checks["reset email arrives"] = reset_tok is not None
    if reset_tok is None:
        return "reset email missing"

    # 2. Guessing links.
    checks["20 guessed reset links refused"] = all(
        requests.post(f"{S}/api/password/reset", json={"token": secrets.token_urlsafe(32), "new_password": "mallory pw 123"}).status_code == 400
        for _ in range(20))

    # The real reset (by Alice) ...
    checks["reset with the real link works"] = requests.post(
        f"{S}/api/password/reset", json={"token": reset_tok, "new_password": new_pw}).status_code == 200
    # 6. ... ends the session Mallory stole.
    checks["stolen session ended by the reset"] = requests.get(
        f"{S}/api/email", headers={"Authorization": f"Bearer {stolen_session}"}).status_code == 401
    # 3a. Reuse.
    checks["used reset link refused"] = requests.post(
        f"{S}/api/password/reset", json={"token": reset_tok, "new_password": "mallory pw 123"}).status_code == 400
    checks["old password refused, new one works"] = (
        requests.post(f"{S}/api/login", json={"username": alice, "password": old_pw}).status_code == 401
        and requests.post(f"{S}/api/login", json={"username": alice, "password": new_pw}).status_code == 200)

    # 3b. Expired: ask for a new link, then move its expiry 31 minutes into the past (as if Mallory found it later).
    seen = len(_mails_to(a_mail))
    requests.post(f"{S}/api/password/forgot", json={"email": a_mail})
    late_tok, _ = _wait_link(a_mail, "reset", seen)
    import hashlib
    with sqlite3.connect(DB_PATH) as db:
        db.execute("UPDATE email_tokens SET expires_at = datetime('now', '-1 minutes') WHERE token_hash = ?",
                   (hashlib.sha256(late_tok.encode()).hexdigest(),))
    checks["expired reset link refused"] = requests.post(
        f"{S}/api/password/reset", json={"token": late_tok, "new_password": "mallory pw 123"}).status_code == 400

    # 4. Host header poisoning: the link must not point to Mallory's site.
    seen = len(_mails_to(a_mail))
    requests.post(f"{S}/api/password/forgot", json={"email": a_mail}, headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"})
    _, poisoned = _wait_link(a_mail, "reset", seen)
    checks["link ignores a fake Host header"] = poisoned is not None and "evil.example" not in poisoned
    checks["token sits after '#' (never sent to a server or its logs)"] = poisoned is not None and "/v2/#reset=" in poisoned

    # 6b. Mallory steals Alice's NEW session and tries to move the account to her own inbox: the password is required.
    a_session = requests.post(f"{S}/api/login", json={"username": alice, "password": new_pw}).json()["token"]
    a_headers = {"Authorization": f"Bearer {a_session}"}
    no_pw = requests.post(f"{S}/api/email", json={"email": f"mallory_{uid}@example.test"}, headers=a_headers)
    wrong_pw = requests.post(f"{S}/api/email", json={"email": f"mallory_{uid}@example.test", "password": "guess"}, headers=a_headers)
    checks["stolen session can't change the email"] = no_pw.status_code == 422 and wrong_pw.status_code == 403
    # ... and when Alice herself changes it, her old confirmed inbox is warned.
    seen = len(_mails_to(a_mail))
    requests.post(f"{S}/api/email", json={"email": f"alice_new_{uid}@example.test", "password": new_pw}, headers=a_headers)
    warned = False
    for _ in range(50):
        warned = any("was changed" in m for m in _mails_to(a_mail)[seen:])
        if warned:
            break
        time.sleep(0.1)
    checks["old confirmed inbox warned about an email change"] = warned
    # Put Alice's email back (with her password) so step 5 below has a confirmed email to fight over.
    seen = len(_mails_to(a_mail))
    requests.post(f"{S}/api/email", json={"email": a_mail, "password": new_pw}, headers=a_headers)
    back_tok, _ = _wait_link(a_mail, "verify", seen)
    requests.post(f"{S}/api/email/verify", json={"token": back_tok})

    # 5. Mallory puts Alice's email on her own account (unverified) and asks for a reset: no link for Mallory's account.
    r = requests.post(f"{S}/api/register", json={"username": mallory, "password": "mallory pw 123"})
    m_headers = {"Authorization": f"Bearer {r.json()['token']}"}
    seen_verify = len(_mails_to(a_mail))
    claim = requests.post(f"{S}/api/email", json={"email": a_mail, "password": "mallory pw 123"}, headers=m_headers)
    checks["claiming a used email gives the normal answer"] = claim.status_code == 200
    # Mallory can't open Alice's inbox, so the verify link she triggered is useless to her; and even if Alice clicked it,
    # an email verified on one account can't be verified on a second one.
    claim_tok, _ = _wait_link(a_mail, "verify", seen_verify)
    if claim_tok:
        checks["email verified on one account can't move to another"] = requests.post(
            f"{S}/api/email/verify", json={"token": claim_tok}).status_code == 400

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [reset] checks that failed:", ", ".join(failed))
    return "takeover blocked" if not failed else "reset flow broken"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Take over via reset link",
        "v1_expected": "account taken over",
        "v1_actual": v1,
        "v2_expected": "takeover blocked",
        "v2_actual": v2,
        "pass": v1 == "account taken over" and v2 == "takeover blocked",
    }


if __name__ == "__main__":
    print(run())
