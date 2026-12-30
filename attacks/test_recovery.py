#!/usr/bin/env python3
"""
Attack Lab 18: Steal or abuse the recovery copy of the keys.

Story: after step 10b the server holds, for each user, their private keys locked with an 8-word recovery phrase.
Mallory wants those keys, so she:
  1. steals a copy of the server's database and looks at the recovery table,
  2. tries to read Alice's recovery copy through the API (no login, or her own login),
  3. overwrites Alice's recovery copy with her own,
  4. guesses the phrase, or changes the stored copy,
  5. takes over Alice's email, resets the password, signs in and fetches the copy: does that get her the keys?
  6. sends oversized or malformed copies to fill the database.

v1: there are no keys at all; messages sit in the database as plain text, so a stolen database already says everything.
v2: the copy is ciphertext (Argon2id + XChaCha20-Poly1305 under an 88-bit phrase the server never sees), each user can only
read and write their OWN copy, a wrong phrase or a changed copy fails, and a legitimate restore after a password reset gives
back the SAME public keys, so contacts see no "key changed".

Needs the lab server WITHOUT BREVO_API_KEY (the reset emails are read from the outbox folder), like attack 17.
"""

import base64
import os
import sqlite3
import uuid

import requests
from client_sim import ClientV1, ClientV2, DB_PATH, SERVER_BASE, read_db_messages, run_crypto_helper
from test_password_reset import _wait_link, _mails_to

S = SERVER_BASE


def test_v1():
    uid = uuid.uuid4().hex[:6]
    a, b = ClientV1(f"alice_rc_v1_{uid}"), ClientV1(f"bob_rc_v1_{uid}")
    a.register()
    b.register()
    a.send_message(b.username, "my bank PIN is 4821")
    leaked = any("4821" in r["payload"] for r in read_db_messages() if r["recipient"] == b.username)
    return "plaintext readable" if leaked else "hidden"


def _put(headers, blob):
    return requests.put(f"{S}/api/recovery", json=blob, headers=headers)


def test_v2():
    uid = uuid.uuid4().hex[:8]
    checks = {}
    alice, mallory = ClientV2(f"alice_rc_{uid}"), ClientV2(f"mallory_rc_{uid}")
    a_mail = f"alice_rc_{uid}@example.test"
    # Alice signs up WITH an email, so a password reset is possible later.
    resp = requests.post(f"{S}/api/register", json={"username": alice.username, "password": alice.password, "email": a_mail})
    resp.raise_for_status()
    alice.token = resp.json()["token"]
    requests.post(f"{S}/api/keys", headers=alice.auth_headers(), json={
        "identity_pubkey": alice.keys["identity_pub"], "exchange_pubkey": alice.keys["exchange_pub"],
        "key_signature": alice.keys["key_signature"]}).raise_for_status()
    mallory.register()
    verify, _ = _wait_link(a_mail, "verify", 0)
    requests.post(f"{S}/api/email/verify", json={"token": verify}).raise_for_status()

    # The phrase: 8 words from the 2048-word list, different every time.
    p1 = run_crypto_helper("recovery_phrase")
    p2 = run_crypto_helper("recovery_phrase")
    checks["phrase is 8 words from a 2048-word list"] = len(p1["phrase"].split()) == 8 and p1["words"] == 2048
    checks["two phrases differ"] = p1["phrase"] != p2["phrase"]

    phrase = p1["phrase"]
    blob = run_crypto_helper("recovery_seal", {"phrase": phrase, **alice.keys})
    checks["Alice stores her copy"] = _put(alice.auth_headers(), blob).status_code == 200

    # 1. A stolen database copy: only ciphertext; neither the private keys nor the phrase words appear.
    with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True) as db:
        row = db.execute("SELECT salt, nonce, ciphertext FROM recovery_keys WHERE username = ?", (alice.username,)).fetchone()
    raw = base64.b64decode(row[2] + "=" * (-len(row[2]) % 4))
    secret_bytes = base64.b64decode(alice.keys["identity_priv"])
    checks["database holds ciphertext, not the keys"] = (
        secret_bytes not in raw and alice.keys["identity_priv"] not in row[2]
        and not any(w in row[2] for w in phrase.split() if len(w) > 4))

    # 2. Reading Alice's copy: no login -> 401; Mallory's login -> she has none (404), never Alice's.
    checks["no login -> 401"] = requests.get(f"{S}/api/recovery").status_code == 401
    checks["no login can't store either"] = requests.put(f"{S}/api/recovery", json=blob).status_code == 401
    checks["Mallory can't read Alice's copy (404 for her own)"] = requests.get(f"{S}/api/recovery", headers=mallory.auth_headers()).status_code == 404

    # 3. Mallory stores a copy: it goes to HER account; Alice's is unchanged.
    m_phrase = run_crypto_helper("recovery_phrase")["phrase"]
    m_blob = run_crypto_helper("recovery_seal", {"phrase": m_phrase, **mallory.keys})
    _put(mallory.auth_headers(), m_blob).raise_for_status()
    a_now = requests.get(f"{S}/api/recovery", headers=alice.auth_headers()).json()
    checks["Mallory's upload can't replace Alice's copy"] = a_now["ciphertext"] == blob["ciphertext"]

    # 4. Wrong phrase, changed copy.
    wrong = " ".join(["abandon"] + phrase.split()[1:])
    bad = run_crypto_helper("recovery_open", {"phrase": wrong, "blob": a_now})
    checks["wrong phrase fails"] = not bad["ok"]
    raw_t = bytearray(base64.b64decode(a_now["ciphertext"] + "=" * (-len(a_now["ciphertext"]) % 4)))
    raw_t[7] ^= 1
    tampered = dict(a_now, ciphertext=base64.b64encode(bytes(raw_t)).decode())
    checks["changed copy fails"] = not run_crypto_helper("recovery_open", {"phrase": phrase, "blob": tampered})["ok"]
    local_blob = run_crypto_helper("local_vault_blob_as_recovery", {"phrase": phrase})
    checks["a local-vault ciphertext is refused as a recovery copy"] = not run_crypto_helper(
        "recovery_open", {"phrase": phrase, "blob": local_blob})["ok"]
    checks["Mallory's phrase can't open Alice's copy"] = not run_crypto_helper("recovery_open", {"phrase": m_phrase, "blob": a_now})["ok"]

    # 5. Password reset through the email link, sign in with the new password, fetch the copy, restore with the phrase.
    seen = len(_mails_to(a_mail))
    requests.post(f"{S}/api/password/forgot", json={"email": a_mail})
    reset_tok, _ = _wait_link(a_mail, "reset", seen)
    new_pw = "alice brand NEW password 9"
    requests.post(f"{S}/api/password/reset", json={"token": reset_tok, "new_password": new_pw}).raise_for_status()
    login = requests.post(f"{S}/api/login", json={"username": alice.username, "password": new_pw})
    new_headers = {"Authorization": f"Bearer {login.json()['token']}"}
    fetched = requests.get(f"{S}/api/recovery", headers=new_headers).json()
    opened = run_crypto_helper("recovery_open", {"phrase": phrase, "blob": fetched})
    on_server = requests.get(f"{S}/api/keys/{alice.username}", headers=new_headers).json()
    checks["after a reset the phrase gives back the SAME keys (no key change)"] = (
        opened["ok"] and opened["identity_pub"] == on_server["identity_pubkey"] == alice.keys["identity_pub"]
        and opened["exchange_pub"] == on_server["exchange_pubkey"])
    checks["an attacker who took the email still can't open it without the phrase"] = not run_crypto_helper(
        "recovery_open", {"phrase": m_phrase, "blob": fetched})["ok"]

    # 6. Oversized or malformed copies, and the rate limit.
    checks["oversized copy refused (422)"] = _put(new_headers, dict(blob, ciphertext="A" * 5000)).status_code == 422
    checks["malformed copy refused (422)"] = _put(new_headers, dict(blob, nonce="not base64!!<script>")).status_code == 422
    codes = [_put(new_headers, blob).status_code for _ in range(12)]
    checks["too many uploads -> 429"] = 429 in codes

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [recovery] checks that failed:", ", ".join(failed))
    return "recovery copy protected" if not failed else "recovery copy exposed"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Steal the recovery copy",
        "v1_expected": "plaintext readable",
        "v1_actual": v1,
        "v2_expected": "recovery copy protected",
        "v2_actual": v2,
        "pass": v1 == "plaintext readable" and v2 == "recovery copy protected",
    }


if __name__ == "__main__":
    print(run())
