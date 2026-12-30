#!/usr/bin/env python3
"""
Attack Lab 15: The server learns metadata.

Story: Mallory can't read the messages, so she studies what's around them. With a copy of the database and the
file storage she tries to learn:
  1. how long each message is ("ok" vs a long paragraph),
  2. how big each file is,
  3. the exact second each message was sent,
  4. from the server's logs, which IP address was online when.

v1: the exact text sits in the database, so length and time are obvious.
v2 (step 11.4):
  - texts are padded inside the encryption to 256-byte blocks (libsodium pad), files to 64 KB blocks,
  - 1:1 message times are stored rounded down to the hour (channels already were),
  - uvicorn's access log (IP + time + URL for every request) is switched off in backend/app/main.py.
The padding flag is in the signed header, so removing it to break a message is caught.

Honest limit: padding hides the exact length, not the rough size; the server still sees who talks to whom,
roughly when, and the IP address while a request is being handled (it just doesn't write it down).
"""

import base64
import hashlib
import json
import logging
import os
import sys
import uuid
import requests
from client_sim import ClientV1, ClientV2, SERVER_BASE, read_db_messages, run_crypto_helper
from test_file_storage import storage_backend

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHORT = "ok"
LONG = "Meet at the exam cell at 4 pm, bring the sealed envelope for set B, and don't tell anyone else. " * 2


def _rows_for(recipient):
    return [r for r in read_db_messages() if r["recipient"] == recipient]


def test_v1():
    uid = uuid.uuid4().hex[:6]
    a, b = ClientV1(f"alice_md_v1_{uid}"), ClientV1(f"bob_md_v1_{uid}")
    a.register()
    b.register()
    a.send_message(b.username, SHORT)
    a.send_message(b.username, LONG)
    sizes = [len(r["payload"]) for r in _rows_for(b.username)]
    return "exact size and time" if len(set(sizes)) == 2 else "hidden"


def test_v2():
    uid = uuid.uuid4().hex[:6]
    alice, bob = ClientV2(f"alice_md_{uid}"), ClientV2(f"bob_md_{uid}")
    alice.register()
    bob.register()
    alice.connect_peer(bob.username)
    bob.connect_peer(alice.username)
    alice.send_message(bob.username, SHORT)
    alice.send_message(bob.username, LONG)
    checks = {}

    rows = _rows_for(bob.username)
    cts = [json.loads(r["payload"])["ciphertext"] for r in rows]
    checks["short and long texts look the same size"] = len(cts) == 2 and len(cts[0]) == len(cts[1])
    checks["stored times are only the hour"] = all(str(r["created_at"]).endswith(":00:00") for r in rows)
    got = bob.poll_messages()
    checks["receiver still reads both"] = SHORT in got and LONG in got
    # The server must not keep a readable "this one is sensitive" mark (audit): even if an app still sends the field.
    alice.send_message(bob.username, "card 4111 1111 1111 1111", is_sensitive=True)
    checks["no readable 'sensitive' mark in the database"] = all(not r["is_sensitive"] for r in _rows_for(bob.username))

    # Removing the padding flag from a captured message must not get past the checks.
    env = json.loads(rows[0]["payload"])
    stripped = {k: v for k, v in env["header"].items() if k != "pad"}
    out = run_crypto_helper("decrypt", {
        "recipient_exchange_priv": bob.keys["exchange_priv"], "sender_exchange_pub": alice.keys["exchange_pub"],
        "sender_identity_pub": alice.keys["identity_pub"], "header": stripped,
        "nonce": env["nonce"], "ciphertext": env["ciphertext"], "signature": env["signature"]})
    checks["stripping the padding flag is caught"] = out.get("status") != "success"

    # Old unpadded messages (sent before 11.4) still open.
    old = run_crypto_helper("encrypt", {
        "sender_identity_priv": alice.keys["identity_priv"], "sender_exchange_priv": alice.keys["exchange_priv"],
        "recipient_exchange_pub": bob.keys["exchange_pub"], "sender": alice.username, "recipient": bob.username,
        "counter": 99, "plaintext": SHORT, "pad": False})
    back = run_crypto_helper("decrypt", {
        "recipient_exchange_priv": bob.keys["exchange_priv"], "sender_exchange_pub": alice.keys["exchange_pub"],
        "sender_identity_pub": alice.keys["identity_pub"], "header": old["header"],
        "nonce": old["nonce"], "ciphertext": old["ciphertext"], "signature": old["signature"]})
    checks["old unpadded messages still open"] = back.get("status") == "success" and back.get("plaintext") == SHORT

    # Files: a 1 KB and a 50 KB file land in the same 64 KB block, and both still open.
    small, big = os.urandom(1000), os.urandom(50_000)
    fs = [run_crypto_helper("encrypt_file", {"data_b64": base64.b64encode(d).decode()}) for d in (small, big)]
    blobs = [base64.b64decode(f["blob_b64"]) for f in fs]
    checks["small and big files look the same size"] = len(blobs[0]) == len(blobs[1])
    opened = [run_crypto_helper("decrypt_file", {"blob_b64": f["blob_b64"], "key": f["key"], "hash": f["hash"]}) for f in fs]
    checks["padded files still open"] = all(o.get("ok") for o in opened) and \
        base64.b64decode(opened[0]["data_b64"]) == small and base64.b64decode(opened[1]["data_b64"]) == big

    # Old files (before 11.4: unpadded, label "sm2-file-v1") still open.
    legacy = run_crypto_helper("encrypt_file_legacy", {"data_b64": base64.b64encode(small).decode()})
    lo = run_crypto_helper("decrypt_file", {"blob_b64": legacy["blob_b64"], "key": legacy["key"], "hash": legacy["hash"]})
    checks["old unpadded files still open"] = lo.get("ok") and base64.b64decode(lo["data_b64"]) == small

    # A changed byte in a new file is refused, and doesn't slip through the old-file fallback. The hash is recomputed
    # (as if the attacker also changed it) so the encryption tag itself is what has to catch it.
    bad = bytearray(blobs[0])
    bad[len(bad) // 2] ^= 0x01
    bad_hash = base64.b64encode(hashlib.blake2b(bytes(bad), digest_size=32).digest()).decode()
    bo = run_crypto_helper("decrypt_file", {"blob_b64": base64.b64encode(bytes(bad)).decode(), "key": fs[0]["key"], "hash": bad_hash})
    checks["changed padded file refused"] = not bo.get("ok") and bo.get("error") == "FILE_TAMPERED"

    # Same check on what the storage really holds (local disk or Floci S3), through the real upload route.
    S, H = SERVER_BASE, alice.auth_headers()
    ws = requests.post(f"{S}/api/ws", json={"name_enc": "opaque"}, headers=H).json()["id"]
    ch = requests.post(f"{S}/api/ws/{ws}/channels", json={"name_enc": "opaque"}, headers=H).json()["id"]
    requests.put(f"{S}/api/channels/{ch}/roster", headers=H, json={
        "version": 1, "members": [alice.username], "roster": "r", "signature": "s"}).raise_for_status()
    ids = []
    for b in blobs:
        r = requests.post(f"{S}/api/files?channel={ch}", data=b, headers={**H, "Content-Type": "application/octet-stream"})
        r.raise_for_status()
        ids.append(r.json()["id"])
    store = storage_backend()
    checks["storage holds same-size blobs"] = len(store.get(ids[0])) == len(store.get(ids[1]))

    # No IP logs: the server switches uvicorn's access log off when it loads. This is a config check in the test's own
    # process (like the XSS test), not a look at the running server's output. Importing main.py also runs init_db()
    # (CREATE TABLE IF NOT EXISTS) on MESSENGER_DB_PATH, which changes no data.
    if REPO_ROOT not in sys.path:
        sys.path.insert(0, REPO_ROOT)
    import backend.app.main  # noqa: F401  (importing runs the setting)
    checks["access log (IP addresses) is off"] = logging.getLogger("uvicorn.access").disabled

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [metadata] checks that failed:", ", ".join(failed))
    return "sizes padded, rough times" if not failed else "metadata exposed"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Server learns metadata",
        "v1_expected": "exact size and time",
        "v1_actual": v1,
        "v2_expected": "sizes padded, rough times",
        "v2_actual": v2,
        "pass": v1 == "exact size and time" and v2 == "sizes padded, rough times",
    }


if __name__ == "__main__":
    print(run())
