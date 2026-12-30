#!/usr/bin/env python3
"""
Attack Lab 13: Steal the stored files.

Story: the exam cell shares "question_paper.pdf" in a channel. Mallory gets into the file storage
(the server's disk, or the S3 bucket: Floci on this laptop, real AWS later). She:
  1. reads the stored file directly from storage,
  2. changes one byte in it so members open a doctored paper,
  3. swaps it for another file from the same storage.

v1 has no attachments: people paste the content as a message, so it sits in the database as plain text.
v2: the app encrypts every file on the device (XChaCha20-Poly1305, fresh key per file). Storage only ever
gets ciphertext; the key and a BLAKE2b hash of the blob travel inside each member's encrypted envelope.
"""

import base64
import os
import sqlite3
import sys
import uuid
import requests
from client_sim import ClientV1, ClientV2, DB_PATH, SERVER_BASE, read_db_messages, run_crypto_helper

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAPER = b"QUESTION PAPER - SET B - Q1: explain X25519. Q2: what is a nonce?"


def storage_backend():
    """The same storage class the server uses, with the same settings (secrets/.env if it exists)."""
    try:
        from dotenv import load_dotenv
        env = os.path.join(REPO_ROOT, "secrets", ".env")
        if os.path.exists(env):
            load_dotenv(env, override=False)
    except ImportError:
        pass
    if REPO_ROOT not in sys.path:
        sys.path.insert(0, REPO_ROOT)
    from backend.app import storage
    return storage.make_storage()


def test_v1():
    uid = uuid.uuid4().hex[:6]
    cell, bob = ClientV1(f"cell_fs_v1_{uid}"), ClientV1(f"bob_fs_v1_{uid}")
    cell.register()
    bob.register()
    cell.send_message(bob.username, PAPER.decode())
    leaked = any(PAPER.decode() in (m["payload"] or "") for m in read_db_messages())
    return "plaintext readable" if leaked else "hidden"


def test_v2():
    uid = uuid.uuid4().hex[:6]
    admin, bob = ClientV2(f"cell_fs_{uid}"), ClientV2(f"bob_fs_{uid}")
    admin.register()
    bob.register()
    S, H = SERVER_BASE, lambda c: c.auth_headers()
    ws = requests.post(f"{S}/api/ws", json={"name_enc": "opaque"}, headers=H(admin)).json()["id"]
    code = requests.post(f"{S}/api/ws/{ws}/invites", headers=H(admin)).json()["code"]
    requests.post(f"{S}/api/ws/join", json={"code": code}, headers=H(bob)).raise_for_status()
    ch = requests.post(f"{S}/api/ws/{ws}/channels", json={"name_enc": "opaque"}, headers=H(admin)).json()["id"]
    requests.put(f"{S}/api/channels/{ch}/roster", headers=H(admin), json={
        "version": 1, "members": [admin.username, bob.username], "roster": "r", "signature": "s"}).raise_for_status()

    def upload(data: bytes):
        f = run_crypto_helper("encrypt_file", {"data_b64": base64.b64encode(data).decode()})
        r = requests.post(f"{S}/api/files?channel={ch}", data=base64.b64decode(f["blob_b64"]),
                          headers={**H(admin), "Content-Type": "application/octet-stream"})
        r.raise_for_status()
        return r.json()["id"], f

    fid, f = upload(PAPER)
    other_id, _ = upload(b"some other harmless file")
    store = storage_backend()
    checks = {}

    stored = store.get(fid)
    checks["storage holds no plaintext"] = PAPER not in stored and b"QUESTION PAPER" not in stored

    def bob_opens(meta):
        blob = requests.get(f"{S}/api/files/{fid}", headers=H(bob)).content
        return run_crypto_helper("decrypt_file", {"blob_b64": base64.b64encode(blob).decode(), "key": meta["key"], "hash": meta["hash"]})

    out = bob_opens(f)
    checks["member decrypts the real file"] = out.get("ok") and base64.b64decode(out["data_b64"]) == PAPER

    tampered = bytearray(stored)
    tampered[len(tampered) // 2] ^= 0x01
    store.put(fid, bytes(tampered))
    checks["one changed byte is refused"] = not bob_opens(f).get("ok")

    store.put(fid, store.get(other_id))
    checks["swapped file is refused"] = not bob_opens(f).get("ok")

    store.put(fid, stored)          # put the real one back
    checks["wrong key can't open it"] = not run_crypto_helper("decrypt_file", {
        "blob_b64": base64.b64encode(stored).decode(),
        "key": base64.b64encode(os.urandom(32)).decode(), "hash": f["hash"]}).get("ok")

    # Files must not stay on the server forever (audit: messages were deleted, files never were).
    up = requests.post(f"{S}/api/files?channel={ch}", data=b"x" * 64,
                       headers={**H(admin), "Content-Type": "application/octet-stream"}).json()
    del_id, del_token = up["id"], up.get("delete_token", "")
    checks["upload gives the uploader a delete token"] = len(del_token) >= 40
    codes = [requests.delete(f"{S}/api/files/{del_id}", headers={**H(bob), "X-Delete-Token": t}).status_code
             for t in ("", "guess-" + del_token)]
    checks["a member without the token can't delete it (404)"] = codes == [404, 404] and \
        requests.get(f"{S}/api/files/{del_id}", headers=H(bob)).status_code == 200
    gone = requests.delete(f"{S}/api/files/{del_id}", headers={**H(admin), "X-Delete-Token": del_token}).status_code == 200
    checks["the uploader deletes it: download 404 and the blob is gone"] = gone and \
        requests.get(f"{S}/api/files/{del_id}", headers=H(bob)).status_code == 404 and _blob_missing(store, del_id)
    # A file older than 30 days is deleted (made old here by moving its date back in the database).
    with sqlite3.connect(DB_PATH) as db:
        db.execute("UPDATE files SET created_at = datetime('now', '-31 days') WHERE id = ?", (other_id,))
    checks["a file older than 30 days is deleted, blob too"] = \
        requests.get(f"{S}/api/files/{other_id}", headers=H(bob)).status_code == 404 and _blob_missing(store, other_id)

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [file storage] checks that failed:", ", ".join(failed))
    return "only ciphertext, tamper caught" if not failed else "file exposed"


def _blob_missing(store, file_id):
    try:
        store.get(file_id)
        return False
    except Exception:
        return True


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Steal stored files",
        "v1_expected": "plaintext readable",
        "v1_actual": v1,
        "v2_expected": "only ciphertext, tamper caught",
        "v2_actual": v2,
        "pass": v1 == "plaintext readable" and v2 == "only ciphertext, tamper caught",
    }


if __name__ == "__main__":
    print(run())
