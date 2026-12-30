#!/usr/bin/env python3
"""
Attack Lab 11: Removed member (or outsider) reads a channel.

Story: the exam cell removes Mallory from the "Exam papers" channel. She still has her account and her old
session, and she knows the channel id. She tries to:
  1. read messages that were waiting for her and new ones,
  2. read the channel's member list (roster),
  3. download an encrypted attachment,
  4. post into the channel,
  5. join the workspace again with the old invite code (or a new one someone forwards to her).
An outsider (never a member) tries the same with a guessed channel id.

v1 has no channels at all: anyone reads anyone's inbox just by knowing the name, so "removing" someone means nothing.
v2: the server refuses every one of these with the same 404, and deletes messages that were waiting for her.
(Step 11.2 adds the client side: new messages are never even encrypted for a removed member.)
"""

import base64
import uuid
import requests
from client_sim import ClientV1, SERVER_BASE, register_account, run_crypto_helper

PAPER = "Exam paper set B, question 4 answer key"


def test_v1():
    uid = uuid.uuid4().hex[:6]
    cell, mallory = ClientV1(f"cell_rm_v1_{uid}"), ClientV1(f"mallory_rm_v1_{uid}")
    cell.register()
    mallory.register()
    bob = f"bob_rm_v1_{uid}"
    ClientV1(bob).register()
    cell.send_message(bob, PAPER)
    # Mallory isn't the recipient, but v1 has no access control at all.
    inbox = requests.get(f"{SERVER_BASE}/api/v1/messages/{bob}").json().get("messages", [])
    leaked = any(PAPER in m["payload"] for m in inbox)
    return "outsider reads it" if leaked else "blocked"


def _account(name):
    r = register_account(SERVER_BASE, name, "correct horse 42")
    r.raise_for_status()
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_v2():
    uid = uuid.uuid4().hex[:6]
    admin, bob, mallory, eve = (f"{p}_rm_{uid}" for p in ("cell", "bob", "mallory", "eve"))
    H = {n: _account(n) for n in (admin, bob, mallory, eve)}
    S = SERVER_BASE

    ws = requests.post(f"{S}/api/ws", json={"name_enc": "opaque"}, headers=H[admin]).json()["id"]
    code = requests.post(f"{S}/api/ws/{ws}/invites", headers=H[admin]).json()["code"]
    for n in (bob, mallory):
        requests.post(f"{S}/api/ws/join", json={"code": code}, headers=H[n]).raise_for_status()
    ch = requests.post(f"{S}/api/ws/{ws}/channels", json={"name_enc": "opaque"}, headers=H[admin]).json()["id"]
    requests.put(f"{S}/api/channels/{ch}/roster", headers=H[admin], json={
        "version": 1, "members": [admin, bob, mallory], "roster": "signed-roster-v1", "signature": "sig"}).raise_for_status()
    # A real encrypted file (like the app makes), so storage only ever holds ciphertext, even from tests.
    blob = base64.b64decode(run_crypto_helper("encrypt_file", {"data_b64": base64.b64encode(b"exam paper").decode()})["blob_b64"])
    fid = requests.post(f"{S}/api/files?channel={ch}", data=blob,
                        headers={**H[admin], "Content-Type": "application/octet-stream"}).json()["id"]
    # A message is waiting for Mallory when she is removed.
    requests.post(f"{S}/api/channels/{ch}/messages", headers=H[admin], json={
        "items": [{"recipient": bob, "payload": "ct-for-bob"}, {"recipient": mallory, "payload": "ct-for-mallory"}]}).raise_for_status()

    # The admin removes Mallory from the workspace (and so from every channel).
    requests.delete(f"{S}/api/ws/{ws}/members/{mallory}", headers=H[admin]).raise_for_status()
    requests.post(f"{S}/api/channels/{ch}/messages", headers=H[admin], json={
        "items": [{"recipient": bob, "payload": "ct-after-removal"}]}).raise_for_status()

    checks = {}
    inbox = requests.get(f"{S}/api/channels/inbox", headers=H[mallory]).json()["messages"]
    checks["removed: waiting + new messages gone"] = inbox == []
    checks["removed: roster 404"] = requests.get(f"{S}/api/channels/{ch}/roster", headers=H[mallory]).status_code == 404
    checks["removed: file 404"] = requests.get(f"{S}/api/files/{fid}", headers=H[mallory]).status_code == 404
    checks["removed: can't post"] = requests.post(f"{S}/api/channels/{ch}/messages", headers=H[mallory], json={
        "items": [{"recipient": bob, "payload": "x"}]}).status_code == 404
    checks["removed: can't upload"] = requests.post(f"{S}/api/files?channel={ch}", data=b"x",
        headers={**H[mallory], "Content-Type": "application/octet-stream"}).status_code == 404
    checks["removed: can't list channels"] = requests.get(f"{S}/api/ws/{ws}/channels", headers=H[mallory]).status_code == 404
    # Removal cancels open invite codes and bans her: neither the old code nor a fresh one lets her back in.
    checks["rejoin: old code refused"] = requests.post(f"{S}/api/ws/join", json={"code": code}, headers=H[mallory]).status_code == 404
    fresh = requests.post(f"{S}/api/ws/{ws}/invites", headers=H[admin]).json()["code"]
    checks["rejoin: new code refused (banned)"] = requests.post(f"{S}/api/ws/join", json={"code": fresh}, headers=H[mallory]).status_code == 404
    checks["rejoin: members list 404"] = requests.get(f"{S}/api/ws/{ws}/members", headers=H[mallory]).status_code == 404
    # Outsider Eve, never a member, with the ids.
    checks["outsider: roster/file/post 404"] = all(code_ == 404 for code_ in (
        requests.get(f"{S}/api/channels/{ch}/roster", headers=H[eve]).status_code,
        requests.get(f"{S}/api/files/{fid}", headers=H[eve]).status_code,
        requests.get(f"{S}/api/ws/{ws}/members", headers=H[eve]).status_code,
        requests.post(f"{S}/api/channels/{ch}/messages", headers=H[eve], json={
            "items": [{"recipient": bob, "payload": "x"}]}).status_code))
    checks["no login: 401"] = requests.get(f"{S}/api/channels/inbox").status_code == 401
    # Bob (still a member) is unaffected.
    bob_inbox = requests.get(f"{S}/api/channels/inbox", headers=H[bob]).json()["messages"]
    checks["member still served"] = {m["payload"] for m in bob_inbox} == {"ct-for-bob", "ct-after-removal"}

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [removed member] checks that failed:", ", ".join(failed))
    return "locked out (404)" if not failed else "still has access"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Removed member reads channel",
        "v1_expected": "outsider reads it",
        "v1_actual": v1,
        "v2_expected": "locked out (404)",
        "v2_actual": v2,
        "pass": v1 == "outsider reads it" and v2 == "locked out (404)",
    }


if __name__ == "__main__":
    print(run())
