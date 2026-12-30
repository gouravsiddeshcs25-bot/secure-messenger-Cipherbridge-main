#!/usr/bin/env python3
"""
Attack Lab 14: Leak a channel message without being caught.

Story: someone in the "Exam papers" channel copies a message and forwards it to a WhatsApp group.
The exam cell wants to know whose copy leaked. Mallory (the leaker) hopes everyone's copy is identical.

v1: every copy is the same text, so a leaked copy can't be traced to anyone.
v2: each member's copy carries an invisible mark (zero-width characters) that encodes a tag only workspace
members can compute (BLAKE2b keyed with the workspace key over channel + member). The marks travel inside the
end-to-end encrypted message, so the server can't strip or forge them. The app's "Check a leaked text" reads
the mark and names the member. Limit: retyping the text or stripping invisible characters removes the mark.
"""

import base64
import json
import os
import uuid
import requests
from client_sim import ClientV1, ClientV2, SERVER_BASE, run_crypto_helper

SECRET = "Q3 of tomorrow's paper is about replay attacks"


def test_v1():
    uid = uuid.uuid4().hex[:6]
    cell = ClientV1(f"cell_lt_v1_{uid}")
    cell.register()
    copies = []
    for p in ("bob", "cat", "mallory"):
        name = f"{p}_lt_v1_{uid}"
        ClientV1(name).register()
        cell.send_message(name, SECRET)
        inbox = requests.get(f"{SERVER_BASE}/api/v1/messages/{name}").json()["messages"]
        copies.append(json.loads(inbox[-1]["payload"])["content"])   # the text a member would copy
    leaked = copies[2]
    suspects = [i for i, c in enumerate(copies) if c == leaked]
    return "can't tell who leaked" if len(suspects) > 1 else "leaker found"


def test_v2():
    uid = uuid.uuid4().hex[:6]
    admin = ClientV2(f"cell_lt_{uid}")
    members = [ClientV2(f"{p}_lt_{uid}") for p in ("bob", "cat", "mallory")]
    for c in [admin] + members:
        c.register()
    S, H = SERVER_BASE, lambda c: c.auth_headers()
    ws = requests.post(f"{S}/api/ws", json={"name_enc": "opaque"}, headers=H(admin)).json()["id"]
    code = requests.post(f"{S}/api/ws/{ws}/invites", headers=H(admin)).json()["code"]
    for c in members:
        requests.post(f"{S}/api/ws/join", json={"code": code}, headers=H(c)).raise_for_status()
    ch = requests.post(f"{S}/api/ws/{ws}/channels", json={"name_enc": "opaque"}, headers=H(admin)).json()["id"]
    requests.put(f"{S}/api/channels/{ch}/roster", headers=H(admin), json={
        "version": 1, "members": [admin.username] + [c.username for c in members], "roster": "r", "signature": "s"}).raise_for_status()
    ws_key = base64.b64encode(os.urandom(32)).decode()   # the workspace key every approved member holds

    # The admin's app sends each member their own marked copy, end-to-end encrypted (like workspace.js send()).
    items = []
    for n, c in enumerate(members, start=1):
        marked = run_crypto_helper("watermark", {"ws_key_b64": ws_key, "channel": ch, "member": c.username, "text": SECRET})["text"]
        env = run_crypto_helper("group_encrypt", {
            "sender": admin.username, "recipient": c.username, "counter": n, "text": marked,
            "sender_exchange_priv": admin.keys["exchange_priv"], "sender_identity_priv": admin.keys["identity_priv"],
            "recipient_exchange_pub": c.keys["exchange_pub"], "group": {"ws": ws, "ch": ch, "rv": 1}})
        items.append({"recipient": c.username, "payload": json.dumps(env)})
    requests.post(f"{S}/api/channels/{ch}/messages", headers=H(admin), json={"items": items}).raise_for_status()

    def received(c):
        m = requests.get(f"{S}/api/channels/inbox", headers=H(c)).json()["messages"][0]
        env = json.loads(m["payload"])
        return run_crypto_helper("group_decrypt", {**env, "recipient_exchange_priv": c.keys["exchange_priv"],
                                                   "sender_exchange_pub": admin.keys["exchange_pub"],
                                                   "sender_identity_pub": admin.keys["identity_pub"]})["text"]

    copies = {c.username: received(c) for c in members}
    mallory = members[2].username
    leaked = copies[mallory]                    # Mallory forwards her copy to a WhatsApp group

    def trace(text):
        tag = run_crypto_helper("read_watermark", {"text": text})["tag"]
        if tag is None:
            return None
        for c in members:
            if run_crypto_helper("watermark", {"ws_key_b64": ws_key, "channel": ch, "member": c.username})["tag"] == tag:
                return c.username
        return "unknown"

    checks = {
        "copies look identical on screen": len({run_crypto_helper("read_watermark", {"text": t})["clean"] for t in copies.values()}) == 1,
        "copies differ underneath": len(set(copies.values())) == 3,
        "leaked copy traced to Mallory": trace(leaked) == mallory,
        "each copy traced to its owner": all(trace(t) == u for u, t in copies.items()),
        "plain text accuses nobody": trace(SECRET) is None,
        # Framing: Mallory adds Bob's mark to her copy. Two marks = untrustworthy, so nobody is accused.
        # (The receiving app also drops any message whose mark isn't the receiver's own; see workspace.js.)
        "copy with a planted second mark accuses nobody": trace(copies[members[0].username] + leaked) is None,
        "server copy has no readable text": all(SECRET not in it["payload"] for it in items),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [leak trace] checks that failed:", ", ".join(failed))
    return "leaker identified" if not failed else "leak not traceable"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Trace a leaked copy",
        "v1_expected": "can't tell who leaked",
        "v1_actual": v1,
        "v2_expected": "leaker identified",
        "v2_actual": v2,
        "pass": v1 == "can't tell who leaked" and v2 == "leaker identified",
    }


if __name__ == "__main__":
    print(run())
