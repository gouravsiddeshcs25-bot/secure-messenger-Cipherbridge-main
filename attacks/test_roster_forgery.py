#!/usr/bin/env python3
"""
Attack Lab 12: The server adds a fake member to a channel.

Story: the server (hacked, or a curious admin of the machine) wants to read the "Exam papers" channel.
It can't decrypt messages, so it tries to get members to ENCRYPT FOR IT. Mallory is the attacker's account.
  A. It adds Mallory to the channel's member list in its database (keeping the admin's old signature).
  B. It replaces the whole member list with one Mallory signed herself, claiming to be the admin.
  C. It swaps Cat's public keys for Mallory's (so "Cat" would really be Mallory).
  D. It serves an OLD member list, signed by the admin back when Mallory was still a member (rollback).
  E. It tells a NEW member that Mallory is the admin (so Mallory's signature would be trusted).
Bob then posts to the channel. Mallory must get nothing she can read.

v1 has no signed member lists: whoever the server says is in the group gets the message in plain text.
v2: member lists are signed by the admin's identity key (Crypto.verifyRoster, the same code the browser runs),
the server's copy of each member's keys must match the signed list, older list versions are refused, and a new
member pins the admin's key from the tag in the invite code ("code.tag"), not from what the server says.
"""

import json
import sqlite3
import uuid
import requests
from client_sim import ClientV1, ClientV2, SERVER_BASE, DB_PATH, run_crypto_helper, malicious_server_swap_keys

SECRET = "Exam paper set C is in the principal's safe"


def test_v1():
    uid = uuid.uuid4().hex[:6]
    cell, bob, mallory = (ClientV1(f"{p}_rf_v1_{uid}") for p in ("cell", "bob", "mallory"))
    for c in (cell, bob, mallory):
        c.register()
    # v1 has no protected member list: the client sends to whatever names the server says are in the group.
    server_says_members = [bob.username, mallory.username]
    for name in server_says_members:
        cell.send_message(name, SECRET)
    inbox = requests.get(f"{SERVER_BASE}/api/v1/messages/{mallory.username}").json().get("messages", [])
    return "fake member reads it" if any(SECRET in m["payload"] for m in inbox) else "blocked"


# ---------- a small v2 group client ----------
# A Python model of frontend/web/js/workspace.js send(): the signature check is the real browser code
# (Crypto.verifyRoster through crypto_helper.js); the "server keys must equal the signed keys" and rollback
# rules are copied from workspace.js. The browser additionally applies trust-on-first-use to each member.

def entry(c):
    return {"u": c.username, "id": c.keys["identity_pub"], "x": c.keys["exchange_pub"]}


def signed_roster(admin, ws_id, ch_id, version, members, name_enc):
    roster = {"type": "sm2-roster", "scope": "ch", "id": ch_id, "version": version, "admin": admin.username,
              "adminIdentity": admin.keys["identity_pub"], "members": [entry(m) for m in members],
              "issued": 0, "ws": ws_id, "nameEnc": name_enc}
    text = json.dumps(roster, separators=(",", ":"))
    sig = run_crypto_helper("sign_text", {"identity_priv": admin.keys["identity_priv"], "text": text})["signature"]
    return text, sig


class GroupSender:
    def __init__(self, me: ClientV2, trusted_admin_identity: str):
        self.me = me
        self.admin_id = trusted_admin_identity      # learned on first contact (TOFU), like the browser
        self.seen_version = {}
        self.counters = {}

    def post(self, ch_id, text):
        """Returns (recipients it encrypted for, problem or None)."""
        r = requests.get(f"{SERVER_BASE}/api/channels/{ch_id}/roster", headers=self.me.auth_headers())
        if not r.ok:
            return [], "no member list"
        s = r.json()
        v = run_crypto_helper("verify_roster", {"roster": s["roster"], "signature": s["signature"],
                                                "admin_identity_pub": self.admin_id, "scope": "ch", "id": ch_id})
        if not v["ok"]:
            return [], v["error"].split(":")[0]
        roster = v["roster"]
        if roster["version"] < self.seen_version.get(ch_id, 0):
            return [], "ROSTER_ROLLBACK"
        self.seen_version[ch_id] = roster["version"]
        items, sent_to = [], []
        for m in roster["members"]:
            if m["u"] == self.me.username:
                continue
            k = requests.get(f"{SERVER_BASE}/api/keys/{m['u']}", headers=self.me.auth_headers()).json()
            if k.get("identity_pubkey") != m["id"] or k.get("exchange_pubkey") != m["x"]:
                continue                               # server's key doesn't match the signed list: skip
            n = self.counters.get(m["u"], 0) + 1
            self.counters[m["u"]] = n
            env = run_crypto_helper("group_encrypt", {
                "sender": self.me.username, "recipient": m["u"], "counter": n, "text": text,
                "sender_exchange_priv": self.me.keys["exchange_priv"], "sender_identity_priv": self.me.keys["identity_priv"],
                "recipient_exchange_pub": m["x"], "group": {"ws": roster["ws"], "ch": ch_id, "rv": roster["version"]}})
            items.append({"recipient": m["u"], "payload": json.dumps(env)})
            sent_to.append(m["u"])
        if items:
            requests.post(f"{SERVER_BASE}/api/channels/{ch_id}/messages", headers=self.me.auth_headers(),
                          json={"items": items}).raise_for_status()
        return sent_to, None


def server_db(sql, args):
    conn = sqlite3.connect(DB_PATH)
    try:
        with conn:
            conn.execute(sql, args)
    finally:
        conn.close()


def mallory_can_read(mallory: ClientV2, bob: ClientV2):
    """Everything waiting for Mallory (and anything she can try to open with her keys)."""
    msgs = requests.get(f"{SERVER_BASE}/api/channels/inbox", headers=mallory.auth_headers()).json()["messages"]
    for m in msgs:
        env = json.loads(m["payload"])
        out = run_crypto_helper("group_decrypt", {**env, "recipient_exchange_priv": mallory.keys["exchange_priv"],
                                                  "sender_exchange_pub": bob.keys["exchange_pub"],
                                                  "sender_identity_pub": bob.keys["identity_pub"]})
        if out.get("text") == SECRET:
            return True
    return False


def test_v2():
    uid = uuid.uuid4().hex[:6]
    admin, bob, cat, mallory = (ClientV2(f"{p}_rf_{uid}") for p in ("cell", "bob", "cat", "mallory"))
    for c in (admin, bob, cat, mallory):
        c.register()
    S, H = SERVER_BASE, lambda c: c.auth_headers()

    ws = requests.post(f"{S}/api/ws", json={"name_enc": "opaque-ws"}, headers=H(admin)).json()["id"]
    code = requests.post(f"{S}/api/ws/{ws}/invites", headers=H(admin)).json()["code"]
    for c in (bob, cat, mallory):
        requests.post(f"{S}/api/ws/join", json={"code": code}, headers=H(c)).raise_for_status()
    name_enc = "opaque-channel-name"
    ch = requests.post(f"{S}/api/ws/{ws}/channels", json={"name_enc": name_enc}, headers=H(admin)).json()["id"]

    # Version 1 (old): Mallory was briefly in the channel. Version 2: the admin removed her.
    old_text, old_sig = signed_roster(admin, ws, ch, 1, [admin, bob, cat, mallory], name_enc)
    requests.put(f"{S}/api/channels/{ch}/roster", headers=H(admin), json={
        "version": 1, "members": [admin.username, bob.username, cat.username, mallory.username],
        "roster": old_text, "signature": old_sig}).raise_for_status()
    text2, sig2 = signed_roster(admin, ws, ch, 2, [admin, bob, cat], name_enc)
    requests.put(f"{S}/api/channels/{ch}/roster", headers=H(admin), json={
        "version": 2, "members": [admin.username, bob.username, cat.username],
        "roster": text2, "signature": sig2}).raise_for_status()

    sender = GroupSender(bob, trusted_admin_identity=admin.keys["identity_pub"])
    checks = {}

    sent, problem = sender.post(ch, "hello channel")
    checks["normal send reaches admin + cat"] = problem is None and sorted(sent) == sorted([admin.username, cat.username])

    # A. Server adds Mallory to the list (keeps the admin's signature) and to its member table.
    forged = json.loads(text2)
    forged["members"].append(entry(mallory))
    server_db("UPDATE channel_rosters SET roster = ? WHERE ch_id = ?", (json.dumps(forged, separators=(",", ":")), ch))
    server_db("INSERT OR IGNORE INTO channel_members (ch_id, username) VALUES (?, ?)", (ch, mallory.username))
    sent, problem = sender.post(ch, SECRET)
    checks["A: added member -> list refused, nothing sent"] = sent == [] and problem == "ROSTER_SIGNATURE_INVALID"

    # B. Server swaps in a list Mallory signed herself, naming herself admin.
    fake = dict(forged, adminIdentity=mallory.keys["identity_pub"], admin=mallory.username, version=3)
    fake_text = json.dumps(fake, separators=(",", ":"))
    fake_sig = run_crypto_helper("sign_text", {"identity_priv": mallory.keys["identity_priv"], "text": fake_text})["signature"]
    server_db("UPDATE channel_rosters SET roster = ?, signature = ?, version = 3 WHERE ch_id = ?", (fake_text, fake_sig, ch))
    sent, problem = sender.post(ch, SECRET)
    checks["B: list signed by someone else -> refused"] = sent == [] and problem == "ROSTER_SIGNATURE_INVALID"

    # C. Genuine list back, but the server swaps Cat's keys for Mallory's.
    server_db("UPDATE channel_rosters SET roster = ?, signature = ?, version = 2 WHERE ch_id = ?", (text2, sig2, ch))
    malicious_server_swap_keys(cat.username, mallory.keys)
    sent, problem = sender.post(ch, SECRET)
    checks["C: swapped key -> that member skipped"] = problem is None and sent == [admin.username]

    # D. Server serves the OLD signed list that still had Mallory in it (rollback).
    server_db("UPDATE channel_rosters SET roster = ?, signature = ?, version = 1 WHERE ch_id = ?", (old_text, old_sig, ch))
    sent, problem = sender.post(ch, SECRET)
    checks["D: older list (rollback) -> refused"] = sent == [] and problem == "ROSTER_ROLLBACK"

    # E. A NEW member (Dan) joins with the full invite code "code.tag", where tag = Crypto.keyTag(admin key).
    #    The server claims Mallory is the admin and serves Mallory's key. Dan's app compares the tag first
    #    (workspace.js trustedAdminKey), so it never trusts Mallory's signature at all.
    tag = run_crypto_helper("key_tag", {"identity_pub": admin.keys["identity_pub"]})["tag"]
    invite_for_dan = f"{code}.{tag}"
    server_db("UPDATE workspaces SET admin = ? WHERE id = ?", (mallory.username, ws))
    claimed = requests.get(f"{S}/api/ws", headers=H(mallory)).json()["workspaces"]
    claimed_admin = next(w["admin"] for w in claimed if w["id"] == ws)
    claimed_key = requests.get(f"{S}/api/keys/{claimed_admin}", headers=H(bob)).json()["identity_pubkey"]
    pin = invite_for_dan.rsplit(".", 1)[1]
    dan_accepts = run_crypto_helper("key_tag", {"identity_pub": claimed_key})["tag"] == pin
    real_accepts = run_crypto_helper("key_tag", {"identity_pub": admin.keys["identity_pub"]})["tag"] == pin
    checks["E: server names a fake admin -> new member refuses it"] = claimed_admin == mallory.username and not dan_accepts and real_accepts

    checks["Mallory can't read the secret"] = not mallory_can_read(mallory, bob)
    # The admin really can read what Bob sent (the protection didn't just break sending).
    got = requests.get(f"{S}/api/channels/inbox", headers=H(admin)).json()["messages"]
    texts = []
    for m in got:
        env = json.loads(m["payload"])
        out = run_crypto_helper("group_decrypt", {**env, "recipient_exchange_priv": admin.keys["exchange_priv"],
                                                  "sender_exchange_pub": bob.keys["exchange_pub"],
                                                  "sender_identity_pub": bob.keys["identity_pub"]})
        texts.append(out.get("text"))
    checks["admin decrypts Bob's messages"] = "hello channel" in texts and SECRET in texts

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [fake member] checks that failed:", ", ".join(failed))
    return "fake member refused" if not failed else "fake member got in"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Server adds fake member",
        "v1_expected": "fake member reads it",
        "v1_actual": v1,
        "v2_expected": "fake member refused",
        "v2_actual": v2,
        "pass": v1 == "fake member reads it" and v2 == "fake member refused",
    }


if __name__ == "__main__":
    print(run())
