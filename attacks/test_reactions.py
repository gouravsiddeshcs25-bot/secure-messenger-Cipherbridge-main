#!/usr/bin/env python3
"""
Attack Lab 20: Spy on or fake replies and reactions (step 12.5).

Story: Alice asks Bob "Did you leak the paper?" and Bob reacts with a thumbs up. Mallory, who runs the server, wants to
read that reaction, change it, send it again later, or invent one in Bob's name. She also tries to put words in
Alice's mouth by sending a reply that carries its own "quoted" text.

v1: has no reactions, so the test sends one the way a simple app would (a readable message): the server reads it.
v2: a reaction is one more encrypted, signed message with its own number. The app's strict body check
(frontend/shared/message.js, the same file the browser uses) refuses anything unexpected, and quotes are looked up in the
receiver's own history. Honest limit: the server still sees that Bob sent something to Alice, and when.
"""

import json
import uuid
import requests
from client_sim import ClientV1, ClientV2, SERVER_BASE, read_db_messages, register_account, run_crypto_helper

THUMB, SAD = "👍", "😢"
QUESTION = "Did you leak the paper?"


def test_v1():
    uid = uuid.uuid4().hex[:6]
    alice, bob = ClientV1(f"alice_re_v1_{uid}"), ClientV1(f"bob_re_v1_{uid}")
    alice.register()
    bob.register()
    bob.send_message(alice.username, f"{THUMB} to: {QUESTION}")
    stored = [json.loads(r["payload"])["content"] for r in read_db_messages() if r["recipient"] == alice.username]
    return "server reads it" if any(THUMB in s and QUESTION in s for s in stored) else "hidden"


def _seal(sender, recipient, body, counter, signer=None):
    signer = signer or sender
    return run_crypto_helper("encrypt", {
        "sender_identity_priv": signer.keys["identity_priv"], "sender_exchange_priv": signer.keys["exchange_priv"],
        "recipient_exchange_pub": recipient.keys["exchange_pub"], "sender": sender.username, "recipient": recipient.username,
        "counter": counter, "plaintext": body if isinstance(body, str) else json.dumps(body, ensure_ascii=False), "fmt": 1})


def _open(env, sender, recipient):
    out = run_crypto_helper("decrypt", {
        "recipient_exchange_priv": recipient.keys["exchange_priv"], "sender_exchange_pub": sender.keys["exchange_pub"],
        "sender_identity_pub": sender.keys["identity_pub"], **env})
    return out.get("plaintext") if out.get("status") == "success" else None


def test_v2():
    uid = uuid.uuid4().hex[:6]
    alice, bob, mallory = (ClientV2(f"{n}_re_{uid}") for n in ("alice", "bob", "mallory"))
    for c in (alice, bob, mallory):
        c.register()
    checks = {}
    mid = run_crypto_helper("message_id")["id"]
    original = {"mid": mid, "text": QUESTION}
    h = run_crypto_helper("message_print", {"item": original})["print"]
    react = {"t": "react", "to": mid, "h": h, "e": THUMB}
    text = {"t": "text", "mid": run_crypto_helper("message_id")["id"], "text": "no", "re": mid, "rh": h}

    # 1. What the server stores: a reaction, a reply and a normal text look alike and show nothing readable.
    envs = [_seal(bob, alice, b, n) for n, b in enumerate([react, text, {"t": "text", "mid": mid, "text": "ok"}], start=1)]
    for env in envs:
        requests.post(f"{SERVER_BASE}/api/messages", headers=bob.auth_headers(),
                      json={"recipient": alice.username, "payload": json.dumps(env)}).raise_for_status()
    rows = [r["payload"] for r in read_db_messages() if r["recipient"] == alice.username]
    checks["server sees no reaction, no reply and no message id"] = len(rows) == 3 and all(
        THUMB not in json.loads(r)["ciphertext"] and "react" not in r and mid not in r and "\\ud83d" not in r for r in rows)
    checks["reaction, reply and short text have the same size"] = len({len(json.loads(r)["ciphertext"]) for r in rows}) == 1
    checks["same readable header fields"] = len({tuple(json.loads(r)["header"]) for r in rows}) == 1

    # 2. Alice's app opens the real one.
    env = json.loads(rows[0])
    plain = _open(env, bob, alice)
    checks["the real reaction arrives"] = plain is not None and run_crypto_helper("message_parse", {"bodies": [plain]})["results"][0] == react

    # 3. Changed, relabelled, forged and replayed copies.
    ct = env["ciphertext"]
    checks["a changed reaction is refused"] = _open({**env, "ciphertext": ct[:11] + ("X" if ct[11] != "X" else "Y") + ct[12:]}, bob, alice) is None
    header = {k: v for k, v in env["header"].items() if k != "fmt"}
    checks["removing the format mark is refused"] = _open({**env, "header": header}, bob, alice) is None
    checks["a new number on an old copy is refused"] = _open({**env, "header": {**env["header"], "counter": 9}}, bob, alice) is None
    checks["Mallory can't react as Bob"] = _open(_seal(bob, alice, react, 4, signer=mallory), bob, alice) is None
    checks["the same copy twice is a replay"] = run_crypto_helper("message_is_new", {"pairs": [[1, 0], [1, 1], [1, 3], ["2", 1], [None, 0], [2**31, 0], [2**31 - 1, 0]]})["results"] == [True, False, False, False, False, False, True]

    # 4. A contact with a modified app sends odd bodies (correctly encrypted and signed). All must be refused.
    odd = [
        {**react, "e": "PWNED"}, {**react, "e": "<img src=x onerror=alert(1)>"},
        {**react, "who": alice.username}, {**react, "to": "../../etc"},
        {"t": "react", "to": mid, "h": h}, {"t": "react", "h": h, "e": THUMB}, {**react, "e": [THUMB]},
        {"t": "react", "to": mid, "e": THUMB}, {"t": "text", "mid": mid, "text": "yes", "re": mid},
        {"t": "text", "mid": mid, "text": "yes", "re": mid, "rh": h, "quote": "I leaked it"},      # their own version of the quote
        {"t": "text", "mid": "short", "text": "hi"}, {"t": "text", "mid": mid, "text": {"a": 1}}, {"t": "text", "mid": mid, "text": ""},
        {"t": "text", "text": "no id"}, {"t": "delete", "to": mid}, [], None, "text",
    ]
    bodies = [json.dumps(b) for b in odd] + ["{broken", ""]
    results = run_crypto_helper("message_parse", {"bodies": bodies})["results"]
    checks["odd bodies are refused"] = results == [None] * len(bodies)

    # 5. A reaction only ever counts for its checked sender, a second one replaces the first, and unknown ids do nothing.
    other = run_crypto_helper("message_id")["id"]
    items = run_crypto_helper("message_react", {"items": [{"mid": mid, "text": QUESTION, "likes": {alice.username: SAD}}], "reactions": [
        {"who": bob.username, "body": react}, {"who": bob.username, "body": {**react, "e": SAD}},
        {"who": bob.username, "body": {**react, "to": other}}]})["items"]
    checks["one reaction per person, nobody else's touched"] = items == [{"mid": mid, "text": QUESTION, "likes": {alice.username: SAD, bob.username: SAD}}]
    gone = run_crypto_helper("message_react", {"items": items, "reactions": [{"who": bob.username, "body": {**react, "e": ""}}]})["items"]
    checks["taking a reaction back works"] = gone[0]["likes"] == {alice.username: SAD}

    # 6. A dishonest channel member sends two people different words under one id: a reaction to one text never shows on the other.
    twin = run_crypto_helper("message_react", {"items": [{"mid": mid, "text": "Lunch at one?"}], "reactions": [{"who": bob.username, "body": react}]})["items"]
    checks["a reaction can't be moved to other words"] = "likes" not in twin[0]

    # 7. Names that break JavaScript objects can't be registered (one message from such a user used to block an inbox).
    codes = [register_account(SERVER_BASE, n, "long-pass-123").status_code for n in ("constructor", "__proto__")]
    checks["names like 'constructor' are refused"] = codes == [400, 400]

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [reactions] checks that failed:", ", ".join(failed))
    return "hidden, fakes refused" if not failed else "reaction exposed or faked"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Spy on or fake a reaction",
        "v1_expected": "server reads it",
        "v1_actual": v1,
        "v2_expected": "hidden, fakes refused",
        "v2_actual": v2,
        "pass": v1 == "server reads it" and v2 == "hidden, fakes refused",
    }


if __name__ == "__main__":
    print(run())
