#!/usr/bin/env python3
"""
Attack Lab 19: Flood someone's 1:1 inbox.

Story: Mallory has a normal account. She wants to make Bob's app unusable, so she scripts thousands of 1:1 messages
to him. The server can't read them (they are ciphertext), so it can't tell junk from real messages; but it can limit
how fast one account sends and how much may wait in one inbox. Channel messages already had both limits; the audit
found that 1:1 messages had neither, and Bob's app downloaded the whole inbox on every check.

v1: no limits. Everything is stored and returned at once.
v2: 60 messages a minute per sender (429 after that), at most 1000 messages waiting per inbox (429 for new ones),
and one inbox fetch returns at most 500 (the app deletes what it handled and fetches the rest).

To test the 1000 cap without sending 1000 messages for minutes, the test first puts 995 junk rows straight into the
database, as if Mallory had been sending slowly for hours.
"""

import sqlite3
import uuid

import requests
from client_sim import ClientV1, ClientV2, DB_PATH, SERVER_BASE

S = SERVER_BASE


def _post(headers, recipient):
    return requests.post(f"{S}/api/messages", headers=headers,
                         json={"recipient": recipient, "payload": "junk-" + uuid.uuid4().hex, "ttl_seconds": 3600})


def test_v1():
    uid = uuid.uuid4().hex[:6]
    m, b = ClientV1(f"mallory_fl_v1_{uid}"), ClientV1(f"bob_fl_v1_{uid}")
    m.register()
    b.register()
    codes = [requests.post(f"{S}/api/v1/messages", json={"sender": m.username, "recipient": b.username,
                                                         "payload": f"junk {i}"}).status_code for i in range(70)]
    return "flood accepted" if 429 not in codes else "flood limited"


def test_v2():
    uid = uuid.uuid4().hex[:8]
    checks = {}
    mallory, bob, carol = ClientV2(f"mallory_fl_{uid}"), ClientV2(f"bob_fl_{uid}"), ClientV2(f"carol_fl_{uid}")
    for c in (mallory, bob, carol):
        c.register()

    # 1. One sender, as fast as she can: refused after 60 a minute.
    codes = [_post(mallory.auth_headers(), bob.username).status_code for _ in range(65)]
    checks["one sender is limited to 60 a minute (429)"] = codes[:60].count(201) == 60 and 429 in codes[60:]

    # 2. Bob's inbox is nearly full (995 waiting, put in directly). Carol's next messages fit until 1000, then 429.
    with sqlite3.connect(DB_PATH) as db:
        db.executemany("INSERT INTO messages (sender, recipient, payload, is_sensitive, expires_at) VALUES (?, ?, ?, 0, NULL)",
                       [(mallory.username, bob.username, f"junk-{i}") for i in range(995 - 60)])
    codes = [_post(carol.auth_headers(), bob.username).status_code for _ in range(10)]
    checks["a full inbox refuses new messages (429)"] = codes[:5].count(201) == 5 and set(codes[5:]) == {429}
    checks["other inboxes are not affected"] = _post(carol.auth_headers(), mallory.username).status_code == 201

    # 3. One fetch returns at most 500, so Bob's app doesn't download thousands of messages every 1.5 seconds.
    got = requests.get(f"{S}/api/messages/{bob.username}", headers=bob.auth_headers()).json()["messages"]
    checks["one inbox fetch returns at most 500"] = len(got) == 500

    with sqlite3.connect(DB_PATH) as db:        # clean up the junk so later tests start from a normal database
        db.execute("DELETE FROM messages WHERE recipient = ?", (bob.username,))

    failed = [k for k, ok in checks.items() if not ok]
    if failed:
        print("  [inbox flood] checks that failed:", ", ".join(failed))
    return "flood limited" if not failed else "flood accepted"


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Flood a 1:1 inbox",
        "v1_expected": "flood accepted",
        "v1_actual": v1,
        "v2_expected": "flood limited",
        "v2_actual": v2,
        "pass": v1 == "flood accepted" and v2 == "flood limited",
    }


if __name__ == "__main__":
    print(run())
