#!/usr/bin/env python3
"""
Attack Lab 16: Attack the public internet deployment.

Story: the app is now online (PUBLIC_MODE=1 on Render). Mallory is a stranger on the internet. She:
  1. opens the insecure v1 client (/v1/) and its API (/api/v1/...) to read other people's messages,
  2. asks for the lab "database dump" (/api/dump/messages), even though a careless admin left LAB_MODE=1 on,
  3. pretends to be Telegram and posts a fake bot update to /api/tg/webhook (no secret, or a guessed one).

v1 (the lab setup on the laptop): the open v1 client and API answer, so (1) works. This is the attack target.
v2 (a throwaway server started here with PUBLIC_MODE=1): /v1/ and /api/v1/ do not exist (404), the dump is 404 even with
LAB_MODE=1, and the webhook answers 401 to a missing or wrong secret header. The real v2 sign-up still works.

The throwaway server uses a temporary database, and its Telegram token and address are blanked on purpose, so this test
can never reach the real bot.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import requests
from client_sim import SERVER_BASE

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEBHOOK_SECRET = "attack-lab-webhook-secret-not-real"
# A made-up bot token (the real one is never read). The bot itself stays off: no https address is set.
import json, secrets  # noqa: E402
sys.path.insert(0, REPO_ROOT)
from backend.app.telegram_auth import sign_init_data  # noqa: E402
TEST_TOKEN = f"{secrets.randbelow(10**9)}:{secrets.token_urlsafe(26)}"


def _init_data(tg_id):
    return sign_init_data({"auth_date": str(int(time.time())), "query_id": "AAH" + secrets.token_hex(6),
                           "user": json.dumps({"id": tg_id, "first_name": "T"}, separators=(",", ":"))}, TEST_TOKEN)


def test_v1():
    """The lab server (no PUBLIC_MODE) still serves the open v1 client and API."""
    page = requests.get(f"{SERVER_BASE}/v1/", timeout=10)
    api = requests.get(f"{SERVER_BASE}/api/v1/messages/nobody_here", timeout=10)
    return "v1 client and API open" if page.status_code == 200 and api.status_code == 200 else "v1 closed"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_public_server(port, tmpdir):
    env = dict(os.environ)
    env.update({
        "PUBLIC_MODE": "1",
        "LAB_MODE": "1",                          # a careless admin: the public switch must still win
        "TELEGRAM_WEBHOOK_SECRET": WEBHOOK_SECRET,
        "TELEGRAM_BOT_TOKEN": TEST_TOKEN,         # made up: checks signatures only; the bot stays off (no https address)
        "MINIAPP_URL": "",
        "FILE_STORAGE": "local",
        "MESSENGER_DB_PATH": os.path.join(tmpdir, "public_test.db"),
    })
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=REPO_ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if requests.get(base + "/", timeout=2).status_code == 200:
                return proc, base
        except requests.RequestException:
            pass
        time.sleep(0.5)
    proc.terminate()
    raise RuntimeError("the public-mode test server did not start")


def test_v2():
    with tempfile.TemporaryDirectory() as tmpdir:
        port = _free_port()
        proc, base = _start_public_server(port, tmpdir)
        try:
            checks = {}
            checks["/v1/ is gone"] = requests.get(base + "/v1/", timeout=10).status_code == 404
            checks["/api/v1 is gone"] = requests.get(base + "/api/v1/messages/anyone", timeout=10).status_code == 404
            checks["v1 can't be registered"] = requests.post(base + "/api/v1/register", json={"username": "mallory_v1"},
                                                             timeout=10).status_code in (404, 405)
            checks["lab dump is off even with LAB_MODE=1"] = requests.get(base + "/api/dump/messages", timeout=10).status_code == 404
            checks["API map (/docs, /openapi.json) hidden"] = all(
                requests.get(base + p, timeout=10).status_code == 404 for p in ("/docs", "/redoc", "/openapi.json"))
            checks["landing page has no v1 link"] = 'href="/v1/"' not in requests.get(base + "/", timeout=10).text
            fake_update = {"update_id": 1, "message": {"message_id": 1, "text": "hi"}}
            checks["webhook: no secret -> 401"] = requests.post(base + "/api/tg/webhook", json=fake_update, timeout=10).status_code == 401
            checks["webhook: wrong secret -> 401"] = requests.post(
                base + "/api/tg/webhook", json=fake_update, timeout=10,
                headers={"X-Telegram-Bot-Api-Secret-Token": "guess-" + WEBHOOK_SECRET}).status_code == 401
            checks["v2 pages still served"] = requests.get(base + "/v2/", timeout=10).status_code == 200
            reg = requests.post(base + "/api/register", json={"username": "pubtest_user", "password": "a long test password 123"}, timeout=30)
            checks["v2 sign-up still works"] = reg.status_code in (200, 201)
            # Password guessing with a fake X-Forwarded-For each time (found live on Render in step 9: 8 wrong logins in a
            # row were never limited). The per-username limit must stop it whatever the header says.
            codes = [requests.post(base + "/api/login", json={"username": "pubtest_user", "password": f"wrong guess {i}!!"},
                                   headers={"X-Forwarded-For": f"10.9.8.{i}"}, timeout=30).status_code for i in range(14)]
            checks["password guessing with fake addresses is limited"] = 429 in codes
            # On the host every visitor arrives through the same proxy address. Junk from that address must not lock
            # real people out (found by the audit: 30 junk Telegram logins a minute blocked every Mini App user).
            junk = [requests.post(base + "/api/tg/auth", json={"init_data": "user=%7B%22id%22%3A1%7D&hash=00"},
                                  timeout=10).status_code for _ in range(35)]
            checks["junk Telegram logins are refused"] = set(junk) <= {401, 429} and 429 in junk
            checks["a real Telegram user still gets in after the junk"] = requests.post(
                base + "/api/tg/auth", json={"init_data": _init_data(777000111)}, timeout=30).status_code == 200
            one = [requests.post(base + "/api/tg/auth", json={"init_data": _init_data(777000222)}, timeout=30).status_code
                   for _ in range(12)]
            checks["one Telegram account can't log in endlessly (429)"] = 429 in one
            for i in range(35):                     # failed sign-ups (name taken) from the same address
                requests.post(base + "/api/register", json={"username": "pubtest_user", "password": "x" * 12}, timeout=30)
            checks["failed sign-ups don't block a real visitor's sign-up"] = requests.post(
                base + "/api/register", json={"username": "pubtest_new", "password": "a long test password 456"},
                timeout=30).status_code in (200, 201)
            failed = [k for k, ok in checks.items() if not ok]
            if failed:
                print("  [public mode] checks that failed:", ", ".join(failed))
            return "v1, lab dump and fake webhook refused" if not failed else "public site exposed"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def run():
    v1 = test_v1()
    v2 = test_v2()
    return {
        "attack": "Attack the public site",
        "v1_expected": "v1 client and API open",
        "v1_actual": v1,
        "v2_expected": "v1, lab dump and fake webhook refused",
        "v2_actual": v2,
        "pass": v1 == "v1 client and API open" and v2 == "v1, lab dump and fake webhook refused",
    }


if __name__ == "__main__":
    print(run())
