"""Browser test of the Mini App PIN rule: a new PIN needs 8+ characters (it was 6).

Starts its own throwaway server with a made-up bot token (the real token is never read) and a temporary database, and
replaces Telegram's telegram-web-app.js with a small stand-in that hands the page a correctly signed initData.

Run from the repo root: python scripts\\browser-tests\\e2e_miniapp_pin.py
"""
import json, os, secrets, socket, subprocess, sys, tempfile, time
import requests
from playwright.sync_api import sync_playwright, expect

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
from backend.app.telegram_auth import sign_init_data  # noqa: E402

TOKEN = f"{secrets.randbelow(10**9)}:{secrets.token_urlsafe(26)}"
TG_ID = 700000000 + secrets.randbelow(10**8)
errors = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stub_js():
    init = sign_init_data({"auth_date": str(int(time.time())), "query_id": "AAH" + secrets.token_hex(6),
                           "user": json.dumps({"id": TG_ID, "first_name": "Pin"}, separators=(",", ":"))}, TOKEN)
    return ("window.Telegram = { WebApp: { initData: %s, initDataUnsafe: {}, colorScheme: 'light', version: '8.0',"
            " isVersionAtLeast: () => true, setHeaderColor() {}, setBackgroundColor() {}, ready() {}, expand() {},"
            " onEvent() {}, openTelegramLink() {} } };" % json.dumps(init))


with tempfile.TemporaryDirectory() as tmp:
    port = free_port()
    env = dict(os.environ, TELEGRAM_BOT_TOKEN=TOKEN, MESSENGER_DB_PATH=os.path.join(tmp, "m.db"), PUBLIC_MODE="",
               MINIAPP_URL="", FILE_STORAGE="local")
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1",
                               "--port", str(port)], cwd=REPO, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(60):
            try:
                if requests.get(base + "/", timeout=2).ok:
                    break
            except requests.RequestException:
                time.sleep(0.5)
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="msedge")
            page = browser.new_page()
            page.on("console", lambda m: errors.append(f"console {m.type}: {m.text}") if m.type == "error" else None)
            page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            page.route("https://telegram.org/js/telegram-web-app.js",
                       lambda route: route.fulfill(status=200, content_type="application/javascript", body=stub_js()))
            page.goto(base + "/tg/")
            expect(page.locator("#pinForm")).to_be_visible(timeout=20000)
            expect(page.locator("#tgTitle")).to_have_text("Choose a PIN")
            expect(page.locator("#pinHint")).to_have_text("At least 8 characters")
            print("1 signed in through (stand-in) Telegram, asked for a new PIN")

            page.fill("#pin", "123456")
            page.fill("#pin2", "123456")
            page.click("#pinSubmit")
            expect(page.locator("#pinHint")).to_have_text("Use at least 8 characters")
            assert not page.locator("#appScreen").is_visible()
            print("2 a 6-character PIN is refused for new keys")

            page.fill("#pin", "73914206")
            page.fill("#pin2", "73914206")
            page.click("#pinSubmit")
            expect(page.locator("#appScreen")).to_be_visible(timeout=30000)
            print("3 an 8-character PIN creates the keys")
            browser.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()

print("CONSOLE ERRORS:", errors or "none")
