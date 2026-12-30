"""Browser test of 🔒SM2 texts (Seal for Telegram / Open a 🔒SM2 message): open once, replay blocked, too old refused.

Run: python scripts\\browser-tests\\e2e_sm2.py <base url, e.g. http://127.0.0.1:8000/v2/>
"""
import sys, uuid
from playwright.sync_api import sync_playwright, expect

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000/v2/"
uid = uuid.uuid4().hex[:5]
A, B = f"alice{uid}", f"bob{uid}"
PW = "long-pass-12345"
errors = []


def watch(page, who):
    page.on("console", lambda m: errors.append(f"{who} console {m.type}: {m.text}") if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"{who} pageerror: {e}"))


def register(page, user):
    page.goto(BASE)
    page.click('button[data-mode="register"]')
    page.fill("#username", user)
    page.fill("#password", PW)
    page.click("#authSubmit")
    expect(page.locator("#phraseDialog")).to_be_visible(timeout=20000)
    page.click("#phraseSkip")
    expect(page.locator("#appScreen")).to_be_visible(timeout=20000)


def seal(page, text):
    page.fill("#text", text)
    page.click("#moreBtn"); page.click("#sealBtn")
    expect(page.locator("#sealDialog")).to_be_visible(timeout=10000)
    sealed = page.locator("#sealOut").inner_text().strip()
    page.click("#sealClose")
    return sealed


def try_open(page, sealed):
    page.click("#openSm2Btn")
    page.fill("#openInput", sealed)
    page.click("#openGo")


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    a = browser.new_context().new_page(); watch(a, "alice")
    b = browser.new_context().new_page(); watch(b, "bob")
    register(a, A)
    register(b, B)
    a.fill("#search", B)
    a.locator("#searchResults button", has_text=B).first.click()
    expect(a.locator("#peerName")).to_have_text(B)
    print("1 registered, alice opened a chat with bob")

    fresh = seal(a, "Meet at gate 3 at five.")
    assert fresh.startswith("🔒SM2:"), fresh[:20]
    try_open(b, fresh)
    expect(b.locator(".msg.in .bubble", has_text="Meet at gate 3")).to_be_visible(timeout=10000)
    print("2 sealed text opened once")

    try_open(b, fresh)
    expect(b.locator("#openHint", has_text="Replay blocked")).to_be_visible(timeout=10000)
    b.click("#openCancel")
    print("3 the same text pasted again: replay blocked")

    # An old genuine text: alice's clock is set back 31 days while she seals it (the time is in the signed header).
    a.evaluate("() => { window.__realNow = Date.now; Date.now = () => window.__realNow.call(Date) - 31 * 24 * 3600 * 1000; }")
    old = seal(a, "Send the money now.")
    a.evaluate("() => { Date.now = window.__realNow; }")
    try_open(b, old)
    expect(b.locator("#openHint", has_text="older than 30 days")).to_be_visible(timeout=10000)
    assert b.locator(".msg.in .bubble", has_text="Send the money now").count() == 0
    b.click("#openCancel")
    print("4 a text older than 30 days is refused")

    browser.close()

print("CONSOLE ERRORS:", errors or "none")
