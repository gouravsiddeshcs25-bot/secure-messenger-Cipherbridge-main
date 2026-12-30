"""
Browser test for the light / dark button. Usage (server with a throwaway DB):
    python scripts\\browser-tests\\e2e_theme.py [http://127.0.0.1:8001] [screenshot folder]
Checks: the button is visible on the home page, the sign-in page and above the chat list (also at phone width), it
switches the colours, the choice is kept after a reload and on the other pages, and the Mini App has no such button.
"""
import sys
import uuid
from playwright.sync_api import sync_playwright, expect

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8001").rstrip("/")
SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
errors = []


def shot(page, name):
    if SHOTS:
        page.wait_for_timeout(400)
        page.screenshot(path=f"{SHOTS}/theme-{name}.png")


def background(page):
    return page.evaluate("getComputedStyle(document.documentElement).colorScheme")


def check_switch(page, button, name):
    expect(button).to_be_visible()
    before = background(page)
    assert button.inner_text().strip() == ("Light mode" if before == "dark" else "Dark mode"), button.inner_text()
    shot(page, f"{name}-{before}")
    button.click()
    after = background(page)
    assert {before, after} == {"light", "dark"}, (name, before, after)
    shot(page, f"{name}-{after}")
    page.reload()
    assert background(page) == after, f"{name}: the choice was lost after a reload"


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    for size, label in (({"width": 1280, "height": 800}, "wide"), ({"width": 390, "height": 800}, "phone")):
        for system in ("light", "dark"):
            page = browser.new_context(viewport=size, color_scheme=system).new_page()
            page.set_default_timeout(8000)
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(BASE + "/")
            assert background(page) == system, "without a choice the page must follow the system"
            check_switch(page, page.locator("[data-theme-btn]"), f"home-{label}")
            chosen = background(page)
            page.goto(BASE + "/v2/")
            assert background(page) == chosen, "the home page's choice must carry over to the app"
            check_switch(page, page.locator(".theme-pill"), f"signin-{label}")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "page is wider than the screen"
        print(label, "home and sign-in: button visible, switches, remembered", flush=True)

        page.click('button[data-mode="register"]')
        page.fill("#username", "theme" + uuid.uuid4().hex[:6])
        page.fill("#password", "theme-pass-123")
        page.click("#authSubmit")
        page.click("#phraseSkip", timeout=20000)
        top = page.locator("#themeTop")
        expect(top).to_be_visible(timeout=20000)
        was = background(page)
        shot(page, f"chats-{label}-{was}")
        top.click()
        assert background(page) != was
        shot(page, f"chats-{label}-{background(page)}")
        page.click("#youBtn")
        page.click("#themeBtn")
        assert background(page) == was
        print(label, "chat list and settings: both buttons switch", flush=True)

    tg = browser.new_page()
    tg.goto(BASE + "/tg/")
    assert tg.locator("[data-theme-btn]").count() == 0
    print("Mini App: no button (Telegram picks light or dark)")
    browser.close()

assert not errors, errors
print("PASS")
