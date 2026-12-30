import sys, uuid
from playwright.sync_api import sync_playwright, expect

SHOTS = sys.argv[1]
BASE = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8001/v2/"   # optional: another server address
uid = uuid.uuid4().hex[:5]
A, B = f"alice{uid}", f"bob{uid}"
PW_A, PW_B = "alice-pass-123", "bob-pass-12345"
errors = []

def watch(page, who):
    page.on("console", lambda m: errors.append(f"{who} console {m.type}: {m.text}") if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"{who} pageerror: {e}"))

def register(page, user, pw):
    page.goto(BASE)
    page.click('button[data-mode="register"]')
    page.fill("#username", user)
    page.fill("#password", pw)
    page.click("#authSubmit")
    expect(page.locator("#phraseDialog")).to_be_visible(timeout=20000)   # step 10b: offered at sign-up
    page.click("#phraseSkip")
    expect(page.locator("#appScreen")).to_be_visible(timeout=20000)

def login(page, user, pw, new_keys=False):
    page.goto(BASE)
    if page.locator("#knownUser").is_visible():          # this browser remembers the account: only the password is asked
        expect(page.locator("#knownName")).to_have_text(user)
    else:
        page.fill("#username", user)
    page.fill("#password", pw)
    page.click("#authSubmit")
    if new_keys:
        expect(page.locator("#confirmDialog")).to_be_visible(timeout=20000)
        page.click("#confirmOk")
    expect(page.locator("#appScreen")).to_be_visible(timeout=20000)

def open_chat(page, peer):
    page.fill("#search", peer)
    page.locator("#searchResults button", has_text=peer).first.click()
    expect(page.locator("#peerName")).to_have_text(peer)

def send(page, text):
    page.fill("#text", text)
    page.click("#sendBtn")

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    ca = browser.new_context(viewport={"width": 1200, "height": 780})
    cb = browser.new_context(viewport={"width": 1200, "height": 780}, color_scheme="dark")
    a, b = ca.new_page(), cb.new_page()
    watch(a, "alice"); watch(b, "bob")

    a.goto(BASE); a.screenshot(path=f"{SHOTS}/r1-auth.png")
    register(a, A, PW_A)
    register(b, B, PW_B)
    print("1 registered both")

    open_chat(a, B)
    send(a, "Hello Bob, this is end-to-end encrypted.")
    expect(a.locator(".msg.out .meta", has_text="Sent encrypted")).to_be_visible(timeout=10000)
    b.locator(".chat-item", has_text=A).click(timeout=10000)
    expect(b.locator(".msg.in .bubble", has_text="Hello Bob")).to_be_visible(timeout=10000)
    print("2 alice -> bob delivered")

    send(b, "Hi Alice! Got it.")
    expect(a.locator(".msg.in .bubble", has_text="Hi Alice")).to_be_visible(timeout=10000)
    print("3 bob -> alice delivered")

    # protection dialog
    a.locator(".msg.in .meta button").first.click()
    expect(a.locator("#protectDialog")).to_be_visible()
    a.screenshot(path=f"{SHOTS}/r2-protect.png")
    a.click("#protectClose")

    # verify
    b.click("#trustChip"); b.click("#safetyConfirm")
    expect(b.locator("#trustChip")).to_have_text("Verified")
    print("4 bob verified alice")

    # reload alice: history + keys survive, no false replay notices
    login(a, A, PW_A)
    a.locator(".chat-item", has_text=B).click()
    expect(a.locator(".msg.in .bubble", has_text="Hi Alice")).to_be_visible()
    expect(a.locator(".msg.out .bubble", has_text="Hello Bob")).to_be_visible()
    assert a.locator(".notice").count() == 0, "unexpected notice after reload"
    send(a, "Still here after a reload.")
    expect(b.locator(".msg.in .bubble", has_text="Still here")).to_be_visible(timeout=10000)
    assert b.locator(".notice").count() == 0, "bob got a notice after alice reloaded"
    print("5 reload keeps keys, history and counters")

    # sensitive message
    a.click("#moreBtn"); a.click("#sensitiveBtn")
    send(a, "Locker code is 4471")
    card = b.locator(".secret")
    expect(card).to_be_visible(timeout=10000)
    b.screenshot(path=f"{SHOTS}/r3-secret.png")
    card.get_by_role("button", name="Reveal").click()
    expect(card.locator(".secret-text")).to_have_text("Locker code is 4471", timeout=5000)
    card.get_by_role("button", name="Burn now").click()
    expect(b.locator(".notice", has_text="destroyed")).to_be_visible(timeout=5000)
    print("6 sensitive message revealed and burned")

    # key change: bob signs in on a new browser -> new keys
    cb2 = browser.new_context(viewport={"width": 1200, "height": 780})
    b2 = cb2.new_page(); watch(b2, "bob-new")
    login(b2, B, PW_B, new_keys=True)
    send(a, "Are you there?")  # alice re-checks keys before sending
    expect(a.locator("#bannerSlot .banner-danger")).to_be_visible(timeout=10000)
    expect(a.locator("#trustChip")).to_have_text("Key changed")
    a.screenshot(path=f"{SHOTS}/r4-keychange.png")
    assert b2.locator(".msg.in .bubble", has_text="Are you there").count() == 0
    print("7 key change detected, send blocked")

    a.locator("#bannerSlot button", has_text="Review").click()
    a.click("#safetyConfirm")
    expect(a.locator("#trustChip")).to_have_text("Not verified")
    # Only Bob's OLD browser polls now (the new one is away for a moment). A message locked to the new keys is unreadable
    # to it: it must NOT call that tampering and delete it from the server. It signs itself out and leaves the message.
    b2.goto("about:blank")
    send(a, "Welcome back on your new browser.")
    expect(b.locator("#authScreen")).to_be_visible(timeout=15000)
    expect(b.locator(".toast", has_text="Another browser signed in")).to_be_visible(timeout=5000)
    login(b2, B, PW_B)                    # the new browser comes back (its vault unlocks) and gets the waiting message
    b2.locator(".chat-item", has_text=A).click(timeout=10000)
    expect(b2.locator(".msg.in .bubble", has_text="Welcome back")).to_be_visible(timeout=10000)
    print("8 accepted new key; the old browser signed out and left the message for the new one")

    # Bob's new browser replies. Its counters are new, but Alice already saw numbers from Bob's old keys: she must show
    # the reply, not block it as a replay.
    send(b2, "Yes, all good on the new one.")
    expect(a.locator(".msg.in .bubble", has_text="all good on the new one")).to_be_visible(timeout=15000)
    assert a.locator(".notice", has_text="replayed").count() == 0, "Alice blocked the new browser's reply as a replay"
    print("9 the new browser's reply arrives, no replay warning")

    # phone width
    a.set_viewport_size({"width": 390, "height": 780})
    a.screenshot(path=f"{SHOTS}/r5-phone.png")
    browser.close()

print("CONSOLE ERRORS:", errors or "none")
