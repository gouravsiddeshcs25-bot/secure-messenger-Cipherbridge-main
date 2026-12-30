"""Browser test of the curtain (step 12.3): the server's side of a chat, 1:1 and channel, laptop and phone width."""
import sys, uuid
from playwright.sync_api import sync_playwright, expect

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8013/v2/"
SHOTS = sys.argv[2] if len(sys.argv) > 2 else "."
uid = uuid.uuid4().hex[:5]
A, B = f"ann{uid}", f"bob{uid}"
PW = "long-pass-123"
SECRET, HUSH, CH_TEXT = "meet at the library at six", "locker code is blue-42", "slides are shared"
errors = []


def register(page, user):
    page.on("console", lambda m: errors.append(f"{user}: {m.text}") if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"{user}: {e}"))
    page.goto(BASE)
    page.click('button[data-mode="register"]')
    page.fill("#username", user)
    page.fill("#password", PW)
    page.click("#authSubmit")
    expect(page.locator("#phraseDialog")).to_be_visible(timeout=20000)
    page.click("#phraseSkip")
    expect(page.locator("#appScreen")).to_be_visible(timeout=20000)


def chat(page, user):
    page.fill("#search", user)
    page.locator("#searchResults button", has_text=user).first.click()
    expect(page.locator("#peerName")).to_have_text(user)
    expect(page.locator("#trustChip")).to_contain_text("Not verified", timeout=10000)


def say(page, text):
    n = page.locator(".msg.out .bubble").count()
    page.fill("#text", text)
    page.click("#sendBtn")
    expect(page.locator(".msg.out .bubble")).to_have_count(n + 1)
    expect(page.locator(".spinner.mini")).to_have_count(0, timeout=10000)


def server_side(page):
    return page.locator(".server-side").inner_text() + page.locator(".server-side").inner_html()


def is_open(page, yes):
    expect(page.locator("#curtainBtn")).to_have_attribute("aria-pressed", "true" if yes else "false")


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    a, b = (browser.new_context(viewport={"width": 1280, "height": 720}).new_page() for _ in range(2))
    for page in (a, b):
        page.set_default_timeout(20000)
    register(a, A)
    register(b, B)
    chat(a, B)
    say(a, SECRET)
    say(a, "ok")
    expect(b.locator(".chat-item", has_text=A)).to_be_visible(timeout=10000)
    b.locator(".chat-item", has_text=A).click()
    expect(b.locator(".msg.in .bubble").first).to_contain_text(SECRET)

    # 1. Closed at first; the button opens it; names are there, the words are not; the shown code is the real envelope.
    is_open(b, False)
    b.click("#curtainBtn")
    is_open(b, True)
    b.wait_for_timeout(600)
    expect(b.locator(".server-copy .envelope")).to_have_count(2)
    seen = server_side(b)
    assert SECRET not in seen and A + " to " + B in seen, "words on the server's side, or names missing"
    b.screenshot(path=SHOTS + "/curtain-1.png")
    b.locator(".msg.in .meta button").first.evaluate("n => n.click()")
    wire = b.locator("#protectWire").inner_text()
    b.click("#protectClose")
    code = b.locator(".server-copy .code").first.evaluate("n => n.textContent")
    assert len(code) > 40 and code in wire, "the curtain must show the real ciphertext"
    print("1 opens with the real envelopes, names visible, words not")

    # 2. Tapping an envelope tries a guessed key and fails.
    b.locator(".server-copy .envelope").first.click()
    expect(b.locator(".desk .verdict")).to_contain_text("Can't be opened", timeout=4000)
    b.screenshot(path=SHOTS + "/curtain-2.png")
    for kind, text in (("Who", "who writes to whom"), ("When", "sees when"), ("Size", "how big"), ("Words", "can't read the words")):
        b.locator(".sees button", has_text=kind).click()
        expect(b.locator(".desk")).to_contain_text(text)
        b.wait_for_timeout(250)
        b.screenshot(path=SHOTS + f"/curtain-3-{kind}.png")
    print("2 a guessed key fails; Who / When / Size / Words explain themselves")

    # 3. A message that arrives while it is open is added, still without its words.
    say(a, "one more for you")
    expect(b.locator(".server-copy .envelope")).to_have_count(3, timeout=10000)
    assert "one more for you" not in server_side(b)
    print("3 new messages appear on both sides")

    # 4. Dragging the line all the way right closes it; the keyboard works too.
    box, mid = b.locator(".grip").bounding_box(), b.locator("#mid").bounding_box()
    b.mouse.move(box["x"] + box["width"] / 2, mid["y"] + mid["height"] / 2)
    b.mouse.down()
    b.mouse.move(mid["x"] + mid["width"] * 0.7, mid["y"] + 200, steps=6)
    b.screenshot(path=SHOTS + "/curtain-4-drag.png")
    is_open(b, True)
    b.mouse.move(mid["x"] + mid["width"] - 4, mid["y"] + 200, steps=6)
    b.mouse.up()
    is_open(b, False)
    b.locator(".grip").focus()
    b.keyboard.press("ArrowLeft")
    b.keyboard.press("ArrowLeft")
    is_open(b, True)
    b.keyboard.press("Enter")
    is_open(b, False)
    expect(b.locator(".server-copy .envelope")).to_have_count(0)
    print("4 drag and keyboard open and close it")

    # 5. A sensitive message never shows its text there, for the sender or the receiver (also after revealing it).
    b.click("#curtainBtn")
    a.click("#moreBtn")
    a.click("#sensitiveBtn")
    say(a, HUSH)
    a.click("#curtainBtn")
    a.wait_for_timeout(600)
    expect(b.locator(".secret")).to_be_visible(timeout=10000)
    b.locator(".secret button", has_text="Reveal").evaluate("n => n.click()")
    expect(b.locator(".secret-text")).to_have_text(HUSH, timeout=5000)
    b.wait_for_timeout(300)
    b.evaluate("window.dispatchEvent(new Event('resize'))")
    b.wait_for_timeout(200)
    for page in (a, b):
        assert HUSH not in server_side(page), "sensitive text on the server's side"
    a.screenshot(path=SHOTS + "/curtain-5.png")
    print("5 sensitive text never appears there")

    # 6. Opening another chat closes it, and channels have it too.
    a.click('[data-filter="workspaces"]')
    a.click("#wsNewBtn")
    a.fill("#textInput", "Lab team")
    a.click("#textOk")
    expect(a.locator("#panelTitle")).to_have_text("Lab team", timeout=10000)
    a.locator("#panelDialog button", has_text="Invite").first.click()
    invite = a.locator(".invite-code").inner_text().strip()
    a.locator("#panelDialog button", has_text="Done").first.click()
    b.click('[data-filter="workspaces"]')
    b.click("#wsJoinBtn")
    b.fill("#textInput", invite)
    b.click("#textOk")
    expect(b.locator("#panelDialog")).to_be_visible(timeout=10000)
    b.locator("#panelDialog button", has_text="Close").first.click()
    a.locator(".ws-name", has_text="Lab team").click()
    a.locator("#panelDialog button", has_text="Approve").first.click(timeout=10000)
    a.click("#confirmOk")
    expect(a.locator("#toasts")).to_contain_text("approved", timeout=10000)
    expect(a.locator("#panelBody", has_text="Waiting for your approval")).to_have_count(0, timeout=10000)
    a.locator("#panelDialog button", has_text="New channel").first.click(timeout=10000)
    a.fill("#textInput", "demo day")
    a.click("#textOk")
    a.locator(".panel-check", has_text=B).locator("input").check()
    a.locator("#panelDialog button", has_text="Save").first.click()
    expect(a.locator("#peerName")).to_have_text("#demo day", timeout=10000)
    is_open(a, False)
    say(a, CH_TEXT)
    b.locator(".ch-item", has_text="demo day").click(timeout=25000)
    # [1:] because received channel texts carry an invisible leak mark after the first letter
    expect(b.locator(".msg.in .bubble").first).to_contain_text(CH_TEXT[1:], timeout=10000)
    for page in (a, b):
        page.click("#curtainBtn")
        page.wait_for_timeout(600)
        seen = server_side(page)
        assert CH_TEXT[1:] not in seen and A + " to " + B in seen, "channel copy wrong"
        page.locator(".server-copy .envelope").first.click()
        expect(page.locator(".desk .verdict")).to_contain_text("members' devices", timeout=4000)
    a.screenshot(path=SHOTS + "/curtain-6-channel.png")
    print("6 closed again in another chat; works in a channel, sent and received")

    # 7. Phone width: nothing sticks out.
    b.set_viewport_size({"width": 390, "height": 800})
    b.wait_for_timeout(400)
    b.click("#backBtn")
    b.click('[data-filter="all"]')
    b.locator(".chat-item", has_text=A).click()
    is_open(b, False)
    b.screenshot(path=SHOTS + "/curtain-7-phone-closed.png")
    b.click("#curtainBtn")
    b.wait_for_timeout(600)
    b.locator(".server-copy .envelope:not(.missing)").first.click()
    expect(b.locator(".desk .verdict")).to_contain_text("Can't be opened", timeout=4000)
    b.screenshot(path=SHOTS + "/curtain-8-phone.png")
    assert b.evaluate("document.documentElement.scrollWidth") <= 390
    print("7 phone width fits")

    print("CONSOLE ERRORS:", errors or "none")
    browser.close()
    sys.exit(1 if errors else 0)
