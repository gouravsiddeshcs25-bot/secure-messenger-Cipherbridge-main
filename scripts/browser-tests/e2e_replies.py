"""Browser test of replies and reactions (step 12.5): 1:1 and channel, laptop and phone width."""
import json, os, sys, uuid
import requests
from playwright.sync_api import sync_playwright, expect

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8013/v2/"
SHOTS = sys.argv[2] if len(sys.argv) > 2 else "."
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "attacks"))
from client_sim import ClientV2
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


def act(page, bubble, label):
    msg = page.locator(".msg", has_text=bubble).first
    msg.hover()
    msg.locator(f'.acts button[aria-label="{label}"]').click()


def react(page, bubble, emoji):
    act(page, bubble, "React")
    page.locator(".picker .six button", has_text=emoji).click()


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    a, b = (browser.new_context(viewport={"width": 1280, "height": 720}).new_page() for _ in range(2))
    for page in (a, b):
        page.set_default_timeout(15000)
    register(a, A)
    register(b, B)
    chat(a, B)
    say(a, SECRET)
    say(a, "or at seven?")
    b.locator(".chat-item", has_text=A).click(timeout=15000)
    expect(b.locator(".msg.in .bubble")).to_have_count(2, timeout=10000)

    # 1. Bob answers the FIRST message; both sides see the quote, taken from their own history.
    act(b, SECRET, "Reply")
    expect(b.locator("#replyBar")).to_be_visible()
    expect(b.locator("#replyText")).to_have_text(SECRET)
    b.screenshot(path=SHOTS + "/reply-1-bar.png")
    say(b, "six is fine")
    expect(b.locator("#replyBar")).to_be_hidden()
    expect(b.locator(".msg.out .quote")).to_contain_text(SECRET)
    quote = a.locator(".msg.in", has_text="six is fine").locator(".quote")
    expect(quote).to_contain_text("You", timeout=10000)
    expect(quote).to_contain_text(SECRET)
    quote.click()
    expect(a.locator(".msg.jump")).to_contain_text(SECRET)
    print("1 reply with a quote on both sides; clicking it shows the original")

    # 2. Reactions: add, change, take back. They never add a message to the chat.
    count = a.locator(".msg").count()
    react(a, "six is fine", "👍")
    expect(b.locator(".msg.out", has_text="six is fine").locator(".likes button")).to_have_text("👍", timeout=10000)
    react(b, "or at seven?", "😂")
    expect(a.locator(".msg.out", has_text="or at seven?").locator(".likes")).to_contain_text("😂", timeout=10000)
    b.screenshot(path=SHOTS + "/reply-2-likes.png")
    react(a, "six is fine", "❤️")
    expect(b.locator(".msg.out", has_text="six is fine").locator(".likes button")).to_have_text("❤️", timeout=10000)
    a.locator(".msg.in", has_text="six is fine").locator(".likes button").click()
    expect(b.locator(".msg.out", has_text="six is fine").locator(".likes")).to_have_count(0, timeout=10000)
    assert a.locator(".msg").count() == count, "a reaction must not look like a message"
    print("2 reactions: add, change, take back")

    # 3. The server's side has no trace of them, and the curtain still lines up with the chat.
    b.click("#curtainBtn")
    b.wait_for_timeout(600)
    side = b.locator(".server-side").inner_html()
    assert "😂" not in side and SECRET not in side
    tops = b.evaluate("""() => {
        const y = (q) => [...document.querySelectorAll(q)].map((n) => Math.round(n.getBoundingClientRect().top));
        return [y("#thread .bubble"), y(".server-copy .envelope")];
    }""")
    assert len(tops[0]) == len(tops[1]) and all(abs(x - y) <= 2 for x, y in zip(*tops)), tops
    b.click("#curtainBtn")
    b.wait_for_timeout(500)
    print("3 not visible on the server's side; envelopes line up with the messages")

    # 4. Sensitive messages can't quote and can't be reacted to. Escape cancels a reply. All survives signing in again.
    act(a, "six is fine", "Reply")
    a.keyboard.press("Escape")
    expect(a.locator("#replyBar")).to_be_hidden()
    act(a, "six is fine", "Reply")
    a.click("#moreBtn")
    a.click("#sensitiveBtn")
    expect(a.locator("#replyBar")).to_be_hidden()
    say(a, HUSH)
    expect(a.locator(".msg.out").last.locator('[aria-label="React"]')).to_have_count(0)
    b.reload()
    b.fill("#password", PW)
    b.click("#authSubmit")
    b.locator(".chat-item", has_text=A).click(timeout=20000)
    expect(b.locator(".msg.out .quote")).to_contain_text(SECRET)
    expect(b.locator(".msg.in", has_text="or at seven?").locator(".likes")).to_contain_text("😂")
    print("4 not on sensitive messages; Escape cancels; kept after signing in again")

    # 5. The same in a channel.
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
    say(a, CH_TEXT)
    b.locator(".ch-item", has_text="demo day").click(timeout=25000)
    part = CH_TEXT[1:]        # received channel texts carry an invisible leak mark after the first letter
    expect(b.locator(".msg.in .bubble").first).to_contain_text(part, timeout=10000)
    react(b, part, "🙏")
    expect(a.locator(".msg.out .likes button")).to_have_text("🙏", timeout=10000)
    react(a, part, "🙏")
    expect(b.locator(".msg.in .likes button")).to_contain_text("2", timeout=10000)
    act(b, part, "Reply")
    expect(b.locator("#replyText")).to_have_text(CH_TEXT)      # the mark is not in the quote
    say(b, "thank you")
    expect(a.locator(".msg.in .quote")).to_contain_text(CH_TEXT, timeout=10000)
    a.screenshot(path=SHOTS + "/reply-5-channel.png")
    print("5 channel: reactions add up, reply with quote")

    # 6. A stranger sends a message with an impossible number. It used to block everything behind it in the inbox.
    server = BASE.rsplit("/v2/", 1)[0]
    m = ClientV2(f"mal{uid}", base_url=server)
    m.register()
    bad = {"header": {"version": 2, "sender": m.username, "recipient": B, "counter": 2**31, "timestamp": 1, "pad": 256, "fmt": 1}, "nonce": "AA", "ciphertext": "AA", "signature": "AA"}
    requests.post(server + "/api/messages", headers=m.auth_headers(), json={"recipient": B, "payload": json.dumps(bad)}).raise_for_status()
    b.click('[data-filter="all"]')
    a.click('[data-filter="all"]')
    a.locator(".chat-item", has_text=B).click()
    expect(a.locator("#trustChip")).to_contain_text("Not verified")
    say(a, "still getting through?")
    b.locator(".chat-item", has_text=A).click()
    expect(b.locator("#thread")).to_contain_text("still getting through?", timeout=10000)
    print("6 an impossible message number doesn't block the inbox")

    # 7. A reaction sent right after a text can't overtake it, even when the text's request is slow.
    slow = {"left": 1}

    def hold(route):
        if route.request.method == "POST" and slow["left"]:
            slow["left"] = 0
            a.wait_for_timeout(1500)
        route.continue_()

    a.route("**/api/messages", hold)
    a.fill("#text", "slow one")
    a.evaluate("""() => {
        document.querySelector("#sendBtn").click();
        [...document.querySelectorAll(".msg.in")].find((n) => n.textContent.includes("six is fine")).querySelector('[aria-label="React"]').click();
        document.querySelector(".picker .six button").click();
    }""")
    expect(b.locator(".msg.out", has_text="six is fine").locator(".likes button")).to_have_text("👍", timeout=15000)
    expect(b.locator(".msg.in", has_text="slow one")).to_have_count(1)
    assert "replayed" not in b.locator("#thread").inner_text()
    a.unroute("**/api/messages")
    print("7 a quick reaction doesn't overtake the text before it")

    # 8. Opening another chat while a message is being sealed: it goes to the right person and is never drawn elsewhere.
    def slow_keys(route):
        a.wait_for_timeout(1200)
        route.continue_()

    a.route(f"**/api/keys/{B}", slow_keys)
    a.fill("#text", "only for bob")
    a.evaluate("document.querySelector('#sendBtn').click()")
    a.fill("#search", m.username)
    a.locator("#searchResults button", has_text=m.username).first.click()
    a.fill("#text", "a draft for someone else")
    expect(b.locator(".msg.in", has_text="only for bob")).to_have_count(1, timeout=15000)
    a.wait_for_timeout(500)
    assert "only for bob" not in a.locator("#thread").inner_text()
    expect(a.locator("#text")).to_have_value("a draft for someone else")
    a.unroute(f"**/api/keys/{B}")
    a.locator(".chat-item", has_text=B).click()
    expect(a.locator(".msg.out", has_text="only for bob")).to_have_count(1)
    expect(a.locator("#text")).to_have_value("")
    print("8 switching chats while sending: right person, right chat, drafts kept")

    # 9. Phone width: a tap on the message opens the same choices.
    b.set_viewport_size({"width": 390, "height": 800})
    b.wait_for_timeout(400)
    b.locator(".msg.in .bubble").first.click(position={"x": 30, "y": 14})
    expect(b.locator(".picker")).to_be_visible()
    b.screenshot(path=SHOTS + "/reply-6-phone.png")
    b.locator(".picker .more button", has_text="Reply").click()
    expect(b.locator("#replyBar")).to_be_visible()
    b.screenshot(path=SHOTS + "/reply-7-phone-bar.png")
    assert b.evaluate("document.documentElement.scrollWidth") <= 390
    print("9 phone: tap a message to react or reply")

    print("CONSOLE ERRORS:", errors or "none")
    browser.close()
    sys.exit(1 if errors else 0)
