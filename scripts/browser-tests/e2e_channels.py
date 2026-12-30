"""
Browser test: several channels in one workspace. Usage (server with a throwaway DB):
    python scripts\\browser-tests\\e2e_channels.py [http://127.0.0.1:8001/v2/] [screenshot folder]
Checks: the admin sees "New channel" in the list and can add three; a member sees only the channels they are in and has
no such button; messages stay in their own channel; "Open a Telegram message" is visible above the list.
"""
import sys
import uuid
from playwright.sync_api import sync_playwright, expect

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8001/v2/"
SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
uid = uuid.uuid4().hex[:5]
ADM, BOB = f"adm{uid}", f"bob{uid}"
errors = []


def register(page, user):
    page.set_default_timeout(15000)
    page.on("console", lambda m: errors.append(f"{user}: {m.text}") if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"{user}: {e}"))
    page.goto(BASE)
    page.click('button[data-mode="register"]')
    page.fill("#username", user)
    page.fill("#password", "long-pass-12345")
    page.click("#authSubmit")
    page.click("#phraseSkip")
    expect(page.locator("#appScreen")).to_be_visible()
    page.click('[data-filter="workspaces"]')


def answer(page, text):
    page.fill("#textInput", text)
    page.click("#textOk")


def panel(page, text):
    page.locator("#panelDialog button", has_text=text).first.click()


def new_channel(page, name, *members):
    page.click(".new-ch")
    answer(page, name)
    for who in members:
        page.locator(".panel-check", has_text=who).locator("input").check()
    panel(page, "Save")
    expect(page.locator("#peerName")).to_have_text("#" + name)


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    a, b = (browser.new_context(viewport={"width": 1200, "height": 780}).new_page() for _ in range(2))
    register(a, ADM)
    register(b, BOB)
    a.click("#wsNewBtn")
    answer(a, "Campus")
    panel(a, "Invite")
    code = a.locator(".invite-code").inner_text().strip()
    panel(a, "Done")
    b.click("#wsJoinBtn")
    answer(b, code)
    expect(b.locator("#panelText")).to_contain_text("Waiting for")
    panel(b, "Close")
    a.locator(".ws-name", has_text="Campus").click()
    a.locator(".panel-row", has_text=BOB).locator("button", has_text="Approve").click()
    a.click("#confirmOk")
    expect(a.locator("#panelDialog button", has_text="Verify")).to_be_visible()
    panel(a, "Close")
    print("1 workspace with one approved member", flush=True)

    new_channel(a, "Phase 1", BOB)
    new_channel(a, "Notices", BOB)
    new_channel(a, "Admin only")
    expect(a.locator(".ch-item")).to_have_count(3)
    print("2 the admin added three channels from the list", flush=True)

    b.locator(".ws-name", has_text="Campus").click()
    expect(b.locator("#panelText")).to_contain_text(f"Only {ADM} can add channels")
    panel(b, "Close")
    expect(b.locator(".ch-item")).to_have_count(2)
    assert b.locator(".ch-item", has_text="Admin only").count() == 0
    assert b.locator(".new-ch").count() == 0, "a member must not get the button"
    print("3 the member sees only their two channels and no New channel button", flush=True)

    a.locator(".ch-item", has_text="Notices").click()
    a.fill("#text", "Exam on Monday")
    a.click("#sendBtn")
    b.locator(".ch-item", has_text="Notices").click()
    # The invisible leak marks sit after the first letter, so the match starts at the second.
    expect(b.locator(".msg.in .bubble", has_text="xam on Monday")).to_be_visible()
    b.locator(".ch-item", has_text="Phase 1").click()
    expect(b.locator("#peerName")).to_have_text("#Phase 1")
    assert b.locator(".msg.in").count() == 0, "the message showed up in the wrong channel"
    print("4 a message stays in its own channel", flush=True)

    if SHOTS:
        a.screenshot(path=f"{SHOTS}/channels-admin.png")
        b.set_viewport_size({"width": 390, "height": 780})
        b.click("#backBtn")
        b.click('[data-filter="all"]')
        b.wait_for_timeout(400)
        b.screenshot(path=f"{SHOTS}/channels-phone.png")
    a.click("#openSm2Btn")
    expect(a.locator("#openInput")).to_be_visible()
    print("5 Open a Telegram message works from the list", flush=True)
    browser.close()

assert not errors, errors
print("PASS")
