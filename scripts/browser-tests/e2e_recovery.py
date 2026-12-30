"""
Browser test for step 10b: the 8-word recovery phrase keeps the keys through a forgotten-password reset.

Carol signs up (with email) and saves her phrase, chats with Bob. Carol "forgets" her password, resets it through the
emailed link, signs in with the new password, and restores her keys with the phrase. Then she writes to Bob again:
  - Bob must NOT see a "security key changed" warning (the keys are the same), and
  - Bob must NOT see "blocked a replayed message" (the restored vault starts its message numbers from the time).
Also: a wrong phrase is refused, and a user without a phrase still gets the "make new keys" dialog.

Usage (laptop server WITHOUT BREVO_API_KEY, so emails land in <db folder>/outbox):
    python scripts\\browser-tests\\e2e_recovery.py <screenshot folder> <base url, e.g. http://127.0.0.1:8005/v2/> <outbox folder>
"""
import glob
import os
import re
import sys
import time
import uuid

from playwright.sync_api import expect, sync_playwright

SHOTS, BASE, OUTBOX = sys.argv[1], sys.argv[2], sys.argv[3]
uid = uuid.uuid4().hex[:5]
CAROL, BOB = f"carol{uid}", f"bob{uid}"
MAIL = f"carol{uid}@example.test"
PW_OLD, PW_NEW, PW_BOB = "carol-old-pass-1", "carol-new-pass-2", "bob-pass-12345"
errors = []


def link(kind):
    for _ in range(50):
        for path in sorted(glob.glob(os.path.join(OUTBOX, "*.txt")), reverse=True):
            text = open(path, encoding="utf-8").read()
            if text.startswith(f"To: {MAIL}\n"):
                m = re.search(r"#" + kind + r"=([A-Za-z0-9_-]+)", text)
                if m:
                    return BASE + "#" + kind + "=" + m.group(1)
        time.sleep(0.1)
    raise SystemExit(f"no {kind} email for {MAIL}")


def watch(page, who):
    page.on("console", lambda m: errors.append(f"{who}: {m.text}") if m.type == "error" and "status of 4" not in m.text else None)
    page.on("pageerror", lambda e: errors.append(f"{who} pageerror: {e}"))


def open_chat(page, peer):
    page.fill("#search", peer)
    page.locator("#searchResults button", has_text=peer).first.click()
    expect(page.locator("#peerName")).to_have_text(peer)


def send(page, text):
    page.fill("#text", text)
    page.click("#sendBtn")


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    cc = browser.new_context(viewport={"width": 1200, "height": 780})
    cb = browser.new_context(viewport={"width": 1200, "height": 780})
    c, b = cc.new_page(), cb.new_page()
    watch(c, "carol"); watch(b, "bob")

    # 1. Bob signs up (skips the phrase). Carol signs up with an email and saves her phrase (types back 2 words).
    b.goto(BASE)
    b.click('button[data-mode="register"]')
    b.fill("#username", BOB); b.fill("#password", PW_BOB); b.click("#authSubmit")
    expect(b.locator("#phraseDialog")).to_be_visible(timeout=20000)
    b.click("#phraseSkip")
    expect(b.locator("#appScreen")).to_be_visible(timeout=20000)

    c.goto(BASE)
    c.click('button[data-mode="register"]')
    c.fill("#username", CAROL); c.fill("#password", PW_OLD); c.fill("#email", MAIL); c.click("#authSubmit")
    expect(c.locator("#phraseDialog")).to_be_visible(timeout=20000)
    words = [li.inner_text().strip() for li in c.locator("#phraseWords li").all()]
    assert len(words) == 8 and all(w.isalpha() for w in words), words
    c.screenshot(path=f"{SHOTS}/recovery-1-phrase.png")
    c.click("#phraseNext")                                    # "I've saved it" -> check step
    labels = [c.locator("#phraseALabel").inner_text(), c.locator("#phraseBLabel").inner_text()]
    idx = [int(re.search(r"\d+", t).group()) - 1 for t in labels]
    c.fill("#phraseA", "wrongword"); c.fill("#phraseB", words[idx[1]]); c.click("#phraseNext")
    expect(c.locator("#phraseCheckField")).to_contain_text("don't match")      # a wrong word is refused
    c.fill("#phraseA", words[idx[0]]); c.click("#phraseNext")
    expect(c.locator("#appScreen")).to_be_visible(timeout=20000)
    assert not c.locator("#phraseWords li").count(), "the words must leave the page"
    print("1 phrase shown, 2 words checked (a wrong one refused), stored; the words left the page")

    # 2. Carol and Bob chat.
    open_chat(c, BOB)
    send(c, "Hello Bob before the reset")
    b.locator(".chat-item", has_text=CAROL).click(timeout=10000)
    expect(b.locator(".msg.in .bubble", has_text="before the reset")).to_be_visible(timeout=10000)
    print("2 chat works")

    # 3. Carol confirms her email, then "forgets" her password: reset through the link.
    c.goto(link("verify"))
    expect(c.locator(".toast", has_text="Email confirmed")).to_be_visible(timeout=10000)
    c.goto(BASE)
    c.click("#forgotBtn"); c.fill("#forgotEmail", MAIL); c.click("#forgotSubmit")
    expect(c.locator("#forgotNote")).to_contain_text("If this email belongs to an account")
    c.goto(link("reset"))
    c.fill("#resetPassword", PW_NEW); c.click("#resetSubmit")
    expect(c.locator("#authForm")).to_be_visible(timeout=10000)
    print("3 password reset through the email link")

    # 4. Sign in with the new password: the old vault can't be opened, so the app offers the phrase. A wrong phrase fails.
    c.fill("#username", CAROL); c.fill("#password", PW_NEW); c.click("#authSubmit")
    expect(c.locator("#restoreDialog")).to_be_visible(timeout=20000)
    c.screenshot(path=f"{SHOTS}/recovery-2-restore.png")
    c.fill("#restorePhrase", " ".join(["abandon"] * 8)); c.click("#restoreOk")
    expect(c.locator("#restoreField")).to_contain_text("doesn't open your keys")
    c.fill("#restorePhrase", " ".join(words).upper()); c.click("#restoreOk")      # case and spacing don't matter
    expect(c.locator("#appScreen")).to_be_visible(timeout=20000)
    print("4 wrong phrase refused; right phrase restored the keys")

    # 5. Carol writes to Bob again. Bob sees it, with no key-change warning and no replay block.
    open_chat(c, BOB)
    send(c, "Hello Bob after the reset")
    b.locator(".chat-item", has_text=CAROL).click(timeout=10000)
    expect(b.locator(".msg.in .bubble", has_text="after the reset")).to_be_visible(timeout=15000)
    body = b.locator("#messages").inner_text() if b.locator("#messages").count() else b.inner_text("body")
    assert "replayed" not in body.lower(), "Bob blocked Carol's new message as a replay"
    assert "security key changed" not in body.lower(), "Bob saw a key-change warning"
    b.screenshot(path=f"{SHOTS}/recovery-3-bob.png")
    print("5 Bob received the new message: no key change, no replay block")

    # 6. Another user with no phrase still gets the old "make new keys" dialog after a reset (covered by e2e_reset).
    browser.close()

print("CONSOLE ERRORS:", errors or "none")
sys.exit(1 if errors else 0)
