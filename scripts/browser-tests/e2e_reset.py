"""
Browser test for step 10a: email at sign-up, confirm link, "Forgot password?", reset link, sign in with the new password.

Usage (a server on the laptop WITHOUT BREVO_API_KEY, so emails land in <db folder>/outbox):
    python scripts\\browser-tests\\e2e_reset.py <screenshot folder> <base url, e.g. http://127.0.0.1:8005/v2/> <outbox folder>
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
USER, MAIL = f"carol{uid}", f"carol{uid}@example.test"
OLD_PW, NEW_PW = "carol-old-pass-1", "carol-new-pass-2"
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
    raise SystemExit(f"no {kind} email for {MAIL} in {OUTBOX}")


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    page = browser.new_context(viewport={"width": 1200, "height": 780}).new_page()
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))

    # 1. Sign up with an email.
    page.goto(BASE)
    page.click('button[data-mode="register"]')
    expect(page.locator("#emailField")).to_be_visible()
    expect(page.locator("#forgotBtn")).to_be_hidden()
    page.fill("#username", USER)
    page.fill("#password", OLD_PW)
    page.fill("#email", MAIL)
    page.click("#authSubmit")
    expect(page.locator("#phraseDialog")).to_be_visible(timeout=20000)    # step 10b offer: skipped here (no phrase)
    page.click("#phraseSkip")
    expect(page.locator("#appScreen")).to_be_visible(timeout=20000)
    print("1 signed up with an email")

    # 2. The envelope button shows "waiting for confirmation"; open the confirm link (token removed from the address).
    page.click("#youBtn"); page.click("#emailBtn")
    expect(page.locator("#emailState")).to_contain_text("Waiting for confirmation")
    page.click("#emailCancel")

    # 2b. Changing the email needs the password (a stolen session alone can't move the account).
    page.click("#youBtn"); page.click("#emailBtn")
    page.fill("#emailInput", f"thief{uid}@example.test")
    page.fill("#emailPassword", "not-the-password")
    page.click("#emailSave")
    expect(page.locator("#emailPassField")).to_contain_text("Wrong password")
    page.click("#emailCancel")

    # Opening the link reloads the page (the session lives only in memory, so this also signs out: by design).
    page.goto(link("verify"))
    expect(page.locator(".toast", has_text="Email confirmed")).to_be_visible(timeout=10000)
    assert "verify=" not in page.url, page.url
    print("2 wrong password can't change the email; email confirmed, token removed from the address bar")

    # 3. Forgot password -> same answer text -> reset link -> new password.
    page.goto(BASE)
    page.click("#forgotBtn")
    page.fill("#forgotEmail", MAIL)
    page.click("#forgotSubmit")
    expect(page.locator("#forgotNote")).to_contain_text("If this email belongs to an account")
    page.screenshot(path=f"{SHOTS}/reset-1-forgot.png")
    page.goto(link("reset"))
    expect(page.locator("#resetForm")).to_be_visible()
    assert "reset=" not in page.url, page.url
    page.screenshot(path=f"{SHOTS}/reset-2-new-password.png")
    page.fill("#resetPassword", NEW_PW)
    page.click("#resetSubmit")
    expect(page.locator("#authForm")).to_be_visible(timeout=10000)
    print("3 password reset through the email link")

    # 4. Sign in with the new password: the old vault was locked with the old password, so the app offers new keys.
    page.fill("#username", USER)
    page.fill("#password", NEW_PW)
    page.click("#authSubmit")
    expect(page.locator("#confirmDialog")).to_be_visible(timeout=20000)
    page.click("#confirmOk")
    expect(page.locator("#appScreen")).to_be_visible(timeout=20000)
    print("4 signed in with the new password (new keys on this browser)")

    # 5. The same reset link a second time is refused.
    page.click("#youBtn"); page.click("#logoutBtn")
    page.goto(link("reset"))
    page.fill("#resetPassword", "someone-else-pw-3")
    page.click("#resetSubmit")
    expect(page.locator("#resetError")).to_contain_text("invalid or has expired")
    print("5 used reset link refused")
    browser.close()

real = [e for e in errors if "status of 4" not in e]   # 401/404 answers are expected in this flow
print("CONSOLE ERRORS:", real or "none")
sys.exit(1 if real else 0)
