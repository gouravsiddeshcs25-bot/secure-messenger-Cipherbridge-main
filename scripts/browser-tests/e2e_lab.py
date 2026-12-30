"""Browser test of the "Try to break it" page (step 12.4). It needs no account and must send nothing while it is used."""
import sys
from playwright.sync_api import sync_playwright, expect

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8013/v2/"
SHOTS = sys.argv[2] if len(sys.argv) > 2 else "."
errors, sent = [], []

with sync_playwright() as p:
    page = p.chromium.launch(channel="msedge").new_page(viewport={"width": 1280, "height": 860})
    page.set_default_timeout(15000)
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(BASE + "lab/")
    weak, strong = page.locator(".side.weak"), page.locator(".side.strong")
    expect(strong.locator(".got")).to_have_text("Send 500 to Ravi before 6", timeout=20000)
    page.wait_for_load_state("networkidle")
    page.on("request", lambda r: sent.append(r.url))

    def shot(n):
        page.wait_for_timeout(350)
        page.screenshot(path=f"{SHOTS}/lab-{n}.png", full_page=True)

    weak.locator(".does button").click()
    expect(weak).to_contain_text("Send 900 to Ravi")
    expect(weak.locator(".verdict.bad")).to_be_visible()
    strong.locator(".chars button").nth(40).click()                       # any character, picked by hand
    expect(strong.locator(".verdict.good")).to_contain_text("Refused")
    expect(strong.locator(".got")).to_have_count(0)
    shot("1-change")
    page.fill("#say", "<img src=x onerror=alert(1)>")                     # typed text is only ever shown as text
    expect(weak.locator(".got")).to_have_text("<img src=x onerror=alert(1)>")
    assert page.locator(".stage img").count() == 0
    page.fill("#say", "Send 500 to Ravi before 6")
    print("1 change: fake text accepted on the left, refused on the right")

    page.click('[data-attack="twice"]')
    weak.locator(".does button").click()
    weak.locator(".does button").click()
    expect(weak.locator(".got")).to_have_count(3)
    strong.locator(".does button").click()
    expect(strong.locator(".verdict.good")).to_contain_text("already used")
    expect(strong.locator(".got")).to_have_count(1)
    shot("2-twice")
    print("2 send twice: three copies on the left, one on the right")

    page.click('[data-attack="swap"]')
    weak.locator(".does button").click()
    expect(weak.locator(".verdict.bad")).to_contain_text("You read it")
    strong.locator(".does button").click()
    expect(strong.locator(".verdict.good")).to_contain_text("Sending is paused")
    numbers = strong.locator(".numbers b").all_inner_texts()
    assert len(numbers) == 2 and numbers[0] != numbers[1], numbers
    shot("3-swap")
    print("3 swap the key: noticed, both safety numbers shown")

    page.click('[data-attack="guess"]')
    weak.locator(".does button").click()
    expect(weak.locator(".verdict.bad")).to_be_visible()
    strong.locator(".does button", has_text="Guess a key").click()
    strong.locator(".does button", has_text="500").click()
    expect(strong.locator(".verdict.good")).to_contain_text("501 guesses, 0 opened")
    shot("4-guess")
    expect(page.locator(".picks .done")).to_have_count(4)
    print("4 guess the key: 501 guesses, 0 opened")

    assert not sent, sent
    page.set_viewport_size({"width": 390, "height": 800})
    page.click('[data-attack="change"]')
    strong.locator(".does button").click()
    shot("5-phone")
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
    print("5 nothing was sent to the server; phone width fits")
    print("CONSOLE ERRORS:", errors or "none")
    sys.exit(1 if errors else 0)
