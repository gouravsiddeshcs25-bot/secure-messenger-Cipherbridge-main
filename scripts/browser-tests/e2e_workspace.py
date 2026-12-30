"""Browser test of workspaces (step 11.2): 3 users, approve, channel, fan-out, removal, and a 1:1 regression."""
import sys, uuid, re
from playwright.sync_api import sync_playwright, expect

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8013/v2/"
SHOTS = sys.argv[2] if len(sys.argv) > 2 else "."
uid = uuid.uuid4().hex[:5]
ADM, BOB, CAT = f"adm{uid}", f"bob{uid}", f"cat{uid}"
PW = "long-pass-123"
IMG = SHOTS + "/ws-bob.png"
errors = []

def tiny_pdf(text):
    """A minimal one-page PDF with the text on it (valid cross-reference table)."""
    content = f"BT /F1 18 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for o in offs:
        out += f"{o:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)

def pdf_text(data):
    """All content streams of a PDF (unpacked when compressed), as lower-case text, to look for hex-encoded strings."""
    import zlib
    parts = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        raw = m.group(1)
        try:
            raw = zlib.decompress(raw)
        except zlib.error:
            pass
        parts.append(raw.decode("latin-1"))
    return "".join(parts).lower().replace("\n", "")

def allow_new(since, who, status):
    """Drops console errors logged since index `since` by `who` for an HTTP status the test caused on purpose."""
    errors[since:] = [e for e in errors[since:] if not (e.startswith(who) and f"status of {status}" in e)]

def watch(page, who):
    page.on("console", lambda m: errors.append(f"{who} console {m.type}: {m.text}") if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"{who} pageerror: {e}"))

def register(page, user):
    page.goto(BASE)
    page.click('button[data-mode="register"]')
    page.fill("#username", user)
    page.fill("#password", PW)
    page.click("#authSubmit")
    expect(page.locator("#phraseDialog")).to_be_visible(timeout=20000)   # step 10b: offered at sign-up
    page.click("#phraseSkip")
    expect(page.locator("#appScreen")).to_be_visible(timeout=20000)

def answer(page, text):
    expect(page.locator("#textDialog")).to_be_visible()
    page.fill("#textInput", text)
    page.click("#textOk")

def open_ws(page, name):
    page.click('[data-filter="workspaces"]')
    page.locator(".ws-name", has_text=name).click()
    expect(page.locator("#panelDialog")).to_be_visible(timeout=10000)

def panel_button(page, text):
    page.locator("#panelDialog button", has_text=text).first.click()

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    ctx = {n: browser.new_context(viewport={"width": 1200, "height": 780}) for n in (ADM, BOB, CAT)}
    pg = {n: c.new_page() for n, c in ctx.items()}
    for n, page in pg.items():
        watch(page, n)
        register(page, n)
    a, b, c = pg[ADM], pg[BOB], pg[CAT]
    print("1 registered 3 users")

    a.click('[data-filter="workspaces"]'); a.click("#wsNewBtn"); answer(a, "Exam cell")
    expect(a.locator("#panelTitle")).to_have_text("Exam cell", timeout=10000)
    panel_button(a, "Invite")
    code = a.locator(".invite-code").inner_text().strip()
    panel_button(a, "Done")
    print("2 workspace created, invite code", len(code), "chars")

    assert "." in code
    for page in (b, c):
        page.click('[data-filter="workspaces"]')
    b.click("#wsJoinBtn"); answer(b, code.rsplit(".", 1)[0])          # without the admin-key tag
    expect(b.locator(".toast", has_text="incomplete")).to_be_visible(timeout=5000)
    print("2b invite code without the admin-key tag refused")
    for page in (b, c):
        page.click("#wsJoinBtn"); answer(page, code)
        expect(page.locator("#panelText")).to_contain_text("Waiting for", timeout=10000)
        panel_button(page, "Close")
    print("3 bob and cat joined, waiting")

    open_ws(a, "Exam cell")
    expect(a.locator("#panelBody")).to_contain_text("Waiting for your approval")
    for who in (BOB, CAT):
        a.locator(".panel-row", has_text=who).locator("button", has_text="Approve").click()
        expect(a.locator("#confirmDialog")).to_be_visible(); a.click("#confirmOk")
        expect(a.locator("#panelDialog .panel-row", has_text=who).locator("button", has_text="Verify")).to_be_visible(timeout=10000)
        expect(a.locator("#panelDialog .panel-row", has_text=who).locator("button", has_text="Approve")).to_have_count(0)
    print("4 admin approved both")
    a.screenshot(path=f"{SHOTS}/ws-panel.png")

    panel_button(a, "New channel")
    answer(a, "Exam papers")
    a.wait_for_timeout(1500)
    print("PANEL:", a.locator("#panelTitle").inner_text(), "|", " / ".join(a.locator("#panelBody").inner_text()[:300].splitlines()), "| text dlg open:", a.locator("#textDialog").is_visible())
    for who in (BOB, CAT):
        a.locator(".panel-check", has_text=who).locator("input").check()
    panel_button(a, "Save")
    expect(a.locator("#peerName")).to_have_text("#Exam papers", timeout=10000)
    expect(a.locator("#trustChip")).to_have_text("Signed member list")
    a.fill("#text", "Paper B is in drawer 3")
    a.click("#sendBtn")
    expect(a.locator(".msg.out .meta", has_text="Encrypted for 2 members")).to_be_visible(timeout=10000)
    print("5 channel created, message fanned out to 2")

    for page in (b, c):
        page.locator(".ws-name", has_text="Exam cell").click()          # refresh + panel
        panel_button(page, "Close")
        page.locator(".ch-item", has_text="Exam papers").click(timeout=10000)
        expect(page.locator(".msg.in .bubble", has_text="aper B is in drawer 3")).to_be_visible(timeout=10000)
        expect(page.locator(".msg.in .from").first).to_have_text(ADM)
    print("6 bob and cat decrypted it")

    b.fill("#text", "Got it, thanks"); b.click("#sendBtn")
    expect(a.locator(".msg.in .bubble", has_text="ot it, thanks")).to_be_visible(timeout=10000)
    expect(c.locator(".msg.in .bubble", has_text="ot it, thanks")).to_be_visible(timeout=10000)
    print("7 bob's reply reached admin and cat")

    # Encrypted files: an image (shown with the viewer's name stamped on it) and a text file (downloaded)
    a.set_input_files("#fileInput", IMG)
    expect(a.locator(".msg.out .file-bubble", has_text="ws-bob.png")).to_be_visible(timeout=15000)
    b.locator(".msg.in .file-bubble", has_text="ws-bob.png").locator("button", has_text="Open").click(timeout=15000)
    expect(b.locator("#panelDialog canvas.wm-canvas")).to_be_visible(timeout=10000)
    b.screenshot(path=f"{SHOTS}/ws-image.png")
    b.locator("#panelDialog button", has_text="Close").click()
    # Only images and PDFs: a text file is refused before anything is uploaded.
    a.set_input_files("#fileInput", {"name": "answers.txt", "mimeType": "text/plain", "buffer": b"ANSWER KEY SET B"})
    expect(a.locator(".toast", has_text="images (PNG, JPEG, GIF, WebP) and PDFs only")).to_be_visible(timeout=5000)
    assert a.locator(".file-bubble", has_text="answers.txt").count() == 0
    # A PDF: cat's download carries "Copy for <cat>" on every page; the secret text is still inside.
    a.set_input_files("#fileInput", {"name": "answers.pdf", "mimeType": "application/pdf", "buffer": tiny_pdf("ANSWER KEY SET B")})
    expect(c.locator(".msg.in .file-bubble", has_text="answers.pdf")).to_be_visible(timeout=15000)
    with c.expect_download() as dl:
        c.locator(".msg.in .file-bubble", has_text="answers.pdf").locator("button", has_text="Open").click()
    assert dl.value.suggested_filename == f"answers ({CAT}).pdf", dl.value.suggested_filename
    text = pdf_text(open(dl.value.path(), "rb").read())
    assert ("Copy for " + CAT).encode().hex() in text, "no name stamp in the saved PDF"
    assert "answer key set b" in text, "original page lost"
    # A file that only claims to be a PDF is refused on send.
    a.set_input_files("#fileInput", {"name": "fake.pdf", "mimeType": "application/pdf", "buffer": b"MZ not a pdf at all"})
    expect(a.locator(".toast", has_text="isn't one")).to_be_visible(timeout=5000)
    # The uploader deletes the PDF from the server: cat can't open it any more. Members never see a Delete button.
    assert c.locator(".msg.in .file-bubble", has_text="answers.pdf").locator("button", has_text="Delete").count() == 0
    a.locator(".msg.out .file-bubble", has_text="answers.pdf").locator("button", has_text="Delete").click()
    expect(a.locator("#confirmDialog")).to_be_visible(); a.click("#confirmOk")
    expect(a.locator(".msg.out .file-bubble", has_text="Deleted from the server")).to_be_visible(timeout=5000)
    n = len(errors)
    c.locator(".msg.in .file-bubble", has_text="answers.pdf").locator("button", has_text="Open").click()
    expect(c.locator(".toast", has_text="This file is gone")).to_be_visible(timeout=5000)
    allow_new(n, CAT, "404")      # the browser logs the server's 404 for the deleted file: expected here
    print("7b image opened with name stamp; PDF saved with the name on every page; .txt and fake PDF refused")

    # Leak tracing: cat copies her copy of the admin's message; the admin checks it
    leaked = c.locator(".msg.in .bubble", has_text="aper B is in drawer 3").first.inner_text()
    a.click("#trustChip")
    a.locator("#panelDialog button", has_text="Check a leaked text").click()
    answer(a, leaked)
    expect(a.locator("#panelText")).to_contain_text(CAT + "'s copy of the message.", timeout=5000)
    a.locator("#panelDialog button", has_text="Close").click()
    print("7c leaked copy traced to cat")

    # DLP: card number is blocked in channels
    a.fill("#text", "card 4111 1111 1111 1111"); a.click("#sendBtn")
    expect(a.locator(".toast", has_text="Channels can't send view-once")).to_be_visible(timeout=5000)
    a.fill("#text", "")
    print("8 sensitive data blocked in channel")

    open_ws(a, "Exam cell")
    a.locator(".panel-row", has_text=CAT).locator("button", has_text="Remove").click()
    expect(a.locator("#confirmDialog")).to_be_visible(); a.click("#confirmOk")
    expect(a.locator("#panelDialog .panel-row", has_text=CAT)).to_have_count(0, timeout=10000)
    panel_button(a, "Close")
    a.locator(".ch-item", has_text="Exam papers").click()
    a.fill("#text", "Only bob should get this"); a.click("#sendBtn")
    expect(a.locator(".msg.out .meta", has_text="Encrypted for 1 member").last).to_be_visible(timeout=10000)
    expect(b.locator(".msg.in .bubble", has_text="nly bob should get this")).to_be_visible(timeout=10000)
    c.wait_for_timeout(4000)
    assert c.locator(".msg.in .bubble", has_text="nly bob should get this").count() == 0
    print("9 cat removed: new message reached bob only")
    # bob still has the old member list (with cat) cached: his send must reload it and go to admin only
    n = len(errors)
    b.fill("#text", "Reply after cat left"); b.click("#sendBtn")
    expect(a.locator(".msg.in .bubble", has_text="eply after cat left")).to_be_visible(timeout=10000)
    expect(b.locator(".msg.out .meta", has_text="Encrypted for 1 member").last).to_be_visible(timeout=10000)
    # If bob's list was still the old one, the server answers 400 "member list changed" and the app reloads it and
    # sends again. The browser logs that 400: expected here (it was the "rare 400" seen in earlier runs).
    allow_new(n, BOB, "400")
    print("9b bob's stale member list reloaded on send")

    a.screenshot(path=f"{SHOTS}/ws-admin.png")
    b.screenshot(path=f"{SHOTS}/ws-bob.png")

    # 1:1 regression: bob DMs admin
    b.fill("#search", ADM); b.locator("#searchResults button", has_text=ADM).first.click()
    expect(b.locator("#peerName")).to_have_text(ADM)
    expect(b.locator("#peerSub")).to_have_text("End-to-end encrypted")
    b.click("#moreBtn"); expect(b.locator("#sealBtn")).to_be_visible(); b.click("#moreBtn")
    b.fill("#text", "Direct hello"); b.click("#sendBtn")
    a.click('[data-filter="all"]')
    a.locator(".chat-item", has_text=BOB).click(timeout=10000)
    expect(a.locator(".msg.in .bubble", has_text="irect hello")).to_be_visible(timeout=10000)
    print("10 1:1 chat still works next to channels")

    browser.close()

bad = [e for e in errors if "favicon" not in e]
print("console errors:", bad if bad else "none")
sys.exit(1 if bad else 0)
