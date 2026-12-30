"""
Browser test for the installable app (step 11.6). Usage (server on port 8001 with a throwaway DB):
    python scripts\\browser-tests\\e2e_pwa.py [http://127.0.0.1:8001]
Checks: the manifest and its icons load, the service worker takes control of /v2/, the offline page shows when the
network is down, the app's code and API answers are never put in the cache, and the Mini App doesn't register it.
"""
import json
import sys
from playwright.sync_api import sync_playwright

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8001").rstrip("/")
errors = []


def step(n, text):
    print(n, text, flush=True)


with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge")
    ctx = browser.new_context()
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)

    manifest = json.loads(page.request.get(BASE + "/v2/manifest.webmanifest").text())
    assert manifest["start_url"] == "/v2/" and manifest["display"] == "standalone", manifest
    for icon in manifest["icons"]:
        r = page.request.get(BASE + icon["src"])
        assert r.ok, icon["src"]
    step(1, "manifest and all icons load")

    # After an update every browser must ask for the new files instead of mixing them with old saved ones.
    for path in ("/", "/v2/", "/v2/app.css", "/v2/js/app.js", "/v2/m/app.js", "/v2/m/chat.js", "/shared/ui.css", "/shared/crypto.js", "/tg/", "/tg/app.js"):
        r = page.request.get(BASE + path)
        assert r.ok and r.headers.get("cache-control") == "no-cache", (path, r.status, r.headers.get("cache-control"))
    again = page.request.get(BASE + "/v2/app.css", headers={"If-None-Match": page.request.get(BASE + "/v2/app.css").headers["etag"]})
    assert again.status == 304, "an unchanged file must not be sent twice"
    print("1b browsers must check every file with the server after an update")

    page.goto(BASE + "/v2/")
    page.wait_for_function("navigator.serviceWorker.controller !== null || navigator.serviceWorker.ready.then(() => true)")
    page.evaluate("navigator.serviceWorker.ready")
    page.reload()
    assert page.evaluate("navigator.serviceWorker.controller !== null"), "service worker not in control"
    step(2, "service worker controls /v2/")

    cached = page.evaluate("""async () => {
        const out = [];
        for (const name of await caches.keys()) {
            const c = await caches.open(name);
            for (const req of await c.keys()) out.push(new URL(req.url).pathname);
        }
        return out.sort();
    }""")
    assert cached == ["/shared/ui.css", "/v2/icons/icon.svg", "/v2/offline.html"], cached
    step(3, "cache holds only the offline page, its style sheet and icon: " + ", ".join(cached))

    ctx.set_offline(True)
    page.reload()
    assert page.get_by_role("heading", name="You're offline").is_visible()
    step(4, "offline: the offline page is shown")
    ctx.set_offline(False)
    page.reload()
    assert page.locator("#authScreen, #appScreen, form").first.is_visible()
    step(5, "back online: the real app loads from the network")

    tg = ctx.new_page()
    tg.goto(BASE + "/tg/")
    tg.wait_for_timeout(1000)
    assert tg.evaluate("navigator.serviceWorker.controller === null"), "Mini App is controlled by the service worker"
    assert tg.locator("link[rel=manifest]").count() == 0
    step(6, "Mini App: no manifest, no service worker")

    browser.close()

# The offline reload makes the browser log one network error for the failed page load; anything else is a problem.
real = [e for e in errors if "ERR_INTERNET_DISCONNECTED" not in e and "Failed to load resource" not in e]
print("console errors:", "none" if not real else real)
sys.exit(1 if real else 0)
