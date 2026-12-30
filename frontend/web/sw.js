/*
 * Service worker for the installable app (step 11.6). A service worker is a small script the browser runs in the
 * background for this site.
 *
 * It does ONE thing: if the network is down when you open the app, it shows a "you're offline" page instead of the
 * browser's error page. It deliberately does NOT save the app's JavaScript, crypto code or any API answers:
 *  - a security fix we ship reaches users on their next load (no old cached code keeps running),
 *  - no messages, keys or tokens are ever stored by this script (the encrypted vault in localStorage is separate).
 * Users still have to trust the code our server sends; installing the app does not change that.
 */
const CACHE = "sm-offline-v3";
const OFFLINE_FILES = ["/v2/offline.html", "/shared/ui.css", "/v2/icons/icon.svg"];

self.addEventListener("install", (event) => {
    event.waitUntil(caches.open(CACHE).then((c) => c.addAll(OFFLINE_FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
    // Remove caches from older versions of this file.
    event.waitUntil(
        caches.keys()
            .then((names) => Promise.all(names.filter((n) => n !== CACHE).map((n) => caches.delete(n))))
            .then(() => self.clients.claim())
    );
});

self.addEventListener("fetch", (event) => {
    const req = event.request;
    if (req.mode === "navigate") {
        // Opening a page: always from the network; only if that fails, the offline page.
        event.respondWith(fetch(req).catch(() => caches.match("/v2/offline.html")));
        return;
    }
    // The offline page's own style sheet and icon, only when the network is down.
    const path = new URL(req.url).pathname;
    if (req.method === "GET" && OFFLINE_FILES.includes(path)) {
        event.respondWith(fetch(req).catch(() => caches.match(path)));
    }
    // Everything else (scripts, API calls, files) goes straight to the network, untouched.
});
