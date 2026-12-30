"""
FastAPI entrypoint for Secure Messenger.
Mounts API routes and serves static web clients:
- /   : home page (frontend/landing)
- /v1: Naive insecure client
- /v2: Hardened zero-knowledge client
- /tg : CipherBridge Telegram Mini App (the v2 client, signed in through Telegram)
"""

import logging
import os
import re
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse
# Repo root: backend/app/main.py -> three levels up
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Load secrets/.env if present (never committed; see secrets/README.md)
try:
    from dotenv import load_dotenv
    _env_path = os.path.join(REPO_ROOT, "secrets", ".env")
    if os.path.exists(_env_path):
        load_dotenv(_env_path)
except ImportError:
    pass

from . import database, routes, telegram_webhook, workspace_db, workspace_routes

# Step 11.4: no IP logs. uvicorn's access log prints every visitor's IP address, the time and the URL to the terminal,
# which would build a "who was online when" record. Turned off here so it's off however the server is started.
# (Rate limiting still looks at the IP in memory for one minute; it is never written down.)
logging.getLogger("uvicorn.access").disabled = True

# Step 9: PUBLIC_MODE=1 is the internet deployment. The deliberately insecure v1 client and its /api/v1 endpoints (the attack
# targets) are not served at all, the lab dump stays off, and the bot runs on a webhook (see telegram_webhook.py).
PUBLIC_MODE = os.environ.get("PUBLIC_MODE") == "1"

app = FastAPI(
    lifespan=telegram_webhook.lifespan,
    title="Secure Messenger Lab",
    description="Cybersecurity skill lab comparing naive messaging vs hardened E2EE sensitive messenger",
    version="1.0.0",
    # The auto-generated API pages (/docs, /redoc, /openapi.json) are handy in the lab, but on the internet they only
    # hand strangers a map of every route.
    docs_url=None if PUBLIC_MODE else "/docs",
    redoc_url=None if PUBLIC_MODE else "/redoc",
    openapi_url=None if PUBLIC_MODE else "/openapi.json",
)

# Initialize database schema
database.init_db()
workspace_db.init_workspace_tables()   # step 11: new tables only

# Mount API routes
app.include_router(routes.router)      # /api     : secure v2 (login required)
if not PUBLIC_MODE:
    app.include_router(routes.v1_router)   # /api/v1  : insecure v1 (attack-lab target)
app.include_router(telegram_webhook.router)  # /api/tg/webhook : Telegram posts bot updates here (secret header required)
app.include_router(workspace_routes.router)  # /api/ws, /api/channels, /api/files : workspaces (login required)

# Resolve client directories
CLIENT_V1_DIR = os.path.join(REPO_ROOT, "frontend", "legacy-insecure")
CLIENT_V2_DIR = os.path.join(REPO_ROOT, "frontend", "web")
SHARED_DIR = os.path.join(REPO_ROOT, "frontend", "shared")
MINIAPP_DIR = os.path.join(REPO_ROOT, "frontend", "telegram-miniapp")

# Ensure directories exist
os.makedirs(CLIENT_V1_DIR, exist_ok=True)
os.makedirs(CLIENT_V2_DIR, exist_ok=True)
os.makedirs(SHARED_DIR, exist_ok=True)

# Without this header browsers guess how long to keep a file, and after an update they mixed the new page with old styles
# and scripts. "no-cache" = keep a copy, but ask the server every time if it is still current (a tiny 304 answer if so).
FRESH = {"Cache-Control": "no-cache"}

class FreshStaticFiles(StaticFiles):
    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        response.headers.update(FRESH)
        return response

# Mount static files
if not PUBLIC_MODE:
    app.mount("/v1", StaticFiles(directory=CLIENT_V1_DIR, html=True), name="client_v1")
# The same scripts as /v2/js/, under an address no browser has an old copy of (files saved before the header above existed).
app.mount("/v2/m", FreshStaticFiles(directory=os.path.join(CLIENT_V2_DIR, "js")), name="client_v2_modules")
app.mount("/v2", FreshStaticFiles(directory=CLIENT_V2_DIR, html=True), name="client_v2")
app.mount("/tg", FreshStaticFiles(directory=MINIAPP_DIR, html=True), name="telegram_miniapp")
app.mount("/shared", FreshStaticFiles(directory=SHARED_DIR), name="shared")

LANDING_PAGE = os.path.join(REPO_ROOT, "frontend", "landing", "index.html")

@app.get("/", include_in_schema=False)
def index():
    """Home page: explains the lab and links to both clients (frontend/landing/index.html)."""
    if PUBLIC_MODE:   # don't link to a client that is not served on this public site
        with open(LANDING_PAGE, encoding="utf-8") as f:
            page, changed = re.subn(r'<a class="btn btn-quiet" href="/v1/">.*?</a>',
                                    "<span>Only in the lab setup, not on this public site.</span>", f.read())
        if changed != 1 or 'href="/v1/"' in page:   # the page was edited and the link moved: say so (attack 16 checks too)
            logging.getLogger("cipherbridge").warning("landing page: the v1 link was not removed, update the pattern in main.py")
        return HTMLResponse(page, headers=FRESH)
    return FileResponse(LANDING_PAGE, media_type="text/html", headers=FRESH)
