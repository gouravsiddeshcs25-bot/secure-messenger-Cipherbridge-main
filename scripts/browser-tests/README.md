# Browser tests (Playwright)

End-to-end checks that drive the real web app in Microsoft Edge. Run them against a server that uses a
throwaway database, never your real one.

```powershell
pip install playwright        # once (it uses the installed Edge, channel "msedge")
$env:MESSENGER_DB_PATH = "$env:TEMP\sm-test\t.db"
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001     # terminal 1
python scripts\browser-tests\e2e_one_to_one.py $env:TEMP               # terminal 2 (expects port 8001)
python scripts\browser-tests\e2e_workspace.py http://127.0.0.1:8001/v2/ $env:TEMP
```

- `e2e_one_to_one.py`: two users, send both ways, verify, reload, sensitive message, key change.
- `e2e_workspace.py`: three users, workspace, invite, approve, channel, fan-out, files, leak trace, removal,
  plus a 1:1 regression. Needs an image at `<shots folder>/ws-bob.png` (any PNG).
Both print numbered steps and fail on any browser console error.
- `e2e_channels.py`: the admin adds several channels from the list, members only see their own. Run: `python scripts\browser-tests\e2e_channels.py http://127.0.0.1:8001/v2/ $env:TEMP`
- `e2e_theme.py`: the light / dark button on every page, wide and phone. Run: `python scripts\browser-tests\e2e_theme.py http://127.0.0.1:8001`
- `e2e_pwa.py`: installable app: manifest and icons, service worker in control, offline page, nothing else cached,
  Mini App not affected. Run: `python scripts\browser-tests\e2e_pwa.py http://127.0.0.1:8001`
