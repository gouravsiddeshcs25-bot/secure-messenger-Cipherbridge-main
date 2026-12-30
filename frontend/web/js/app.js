// Secure Messenger v2: start-up, sign in / create account, sign out.
// Flow on sign-up : create account -> generate keys in this browser -> seal them with the password -> publish public keys.
// Flow on sign-in : check password -> open this browser's sealed keys (or make new ones on a new browser) -> load chats.

import { $, el, icon, toast, sleep, nextFrame, confirmDialog } from "./dom.js";
import { api, readError, setToken, whenUnauthorized } from "./api.js";
import * as vault from "./vault.js";
import * as chat from "./chat.js";
import * as hero from "./hero.js";
import { paintAvatar } from "./look.js";
import { PREFIX } from "./sm2.js";

let mode = "login";
let knownUser = null;       // the account this browser last used, if its locked keys are still here
// Step 10a: /v2/#verify=<token> and /v2/#reset=<token> come from emails. The part after '#' never reaches a server or its
// logs. Take the token, then remove it from the address bar (and so from the browser history).
const linkParams = new URLSearchParams(location.hash.slice(1));
const verifyToken = linkParams.get("verify");
const resetToken = linkParams.get("reset");
if (verifyToken || resetToken) history.replaceState(null, "", location.pathname + location.search);
// A link pasted into a tab that already shows /v2/ only changes the '#' part (no reload): start fresh so it is read.
window.addEventListener("hashchange", () => { if (/^#(verify|reset)=/.test(location.hash)) location.reload(); });
const EMAIL_RE = /^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$/;
let signedInAs = null;
let currentKeys = null;     // this account's keys while signed in (for the recovery-phrase button); cleared at sign-out

// One active tab per account. Each tab keeps its own copy of the vault in memory; two tabs writing
// would overwrite each other's chats. The newest tab announces itself and older tabs sign out.
const tabId = Math.random().toString(36).slice(2); // only identifies this tab, not security-related
let tabs = null;
try { tabs = new BroadcastChannel("sm2-tabs"); } catch (e) { /* old browser: the vault version check still protects data */ }
const OTHER_TAB_MESSAGE = "You opened this account in another tab, so it was signed out here to keep your chats in sync.";
if (tabs) {
    tabs.onmessage = (e) => {
        const m = e.data || {};
        if (m.type === "active" && m.user === signedInAs && m.tab !== tabId) {
            api("/api/logout", { method: "POST" }).catch(() => {}); // end this tab's server session too
            signOutLocal(OTHER_TAB_MESSAGE, { save: false });
        }
    };
}

// ---------- screens ----------
function show(screen) {
    for (const id of ["authScreen", "appScreen"]) {
        const node = $(id);
        node.hidden = id !== screen;
        if (id === screen) { node.classList.remove("entering"); void node.offsetWidth; node.classList.add("entering"); }
    }
}

// ---------- sign-in form ----------
function paintMode() {
    $("authTabs").dataset.index = mode === "login" ? "0" : "1";
    for (const t of $("authTabs").querySelectorAll("button")) t.setAttribute("aria-selected", String(t.dataset.mode === mode));
    $("authTitle").textContent = mode === "login" ? "Welcome back" : "Create your account";
    $("authSubmit").textContent = mode === "login" ? "Sign in" : "Create account";
    $("password").autocomplete = mode === "login" ? "current-password" : "new-password";
    $("emailField").hidden = mode === "login";
    $("forgotBtn").hidden = mode !== "login";
    $("passMeter").hidden = mode === "login";
    $("passField").querySelector(".field-hint").hidden = mode === "login" && !$("passField").classList.contains("has-error");
    const known = mode === "login" && !!knownUser;
    $("knownUser").hidden = !known;
    $("userField").hidden = known;
    if (known) { $("username").value = knownUser; $("knownName").textContent = knownUser; paintAvatar($("knownAvatar"), knownUser); }
    paintMeter();
}

// Remembers which account to show, only the name (the vault's storage key already contains it).
function recallUser() {
    knownUser = null;
    if (verifyToken || resetToken) return;
    try {
        const last = localStorage.getItem("sm.lastUser");
        if (last && /^[a-z0-9_-]{1,50}$/.test(last) && vault.hasVault(last)) knownUser = last;
    } catch (e) { /* storage blocked: just ask for the username */ }
}

$("authTabs").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-mode]");
    if (!b || b.dataset.mode === mode) return;
    mode = b.dataset.mode;
    if (knownUser) $("username").value = "";
    setFieldError($("userField"));
    setFieldError($("passField"));
    setFormError("");
    paintMode();
});
$("knownNot").addEventListener("click", () => { knownUser = null; $("username").value = ""; $("password").value = ""; paintMode(); $("username").focus(); });

// A rough guide only: length matters most, so that is what it measures.
function paintMeter() {
    const n = $("password").value.length;
    $("passMeter").dataset.level = !n ? 0 : n < 8 ? 1 : n < 14 ? 2 : 3;
    if (mode === "register" && !$("passField").classList.contains("has-error")) {
        $("passField").querySelector(".field-hint").textContent = !n ? "At least 8 characters. A short sentence works well."
            : n < 8 ? "Too short: " + (8 - n) + " more" : n < 14 ? "Good. Longer is stronger." : "Long. Don't reuse it anywhere else.";
    }
}
$("password").addEventListener("input", () => { $("passField").classList.remove("has-error"); paintMeter(); });
for (const type of ["keydown", "keyup"]) $("password").addEventListener(type, (e) => { if (e.getModifierState) $("capsHint").hidden = !e.getModifierState("CapsLock"); });
$("password").addEventListener("blur", () => { $("capsHint").hidden = true; });
$("showPass").addEventListener("click", () => {
    const shown = $("password").type === "text";
    $("password").type = shown ? "password" : "text";
    $("showPass").querySelector("use").setAttribute("href", shown ? "#i-eye" : "#i-eye-off");
    $("showPass").setAttribute("aria-label", shown ? "Show password" : "Hide password");
});
for (const f of [$("userField"), $("passField"), $("emailField"), $("forgotField"), $("resetField"), $("emailEditField"), $("emailPassField")]) f.dataset.hint = f.querySelector(".field-hint").textContent;
function setFieldError(field, msg) {
    field.classList.toggle("has-error", !!msg);
    const hint = field.querySelector(".field-hint");
    hint.textContent = msg || field.dataset.hint;
    if (field.id === "passField") hint.hidden = !msg && mode === "login";
}
function setFormError(msg) {
    $("formError").textContent = msg;
    $("formError").hidden = !msg;
}

// Runs the sign-in steps one by one, ticking each off as its real work finishes.
async function runSteps(steps) {
    const list = $("authSteps");
    const items = steps.map(([label]) => el("li", {}, el("span", { class: "dot" }), el("span", { text: label })));
    list.replaceChildren(...items);
    list.hidden = false;
    $("authForm").hidden = true;
    $("authTabs").hidden = true;
    $("authTitle").textContent = mode === "login" ? "Opening your chats" : "Setting things up";
    setFormError("");
    let result;
    for (let i = 0; i < steps.length; i++) {
        items[i].classList.add("active");
        await nextFrame(); // let the step show before heavy work (Argon2id) blocks the page
        const started = performance.now();
        result = await steps[i][1](result);
        const spent = performance.now() - started;
        if (spent < 350) await sleep(350 - spent); // keep each step readable
        items[i].classList.remove("active");
        items[i].classList.add("done");
        items[i].querySelector(".dot").append(icon("check"));
    }
    await sleep(250);
    return result;
}

function resetForm() {
    $("authSteps").hidden = true;
    $("authForm").hidden = false;
    $("authTabs").hidden = false;
    $("authSubmit").disabled = false;
    paintMode();
}

async function publishKeys(keys) {
    const resp = await api("/api/keys", {
        method: "POST",
        body: JSON.stringify({
            identity_pubkey: keys.identity.publicKeyB64,
            exchange_pubkey: keys.exchange.publicKeyB64,
            key_signature: keys.keySignatureB64,
        }),
    });
    if (!resp.ok) throw new Error("Couldn't publish your public keys: " + (await readError(resp)));
}

async function authenticate(path, username, password, email) {
    const body = { username, password };
    if (email) body.email = email;
    const resp = await api(path, { method: "POST", body: JSON.stringify(body) });
    if (!resp.ok) throw new Error(await readError(resp));
    const session = await resp.json();
    if (!session.token) throw new Error("The server didn't return a session. Restart it and try again.");
    setToken(session.token);
    return session.username;
}

async function signUp(username, password, email) {
    let keys;
    return runSteps([
        ["Creating your account", () => authenticate("/api/register", username, password, email)],
        ["Generating keys in this browser", () => { keys = Crypto.generateUserKeys(); }],
        ["Locking them with your password", () => vault.create(username, password, keys)],
        ["Publishing your public keys", () => publishKeys(keys)],
    ]).then(() => keys);
}

async function signIn(username, password) {
    let keys = null;
    await runSteps([
        ["Checking your password", () => authenticate("/api/login", username, password)],
        ["Unlocking your keys on this device", async () => {
            if (vault.hasVault(username)) {
                try {
                    keys = vault.unlock(username, password);
                    return;
                } catch (e) {
                    // The account exists, but this browser's saved keys belong to an older account with this name.
                }
            }
            // Step 10b: if this account has a recovery copy (and this browser can't open its keys, e.g. after a password
            // reset), offer to get the SAME keys back with the 8-word phrase, so contacts see no "key changed".
            const restored = await tryRestore(username, password);
            if (restored) { keys = restored; return; }
            const ok = await confirmDialog({
                title: "No keys for " + username + " on this browser",
                text: "Your private keys never leave the browser that made them. If you continue, this browser makes new keys. "
                    + "People you chat with will see that your security key changed, and messages sent to your old keys can't be read here.",
                ok: "Make new keys",
                cancel: "Cancel",
            });
            if (!ok) throw new Error("Sign-in cancelled. Use the browser where you created the account, or make new keys.");
            keys = Crypto.generateUserKeys();
            vault.create(username, password, keys);
        }],
        ["Loading your chats", async () => {
            // Make sure the server has this browser's public keys (another browser may have replaced them).
            const resp = await api(`/api/keys/${encodeURIComponent(username)}`);
            const onServer = resp.ok ? await resp.json() : null;
            if (!onServer || onServer.identity_pubkey !== keys.identity.publicKeyB64) {
                await publishKeys(keys);
                if (onServer) toast("This browser is now your active device.");
            }
        }],
    ]);
    return keys;
}

$("authForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = mode === "login" && knownUser ? knownUser : $("username").value.trim().toLowerCase();
    const password = $("password").value;
    let ok = true;
    if (!/^[a-z0-9_-]{1,50}$/.test(username)) { setFieldError($("userField"), "Use 1–50 lowercase letters, numbers, _ or -"); ok = false; } else setFieldError($("userField"));
    if (mode === "register" && password.length < 8) { setFieldError($("passField"), "Password needs at least 8 characters"); ok = false; }
    else if (!password) { setFieldError($("passField"), "Enter your password"); ok = false; }
    else setFieldError($("passField"));
    const email = mode === "register" ? $("email").value.trim().toLowerCase() : "";
    if (email && !EMAIL_RE.test(email)) { setFieldError($("emailField"), "That doesn't look like an email address"); ok = false; }
    else if (mode === "register") setFieldError($("emailField"));
    if (!ok) return;

    $("authSubmit").disabled = true;
    try {
        await Crypto.init();
        const keys = mode === "register" ? await signUp(username, password, email) : await signIn(username, password);
        if (mode === "register") await offerPhrase(username, keys, true);
        $("password").value = "";
        resetForm();
        signedInAs = username;
        currentKeys = keys;
        try { localStorage.setItem("sm.lastUser", username); } catch (e) { /* storage blocked */ }
        if (tabs) tabs.postMessage({ type: "active", user: username, tab: tabId });
        vault.whenConflict(() => signOutLocal(OTHER_TAB_MESSAGE, { save: false }));
        show("appScreen");
        chat.start(username, keys);
        toast(mode === "register"
            ? (email ? "Account created. Check your email (and spam) for the confirmation link." : "Account created. Your keys are locked on this device.")
            : "Signed in as " + username);
        // A link like /v2/?m=<sealed message> opens that 🔒SM2 message straight after sign-in.
        const pending = new URLSearchParams(location.search).get("m");
        if (pending) chat.promptOpen(PREFIX + pending);
    } catch (err) {
        setToken(null);
        vault.lock();
        resetForm();
        setFormError(err.message);
    }
});

// ---------- forgot / reset password, confirm email (step 10a) ----------
function showAuthPanel(which) {          // "login" | "forgot" | "reset"
    $("authForm").hidden = which !== "login";
    $("forgotForm").hidden = which !== "forgot";
    $("resetForm").hidden = which !== "reset";
    $("authTabs").hidden = which !== "login";
    $("authTitle").textContent = which === "forgot" ? "Reset your password" : which === "reset" ? "Choose a new password"
        : (mode === "login" ? "Welcome back" : "Create your account");
}
$("forgotBtn").addEventListener("click", () => { $("forgotNote").hidden = true; showAuthPanel("forgot"); $("forgotEmail").focus(); });
$("forgotBack").addEventListener("click", () => showAuthPanel("login"));
$("resetBack").addEventListener("click", () => showAuthPanel("login"));

$("forgotForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = $("forgotEmail").value.trim().toLowerCase();
    if (!EMAIL_RE.test(email)) { setFieldError($("forgotField"), "Enter the email of your account"); return; }
    setFieldError($("forgotField"));
    $("forgotSubmit").disabled = true;
    try {
        const resp = await api("/api/password/forgot", { method: "POST", body: JSON.stringify({ email }) });
        $("forgotNote").textContent = resp.ok
            ? "If this email belongs to an account, a reset link is on its way. It works once, for 30 minutes. Check your spam folder."
            : await readError(resp);
        $("forgotNote").hidden = false;
    } catch (err) {
        $("forgotNote").textContent = "The server can't be reached. Try again.";
        $("forgotNote").hidden = false;
    } finally {
        $("forgotSubmit").disabled = false;
    }
});

$("resetForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pw = $("resetPassword").value;
    if (pw.length < 8) { setFieldError($("resetField"), "Password needs at least 8 characters"); return; }
    setFieldError($("resetField"));
    $("resetError").hidden = true;
    $("resetSubmit").disabled = true;
    try {
        const resp = await api("/api/password/reset", { method: "POST", body: JSON.stringify({ token: resetToken, new_password: pw }) });
        if (!resp.ok) throw new Error(await readError(resp));
        $("resetPassword").value = "";
        showAuthPanel("login");
        toast("Password changed and every device signed out. Sign in with your new password.");
    } catch (err) {
        $("resetError").textContent = err.message;
        $("resetError").hidden = false;
    } finally {
        $("resetSubmit").disabled = false;
    }
});

if (resetToken) showAuthPanel("reset");
if (verifyToken) {
    api("/api/email/verify", { method: "POST", body: JSON.stringify({ token: verifyToken }) })
        .then(async (resp) => toast(resp.ok ? "Email confirmed. You can now reset your password with it." : await readError(resp), resp.ok ? undefined : "danger"))
        .catch(() => toast("The server can't be reached. Open the link again.", "danger"));
}

// Email for an existing account (in the "You" panel).
$("emailBtn").addEventListener("click", async () => {
    $("youDialog").close();
    $("emailState").textContent = "Loading…";
    $("emailInput").value = "";
    $("emailPassword").value = "";
    setFieldError($("emailEditField"));
    setFieldError($("emailPassField"));
    $("emailDialog").showModal();
    try {
        const resp = await api("/api/email");
        const info = resp.ok ? await resp.json() : null;
        $("emailState").textContent = !info ? "Couldn't load your email." : !info.email
            ? "No email yet. Without one, a forgotten password can't be reset."
            : info.verified ? "Confirmed: " + info.email : "Waiting for confirmation: " + info.email + ". Open the link we sent (check spam).";
    } catch (e) {
        $("emailState").textContent = "Couldn't load your email.";
    }
});
$("emailCancel").addEventListener("click", () => $("emailDialog").close());
$("emailSave").addEventListener("click", async () => {
    const email = $("emailInput").value.trim().toLowerCase();
    const password = $("emailPassword").value;
    if (!EMAIL_RE.test(email)) { setFieldError($("emailEditField"), "That doesn't look like an email address"); return; }
    setFieldError($("emailEditField"));
    if (!password) { setFieldError($("emailPassField"), "Enter your password"); return; }
    setFieldError($("emailPassField"));
    $("emailSave").disabled = true;
    try {
        const resp = await api("/api/email", { method: "POST", body: JSON.stringify({ email, password }) });
        if (!resp.ok) {
            const msg = await readError(resp);
            if (resp.status === 403) { setFieldError($("emailPassField"), msg); return; }
            throw new Error(msg);
        }
        $("emailPassword").value = "";
        $("emailDialog").close();
        toast("Confirmation link sent to " + email + ". Check spam too.");
    } catch (err) {
        setFieldError($("emailEditField"), err.message);
    } finally {
        $("emailSave").disabled = false;
    }
});

// ---------- recovery phrase (step 10b) ----------
// Creating: 8 random words -> shown once -> the user types back 2 of them -> the keys, locked with the words, are stored on
// the server (PUT /api/recovery). The words are never stored or sent anywhere; they live only in this function and the page.
function phraseText(username, phrase) {
    return "Secure Messenger recovery phrase for the account '" + username + "'\n\n" + phrase + "\n\n"
        + "Anyone who has these 8 words can take over your keys. Keep this file somewhere safe and private.\n";
}

async function offerPhrase(username, keys, first) {
    await Crypto.init();
    const phrase = Crypto.generateRecoveryPhrase();
    const words = phrase.split(" ");
    const picks = [];
    while (picks.length < 2) {                       // two different positions, chosen with libsodium's randomness
        const i = Crypto.sodium.randombytes_uniform(words.length);
        if (!picks.includes(i)) picks.push(i);
    }
    picks.sort((a, b) => a - b);

    const d = $("phraseDialog");
    $("phraseWords").replaceChildren(...words.map((w) => el("li", { text: w })));
    $("phraseShow").hidden = false;
    $("phraseCheck").hidden = true;
    $("phraseNext").textContent = "I've saved it";
    $("phraseSkip").textContent = first ? "Skip for now" : "Cancel";
    $("phraseA").value = $("phraseB").value = "";
    setFieldError($("phraseCheckField"));
    $("phraseALabel").textContent = "Word " + (picks[0] + 1);
    $("phraseBLabel").textContent = "Word " + (picks[1] + 1);
    $("phraseCheckText").textContent = "Type the words from your saved copy, not from this screen.";

    return new Promise((resolve) => {
        let step = "show";
        const finish = (done) => {
            $("phraseWords").replaceChildren();      // the words leave the page
            $("phraseNext").onclick = $("phraseSkip").onclick = $("phraseCopy").onclick = $("phraseDownload").onclick
                = $("phrasePrint").onclick = d.oncancel = null;
            $("phraseA").value = $("phraseB").value = "";
            d.close();
            resolve(done);
        };
        $("phraseCopy").onclick = async () => {
            try { await navigator.clipboard.writeText(phrase); toast("Copied. Paste it somewhere safe, then clear your clipboard."); }
            catch (e) { toast("Couldn't copy. Write the words down instead.", "danger"); }
        };
        $("phraseDownload").onclick = () => {
            const url = URL.createObjectURL(new Blob([phraseText(username, phrase)], { type: "text/plain" }));
            const a = el("a", { href: url, download: "secure-messenger-recovery-" + username + ".txt" });
            document.body.append(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 2000);
        };
        $("phrasePrint").onclick = () => window.print();
        $("phraseSkip").onclick = () => {
            finish(false);
            toast(first ? "No recovery phrase yet. Create one any time under You." : "Cancelled. Your old phrase (if any) still works.");
        };
        d.oncancel = (e) => { e.preventDefault(); $("phraseSkip").onclick(); };
        $("phraseNext").onclick = async () => {
            if (step === "show") {
                step = "check";
                $("phraseShow").hidden = true;
                $("phraseCheck").hidden = false;
                $("phraseNext").textContent = "Finish";
                $("phraseA").focus();
                return;
            }
            const a = $("phraseA").value.trim().toLowerCase(), b = $("phraseB").value.trim().toLowerCase();
            if (a !== words[picks[0]] || b !== words[picks[1]]) { setFieldError($("phraseCheckField"), "Those words don't match. Check your saved copy."); return; }
            setFieldError($("phraseCheckField"));
            $("phraseNext").disabled = true;
            try {
                const blob = Crypto.sealRecovery(phrase, Crypto.exportKeys(keys));
                const resp = await api("/api/recovery", { method: "PUT", body: JSON.stringify(blob) });
                if (!resp.ok) throw new Error(await readError(resp));
                finish(true);
                toast("Recovery phrase saved. Keep your 8 words safe.");
            } catch (err) {
                setFieldError($("phraseCheckField"), err.message);
            } finally {
                $("phraseNext").disabled = false;
            }
        };
        d.showModal();
    });
}

$("recoveryBtn").addEventListener("click", async () => {
    $("youDialog").close();
    if (!signedInAs || !currentKeys) return;
    const ok = await confirmDialog({
        title: "Create a new recovery phrase?",
        text: "You get 8 new words. They replace any earlier recovery phrase, which stops working. "
            + "The words can bring your keys back if you forget your password.",
        ok: "Create phrase", cancel: "Cancel",
    });
    if (ok) await offerPhrase(signedInAs, currentKeys, false);
});

// At sign-in: returns the restored keys, or null (no recovery copy, or the user chose new keys).
async function tryRestore(username, password) {
    let blob = null;
    try {
        const resp = await api("/api/recovery");
        if (resp.ok) blob = await resp.json();
    } catch (e) { /* no network answer: fall back to the normal dialog */ }
    if (!blob) return null;
    const d = $("restoreDialog");
    $("restorePhrase").value = "";
    setFieldError($("restoreField"));
    const when = blob.updated_at ? new Date(blob.updated_at.replace(" ", "T") + "Z") : null;     // server time is UTC
    $("restoreWhen").textContent = when && !isNaN(when) ? "This recovery copy was saved on " + when.toLocaleString() + ". If that isn't when you made it, don't trust it: choose new keys." : "";
    return new Promise((resolve) => {
        const finish = (keys) => {
            $("restorePhrase").value = "";
            $("restoreOk").onclick = $("restoreNew").onclick = d.oncancel = null;
            d.close();
            resolve(keys);
        };
        $("restoreNew").onclick = () => finish(null);
        d.oncancel = (e) => { e.preventDefault(); finish(null); };
        $("restoreOk").onclick = () => {
            try {
                const keys = Crypto.importKeys(Crypto.openRecovery($("restorePhrase").value, blob));
                vault.create(username, password, keys, { restored: true });
                finish(keys);
                toast("Keys restored: contacts see no key change. On this device, saved contacts, verified ticks and old chats start empty.");
            } catch (err) {
                setFieldError($("restoreField"), err.message);
            }
        };
        d.showModal();
        $("restorePhrase").focus();
    });
}

// ---------- sign out ----------
function signOutLocal(message, options) {
    if (!signedInAs && !message) return;
    signedInAs = null;
    currentKeys = null;
    for (const d of document.querySelectorAll("dialog[open]")) d.close();     // an open panel would cover the sign-in page
    chat.stop();
    vault.lock(options);
    setToken(null);
    $("appScreen").classList.remove("chat-open");
    mode = "login";
    $("password").value = "";
    recallUser();
    paintMode();
    show("authScreen");
    if (message) toast(message);
}
$("logoutBtn").addEventListener("click", async () => {
    try { await api("/api/logout", { method: "POST" }); } catch (e) { /* sign out locally anyway */ }
    signOutLocal("Signed out. Your keys stay locked on this device.");
});
whenUnauthorized(() => signOutLocal("Your session ended. Sign in again."));
window.addEventListener("sm-taken-over", () => signOutLocal("Another browser signed in to this account and now holds its keys, "
    + "so this one signed out and kept your waiting messages for it. Sign in again here to take the account back (contacts will see a key change)."));

// ---------- boot ----------
// Installable app (step 11.6): the service worker only shows an offline page; it never stores code, keys or messages.
// This file is the /v2/ start-up only (the Telegram Mini App has its own), so the Mini App never registers it.
if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/v2/sw.js", { scope: "/v2/" }).catch(() => { /* the app works without it */ });
}
recallUser();
paintMode();
chat.wire();
Crypto.init().then(() => {
    $("cryptoStatus").hidden = true;
    hero.start();
}).catch(() => {
    setFormError("The encryption library didn't load. Reload the page.");
});
