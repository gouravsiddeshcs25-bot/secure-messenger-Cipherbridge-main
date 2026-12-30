// Chats: contacts (trust on first use), sending, receiving, and drawing the conversation.
// All crypto goes through window.Crypto (frontend/shared/crypto.js). The server only ever sees
// the JSON envelope built in send().

import { $, el, icon, toast, scramble, noise, sleep, askPassword, shortWhen, reduceMotion } from "./dom.js";
import { api, readError } from "./api.js";
import * as vault from "./vault.js";
import * as Sm2 from "./sm2.js";
import * as look from "./look.js";      // colours, four signs, bubbles (drawing only)
import * as reply from "./reply.js";    // replies and reactions on screen
import * as curtain from "./curtain.js"; // drag to see the server's side of a chat
import * as ws from "./workspace.js";   // step 11: channels (shares this screen)

const POLL_MS = 2000;
const KEY_REFRESH_TICKS = 5;      // re-check the open chat's keys every ~10 s
const READ_WINDOW_SECONDS = 15;   // how long an opened sensitive message stays visible

let me = null;
let myKeys = null;
let current = null;               // username of the open chat
let peers = {};                   // name -> { bundle, shared, fingerprint, status, fetchedAt }
let liveSecrets = {};             // name -> [card elements still on screen this session]
let pollTimer = null;
let ticks = 0;
let polling = false;
let takenOverSignalled = false;   // tell the app only once that another browser took this account over
let usersCache = { at: 0, list: [] };
let drafts = {};                  // chat key -> { text, sensitive }: unsent text, kept in memory only, never saved
let filter = "all";               // chat list: "all" | "unread" | "workspaces"
let fresh = null;                 // { key, n }: how many messages were new when this chat was opened
let shareHandler = null;          // set by the Telegram Mini App: shares a 🔒SM2 string into a Telegram chat

export function setShareHandler(fn) { shareHandler = fn; }

// ======================================================================
// Start / stop
// ======================================================================
export function start(username, keys) {
    me = username;
    myKeys = keys;
    takenOverSignalled = false;
    current = null;
    peers = {};
    liveSecrets = {};
    drafts = {};
    fresh = null;
    setFilter("all");
    clearSearch();
    $("meName").textContent = me;
    look.paintAvatar($("meAvatar"), me);
    look.paintAvatar($("youAvatar"), me);
    renderChatList();
    showEmptyConvo();
    poll();
    pollTimer = setInterval(poll, POLL_MS);
    ws.start(me, myKeys);
}

export function stop() {
    ws.stop();
    curtain.reset(false);
    clearInterval(pollTimer);
    pollTimer = null;
    for (const p of Object.values(peers)) Crypto.scrub(p.shared);
    peers = {};
    liveSecrets = {};
    myKeys = null;
    me = null;
    current = null;
    drafts = {};
    fresh = null;
    $("text").value = "";
    clearSearch();
    reply.clearReply();
    closePopups();
    $("thread").replaceChildren();
    $("chatList").replaceChildren();
}

// ======================================================================
// Contacts and trust on first use
// ======================================================================
export function contactStatus(name) {
    const c = vault.data().contacts[name];
    const p = peers[name];
    if (p && p.status === "bad") return "bad";
    if (c && c.pending) return "changed";
    if (c && c.verified) return "verified";
    return "unverified";
}

// Fetches a contact's public keys and checks them against what we saw the first time.
export async function loadPeer(name, fresh) {
    const cached = peers[name];
    if (cached && !fresh) return cached;

    const resp = await api(`/api/keys/${encodeURIComponent(name)}`);
    if (resp.status === 404) throw new Error(name + " hasn't finished setting up their account yet.");
    if (!resp.ok) throw new Error(await readError(resp));
    const bundle = await resp.json();

    const entry = { bundle, shared: cached ? cached.shared : null, status: "ok", fetchedAt: Date.now() };

    // 1. The exchange key must be signed by the identity key.
    if (!Crypto.verifyKeySignature(bundle.identity_pubkey, bundle.exchange_pubkey, bundle.key_signature)) {
        entry.status = "bad";
        peers[name] = entry;
        return entry;
    }

    // 2. Trust on first use: remember the first identity key; flag any later change.
    const contacts = vault.data().contacts;
    const known = contacts[name];
    if (!known) {
        contacts[name] = { identity: bundle.identity_pubkey, verified: false, since: Date.now() };
        vault.save();
    } else if (Message.keyState(known.identity, bundle.identity_pubkey) === "changed") {
        if (known.pending !== bundle.identity_pubkey) {
            known.pending = bundle.identity_pubkey;
            vault.save();
        }
    } else if (known.pending) {
        delete known.pending; // the server went back to the key we trust
        vault.save();
    }

    // 3. Only derive a shared secret from a key we trust.
    const trusted = contacts[name] && !contacts[name].pending;
    if (trusted && (!cached || cached.bundle.exchange_pubkey !== bundle.exchange_pubkey || !entry.shared)) {
        if (cached && cached.shared) Crypto.scrub(cached.shared);
        entry.shared = Crypto.computeSharedSecret(myKeys.exchange.privateKey, bundle.exchange_pubkey);
    }
    if (!trusted) entry.shared = null;
    entry.fingerprint = Crypto.computeFingerprint(myKeys.identity.publicKeyB64, bundle.identity_pubkey);
    peers[name] = entry;
    return entry;
}

function paintTrust() {
    if (!current) return;
    const status = contactStatus(current);
    const states = {
        unverified: ["chip chip-warn", "shield", "Not verified"],
        verified: ["chip chip-ok", "check", "Verified"],
        changed: ["chip chip-danger", "alert", "Key changed"],
        bad: ["chip chip-danger", "alert", "Keys invalid"],
    };
    const [cls, ic, label] = states[status];
    const chip = $("trustChip");
    if (chip.dataset.state !== status) {
        chip.className = cls;
        chip.dataset.state = status;
        chip.replaceChildren(icon(ic, "icon-sm"), el("span", { text: label }));
        paintIntro();
    }
    const blocked = status === "changed" || status === "bad";
    $("composer").classList.toggle("blocked", blocked);
    $("text").disabled = blocked;
    $("text").placeholder = blocked ? "Check " + current + "'s key to keep chatting" : "Message";
    paintWall();

    const slot = $("bannerSlot");
    const existing = slot.firstElementChild;
    if (!blocked) { slot.replaceChildren(); return; }
    if (existing && existing.dataset.state === status && existing.dataset.peer === current) return;
    const peer = current;
    const banner = status === "changed"
        ? el("div", { class: "banner banner-danger", role: "alert", "data-state": status, "data-peer": peer },
            icon("alert"),
            el("div", {}, el("strong", { text: peer + "'s security key changed" }),
                el("p", { text: "Sending is paused until you compare the new safety number. Messages from " + peer + " are held until then." })),
            el("button", { class: "btn btn-danger", onclick: () => openSafety(true) }, el("span", { text: "Review" })))
        : el("div", { class: "banner banner-danger", role: "alert", "data-state": status, "data-peer": peer },
            icon("alert"),
            el("div", {}, el("strong", { text: peer + "'s keys failed the signature check" }),
                el("p", { text: "Someone may have tampered with them on the server. Don't send anything to " + peer + "." })));
    slot.replaceChildren(banner);
}

// The safety number for a chat. Before the server's keys are loaded, it is worked out from the key we remembered.
function fingerprintOf(name) {
    if (peers[name] && peers[name].fingerprint) return peers[name].fingerprint;
    const c = vault.data().contacts[name];
    return c ? Crypto.computeFingerprint(myKeys.identity.publicKeyB64, c.pending || c.identity) : null;
}

function paintWall() {
    if (current) look.paintWallpaper($("convo"), current, fingerprintOf(current));
}

// ---------- contact panel: safety number and the four signs ----------
function openSafety(changed) {
    const peer = current;
    const p = peers[peer];
    if (!p || !p.fingerprint) {
        return toast(p ? peer + "'s keys failed the signature check, so there is no safety number to compare." : "Still checking " + peer + "'s keys. Try again in a moment.", "danger");
    }
    const c = vault.data().contacts[peer];
    const verified = contactStatus(peer) === "verified";
    look.paintAvatar($("safetyAvatar"), peer);
    $("safetyName").textContent = peer;
    $("safetyTitle").textContent = changed ? "Is this still " + peer + "?" : "Safety number";
    $("safetyText").textContent = changed
        ? "The security key changed. This happens when " + peer + " signs in on a new browser, or if someone is trying to intercept your chat. Compare this new number with " + peer + " in person or on a call before you continue."
        : "Compare this number with " + peer + " in person or on a call. If it matches on both screens, nobody is sitting in the middle.";
    $("safetyNumber").replaceChildren(...p.fingerprint.split(" ").map((g) => el("span", { text: g })));
    const hint = el("p", { class: "fine-print", text: "The signs are only a quick hint. The number above is the real check." });
    $("safetySigns").className = changed ? "signs-changed" : "";
    $("safetySigns").replaceChildren(...(changed
        ? [el("p", { text: "Your four signs with " + peer + " used to be" }),
            look.signRow(Crypto.computeFingerprint(myKeys.identity.publicKeyB64, c.identity), peer, "old"),
            el("p", { text: "Now they are" }), look.signRow(p.fingerprint, peer), hint]
        : [el("strong", { text: "Your four signs" }),
            el("p", { text: peer + " sees the same four behind your chat. Ask: “Do you see " + look.signNames(p.fingerprint) + "?”" }),
            look.signRow(p.fingerprint, peer), hint]));
    $("safetyConfirm").textContent = changed ? "I checked, continue" : (verified ? "Still matches" : "Numbers match");
    $("safetyLater").textContent = changed ? "Keep blocked" : "Not now";
    $("safetyDialog").dataset.changed = changed ? "1" : "";
    $("safetyDialog").dataset.peer = peer;
    $("safetyDialog").showModal();
}

async function confirmSafety() {
    const d = $("safetyDialog");
    const peer = d.dataset.peer;
    const changed = d.dataset.changed === "1";
    d.close();
    const c = vault.data().contacts[peer];
    if (!c) return;
    if (changed) {
        c.identity = c.pending;
        delete c.pending;
        c.verified = false;
        // New keys = a new shared secret, so old message numbers mean nothing any more (an old message can't be opened
        // with the new keys anyway). Start this contact's replay check again, else their new device's first messages
        // (numbers 1, 2, ...) are blocked as "replayed".
        delete vault.data().seen[peer];
        vault.addHistory(peer, { kind: "notice", tone: "neutral", text: "You accepted " + peer + "'s new security key. Verify the safety number when you can.", ts: Date.now() });
        vault.save();
        await loadPeer(peer, true);
        toast("New key accepted. " + peer + " is not verified yet.");
        if (current === peer) renderThread();
        poll(); // deliver any messages that were held
    } else {
        c.verified = true;
        vault.save();
        toast(peer + " is verified");
    }
    paintTrust();
    renderChatList();
}

// ======================================================================
// Chat list and opening chats
// ======================================================================
function chatNames() {
    const d = vault.data();
    // Include contacts with unread or held messages (e.g. waiting for a key review), even with no history yet.
    const names = new Set([...Object.keys(d.history), ...Object.keys(liveSecrets), ...Object.keys(d.unread)]);
    if (current) names.add(current);
    return [...names].filter((n) => !n.startsWith("#")).sort((a, b) => lastTs(b) - lastTs(a));
}

function lastTs(name) {
    const h = vault.data().history[name] || [];
    return h.length ? h[h.length - 1].ts : 0;
}

// One short line about the last message. Returns [icon or null, text, style].
function summary(name, item) {
    const status = contactStatus(name);
    if (status === "changed" || status === "bad") return ["alert", status === "bad" ? "Keys failed the check" : "Security key changed", "danger"];
    const draft = drafts[name];
    if (draft && name !== current) return ["pen", draft.sensitive ? "Sensitive draft" : draft.text, "draft"];
    if (!item) return [null, vault.data().unread[name] ? "New message" : "Say hello", ""];
    if (item.kind === "notice") return [item.tone === "neutral" ? "info" : "alert", item.text, item.tone === "neutral" ? "" : "danger"];
    if (item.sensitive) return ["clock", (item.dir === "out" ? "You: " : "") + "Sensitive message", ""];
    return [null, (item.dir === "out" ? "You: " : "") + item.text, ""];
}

// How many unread messages a chat has (older vaults stored just `true`).
export function unreadCount(key) { return Number(vault.data().unread[key] || 0); }
export function addUnread(key) { vault.data().unread[key] = unreadCount(key) + 1; }

// One row of the list. Used for people here and for channels (workspace.js).
export function listRow({ key, cls, name, group, mark, when, last, current: open, onOpen }) {
    const d = vault.data();
    const n = unreadCount(key);
    const pinned = !!d.pins[key];
    const [ic, text, tone] = last;
    return el("button", { type: "button", class: "row " + cls + (n ? " new" : ""), "data-key": key, "aria-current": String(open), onclick: onOpen,
        oncontextmenu: (e) => { e.preventDefault(); rowMenu(key, e.currentTarget, e); } },
        look.avatar(name, group),
        el("span", { class: "name" }, el("span", { text: name }), mark),
        el("span", { class: "when" }, pinned ? icon("pin", "icon-sm") : null, when ? shortWhen(when) : ""),
        el("span", { class: "last " + tone }, ic ? icon(ic, "icon-sm") : null, el("span", { text })),
        n ? el("span", { class: "unread", "aria-label": n + " unread", text: n > 99 ? "99+" : String(n) }) : el("span"));
}

export function renderChatList() {
    const d = vault.data();
    if (!d) return;
    const had = document.activeElement && document.activeElement.closest(".row") ? document.activeElement.dataset.key : null;
    const people = chatNames().map((name) => {
        const h = d.history[name] || [];
        return { key: name, ts: lastTs(name), draw: () => listRow({ key: name, cls: "chat-item", name, last: summary(name, h[h.length - 1]), when: lastTs(name),
            mark: contactStatus(name) === "verified" ? icon("check", "icon-sm state-ok") : null, current: name === current, onOpen: () => openChat(name) }) };
    });
    let rows = filter === "workspaces" ? [] : [...people, ...ws.channelRows()];
    if (filter === "unread") rows = rows.filter((r) => unreadCount(r.key));
    rows.sort((a, b) => Number(!!d.pins[b.key]) - Number(!!d.pins[a.key]) || b.ts - a.ts);
    ws.paintGroups(filter);
    $("wsTools").hidden = filter !== "workspaces";
    if (rows.length) $("chatList").replaceChildren(...rows.map((r) => r.draw()));
    else if (filter === "workspaces") $("chatList").replaceChildren();
    else if (filter === "unread") $("chatList").replaceChildren(el("p", { class: "list-empty", text: "You're all caught up." }));
    else $("chatList").replaceChildren(el("div", { class: "list-empty" }, el("p", { text: "No chats yet. All you need is a friend's username." }),
        el("button", { class: "btn btn-primary", onclick: newChat }, el("span", { text: "Start a chat" }))));
    if (had) [...document.querySelectorAll(".lists .row")].find((r) => r.dataset.key === had)?.focus({ preventScroll: true });
}

function setFilter(name) {
    filter = name;
    for (const b of $("filters").children) b.setAttribute("aria-pressed", String(b.dataset.filter === name));
}

// Right-click (or long-press) on a row: pin, mark unread, details.
function rowMenu(key, row, e) {
    closePopups();
    const d = vault.data();
    const act = (ic, text, fn) => el("button", { type: "button", onclick: () => { closePopups(); fn(); vault.save(); renderChatList(); } }, icon(ic), el("span", { text }));
    const channel = key.startsWith("#");
    const menu = el("div", { class: "row-menu" },
        act("pin", d.pins[key] ? "Unpin" : "Pin to top", () => { if (d.pins[key]) delete d.pins[key]; else d.pins[key] = true; }),
        act("dot", unreadCount(key) ? "Mark as read" : "Mark as unread", () => { if (unreadCount(key)) delete d.unread[key]; else d.unread[key] = 1; }),
        act("shield", channel ? "Channel members" : "Safety number", async () => {
            if (channel) { ws.openChannel(key.slice(1)); ws.chipClick(); }
            else { await openChat(key); if (current === key) openSafety(contactStatus(key) === "changed"); }
        }));
    const r = row.getBoundingClientRect();
    menu.style.left = Math.max(8, Math.min(e.clientX || r.left + 40, window.innerWidth - 226)) + "px";
    menu.style.top = Math.max(8, Math.min(e.clientY || r.bottom, window.innerHeight - 160)) + "px";
    $("appScreen").append(menu);
    menu.firstChild.focus();
}

function closePopups() {
    document.querySelector(".row-menu")?.remove();
    reply.closePicker();
    for (const [menu, button] of [["moreMenu", "moreBtn"], ["faces", "faceBtn"]]) {
        $(menu).hidden = true;
        $(button).setAttribute("aria-expanded", "false");
    }
}

export function showEmptyConvo() {
    $("convoEmpty").hidden = false;
    $("convoMain").hidden = true;
}

// ---------- drafts: unsent text stays with its own chat ----------
function openKey() { return current || ws.openKey(); }

function keepDraft() {
    const key = openKey();
    if (!key) return;
    const text = $("text").value;
    if (text.trim()) drafts[key] = { text, sensitive: sensitive || DLP.scan(text).detected }; else delete drafts[key];
}

// Called after the new chat is open, so the right rules (1:1 or channel) are applied to the text.
export function loadDraft(key) {
    reply.clearReply();
    const draft = drafts[key];
    delete drafts[key];
    forcedByDlp = false;
    setSensitive(!!(draft && draft.sensitive && current));
    $("text").value = draft ? draft.text : "";
    onType();
}

export async function openChat(name) {
    keepDraft();
    ws.close();
    current = name;
    curtain.reset(false);
    clearSearch();
    fresh = { key: name, n: contactStatus(name) === "changed" ? 0 : unreadCount(name) };   // held messages aren't in the history yet
    $("peerSub").textContent = "End-to-end encrypted";
    // Neutral chip until this contact's keys are checked (a channel may have left a green one).
    $("trustChip").className = "chip chip-warn";
    $("trustChip").replaceChildren(icon("shield", "icon-sm"), el("span", { text: "Checking" }));
    $("convoEmpty").hidden = true;
    $("convoMain").hidden = false;
    $("peerName").textContent = name;
    look.paintAvatar($("peerAvatar"), name);
    $("trustChip").dataset.state = "";
    $("bannerSlot").replaceChildren();
    delete vault.data().unread[name];
    vault.save();
    paintWall();
    renderThread();
    loadDraft(name);
    renderChatList();
    $("appScreen").classList.add("chat-open");
    try {
        await loadPeer(name, true);
    } catch (e) {
        toast(e.message, "danger");
    }
    if (current === name) { paintTrust(); paintIntro(); renderChatList(); focusText(); }
}

// On a phone, focusing the box would pop up the keyboard over the chat, so wait for a tap.
export function focusText() {
    if (window.matchMedia("(min-width: 761px)").matches && !document.querySelector("dialog[open]")) $("text").focus({ preventScroll: true });
}

// ======================================================================
// Drawing the conversation
// ======================================================================
function introNode() {
    const fp = fingerprintOf(current);
    const known = contactStatus(current) === "verified";
    return el("button", { type: "button", class: "intro", id: "intro", onclick: () => openSafety(contactStatus(current) === "changed") },
        icon("lock", "icon-sm"),
        el("span", { text: contactStatus(current) === "changed" ? "This chat's safety number changed, and so did its four signs. Check it before you write."
            : "Only you and " + current + " can read this chat." + (known ? "" : " Compare safety numbers to be sure it's really them.") }),
        fp ? look.miniSigns(fp) : null);
}

function paintIntro() {
    const old = $("intro");
    if (old && current) old.replaceWith(introNode());
}

function renderThread() {
    const items = vault.data().history[current] || [];
    const live = new Map((liveSecrets[current] || []).map((card) => [card.sealedItem, card]));
    const nodes = [introNode()];
    const firstNew = fresh && fresh.key === current && fresh.n && items.length && items[items.length - 1].dir !== "out" ? Math.max(0, items.length - fresh.n) : -1;
    let lastDay = null;
    items.forEach((item, k) => {
        const day = look.dayNode(item.ts);
        if (day.textContent !== lastDay) { nodes.push(day); lastDay = day.textContent; }
        if (k === firstNew) nodes.push(look.newLine(items.length - firstNew));
        // A sensitive message that is still waiting shows its card, not the "opened once" line.
        nodes.push(live.get(item) || renderItem(item));
        live.delete(item);
    });
    nodes.push(...live.values());
    if (nodes.length === 1) {
        const say = (text) => el("button", { type: "button", class: "btn", onclick: () => { $("text").value = text; onType(); send(); } }, el("span", { text }));
        nodes.push(el("div", { class: "thread-empty" }, look.avatar(current), el("strong", { text: current }),
            el("p", { text: "No messages yet. Start with something short." }),
            el("div", { class: "says" }, say("Hi! 👋"), say("Is this really you?"), say("Can we talk?"))));
    }
    $("thread").replaceChildren(...nodes);
    scrollDown();
}

export function scrollDown() {
    const t = $("thread");
    t.scrollTop = t.scrollHeight;
}

// Adds one message to the open chat: a new day line if needed, and only scrolls if the reader is already at the bottom.
export function place(node, ts, always) {
    const t = $("thread");
    const atEnd = t.scrollHeight - t.scrollTop - t.clientHeight < 160;
    t.querySelector(".thread-empty")?.remove();
    const day = look.dayNode(ts);
    const days = t.querySelectorAll(".day");
    if (!days.length || days[days.length - 1].textContent !== day.textContent) t.append(day);
    node.classList.add("enter");
    t.append(node);
    if (atEnd || always) scrollDown(); else $("downBtn").hidden = false;
}

export async function copyText(text) {
    try { await navigator.clipboard.writeText(text); toast("Copied"); } catch (e) { toast("Couldn't copy. Select the text instead.", "danger"); }
}

function renderItem(item) {
    if (item.kind === "notice") return look.noticeNode(item);
    if (item.sensitive) {
        return look.messageNode({ item, cls: "gone-bubble",
            body: item.dir === "out" ? "Sensitive message (not kept on this device)" : "Sensitive message (opened once, not kept)",
            seal: item.wire ? { text: "Sensitive, disappears for " + current } : null, onSeal: () => showProtection(item) });
    }
    const copy = () => copyText(item.text);
    const peer = current;
    const onReply = () => reply.startReply(item, ...describe(item));
    const onReact = (e) => react(peer, item, e);
    // Only messages with an id (step 12.5) can be answered: not 🔒SM2 texts, sensitive or older ones.
    const extras = item.mid ? { likes: reply.chips(item, me, onReact), onReply,
        onMenu: (anchor) => reply.openPicker(anchor, { mine: (item.likes || {})[me], onReact, onReply, onCopy: copy }) } : {};
    return look.messageNode({ item, body: item.text, copy, ...extras, quote: reply.quote(vault.data().history[peer] || [], item, describe, jumpTo),
        seal: { text: itemLabel(item), icon: item.via === "telegram" ? "plane" : "seal" }, onSeal: () => showProtection(item) });
}

// Who wrote a message and its first words, for quotes.
function describe(item) { return [item.dir === "out" ? "You" : current, String(item.text || "").slice(0, 140)]; }

// Draws one message again (its reactions changed).
function redraw(peer, item) {
    const node = peer === current ? [...$("thread").children].find((n) => n.sealedItem === item) : null;
    if (node) node.replaceWith(renderItem(item));
}

// A reaction is an ordinary encrypted message with its own number. The same emoji again takes it back.
let reacting = false;
async function react(peer, item, e) {
    if (reacting) return;
    reacting = true;
    try {
        const body = Message.react(item, (item.likes || {})[me] === e ? "" : e);
        const sent = await deliver(peer, JSON.stringify(body), { ...PLAIN, fmt: Message.FORMAT });
        if (!sent) return;
        const resp = await sent.request;
        if (!resp.ok) return toast("Reaction not sent. " + await readError(resp), "danger");
        Message.applyReaction(vault.data().history[peer] || [], body, me);
        vault.save();
        redraw(peer, item);
    } catch (err) {
        toast("Reaction not sent. Can't reach the server.", "danger");
    } finally { reacting = false; }
}

function itemLabel(item) {
    if (item.via === "telegram") return item.dir === "out" ? "Sealed for Telegram" : "Opened from Telegram";
    return item.dir === "out" ? "Sent encrypted" : "Encrypted";
}

function addNotice(peer, text, tone) {
    const item = { kind: "notice", tone: tone || "danger", text, ts: Date.now() };
    vault.addHistory(peer, item);
    vault.save();
    if (peer === current) place(renderItem(item), item.ts);
    else addUnread(peer);
    renderChatList();
}

// "How was this protected?"
function showProtection(item) {
    let env = null;
    try { env = JSON.parse(item.wire); } catch (e) { /* older entry */ }
    const header = env ? env.header : {};
    const ctBytes = env ? Math.floor(env.ciphertext.replace(/=+$/, "").length * 3 / 4) : 0;
    const sender = item.dir === "out" ? me : header.sender;
    const facts = [
        ["Message number", String(header.counter ?? "?")],
        ["Encryption", "ChaCha20-Poly1305 with a key made only for this message number"],
        ["Signed by", sender + "'s identity key (Ed25519)" + (item.dir === "in" ? ", signature checked" : "")],
        ["Route", item.via === "telegram" ? "Pasted through Telegram as a 🔒SM2 text. Telegram only saw the scrambled text." : "Through our server's inbox"],
        ["Replay check", item.dir === "in"
            ? (item.via === "telegram" ? "Accepted: this message number had never been opened before" : "Accepted: number was higher than any seen before")
            : "The receiver rejects this number if it ever arrives again"],
        ["Ciphertext", ctBytes + " bytes (your text padded to a 256-byte block, plus a 16-byte tamper-check tag; " +
            "older messages are not padded)"],
    ];
    $("protectFacts").replaceChildren(...facts.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })]));
    $("protectWire").textContent = env ? (item.via === "telegram" ? Sm2.encode(env) + "\n\n" : "") + JSON.stringify(env, null, 2) : "(not available for this message)";
    $("protectDialog").showModal();
}

// ======================================================================
// Sending
// ======================================================================
const PLAIN = { is_sensitive: false, ttl_seconds: null, one_time_view: false, require_passphrase: false };
let sensitive = false;
let forcedByDlp = false;

export function setSensitive(on) {
    sensitive = on;
    if (on) reply.clearReply();          // sensitive messages leave no trace, so they can't quote or be quoted
    $("sensitiveBtn").setAttribute("aria-pressed", String(on));
    $("options").hidden = !on;
    $("composer").classList.toggle("hushed", on);
}

export function onType() {
    const text = $("text");
    text.style.height = "auto";
    text.style.height = Math.min(text.scrollHeight, 140) + "px";
    $("sendBtn").classList.toggle("off", !text.value.trim());
    const scan = DLP.scan(text.value);
    $("dlp").hidden = !scan.detected;
    if (ws.isOpen()) {
        // Channels have no view-once messages yet, so sensitive data is blocked there (workspace.js send()).
        if (scan.detected) $("dlpText").textContent = "This looks like " + scan.reasons.join(", ") + ". It can't be posted in a channel: send it in a 1:1 chat as a sensitive message.";
        return;
    }
    if (scan.detected) {
        $("dlpText").textContent = "This looks like " + scan.reasons.join(", ") + ". It will be sent as a sensitive, view-once message.";
        setSensitive(true);
        $("oneTime").checked = true;
        forcedByDlp = true;
    } else if (forcedByDlp) {
        forcedByDlp = false;
    }
    $("sensitiveBtn").disabled = scan.detected;
    $("sensitiveOff").hidden = scan.detected;
}

// Empties the box and everything that depends on it (send button, height, warning).
export function clearText() {
    $("text").value = "";
    forcedByDlp = false;
    onType();
}

function selectedTtl() {
    const b = $("ttlChips").querySelector('[aria-pressed="true"]');
    return b ? parseInt(b.dataset.ttl, 10) : 60;
}

// Encrypts `value` for `peer` and signs it. Returns { header, env, envelope } or null (after telling the
// user why) when the peer's keys can't be used right now. Used for the server inbox and for 🔒SM2 texts.
async function sealFor(peer, value, flags, channel) {
    let p;
    try {
        p = await loadPeer(peer, true); // always re-check keys right before encrypting
    } catch (e) {
        toast(e.message, "danger");
        return null;
    }
    paintTrust();
    if (contactStatus(peer) === "changed" || contactStatus(peer) === "bad" || !p.shared) {
        toast("Not sent. " + peer + "'s key needs your review first.", "danger");
        return null;
    }

    // One counter per contact for both routes, so every message number (and so every message key) is used once.
    const d = vault.data();
    const counter = Math.max(d.out[peer] || 0, d.outFloor || 0) + 1;
    d.out[peer] = counter;
    vault.save();

    const header = {
        version: 2,
        sender: me,
        recipient: peer,
        counter,
        timestamp: Date.now(),
        is_sensitive: flags.is_sensitive,
        ttl_seconds: flags.ttl_seconds,
        one_time_view: flags.one_time_view,
        require_passphrase: flags.require_passphrase,
        pad: Crypto.PAD_TEXT, // step 11.4: the text is padded to 256-byte blocks, so the server can't see its exact length
    };
    if (flags.fmt) header.fmt = flags.fmt; // the text is a JSON body (message.js); signed like the rest of the header
    if (channel) header.channel = channel; // signed and authenticated like the rest of the header
    const messageKey = Crypto.deriveMessageKey(p.shared, counter);
    const envelope = Crypto.encryptEnvelope(myKeys.identity.privateKey, messageKey, value, header);
    Crypto.scrub(messageKey);
    const env = { header, nonce: envelope.nonceB64, ciphertext: envelope.ciphertextB64, signature: envelope.signatureB64 };
    return { header, env, envelope };
}

// Messages leave one at a time, in the order of their numbers. Otherwise a quick reaction could overtake the text before
// it, and the receiver would have to refuse that text as a replay. Channels (workspace.js) use the same line.
let line = Promise.resolve();
export function inOrder(job) {
    const run = line.then(job);
    line = run.catch(() => {});
    return run;
}

// Seals `value` for `peer` and posts it when it is its turn. Resolves as soon as the request is on its way:
// { sealed, wire, request }, or null if it could not be sealed (the user was told why).
function deliver(peer, value, flags) {
    return new Promise((ok, fail) => {
        inOrder(async () => {
            const sealed = await sealFor(peer, value, flags);
            if (!sealed) return ok(null);
            const wire = JSON.stringify(sealed.env);
            const request = api("/api/messages", {
                method: "POST",
                // No separate "sensitive" field for the server (the signed header in the payload is readable, though: see
                // THREAT_MODEL). The timer is sent because the server deletes expired messages.
                body: JSON.stringify({ recipient: peer, payload: wire, ttl_seconds: flags.ttl_seconds }),
            });
            ok({ sealed, wire, request });
            // Wait for the answer before the next one goes, but not for ever if the network hangs.
            await Promise.race([request.catch(() => {}), new Promise((r) => setTimeout(r, 20000))]);
        }).catch(fail);
    });
}

// A message that could not be sent goes back into its own chat's box (or that chat's draft).
export function putBack(key, text, target, wasSensitive) {
    if (openKey() === key && !$("text").value) {
        $("text").value = text;
        if (wasSensitive) setSensitive(true);
        reply.setTarget(target);
        onType();
    } else if (!drafts[key]) drafts[key] = { text, sensitive: !!wasSensitive };
}

export async function send() {
    if (ws.isOpen()) return ws.send();
    const textBox = $("text");
    const value = textBox.value.trim();
    const peer = current;
    if (!value || !peer) return;

    const isSensitive = sensitive || DLP.scan(value).detected;
    const ttl = isSensitive ? selectedTtl() : null;
    const mid = isSensitive ? undefined : Message.newId();
    const target = isSensitive ? null : reply.getTarget();
    const flags = {
        fmt: isSensitive ? undefined : Message.FORMAT,
        is_sensitive: isSensitive,
        ttl_seconds: ttl,
        one_time_view: isSensitive ? $("oneTime").checked : false,
        require_passphrase: isSensitive && $("askPass").checked,
    };

    // Clear the composer right away (a second Enter must not send it twice, and the user may open another chat now).
    clearText();
    reply.clearReply();
    setSensitive(false);
    let sent = null;
    try {
        sent = await deliver(peer, isSensitive ? value : JSON.stringify(Message.text(mid, value, target)), flags);
    } catch (e) {
        toast("Not sent. Try again.", "danger");
    }
    if (!sent) return putBack(peer, value, target, isSensitive);
    const { header, envelope } = sent.sealed;
    const { wire, request } = sent;
    const item = { dir: "out", text: value, mid, re: target ? target.mid : undefined, rh: target ? target.print : undefined, ts: header.timestamp, wire, sensitive: isSensitive };
    const failure = (resp) => (resp ? readError(resp) : "Can't reach the server.");

    if (current !== peer) {            // another chat was opened meanwhile: nothing to animate, never draw it there
        const resp = await request.catch(() => null);
        if (!resp || !resp.ok) { toast("Your message to " + peer + " was not sent. " + await failure(resp), "danger"); return putBack(peer, value, target, isSensitive); }
        keepSent(peer, item);
        if (current === peer) renderThread();
        return;
    }
    fresh = null;
    $("thread").querySelector(".new-line")?.remove();

    // Play the seal animation while the request is in flight.
    const words = el("span", { class: "words", text: value });
    const node = look.messageNode({ item: { dir: "out", ts: header.timestamp }, body: words, quote: reply.quote(vault.data().history[peer] || [], item, describe, jumpTo) });
    const bubble = node.querySelector(".bubble");
    const meta = node.querySelector(".meta");
    meta.append(el("span", { class: "spinner mini" }), el("span", { class: "sr-only", text: "Encrypting" }));
    bubble.classList.add("sealing");
    place(node, header.timestamp, true);

    const scrambled = envelope.ciphertextB64.slice(0, Math.max(16, Math.min(value.length + 12, 64)));
    await scramble(words, value, scrambled, 380);
    await sleep(200);

    let resp;
    try { resp = await request; } catch (e) { resp = null; }
    await scramble(words, scrambled, value, 260);
    bubble.classList.remove("sealing");

    if (!resp || !resp.ok) {
        const why = await failure(resp);
        meta.replaceChildren(icon("alert", "icon-sm"), el("span", { class: "failed", text: "Not sent. " + why }));
        node.classList.add("failed");
        return;
    }

    keepSent(peer, item);
    // Left this chat while it was sending: the message is drawn from the history when the chat is opened again.
    if (node.isConnected) node.replaceWith(renderItem(item)); else if (current === peer) renderThread();
    if (isSensitive) toast(peer + " can open it for a short time. It isn't kept here.");
}

function keepSent(peer, item) {
    if (item.sensitive) delete item.text; // sensitive text is never written to this device
    vault.addHistory(peer, item);
    vault.save();
    renderChatList();
}

// ======================================================================
// Receiving
// ======================================================================
async function poll() {
    if (polling || !me) return;
    polling = true;
    try {
        ticks += 1;
        if (current && ticks % KEY_REFRESH_TICKS === 0) {
            try { await loadPeer(current, true); paintTrust(); renderChatList(); } catch (e) { /* shown on send */ }
        }
        const resp = await api(`/api/messages/${encodeURIComponent(me)}`);
        if (!resp.ok) { setLive(false); return; }
        setLive(true);
        const { messages } = await resp.json();
        for (const m of messages) {
            if (!me) break;                       // signed out while we were working through the list
            const id = m.id + "@" + m.created_at;
            if (vault.isProcessed(id)) continue;
            // One damaged message must never hold up the ones behind it.
            try { await handleIncoming(m, id); } catch (e) { console.warn("A message could not be handled and was skipped."); }
        }
    } catch (e) {
        setLive(false);
    } finally {
        polling = false;
    }
}

function setLive(ok) {
    $("liveBar").hidden = ok;            // silent while everything works
    $("liveDot").classList.toggle("off", !ok);
    $("liveText").textContent = ok ? "" : "Can't reach the server, retrying";
}

function deleteFromServer(m) {
    api(`/api/messages/${m.id}`, { method: "DELETE" }).catch(() => {});
}

// Store first, delete second: the server copy is removed only after the message is safely
// written to this device. If saving fails, the message stays on the server and is tried again.
function done(m, id) {
    vault.markProcessed(id);
    if (vault.flush()) deleteFromServer(m);
}

// When Bob signs in on a NEW browser, that browser publishes new keys and Alice's next message is locked to them. Bob's OLD
// browser, if still open, can't read it: it must not call that a tamper failure and delete it from the server, because the
// new browser would then never get it. Before dropping an unreadable message, ask the server which keys are published for
// this account; if they are not ours, another browser took over: stop here and leave the message where it is.
async function takenOverByAnotherBrowser() {
    try {
        const r = await api(`/api/keys/${encodeURIComponent(me)}`);
        if (!r.ok) return false;
        const published = await r.json();
        if (published.identity_pubkey === myKeys.identity.publicKeyB64) return false;
    } catch (e) {
        return false;
    }
    if (!takenOverSignalled) {
        takenOverSignalled = true;
        window.dispatchEvent(new CustomEvent("sm-taken-over"));
    }
    return true;
}

const reactedAt = {};             // at most one "reacted" message on screen per person every 10 s
async function handleIncoming(m, id) {
    if (!me) return;
    const sender = m.sender; // set by the server from the sender's session, so it can't be faked
    if (Message.badName(sender)) return done(m, id);
    let env;
    try { env = JSON.parse(m.payload); } catch (e) { env = null; }
    if (!env || !env.header || env.header.version !== 2) {
        addNotice(sender, "Dropped a message from " + sender + " that wasn't in the encrypted format.");
        return done(m, id);
    }
    const header = env.header;
    if (header.channel) {
        // A 🔒SM2 text is meant to be pasted from Telegram, never delivered by the server.
        addNotice(sender, "Dropped a message from " + sender + " that was made for Telegram, not for this inbox.");
        return done(m, id);
    }
    if (header.sender !== sender || header.recipient !== me) {
        addNotice(sender, "Dropped a message whose sender or recipient didn't match its envelope.");
        return done(m, id);
    }

    if (header.fmt !== undefined && (header.fmt !== Message.FORMAT || header.is_sensitive)) {
        addNotice(sender, "Dropped a message from " + sender + " in a format this app doesn't know.");
        return done(m, id);
    }

    let p;
    try { p = await loadPeer(sender, !peers[sender]); } catch (e) { return; }
    const status = contactStatus(sender);
    if (status === "changed") {
        // Hold it: don't decrypt with keys we haven't approved. It stays on the server until review.
        if (!vault.data().unread[sender]) { vault.data().unread[sender] = 1; vault.save(); renderChatList(); }
        if (current === sender) paintTrust();
        return;
    }
    if (status === "bad" || !p.shared) {
        addNotice(sender, "Dropped a message from " + sender + " because their keys failed the signature check.");
        return done(m, id);
    }

    // Replay check: every message number may be used only once and must go up.
    const seen = vault.data().seen[sender] || 0;
    if (!Message.validNumber(header.counter)) {
        addNotice(sender, "Dropped a message from " + sender + " with a message number that isn't valid.");
        return done(m, id);
    }
    if (!Message.isNew(header.counter, seen)) {
        addNotice(sender, "Blocked a replayed message from " + sender + " (message number " + header.counter + " was already used).");
        return done(m, id);
    }

    const messageKey = Crypto.deriveMessageKey(p.shared, header.counter);

    if (header.is_sensitive) {
        const ageSec = (Date.now() - header.timestamp) / 1000;
        if (header.ttl_seconds && ageSec > header.ttl_seconds) {
            Crypto.scrub(messageKey);
            addNotice(sender, "A sensitive message from " + sender + " expired before you opened it.", "neutral");
            vault.data().seen[sender] = header.counter;
            return done(m, id);
        }
        // Check signature + tag now (so tampering is caught at once), but keep the text hidden until "Reveal".
        let plaintext;
        try {
            plaintext = Crypto.decryptEnvelope(p.bundle.identity_pubkey, messageKey, env.nonce, env.ciphertext, header, env.signature);
        } catch (e) {
            Crypto.scrub(messageKey);
            if (await takenOverByAnotherBrowser()) return;      // not ours to delete (see above)
            addNotice(sender, "A message from " + sender + " failed its tamper check and was dropped.");
            return done(m, id);
        }
        Crypto.scrub(messageKey);
        vault.data().seen[sender] = header.counter;
        const item = { dir: "in", sensitive: true, ts: header.timestamp };
        vault.addHistory(sender, item);
        vault.markProcessed(id);
        if (!vault.flush()) return;
        addSecretCard(sender, m, header, plaintext, item);
        return;
    }

    let plaintext;
    try {
        plaintext = Crypto.decryptEnvelope(p.bundle.identity_pubkey, messageKey, env.nonce, env.ciphertext, header, env.signature);
    } catch (e) {
        if (await takenOverByAnotherBrowser()) return;          // not ours to delete (see above)
        addNotice(sender, "A message from " + sender + " failed its tamper check and was dropped.");
        return done(m, id);
    } finally {
        Crypto.scrub(messageKey);
    }

    vault.data().seen[sender] = header.counter;
    let body = { text: plaintext };                              // no fmt: a plain text from before step 12.5
    if (header.fmt) {
        const items = vault.data().history[sender] || [];
        body = Message.parse(plaintext);
        if (!body || Message.find(items, body.mid)) {
            addNotice(sender, "Dropped a message from " + sender + (body ? ": it reused the id of an earlier message." : " in a format this app doesn't know."));
            return done(m, id);
        }
        if (body.t === "react") {
            const item = Message.applyReaction(items, body, sender);  // the name comes from the checked signature
            done(m, id);
            if (item) redraw(sender, item);
            if (item && body.e && sender !== current && Date.now() - (reactedAt[sender] || 0) > 10000) {
                reactedAt[sender] = Date.now();
                toast(sender + " reacted " + body.e);
            }
            return;
        }
    }
    const item = { dir: "in", text: body.text, mid: body.mid, re: body.re, rh: body.rh, ts: header.timestamp, wire: m.payload };
    vault.addHistory(sender, item);
    if (sender !== current) addUnread(sender);
    done(m, id);
    if (sender === current) place(renderItem(item), item.ts);
    renderChatList();
}

// ---------- sensitive message card ----------
function addSecretCard(sender, m, header, plaintext, item) {
    const total = Math.max(1, Math.round(header.ttl_seconds - (Date.now() - header.timestamp) / 1000));
    let left = total;
    let windowTotal = total;
    const C = 2 * Math.PI * 14;
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    const track = document.createElementNS(ns, "circle");
    const arc = document.createElementNS(ns, "circle");
    for (const c of [track, arc]) { c.setAttribute("cx", "17"); c.setAttribute("cy", "17"); c.setAttribute("r", "14"); }
    track.setAttribute("class", "track");
    arc.setAttribute("class", "left");
    arc.style.strokeDasharray = String(C);
    svg.append(track, arc);
    const ringLabel = el("span", { text: String(left) });

    const rules = [header.one_time_view ? "View once." : "Disappears on its timer.", header.require_passphrase ? "Asks for your password." : ""].join(" ").trim();
    const textBox = el("div", { class: "secret-text veiled cipher", text: noise(Math.min(60, plaintext.length + 10)) });
    const reveal = el("button", { class: "btn btn-primary" }, icon("eye", "icon-sm"), el("span", { text: "Reveal" }));
    const burnBtn = el("button", { class: "btn btn-quiet" }, icon("flame", "icon-sm"), el("span", { text: "Burn now" }));
    const card = el("div", { class: "secret" },
        el("div", { class: "secret-head" },
            el("div", { class: "ring", "aria-label": "Seconds left" }, svg, ringLabel),
            el("div", { class: "title" }, el("span", { text: "Sensitive message" }), el("span", { class: "sub", text: rules }))),
        el("div", { class: "secret-body" }, textBox, el("div", { class: "secret-actions" }, reveal, burnBtn)));
    const wrap = el("div", { class: "msg in" }, card);
    wrap.sealedItem = item;

    (liveSecrets[sender] || (liveSecrets[sender] = [])).push(wrap);
    if (sender === current) place(wrap, item.ts);
    else {
        addUnread(sender);
        vault.save();
    }
    renderChatList();

    let secret = plaintext;
    let burned = false;
    let removed = false;
    const removeOnce = () => { if (!removed) { removed = true; deleteFromServer(m); } };
    const tick = () => {
        left -= 1;
        ringLabel.textContent = String(Math.max(0, left));
        arc.style.strokeDashoffset = String(C * (1 - Math.max(0, left) / windowTotal));
        if (left <= 0) burn("Expired");
    };
    let timer = setInterval(tick, 1000);

    async function burn(why) {
        if (burned) return;
        burned = true;
        clearInterval(timer);
        secret = null; // drop our only reference to the text
        removeOnce();
        card.classList.add("burning");
        await sleep(700);
        card.classList.add("gone");
        await sleep(420);
        const list = liveSecrets[sender] || [];
        liveSecrets[sender] = list.filter((x) => x !== wrap);
        const notice = el("div", { class: "notice neutral" }, icon("flame", "icon-sm"),
            el("span", { text: why + ": the sensitive message was destroyed and its key wiped." }));
        if (wrap.isConnected) wrap.replaceWith(notice);
    }
    burnBtn.addEventListener("click", () => burn("Burned"));
    reveal.addEventListener("click", async () => {
        if (header.require_passphrase) {
            const ok = await askPassword(async (pw) => vault.checkPassword(pw));
            if (!ok || burned) return;
        }
        reveal.disabled = true;
        if (header.one_time_view) removeOnce();
        textBox.classList.remove("veiled");
        await scramble(textBox, textBox.textContent, secret || "", 600);
        textBox.classList.remove("cipher");
        clearInterval(timer);
        left = Math.min(left, READ_WINDOW_SECONDS);
        windowTotal = left;
        arc.style.stroke = "var(--danger)";
        arc.style.strokeDashoffset = "0";
        timer = setInterval(tick, 1000);
    });
}

// ======================================================================
// Telegram: seal a message as a 🔒SM2 text, and open one that was pasted
// ======================================================================
export async function sealForTelegram() {
    if (ws.isOpen()) return;
    const textBox = $("text");
    const value = textBox.value.trim();
    const peer = current;
    if (!peer) return;
    if (!value) { toast("Write the message first, then seal it for Telegram."); textBox.focus(); return; }
    if (sensitive || DLP.scan(value).detected) {
        toast("Sensitive messages can't go through Telegram, because a pasted text can't disappear. Send it here instead.", "danger");
        return;
    }
    if (value.length > Sm2.MAX_TEXT_CHARS) {
        toast("Too long for one Telegram message. Keep it under " + Sm2.MAX_TEXT_CHARS + " characters.", "danger");
        return;
    }
    const sealed = await sealFor(peer, value, PLAIN, Sm2.CHANNEL);
    if (!sealed) return;
    const text = Sm2.encode(sealed.env);
    if (text.length > Sm2.MAX_SEALED_CHARS) { toast("Too long for one Telegram message. Shorten it.", "danger"); return; }

    const item = { dir: "out", text: value, ts: sealed.header.timestamp, wire: JSON.stringify(sealed.env), via: "telegram" };
    vault.addHistory(peer, item);
    vault.save();
    clearText();
    renderThread();
    renderChatList();
    showSealed(peer, text);
}

function showSealed(peer, text) {
    $("sealPeer").textContent = peer;
    $("sealOut").textContent = text;
    $("sealShare").hidden = !shareHandler;
    $("sealCopy").onclick = async () => {
        try { await navigator.clipboard.writeText(text); toast("Copied. Paste it into your Telegram chat with " + peer + "."); }
        catch (e) { selectText($("sealOut")); toast("Select the text and copy it by hand."); }
    };
    $("sealShare").onclick = async () => {
        try { await shareHandler(text); } catch (e) { toast(e.message || "Couldn't share. Use Copy instead.", "danger"); }
    };
    $("sealDialog").showModal();
}

function selectText(node) {
    const r = document.createRange();
    r.selectNodeContents(node);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(r);
}

// Opens the "paste a 🔒SM2 message" dialog, optionally filled in (for example from the bot's Decrypt button).
export function promptOpen(prefill) {
    $("openInput").value = prefill || "";
    setOpenHint("");
    $("openDialog").showModal();
    if (prefill) openPasted(); else $("openInput").focus();
}

function setOpenHint(text, tone) {
    $("openHint").textContent = text;
    $("openHint").className = "field-hint" + (tone ? " hint-" + tone : "");
}

async function openPasted() {
    $("openGo").disabled = true;
    try {
        const r = await openSm2($("openInput").value);
        setOpenHint(r.text, r.ok ? "ok" : "danger");
        if (r.ok) { $("openDialog").close(); toast(r.text); }
        if (r.peer && (r.ok || r.review)) {
            if (r.review) $("openDialog").close();
            await openChat(r.peer);
        }
    } finally {
        $("openGo").disabled = false;
    }
}

const SM2_MAX_AGE_MS = 30 * 24 * 3600 * 1000;    // 🔒SM2 texts older than this are refused (see the age check)
const SM2_CLOCK_SLACK_MS = 60 * 60 * 1000;        // the sender's clock may be up to an hour ahead of ours
const SM2_MAX_REMEMBERED = 5000;                  // opened numbers kept per contact (30 days of them, normally)

// Runs every check on a pasted 🔒SM2 message, then decrypts it into the chat history.
// Returns { ok, text, peer?, review? }. Never shows text that failed a check.
export async function openSm2(pasted) {
    let env;
    try { env = Sm2.decode(pasted); } catch (e) { return { ok: false, text: e.message }; }
    const header = env.header;
    if (header.sender === me) return { ok: false, text: "This is a message you sealed for " + header.recipient + ". It's already in your chat with them." };
    if (header.recipient !== me) return { ok: false, text: "This message was sealed for " + header.recipient + ", not for you. Only they can open it." };
    const sender = header.sender;
    if (typeof sender !== "string" || !/^[a-z0-9_-]{1,50}$/.test(sender)) return { ok: false, text: "The sender name in this message is not valid." };

    let p;
    try { p = await loadPeer(sender, true); } catch (e) { return { ok: false, text: e.message }; }
    const status = contactStatus(sender);
    if (status === "changed") return { ok: false, review: true, peer: sender, text: sender + "'s security key changed. Review it in your chat with " + sender + ", then open the message again." };
    if (status === "bad" || !p.shared) return { ok: false, text: sender + "'s keys failed the signature check, so the message wasn't opened." };

    if (!Message.validNumber(header.counter)) return { ok: false, text: "The message number is not valid." };

    // 1. Tamper check first (signature + Poly1305 tag), so a changed copy is reported as tampered.
    const messageKey = Crypto.deriveMessageKey(p.shared, header.counter);
    let plaintext;
    try {
        plaintext = Crypto.decryptEnvelope(p.bundle.identity_pubkey, messageKey, env.nonce, env.ciphertext, header, env.signature);
    } catch (e) {
        return { ok: false, text: "This message failed its tamper check: someone changed it after " + sender + " sealed it. It wasn't opened." };
    } finally {
        Crypto.scrub(messageKey);
    }

    // 2. Age check: 🔒SM2 texts stay in Telegram history for ever, so a very old genuine one could be forwarded again
    //    later, after this device forgot it had opened it. The time is in the signed header (checked above).
    const now = Date.now();
    if (!Number.isFinite(header.timestamp) || header.timestamp < now - SM2_MAX_AGE_MS) {
        plaintext = null;
        return { ok: false, text: "This message is older than 30 days, so it wasn't opened: an old copy could be a replay. Ask " + sender + " to send it again." };
    }
    if (header.timestamp > now + SM2_CLOCK_SLACK_MS) {
        plaintext = null;
        return { ok: false, text: "This message is dated in the future. Check this device's clock, then try again." };
    }

    // 3. Replay check: Telegram messages can be opened in any order, so we remember every number opened in the last
    //    30 days (with its time). Older ones are refused by the age check, so forgetting them is safe. If one contact
    //    ever has more than SM2_MAX_REMEMBERED, the oldest are dropped and anything not newer than them is refused.
    const d = vault.data();
    const opened = (d.tgSeen[sender] || []).map((e) => (Array.isArray(e) ? e : [e, now]));   // old vaults: numbers only
    const floors = d.tgFloor || (d.tgFloor = {});
    if (opened.some((e) => e[0] === header.counter) || header.timestamp <= (floors[sender] || 0)) {
        plaintext = null; // a genuine copy, but not new: don't show it again as if it were
        return { ok: false, text: "Replay blocked: you already opened message number " + header.counter + " from " + sender + ". A copy can't be accepted twice." };
    }
    opened.push([header.counter, header.timestamp]);
    let kept = opened.filter((e) => e[1] >= now - SM2_MAX_AGE_MS);
    if (kept.length > SM2_MAX_REMEMBERED) {
        kept.sort((x, y) => x[1] - y[1]);
        const dropped = kept.splice(0, kept.length - SM2_MAX_REMEMBERED);
        floors[sender] = Math.max(floors[sender] || 0, ...dropped.map((e) => e[1]));
    }
    d.tgSeen[sender] = kept;
    vault.addHistory(sender, { dir: "in", text: plaintext, ts: header.timestamp, wire: JSON.stringify(env), via: "telegram" });
    vault.save();
    return { ok: true, peer: sender, text: "Opened message " + header.counter + " from " + sender + "." };
}

// ======================================================================
// New chat search
// ======================================================================
async function findPeople(q) {
    if (Date.now() - usersCache.at > 15000) {
        const resp = await api("/api/users");
        if (resp.ok) usersCache = { at: Date.now(), list: await resp.json() };
    }
    return usersCache.list.filter((u) => u.includes(q) && u !== me && !Message.badName(u));
}

function personRow(name, note, onOpen) {
    return el("button", { type: "button", class: "set", onclick: onOpen }, look.avatar(name),
        el("span", {}, el("span", { text: name }), note ? el("small", { text: note }) : null));
}

// The text around a match, with the match itself marked. Built from text nodes only.
function snippet(text, q) {
    const at = text.toLowerCase().indexOf(q);
    const from = Math.max(0, at - 18);
    return el("small", {}, (from ? "…" : "") + text.slice(from, at), el("mark", { text: text.slice(at, at + q.length) }), text.slice(at + q.length, at + q.length + 60));
}

// Looks in your chats and the messages kept on this device first (nothing is sent for that), then for usernames.
export async function search(query) {
    const box = $("searchResults");
    const q = query.trim().toLowerCase();
    if (!q) return clearSearch();
    const d = vault.data();
    const head = (text) => el("p", { class: "list-part", text });
    const out = [];
    const chats = [...chatNames().map((n) => ({ key: n, title: n, open: () => openChat(n) })), ...ws.channelRows().map((c) => ({ key: c.key, title: c.title, group: true, open: c.open }))];
    const named = chats.filter((c) => c.title.toLowerCase().includes(q)).slice(0, 8);
    if (named.length) {
        out.push(head("Chats"), ...named.map((c) => el("button", { type: "button", class: "set", onclick: c.open }, look.avatar(c.title, c.group), el("span", {}, el("span", { text: c.title })))));
    }
    const hits = q.length < 2 ? [] : chats.flatMap((c) => (d.history[c.key] || []).filter((i) => typeof i.text === "string" && i.kind !== "notice" && i.text.toLowerCase().includes(q)).map((item) => ({ c, item })));
    hits.sort((a, b) => b.item.ts - a.item.ts);
    const messages = hits.slice(0, 12).map(({ c, item }) => el("button", { type: "button", class: "set", onclick: async () => { const opening = c.open(); jumpTo(item); await opening; } },
        look.avatar(c.title, c.group), el("span", {}, el("span", { text: c.title }), snippet(item.text, q)), el("time", { text: shortWhen(item.ts) })));
    if (messages.length) messages.unshift(head("Messages on this device"));
    const paint = (people) => { box.replaceChildren(...out, ...people, ...messages); };
    paint([]);
    box.hidden = false;
    $("lists").hidden = true;
    const known = new Set(chatNames());
    const people = (await findPeople(q)).filter((u) => !known.has(u)).slice(0, 8);
    if ($("search").value.trim().toLowerCase() !== q) return;      // typed on in the meantime
    paint(people.length ? [head("Start a new chat"), ...people.map((u) => personRow(u, null, () => openChat(u)))] : []);
    if (!box.childElementCount) box.replaceChildren(el("p", { class: "list-empty", text: "Nothing found for “" + q + "”. Usernames are exact: ask for the spelling." }));
}

function clearSearch() {
    $("search").value = "";
    $("searchResults").hidden = true;
    $("searchResults").replaceChildren();
    $("lists").hidden = false;
}

export function jumpTo(item) {
    const node = [...$("thread").children].find((n) => n.sealedItem === item);
    if (!node) return;
    node.scrollIntoView({ block: "center" });
    node.classList.add("jump");
    setTimeout(() => node.classList.remove("jump"), 1200);
}

// ---------- new chat ----------
function newChat() {
    $("newUser").value = "";
    $("newPeople").replaceChildren();
    $("newDialog").showModal();
    $("newUser").focus();
}

async function fillNewPeople() {
    const q = $("newUser").value.trim().toLowerCase();
    const people = q ? (await findPeople(q)).slice(0, 8) : [];
    if ($("newUser").value.trim().toLowerCase() !== q) return;
    $("newPeople").replaceChildren(...(people.length ? people.map((u) => personRow(u, null, () => { $("newDialog").close(); openChat(u); }))
        : q ? [el("p", { class: "list-empty", text: "No one called “" + q + "”. Ask them for the exact spelling." })] : []));
}

// ======================================================================
// Wiring that only needs to happen once
// ======================================================================
export function wire() {
    $("text").addEventListener("input", onType);
    $("text").addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
    });
    $("sendBtn").addEventListener("click", send);
    $("sensitiveBtn").addEventListener("click", () => { closePopups(); setSensitive(!sensitive); focusText(); });
    $("sensitiveOff").addEventListener("click", () => { setSensitive(false); focusText(); });
    // The + menu and the emoji panel: one open at a time, closed by a click elsewhere or Escape.
    const popup = (button, menu) => $(button).addEventListener("click", () => {
        const open = $(menu).hidden;
        closePopups();
        $(menu).hidden = !open;
        $(button).setAttribute("aria-expanded", String(open));
    });
    popup("moreBtn", "moreMenu");
    popup("faceBtn", "faces");
    $("faces").append(..."😀 😂 🥲 😍 😎 🤔 😴 😭 😅 🙌 👍 👎 👏 🙏 💪 👀 ❤️ 💯 🎉 🔥 ☕ 📚 💻 ✨".split(" ").map((face) =>
        el("button", { type: "button", text: face, onclick: () => { const t = $("text"); t.setRangeText(face, t.selectionStart, t.selectionEnd, "end"); onType(); t.focus(); } })));
    document.addEventListener("click", (e) => { if (!e.target.closest(".menu, .faces, .row-menu, .picker, .acts, #moreBtn, #faceBtn")) closePopups(); });
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") { closePopups(); if (!document.querySelector("dialog[open]")) reply.clearReply(); }
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && me) { e.preventDefault(); $("search").focus(); }
    });
    // Side panels: the close button, or a click beside the panel.
    for (const dlg of document.querySelectorAll("dialog.side")) {
        dlg.addEventListener("click", (e) => { if (e.target === dlg || e.target.closest("[data-close]")) dlg.close(); });
    }
    $("filters").addEventListener("click", (e) => {
        const b = e.target.closest("button");
        if (b) { setFilter(b.dataset.filter); renderChatList(); }
    });
    for (const id of ["newChatBtn", "fabBtn", "emptyNewBtn"]) $(id).addEventListener("click", newChat);
    $("newUser").addEventListener("input", () => fillNewPeople().catch(() => {}));
    $("newUser").addEventListener("keydown", (e) => { if (e.key === "Enter") $("newPeople").querySelector("button")?.click(); });
    $("newWsBtn").addEventListener("click", () => { $("newDialog").close(); $("wsNewBtn").click(); });
    $("newJoinBtn").addEventListener("click", () => { $("newDialog").close(); $("wsJoinBtn").click(); });
    $("youBtn").addEventListener("click", () => $("youDialog").showModal());
    $("peerBox").addEventListener("click", (e) => { if (!e.target.closest("#trustChip")) $("trustChip").click(); });
    $("downBtn").addEventListener("click", () => $("thread").scrollTo({ top: $("thread").scrollHeight, behavior: reduceMotion ? "auto" : "smooth" }));
    $("thread").addEventListener("scroll", () => { const t = $("thread"); $("downBtn").hidden = t.scrollHeight - t.scrollTop - t.clientHeight < 160; });
    $("ttlChips").addEventListener("click", (e) => {
        const b = e.target.closest("button");
        if (!b) return;
        for (const c of $("ttlChips").children) c.setAttribute("aria-pressed", String(c === b));
    });
    $("trustChip").addEventListener("click", () => ws.isOpen() ? ws.chipClick() : openSafety(contactStatus(current) === "changed"));
    $("safetyConfirm").addEventListener("click", confirmSafety);
    $("safetyLater").addEventListener("click", () => $("safetyDialog").close());
    $("protectClose").addEventListener("click", () => $("protectDialog").close());
    $("sealBtn").addEventListener("click", () => { closePopups(); sealForTelegram(); });
    $("sealClose").addEventListener("click", () => $("sealDialog").close());
    $("openSm2Btn").addEventListener("click", () => promptOpen(""));
    $("openCancel").addEventListener("click", () => $("openDialog").close());
    $("openForm").addEventListener("submit", (e) => { e.preventDefault(); openPasted(); });
    $("openGo").addEventListener("click", openPasted);
    $("backBtn").addEventListener("click", () => $("appScreen").classList.remove("chat-open"));
    ws.wire();
    reply.wire();
    // The curtain needs a sender's PUBLIC identity key for its honest "try to open it" attempt.
    curtain.wire((name) => {
        if (name === me) return myKeys.identity.publicKeyB64;
        const c = vault.data().contacts[name];
        return c ? c.identity : "";
    });
    let searchTimer = null;
    $("search").addEventListener("input", () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(() => search($("search").value).catch(() => {}), 120);
    });
    $("search").addEventListener("keydown", (e) => {
        if (e.key === "Escape") clearSearch();
        if (e.key === "Enter") { const first = $("searchResults").querySelector("button"); if (first) first.click(); }
    });
    // Browsers slow down timers in background tabs; check straight away when the tab is back.
    document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });
    window.addEventListener("focus", () => poll());
}

// Called by workspace.js when a channel takes over the conversation pane.
export function leaveForChannel() {
    keepDraft();
    current = null;
    clearSearch();
    setSensitive(false);                 // channels have no sensitive messages: never carry the toggle over
    $("bannerSlot").replaceChildren();
    $("composer").classList.remove("blocked");
    $("text").disabled = false;
    $("text").placeholder = "Message";
    renderChatList();
}
