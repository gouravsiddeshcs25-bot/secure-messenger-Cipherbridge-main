// Workspaces and channels (step 11): "encrypted Slack for colleges".
//
// How it stays end-to-end encrypted:
// - A channel message is encrypted separately for every member with the SAME pairwise keys as 1:1 chats
//   ("fan-out"), but with its own key context (Crypto.deriveGroupMessageKey) and its own counters
//   (vault gout/gseen), so 1:1 chats are not affected at all.
// - Who is in a workspace or channel comes from a member list ("roster") SIGNED by the admin's identity key.
//   We only encrypt for people in a roster that passes Crypto.verifyRoster with the admin key WE pinned, and
//   only if the keys the server gives us match the keys in that signed roster. If the server adds itself,
//   adds someone else, swaps a member's key or rolls the list back, the app notices and stops using the list.
// - The admin key is pinned without trusting the server: the invite code carries a tag of the admin's key
//   (code.tag), or the member verified the admin's safety number. If the server later names a different
//   admin or key, the workspace is blocked.
// - Workspace and channel names are encrypted with a workspace key that the admin hands to each approved
//   member inside the signed roster (sealed box to the member's exchange key). The server stores ciphertext.
// - The server's channel-message table has no sender column. The sender's name is in the signed envelope
//   header, which the server can still read at upload time (sealed sender, step 11.5, would hide it).
// Limits: the workspace key isn't changed when someone is removed (they keep the names they already saw);
// a server can still freeze or withhold member lists and messages, and sees who is in which channel.

import { $, el, icon, toast, confirmDialog } from "./dom.js";
import { api, readError } from "./api.js";
import * as vault from "./vault.js";
import * as chat from "./chat.js";
import * as look from "./look.js";
import * as curtain from "./curtain.js";
import * as reply from "./reply.js";

const POLL_MS = 2500;
const REFRESH_MS = 15000;
const WS_NAME = "ws-name";        // associated data for encrypted names
const CH_NAME = "ch-name";
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;   // the server makes ids like this; anything else is refused
// Plain file size cap. Padded to 64 KB blocks this is at most 10 MB, plus 40 bytes of nonce and tag, which fits the
// server's limit (10 MB + 4 KB). Keep the 1 KB margin: a file of exactly 10 MB would pad to one block more.
const MAX_FILE = 10 * 1024 * 1024 - 1024;
const SHOWABLE = ["image/png", "image/jpeg", "image/gif", "image/webp"];   // shown with a watermark; no SVG
// Channels share only files that can carry the viewer's name: images (stamped on screen) and PDFs (stamped on every page
// before they are saved). Anything else is refused when sending AND when opening, so a modified app can't slip one in.
const PDF_MIME = "application/pdf";
const isPdf = (f) => f.mime === PDF_MIME && /\.pdf$/i.test(f.name);
const ALLOWED_TEXT = "Channels share images (PNG, JPEG, GIF, WebP) and PDFs only, so every copy can carry the viewer's name.";
const KEEP_WIRES = 50;            // sealed copies kept per channel for the server-side view (localStorage is small)
const MAX_WIRE = 8000;
const enc = (x) => encodeURIComponent(String(x));   // every id that goes into a URL

let me = null;
let myKeys = null;
let spaces = {};        // ws id -> { id, admin, role, nameEnc, name, key, roster, status, note, pending: [], channels: { ch id -> channel } }
let fresh = null;       // { id, n }: how many messages were new when this channel was opened
let openCh = null;      // id of the channel shown in the conversation pane, or null
let pollTimer = null;
let refreshTimer = null;
let polling = false;
let refreshing = null;
let pollRefreshed = false;   // an unknown channel id triggers at most one reload per poll

// ======================================================================
// Start / stop (called by chat.js)
// ======================================================================
export function start(username, keys) {
    me = username;
    myKeys = keys;
    spaces = {};
    openCh = null;
    renderList();
    refresh().then(poll);
    pollTimer = setInterval(poll, POLL_MS);
    refreshTimer = setInterval(() => refresh(), REFRESH_MS);
}

export function stop() {
    clearInterval(pollTimer);
    clearInterval(refreshTimer);
    pollTimer = refreshTimer = null;
    for (const w of Object.values(spaces)) if (w.key) Crypto.scrub(w.key);
    spaces = {};
    openCh = null;
    me = myKeys = null;
    fresh = null;
    $("wsList").replaceChildren();
}

export function isOpen() { return openCh !== null; }
export function openKey() { return openCh === null ? null : convoId(openCh); }   // key of the open channel (drafts)

function d() { return vault.data(); }
function allChannels() { return Object.values(spaces).flatMap((w) => Object.values(w.channels)); }
function findChannel(id) { return allChannels().find((c) => c.id === id) || null; }
function convoId(chId) { return "#" + chId; }   // history key; usernames can't contain "#"

// ======================================================================
// Loading workspaces, checking signed member lists
// ======================================================================

function wsRecord(wsId) {
    return d().ws[wsId] || (d().ws[wsId] = { rv: 0, rh: null, ch: {} });
}

// The admin identity key for a workspace, pinned on this device. The server's word alone is never enough:
//  - our own workspace: our own key;
//  - otherwise the admin's key must match the tag from the invite code we typed (code.tag), or the admin's
//    safety number must be verified by hand. After that the (admin, key) pair is pinned; any change blocks.
async function trustedAdminKey(w) {
    const rec = wsRecord(w.id);
    let key;
    if (w.admin === me) {
        key = myKeys.identity.publicKeyB64;
    } else {
        await chat.loadPeer(w.admin, true);
        const status = chat.contactStatus(w.admin);
        if (status === "changed" || status === "bad") throw new Error("ADMIN_KEY_CHANGED");
        key = d().contacts[w.admin].identity;
    }
    if (rec.adminIdentity) {
        if (rec.admin !== w.admin || rec.adminIdentity !== key) throw new Error("ADMIN_SWAPPED");
        return key;
    }
    const confirmed = w.admin === me
        || (rec.pin && Crypto.keyTag(key) === rec.pin)
        || chat.contactStatus(w.admin) === "verified";
    if (!confirmed) throw new Error(rec.pin ? "ADMIN_SWAPPED" : "ADMIN_UNCONFIRMED");
    rec.admin = w.admin;
    rec.adminIdentity = key;
    vault.save();
    return key;
}

// Remembers the newest roster version (and its fingerprint) we have seen. Refuses an older version
// (rollback) and a different list with the same version number.
function checkVersion(wsId, chId, version, text) {
    const rec = wsRecord(wsId);
    const old = chId ? (typeof rec.ch[chId] === "object" ? rec.ch[chId] : { v: 0, h: null }) : { v: rec.rv, h: rec.rh };
    const h = Crypto.hashText(text);
    if (version < old.v) throw new Error("ROSTER_ROLLBACK: the server sent an older member list than one we already saw.");
    if (version === old.v && old.h && old.h !== h) throw new Error("ROSTER_FORKED: two different member lists with the same version.");
    if (version > old.v || !old.h) {
        if (chId) rec.ch[chId] = { v: version, h }; else { rec.rv = version; rec.rh = h; }
        vault.save();
    }
}

// Always loads fresh data. If a refresh is already running, this one starts right after it,
// so a caller never gets results fetched before its own change (e.g. right after approving someone).
export function refresh() {
    if (!me) return Promise.resolve();
    const run = (refreshing || Promise.resolve()).then(() => (me ? doRefresh() : null)).catch(() => {});
    refreshing = run;
    run.finally(() => { if (refreshing === run) refreshing = null; });
    return run;
}

async function doRefresh() {
    const resp = await api("/api/ws");
    if (!resp.ok) return;
    const { workspaces } = await resp.json();
    const next = {};
    for (const w of workspaces) {
        if (!ID_RE.test(String(w.id))) continue;
        const old = spaces[w.id];
        const entry = { id: w.id, admin: w.admin, role: w.role, nameEnc: w.name_enc, name: old ? old.name : null,
            key: old ? old.key : null, roster: null, status: "ok", note: "", pending: [], channels: {} };
        next[w.id] = entry;
        try {
            await loadWorkspace(entry);
        } catch (e) {
            entry.status = "bad";
            entry.note = problemText(e);
        }
    }
    for (const [id, w] of Object.entries(spaces)) if (!next[id] && w.key) Crypto.scrub(w.key);
    spaces = next;
    if (openCh && !findChannel(openCh)) {
        close();
        $("convoMain").hidden = true;
        $("convoEmpty").hidden = false;
        toast("You are no longer in that channel.");
    }
    renderList();
    if (openCh) paintHeader();
}

function problemText(e) {
    const m = String(e && e.message || e);
    if (m.startsWith("ADMIN_KEY_CHANGED")) return "The admin's security key changed. Review it in your chat with the admin.";
    if (m.startsWith("ADMIN_SWAPPED")) return "The server now names a different admin or admin key than the one you confirmed. Blocked.";
    if (m.startsWith("ADMIN_UNCONFIRMED")) return "Confirm the admin first: join again with the full invite code, or verify your safety number with the admin.";
    if (m.startsWith("ROSTER_FORKED")) return "The server sent two different member lists with the same version. Not using it.";
    if (m.startsWith("ROSTER_SIGNATURE_INVALID")) return "The member list isn't signed by the admin you trust. Not using it.";
    if (m.startsWith("ROSTER_ROLLBACK")) return "The server sent an older member list. Not using it.";
    if (m.startsWith("ROSTER_WRONG_PLACE")) return "The server sent a member list for a different place. Not using it.";
    if (m.startsWith("ROSTER_")) return "The member list is damaged. Not using it.";
    if (m.startsWith("NAME_SWAPPED")) return "The server changed this name. Not using it.";
    return "Couldn't load this workspace.";
}

async function loadWorkspace(w) {
    const adminKey = await trustedAdminKey(w);
    const r = await api(`/api/ws/${enc(w.id)}/roster`);
    if (r.status === 404) { w.status = "waiting"; w.note = "Waiting for " + w.admin + " to approve you."; return; }
    if (!r.ok) throw new Error(await readError(r));
    const signed = await r.json();
    const roster = Crypto.verifyRoster(signed.roster, signed.signature, adminKey, "ws", w.id);
    checkVersion(w.id, null, roster.version, signed.roster);
    if (roster.nameEnc !== w.nameEnc) throw new Error("NAME_SWAPPED");
    w.roster = roster;
    const mine = roster.members.find((m) => m.u === me);
    if (!mine || !roster.keys || !roster.keys[me]) {
        w.status = "waiting";
        w.note = "Waiting for " + w.admin + " to approve you.";
        return;
    }
    if (mine.id !== myKeys.identity.publicKeyB64) throw new Error("ROSTER_DAMAGED: my key in the list isn't mine");
    if (!w.key) w.key = Crypto.openSealed(roster.keys[me], myKeys.exchange.publicKey, myKeys.exchange.privateKey);
    w.name = Crypto.openText(w.key, w.nameEnc, WS_NAME);

    if (w.role === "admin") {
        const mr = await api(`/api/ws/${enc(w.id)}/members`);
        if (mr.ok) {
            const listed = new Set(roster.members.map((m) => m.u));
            w.pending = (await mr.json()).members.map((m) => m.username).filter((u) => !listed.has(u));
        }
    }

    const cr = await api(`/api/ws/${enc(w.id)}/channels`);
    if (!cr.ok) return;
    for (const c of (await cr.json()).channels) {
        if (!ID_RE.test(String(c.id))) continue;
        const ch = { id: c.id, ws: w.id, nameEnc: c.name_enc, name: null, roster: null, status: "ok", note: "" };
        w.channels[c.id] = ch;
        try {
            const rr = await api(`/api/channels/${enc(c.id)}/roster`);
            if (!rr.ok) throw new Error("ROSTER_DAMAGED: none yet");
            const s = await rr.json();
            const cro = Crypto.verifyRoster(s.roster, s.signature, adminKey, "ch", c.id);
            if (cro.ws !== w.id) throw new Error("ROSTER_WRONG_PLACE");
            if (cro.nameEnc !== c.name_enc) throw new Error("NAME_SWAPPED");
            checkVersion(w.id, c.id, cro.version, s.roster);
            if (!cro.members.some((m) => m.u === me)) throw new Error("ROSTER_DAMAGED: I'm not in it");
            ch.name = Crypto.openText(w.key, c.name_enc, CH_NAME);
            ch.roster = cro;
        } catch (e) {
            ch.status = "bad";
            ch.note = problemText(e);
        }
    }
}

// ======================================================================
// Admin actions: create, invite, approve, remove, channel members
// ======================================================================
function memberEntry(u, bundle) {
    return { u, id: bundle.identity_pubkey, x: bundle.exchange_pubkey };
}

function myEntry() {
    return { u: me, id: myKeys.identity.publicKeyB64, x: myKeys.exchange.publicKeyB64 };
}

// Builds, signs and uploads a member list. `extra` holds scope-specific fields.
async function putRoster(path, scope, id, version, members, extra, channelMembers) {
    const roster = Object.assign({ type: "sm2-roster", scope, id, version, admin: me,
        adminIdentity: myKeys.identity.publicKeyB64, members, issued: Date.now() }, extra);
    const text = JSON.stringify(roster);
    const body = { version, roster: text, signature: Crypto.signText(myKeys.identity.privateKey, text) };
    if (channelMembers) body.members = channelMembers;
    const resp = await api(path, { method: "PUT", body: JSON.stringify(body) });
    if (!resp.ok) throw new Error(await readError(resp));
}

function wsRosterExtra(w, members) {
    const keys = {};
    for (const m of members) keys[m.u] = Crypto.sealToKey(m.x, w.key);
    return { nameEnc: w.nameEnc, keys };
}

async function createWorkspace() {
    const name = await promptText({ title: "New workspace", text: "For example your department or the exam cell. The name is encrypted: the server never sees it.",
        placeholder: "Workspace name", ok: "Create" });
    if (!name) return;
    const key = Crypto.randomKey();
    const nameEnc = Crypto.sealText(key, name, WS_NAME);
    const resp = await api("/api/ws", { method: "POST", body: JSON.stringify({ name_enc: nameEnc }) });
    if (!resp.ok) { Crypto.scrub(key); return toast(await readError(resp), "danger"); }
    const { id } = await resp.json();
    Object.assign(wsRecord(id), { admin: me, adminIdentity: myKeys.identity.publicKeyB64 });
    const w = { id, key, nameEnc };
    const members = [myEntry()];
    try {
        await putRoster(`/api/ws/${enc(id)}/roster`, "ws", id, 1, members, wsRosterExtra(w, members));
    } catch (e) { return toast(e.message, "danger"); }
    toast("Workspace created. Invite people with a code.");
    await refresh();
    openWorkspace(id);
}

async function joinWorkspace() {
    const full = await promptText({ title: "Join a workspace", text: "Type the whole invite code the admin gave you (it has a dot in it). The part after the dot lets your app check the admin's key. After you join, the admin approves you.",
        placeholder: "Invite code", ok: "Join" });
    if (!full) return;
    const dot = full.trim().lastIndexOf(".");
    const code = dot > 0 ? full.trim().slice(0, dot) : "";
    const tag = dot > 0 ? full.trim().slice(dot + 1) : "";
    if (!code || !/^[A-Za-z0-9_-]{16}$/.test(tag)) return toast("That invite code is incomplete. Ask the admin for the whole code, including the part after the dot.", "danger");
    const resp = await api("/api/ws/join", { method: "POST", body: JSON.stringify({ code }) });
    if (!resp.ok) return toast(await readError(resp), "danger");
    const { id } = await resp.json();
    const rec = wsRecord(id);
    if (!rec.adminIdentity) { rec.pin = tag; vault.save(); }
    await refresh();
    const w = spaces[id];
    toast(w && w.status === "ok" ? "You're in." : "Joined. Waiting for the admin to approve you.");
    if (w) openWorkspace(id);
}

async function invite(w) {
    const resp = await api(`/api/ws/${enc(w.id)}/invites`, { method: "POST" });
    if (!resp.ok) return toast(await readError(resp), "danger");
    const { code: serverCode, expires_at } = await resp.json();
    // code.tag: the tag lets the new member check MY key without trusting the server.
    const code = serverCode + "." + Crypto.keyTag(myKeys.identity.publicKeyB64);
    const codeBox = el("pre", { class: "wire invite-code", text: code });
    showPanel("Invite code for " + w.name,
        "Share this code with the people you want to add. It works 50 times for 7 days. After they join, approve each one here.",
        [codeBox, el("p", { class: "field-hint", text: "Expires " + expires_at + " (server time)." })],
        [btn("Copy", "quiet", async () => {
            try { await navigator.clipboard.writeText(code); toast("Invite code copied."); } catch (e) { toast("Select the code and copy it by hand."); }
        }), btn("Done", "primary", closePanel)]);
}

async function approve(w, u) {
    let p;
    try { p = await chat.loadPeer(u, true); } catch (e) { return toast(e.message, "danger"); }
    const status = chat.contactStatus(u);
    if (status === "changed" || status === "bad" || !p.bundle) return toast(u + "'s key needs your review first (open your chat with " + u + ").", "danger");
    const ok = await confirmDialog({ title: "Approve " + u + "?",
        text: "Your safety number with " + u + " is " + p.fingerprint + ". If you can, compare it with " + u + " in person first. Approving gives " + u + " the workspace key so they can see channel names and be added to channels.",
        ok: "Approve" });
    if (!ok) return;
    const members = [...w.roster.members.filter((m) => m.u !== u), memberEntry(u, p.bundle)];
    try {
        await putRoster(`/api/ws/${enc(w.id)}/roster`, "ws", w.id, w.roster.version + 1, members, wsRosterExtra(w, members));
    } catch (e) { return toast(e.message, "danger"); }
    toast(u + " approved.");
    await refresh();
    openWorkspace(w.id);
}

async function removeMember(w, u) {
    const ok = await confirmDialog({ title: "Remove " + u + "?", danger: true, ok: "Remove",
        text: u + " is removed from this workspace and every channel in it, and can't join again. New messages are no longer encrypted for them. Messages they already received stay on their device." });
    if (!ok) return;
    const resp = await api(`/api/ws/${enc(w.id)}/members/${enc(u)}`, { method: "DELETE" });
    if (!resp.ok && resp.status !== 404) return toast(await readError(resp), "danger");
    try {
        if (w.roster && w.roster.members.some((m) => m.u === u)) {
            const members = w.roster.members.filter((m) => m.u !== u);
            await putRoster(`/api/ws/${enc(w.id)}/roster`, "ws", w.id, w.roster.version + 1, members, wsRosterExtra(w, members));
        }
        for (const ch of Object.values(w.channels)) {
            if (ch.roster && ch.roster.members.some((m) => m.u === u)) {
                const members = ch.roster.members.filter((m) => m.u !== u);
                await putRoster(`/api/channels/${enc(ch.id)}/roster`, "ch", ch.id, ch.roster.version + 1, members,
                    { ws: w.id, nameEnc: ch.nameEnc }, members.map((m) => m.u));
            }
        }
    } catch (e) { toast("Removed, but a member list couldn't be updated: " + e.message, "danger"); }
    toast(u + " removed.");
    await refresh();
    openWorkspace(w.id);
}

async function createChannel(w) {
    const name = await promptText({ title: "New channel in " + w.name, text: "For example “exam papers” or “placements”. You choose who is in it next.",
        placeholder: "Channel name", ok: "Next" });
    if (!name) return;
    const members = await pickMembers(w, "Who is in “" + name + "”?", [me]);
    if (!members) return;
    const nameEnc = Crypto.sealText(w.key, name, CH_NAME);
    const resp = await api(`/api/ws/${enc(w.id)}/channels`, { method: "POST", body: JSON.stringify({ name_enc: nameEnc }) });
    if (!resp.ok) return toast(await readError(resp), "danger");
    const { id } = await resp.json();
    try {
        await putRoster(`/api/channels/${enc(id)}/roster`, "ch", id, 1, members, { ws: w.id, nameEnc }, members.map((m) => m.u));
    } catch (e) { return toast(e.message, "danger"); }
    closePanel();
    await refresh();
    openChannel(id);
}

async function editChannelMembers(ch) {
    const w = spaces[ch.ws];
    const members = await pickMembers(w, "Who is in #" + ch.name + "?", ch.roster.members.map((m) => m.u));
    if (!members) return;
    try {
        await putRoster(`/api/channels/${enc(ch.id)}/roster`, "ch", ch.id, ch.roster.version + 1, members,
            { ws: w.id, nameEnc: ch.nameEnc }, members.map((m) => m.u));
    } catch (e) { return toast(e.message, "danger"); }
    toast("Channel members updated.");
    await refresh();
    if (openCh === ch.id) { paintHeader(); renderThread(); }
}

// Checkbox list of approved workspace members. Resolves to roster entries (from the signed workspace list), or null.
function pickMembers(w, title, checked) {
    return new Promise((resolve) => {
        const boxes = w.roster.members.map((m) => {
            const box = el("input", { type: "checkbox" });
            box.checked = checked.includes(m.u) || m.u === me;
            box.disabled = m.u === me;
            return { m, box, row: el("label", { class: "panel-check" }, box, el("span", { text: m.u + (m.u === me ? " (you, admin)" : "") })) };
        });
        let done = false;
        const finish = (v) => { if (!done) { done = true; closePanel(); resolve(v); } };
        showPanel(title, "Only people you approved for this workspace can be added. Messages are encrypted for exactly these people.",
            boxes.map((b) => b.row),
            [btn("Cancel", "quiet", () => finish(null)), btn("Save", "primary", () => finish(boxes.filter((b) => b.box.checked).map((b) => b.m)))],
            () => finish(null));
    });
}

// ======================================================================
// Sidebar
// ======================================================================
// Chats and channels share one list, drawn by chat.js. It asks for the channel rows and the workspace names.
function renderList() { if (me) chat.renderChatList(); }

function lastLine(ch) {
    if (ch.status !== "ok") return ["alert", ch.note, "danger"];
    const items = d().history[convoId(ch.id)] || [];
    const item = items[items.length - 1];
    if (!item) return [null, "No messages yet", ""];
    if (item.kind === "notice") return [item.tone === "neutral" ? "info" : "alert", item.text, item.tone === "neutral" ? "" : "danger"];
    const who = item.dir === "out" ? "You: " : item.from + ": ";
    return item.file ? ["clip", who + item.file.name, ""] : [null, who + item.text, ""];
}

function channelRow(ch) {
    const items = d().history[convoId(ch.id)] || [];
    return chat.listRow({ key: convoId(ch.id), cls: "ch-item", name: ch.name || "channel", group: true, last: lastLine(ch),
        when: items.length ? items[items.length - 1].ts : 0, current: ch.id === openCh, onOpen: () => openChannel(ch.id) });
}

export function channelRows() {
    return allChannels().map((ch) => {
        const items = d().history[convoId(ch.id)] || [];
        return { key: convoId(ch.id), title: ch.name || "channel", ts: items.length ? items[items.length - 1].ts : 0,
            open: () => openChannel(ch.id), draw: () => channelRow(ch) };
    });
}

// Only the workspace's admin can add channels: every channel's member list is signed with the admin's key.
function addChannelRow(w) {
    if (w.role !== "admin" || w.status !== "ok") return null;
    return el("button", { type: "button", class: "list-btn new-ch", onclick: async () => {
        try {
            await refresh();                                  // newest member list first
            if (spaces[w.id]) await createChannel(spaces[w.id]);
        } catch (e) { toast(e.message, "danger"); }
    } }, icon("plus"), "New channel");
}

// "Workspaces" shows every workspace with its channels. The other views show only workspaces that need a look:
// someone waiting for approval, or a member list that didn't check out.
export function paintGroups(filter) {
    const list = $("wsList");
    if (!me) return list.replaceChildren();
    const all = filter === "workspaces";
    const shown = Object.values(spaces).filter((w) => all || (filter === "all" && (w.status !== "ok" || w.pending.length)));
    if (all && !shown.length) {
        return list.replaceChildren(el("p", { class: "list-empty", text: "A workspace is a private place for a class or team, with its own channels. Create one, or join with an invite code." }));
    }
    list.replaceChildren(...shown.map((w) => {
        const head = el("button", { class: "ws-name", onclick: async () => { await refresh(); openWorkspace(w.id); } },
            icon("users"),
            el("span", { class: "grow", text: w.name || "Workspace" }),
            w.pending.length ? el("span", { class: "wait", text: w.pending.length + " waiting" }) : null,
            el("span", { class: "tag", text: w.role === "admin" ? "Manage" : "Members" }));
        const note = w.status === "ok" ? null : el("p", { class: "ws-note" + (w.status === "bad" ? " danger" : ""), text: w.note });
        return el("div", { class: "ws-group" }, head, note, ...(all ? Object.values(w.channels).map(channelRow) : []), all ? addChannelRow(w) : null);
    }));
}

// ======================================================================
// Workspace panel (members, approvals, invite)
// ======================================================================
function trustLine(u) {
    if (u === me) return el("span", { text: "You" });
    const s = chat.contactStatus(u);
    if (s === "verified") return el("span", { class: "ok", text: "Safety number verified" });
    if (s === "changed" || s === "bad") return el("span", { class: "danger", text: "Security key changed: review" });
    return el("span", { class: "warn", text: "Safety number not verified yet" });
}

function openWorkspace(id) {
    const w = spaces[id];
    if (!w) return;
    if (w.status !== "ok") {
        return showPanel(w.name || "Workspace", w.note + (w.status === "waiting"
            ? " Ask them to open the workspace and approve you. You can compare your safety number with " + w.admin + " in your chat with them."
            : ""), [], [btn("Chat with " + w.admin, "quiet", () => { closePanel(); chat.openChat(w.admin); }), btn("Close", "primary", closePanel)]);
    }
    const rows = [];
    if (w.role === "admin" && w.pending.length) {
        rows.push(el("div", { class: "panel-head", text: "Waiting for your approval" }));
        for (const u of w.pending) {
            rows.push(el("div", { class: "panel-row" },
                el("div", { class: "who-line" }, el("strong", { text: u }), el("span", { text: "Joined with an invite code" })),
                el("div", { class: "acts" }, btn("Remove", "quiet", () => removeMember(w, u)), btn("Approve", "primary", () => approve(w, u)))));
        }
    }
    rows.push(el("div", { class: "panel-head", text: "Members (signed by " + w.admin + ", list version " + w.roster.version + ")" }));
    for (const m of w.roster.members) {
        const acts = [];
        if (m.u !== me) acts.push(btn("Verify", "quiet", () => { closePanel(); chat.openChat(m.u); }));
        if (w.role === "admin" && m.u !== me) acts.push(btn("Remove", "quiet", () => removeMember(w, m.u)));
        rows.push(el("div", { class: "panel-row" },
            el("div", { class: "who-line" }, el("strong", { text: m.u + (m.u === w.admin ? " (admin)" : "") }), trustLine(m.u)),
            el("div", { class: "acts" }, ...acts)));
    }
    const actions = w.role === "admin"
        ? [btn("Invite", "quiet", () => invite(w)), btn("New channel", "quiet", () => createChannel(w)), btn("Close", "primary", closePanel)]
        : [btn("Close", "primary", closePanel)];
    showPanel(w.name, "Only these people can be added to channels. The list is signed by " + w.admin + ": if the server changes it, your app notices and stops using it."
        + (w.role === "admin" ? "" : " Only " + w.admin + " can add channels."), rows, actions);
}

// ======================================================================
// Channel conversation
// ======================================================================
export function close() {
    if (openCh === null) return;
    openCh = null;
    $("sealBtn").hidden = false;
    $("sensitiveBtn").hidden = false;
    $("attachBtn").hidden = true;
    renderList();
}

export function openChannel(id) {
    const ch = findChannel(id);
    if (!ch) return;
    chat.leaveForChannel();
    openCh = id;
    curtain.reset(true);
    fresh = { id, n: chat.unreadCount(convoId(id)) };
    delete d().unread[convoId(id)];
    vault.save();
    $("convoEmpty").hidden = true;
    $("convoMain").hidden = false;
    $("sealBtn").hidden = true;          // Telegram sealing is for 1:1 chats only
    $("sensitiveBtn").hidden = true;     // sensitive / view-once messages are 1:1 only for now
    $("attachBtn").hidden = false;       // encrypted files are a channel feature
    $("options").hidden = true;
    $("dlp").hidden = true;
    look.paintWallpaper($("convo"), ch.name || "channel", null);     // the four signs belong to 1:1 chats only
    paintHeader();
    renderThread();
    chat.loadDraft(convoId(id));
    renderList();
    $("appScreen").classList.add("chat-open");
    chat.focusText();
}

function paintHeader() {
    const ch = findChannel(openCh);
    if (!ch) return;
    const w = spaces[ch.ws];
    $("peerName").textContent = "#" + (ch.name || "channel");
    look.paintAvatar($("peerAvatar"), ch.name || "channel", true);
    const n = ch.roster ? ch.roster.members.length : 0;
    $("peerSub").textContent = n + " member" + (n === 1 ? "" : "s") + " in " + (w.name || "this workspace");
    const chip = $("trustChip");
    const ok = ch.status === "ok";
    chip.className = ok ? "chip chip-ok" : "chip chip-danger";
    chip.dataset.state = ok ? "ws-ok" : "ws-bad";
    chip.replaceChildren(icon(ok ? "users" : "alert", "icon-sm"), el("span", { text: ok ? "Signed member list" : "Member list problem" }));
    $("text").disabled = !ok;
    $("composer").classList.toggle("blocked", !ok);
    $("bannerSlot").replaceChildren(ok ? "" : el("div", { class: "banner banner-danger", role: "alert" }, icon("alert"),
        el("div", {}, el("strong", { text: "Sending is paused" }), el("p", { text: ch.note }))));
}

export function chipClick() {
    const ch = findChannel(openCh);
    if (!ch) return;
    const w = spaces[ch.ws];
    if (!ch.roster) return showPanel("#" + (ch.name || "channel"), ch.note, [], [btn("Close", "primary", closePanel)]);
    const rows = ch.roster.members.map((m) => el("div", { class: "panel-row" },
        el("div", { class: "who-line" }, el("strong", { text: m.u + (m.u === w.admin ? " (admin)" : "") }), trustLine(m.u)),
        el("div", { class: "acts" }, m.u !== me ? btn("Verify", "quiet", () => { closePanel(); chat.openChat(m.u); }) : null)));
    const actions = [btn("Check a leaked text", "quiet", () => { closePanel(); traceLeak(ch); }), btn("Close", "primary", closePanel)];
    if (w.role === "admin") actions.unshift(btn("Change members", "quiet", () => { closePanel(); editChannelMembers(ch); }));
    showPanel("#" + ch.name, "Each message is encrypted separately for each of these people. The list is signed by " + w.admin +
        " (version " + ch.roster.version + "): if the server adds anyone, your app refuses the list. Verify safety numbers to be sure the keys are really theirs.", rows, actions);
}

function renderThread() {
    const ch = findChannel(openCh);
    const items = d().history[convoId(openCh)] || [];
    const nodes = [el("button", { type: "button", class: "intro", onclick: chipClick }, icon("lock", "icon-sm"),
        el("span", { text: "Only the members of #" + (ch.name || "channel") + " can read it. Each message is encrypted separately for every member." }))];
    const firstNew = fresh && fresh.id === openCh && fresh.n && items.length && items[items.length - 1].dir !== "out" ? Math.max(0, items.length - fresh.n) : -1;
    let lastDay = null;
    let lastFrom = null;
    items.forEach((item, k) => {
        const day = look.dayNode(item.ts);
        if (day.textContent !== lastDay) { nodes.push(day); lastDay = day.textContent; lastFrom = null; }
        if (k === firstNew) { nodes.push(look.newLine(items.length - firstNew)); lastFrom = null; }
        nodes.push(renderItem(item, lastFrom));
        lastFrom = item.kind === "notice" ? null : (item.dir === "in" ? item.from : me);
    });
    if (!items.length) {
        nodes.push(el("div", { class: "thread-empty" }, look.avatar(ch.name || "channel", true), el("strong", { text: "#" + (ch.name || "channel") }),
            el("p", { text: "No messages yet. Write the first one." })));
    }
    $("thread").replaceChildren(...nodes);
    chat.scrollDown();
}

// Who wrote a message and its first words, for quotes. The invisible leak mark is left out.
function describe(item) {
    return [item.dir === "out" ? "You" : item.from, item.file ? item.file.name : Crypto.stripWatermark(item.text).slice(0, 140)];
}

function renderItem(item, lastFrom) {
    if (item.kind === "notice") return look.noticeNode(item);
    const label = item.dir === "out" ? "Encrypted for " + item.n + " member" + (item.n === 1 ? "" : "s") : "Encrypted, signed by " + item.from;
    const body = item.file
        ? el("div", { class: "file-row" }, icon("clip"),
            el("div", { class: "file-info" }, el("strong", { text: item.file.name }),
                el("span", { text: item.gone ? "Deleted from the server" : sizeLabel(item.file.size) + ", stamped with your name when opened" })),
            item.gone ? null : el("button", { class: "btn", onclick: () => openFile(item) }, el("span", { text: "Open" })),
            item.del && !item.gone ? el("button", { class: "btn btn-quiet", onclick: () => deleteFile(item) }, el("span", { text: "Delete" })) : null)
        : item.text;
    const chId = openCh;
    const copy = item.file ? null : () => chat.copyText(item.text);
    const onReply = () => reply.startReply(item, ...describe(item));
    const onReact = (e) => react(chId, item, e);
    const extras = item.mid ? { likes: reply.chips(item, me, onReact), onReply,
        onMenu: (anchor) => reply.openPicker(anchor, { mine: (item.likes || {})[me], onReact, onReply, onCopy: copy }) } : {};
    return look.messageNode({ item, body, ...extras, quote: reply.quote(d().history[convoId(chId)] || [], item, describe, chat.jumpTo), cls: item.file ? "file-bubble" : "", from: item.dir === "in" && item.from !== lastFrom ? item.from : null,
        // Copying a received message keeps its invisible leak mark, so "Check a leaked text" still works.
        copy, seal: { text: label } });
}

// Draws one message again (its reactions changed).
function redraw(chId, item) {
    const node = chId === openCh ? [...$("thread").children].find((n) => n.sealedItem === item) : null;
    if (node) node.replaceWith(renderItem(item, node.querySelector(".from") ? null : item.from));
}

// A reaction goes to every member as an ordinary encrypted channel message. The same emoji again takes it back.
let reacting = false;
async function react(chId, item, e) {
    if (reacting) return;
    reacting = true;
    try {
        const body = Message.react(item, (item.likes || {})[me] === e ? "" : e);
        const r = await fanOut(chId, () => body);
        if (!r) return;
        Message.applyReaction(d().history[convoId(chId)] || [], body, me);
        vault.save();
        redraw(chId, item);
        reportSkipped(chId, r.skipped);
    } catch (err) {
        toast("Reaction not sent. Can't reach the server.", "danger");
    } finally { reacting = false; }
}

function addToChannel(chId, item) {
    if (item.wire && item.wire.length > MAX_WIRE) delete item.wire;     // very long messages: no copy
    vault.addHistory(convoId(chId), item);
    const old = d().history[convoId(chId)].slice(0, -KEEP_WIRES);
    for (let k = old.length - 1; k >= 0 && k >= old.length - 5; k--) delete old[k].wire;
    if (chId !== openCh) return chat.addUnread(convoId(chId));
    const items = d().history[convoId(chId)];
    const prev = items.length > 1 ? items[items.length - 2] : null;
    const lastFrom = !prev || prev.kind === "notice" ? null : (prev.dir === "in" ? prev.from : me);
    chat.place(renderItem(item, lastFrom), item.ts, item.dir === "out");
}

// ---------- sending: one envelope per member ----------
// Encrypts bodyFor(member) separately for each member of the signed list and posts them together.
// Returns { n, skipped } or null (after telling the user why). If the server says the member list changed
// (400: someone was removed), it reloads the list and tries once more.
function fanOut(chId, bodyFor) { return chat.inOrder(() => fanOutNow(chId, bodyFor)); }

async function fanOutNow(chId, bodyFor, retried) {
    const ch = findChannel(chId);
    if (!ch) { toast("You are no longer in that channel.", "danger"); return null; }
    if (ch.status !== "ok" || !ch.roster) { toast("Not sent: " + (ch.note || "the member list isn't ready."), "danger"); return null; }
    const items = [];
    const skipped = [];
    const ts = Date.now();
    for (const m of ch.roster.members) {
        if (m.u === me) continue;
        let p;
        try { p = await chat.loadPeer(m.u, true); } catch (e) { skipped.push(m.u); continue; }
        const status = chat.contactStatus(m.u);
        // The key the server gives us must be the key in the admin-signed list, and one we trust.
        if (status === "changed" || status === "bad" || !p.shared || p.bundle.identity_pubkey !== m.id || p.bundle.exchange_pubkey !== m.x) {
            skipped.push(m.u);
            continue;
        }
        // Message numbers start from the current time in seconds (and still go up by at least 1), so they keep
        // rising even if this browser lost its saved counters (closed mid-save, another tab, a restore).
        // Otherwise we would reuse numbers the receiver already saw and they'd be refused as replays.
        const counter = Math.max((d().gout[m.u] || 0) + 1, Math.floor(Date.now() / 1000));
        d().gout[m.u] = counter;
        const header = { version: 2, sender: me, recipient: m.u, counter, timestamp: ts, group: { ws: ch.ws, ch: ch.id, rv: ch.roster.version }, pad: Crypto.PAD_TEXT };
        const key = Crypto.deriveGroupMessageKey(p.shared, counter);
        const env = Crypto.encryptEnvelope(myKeys.identity.privateKey, key, JSON.stringify(bodyFor(m.u)), header);
        Crypto.scrub(key);
        items.push({ recipient: m.u, payload: JSON.stringify({ header, nonce: env.nonceB64, ciphertext: env.ciphertextB64, signature: env.signatureB64 }) });
    }
    // Save the new counters BEFORE anything leaves this device.
    if (items.length && !vault.flush()) { toast("Not sent: this browser couldn't save its message counters.", "danger"); return null; }
    if (items.length) {
        const resp = await api(`/api/channels/${enc(ch.id)}/messages`, { method: "POST", body: JSON.stringify({ items }) });
        if (resp.status === 400 && !retried) {
            await refresh();
            return fanOutNow(chId, bodyFor, true);
        }
        if (!resp.ok) { toast("Not sent. " + await readError(resp), "danger"); return null; }
    }
    // One member's sealed copy is kept, to show what our server had (curtain.js).
    return { n: items.length, skipped, ts, wire: items.length ? items[0].payload : null };
}

function reportSkipped(chId, skipped) {
    if (!skipped.length) return;
    addToChannel(chId, { kind: "notice", tone: "danger", ts: Date.now(),
        text: "Not sent to " + skipped.join(", ") + ": their key doesn't match the signed member list or needs your review. Open your chat with them to check." });
}

export async function send() {
    const ch = findChannel(openCh);
    const box = $("text");
    const value = box.value.trim();
    if (!ch || !value) return;
    const scan = DLP.scan(value);
    if (scan.detected) {
        return toast("This looks like " + scan.reasons.join(", ") + ". Channels can't send view-once messages yet: send it in a 1:1 chat as a sensitive message.", "danger");
    }
    $("sendBtn").disabled = true;
    try {
        // Every member's copy carries an invisible mark only workspace members can trace (see Crypto.addWatermark).
        const mid = Message.newId();
        const target = reply.getTarget();
        chat.clearText();                    // at once, so a second Enter can't send it twice
        reply.clearReply();
        const r = await fanOut(ch.id, (u) => Message.text(mid, Crypto.addWatermark(value, Crypto.watermarkTag(spaces[ch.ws].key, ch.id, u)), target)).catch(() => { toast("Not sent. Can't reach the server.", "danger"); return null; });
        if (!r) return chat.putBack(convoId(ch.id), value, target);
        if (openCh === ch.id) { fresh = null; $("thread").querySelector(".new-line")?.remove(); }
        addToChannel(ch.id, { dir: "out", text: value, mid, re: target ? target.mid : undefined, rh: target ? target.print : undefined, ts: r.ts, n: r.n, wire: r.wire });
        reportSkipped(ch.id, r.skipped);
        vault.save();
        renderList();
    } finally {
        $("sendBtn").disabled = false;
    }
}

// ---------- encrypted files ----------
function sizeLabel(n) {
    if (n < 1024) return n + " bytes";
    if (n < 1024 * 1024) return Math.round(n / 1024) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
}

function cleanName(name) {
    // Also removes direction-changing and invisible characters, so "invoice\u202Egpj.exe" can't pose as "invoiceexe.jpg".
    return String(name || "file").replace(/[\\/:*?"<>|\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, "_").slice(0, 120) || "file";
}

async function sendFile(file) {
    const ch = findChannel(openCh);
    if (!ch || !file) return;
    if (file.size > MAX_FILE) return toast("Files can be up to 10 MB.", "danger");
    if (file.size === 0) return toast("That file is empty.", "danger");
    const kind = { name: cleanName(file.name), mime: String(file.type || "") };
    if (!SHOWABLE.includes(kind.mime) && !isPdf(kind)) return toast(ALLOWED_TEXT, "danger");
    $("attachBtn").disabled = true;
    toast("Encrypting " + cleanName(file.name) + " on this device…");
    try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (isPdf(kind) && !looksLikePdf(bytes)) { bytes.fill(0); return toast("That file says it is a PDF but isn't one.", "danger"); }
        const sealed = Crypto.encryptFile(bytes);
        bytes.fill(0);
        // Only the ciphertext is uploaded. The key goes to each member inside their own encrypted envelope.
        const up = await api(`/api/files?channel=${enc(ch.id)}`, { method: "POST", body: sealed.blob, headers: { "Content-Type": "application/octet-stream" } });
        if (!up.ok) return toast("Not sent. " + await readError(up), "danger");
        const { id, delete_token: del } = await up.json();
        const meta = { id, name: cleanName(file.name), size: file.size, mime: String(file.type || "").slice(0, 100), key: sealed.keyB64, hash: sealed.hashB64 };
        const mid = Message.newId();
        const r = await fanOut(ch.id, () => ({ t: "file", mid, ...meta }));
        if (!r) return;
        // The delete token stays in this device's vault only; the members' envelopes carry just `meta`.
        addToChannel(ch.id, { dir: "out", file: meta, mid, del: typeof del === "string" ? del : null, ts: r.ts, n: r.n, wire: r.wire });
        reportSkipped(ch.id, r.skipped);
        vault.save();
    } finally {
        $("attachBtn").disabled = false;
        $("fileInput").value = "";
    }
}

// Only the uploader can delete a file from the server (they hold its delete token). Members who already saved a copy
// keep it: deleting stops new downloads, it can't take back a file someone already opened.
async function deleteFile(item) {
    const ok = await confirmDialog({ title: "Delete " + item.file.name + "?", danger: true, ok: "Delete",
        text: "It is removed from the server, so members can't open it any more. Anyone who already opened or saved it keeps their copy." });
    if (!ok) return;
    const resp = await api(`/api/files/${enc(item.file.id)}`, { method: "DELETE", headers: { "X-Delete-Token": item.del } });
    if (!resp.ok && resp.status !== 404) return toast(await readError(resp), "danger");
    item.gone = true;
    delete item.del;
    vault.save();
    if (openCh) renderThread();
    toast("Deleted from the server.");
}

async function openFile(item) {
    const f = item.file;
    const resp = await api(`/api/files/${enc(f.id)}`);
    if (!resp.ok) return toast(resp.status === 404 ? "This file is gone (deleted by its sender, or older than 30 days), or you're no longer in the channel." : await readError(resp), "danger");
    let bytes;
    try {
        bytes = Crypto.decryptFile(new Uint8Array(await resp.arrayBuffer()), f.key, f.hash);
    } catch (e) {
        return toast("This file failed its tamper check and wasn't opened.", "danger");
    }
    if (bytes.length !== f.size) return toast("This file isn't the size the sender said. It wasn't opened.", "danger");
    if (SHOWABLE.includes(f.mime)) return showWatermarked(f, bytes);
    if (isPdf(f)) return saveStampedPdf(f, bytes);
    // Anything else came from an old version or a modified app: refuse it rather than save it without a stamp.
    bytes.fill(0);
    toast("This file type isn't allowed in channels, so it wasn't opened. " + ALLOWED_TEXT, "danger");
}

const looksLikePdf = (b) => b.length > 5 && String.fromCharCode(...b.subarray(0, 5)) === "%PDF-";

// pdf-lib (MIT, /shared/vendor/pdf-lib.min.js, about 500 KB) is loaded only the first time someone opens a PDF.
let pdfLibLoading = null;
function loadPdfLib() {
    if (window.PDFLib) return Promise.resolve(window.PDFLib);
    if (!pdfLibLoading) {
        pdfLibLoading = new Promise((ok, fail) => {
            const s = el("script", { src: "/shared/vendor/pdf-lib.min.js" });
            s.onload = () => (window.PDFLib ? ok(window.PDFLib) : fail(new Error("PDF library missing")));
            s.onerror = () => { pdfLibLoading = null; fail(new Error("PDF library didn't load")); };
            document.head.append(s);
        });
    }
    return pdfLibLoading;
}

// Saves a copy of the PDF with the viewer's name and the time stamped on every page (faint diagonal lines, one clear line
// across the middle, and a footer), so a leaked copy shows whose it was. Honest limit: unlike the image view, this is a file
// on disk, and someone with a PDF editor could remove the stamp; it deters and traces casual leaks, it can't stop them.
async function saveStampedPdf(f, bytes) {
    if (!looksLikePdf(bytes)) { bytes.fill(0); return toast("This file says it is a PDF but isn't one. It wasn't opened.", "danger"); }
    let L;
    try { L = await loadPdfLib(); } catch (e) { return toast("The PDF stamper didn't load. Check your connection and try again.", "danger"); }
    let doc;
    try {
        doc = await L.PDFDocument.load(bytes);   // password-protected PDFs throw here: we can't stamp them, so we refuse them
    } catch (e) {
        bytes.fill(0);
        const locked = e && e.name === "EncryptedPDFError";
        return toast(locked ? "This PDF is password-protected, so it can't be stamped with your name. It wasn't opened."
                            : "This PDF is damaged and couldn't be stamped. It wasn't opened.", "danger");
    }
    bytes.fill(0);
    const d = new Date();
    const p2 = (n) => String(n).padStart(2, "0");
    // Plain ASCII only: the built-in PDF font can't draw every character, and usernames are a-z 0-9 _ - anyway.
    const stamp = me + " | " + d.getFullYear() + "-" + p2(d.getMonth() + 1) + "-" + p2(d.getDate()) + " " + p2(d.getHours()) + ":" + p2(d.getMinutes());
    const font = await doc.embedFont(L.StandardFonts.HelveticaBold);
    const red = L.rgb(0.78, 0.12, 0.12);
    for (const page of doc.getPages()) {
        const box = page.getMediaBox();
        const { x: X, y: Y, width: W, height: H } = box;
        // 1. Faint diagonal lines over the whole page.
        const size = Math.max(10, Math.min(W, H) / 30);
        const step = font.widthOfTextAtSize(stamp, size) + size * 3;
        for (let y = Y - W; y < Y + H + W; y += size * 5) {
            for (let x = X - H; x < X + W + H; x += step) {
                page.drawText(stamp, { x, y, size, font, color: red, opacity: 0.18, rotate: L.degrees(30) });
            }
        }
        // 2. One clear line across the middle that always fits.
        let mid = Math.min(W, H) / 12;
        const wMid = font.widthOfTextAtSize(stamp, mid);
        if (wMid > W * 0.9) mid = mid * (W * 0.9) / wMid;
        page.drawText(stamp, { x: X + (W - font.widthOfTextAtSize(stamp, mid)) / 2, y: Y + H / 2, size: mid, font, color: red, opacity: 0.4 });
        // 3. A small footer, readable even when the page is printed.
        page.drawText("Copy for " + stamp + " - Secure Messenger", { x: X + 12, y: Y + 10, size: 8, font, color: red, opacity: 0.8 });
    }
    const out = await doc.save();
    const url = URL.createObjectURL(new Blob([out], { type: PDF_MIME }));
    const a = el("a", { href: url, download: f.name.replace(/\.pdf$/i, "") + " (" + me + ").pdf" });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    toast("Decrypted and saved " + f.name + " with your name stamped on every page.");
}

// Draws an image with the viewer's name stamped across it, so a photo or screenshot of it shows whose copy it was.
async function showWatermarked(f, bytes) {
    const url = URL.createObjectURL(new Blob([bytes], { type: f.mime }));
    const img = new Image();
    try {
        await new Promise((ok, fail) => { img.onload = ok; img.onerror = fail; img.src = url; });
    } catch (e) {
        URL.revokeObjectURL(url);
        return toast("This image couldn't be shown.", "danger");
    }
    if (img.naturalWidth * img.naturalHeight > 40e6) {
        URL.revokeObjectURL(url);
        return toast("This image is too large to show safely (over 40 megapixels).", "danger");
    }
    const bmp = img;
    // The whole image is always drawn (never cropped), shrunk to at most 1800 px wide so it stays sharp when zoomed.
    const scale = Math.min(1, 1800 / bmp.width);
    const canvas = el("canvas", { class: "wm-canvas", title: "Click to see full size" });
    canvas.width = Math.max(1, Math.round(bmp.width * scale));
    canvas.height = Math.max(1, Math.round(bmp.height * scale));
    const g = canvas.getContext("2d");
    g.drawImage(bmp, 0, 0, canvas.width, canvas.height);
    URL.revokeObjectURL(url);
    const W = canvas.width, H = canvas.height;
    const stamp = me + " · " + new Date().toLocaleString();
    const fontOf = (px) => "700 " + px + "px system-ui, sans-serif";

    // 1. Faint diagonal tiles over the whole picture. The text size follows the SHORTER side, so a thin strip
    //    (a few lines of a terminal) still gets readable stamps instead of tiny, cut-off ones.
    const size = Math.max(12, Math.round(Math.min(W / 28, H / 5)));
    g.font = fontOf(size);
    g.fillStyle = "rgba(200, 30, 30, 0.28)";
    g.save();
    g.rotate(-Math.PI / 7);
    const step = g.measureText(stamp).width + size * 3;
    for (let y = -H - W; y < (H + W) * 2; y += size * 4) {
        for (let x = -W - H; x < (W + H) * 2; x += step) g.fillText(stamp, x, y);
    }
    g.restore();

    // 2. One straight stamp across the middle, sized so it always fits whole: at least one full, readable copy of
    //    the name on every image, whatever its shape.
    let mid = Math.max(10, Math.round(H / 3));
    g.font = fontOf(mid);
    const wMid = g.measureText(stamp).width;
    if (wMid > W * 0.9) mid = Math.max(10, Math.floor(mid * (W * 0.9) / wMid));
    g.font = fontOf(mid);
    g.textAlign = "center";
    g.textBaseline = "middle";
    g.lineWidth = Math.max(2, mid / 8);
    g.strokeStyle = "rgba(255, 255, 255, 0.55)";
    g.fillStyle = "rgba(200, 30, 30, 0.5)";
    g.strokeText(stamp, W / 2, H / 2);
    g.fillText(stamp, W / 2, H / 2);

    // Click toggles between "fit to the window" and full size (scrolls inside the box).
    const frame = el("div", { class: "wm-frame" }, canvas);
    canvas.addEventListener("click", () => {
        const zoomed = frame.classList.toggle("zoomed");
        canvas.title = zoomed ? "Click to fit the window" : "Click to see full size";
    });
    showPanel(f.name, "Decrypted on this device. Your name is stamped on it: if a photo of it leaks, it shows whose copy it was. Click the image to zoom.",
        [frame], [btn("Close", "primary", closePanel)]);
}

// ---------- leak tracing ----------
async function traceLeak(ch) {
    const w = spaces[ch.ws];
    const text = await promptText({ title: "Check a leaked text", text: "Paste a message from #" + ch.name + " that turned up somewhere it shouldn't. The app looks for the invisible mark that says whose copy it was.",
        placeholder: "Paste the leaked text", ok: "Check", maxLength: 70000 });
    if (!text) return;
    const tag = Crypto.readWatermark(text);
    let verdict;
    if (tag === null) {
        verdict = "No mark found. Either it was retyped or cleaned, or it's a copy from the sender.";
    } else {
        const people = new Set([...ch.roster.members.map((m) => m.u), ...Object.keys(d().contacts),
            ...(d().history[convoId(ch.id)] || []).map((i) => i.from).filter(Boolean)]);
        const hit = [...people].find((u) => Crypto.watermarkTag(w.key, ch.id, u) === tag);
        verdict = hit ? "This looks like " + hit + "'s copy of the message. Treat it as evidence, not proof: every member holds the key that makes these marks."
            : "There is a mark, but it doesn't match anyone this app knows.";
    }
    showPanel("Leak check", verdict, [el("p", { class: "field-hint", text: "Limit: the mark is removed if someone retypes the text or uses an app that strips invisible characters." })],
        [btn("Close", "primary", closePanel)]);
}

// ---------- receiving ----------
async function poll() {
    if (polling || !me) return;
    polling = true;
    try {
        const resp = await api("/api/channels/inbox");
        if (!resp.ok) return;
        const { messages } = await resp.json();
        let changed = false;
        pollRefreshed = false;
        for (const m of messages) {
            const id = "c" + m.id + "@" + m.created_at;
            if (vault.isProcessed(id)) continue;
            try { if (await handleIncoming(m, id)) changed = true; } catch (e) { console.warn("A channel message could not be handled and was skipped."); }
        }
        if (changed) renderList();
    } catch (e) {
        /* the 1:1 poll shows connection problems */
    } finally {
        polling = false;
    }
}

function drop(m, id, chId, text) {
    if (chId && findChannel(chId)) addToChannel(chId, { kind: "notice", tone: "danger", text, ts: Date.now() });
    finish(m, id);
    return true;
}

function finish(m, id) {
    vault.markProcessed(id);
    if (vault.flush()) api(`/api/channels/messages/${enc(m.id)}`, { method: "DELETE" }).catch(() => {});
}

// Returns true if something changed on screen.
async function handleIncoming(m, id) {
    let env;
    try { env = JSON.parse(m.payload); } catch (e) { env = null; }
    const header = env && env.header;
    if (!header || header.version !== 2 || !header.group) return drop(m, id, null, "");
    let ch = findChannel(m.channel_id);
    if (!ch && !pollRefreshed) { pollRefreshed = true; await refresh(); ch = findChannel(m.channel_id); }
    if (!ch) return drop(m, id, null, "");
    if (header.group.ch !== ch.id || header.group.ws !== ch.ws) {
        return drop(m, id, ch.id, "Dropped a message that was made for a different channel.");
    }
    if (header.recipient !== me) return drop(m, id, ch.id, "Dropped a message that was addressed to someone else.");
    if (!ch.roster) return false;               // wait until the member list checks out
    const sender = header.sender;
    const entry = ch.roster.members.find((x) => x.u === sender);
    if (!entry || sender === me) return drop(m, id, ch.id, "Dropped a message from someone who isn't in the signed member list.");

    let p;
    try { p = await chat.loadPeer(sender, true); } catch (e) { return false; }
    const status = chat.contactStatus(sender);
    if (status === "changed") return false;    // hold it until the key change is reviewed (like 1:1)
    if (status === "bad" || !p.shared || p.bundle.identity_pubkey !== entry.id || p.bundle.exchange_pubkey !== entry.x) {
        return drop(m, id, ch.id, "Dropped a message from " + sender + ": their key doesn't match the signed member list.");
    }
    const seen = d().gseen[sender] || 0;
    if (!Message.validNumber(header.counter)) return drop(m, id, ch.id, "Dropped a message from " + sender + " with a message number that isn't valid.");
    if (!Message.isNew(header.counter, seen)) {
        return drop(m, id, ch.id, "Blocked a replayed message from " + sender + " (message number " + header.counter + " was already used).");
    }
    const key = Crypto.deriveGroupMessageKey(p.shared, header.counter);
    let body;
    try {
        // The signature is checked against the key in the ADMIN-SIGNED list, not just what the server says.
        body = JSON.parse(Crypto.decryptEnvelope(entry.id, key, env.nonce, env.ciphertext, header, env.signature));
    } catch (e) {
        return drop(m, id, ch.id, "A message from " + sender + " failed its tamper check and was dropped.");
    } finally {
        Crypto.scrub(key);
    }
    d().gseen[sender] = header.counter;
    const ts = Number.isFinite(header.timestamp) ? header.timestamp : Date.now();
    const items = d().history[convoId(ch.id)] || [];
    if (body && body.mid !== undefined && Message.find(items, body.mid)) {
        return drop(m, id, ch.id, "Dropped a message from " + sender + ": it reused the id of an earlier message.");
    }
    if (body && body.t === "react" && Message.check(body)) {
        const item = Message.applyReaction(items, body, sender);      // the name comes from the checked signature
        if (item) redraw(ch.id, item);
    } else if (body && body.t === "text" && Message.check(body, true)) {
        const marks = Crypto.readWatermarks(body.text);
        const mine = Crypto.watermarkTag(spaces[ch.ws].key, ch.id, me);
        if (marks.length !== 1 || marks[0] !== mine) {
            // A missing, extra or wrong leak mark would let someone frame another member. Refuse it.
            return drop(m, id, ch.id, "Dropped a message from " + sender + ": its leak mark wasn't the one made for you.");
        }
        addToChannel(ch.id, { dir: "in", from: sender, text: body.text, mid: body.mid, re: body.re, rh: body.rh, ts, wire: m.payload });
    } else if (body && body.t === "file" && ID_RE.test(String(body.id)) && typeof body.name === "string" && Number.isInteger(body.size) && body.size > 0 && body.size <= MAX_FILE
        && typeof body.key === "string" && typeof body.hash === "string" && typeof body.mime === "string"
        && (body.mid === undefined || (typeof body.mid === "string" && Message.ID.test(body.mid)))) {
        const file = { id: body.id, name: cleanName(body.name), size: body.size, mime: body.mime.slice(0, 100), key: body.key, hash: body.hash };
        addToChannel(ch.id, { dir: "in", from: sender, file, mid: body.mid, ts, wire: m.payload });
    } else {
        return drop(m, id, ch.id, "Dropped a message in a format this app doesn't know.");
    }
    finish(m, id);
    return true;
}

// ======================================================================
// Small dialog helpers (text question, panel)
// ======================================================================
function btn(text, kind, onclick) {
    return el("button", { class: "btn btn-" + kind, onclick }, el("span", { text }));
}

let panelCancel = null;

function showPanel(title, text, rows, actions, onCancel) {
    const dlg = $("panelDialog");
    $("panelTitle").textContent = title;
    $("panelText").textContent = text;
    $("panelBody").replaceChildren(...rows);
    $("panelActions").replaceChildren(...actions);
    panelCancel = onCancel || null;
    dlg.oncancel = (e) => { e.preventDefault(); const f = panelCancel; closePanel(); if (f) f(); };
    if (!dlg.open) dlg.showModal();
}

function closePanel() {
    panelCancel = null;
    const dlg = $("panelDialog");
    if (dlg.open) dlg.close();
}

function promptText({ title, text, placeholder, ok, maxLength }) {
    return new Promise((resolve) => {
        const dlg = $("textDialog");
        const input = $("textInput");
        $("textTitle").textContent = title;
        $("textText").textContent = text;
        $("textHint").textContent = "";
        input.value = "";
        input.placeholder = placeholder || "";
        input.maxLength = maxLength || 80;
        $("textOk").textContent = ok || "Continue";
        const finish = (v) => { $("textOk").onclick = $("textCancel").onclick = $("textForm").onsubmit = dlg.oncancel = null; dlg.close(); resolve(v); };
        const submit = () => {
            const v = input.value.trim();
            if (!v) { $("textHint").textContent = "Type something first."; return; }
            finish(v);
        };
        $("textOk").onclick = submit;
        $("textForm").onsubmit = (e) => { e.preventDefault(); submit(); };
        $("textCancel").onclick = () => finish(null);
        dlg.oncancel = (e) => { e.preventDefault(); finish(null); };
        dlg.showModal();
        input.focus();
    });
}

// ======================================================================
// Wiring (once)
// ======================================================================
export function wire() {
    $("attachBtn").addEventListener("click", () => { $("moreMenu").hidden = true; $("moreBtn").setAttribute("aria-expanded", "false"); $("fileInput").click(); });
    $("fileInput").addEventListener("change", () => sendFile($("fileInput").files[0]).catch((e) => toast(e.message, "danger")));
    $("wsNewBtn").addEventListener("click", () => createWorkspace().catch((e) => toast(e.message, "danger")));
    $("wsJoinBtn").addEventListener("click", () => joinWorkspace().catch((e) => toast(e.message, "danger")));
}
