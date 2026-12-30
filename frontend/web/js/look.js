// How chats look: a colour per person, four named signs per chat, and the message bubble.
// Nothing here is a security check. It only draws what chat.js and workspace.js have already checked.

import { el, icon, timeLabel, dayLabel } from "./dom.js";

const SVG = "http://www.w3.org/2000/svg";

// ---------- a colour per person ----------
// Hues 185 to 325 only (blue, violet, pink). Green, amber and red are kept for security states.
export function hue(name) {
    let x = 7;
    for (const ch of String(name)) x = (x * 31 + ch.charCodeAt(0)) % 100003;
    return 185 + (x % 141);
}

export function avatar(name, group) {
    return paintAvatar(el("span", { class: "avatar", "aria-hidden": "true" }), name, group);
}

export function paintAvatar(node, name, group) {
    node.style.setProperty("--h", hue(name));
    if (group) node.replaceChildren(icon("users")); else node.textContent = String(name)[0] || "?";
    return node;
}

// ---------- four signs, picked by the safety number ----------
// Both people get the same safety number, so both see the same four signs behind the chat.
// Honest limit: there are only 43,680 possible sets, so an attacker could try keys until the signs match.
// They are a quick hint. Comparing the full safety number is the real check, and only that marks a contact verified.
const SIGNS = [
    ["Key", "M8 19a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM11 12L20 3M16.5 6.5l3 3M13.5 9.5l2 2"],
    ["Lock", "M7 11h10a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2zM8 11V8a4 4 0 0 1 8 0v3"],
    ["Letter", "M5.5 5.5h13a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2zM4 7l8 6 8-6"],
    ["Shield", "M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6z"],
    ["Plane", "M21 4L3 11l6 3 3 6zM21 4L9 14"],
    ["Bell", "M6 17v-6a6 6 0 0 1 12 0v6l2 2H4zM10 21.5h4"],
    ["Compass", "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM15.8 8.2l-2.3 5.3-5.3 2.3 2.3-5.3z"],
    ["Lantern", "M8 8h8l1 10H7zM9 8V6h6v2M10 6a2 2 0 0 1 4 0M12 11v4M6 21h12M7.5 18v3M16.5 18v3"],
    ["Anchor", "M12 8a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM12 8v13M8 11.5h8M4 13c0 5 4 8 8 8s8-3 8-8"],
    ["Moon", "M19 14.5A7.5 7.5 0 0 1 9.5 5a7.5 7.5 0 1 0 9.5 9.5z"],
    ["Star", "M12 3.5l2.6 5.4 5.9.8-4.3 4.1 1 5.9-5.2-2.8-5.2 2.8 1-5.9L3.5 9.7l5.9-.8z"],
    ["Kite", "M12 2l6 7-6 8-6-8zM12 2v15M6 9h12M12 17c3 1-3 3 0 5"],
    ["Book", "M12 6c-2-1.5-5-2-8-1.5V18c3-.5 6 0 8 1.5 2-1.5 5-2 8-1.5V4.5C17 4 14 4.5 12 6zM12 6v13.5"],
    ["Cup", "M5 8h12v7a5 5 0 0 1-5 5h-2a5 5 0 0 1-5-5zM17 10h1.5a2.5 2.5 0 0 1 0 5H17M9 2.5v2.5M13 2.5v2.5"],
    ["Boat", "M3 15h18l-3 5H6zM11 3v12M11 4l7 8h-7M11 6l-6 6h6"],
    ["Leaf", "M5 19C4 10 10 4 20 4c0 10-6 16-15 15zM5 19l8-8"],
];

// fingerprint: the safety number text from Crypto.computeFingerprint (24 digits in groups of 4).
export function signs(fingerprint) {
    const digits = String(fingerprint).replace(/\D/g, "");
    const left = SIGNS.slice();
    return [0, 1, 2, 3].map((k) => left.splice(Number(digits.substr(k * 6, 6)) % left.length, 1)[0]);
}

export function signNames(fingerprint) { return signs(fingerprint).map((s) => s[0]).join(", "); }

function drawSign(d) {
    const svg = document.createElementNS(SVG, "svg");
    const path = document.createElementNS(SVG, "path");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    path.setAttribute("d", d);
    svg.append(path);
    return svg;
}

export function signRow(fingerprint, name, cls) {
    const row = el("div", { class: "signs " + (cls || "") },
        ...signs(fingerprint).map(([label, d]) => el("span", {}, drawSign(d), el("small", { text: label }))));
    row.style.setProperty("--h", hue(name));
    return row;
}

export function miniSigns(fingerprint) {
    return el("span", { class: "mini-signs", title: "Your four signs: " + signNames(fingerprint) }, ...signs(fingerprint).map((s) => drawSign(s[1])));
}

// The chat background: the four signs in order, row by row. Channels (no single safety number) get a plain set.
// Built only from the fixed drawings above, never from anything a user or the server sent.
export function paintWallpaper(node, name, fingerprint) {
    const set = fingerprint ? signs(fingerprint) : [SIGNS[2], SIGNS[1], SIGNS[4], SIGNS[0]];
    let out = "";
    for (let r = 0; r < 2; r++) {
        for (let k = 0; k < 4; k++) {
            out += '<g transform="translate(' + (k * 84 + 8 + r * 42) + " " + (r * 78 + 24) + ") rotate(" + [-8, 6, -4, 9][k] + ' 12 12) scale(1.25)"><path d="' + set[(k + r * 2) % 4][1] + '"/></g>';
        }
    }
    const svg = '<svg xmlns="' + SVG + '" width="336" height="156"><g fill="none" stroke="#000" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round">' + out + "</g></svg>";
    node.style.setProperty("--wall-art", 'url("data:image/svg+xml,' + encodeURIComponent(svg) + '")');
    node.style.setProperty("--h", hue(name));
}

// ---------- messages ----------
// seal: { icon, text } says how the message was protected; onSeal opens the details. copy: the text to copy, or null.
// quote / likes: ready nodes from reply.js. onMenu(anchor): opens the reaction picker; onReply: starts a reply.
export function messageNode({ item, from, body, cls, seal, onSeal, copy, quote, likes, onMenu, onReply }) {
    const what = seal ? [icon(seal.icon || "seal", "icon-sm"), el("span", { class: "sr-only", text: seal.text })] : [];
    const mark = !seal ? null : onSeal
        ? el("button", { type: "button", class: "seal", title: seal.text, onclick: onSeal }, ...what)
        : el("span", { class: "seal", title: seal.text }, ...what);
    const node = el("div", { class: "msg " + item.dir },
        el("div", { class: "bubble" + (cls ? " " + cls : "") },
            from ? personLine(from) : null, quote,
            typeof body === "string" ? el("span", { class: "words", text: body }) : body,
            el("div", { class: "meta" }, el("span", { text: timeLabel(item.ts) }), mark)),
        likes,
        copy || onMenu ? el("div", { class: "acts" + (onMenu ? " three" : "") },
            onMenu ? act("smile", "React", (e) => onMenu(e.currentTarget)) : null,
            onReply ? act("reply", "Reply", onReply) : null,
            copy ? act("copy", "Copy", copy) : null) : null);
    // Phones have no hover: a tap on the message opens the same choices.
    if (onMenu) node.querySelector(".bubble").addEventListener("click", (e) => {
        if (!window.matchMedia("(max-width: 760px), (hover: none)").matches || e.target.closest("button, a") || String(window.getSelection())) return;
        e.stopPropagation();
        onMenu(node.querySelector(".bubble"));
    });
    node.sealedItem = item;      // the server view reads the stored envelope from here
    return node;
}

function act(ic, label, onclick) {
    return el("button", { type: "button", "aria-label": label, title: label, onclick }, icon(ic, "icon-sm"));
}

function personLine(name) {
    const line = el("div", { class: "from", text: name });
    line.style.setProperty("--h", hue(name));
    return line;
}

export function noticeNode(item) {
    const calm = item.tone === "neutral";
    return el("div", { class: "notice" + (calm ? " neutral" : ""), role: calm ? null : "alert" },
        icon(calm ? "info" : "alert", "icon-sm"), el("span", { text: item.text }));
}

export function dayNode(ts) { return el("div", { class: "day", text: dayLabel(ts) }); }

export function newLine(n) {
    return el("div", { class: "new-line", role: "separator" }, el("span", { text: n === 1 ? "1 new message" : n + " new messages" }));
}
