// Replies and reactions on screen: the quote inside a bubble, the reaction chips under it, the small picker and the
// "Replying to" bar. Sending and all checks stay in chat.js and workspace.js; the body format is in /shared/message.js.

import { $, el, icon, toast } from "./dom.js";

let target = null;       // { mid, print, name, text } of the message being answered

// ---------- the "Replying to" bar ----------
export function startReply(item, name, text) {
    if ($("sensitiveBtn").getAttribute("aria-pressed") === "true") return toast("Sensitive messages can't quote. Turn Sensitive off to reply.");
    setTarget({ mid: item.mid, print: Message.print(item), name, text });
    $("text").focus();
}
export function setTarget(t) {
    if (!t) return clearReply();
    target = t;
    $("replyName").textContent = "Replying to " + t.name;
    $("replyText").textContent = t.text;
    $("replyBar").hidden = false;
}
export function clearReply() { target = null; $("replyBar").hidden = true; }
export function getTarget() { return target; }

// ---------- the quote ----------
// The quoted words always come from THIS device's own history, never from the sender: nobody can put words in your mouth.
// The print must match too, so an answer to one text can never be shown under a different one.
export function quote(items, item, describe, jumpTo) {
    if (!item.re) return null;
    const original = Message.target(items, item.re, item.rh);
    if (!original) return el("span", { class: "quote lost", text: "Original message isn't on this device" });
    const [name, text] = describe(original);
    return el("button", { type: "button", class: "quote", title: "Show the original", onclick: () => jumpTo(original) },
        el("strong", { text: name }), el("span", { text }));
}

// ---------- reaction chips ----------
export function chips(item, me, react) {
    const likes = Object.entries(item.likes || {});
    if (!likes.length) return null;
    const by = new Map();
    for (const [who, e] of likes) by.set(e, [...(by.get(e) || []), who]);
    return el("div", { class: "likes" }, ...[...by].map(([e, who]) => {
        const names = who.map((w) => (w === me ? "You" : w)).join(", ");
        const mine = who.includes(me);
        return el("button", { type: "button", "aria-pressed": String(mine), "aria-label": e + " from " + names, title: names, onclick: () => react(e) },
            el("span", { text: e }), who.length > 1 ? el("small", { text: String(who.length) }) : null);
    }));
}

// ---------- the picker ----------
export function closePicker() { document.querySelector(".picker")?.remove(); }

export function openPicker(anchor, { mine, onReact, onReply, onCopy }) {
    closePicker();
    const act = (fn) => () => { closePicker(); fn(); };
    const box = el("div", { class: "picker", role: "group", "aria-label": "React or reply" },
        el("div", { class: "six" }, ...Message.REACTIONS.map((e) => el("button", { type: "button", "aria-label": "React with " + e, "aria-pressed": String(mine === e), text: e, onclick: act(() => onReact(e)) }))),
        el("div", { class: "more" },
            el("button", { type: "button", onclick: act(onReply) }, icon("reply", "icon-sm"), "Reply"),
            onCopy ? el("button", { type: "button", onclick: act(onCopy) }, icon("copy", "icon-sm"), "Copy") : null));
    $("appScreen").append(box);
    const r = anchor.getBoundingClientRect(), b = box.getBoundingClientRect();
    box.style.left = Math.max(8, Math.min(r.left + r.width / 2 - b.width / 2, window.innerWidth - b.width - 8)) + "px";
    box.style.top = (r.top - b.height - 6 > 70 ? r.top - b.height - 6 : Math.min(r.bottom + 6, window.innerHeight - b.height - 8)) + "px";
    box.querySelector("button").focus({ preventScroll: true });
}

export function wire() { $("replyOff").addEventListener("click", clearReply); }
