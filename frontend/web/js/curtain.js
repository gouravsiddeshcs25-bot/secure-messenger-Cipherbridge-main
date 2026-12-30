// The curtain: drag the line across a chat to see the same messages the way our server had them.
// It shows the REAL stored envelopes (the exact JSON that went through the server), not made-up letters.
// It only reads what is already in this browser. Nothing is asked from the server and nothing is changed.

import { $, el, icon, timeLabel, reduceMotion, sleep } from "./dom.js";

let cut = 100;             // where the line is, in percent from the left; 100 = closed
let group = false;         // a channel is open (each member gets their own locked copy)
let layer, back, desk, grip, watcher;
let trying = 0;            // the newest "try to open" wins

const mid = () => $("mid");
// Where it stops when opened with a button: just left of the messages, so none of them is hidden behind the line.
const rest = () => Math.max(24, parseFloat(getComputedStyle($("thread")).paddingLeft) - 14) / mid().clientWidth * 100;

// ---------- what the server could see for one message ----------
function describe(item) {
    let env = null;
    try { env = item.wire ? JSON.parse(item.wire) : null; } catch (e) { /* damaged entry: treated as not kept */ }
    if (item.via === "telegram") return { env, never: true, who: "Not on our server", when: "", size: "", note: "This one went through Telegram as a sealed text. Our server never had it." };
    if (!env || !env.header) return { env: null, who: "Not kept here", when: timeLabel(item.ts), size: "", note: "This device kept no copy of the envelope, so there is nothing to show. The server had a locked one." };
    const h = env.header;
    const bytes = Math.floor(env.ciphertext.replace(/=+$/, "").length * 3 / 4);
    return { env, who: h.sender + " to " + h.recipient, when: timeLabel(h.timestamp), size: bytes + " bytes",
        note: h.group && item.dir === "out" ? "This is one member's copy. Every member gets their own, locked with a different key."
            : h.is_sensitive ? "Our server can also see that this one is marked sensitive and has a timer." : "" };
}

// ---------- building the server's copy ----------
// Same shapes in the same places as the chat, so the line cuts straight through each message.
// The copy is built from the envelope only: the readable text is never put into it.
function veil() {
    const thread = $("thread");
    const nodes = [...thread.children].map((n) => {
        if (n.classList.contains("day")) return el("div", { class: "day", text: n.textContent });
        const box = n.querySelector(".bubble, .secret") || n;
        const r = box.getBoundingClientRect();
        if (!n.sealedItem) {
            const gap = el("div", { class: "gap" });
            gap.style.height = n.getBoundingClientRect().height + "px";
            const m = getComputedStyle(n);
            gap.style.margin = m.marginTop + " 0 " + m.marginBottom;
            return gap;
        }
        const copy = el("div", { class: "msg " + n.sealedItem.dir + (n.querySelector(".from") ? " named" : "") }, envelope(n.sealedItem, r));
        copy.style.height = n.getBoundingClientRect().height + "px";      // reactions make a message a little taller
        return copy;
    });
    back.replaceChildren(...nodes);
    back.scrollTop = thread.scrollTop;
}

function envelope(item, r) {
    const d = describe(item);
    const code = el("span", { class: "code", text: d.env && !d.never ? d.env.ciphertext.slice(0, Math.ceil(r.width * r.height / 90)) : "" });
    const label = el("span", { class: "lab" }, el("b", { class: "k-who", text: d.who }),
        d.when ? el("span", {}, el("i", { class: "k-when", text: d.when }), " ", el("i", { class: "k-size", text: d.size })) : null);
    const node = el("button", { type: "button", class: "envelope" + (r.height > 62 ? " tall" : "") + (d.env && !d.never ? "" : " missing"),
        "aria-label": "Sealed message, " + d.who + " " + d.when + ". Try to open it" }, code, label, el("span", { class: "wax" }, icon("lock", "icon-sm")));
    node.style.width = r.width + "px";
    node.style.height = r.height + "px";
    node.addEventListener("click", () => tryOpen(node, d));
    return node;
}

// ---------- the tray at the bottom ----------
function showDesk(title, sub, ...content) {
    const close = el("button", { type: "button", class: "icon-btn", "aria-label": "Close", onclick: closeDesk }, icon("x", "icon-sm"));
    desk.replaceChildren(el("div", { class: "desk-head" }, el("strong", { text: title }), el("span", { text: sub }), close), ...content);
    desk.hidden = false;
}

function closeDesk() {
    trying += 1;
    desk.hidden = true;
    back.querySelector(".try")?.classList.remove("try");
}

// A real attempt with the real decrypt function. The server has the whole envelope but not the key, so it can only
// guess one: we guess a random 256-bit key, exactly once, and report what crypto.js answers.
async function tryOpen(node, d) {
    closeDesk();
    const id = trying;
    void node.offsetWidth;
    node.classList.add("try");
    if (!d.env || d.never) return showDesk(d.who, d.when, el("p", { text: d.note }));
    const verdict = el("p", { class: "verdict" }, el("span", { class: "spinner" }), "Trying to open it with a guessed key");
    showDesk(d.who, d.when + ", " + d.size, el("p", { class: "cipher desk-code", text: d.env.ciphertext }), verdict);
    await sleep(900);
    if (id !== trying) return;
    let opened = false;
    const key = Crypto.randomKey();
    try {
        Crypto.decryptEnvelope(signerKey(d.env.header.sender), key, d.env.nonce, d.env.ciphertext, d.env.header, d.env.signature);
        opened = true;
    } catch (e) { /* refused, as it should be */ } finally { Crypto.scrub(key); }
    verdict.replaceChildren(icon("lock", "icon-sm"), opened ? "It opened. That should never happen: please report it."
        : "Can't be opened. The key is only on " + (group ? "the members' devices." : "your two devices."));
    if (d.note) desk.append(el("p", { class: "desk-note", text: d.note }));
}

let signerKey = () => "";        // chat.js tells us how to find a sender's public key

// ---------- moving the line ----------
function setCut(v) {
    const opening = cut >= 100 && v < 100;
    cut = v;
    const m = mid();
    m.style.setProperty("--cut", v + "%");
    m.classList.toggle("shut", v >= 100);
    m.classList.toggle("slim", v > 66);
    grip.setAttribute("aria-valuenow", String(Math.round(100 - v)));
    $("curtainBtn").setAttribute("aria-pressed", String(v < 100));
    if (opening) {
        veil();
        watcher.observe($("thread"), { childList: true });
    } else if (v >= 100) {
        watcher.disconnect();
        closeDesk();
        layer.dataset.look = "";
        for (const b of layer.querySelectorAll(".sees button")) b.setAttribute("aria-pressed", "false");
        back.replaceChildren();
    }
}

let sliding = 0;
async function slide(to) {
    const id = ++sliding;
    const from = cut;
    const start = performance.now();
    if (!reduceMotion) {
        await new Promise((done) => {
            (function frame() {
                if (id !== sliding) return done();
                const p = Math.min(1, (performance.now() - start) / 420);
                setCut(from + (to - from) * (1 - Math.pow(1 - p, 3)));
                if (p < 1) requestAnimationFrame(frame); else done();
            })();
        });
    }
    if (id === sliding) setCut(to);
}

export function toggle() { slide(cut < 100 ? 100 : rest()); }

// Every time another chat opens: closed again, so nobody is surprised by it.
export function reset(isGroup) {
    group = !!isGroup;
    sliding += 1;
    if (layer) setCut(100);
}

function lookButton(kind, text, sees) {
    return el("button", { type: "button", class: sees ? "" : "cant", "aria-pressed": "false", onclick: (e) => {
        const on = layer.dataset.look !== kind;
        closeDesk();
        layer.dataset.look = on ? kind : "";
        for (const b of layer.querySelectorAll(".sees button")) b.setAttribute("aria-pressed", String(on && b === e.currentTarget));
        if (!on) return;
        const say = {
            who: ["Our server sees who writes to whom", "It needs the names to deliver the message."],
            when: ["Our server sees when", "The sending time is in the envelope, next to the names."],
            size: ["Our server sees roughly how big", "Text is padded in steps of 256 bytes, so “ok” and a full sentence look the same."],
            words: ["Our server can't read the words", "The keys are only on " + (group ? "the members' devices." : "your two devices.") + " Tap an envelope to try."],
        }[kind];
        showDesk(say[0], "", el("p", { text: say[1] }));
    } }, icon(sees ? "eye" : "lock", "icon-sm"), text);
}

export function wire(findKey) {
    signerKey = findKey;
    back = el("div", { class: "thread server-copy" });
    desk = el("div", { class: "desk", role: "status", hidden: true });
    layer = el("div", { class: "server-side", role: "region", "aria-label": "Our server's side" }, el("div", { class: "rack", "aria-hidden": "true" }), back,
        el("div", { class: "sees" }, el("strong", { text: "Our server's side" }),
            el("div", {}, lookButton("who", "Who", true), lookButton("when", "When", true), lookButton("size", "Size", true), lookButton("words", "Words", false))), desk);
    grip = el("div", { class: "grip", role: "slider", tabindex: "0", title: "Drag to see what our server stores", "aria-label": "Drag to see what our server stores", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": "0" },
        el("span", { class: "knob" }, icon("server")));
    mid().append(layer, grip);
    // New message, or a sent one finishing: rebuild the copy once the chat has settled.
    watcher = new MutationObserver(() => requestAnimationFrame(() => { if (cut < 100) veil(); }));

    let down = false;
    let moved = false;
    grip.addEventListener("pointerdown", (e) => { down = true; moved = false; sliding += 1; grip.setPointerCapture(e.pointerId); mid().classList.add("drag"); });
    grip.addEventListener("pointermove", (e) => {
        if (!down) return;
        const r = mid().getBoundingClientRect();
        moved = true;
        setCut(Math.max(0, Math.min(100, (e.clientX - r.left) / r.width * 100)));
    });
    const up = () => {
        if (!down) return;
        down = false;
        mid().classList.remove("drag");
        if (!moved) toggle(); else if (cut > 92) slide(100);
    };
    grip.addEventListener("pointerup", up);
    grip.addEventListener("pointercancel", up);
    grip.addEventListener("keydown", (e) => {
        const step = { ArrowLeft: -8, ArrowRight: 8 }[e.key];
        if (step) { e.preventDefault(); setCut(Math.max(0, Math.min(100, cut + step))); }
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); }
    });
    const thread = $("thread");
    thread.addEventListener("scroll", () => { if (cut < 100 && Math.abs(back.scrollTop - thread.scrollTop) > 1) back.scrollTop = thread.scrollTop; });
    back.addEventListener("scroll", () => { if (cut < 100 && Math.abs(back.scrollTop - thread.scrollTop) > 1) thread.scrollTop = back.scrollTop; });
    window.addEventListener("resize", () => { if (cut < 100) veil(); });
    $("curtainBtn").addEventListener("click", toggle);
    setCut(100);
}
