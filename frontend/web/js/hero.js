// The "try it" panel next to the sign-in form. It is not a drawing: it uses the real crypto.js with two throwaway
// key pairs made in this page. Nothing typed here is sent to the server or saved.

import { $, el, sleep, reduceMotion } from "./dom.js";

const LINES = ["Meet at the library at 6?", "The door code is 4417", "Happy birthday, Ma!"];
let alice = null, bob = null, counter = 0;
let job = 0;               // each new action cancels the one before it
let touched = false;       // the visitor took over, so the example stops typing by itself

function lock(text) {
    counter += 1;
    const header = { version: 2, sender: "you", recipient: "bob", counter, timestamp: Date.now(), pad: Crypto.PAD_TEXT };
    const key = Crypto.deriveMessageKey(Crypto.computeSharedSecret(alice.exchange.privateKey, bob.exchange.publicKeyB64), counter);
    return { header, ...Crypto.encryptEnvelope(alice.identity.privateKey, key, text, header) };
}

// Bob opens it with the key he works out himself, after checking the signature and the tamper check.
function open(m, key) {
    const k = key || Crypto.deriveMessageKey(Crypto.computeSharedSecret(bob.exchange.privateKey, alice.exchange.publicKeyB64), m.header.counter);
    return Crypto.decryptEnvelope(alice.identity.publicKeyB64, k, m.nonceB64, m.ciphertextB64, m.header, m.signatureB64);
}

function wire(cls, ...content) { $("demoWire").className = "demo-wire " + cls; $("demoWire").replaceChildren(...content); }
function bobSees(cls, text) { $("demoBob").className = "demo-bob " + cls; $("demoBob").textContent = text; }

async function show(pause) {
    const id = ++job;
    const text = $("demoSay").value.trim();
    if (!text) { wire("", "Nothing yet"); bobSees("wait", "Waiting for your message"); return null; }
    const m = lock(text);
    wire("", m.ciphertextB64);
    bobSees("wait", $("demoBob").textContent);
    await sleep(pause);
    if (id === job) bobSees("", open(m));
    return m;
}

function takeOver() {
    if (touched) return;
    touched = true;
    if (!$("demoSay").value.trim() || document.activeElement !== $("demoSay")) $("demoSay").value = LINES[0];
}

async function attack(kind) {
    if (!alice) return;
    takeOver();
    if (!$("demoSay").value.trim()) $("demoSay").value = LINES[0];
    const id = ++job;
    const m = lock($("demoSay").value.trim());
    wire("busy", m.ciphertextB64);
    bobSees("", open(m));
    await sleep(600);
    if (id !== job) return;
    if (kind === "read") {
        // The attacker has the whole locked message but no key, so they can only guess one.
        let read = null;
        try { read = open(m, Crypto.randomKey()); } catch (e) { /* the guess is refused, as it should be */ }
        wire("says", read === null ? "No key here, so no message." : read);
        await sleep(2800);
        if (id === job) wire("", m.ciphertextB64);
        return;
    }
    // Change one character of the locked text, then let Bob's real checks look at it.
    const at = 11;
    const swapped = m.ciphertextB64[at] === "X" ? "Y" : "X";
    const changed = { ...m, ciphertextB64: m.ciphertextB64.slice(0, at) + swapped + m.ciphertextB64.slice(at + 1) };
    wire("", m.ciphertextB64.slice(0, at), el("mark", { text: swapped }), m.ciphertextB64.slice(at + 1));
    bobSees("wait", "Checking the seal");
    await sleep(700);
    if (id !== job) return;
    let opened = null;
    try { opened = open(changed); } catch (e) { /* the tamper check caught it */ }
    if (opened === null) bobSees("stop", "Blocked: someone changed this"); else bobSees("", opened);
    await sleep(3600);
    if (id === job) { wire("", m.ciphertextB64); bobSees("", open(m)); }
}

async function example() {
    for (const line of LINES) {
        for (let k = 1; k <= line.length; k++) {
            if (touched || $("authScreen").hidden) return;
            $("demoSay").value = reduceMotion ? line : line.slice(0, k);
            await show(reduceMotion ? 0 : 420);
            if (reduceMotion) return;
        }
        for (let k = 0; k < 16; k++) { if (touched || $("authScreen").hidden) return; await sleep(200); }
    }
}

// Call after Crypto.init().
export function start() {
    alice = Crypto.generateUserKeys();
    bob = Crypto.generateUserKeys();
    $("demoSay").addEventListener("focus", () => { if (!touched) { touched = true; $("demoSay").value = ""; show(0); } });
    $("demoSay").addEventListener("input", () => { touched = true; show(320); });
    $("demoRead").addEventListener("click", () => attack("read"));
    $("demoChange").addEventListener("click", () => attack("change"));
    example();
}
