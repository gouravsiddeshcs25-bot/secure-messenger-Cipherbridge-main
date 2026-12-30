// "Try to break it": four attacks a visitor can do by hand.
// Right side: the app's real crypto.js and message.js, with keys made in this page. Left side: a simulation of an app that
// sends readable text and checks nothing. Nothing is sent to the server.

import { $, el, icon } from "/v2/m/dom.js";

let alice, bob, mallory;
let counter = 0;
let now = "change";
const tried = new Set();

const text = () => $("say").value.trim() || "Hi";
const secretWith = (mine, theirs) => Crypto.computeSharedSecret(mine.exchange.privateKey, theirs.exchange.publicKeyB64);

// Alice's app, then Bob's app: the same calls, in the same order, as chat.js.
function lock(words) {
    counter += 1;
    const header = { version: 2, sender: "alice", recipient: "bob", counter, timestamp: Date.now(), pad: Crypto.PAD_TEXT, fmt: Message.FORMAT };
    const env = Crypto.encryptEnvelope(alice.identity.privateKey, Crypto.deriveMessageKey(secretWith(alice, bob), counter), JSON.stringify(Message.text(Message.newId(), words)), header);
    return { header, ...env };
}
function open(m, key) {
    const k = key || Crypto.deriveMessageKey(secretWith(bob, alice), m.header.counter);
    return Message.parse(Crypto.decryptEnvelope(alice.identity.publicKeyB64, k, m.nonceB64, m.ciphertextB64, m.header, m.signatureB64)).text;
}

// ---------- pieces of the page ----------
const bubble = (...words) => el("div", { class: "got" }, ...words);
const bad = (words) => el("div", { class: "verdict bad" }, icon("alert", "icon-sm"), el("span", { text: words }));
const good = (words) => el("div", { class: "verdict good" }, icon("shield", "icon-sm"), el("span", { text: words }));
const button = (words, onclick, main) => el("button", { type: "button", class: "btn " + (main ? "btn-primary" : "btn-quiet"), text: words, onclick });

function side(strong, held, heldNode, whose, ...does) {
    const screen = el("div", { class: "screen-of", role: "status" });
    const show = (...nodes) => screen.replaceChildren(el("p", { text: whose }), ...nodes);
    const node = el("section", { class: "side " + (strong ? "strong" : "weak") },
        el("h2", { text: strong ? "Secure Messenger" : "An app without protection" }),
        el("div", { class: "held" }, el("p", { text: held }), heldNode), screen, el("div", { class: "does" }, ...does));
    return { node, show };
}
const strip = (words) => el("div", { class: "chars", text: words });

// Every character is a button: click one to change it.
function editable(words, marks, onPick, label) {
    return el("div", { class: "chars", role: "group", "aria-label": label }, ...[...words].slice(0, 220).map((ch, i) =>
        el("button", { type: "button", tabindex: i ? "-1" : "0", class: marks.has(i) ? "hit" : "", text: ch, onclick: () => onPick(i) })));
}

function explain(title, words) {
    if (!tried.has(now)) {
        tried.add(now);
        document.querySelector('[data-attack="' + now + '"]').append(icon("check", "icon-sm done"));
    }
    $("why").replaceChildren(el("strong", { text: title }), words);
    $("why").hidden = false;
}

// ---------- the four attacks ----------
const attacks = {
    change() {
        $("task").textContent = "Click any character in the message you caught, on both sides, and see what Bob gets.";
        const words = text(), m = lock(words);
        let plain = [...words], cipher = m.ciphertextB64;
        const plainHits = new Set(), cipherHits = new Set();
        const next = (ch) => /\d/.test(ch) ? String((Number(ch) + 4) % 10) : ch === "x" ? "y" : "x";
        const weak = side(false, "You caught", el("div"), "Bob's screen", button("Change it for me", () => hitPlain(Math.max(0, plain.findIndex((c) => /\d/.test(c)))), true));
        const strong = side(true, "You caught", el("div"), "Bob's screen", button("Change it for me", () => hitCipher(11), true));
        const draw = () => {
            weak.node.querySelector(".held").lastChild.replaceWith(editable(plain.join(""), plainHits, hitPlain, "The readable message. Pick a character to change"));
            strong.node.querySelector(".held").lastChild.replaceWith(editable(cipher, cipherHits, hitCipher, "The locked message. Pick a character to change"));
        };
        function hitPlain(i) {
            plain[i] = next(plain[i]); plainHits.add(i); draw();
            weak.show(bubble(...plain.map((c, k) => (plainHits.has(k) ? el("mark", { text: c }) : c))), bad("Bob believes it. Nothing tells him you changed it."));
        }
        function hitCipher(i) {
            cipher = cipher.slice(0, i) + (cipher[i] === "X" ? "Y" : "X") + cipher.slice(i + 1); cipherHits.add(i); draw();
            if (cipher === m.ciphertextB64) { cipherHits.clear(); draw(); return strong.show(bubble(open(m)), el("p", { text: "Back to the original, so it opens." })); }
            let got = null;
            try { got = open({ ...m, ciphertextB64: cipher }); } catch (e) { /* refused */ }
            strong.show(got === null ? good("Refused. Bob never sees the changed message.") : bad("It opened: " + got));
            if (got === null) explain("What stopped you: Alice's signature", "Her app signs every locked message, and Bob's app checks the signature first. One different character and it no longer fits. A second check, the tamper tag inside the encryption, would catch it too.");
        }
        draw();
        weak.show(bubble(words)); strong.show(bubble(open(m)));
        return [weak, strong];
    },

    twice() {
        $("task").textContent = "You kept a copy of the message. Deliver it to Bob again.";
        const words = text(), m = lock(words);
        const got = [bubble(words)], checked = [bubble(open(m))];
        const seen = m.header.counter;                 // Bob's app remembers the last message number it accepted
        const weak = side(false, "Your copy", strip(words), "Bob's screen", button("Send the copy", () => {
            if (got.length < 5) got.push(bubble(words));
            weak.show(...got, bad("Bob got it " + got.length + " times. He may do it " + got.length + " times."));
        }, true));
        const strong = side(true, "Your copy", strip(m.ciphertextB64), "Bob's screen", button("Send the copy", () => {
            if (Message.isNew(m.header.counter, seen)) return strong.show(...checked, bubble(open(m)), bad("It was accepted twice. That should never happen."));
            strong.show(...checked, good("Blocked: message number " + m.header.counter + " was already used."));
            explain("What stopped you: the message number", "Every message carries a number that may be used once and must go up. You can't give the copy a new number, because the number is covered by Alice's signature.");
        }, true));
        weak.show(...got); strong.show(...checked);
        return [weak, strong];
    },

    swap() {
        $("task").textContent = "Alice and Bob have talked before. Now tell Alice's app that your key is Bob's new key.";
        const words = text();
        const before = Crypto.computeFingerprint(alice.identity.publicKeyB64, bob.identity.publicKeyB64);
        const weak = side(false, "Bob's key on your server", strip(bob.exchange.publicKeyB64), "Your screen", button("Swap the key", () => {
            weak.node.querySelector(".chars").textContent = mallory.exchange.publicKeyB64;
            weak.show(bubble(words), bad("Alice's app locked it with your key. You read it, and she never knew."));
        }, true));
        const strong = side(true, "Bob's key on your server", strip(bob.identity.publicKeyB64), "Alice's screen", button("Swap the key", () => {
            strong.node.querySelector(".chars").textContent = mallory.identity.publicKeyB64;
            // The attacker's key is correctly signed (by the attacker), so the signature check alone would accept it.
            const signed = Crypto.verifyKeySignature(mallory.identity.publicKeyB64, mallory.exchange.publicKeyB64, mallory.keySignatureB64);
            const state = Message.keyState(bob.identity.publicKeyB64, mallory.identity.publicKeyB64);
            if (state !== "changed" || !signed) return strong.show(bad("The app didn't notice. That should never happen."));
            strong.show(good("Bob's security key changed. Sending is paused."), el("div", { class: "numbers" },
                el("span", { text: "Safety number before" }), el("b", { text: before }),
                el("span", { text: "Safety number now" }), el("b", { text: Crypto.computeFingerprint(alice.identity.publicKeyB64, mallory.identity.publicKeyB64) })));
            explain("What stopped you: Alice's app remembers Bob's key", "Nothing is sent until Alice compares the new safety number with Bob. The limit: on their very first contact there is nothing to compare with yet, so checking the safety number once in person matters.");
        }, true));
        weak.show(el("p", { text: "Waiting for Alice's message" })); strong.show(el("p", { text: "Ready to send: " + words }));
        return [weak, strong];
    },

    guess() {
        $("task").textContent = "You have the whole message but not the key. Try to open it anyway.";
        const words = text(), m = lock(words);
        let guesses = 0, opened = 0;
        const attempt = (n) => {
            const start = performance.now();
            for (let k = 0; k < n; k++) {
                const key = Crypto.randomKey();
                try { open(m, key); opened += 1; } catch (e) { /* wrong key */ }
                Crypto.scrub(key);
            }
            guesses += n;
            const took = n > 1 ? " The last " + n + " took " + ((performance.now() - start) / 1000).toFixed(1) + " s." : "";
            strong.show(good(guesses + (guesses === 1 ? " guess, " : " guesses, ") + opened + " opened." + took));
            explain("What stopped you: the number of possible keys", "It is a number with 78 digits, so guessing won't get there. A real attacker would go for the devices instead: whoever unlocks Alice's phone can read her chats.");
        };
        const weak = side(false, "You caught", strip(words), "Your screen", button("Open it", () => weak.show(bubble(words), bad("No key needed. It was never locked.")), true));
        const strong = side(true, "You caught", strip(m.ciphertextB64), "Your screen", button("Guess a key", () => attempt(1), true), button("Guess 500 more", () => attempt(500)));
        weak.show(el("p", { text: "Nothing opened yet" })); strong.show(el("p", { text: "Nothing opened yet" }));
        return [weak, strong];
    },
};

function pick(name) {
    now = name;
    for (const b of $("picks").children) b.setAttribute("aria-pressed", String(b.dataset.attack === name));
    $("why").hidden = true;
    $("stage").replaceChildren(...attacks[name]().map((s) => s.node));
}

try {
    await Crypto.init();
    [alice, bob, mallory] = [1, 2, 3].map(() => Crypto.generateUserKeys());
    $("picks").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) pick(b.dataset.attack); });
    $("say").addEventListener("input", () => pick(now));
    pick("change");
} catch (e) {
    $("task").textContent = "The encryption library didn't load. Reload the page.";
}
