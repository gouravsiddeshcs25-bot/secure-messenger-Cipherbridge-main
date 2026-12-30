/**
 * What is INSIDE an encrypted message, and the small rules around it (step 12.5).
 * Used by the web app, the Mini App, the "Try to break it" page and the attack lab (attacks/crypto_helper.js), so all of
 * them follow exactly the same rules. No encryption here: that is only in crypto.js.
 *
 * Bodies (JSON, before encryption):
 *   { t: "text",  mid, text, re?, rh? }   a message; `re` = the id of the message it answers, `rh` = that message's print
 *   { t: "react", to, h, e }              a reaction to message `to` with print `h`; e = one of REACTIONS, or "" to take it back
 * The print is a hash of the words. Without it a dishonest channel member could send different texts under one id to
 * different people, and a thumbs up meant for one text would show under the other.
 * The server sees one more encrypted envelope. It can't see that it is a reply or a reaction, or to what.
 */
const Message = {
    FORMAT: 1,                                   // header field `fmt`; without it the text is plain (older messages, 🔒SM2)
    REACTIONS: ["👍", "❤️", "😂", "😮", "😢", "🙏"],
    ID: /^[A-Za-z0-9_-]{22}$/,                   // 16 random bytes in base64url

    newId() {
        const s = window.Crypto.sodium;
        return s.to_base64(s.randombytes_buf(16), s.base64_variants.URLSAFE_NO_PADDING);
    },

    /** A short hash of what a stored message says (the invisible leak mark is left out: it differs per member). */
    print(item) {
        const C = window.Crypto;
        return C.hashText(item.file ? "file|" + item.file.hash : "text|" + C.stripWatermark(String(item.text))).slice(0, 22);
    },

    /** `target` = { mid, print } of the message being answered, or nothing. */
    text(mid, text, target) { return target ? { t: "text", mid, text, re: target.mid, rh: target.print } : { t: "text", mid, text }; },
    react(item, e) { return { t: "react", to: item.mid, h: this.print(item), e }; },

    /**
     * Checks a decrypted body strictly and returns it, or null. Anything unexpected is refused, also extra fields:
     * so a sender can't, for example, send along their own version of the text they "quote".
     * `oldChannel`: channel texts from before step 12.5 have no id.
     */
    check(body, oldChannel) {
        if (!body || typeof body !== "object" || Array.isArray(body)) return null;
        const only = (...allowed) => Object.keys(body).every((k) => allowed.includes(k));
        const id = (v) => typeof v === "string" && this.ID.test(v);
        if (body.t === "text") {
            const idOk = id(body.mid) || (oldChannel && body.mid === undefined);
            return only("t", "mid", "text", "re", "rh") && idOk && typeof body.text === "string" && body.text.length > 0
                && (body.re === undefined ? body.rh === undefined : id(body.re) && id(body.rh)) ? body : null;
        }
        if (body.t === "react") {
            return only("t", "to", "h", "e") && id(body.to) && id(body.h) && (body.e === "" || this.REACTIONS.includes(body.e)) ? body : null;
        }
        return null;
    },

    parse(plaintext) {
        try { return this.check(JSON.parse(plaintext)); } catch (e) { return null; }
    },

    find(items, mid) { return (mid && items.find((i) => i.mid === mid)) || null; },

    /** The message an answer points to: same id AND same words, else null. */
    target(items, mid, print) {
        const item = this.find(items, mid);
        return item && this.print(item) === print ? item : null;
    },

    /**
     * Stores `who`'s reaction on the message it points to. `who` is the checked sender, never a name from the body.
     * Returns the message if something changed, else null (also when that message isn't on this device).
     */
    applyReaction(items, body, who) {
        const item = this.target(items, body.to, body.h);
        if (!item || ((item.likes || {})[who] || "") === body.e) return null;
        const likes = { ...item.likes };
        if (body.e) likes[who] = body.e; else delete likes[who];
        if (Object.keys(likes).length) item.likes = likes; else delete item.likes;
        return item;
    },

    /** A usable message number. libsodium's key derivation throws above 2^31-1, so a bigger one must never reach it. */
    MAX_NUMBER: 0x7fffffff,
    validNumber(counter) { return Number.isInteger(counter) && counter > 0 && counter <= this.MAX_NUMBER; },

    /** Replay rule: every message number may be used once and must go up. */
    isNew(counter, lastSeen) { return this.validNumber(counter) && counter > (lastSeen || 0); },

    /** Names that mean something else inside JavaScript objects ("constructor", "__proto__"). Never used as a contact. */
    badName(name) { return typeof name !== "string" || name in Object.prototype; },

    /** Trust on first use: "first" (remember it), "same", or "changed" (stop and ask the person to check). */
    keyState(remembered, offered) { return !remembered ? "first" : remembered === offered ? "same" : "changed"; }
};

if (typeof window !== "undefined") window.Message = Message;
if (typeof module !== "undefined" && module.exports) module.exports = Message;
