/**
 * CLI Cryptographic Helper for Python Attack Scripts.
 * Leverages the exact same libsodium.js and crypto.js code used by Client v2.
 */

global.window = {};
global.self = global.window;
global.crypto = require('crypto').webcrypto;
window.crypto = global.crypto;

require('../frontend/shared/vendor/libsodium.js');
require('../frontend/shared/wordlist.js');
require('../frontend/shared/crypto.js');
const Message = require('../frontend/shared/message.js');

const Crypto = window.Crypto;

async function main() {
    await Crypto.init();
    const action = process.argv[2];
    // Input comes as the 2nd argument, or as "-" = read it from stdin (big inputs such as padded files are
    // longer than the Windows command-line limit of about 32 000 characters).
    const raw = process.argv[3] === "-" ? require("fs").readFileSync(0, "utf8") : process.argv[3];
    const input = raw ? JSON.parse(raw) : {};

    try {
        if (action === "generate_keys") {
            const keys = Crypto.generateUserKeys();
            console.log(JSON.stringify({
                identity_pub: keys.identity.publicKeyB64,
                identity_priv: Crypto.toBase64(keys.identity.privateKey),
                exchange_pub: keys.exchange.publicKeyB64,
                exchange_priv: Crypto.toBase64(keys.exchange.privateKey),
                key_signature: keys.keySignatureB64
            }));
        } else if (action === "verify_key_sig") {
            const valid = Crypto.verifyKeySignature(input.identity_pub, input.exchange_pub, input.key_signature);
            console.log(JSON.stringify({ valid }));
        } else if (action === "compute_fingerprint") {
            const fp = Crypto.computeFingerprint(input.pub_a, input.pub_b);
            console.log(JSON.stringify({ fingerprint: fp }));
        } else if (action === "encrypt") {
            const privEx = Crypto.fromBase64(input.sender_exchange_priv);
            const sharedSecret = Crypto.computeSharedSecret(privEx, input.recipient_exchange_pub);
            const msgKey = Crypto.deriveMessageKey(sharedSecret, input.counter);
            const privId = Crypto.fromBase64(input.sender_identity_priv);

            const header = {
                version: 2,
                sender: input.sender,
                recipient: input.recipient,
                counter: input.counter,
                timestamp: input.timestamp || Date.now(),
                is_sensitive: !!input.is_sensitive,
                ttl_seconds: input.ttl_seconds || 60,
                one_time_view: !!input.one_time_view,
                require_passphrase: !!input.require_passphrase
            };
            // Step 11.4: pad like chat.js (pass "pad": false to build an old-style unpadded message).
            if (input.pad !== false) header.pad = Crypto.PAD_TEXT;
            if (input.fmt) header.fmt = input.fmt;   // step 12.5: the text is a JSON body, like chat.js
            // 🔒SM2 texts for Telegram carry channel = "telegram" as the last header field, like chat.js.
            if (input.channel) header.channel = input.channel;

            const env = Crypto.encryptEnvelope(privId, msgKey, input.plaintext, header);
            Crypto.scrub(msgKey);

            console.log(JSON.stringify({
                header,
                nonce: env.nonceB64,
                ciphertext: env.ciphertextB64,
                signature: env.signatureB64
            }));
        } else if (action === "recovery_phrase") {
            console.log(JSON.stringify({ phrase: Crypto.generateRecoveryPhrase(), words: globalThis.SM2_WORDLIST.length }));
        } else if (action === "recovery_seal") {
            // keys = the same fields generate_keys prints; exportKeys() wants the key objects, so build the plain export directly
            const exported = { idPub: input.identity_pub, idPriv: input.identity_priv, exPub: input.exchange_pub,
                               exPriv: input.exchange_priv, sig: input.key_signature };
            console.log(JSON.stringify(Crypto.sealRecovery(input.phrase, exported)));
        } else if (action === "local_vault_blob_as_recovery") {
            // A ciphertext made the way the LOCAL vault does it (associated data "sm2-local-v1"), under the same key the
            // phrase would give: openRecovery must refuse it (domain separation).
            const { key, saltB64 } = Crypto.derivePassphraseKey(Crypto.normalizeRecoveryPhrase(input.phrase));
            const sealed = Crypto.sealLocal(key, { idPub: "x", idPriv: "y" });
            console.log(JSON.stringify({ salt: saltB64, nonce: sealed.n, ciphertext: sealed.c }));
        } else if (action === "recovery_open") {
            try {
                const o = Crypto.openRecovery(input.phrase, input.blob);
                console.log(JSON.stringify({ ok: true, identity_pub: o.idPub, exchange_pub: o.exPub, identity_priv: o.idPriv }));
            } catch (e) {
                console.log(JSON.stringify({ ok: false, error: e.message }));
            }
        } else if (action === "decrypt") {
            const privEx = Crypto.fromBase64(input.recipient_exchange_priv);
            const sharedSecret = Crypto.computeSharedSecret(privEx, input.sender_exchange_pub);
            const msgKey = Crypto.deriveMessageKey(sharedSecret, input.header.counter);

            const plaintext = Crypto.decryptEnvelope(
                input.sender_identity_pub,
                msgKey,
                input.nonce,
                input.ciphertext,
                input.header,
                input.signature
            );
            Crypto.scrub(msgKey);

            console.log(JSON.stringify({ status: "success", plaintext }));
        // ---------- workspaces (step 11): same crypto.js functions the browser uses ----------
        } else if (action === "sign_text") {
            const sig = Crypto.signText(Crypto.fromBase64(input.identity_priv), input.text);
            console.log(JSON.stringify({ signature: sig }));
        } else if (action === "encrypt_file") {
            const f = Crypto.encryptFile(Crypto.fromBase64(input.data_b64));
            console.log(JSON.stringify({ key: f.keyB64, hash: f.hashB64, blob_b64: Crypto.toBase64(f.blob) }));
        } else if (action === "encrypt_file_legacy") {
            // Test only: builds a file the way the app did before step 11.4 (no padding, label "sm2-file-v1"),
            // to check that old files still open after the change.
            const s = Crypto.sodium;
            const key = s.crypto_aead_xchacha20poly1305_ietf_keygen();
            const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
            const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(Crypto.fromBase64(input.data_b64), s.from_string("sm2-file-v1"), null, nonce, key);
            const blob = new Uint8Array(nonce.length + ct.length);
            blob.set(nonce, 0);
            blob.set(ct, nonce.length);
            console.log(JSON.stringify({ key: Crypto.toBase64(key), hash: Crypto.toBase64(s.crypto_generichash(32, blob)), blob_b64: Crypto.toBase64(blob) }));
        } else if (action === "decrypt_file") {
            try {
                const bytes = Crypto.decryptFile(Crypto.fromBase64(input.blob_b64), input.key, input.hash);
                console.log(JSON.stringify({ ok: true, data_b64: Crypto.toBase64(bytes) }));
            } catch (e) {
                console.log(JSON.stringify({ ok: false, error: e.message.split(":")[0] }));
            }
        } else if (action === "watermark") {
            const tag = Crypto.watermarkTag(Crypto.fromBase64(input.ws_key_b64), input.channel, input.member);
            console.log(JSON.stringify({ tag, text: input.text === undefined ? null : Crypto.addWatermark(input.text, tag) }));
        } else if (action === "read_watermark") {
            console.log(JSON.stringify({ tag: Crypto.readWatermark(input.text), clean: Crypto.stripWatermark(input.text) }));
        } else if (action === "message_id") {
            console.log(JSON.stringify({ id: Message.newId() }));
        } else if (action === "message_parse") {         // the receiving app's strict check, on several bodies at once
            console.log(JSON.stringify({ results: input.bodies.map((b) => Message.parse(b)) }));
        } else if (action === "message_react") {         // applies checked reactions to a small history, like chat.js
            const items = input.items;
            for (const r of input.reactions) Message.applyReaction(items, r.body, r.who);
            console.log(JSON.stringify({ items }));
        } else if (action === "message_print") {
            console.log(JSON.stringify({ print: Message.print(input.item) }));
        } else if (action === "message_is_new") {
            console.log(JSON.stringify({ results: input.pairs.map(([c, seen]) => Message.isNew(c, seen)) }));
        } else if (action === "key_tag") {
            console.log(JSON.stringify({ tag: Crypto.keyTag(input.identity_pub) }));
        } else if (action === "verify_roster") {
            try {
                const r = Crypto.verifyRoster(input.roster, input.signature, input.admin_identity_pub, input.scope, input.id);
                console.log(JSON.stringify({ ok: true, roster: r }));
            } catch (e) {
                console.log(JSON.stringify({ ok: false, error: e.message }));
            }
        } else if (action === "group_encrypt") {
            const shared = Crypto.computeSharedSecret(Crypto.fromBase64(input.sender_exchange_priv), input.recipient_exchange_pub);
            const key = Crypto.deriveGroupMessageKey(shared, input.counter);
            const header = { version: 2, sender: input.sender, recipient: input.recipient, counter: input.counter,
                timestamp: input.timestamp || Date.now(), group: input.group, pad: Crypto.PAD_TEXT };
            const env = Crypto.encryptEnvelope(Crypto.fromBase64(input.sender_identity_priv), key, JSON.stringify({ t: "text", text: input.text }), header);
            Crypto.scrub(key);
            console.log(JSON.stringify({ header, nonce: env.nonceB64, ciphertext: env.ciphertextB64, signature: env.signatureB64 }));
        } else if (action === "group_decrypt") {
            const shared = Crypto.computeSharedSecret(Crypto.fromBase64(input.recipient_exchange_priv), input.sender_exchange_pub);
            const key = Crypto.deriveGroupMessageKey(shared, input.header.counter);
            const body = JSON.parse(Crypto.decryptEnvelope(input.sender_identity_pub, key, input.nonce, input.ciphertext, input.header, input.signature));
            Crypto.scrub(key);
            console.log(JSON.stringify({ status: "success", text: body.text }));
        } else {
            console.error(JSON.stringify({ status: "error", error: "Unknown action" }));
            process.exit(1);
        }
    } catch (err) {
        console.log(JSON.stringify({ status: "error", error: err.message }));
    }
}

main();
