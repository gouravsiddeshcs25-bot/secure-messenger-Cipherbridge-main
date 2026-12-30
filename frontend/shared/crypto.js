/**
 * Cryptographic Subsystem for Secure Messenger v2.
 * 
 * DESIGN PRINCIPLES & CRYPTO RULES:
 * 1. Proven primitives only via libsodium: No invented or home-rolled algorithms.
 * 2. Identity & Authentication: Ed25519 (crypto_sign) for long-term user signing keys.
 *    - WHY: Binds every message and exchange key to an immutable identity.
 * 3. Key Exchange: X25519 (crypto_kx / crypto_scalarmult) for Diffie-Hellman secret agreement.
 *    - WHY: Provides 128-bit post-computation curve security without transmitting private keys.
 * 4. Out-of-band Verification: Deterministic safety number / fingerprint computed over
 *    lexicographically ordered public identity keys.
 *    - WHY: Alice and Bob can compare fingerprints over a voice/in-person channel to detect MITM key swaps.
 * 5. Per-Message Keys: Key Derivation Function (crypto_kdf_derive_from_key).
 *    - WHY: Each message uses its own 256-bit key derived from the shared secret + counter, so one leaked
 *      message key does not reveal other message keys.
 *    - LIMIT: every message key comes from the same shared secret. Anyone who steals that secret (or a private
 *      key) can derive all of them. This is NOT forward secrecy; a Double Ratchet would add that (future work).
 * 6. Authenticated Encryption: ChaCha20-Poly1305 IETF (crypto_aead_chacha20poly1305_ietf).
 *    - WHY: Provides 256-bit encryption with a 128-bit authentication tag covering both ciphertext
 *      and message header (associated data). Any server or network tampering immediately fails decryption.
 * 7. Local key storage: Argon2id (crypto_pwhash) turns the password into a storage key, and
 *    XChaCha20-Poly1305 encrypts private keys and chat history before they go into localStorage.
 *    - WHY: Memory-hard hashing slows down GPU brute-forcing if someone copies the browser's storage.
 * 8. Zeroization: libsodium.memzero() immediately clears sensitive key material from memory.
 */

const Crypto = {
    // Reference to ready libsodium instance
    sodium: null,

    /**
     * Initializes libsodium asynchronously.
     */
    async init() {
        if (this.sodium) return this.sodium;
        if (!window.sodium) {
            throw new Error("libsodium vendor script not loaded.");
        }
        await window.sodium.ready;
        this.sodium = window.sodium;
        return this.sodium;
    },

    /**
     * Converts Uint8Array to URL-safe / standard Base64 string.
     */
    toBase64(bytes) {
        return this.sodium.to_base64(bytes, this.sodium.base64_variants.ORIGINAL);
    },

    /**
     * Converts Base64 string to Uint8Array.
     */
    fromBase64(b64Str) {
        return this.sodium.from_base64(b64Str, this.sodium.base64_variants.ORIGINAL);
    },

    /**
     * Generates a complete user key bundle:
     * - Ed25519 identity keypair (for signatures)
     * - X25519 exchange keypair (for Diffie-Hellman key agreement)
     * - Signature of the exchange public key using the identity private key
     * 
     * WHY: Prevents an adversary from replacing Bob's exchange key with their own
     * while retaining Bob's public identity.
     */
    generateUserKeys() {
        const s = this.sodium;
        const identityKeypair = s.crypto_sign_keypair();
        const exchangeKeypair = s.crypto_kx_keypair();

        // Sign the exchange public key with identity private key
        const keySignature = s.crypto_sign_detached(
            exchangeKeypair.publicKey,
            identityKeypair.privateKey
        );

        return {
            identity: {
                publicKey: identityKeypair.publicKey,
                privateKey: identityKeypair.privateKey,
                publicKeyB64: this.toBase64(identityKeypair.publicKey)
            },
            exchange: {
                publicKey: exchangeKeypair.publicKey,
                privateKey: exchangeKeypair.privateKey,
                publicKeyB64: this.toBase64(exchangeKeypair.publicKey)
            },
            keySignatureB64: this.toBase64(keySignature)
        };
    },

    /**
     * Verifies that an exchange public key was genuinely signed by the corresponding identity key.
     * Returns true if valid, false if tampered or forged.
     */
    verifyKeySignature(identityPubkeyB64, exchangePubkeyB64, signatureB64) {
        const s = this.sodium;
        try {
            const idPub = this.fromBase64(identityPubkeyB64);
            const exPub = this.fromBase64(exchangePubkeyB64);
            const sig = this.fromBase64(signatureB64);
            return s.crypto_sign_verify_detached(sig, exPub, idPub);
        } catch (e) {
            return false;
        }
    },

    /**
     * Computes a deterministic Safety Number / Fingerprint for two participants.
     * Public keys are sorted lexicographically so both Alice and Bob compute
     * the exact same fingerprint regardless of who initiates the conversation.
     * 
     * Returns a human-readable 6-chunk string: "1234 5678 9012 3456 7890 1234"
     */
    computeFingerprint(identityPubkeyA_B64, identityPubkeyB_B64) {
        const s = this.sodium;
        const keys = [identityPubkeyA_B64, identityPubkeyB_B64].sort();
        const combined = s.from_string(keys[0] + ":" + keys[1]);
        const hash = s.crypto_generichash(32, combined);

        // Convert the first 12 bytes of the hash into a 24-digit formatted string
        let numStr = "";
        for (let i = 0; i < 12; i++) {
            numStr += ("0" + hash[i]).slice(-2);
        }
        // Format into chunks of 4 digits
        return numStr.match(/.{1,4}/g).join(" ");
    },

    /**
     * Computes X25519 Diffie-Hellman Shared Secret:
     * K = crypto_scalarmult(myExchangePrivKey, peerExchangePubKey)
     */
    computeSharedSecret(myExchangePrivKey, peerExchangePubKeyB64) {
        const s = this.sodium;
        const peerPub = this.fromBase64(peerExchangePubKeyB64);
        return s.crypto_scalarmult(myExchangePrivKey, peerPub);
    },

    /**
     * Derives a dedicated 256-bit per-message key from the master shared secret.
     * Uses libsodium's BLAKE2b-based KDF with an 8-character context string and counter.
     * 
     * WHY: Each message gets its own key. Leaking message key N does not expose key N-1 or N+1
     * (but leaking the shared secret exposes all of them; see the header comment).
     */
    deriveMessageKey(sharedSecret, counter) {
        const s = this.sodium;
        const context = "MsgKey__"; // Exactly 8 bytes required by crypto_kdf
        return s.crypto_kdf_derive_from_key(32, counter, context, sharedSecret);
    },

    /**
     * Encrypts message plaintext with Authenticated Encryption (AEAD):
     * - Primitive: ChaCha20-Poly1305 (IETF variant)
     * - Associated Data (AD): JSON-serialized header (counter, timestamps, sender, recipient, flags)
     * - Returns: { ciphertextB64, nonceB64, signatureB64 }
     * 
     * WHY AEAD: The Poly1305 MAC tag authenticates BOTH the ciphertext AND the unencrypted header.
     * If an attacker modifies the counter, timestamp, or payload, decryption fails with an error.
     */
    encryptEnvelope(myIdentityPrivKey, messageKey, plaintextStr, headerObj) {
        const s = this.sodium;
        // Random 12-byte nonce (crypto_aead_chacha20poly1305_ietf_NPUBBYTES = 12).
        // Every message also has its own key, so a nonce is never reused with the same key.
        const nonce = s.randombytes_buf(s.crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
        const headerBytes = s.from_string(JSON.stringify(headerObj));
        // Step 11.4: if the header says pad: N, the text is padded up to a multiple of N bytes first
        // (libsodium's ISO/IEC 7816-4 padding), so the server sees only the text's size bucket, not its exact length.
        // (The header itself is not encrypted: sender, recipient, counter, time and flags stay visible.)
        // The flag lives in the header, which the AEAD tag and the signature both cover, so removing it is
        // detected and the message is rejected.
        const padBlock = this.padBlockOf(headerObj);
        const plaintextBytes = padBlock ? s.pad(s.from_string(plaintextStr), padBlock) : s.from_string(plaintextStr);

        // Encrypt with ChaCha20-Poly1305 AEAD
        const ciphertextBytes = s.crypto_aead_chacha20poly1305_ietf_encrypt(
            plaintextBytes,
            headerBytes,
            null,
            nonce,
            messageKey
        );

        // Sign (header || ciphertext) with sender's Ed25519 identity key
        const signPayload = s.from_string(JSON.stringify(headerObj) + "|" + this.toBase64(ciphertextBytes));
        const signature = s.crypto_sign_detached(signPayload, myIdentityPrivKey);

        return {
            nonceB64: this.toBase64(nonce),
            ciphertextB64: this.toBase64(ciphertextBytes),
            signatureB64: this.toBase64(signature)
        };
    },

    /**
     * Verifies sender signature and decrypts AEAD ciphertext:
     * 1. Checks Ed25519 signature over (header || ciphertext).
     * 2. Checks ChaCha20-Poly1305 AEAD authentication tag.
     * Throws an Error if signature is invalid or ciphertext was altered.
     */
    decryptEnvelope(senderIdentityPubkeyB64, messageKey, nonceB64, ciphertextB64, headerObj, signatureB64) {
        const s = this.sodium;

        // 1. Verify Ed25519 identity signature
        const senderIdPub = this.fromBase64(senderIdentityPubkeyB64);
        const sig = this.fromBase64(signatureB64);
        const signPayload = s.from_string(JSON.stringify(headerObj) + "|" + ciphertextB64);
        const sigValid = s.crypto_sign_verify_detached(sig, signPayload, senderIdPub);

        if (!sigValid) {
            throw new Error("AUTHENTICATION_FAILED: Sender signature verification failed! Message was forged or tampered.");
        }

        // 2. Decrypt & authenticate with ChaCha20-Poly1305 AEAD
        const nonce = this.fromBase64(nonceB64);
        const ciphertext = this.fromBase64(ciphertextB64);
        const headerBytes = s.from_string(JSON.stringify(headerObj));
        const padBlock = this.padBlockOf(headerObj); // a bad value throws BAD_HEADER here, with its own clear error

        try {
            const decryptedBytes = s.crypto_aead_chacha20poly1305_ietf_decrypt(
                null,
                ciphertext,
                headerBytes,
                nonce,
                messageKey
            );
            return s.to_string(padBlock ? s.unpad(decryptedBytes, padBlock) : decryptedBytes);
        } catch (err) {
            throw new Error("INTEGRITY_CHECK_FAILED: AEAD Poly1305 authentication tag failed! Ciphertext or header was modified.");
        }
    },

    /** Text padding block from a header: 0 (old messages, no padding) or a whole number from 16 to 4096. */
    PAD_TEXT: 256,
    padBlockOf(headerObj) {
        const p = headerObj && headerObj.pad;
        if (p === undefined) return 0;
        if (!Number.isInteger(p) || p < 16 || p > 4096) throw new Error("BAD_HEADER: unsupported padding.");
        return p;
    },

    /**
     * Derives a local unlocking key from a user passphrase using Argon2id.
     * WHY: Memory-hard password hashing prevents offline brute-force attacks if a device is seized.
     */
    derivePassphraseKey(passphraseStr, saltB64) {
        const s = this.sodium;
        const salt = saltB64 ? this.fromBase64(saltB64) : s.randombytes_buf(s.crypto_pwhash_SALTBYTES);
        const key = s.crypto_pwhash(
            32,
            passphraseStr,
            salt,
            s.crypto_pwhash_OPSLIMIT_INTERACTIVE,
            s.crypto_pwhash_MEMLIMIT_INTERACTIVE,
            s.crypto_pwhash_ALG_ARGON2ID13
        );
        return {
            key: key,
            saltB64: this.toBase64(salt)
        };
    },

    /**
     * Encrypts a JS object for storage on this device (localStorage).
     * XChaCha20-Poly1305 with a random 24-byte nonce; the fixed associated data ties it to this app.
     * Returns { n, c } (base64). Only this ciphertext ever goes into storage.
     */
    sealLocal(storageKey, obj) {
        const s = this.sodium;
        const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
        const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(
            s.from_string(JSON.stringify(obj)), s.from_string("sm2-local-v1"), null, nonce, storageKey
        );
        return { n: this.toBase64(nonce), c: this.toBase64(ct) };
    },

    /**
     * Opens what sealLocal() stored. Throws if the key is wrong or the data was changed.
     */
    openLocal(storageKey, sealed) {
        const s = this.sodium;
        const pt = s.crypto_aead_xchacha20poly1305_ietf_decrypt(
            null, this.fromBase64(sealed.c), s.from_string("sm2-local-v1"), this.fromBase64(sealed.n), storageKey
        );
        return JSON.parse(s.to_string(pt));
    },

    /**
     * Turns a key bundle from generateUserKeys() into plain base64 fields (to be sealed with sealLocal).
     */
    exportKeys(keys) {
        return {
            idPub: keys.identity.publicKeyB64,
            idPriv: this.toBase64(keys.identity.privateKey),
            exPub: keys.exchange.publicKeyB64,
            exPriv: this.toBase64(keys.exchange.privateKey),
            sig: keys.keySignatureB64
        };
    },

    /**
     * The reverse of exportKeys(): rebuilds the same structure generateUserKeys() returns.
     */
    importKeys(o) {
        return {
            identity: { publicKey: this.fromBase64(o.idPub), privateKey: this.fromBase64(o.idPriv), publicKeyB64: o.idPub },
            exchange: { publicKey: this.fromBase64(o.exPub), privateKey: this.fromBase64(o.exPriv), publicKeyB64: o.exPub },
            keySignatureB64: o.sig
        };
    },

    // ==================================================================
    // Workspaces (step 11). Additive helpers; nothing above changed.
    // ==================================================================

    /**
     * Per-message key for CHANNEL messages. Same KDF as deriveMessageKey but a different context,
     * so a channel message and a 1:1 message with the same counter never share a key, and the
     * 1:1 counters and replay checks stay completely separate.
     */
    deriveGroupMessageKey(sharedSecret, counter) {
        return this.sodium.crypto_kdf_derive_from_key(32, counter, "GrpKey__", sharedSecret);
    },

    /** Ed25519 signature over a UTF-8 text (used to sign member lists). */
    signText(myIdentityPrivKey, text) {
        const s = this.sodium;
        return this.toBase64(s.crypto_sign_detached(s.from_string(text), myIdentityPrivKey));
    },

    /** Checks signText(). Returns false (never throws) for a bad key, signature or text. */
    verifyText(identityPubB64, text, signatureB64) {
        const s = this.sodium;
        try {
            return s.crypto_sign_verify_detached(this.fromBase64(signatureB64), s.from_string(text), this.fromBase64(identityPubB64));
        } catch (e) {
            return false;
        }
    },

    /**
     * A short tag of an identity key: the first 16 base64url characters (96 bits) of BLAKE2b(key).
     * Put into invite codes so a new member can check the admin's key without trusting the server.
     */
    keyTag(identityPubB64) {
        const s = this.sodium;
        return s.to_base64(s.crypto_generichash(32, this.fromBase64(identityPubB64)), s.base64_variants.URLSAFE_NO_PADDING).slice(0, 16);
    },

    /** BLAKE2b fingerprint of a text (base64url), to notice two different member lists with the same version. */
    hashText(text) {
        const s = this.sodium;
        return s.to_base64(s.crypto_generichash(32, s.from_string(text)), s.base64_variants.URLSAFE_NO_PADDING);
    },

    // ---------- encrypted files (step 11.3) ----------

    /**
     * Encrypts a whole file with a fresh random key: XChaCha20-Poly1305, random 24-byte nonce, associated data
     * "sm2-file-v1". Returns { keyB64, hashB64, blob } where blob = nonce || ciphertext (what gets uploaded) and
     * hash = BLAKE2b(blob), so the receiver also checks it got exactly the blob the sender meant.
     * The key and hash travel only inside each member's normal encrypted envelope.
     * Step 11.4: the file is first padded up to a multiple of 64 KB (libsodium pad), so the stored blob shows only
     * a size bucket. Padded files use associated data "sm2-file-v2"; old unpadded files ("sm2-file-v1") still open.
     */
    PAD_FILE: 64 * 1024,
    encryptFile(bytes) {
        const s = this.sodium;
        const key = s.crypto_aead_xchacha20poly1305_ietf_keygen();
        const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
        const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(s.pad(bytes, this.PAD_FILE), s.from_string("sm2-file-v2"), null, nonce, key);
        const blob = new Uint8Array(nonce.length + ct.length);
        blob.set(nonce, 0);
        blob.set(ct, nonce.length);
        const out = { keyB64: this.toBase64(key), hashB64: this.toBase64(s.crypto_generichash(32, blob)), blob };
        s.memzero(key);
        return out;
    },

    /** Opens encryptFile(). Throws if the blob was swapped or changed, or the key is wrong. */
    decryptFile(blob, keyB64, hashB64) {
        const s = this.sodium;
        if (this.toBase64(s.crypto_generichash(32, blob)) !== hashB64) throw new Error("FILE_SWAPPED: this isn't the file that was sent.");
        const n = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
        const key = this.fromBase64(keyB64);
        const nonce = blob.slice(0, n), ct = blob.slice(n);
        try {
            // New padded files first; the tag only checks out under the label the sender really used.
            let padded = null;
            try { padded = s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, s.from_string("sm2-file-v2"), nonce, key); } catch (e) { /* maybe an old file */ }
            if (padded) {
                const out = s.unpad(padded, this.PAD_FILE).slice(); // copy, then wipe the padded buffer
                s.memzero(padded);
                return out;
            }
            return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, s.from_string("sm2-file-v1"), nonce, key);
        } catch (e) {
            throw new Error("FILE_TAMPERED: the file failed its tamper check.");
        } finally {
            s.memzero(key);
        }
    },

    // ---------- leak tracing: an invisible per-member mark in channel text (step 11.3) ----------
    // Each member's copy of a message gets 32 invisible characters (zero-width space / non-joiner between two
    // word joiners) that encode a tag only workspace members can compute: BLAKE2b keyed with the workspace key
    // over "wm|<channel id>|<member>". A copied or forwarded text then says whose copy it was.
    // LIMIT: retyping the text, or an app that strips invisible characters, removes the mark.
    WM_ZERO: "​", WM_ONE: "‌", WM_EDGE: "⁠",

    watermarkTag(wsKey, chId, username) {
        const s = this.sodium;
        // Own subkey for marks, so the key that encrypts names isn't used directly for a second job.
        const wmKey = s.crypto_generichash(32, s.from_string("sm2-watermark-key"), wsKey);
        const h = s.crypto_generichash(4, s.from_string("wm|" + chId + "|" + username), wmKey);
        s.memzero(wmKey);
        return ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0;
    },

    addWatermark(text, tag) {
        let bits = "";
        for (let i = 31; i >= 0; i--) bits += (tag >>> i) & 1 ? this.WM_ONE : this.WM_ZERO;
        const mark = this.WM_EDGE + bits + this.WM_EDGE;
        const cut = Math.min(1, text.length);   // after the first character, so it survives being quoted in part
        return text.slice(0, cut) + mark + text.slice(cut);
    },

    _wmPattern(flags) {
        return new RegExp(this.WM_EDGE + "([" + this.WM_ZERO + this.WM_ONE + "]{32})" + this.WM_EDGE, flags);
    },

    /** Every tag hidden in a text (normally exactly one). */
    readWatermarks(text) {
        return [...text.matchAll(this._wmPattern("g"))].map((m) => {
            let tag = 0;
            for (const ch of m[1]) tag = ((tag << 1) | (ch === this.WM_ONE ? 1 : 0)) >>> 0;
            return tag;
        });
    },

    /** The tag hidden in a text, or null if there is none or more than one (then it can't be trusted). */
    readWatermark(text) {
        const tags = this.readWatermarks(text);
        return tags.length === 1 ? tags[0] : null;
    },

    /** The text without marks. Only exact mark sequences are removed, so real zero-width joiners (Hindi, Persian) stay. */
    stripWatermark(text) {
        return text.replace(this._wmPattern("g"), "");
    },

    /** 32 random bytes, for a workspace key. */
    randomKey() {
        return this.sodium.randombytes_buf(32);
    },

    /**
     * Seals bytes so only the owner of an X25519 exchange key can open them (libsodium sealed box:
     * a fresh throwaway key + XSalsa20-Poly1305). Used to hand the workspace key to each member
     * inside the signed member list. The box itself doesn't say who made it; the admin's signature
     * on the member list does.
     */
    sealToKey(exchangePubB64, bytes) {
        return this.toBase64(this.sodium.crypto_box_seal(bytes, this.fromBase64(exchangePubB64)));
    },

    /** Opens sealToKey() with my exchange key pair. Throws if it wasn't sealed for me or was changed. */
    openSealed(sealedB64, myExchangePub, myExchangePriv) {
        return this.sodium.crypto_box_seal_open(this.fromBase64(sealedB64), myExchangePub, myExchangePriv);
    },

    /**
     * Encrypts a short text (a workspace or channel name) with a 32-byte key: XChaCha20-Poly1305,
     * random 24-byte nonce, `context` as associated data so a name can't be swapped into another place.
     * Returns base64(nonce || ciphertext).
     */
    sealText(key, text, context) {
        const s = this.sodium;
        const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
        const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(s.from_string(text), s.from_string(context), null, nonce, key);
        const out = new Uint8Array(nonce.length + ct.length);
        out.set(nonce, 0);
        out.set(ct, nonce.length);
        return this.toBase64(out);
    },

    /** Opens sealText(). Throws if the key or context is wrong or the text was changed. */
    openText(key, sealedB64, context) {
        const s = this.sodium;
        const all = this.fromBase64(sealedB64);
        const n = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
        const pt = s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, all.slice(n), s.from_string(context), all.slice(0, n), key);
        return s.to_string(pt);
    },

    /**
     * Checks a member list ("roster") signed by a workspace admin and returns it as an object.
     * Throws with a plain reason if anything is off. Checks:
     *  - the Ed25519 signature is valid for the admin identity key WE trust (not the one the server claims),
     *  - it is the kind of roster we asked for (scope "ws" or "ch") and for this exact workspace/channel id,
     *  - every member entry has a name, an identity key and an exchange key, with no duplicates.
     * A server that adds a member, removes one, swaps a key or moves a roster to another channel fails here.
     */
    verifyRoster(rosterText, signatureB64, trustedAdminIdentityB64, scope, id) {
        if (!this.verifyText(trustedAdminIdentityB64, rosterText, signatureB64)) {
            throw new Error("ROSTER_SIGNATURE_INVALID: the member list is not signed by the admin you trust.");
        }
        let r;
        try { r = JSON.parse(rosterText); } catch (e) { throw new Error("ROSTER_DAMAGED"); }
        if (!r || r.type !== "sm2-roster" || r.scope !== scope || r.id !== id) {
            throw new Error("ROSTER_WRONG_PLACE: this member list belongs to a different workspace or channel.");
        }
        if (r.adminIdentity !== trustedAdminIdentityB64 || !Number.isInteger(r.version) || r.version < 1 || !Array.isArray(r.members)) {
            throw new Error("ROSTER_DAMAGED");
        }
        const seen = new Set();
        for (const m of r.members) {
            if (!m || typeof m.u !== "string" || !/^[a-z0-9_-]{1,50}$/.test(m.u) || typeof m.id !== "string" || typeof m.x !== "string" || seen.has(m.u)) {
                throw new Error("ROSTER_DAMAGED");
            }
            seen.add(m.u);
        }
        return r;
    },

    // ==================================================================
    // Recovery phrase (step 10b). Additive: nothing above changed.
    //
    // WHY: after a forgotten-password reset, the old password can't unlock the keys saved in the browser. The user gets
    // 8 random words once; the browser locks the private keys with them (Argon2id + XChaCha20-Poly1305) and the server
    // keeps only that locked copy. With the words, the keys come back and contacts see no "key changed".
    // 8 words from a list of 2048 = 88 bits of randomness: infeasible to brute-force offline (assuming the words are random).
    // LIMITS: whoever has the words has the keys; lose the words AND the password and the keys are gone; the chat
    // history lives only on the device and is not part of the recovery copy.
    // ==================================================================

    RECOVERY_WORDS: 8,

    /** 8 words chosen uniformly with libsodium's randombytes_uniform (never Math.random). Returns "word word ...". */
    generateRecoveryPhrase() {
        const list = globalThis.SM2_WORDLIST;
        if (!list || list.length !== 2048) throw new Error("The recovery word list didn't load.");
        const words = [];
        for (let i = 0; i < this.RECOVERY_WORDS; i++) words.push(list[this.sodium.randombytes_uniform(list.length)]);
        return words.join(" ");
    },

    /** Lowercase, single spaces. Throws if the number of words is wrong or a word isn't in the list (typo). */
    normalizeRecoveryPhrase(text) {
        const words = String(text).toLowerCase().trim().split(/\s+/).filter(Boolean);
        if (words.length !== this.RECOVERY_WORDS) throw new Error("A recovery phrase has " + this.RECOVERY_WORDS + " words.");
        const known = new Set(globalThis.SM2_WORDLIST);
        const bad = words.find((w) => !known.has(w));
        if (bad) throw new Error("\"" + bad + "\" is not one of the recovery words. Check the spelling.");
        return words.join(" ");
    },

    /**
     * Locks the exported private keys (exportKeys()) with the phrase. Returns { salt, nonce, ciphertext } (base64):
     * what the server stores. Fresh random salt and nonce every time. The associated data differs from the local
     * vault's ("sm2-local-v1"), so one kind of ciphertext can never be passed off as the other.
     */
    sealRecovery(phrase, keysObj) {
        const s = this.sodium;
        const { key, saltB64 } = this.derivePassphraseKey(this.normalizeRecoveryPhrase(phrase));
        const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
        const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(
            s.from_string(JSON.stringify(keysObj)), s.from_string("sm2-recovery-v1"), null, nonce, key
        );
        this.scrub(key);
        return { salt: saltB64, nonce: this.toBase64(nonce), ciphertext: this.toBase64(ct) };
    },

    /** Opens a copy made by sealRecovery(). Throws if the phrase is wrong or the copy was changed. */
    openRecovery(phrase, blob) {
        const s = this.sodium;
        const { key } = this.derivePassphraseKey(this.normalizeRecoveryPhrase(phrase), blob.salt);
        try {
            const pt = s.crypto_aead_xchacha20poly1305_ietf_decrypt(
                null, this.fromBase64(blob.ciphertext), s.from_string("sm2-recovery-v1"), this.fromBase64(blob.nonce), key
            );
            return JSON.parse(s.to_string(pt));
        } catch (e) {
            throw new Error("That recovery phrase doesn't open your keys.");
        } finally {
            this.scrub(key);
        }
    },

    /**
     * Securely zeroes Uint8Array memory buffers.
     */
    scrub(uint8Arr) {
        if (uint8Arr && this.sodium) {
            this.sodium.memzero(uint8Arr);
        }
    }
};

// Export to window
window.Crypto = Crypto;
