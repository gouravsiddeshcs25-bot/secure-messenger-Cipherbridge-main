"""
Database management for Secure Messenger using Python's standard sqlite3 module.
Stores users, registered public keys, and message envelopes.
In v2 mode, the server operates strictly zero-knowledge: it only stores
ciphertext payloads, nonces, and public identity/exchange keys.
"""

import sqlite3
import os
from typing import Optional, List, Dict, Any

_DEFAULT_DB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "messenger.db")
DB_PATH = os.environ.get("MESSENGER_DB_PATH", _DEFAULT_DB)
os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)

def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # Enable foreign keys
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db():
    """Initializes database tables if they do not exist."""
    conn = get_db_connection()
    with conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS public_keys (
                username TEXT PRIMARY KEY,
                identity_pubkey TEXT NOT NULL,
                exchange_pubkey TEXT NOT NULL,
                key_signature TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
            );
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                payload TEXT NOT NULL,
                is_sensitive INTEGER DEFAULT 0,
                expires_at TIMESTAMP NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (sender) REFERENCES users(username) ON DELETE CASCADE,
                FOREIGN KEY (recipient) REFERENCES users(username) ON DELETE CASCADE
            );
        """)
        # Step A: accounts with passwords. Safe migration for an existing DB:
        # add the column only if it is missing. v1 users keep NULL (they have no password).
        columns = [row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "password_hash" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT NULL")
        # Step 10a: optional email per account. Stored readable, because the server must be able to send to it.
        if "email" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT NULL")
        if "email_verified" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0")
        # A confirmed email belongs to one account only, enforced by the database itself (no race between two confirms).
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_verified_email ON users(email) WHERE email_verified = 1")
        # One-time links (verify email, reset password). Like sessions, only the SHA-256 hash of the token is kept.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS email_tokens (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                purpose TEXT NOT NULL,
                email TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
            );
        """)
        # Step 10b: the user's private keys, locked in the browser with an 8-word recovery phrase. The server only stores
        # this ciphertext; it never sees the phrase and can't open it.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS recovery_keys (
                username TEXT PRIMARY KEY,
                salt TEXT NOT NULL,
                nonce TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
            );
        """)
        # Only the SHA-256 hash of a session token is stored, never the token itself.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
            );
        """)
    conn.close()

# ---------- Accounts and sessions (v2) ----------

def create_account(username: str, password_hash: str) -> bool:
    """Creates a v2 account. Returns False if the username is already taken."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, password_hash))
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def get_password_hash(username: str) -> Optional[str]:
    conn = get_db_connection()
    row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row["password_hash"] if row else None

def is_v2_account(username: str) -> bool:
    """True if this user has a password (a v2 account). v1 users have NULL."""
    conn = get_db_connection()
    row = conn.execute("SELECT 1 FROM users WHERE username = ? AND password_hash IS NOT NULL", (username,)).fetchone()
    conn.close()
    return row is not None

def delete_v1_message(message_id: int) -> bool:
    """v1 delete: anyone can delete, but only messages sent to v1 users (never a v2 account's messages)."""
    conn = get_db_connection()
    with conn:
        cursor = conn.execute("""
            DELETE FROM messages WHERE id = ? AND recipient IN
                (SELECT username FROM users WHERE password_hash IS NULL)
        """, (message_id,))
        deleted = cursor.rowcount > 0
    conn.close()
    return deleted

def user_exists(username: str) -> bool:
    conn = get_db_connection()
    row = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row is not None

def store_session(token_hash: str, username: str, lifetime_seconds: int) -> str:
    """Saves a session hash with an expiry and returns the expiry time."""
    conn = get_db_connection()
    with conn:
        # Remove expired sessions while we are here.
        conn.execute("DELETE FROM sessions WHERE datetime(expires_at) <= datetime('now')")
        expires_at = conn.execute(
            "SELECT datetime('now', ?) AS exp", (f"+{int(lifetime_seconds)} seconds",)
        ).fetchone()["exp"]
        conn.execute(
            "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
            (token_hash, username, expires_at),
        )
    conn.close()
    return expires_at

def get_session(token_hash: str) -> Optional[Dict[str, Any]]:
    """Returns {token_hash, username} for a session that exists and has not expired."""
    conn = get_db_connection()
    row = conn.execute(
        "SELECT token_hash, username FROM sessions WHERE token_hash = ? AND datetime(expires_at) > datetime('now')",
        (token_hash,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def delete_session(token_hash: str):
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    conn.close()

# ---------- Email and password reset (step 10a) ----------
def set_email(username: str, email: str):
    """Saves a new (not yet verified) email and cancels older unused verify links for this account."""
    conn = get_db_connection()
    with conn:
        conn.execute("UPDATE users SET email = ?, email_verified = 0 WHERE username = ?", (email, username))
        conn.execute("DELETE FROM email_tokens WHERE username = ? AND used = 0", (username,))   # verify AND reset links
    conn.close()

def get_email(username: str) -> Dict[str, Any]:
    conn = get_db_connection()
    row = conn.execute("SELECT email, email_verified FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return {"email": row["email"] if row else None, "verified": bool(row and row["email_verified"])}

def find_verified_user(email: str) -> Optional[str]:
    """The v2 account (with a password) whose VERIFIED email this is, or None."""
    conn = get_db_connection()
    row = conn.execute(
        "SELECT username FROM users WHERE email = ? AND email_verified = 1 AND password_hash IS NOT NULL", (email,)
    ).fetchone()
    conn.close()
    return row["username"] if row else None

def store_email_token(token_hash: str, username: str, purpose: str, email: str, lifetime_seconds: int):
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM email_tokens WHERE datetime(expires_at) <= datetime('now')")
        conn.execute(
            """INSERT INTO email_tokens (token_hash, username, purpose, email, expires_at)
               VALUES (?, ?, ?, ?, datetime('now', ?))""",
            (token_hash, username, purpose, email, f"+{int(lifetime_seconds)} seconds"),
        )
    conn.close()

def use_email_token(token_hash: str, purpose: str) -> Optional[Dict[str, Any]]:
    """Marks a valid token as used and returns {username, email}. Unknown, used or expired -> None.
    The UPDATE only succeeds once (used = 0 in the WHERE), so two requests with the same link can't both win."""
    conn = get_db_connection()
    with conn:
        cur = conn.execute(
            """UPDATE email_tokens SET used = 1
               WHERE token_hash = ? AND purpose = ? AND used = 0 AND datetime(expires_at) > datetime('now')""",
            (token_hash, purpose),
        )
        row = None
        if cur.rowcount == 1:
            row = conn.execute("SELECT username, email FROM email_tokens WHERE token_hash = ?", (token_hash,)).fetchone()
    conn.close()
    return dict(row) if row else None

def mark_email_verified(username: str, email: str) -> bool:
    """Verifies the email if it is still this account's email and no other account has it verified."""
    conn = get_db_connection()
    with conn:
        taken = conn.execute(
            "SELECT 1 FROM users WHERE email = ? AND email_verified = 1 AND username != ?", (email, username)
        ).fetchone()
        if taken:
            ok = False
        else:
            try:
                ok = conn.execute(
                    "UPDATE users SET email_verified = 1 WHERE username = ? AND email = ?", (username, email)
                ).rowcount == 1
            except sqlite3.IntegrityError:      # another account confirmed it at the same moment (unique index)
                ok = False
    conn.close()
    return ok

def reset_password(username: str, password_hash: str):
    """New password hash; every session and every other unused reset link of the account is removed."""
    conn = get_db_connection()
    with conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (password_hash, username))
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        conn.execute("DELETE FROM email_tokens WHERE username = ? AND purpose = 'reset' AND used = 0", (username,))
    conn.close()

# ---------- Recovery copy of the keys (step 10b) ----------
def store_recovery(username: str, salt: str, nonce: str, ciphertext: str):
    conn = get_db_connection()
    with conn:
        conn.execute(
            """INSERT INTO recovery_keys (username, salt, nonce, ciphertext, updated_at)
               VALUES (?, ?, ?, ?, datetime('now'))
               ON CONFLICT(username) DO UPDATE SET salt = excluded.salt, nonce = excluded.nonce,
                   ciphertext = excluded.ciphertext, updated_at = excluded.updated_at""",
            (username, salt, nonce, ciphertext),
        )
    conn.close()

def get_recovery(username: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute(
        "SELECT salt, nonce, ciphertext, updated_at FROM recovery_keys WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def ttl_to_expiry(ttl_seconds: Optional[int]) -> Optional[str]:
    """Turns a TTL into an SQLite timestamp. The value goes in as a ? parameter, never into the SQL text."""
    if not ttl_seconds or ttl_seconds <= 0:
        return None
    conn = get_db_connection()
    row = conn.execute("SELECT datetime('now', ?) AS exp", (f"+{int(ttl_seconds)} seconds",)).fetchone()
    conn.close()
    return row["exp"]

def register_user(username: str) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            conn.execute("INSERT INTO users (username) VALUES (?)", (username,))
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def get_all_users() -> List[str]:
    conn = get_db_connection()
    rows = conn.execute("SELECT username FROM users ORDER BY username ASC").fetchall()
    conn.close()
    return [row["username"] for row in rows]

def store_keys(username: str, identity_pubkey: str, exchange_pubkey: str, key_signature: str):
    conn = get_db_connection()
    with conn:
        conn.execute("""
            INSERT INTO public_keys (username, identity_pubkey, exchange_pubkey, key_signature, updated_at)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(username) DO UPDATE SET
                identity_pubkey = excluded.identity_pubkey,
                exchange_pubkey = excluded.exchange_pubkey,
                key_signature = excluded.key_signature,
                updated_at = CURRENT_TIMESTAMP;
        """, (username, identity_pubkey, exchange_pubkey, key_signature))
    conn.close()

def get_keys(username: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute(
        "SELECT username, identity_pubkey, exchange_pubkey, key_signature, updated_at FROM public_keys WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()
    if row:
        return dict(row)
    return None

def store_message(sender: str, recipient: str, payload: str, is_sensitive: bool = False, expires_at: Optional[str] = None,
                  rough_time: bool = False) -> int:
    """rough_time=True (v2, step 11.4) stores the time rounded down to the hour, so a leaked database can't line up
    exact send times. v1 keeps the exact second on purpose (it is the insecure target). Order uses id, not time."""
    conn = get_db_connection()
    with conn:
        if rough_time:
            cursor = conn.execute("""
                INSERT INTO messages (sender, recipient, payload, is_sensitive, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%d %H:00:00', 'now'))
            """, (sender, recipient, payload, 1 if is_sensitive else 0, expires_at))
        else:
            cursor = conn.execute("""
                INSERT INTO messages (sender, recipient, payload, is_sensitive, expires_at)
                VALUES (?, ?, ?, ?, ?)
            """, (sender, recipient, payload, 1 if is_sensitive else 0, expires_at))
        msg_id = cursor.lastrowid
    conn.close()
    return msg_id

MAX_WAITING_PER_RECIPIENT = 1000   # 1:1 messages waiting in one inbox (same cap as channels)
INBOX_PAGE = 500                   # at most this many per fetch; the app deletes what it handled and fetches again


def inbox_is_full(recipient: str) -> bool:
    """True if the recipient already has MAX_WAITING_PER_RECIPIENT unexpired 1:1 messages waiting (stops flooding)."""
    conn = get_db_connection()
    try:
        row = conn.execute("""
            SELECT COUNT(*) AS n FROM messages
            WHERE recipient = ? AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))
        """, (recipient,)).fetchone()
        return row["n"] >= MAX_WAITING_PER_RECIPIENT
    finally:
        conn.close()


def get_messages_for_recipient(recipient: str, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    """Fetches messages for recipient. Filters out expired messages if expires_at is past.
    v2 passes limit=INBOX_PAGE; v1 (the deliberately insecure client) passes nothing and gets everything."""
    conn = get_db_connection()
    # Delete already expired messages automatically
    with conn:
        conn.execute("""
            DELETE FROM messages 
            WHERE expires_at IS NOT NULL AND datetime(expires_at) <= datetime('now')
        """)
        rows = conn.execute("""
            SELECT id, sender, recipient, payload, is_sensitive, expires_at, created_at
            FROM messages
            WHERE recipient = ?
            ORDER BY id ASC
            LIMIT ?
        """, (recipient, int(limit) if limit else -1)).fetchall()
    conn.close()
    return [dict(row) for row in rows]

def delete_message(message_id: int, recipient: Optional[str] = None) -> bool:
    """v2 passes recipient, so only the person the message was sent to can delete it. v1 passes None."""
    conn = get_db_connection()
    with conn:
        if recipient is None:
            cursor = conn.execute("DELETE FROM messages WHERE id = ?", (message_id,))
        else:
            cursor = conn.execute("DELETE FROM messages WHERE id = ? AND recipient = ?", (message_id, recipient))
        deleted = cursor.rowcount > 0
    conn.close()
    return deleted

def raw_dump_messages() -> List[Dict[str, Any]]:
    """Used for security audit demonstrations (DB dump attack simulation)."""
    conn = get_db_connection()
    rows = conn.execute("SELECT id, sender, recipient, payload, is_sensitive, created_at FROM messages").fetchall()
    conn.close()
    return [dict(row) for row in rows]
