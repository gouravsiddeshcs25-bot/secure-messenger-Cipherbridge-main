"""
Database code for workspaces and channels (step 11). New tables only: nothing here changes the
1:1 tables in database.py.

What the server stores, and what it doesn't:
- Names are encrypted by the app (name_enc). The server never sees "Exam cell".
- Rosters (member lists) are signed by the workspace admin's app. The server keeps them as opaque text.
- Channel messages have NO sender column. The server checks the sender at upload time and then forgets it.
  created_at is rounded down to the hour.
- Invite codes are stored only as SHA-256 hashes.
"""

import secrets
import sqlite3
from typing import Any, Dict, List, Optional

from .database import get_db_connection

INVITE_DAYS = 7
INVITE_USES = 50
MAX_WS_MEMBERS = 200
MAX_WAITING_PER_RECIPIENT = 1000            # channel messages waiting in one person's inbox
MAX_CHANNEL_FILE_BYTES = 200 * 1024 * 1024  # total encrypted files stored for one channel
FILE_KEEP_DAYS = 30                         # encrypted files are deleted from the server after this many days


def new_id() -> str:
    """Random, unguessable id (no counters, so ids don't reveal how many workspaces exist)."""
    return secrets.token_urlsafe(12)


def init_workspace_tables():
    conn = get_db_connection()
    with conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS workspaces (
                id TEXT PRIMARY KEY,
                name_enc TEXT NOT NULL,
                admin TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT (strftime('%Y-%m-%d %H:00:00', 'now')),
                FOREIGN KEY (admin) REFERENCES users(username) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS workspace_members (
                ws_id TEXT NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'member',
                PRIMARY KEY (ws_id, username),
                FOREIGN KEY (ws_id) REFERENCES workspaces(id) ON DELETE CASCADE,
                FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS ws_invites (
                code_hash TEXT PRIMARY KEY,
                ws_id TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                uses_left INTEGER NOT NULL,
                FOREIGN KEY (ws_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS ws_bans (
                ws_id TEXT NOT NULL,
                username TEXT NOT NULL,
                PRIMARY KEY (ws_id, username),
                FOREIGN KEY (ws_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS ws_rosters (
                ws_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                roster TEXT NOT NULL,
                signature TEXT NOT NULL,
                FOREIGN KEY (ws_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS channels (
                id TEXT PRIMARY KEY,
                ws_id TEXT NOT NULL,
                name_enc TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT (strftime('%Y-%m-%d %H:00:00', 'now')),
                FOREIGN KEY (ws_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS channel_members (
                ch_id TEXT NOT NULL,
                username TEXT NOT NULL,
                PRIMARY KEY (ch_id, username),
                FOREIGN KEY (ch_id) REFERENCES channels(id) ON DELETE CASCADE,
                FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS channel_rosters (
                ch_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                roster TEXT NOT NULL,
                signature TEXT NOT NULL,
                FOREIGN KEY (ch_id) REFERENCES channels(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS channel_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ch_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                payload TEXT NOT NULL,
                expires_at TIMESTAMP NULL,
                created_at TIMESTAMP DEFAULT (strftime('%Y-%m-%d %H:00:00', 'now')),
                FOREIGN KEY (ch_id) REFERENCES channels(id) ON DELETE CASCADE,
                FOREIGN KEY (recipient) REFERENCES users(username) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                ch_id TEXT NOT NULL,
                size INTEGER NOT NULL,
                created_at TIMESTAMP DEFAULT (strftime('%Y-%m-%d %H:00:00', 'now')),
                FOREIGN KEY (ch_id) REFERENCES channels(id) ON DELETE CASCADE
            );
        """)
        # Audit fix: files can be deleted by whoever uploaded them. The uploader's name is NOT stored (channel rows keep
        # no sender); the upload answer gives a random delete token and only its SHA-256 hash is kept, like sessions.
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(files)").fetchall()]
        if "delete_hash" not in cols:
            conn.execute("ALTER TABLE files ADD COLUMN delete_hash TEXT NULL")
    conn.close()


def _one(sql: str, args: tuple) -> Optional[sqlite3.Row]:
    conn = get_db_connection()
    row = conn.execute(sql, args).fetchone()
    conn.close()
    return row


# ---------- workspaces ----------

def create_workspace(admin: str, name_enc: str) -> str:
    ws_id = new_id()
    conn = get_db_connection()
    with conn:
        conn.execute("INSERT INTO workspaces (id, name_enc, admin) VALUES (?, ?, ?)", (ws_id, name_enc, admin))
        conn.execute("INSERT INTO workspace_members (ws_id, username, role) VALUES (?, ?, 'admin')", (ws_id, admin))
    conn.close()
    return ws_id


def list_workspaces(username: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute("""
        SELECT w.id, w.name_enc, w.admin, m.role FROM workspaces w
        JOIN workspace_members m ON m.ws_id = w.id
        WHERE m.username = ? ORDER BY w.rowid
    """, (username,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def member_role(ws_id: str, username: str) -> Optional[str]:
    row = _one("SELECT role FROM workspace_members WHERE ws_id = ? AND username = ?", (ws_id, username))
    return row["role"] if row else None


def workspace_admin(ws_id: str) -> Optional[str]:
    row = _one("SELECT admin FROM workspaces WHERE id = ?", (ws_id,))
    return row["admin"] if row else None


def list_members(ws_id: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute("SELECT username, role FROM workspace_members WHERE ws_id = ? ORDER BY rowid",
                        (ws_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def count_admin_workspaces(username: str) -> int:
    row = _one("SELECT COUNT(*) AS n FROM workspaces WHERE admin = ?", (username,))
    return row["n"]


def count_channels(ws_id: str) -> int:
    row = _one("SELECT COUNT(*) AS n FROM channels WHERE ws_id = ?", (ws_id,))
    return row["n"]


def remove_member(ws_id: str, username: str) -> bool:
    """Removes a member from the workspace and all its channels, deletes channel messages waiting for them,
    bans them from joining again with any code, and cancels all open invite codes (they may have one)."""
    conn = get_db_connection()
    with conn:
        cur = conn.execute("DELETE FROM workspace_members WHERE ws_id = ? AND username = ? AND role != 'admin'",
                           (ws_id, username))
        removed = cur.rowcount > 0
        if removed:
            conn.execute("""DELETE FROM channel_members WHERE username = ?
                            AND ch_id IN (SELECT id FROM channels WHERE ws_id = ?)""", (username, ws_id))
            conn.execute("""DELETE FROM channel_messages WHERE recipient = ?
                            AND ch_id IN (SELECT id FROM channels WHERE ws_id = ?)""", (username, ws_id))
            conn.execute("INSERT OR IGNORE INTO ws_bans (ws_id, username) VALUES (?, ?)", (ws_id, username))
            conn.execute("DELETE FROM ws_invites WHERE ws_id = ?", (ws_id,))
    conn.close()
    return removed


# ---------- invites ----------

def create_invite(ws_id: str, code_hash: str) -> str:
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM ws_invites WHERE datetime(expires_at) <= datetime('now')")
        expires_at = conn.execute("SELECT datetime('now', ?) AS e", (f"+{int(INVITE_DAYS)} days",)).fetchone()["e"]
        conn.execute("INSERT INTO ws_invites (code_hash, ws_id, expires_at, uses_left) VALUES (?, ?, ?, ?)",
                     (code_hash, ws_id, expires_at, INVITE_USES))
    conn.close()
    return expires_at


def redeem_invite(code_hash: str, username: str) -> Optional[str]:
    """Uses one invite and adds the user as a member. Returns the workspace id, or None (unknown, expired,
    used up, banned or the workspace is full: all the same answer). Done in one write transaction, so two
    people redeeming at the same moment can't both use the last place."""
    conn = get_db_connection()
    conn.isolation_level = None            # we control the transaction ourselves
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT ws_id FROM ws_invites WHERE code_hash = ?
                              AND uses_left > 0 AND datetime(expires_at) > datetime('now')""",
                           (code_hash,)).fetchone()
        if not row:
            conn.execute("ROLLBACK")
            return None
        ws_id = row["ws_id"]
        banned = conn.execute("SELECT 1 FROM ws_bans WHERE ws_id = ? AND username = ?", (ws_id, username)).fetchone()
        size = conn.execute("SELECT COUNT(*) AS n FROM workspace_members WHERE ws_id = ?", (ws_id,)).fetchone()["n"]
        exists = conn.execute("SELECT 1 FROM workspace_members WHERE ws_id = ? AND username = ?",
                              (ws_id, username)).fetchone()
        if banned or (not exists and size >= MAX_WS_MEMBERS):
            conn.execute("ROLLBACK")
            return None
        if not exists:
            conn.execute("UPDATE ws_invites SET uses_left = uses_left - 1 WHERE code_hash = ?", (code_hash,))
            conn.execute("INSERT INTO workspace_members (ws_id, username, role) VALUES (?, ?, 'member')",
                         (ws_id, username))
        conn.execute("COMMIT")
        return ws_id
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


# ---------- signed rosters (opaque to the server) ----------

def get_ws_roster(ws_id: str) -> Optional[Dict[str, Any]]:
    row = _one("SELECT version, roster, signature FROM ws_rosters WHERE ws_id = ?", (ws_id,))
    return dict(row) if row else None


def get_channel_roster(ch_id: str) -> Optional[Dict[str, Any]]:
    row = _one("SELECT version, roster, signature FROM channel_rosters WHERE ch_id = ?", (ch_id,))
    return dict(row) if row else None


def put_ws_roster(ws_id: str, version: int, roster: str, signature: str) -> bool:
    """Stores a new roster version. Returns False if the version isn't higher than the stored one."""
    conn = get_db_connection()
    try:
        with conn:
            row = conn.execute("SELECT version FROM ws_rosters WHERE ws_id = ?", (ws_id,)).fetchone()
            if row and version <= row["version"]:
                return False
            conn.execute("""INSERT INTO ws_rosters (ws_id, version, roster, signature) VALUES (?, ?, ?, ?)
                            ON CONFLICT(ws_id) DO UPDATE SET version = excluded.version,
                            roster = excluded.roster, signature = excluded.signature""",
                         (ws_id, version, roster, signature))
        return True
    finally:
        conn.close()


def put_channel_roster(ch_id: str, version: int, members: List[str], roster: str, signature: str) -> bool:
    """Stores a new channel roster and makes `members` the channel's member list.
    Messages waiting for people who were removed are deleted."""
    conn = get_db_connection()
    try:
        with conn:
            row = conn.execute("SELECT version FROM channel_rosters WHERE ch_id = ?", (ch_id,)).fetchone()
            if row and version <= row["version"]:
                return False
            conn.execute("""INSERT INTO channel_rosters (ch_id, version, roster, signature) VALUES (?, ?, ?, ?)
                            ON CONFLICT(ch_id) DO UPDATE SET version = excluded.version,
                            roster = excluded.roster, signature = excluded.signature""",
                         (ch_id, version, roster, signature))
            current = {r["username"] for r in conn.execute("SELECT username FROM channel_members WHERE ch_id = ?", (ch_id,))}
            wanted = set(members)
            for gone in current - wanted:
                conn.execute("DELETE FROM channel_members WHERE ch_id = ? AND username = ?", (ch_id, gone))
                conn.execute("DELETE FROM channel_messages WHERE ch_id = ? AND recipient = ?", (ch_id, gone))
            for new in wanted - current:
                conn.execute("INSERT INTO channel_members (ch_id, username) VALUES (?, ?)", (ch_id, new))
        return True
    finally:
        conn.close()


# ---------- channels ----------

def create_channel(ws_id: str, admin: str, name_enc: str) -> str:
    ch_id = new_id()
    conn = get_db_connection()
    with conn:
        conn.execute("INSERT INTO channels (id, ws_id, name_enc) VALUES (?, ?, ?)", (ch_id, ws_id, name_enc))
        conn.execute("INSERT INTO channel_members (ch_id, username) VALUES (?, ?)", (ch_id, admin))
    conn.close()
    return ch_id


def list_channels(ws_id: str, username: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute("""
        SELECT c.id, c.name_enc FROM channels c JOIN channel_members m ON m.ch_id = c.id
        WHERE c.ws_id = ? AND m.username = ? ORDER BY c.rowid
    """, (ws_id, username)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def channel_ws(ch_id: str) -> Optional[str]:
    row = _one("SELECT ws_id FROM channels WHERE id = ?", (ch_id,))
    return row["ws_id"] if row else None


def is_channel_member(ch_id: str, username: str) -> bool:
    return _one("SELECT 1 FROM channel_members WHERE ch_id = ? AND username = ?", (ch_id, username)) is not None


def channel_member_set(ch_id: str) -> set:
    conn = get_db_connection()
    names = {r["username"] for r in conn.execute("SELECT username FROM channel_members WHERE ch_id = ?", (ch_id,))}
    conn.close()
    return names


# ---------- channel messages (no sender stored) ----------

def store_channel_messages(ch_id: str, items: List[Dict[str, str]], expires_at: Optional[str]) -> int:
    conn = get_db_connection()
    with conn:
        conn.executemany(
            "INSERT INTO channel_messages (ch_id, recipient, payload, expires_at) VALUES (?, ?, ?, ?)",
            [(ch_id, it["recipient"], it["payload"], expires_at) for it in items])
    conn.close()
    return len(items)


def inbox_would_overflow(recipients: List[str]) -> bool:
    """True if any recipient already has MAX_WAITING_PER_RECIPIENT channel messages waiting (stops flooding)."""
    conn = get_db_connection()
    try:
        for r in recipients:
            n = conn.execute("SELECT COUNT(*) AS n FROM channel_messages WHERE recipient = ?", (r,)).fetchone()["n"]
            if n >= MAX_WAITING_PER_RECIPIENT:
                return True
        return False
    finally:
        conn.close()


def channel_file_bytes(ch_id: str) -> int:
    row = _one("SELECT COALESCE(SUM(size), 0) AS n FROM files WHERE ch_id = ?", (ch_id,))
    return row["n"]


def channel_inbox(username: str) -> List[Dict[str, Any]]:
    """Messages for this user from channels they are still a member of. Expired ones are deleted first."""
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM channel_messages WHERE expires_at IS NOT NULL AND datetime(expires_at) <= datetime('now')")
        rows = conn.execute("""
            SELECT cm.id, cm.ch_id AS channel_id, cm.payload, cm.created_at FROM channel_messages cm
            JOIN channel_members m ON m.ch_id = cm.ch_id AND m.username = cm.recipient
            WHERE cm.recipient = ? ORDER BY cm.id ASC LIMIT 500
        """, (username,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_channel_message(msg_id: int, recipient: str) -> bool:
    conn = get_db_connection()
    with conn:
        cur = conn.execute("DELETE FROM channel_messages WHERE id = ? AND recipient = ?", (msg_id, recipient))
        deleted = cur.rowcount > 0
    conn.close()
    return deleted


# ---------- files (ciphertext lives in storage.py; only the size and channel are kept here) ----------

def add_file(ch_id: str, size: int, delete_hash: str) -> str:
    file_id = new_id()
    conn = get_db_connection()
    with conn:
        conn.execute("INSERT INTO files (id, ch_id, size, delete_hash) VALUES (?, ?, ?, ?)", (file_id, ch_id, size, delete_hash))
    conn.close()
    return file_id


def file_delete_hash(file_id: str) -> Optional[str]:
    row = _one("SELECT delete_hash FROM files WHERE id = ?", (file_id,))
    return row["delete_hash"] if row else None


def remove_file(file_id: str) -> bool:
    conn = get_db_connection()
    with conn:
        n = conn.execute("DELETE FROM files WHERE id = ?", (file_id,)).rowcount
    conn.close()
    return n == 1


def take_expired_files() -> List[str]:
    """Removes the rows of files older than FILE_KEEP_DAYS and returns their ids, so the caller deletes the blobs."""
    conn = get_db_connection()
    with conn:
        ids = [r["id"] for r in conn.execute(
            "SELECT id FROM files WHERE datetime(created_at) <= datetime('now', ?)", (f"-{int(FILE_KEEP_DAYS)} days",)).fetchall()]
        conn.executemany("DELETE FROM files WHERE id = ?", [(i,) for i in ids])
    conn.close()
    return ids


def file_channel(file_id: str) -> Optional[str]:
    row = _one("SELECT ch_id FROM files WHERE id = ?", (file_id,))
    return row["ch_id"] if row else None
