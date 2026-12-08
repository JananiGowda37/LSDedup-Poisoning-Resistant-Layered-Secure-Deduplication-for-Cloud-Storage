"""
Client-side convergent-encryption key store (LSDedup+ key-separation fix).

Before: the LCFile's physical id on the server was SHA-256(plaintext), which is
also its AES key, so anyone who could list `storage/` or read the `files`
table could decrypt every LCFile.

Now:
  * The server only ever sees  lc_id = SHA-256("LSDedup-LCID" || key)
    (a one-way hash of the key; it cannot be turned back into the key).
  * The key itself lives here, on the client, and is stored at upload time
    for every user type (SCIni, SCSub, LCIni, LCSub). This is the paper's
    "client keeps the CE keys" requirement: an SC owner must still be able to
    decrypt the LCFile after migration, so the key must exist before migration.

SC keys (random AES-GCM key + nonce + tag) are kept here too, so the server holds
NO decryption key of any kind (it stores only ciphertext and metadata).

Prototype note: this is a separate SQLite file standing in for per-client
storage. In a real deployment each client would keep its own copy.

Residual risk (inherent to convergent encryption, not fixed by this change):
anyone who can GUESS the plaintext can recompute key and id and test the guess.
"""
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYSTORE_PATH = os.environ.get(
    "LSDEDUP_CLIENT_KEYSTORE",
    os.path.join(BASE_DIR, "database", "client_keystore.db"),
)


def _connect():
    os.makedirs(os.path.dirname(KEYSTORE_PATH), exist_ok=True)
    conn = sqlite3.connect(KEYSTORE_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ce_keys ("
        " user_id TEXT NOT NULL, lc_id TEXT NOT NULL, key_hex TEXT NOT NULL,"
        " PRIMARY KEY (user_id, lc_id))"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sc_keys ("
        " user_id TEXT NOT NULL, sc_id TEXT NOT NULL,"
        " key BLOB NOT NULL, nonce BLOB NOT NULL, auth_tag BLOB NOT NULL,"
        " PRIMARY KEY (user_id, sc_id))"
    )
    return conn


def put_key(user_id, lc_id, key):
    """Remember `key` (bytes) for `user_id` under the server-visible LC object id."""
    conn = _connect()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO ce_keys (user_id, lc_id, key_hex) VALUES (?, ?, ?)",
            (user_id, lc_id, key.hex()),
        )
        conn.commit()
    finally:
        conn.close()


def get_key_hex(user_id, lc_id):
    """Return the user's key (hex) for this LC object id, or None."""
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT key_hex FROM ce_keys WHERE user_id = ? AND lc_id = ?",
            (user_id, lc_id),
        ).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def put_sc_key(user_id, sc_id, key, nonce, auth_tag):
    """Remember the random AES-GCM key/nonce/tag of an SCFile. Never sent to the server."""
    conn = _connect()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO sc_keys (user_id, sc_id, key, nonce, auth_tag) "
            "VALUES (?, ?, ?, ?, ?)", (user_id, sc_id, key, nonce, auth_tag))
        conn.commit()
    finally:
        conn.close()


def get_sc_key(user_id, sc_id):
    """Return (key, nonce, auth_tag) for this user's SCFile, or None."""
    conn = _connect()
    try:
        return conn.execute(
            "SELECT key, nonce, auth_tag FROM sc_keys WHERE user_id = ? AND sc_id = ?",
            (user_id, sc_id)).fetchone()
    finally:
        conn.close()


def clear_keystore():
    conn = _connect()
    try:
        conn.execute("DELETE FROM ce_keys")
        conn.execute("DELETE FROM sc_keys")
        conn.commit()
    finally:
        conn.close()
