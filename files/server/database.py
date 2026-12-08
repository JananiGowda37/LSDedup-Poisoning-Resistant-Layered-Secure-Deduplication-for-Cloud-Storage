import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATABASE = os.environ.get(
    "LSDEDUP_DATABASE_PATH",
    os.path.join(BASE_DIR, "database", "lsdedup.db")
)
def connect():
    """Connect to the LSDedup SQLite database."""
    return sqlite3.connect(DATABASE)


def initialize_database():
    """Create the files and owners tables."""

    connection = connect()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS files (
            file_tag TEXT PRIMARY KEY,
            confidentiality_level TEXT NOT NULL,
            storage_path TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS owners (
            file_tag TEXT,
            user_id TEXT,
            PRIMARY KEY (file_tag, user_id),
            FOREIGN KEY (file_tag) REFERENCES files(file_tag)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scfile_keys (
            file_tag TEXT PRIMARY KEY,
            user_id TEXT,
            encryption_key BLOB,
            nonce BLOB,
            auth_tag BLOB,
            FOREIGN KEY (file_tag) REFERENCES files(file_tag)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_index (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            short_hash TEXT,
            file_tag TEXT,
            initial_uploader TEXT,
            owner_count INTEGER,
            security_threshold INTEGER
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_clv_owners (
            file_tag TEXT,
            user_id TEXT,
            PRIMARY KEY (file_tag, user_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_clv_evidence (
            file_tag TEXT PRIMARY KEY,
            threshold_signature TEXT,
            aggregated_proof TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_pow_state (
            file_tag TEXT PRIMARY KEY,
            initial_uploader TEXT NOT NULL,
            theta BLOB NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_pow_aux (
            file_tag TEXT NOT NULL,
            block_index INTEGER NOT NULL,
            sigma TEXT NOT NULL,
            PRIMARY KEY(file_tag, block_index)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_storage_lifecycle (
            physical_id TEXT PRIMARY KEY,
            logical_tag TEXT NOT NULL,
            storage_type TEXT NOT NULL,
            lifecycle_state TEXT NOT NULL,
            superseded_by TEXT,
            FOREIGN KEY (physical_id) REFERENCES files(file_tag)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_owner_storage_ref (
            logical_tag TEXT,
            user_id TEXT,
            active_physical_id TEXT,
            storage_type TEXT,
            PRIMARY KEY (logical_tag, user_id)
        )
    """)

    # ---- LSDedup+ (deferred-deletion validation of the SC -> LC transition) ----
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_lc_pending (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            logical_tag TEXT NOT NULL,
            physical_id TEXT NOT NULL,
            uploader TEXT NOT NULL,
            status TEXT NOT NULL,          -- PENDING | PROMOTED | REJECTED | EXPIRED
            quorum INTEGER NOT NULL,
            created_at REAL
        )
    """)

    # databases created before the timeout feature lack created_at: add it in place
    existing_cols = [r[1] for r in cursor.execute("PRAGMA table_info(lsdedup_lc_pending)")]
    if "created_at" not in existing_cols:
        cursor.execute("ALTER TABLE lsdedup_lc_pending ADD COLUMN created_at REAL")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_lc_votes (
            pending_id INTEGER NOT NULL,
            validator TEXT NOT NULL,
            verdict TEXT NOT NULL,         -- ACCEPT | REJECT
            PRIMARY KEY (pending_id, validator)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lsdedup_flagged_users (
            user_id TEXT PRIMARY KEY,
            logical_tag TEXT,
            reason TEXT
        )
    """)

    connection.commit()
    connection.close()

LSDEDUP_PLUS_TABLES = [
    "lsdedup_lc_pending", "lsdedup_lc_votes", "lsdedup_flagged_users"
]


def clear_plus_test_data():
    """Helper to wipe LSDedup+ validation state."""
    connection = connect()
    cursor = connection.cursor()
    for table in LSDEDUP_PLUS_TABLES:
        try:
            cursor.execute(f"DELETE FROM {table}")
        except Exception:
            pass
    connection.commit()
    connection.close()


def clear_clv_test_data():
    """Helper to wipe test data from CLI and CLV tables."""
    connection = connect()
    cursor = connection.cursor()
    cursor.execute("DELETE FROM lsdedup_index")
    cursor.execute("DELETE FROM lsdedup_clv_owners")
    cursor.execute("DELETE FROM lsdedup_clv_evidence")
    cursor.execute("DELETE FROM lsdedup_pow_state")
    cursor.execute("DELETE FROM lsdedup_pow_aux")
    cursor.execute("DELETE FROM lsdedup_storage_lifecycle")
    cursor.execute("DELETE FROM lsdedup_owner_storage_ref")
    connection.commit()
    connection.close()


def file_exists(file_tag):
    """Check whether a file is already registered."""

    connection = connect()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT file_tag FROM files WHERE file_tag = ?",
        (file_tag,)
    )

    result = cursor.fetchone()

    connection.close()

    return result is not None


def add_file(file_tag, confidentiality_level, storage_path):
    """Register a new file in the database."""

    connection = connect()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO files
        (file_tag, confidentiality_level, storage_path)
        VALUES (?, ?, ?)
        """,
        (file_tag, confidentiality_level, storage_path)
    )

    connection.commit()
    connection.close()


def add_owner(file_tag, user_id):
    """Add a user as an owner of a file."""

    connection = connect()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT OR IGNORE INTO owners
        (file_tag, user_id)
        VALUES (?, ?)
        """,
        (file_tag, user_id)
    )

    connection.commit()
    connection.close()


def get_owners(file_tag):
    """Return all owners of a file."""

    connection = connect()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT user_id FROM owners WHERE file_tag = ?",
        (file_tag,)
    )

    results = cursor.fetchall()

    connection.close()

    return [row[0] for row in results]


def get_owner_count(file_tag):
    """Return the number of owners of a file."""

    return len(get_owners(file_tag))


def add_scfile_key(file_tag, user_id, encryption_key, nonce, auth_tag):
    """Store the prototype key material for an SCFile."""

    connection = connect()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO scfile_keys
        (file_tag, user_id, encryption_key, nonce, auth_tag)
        VALUES (?, ?, ?, ?, ?)
        """,
        (file_tag, user_id, encryption_key, nonce, auth_tag)
    )

    connection.commit()
    connection.close()


def get_scfile_key(file_tag, user_id):
    """Retrieve the prototype key material for an SCFile, if requested by the owner."""

    connection = connect()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT encryption_key, nonce, auth_tag 
        FROM scfile_keys 
        WHERE file_tag = ? AND user_id = ?
        """,
        (file_tag, user_id)
    )

    result = cursor.fetchone()

    connection.close()
    return result


def add_cli_index(short_hash, file_tag, initial_uploader, owner_count, security_threshold):
    connection = connect()
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO lsdedup_index
        (short_hash, file_tag, initial_uploader, owner_count, security_threshold)
        VALUES (?, ?, ?, ?, ?)
        """,
        (short_hash, file_tag, initial_uploader, owner_count, security_threshold)
    )
    connection.commit()
    connection.close()


def get_cli_candidates(short_hash):
    connection = connect()
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT file_tag, initial_uploader, owner_count, security_threshold
        FROM lsdedup_index
        WHERE short_hash = ?
        """,
        (short_hash,)
    )
    results = cursor.fetchall()
    connection.close()
    return results


if __name__ == "__main__":
    initialize_database()
    print("LSDedup database initialized successfully.")