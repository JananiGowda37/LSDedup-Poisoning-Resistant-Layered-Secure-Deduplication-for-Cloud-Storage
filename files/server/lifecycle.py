
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from server.database import connect
from server.storage import file_exists, delete_file


class LifecycleState:
    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    PRUNED = "PRUNED"
    PENDING = "PENDING"


def migrate_owners_to_lc(logical_tag, lc_tag):
    """
    Migrates logical owners to the active LC physical object.
    Preserves owner-count checks and transaction safety.
    """
    conn = connect()
    cursor = conn.cursor()

    try:
        cursor.execute("BEGIN TRANSACTION")

        cursor.execute(
            """
            SELECT physical_id FROM lsdedup_storage_lifecycle
            WHERE logical_tag = ? AND storage_type = 'LC'
              AND lifecycle_state = 'ACTIVE' AND physical_id = ?
            """,
            (logical_tag, lc_tag),
        )
        if not cursor.fetchone():
            conn.rollback()
            return {"success": False, "reason": "LC object missing or not active"}

        cursor.execute(
            "SELECT owner_count FROM lsdedup_index WHERE file_tag = ?",
            (logical_tag,),
        )
        row = cursor.fetchone()
        if not row:
            conn.rollback()
            return {"success": False, "reason": "Logical tag not found in index"}

        owner_count = row[0]

        cursor.execute(
            """
            UPDATE lsdedup_owner_storage_ref
            SET active_physical_id = ?, storage_type = 'LC'
            WHERE logical_tag = ? AND storage_type = 'SC'
            """,
            (lc_tag, logical_tag),
        )

        cursor.execute(
            """
            SELECT COUNT(DISTINCT user_id)
            FROM lsdedup_owner_storage_ref
            WHERE logical_tag = ?
            """,
            (logical_tag,),
        )
        ref_count = cursor.fetchone()[0]

        if ref_count != owner_count:
            raise Exception("Logical owner count mismatch after migration")

        cursor.execute(
            """
            UPDATE lsdedup_storage_lifecycle
            SET lifecycle_state = 'SUPERSEDED', superseded_by = ?
            WHERE logical_tag = ? AND storage_type = 'SC'
              AND lifecycle_state = 'ACTIVE'
            """,
            (lc_tag, logical_tag),
        )

        conn.commit()
        return {"success": True, "reason": "Migration successful"}

    except Exception as e:
        conn.rollback()
        return {"success": False, "reason": f"Transaction failed: {str(e)}"}

    finally:
        conn.close()


def record_physical_object(
    physical_id,
    logical_tag,
    storage_type,
    cursor,
    state=LifecycleState.ACTIVE,
):
    """Record a physical object during upload."""
    cursor.execute(
        """
        INSERT INTO lsdedup_storage_lifecycle
        (physical_id, logical_tag, storage_type, lifecycle_state, superseded_by)
        VALUES (?, ?, ?, ?, ?)
        """,
        (physical_id, logical_tag, storage_type, state, None),
    )


def mark_sc_cleanup_eligible(logical_tag, lc_physical_id, cursor):
    """Mark active SC objects as superseded by an LC object."""
    cursor.execute(
        """
        UPDATE lsdedup_storage_lifecycle
        SET lifecycle_state = ?, superseded_by = ?
        WHERE logical_tag = ? AND storage_type = 'SC'
          AND lifecycle_state = 'ACTIVE'
        """,
        (LifecycleState.SUPERSEDED, lc_physical_id, logical_tag),
    )


def find_superseded_sc_objects(logical_tag):
    """Return superseded SC physical IDs."""
    conn = connect()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT physical_id FROM lsdedup_storage_lifecycle
            WHERE logical_tag = ? AND storage_type = 'SC'
              AND lifecycle_state = 'SUPERSEDED'
            """,
            (logical_tag,),
        )
        return [r[0] for r in cursor.fetchall()]
    finally:
        conn.close()


def verify_lc_replacement(logical_tag):
    """Verify that an active LC object exists in the configured storage."""
    conn = connect()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT physical_id FROM lsdedup_storage_lifecycle
            WHERE logical_tag = ? AND storage_type = 'LC'
              AND lifecycle_state = 'ACTIVE'
            """,
            (logical_tag,),
        )
        result = cursor.fetchone()
    finally:
        conn.close()

    if not result:
        return False

    try:
        return file_exists(result[0])
    except Exception:
        return False


def prune_superseded_sc_objects(logical_tag):
    """
    Delete superseded SC objects only when no active owner references remain.

    The database state changes to PRUNED only after storage deletion succeeds.
    """
    conn = connect()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT physical_id FROM lsdedup_storage_lifecycle
        WHERE logical_tag = ? AND storage_type = 'SC'
          AND lifecycle_state = 'SUPERSEDED'
        """,
        (logical_tag,),
    )
    sc_objects = [r[0] for r in cursor.fetchall()]

    objects_pruned = 0
    blocked = 0
    failures = []

    try:
        for sc_id in sc_objects:
            cursor.execute(
                "SELECT 1 FROM lsdedup_owner_storage_ref WHERE active_physical_id = ?",
                (sc_id,),
            )

            if cursor.fetchone():
                blocked += 1
                continue

            try:
                # Delete through the selected backend.
                # Missing objects are treated as already deleted.
                if file_exists(sc_id):
                    delete_file(sc_id)

                # Confirm deletion before updating database state.
                if file_exists(sc_id):
                    raise RuntimeError("Object still exists after deletion")

                cursor.execute(
                    "DELETE FROM scfile_keys WHERE file_tag = ?",
                    (sc_id,),
                )
                cursor.execute(
                    """
                    UPDATE lsdedup_storage_lifecycle
                    SET lifecycle_state = 'PRUNED'
                    WHERE physical_id = ? AND lifecycle_state = 'SUPERSEDED'
                    """,
                    (sc_id,),
                )

                conn.commit()
                objects_pruned += 1

            except Exception as e:
                conn.rollback()
                failures.append(f"{sc_id}: {str(e)}")

    finally:
        conn.close()

    if not sc_objects:
        reason = "No eligible objects"
    elif failures:
        reason = "Some storage deletions failed: " + "; ".join(failures)
    elif blocked:
        reason = "Some objects still have active owner references"
    else:
        reason = "Complete cleanup succeeded"

    return {
        "status": "SUCCESS" if objects_pruned == len(sc_objects) else "PARTIAL",
        "reason": reason,
        "objects_eligible": len(sc_objects),
        "objects_pruned": objects_pruned,
    }
