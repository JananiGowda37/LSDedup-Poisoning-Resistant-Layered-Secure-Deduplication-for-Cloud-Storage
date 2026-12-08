import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from server.database import connect
from server.storage import STORAGE_FOLDER

class LifecycleState:
    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    PRUNED = "PRUNED"
    PENDING = "PENDING"  # LSDedup+: LC object stored but not yet validated

def migrate_owners_to_lc(logical_tag, lc_tag):
    """
    Migrates logical owners of `logical_tag` to the active `lc_tag` physical storage.
    Ensures safe transaction, idempotency, and preserves distinct owner count.
    """
    conn = connect()
    cursor = conn.cursor()
    try:
        cursor.execute("BEGIN TRANSACTION")

        # 1. Verify LC_TAG exists and is ACTIVE
        cursor.execute(
            "SELECT physical_id FROM lsdedup_storage_lifecycle WHERE logical_tag = ? AND storage_type = 'LC' AND lifecycle_state = 'ACTIVE' AND physical_id = ?",
            (logical_tag, lc_tag)
        )
        if not cursor.fetchone():
            return {"success": False, "reason": "LC object missing or not active"}

        # 2. Check distinct logical owners before
        cursor.execute("SELECT owner_count FROM lsdedup_index WHERE file_tag = ?", (logical_tag,))
        row = cursor.fetchone()
        if not row:
            return {"success": False, "reason": "Logical tag not found in index"}
        owner_count = row[0]

        # 3. Update references
        cursor.execute(
            """
            UPDATE lsdedup_owner_storage_ref 
            SET active_physical_id = ?, storage_type = 'LC' 
            WHERE logical_tag = ? AND storage_type = 'SC'
            """,
            (lc_tag, logical_tag)
        )
        
        # Verify idempotency/duplicate safety:
        cursor.execute("SELECT COUNT(DISTINCT user_id) FROM lsdedup_owner_storage_ref WHERE logical_tag = ?", (logical_tag,))
        ref_count = cursor.fetchone()[0]
        if ref_count != owner_count:
            raise Exception("Logical owner count mismatch after migration")
            
        # 4. Mark SC objects SUPERSEDED
        cursor.execute(
            """
            UPDATE lsdedup_storage_lifecycle
            SET lifecycle_state = 'SUPERSEDED', superseded_by = ?
            WHERE logical_tag = ? AND storage_type = 'SC' AND lifecycle_state = 'ACTIVE'
            """,
            (lc_tag, logical_tag)
        )
            
        cursor.execute("COMMIT")
        return {"success": True, "reason": "Migration successful"}
    except Exception as e:
        cursor.execute("ROLLBACK")
        return {"success": False, "reason": f"Transaction failed: {str(e)}"}
    finally:
        conn.close()

def record_physical_object(physical_id, logical_tag, storage_type, cursor,
                           state=LifecycleState.ACTIVE):
    """
    Called during upload to record a new physical object in the lifecycle table.
    `state` defaults to ACTIVE; LSDedup+ records unvalidated LC objects as PENDING.
    """
    cursor.execute(
        """
        INSERT INTO lsdedup_storage_lifecycle
        (physical_id, logical_tag, storage_type, lifecycle_state, superseded_by)
        VALUES (?, ?, ?, ?, ?)
        """,
        (physical_id, logical_tag, storage_type, state, None)
    )

def mark_sc_cleanup_eligible(logical_tag, lc_physical_id, cursor):
    """
    Marks all SC physical objects associated with a logical tag as SUPERSEDED
    by the provided LC physical object.
    Called inside the LCIni transaction.
    """
    cursor.execute(
        """
        UPDATE lsdedup_storage_lifecycle
        SET lifecycle_state = ?, superseded_by = ?
        WHERE logical_tag = ? AND storage_type = 'SC' AND lifecycle_state = 'ACTIVE'
        """,
        (LifecycleState.SUPERSEDED, lc_physical_id, logical_tag)
    )

def find_superseded_sc_objects(logical_tag):
    """
    Returns list of physical_id for SUPERSEDED SC objects.
    """
    conn = connect()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT physical_id FROM lsdedup_storage_lifecycle
        WHERE logical_tag = ? AND storage_type = 'SC' AND lifecycle_state = 'SUPERSEDED'
        """,
        (logical_tag,)
    )
    results = [r[0] for r in cursor.fetchall()]
    conn.close()
    return results

def verify_lc_replacement(logical_tag):
    """
    Verifies that an ACTIVE LC object exists for this logical_tag.
    """
    conn = connect()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT physical_id FROM lsdedup_storage_lifecycle
        WHERE logical_tag = ? AND storage_type = 'LC' AND lifecycle_state = 'ACTIVE'
        """,
        (logical_tag,)
    )
    result = cursor.fetchone()
    conn.close()
    
    if result:
        physical_id = result[0]
        file_path = os.path.join(STORAGE_FOLDER, physical_id + ".enc")
        if os.path.exists(file_path):
            return True
    return False

def prune_superseded_sc_objects(logical_tag):
    """
    Attempts to physically prune SUPERSEDED SC objects.
    Now safely implemented because legitimate owners have been migrated 
    to the LC object in `lsdedup_owner_storage_ref`.
    """
    conn = connect()
    cursor = conn.cursor()
    
    # 1. Check if there are superseded SC objects
    cursor.execute(
        """
        SELECT physical_id FROM lsdedup_storage_lifecycle
        WHERE logical_tag = ? AND storage_type = 'SC' AND lifecycle_state = 'SUPERSEDED'
        """,
        (logical_tag,)
    )
    sc_objects = [r[0] for r in cursor.fetchall()]
    
    objects_pruned = 0
    reason = "No eligible objects" if not sc_objects else "Complete cleanup succeeded"
    
    for sc_id in sc_objects:
        # Check if anyone is still actively referencing this SC id (e.g. download failed rollback, or unmigrated)
        cursor.execute("SELECT 1 FROM lsdedup_owner_storage_ref WHERE active_physical_id = ?", (sc_id,))
        if cursor.fetchone():
            reason = "Partial or blocked prune (active references remain)"
            continue
            
        file_path = os.path.join(STORAGE_FOLDER, sc_id + ".enc")
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
            
            # Remove from scfile_keys if safe
            cursor.execute("DELETE FROM scfile_keys WHERE file_tag = ?", (sc_id,))
            
            cursor.execute(
                "UPDATE lsdedup_storage_lifecycle SET lifecycle_state = 'PRUNED' WHERE physical_id = ?",
                (sc_id,)
            )
            conn.commit()
            objects_pruned += 1
        except Exception as e:
            reason = f"Partial prune (failure during deletion: {str(e)})"
            
    conn.close()
    
    return {
        "status": "SUCCESS" if objects_pruned == len(sc_objects) else "PARTIAL",
        "reason": reason,
        "objects_eligible": len(sc_objects),
        "objects_pruned": objects_pruned
    }
