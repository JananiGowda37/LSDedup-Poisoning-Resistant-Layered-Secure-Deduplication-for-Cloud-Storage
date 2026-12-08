
"""
LSDedup+ : deferred-deletion validation of the SC -> LC transition.

Problem in the base scheme
--------------------------
When a file reaches its threshold, the LCIni-uploader's convergent ciphertext
replaces every SCFile copy. The CSP cannot check that ciphertext (the PoW data
is keyed with the SCIni-uploader's secret), so a malicious or faulty LCIni
uploader that passes PoW can upload garbage and every owner permanently loses
the file once the SC copies are pruned.

LSDedup+ fix
------------
1. The LC object is stored as PENDING; the SC copies are NOT superseded/pruned.
2. An existing SC owner (a CLIENT; the server holds no keys) receives the pending
   blob and its own SC ciphertext, decrypts locally, recomputes the canonical ACE
   ciphertext and returns a verdict. [client/lc_validator.py]
3. quorum ACCEPT votes -> promote (migrate owners, prune SC copies).
   quorum REJECT votes -> discard blob, flag uploader, file stays SCFile.
4. A pending LC object nobody validates within `ttl` expires: the blob is dropped,
   the SC copies stay, the uploader is NOT flagged (no evidence of misbehaviour).

Server / client split
---------------------
  fetch_validation_material()  server -> client   ciphertext only
  client.lc_validator.check_pending_lc()           client side, uses local keys
  submit_vote()                client -> server   verdict only
  validate_pending_lc()        convenience wrapper that runs all three (simulation)

Known limitations (documented, not hidden)
------------------------------------------
* Needs at least one honest, online SC owner; otherwise the object expires.
* A verdict is an unauthenticated claim: a dishonest SC owner can vote falsely.
  quorum > 1 mitigates (measured in the quorum experiment), it does not eliminate.
* While a file is PENDING, LCSub uploads for it are deferred and the
  LCIni-uploader cannot download until promotion.
"""

import os
import sys
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from server.database import connect
from server.storage import read_file, delete_file
from server.lifecycle import (
    migrate_owners_to_lc,
    prune_superseded_sc_objects,
    LifecycleState,
)
from client.lc_validator import check_pending_lc


PENDING = "PENDING"
PROMOTED = "PROMOTED"
REJECTED = "REJECTED"
EXPIRED = "EXPIRED"

# Overridable clock so simulations can use logical time:
# lc_validation.CLOCK = lambda: t
CLOCK = time.time
DEFAULT_TTL_SECONDS = 24 * 3600


# --------------------------------------------------------------------------
# Small queries used by the upload workflow
# --------------------------------------------------------------------------

def is_flagged(user_id):
    conn = connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM lsdedup_flagged_users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def get_pending_lc(logical_tag):
    """Return (id, physical_id, uploader, quorum) of the PENDING LC object, or None."""
    conn = connect()
    try:
        return conn.execute(
            "SELECT id, physical_id, uploader, quorum "
            "FROM lsdedup_lc_pending "
            "WHERE logical_tag = ? AND status = ?",
            (logical_tag, PENDING),
        ).fetchone()
    finally:
        conn.close()


def register_pending_lc(logical_tag, physical_id, uploader, quorum, cursor):
    cursor.execute(
        "INSERT INTO lsdedup_lc_pending "
        "(logical_tag, physical_id, uploader, status, quorum, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (logical_tag, physical_id, uploader, PENDING, quorum, CLOCK()),
    )


# --------------------------------------------------------------------------
# Server -> client: ciphertext only
# --------------------------------------------------------------------------

def _is_sc_owner(cursor, logical_tag, user_id):
    row = cursor.execute(
        "SELECT active_physical_id "
        "FROM lsdedup_owner_storage_ref "
        "WHERE logical_tag = ? AND user_id = ? AND storage_type = 'SC'",
        (logical_tag, user_id),
    ).fetchone()

    return row[0] if row else None


def fetch_validation_material(logical_tag, validator_id):
    """
    What the server hands an eligible validator:
    the pending blob and the validator's OWN SC ciphertext.

    Returns {"error": ...} if the validator is not eligible.
    """
    conn = connect()
    cursor = conn.cursor()

    try:
        pend = cursor.execute(
            "SELECT id, physical_id, uploader "
            "FROM lsdedup_lc_pending "
            "WHERE logical_tag = ? AND status = ?",
            (logical_tag, PENDING),
        ).fetchone()

        if not pend:
            return {
                "error": "No pending LC object for this file",
                "status": None,
            }

        _, lc_id, uploader = pend

        if validator_id == uploader:
            return {
                "error": "Uploader cannot validate their own LC ciphertext",
                "status": PENDING,
            }

        sc_id = _is_sc_owner(cursor, logical_tag, validator_id)

        if not sc_id:
            return {
                "error": "Validator is not an SC owner of this file",
                "status": PENDING,
            }

        # Read encrypted objects using the selected storage backend.
        # This works with both local storage and S3.
        def read(obj_id):
            try:
                return read_file(obj_id)
            except FileNotFoundError:
                return b""

        return {
            "lc_id": lc_id,
            "blob": read(lc_id),
            "sc_id": sc_id,
            "sc_ciphertext": read(sc_id),
        }

    finally:
        conn.close()


# --------------------------------------------------------------------------
# Client -> server: a verdict
# --------------------------------------------------------------------------

def submit_vote(logical_tag, validator_id, verdict):
    """Record one ACCEPT/REJECT vote and, if a quorum is reached, act on it."""

    result = {
        "success": False,
        "verdict": verdict,
        "status": None,
        "reason": "",
        "migration": None,
        "prune": None,
        "uploader_flagged": False,
    }

    if verdict not in ("ACCEPT", "REJECT"):
        result["reason"] = "Invalid verdict"
        return result

    conn = connect()
    cursor = conn.cursor()

    try:
        pend = cursor.execute(
            "SELECT id, physical_id, uploader, quorum "
            "FROM lsdedup_lc_pending "
            "WHERE logical_tag = ? AND status = ?",
            (logical_tag, PENDING),
        ).fetchone()

        if not pend:
            result["reason"] = "No pending LC object for this file"
            return result

        pending_id, lc_id, uploader, quorum = pend
        result["status"] = PENDING

        if validator_id == uploader:
            result["reason"] = (
                "Uploader cannot validate their own LC ciphertext"
            )
            return result

        if not _is_sc_owner(cursor, logical_tag, validator_id):
            result["reason"] = (
                "Validator is not an SC owner of this file"
            )
            return result

        cursor.execute(
            "INSERT OR REPLACE INTO lsdedup_lc_votes "
            "(pending_id, validator, verdict) "
            "VALUES (?, ?, ?)",
            (pending_id, validator_id, verdict),
        )

        accepts = cursor.execute(
            "SELECT COUNT(*) FROM lsdedup_lc_votes "
            "WHERE pending_id = ? AND verdict = 'ACCEPT'",
            (pending_id,),
        ).fetchone()[0]

        rejects = cursor.execute(
            "SELECT COUNT(*) FROM lsdedup_lc_votes "
            "WHERE pending_id = ? AND verdict = 'REJECT'",
            (pending_id,),
        ).fetchone()[0]

        eligible = cursor.execute(
            "SELECT COUNT(DISTINCT user_id) "
            "FROM lsdedup_owner_storage_ref "
            "WHERE logical_tag = ? "
            "AND storage_type = 'SC' AND user_id != ?",
            (logical_tag, uploader),
        ).fetchone()[0]

        q = max(1, min(quorum, eligible))

        # --------------------------------------------------------------
        # Quorum ACCEPT: promote the LC object.
        # --------------------------------------------------------------
        if accepts >= q:
            cursor.execute(
                "UPDATE lsdedup_storage_lifecycle "
                "SET lifecycle_state = ? "
                "WHERE physical_id = ?",
                (LifecycleState.ACTIVE, lc_id),
            )

            cursor.execute(
                "UPDATE lsdedup_lc_pending "
                "SET status = ? WHERE id = ?",
                (PROMOTED, pending_id),
            )

            conn.commit()
            conn.close()
            conn = None

            # Re-point owners, then prune superseded SC copies.
            result["migration"] = migrate_owners_to_lc(
                logical_tag,
                lc_id,
            )

            result["prune"] = prune_superseded_sc_objects(
                logical_tag,
            )

            result["status"] = PROMOTED
            result["success"] = bool(
                result["migration"].get("success")
            )
            result["reason"] = (
                "LC ciphertext validated; SC copies pruned"
            )

            return result

        # --------------------------------------------------------------
        # Quorum REJECT or a split vote after all eligible owners vote.
        # --------------------------------------------------------------
        split = (accepts + rejects) >= eligible

        if rejects >= q or split:
            flag = rejects >= q

            _reject(
                cursor,
                logical_tag,
                lc_id,
                uploader,
                pending_id,
                flag,
                "Invalid LC ciphertext" if flag else "Validator split",
            )

            conn.commit()

            result["status"] = REJECTED
            result["uploader_flagged"] = flag
            result["success"] = True

            result["reason"] = (
                "LC ciphertext rejected; SC copies retained"
                + ("; uploader flagged" if flag else "")
            )

            return result

        # --------------------------------------------------------------
        # Quorum not reached: retain the pending object and SC copies.
        # --------------------------------------------------------------
        conn.commit()

        result["success"] = True
        result["reason"] = (
            f"Vote recorded ({accepts} accept / "
            f"{rejects} reject, need {q})"
        )

        return result

    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass

        result["reason"] = f"Validation error: {e}"
        return result

    finally:
        if conn is not None:
            conn.close()


# --------------------------------------------------------------------------
# Convenience wrapper: fetch -> client check -> vote
# --------------------------------------------------------------------------

def validate_pending_lc(logical_tag, validator_id, forced_verdict=None):
    """
    Cast one validation vote as validator_id.

    forced_verdict models a DISHONEST validator that ignores the check
    and votes ACCEPT or REJECT regardless of the blob.
    """
    material = fetch_validation_material(
        logical_tag,
        validator_id,
    )

    if "error" in material:
        return {
            "success": False,
            "verdict": None,
            "status": material["status"],
            "reason": material["error"],
            "migration": None,
            "prune": None,
            "uploader_flagged": False,
        }

    verdict = forced_verdict or check_pending_lc(
        validator_id,
        material,
    )

    if verdict is None:
        return {
            "success": False,
            "verdict": None,
            "status": PENDING,
            "reason": (
                "Validator cannot decrypt its own SC copy "
                "(no local key)"
            ),
            "migration": None,
            "prune": None,
            "uploader_flagged": False,
        }

    return submit_vote(
        logical_tag,
        validator_id,
        verdict,
    )


# --------------------------------------------------------------------------
# Timeout
# --------------------------------------------------------------------------

def expire_stale_pending(ttl_seconds=DEFAULT_TTL_SECONDS):
    """
    Drop pending LC objects that nobody validated within ttl_seconds.

    The SC copies stay, so every owner keeps the file.
    The uploader is NOT flagged.

    Returns the list of logical tags that expired.
    Records created before the created_at column existed (NULL) never expire.
    """
    now = CLOCK()

    conn = connect()
    cursor = conn.cursor()
    expired = []

    try:
        rows = cursor.execute(
            "SELECT id, logical_tag, physical_id, uploader "
            "FROM lsdedup_lc_pending "
            "WHERE status = ? "
            "AND created_at IS NOT NULL "
            "AND created_at + ? <= ?",
            (PENDING, ttl_seconds, now),
        ).fetchall()

        for pending_id, logical_tag, lc_id, uploader in rows:
            _reject(
                cursor,
                logical_tag,
                lc_id,
                uploader,
                pending_id,
                flag=False,
                reason="Validation timeout",
                status=EXPIRED,
            )

            expired.append(logical_tag)

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return expired


# --------------------------------------------------------------------------
# Reject / expire pending LC object
# --------------------------------------------------------------------------

def _reject(
    cursor,
    logical_tag,
    lc_id,
    uploader,
    pending_id,
    flag,
    reason,
    status=REJECTED,
):
    """Discard the pending LC object; the file stays an SCFile."""

    # Delete the encrypted object through the configured backend.
    # This supports both local storage and S3.
    delete_file(lc_id)

    cursor.execute(
        "DELETE FROM files WHERE file_tag = ?",
        (lc_id,),
    )

    cursor.execute(
        "DELETE FROM owners WHERE file_tag = ?",
        (lc_id,),
    )

    cursor.execute(
        "DELETE FROM lsdedup_storage_lifecycle "
        "WHERE physical_id = ?",
        (lc_id,),
    )

    cursor.execute(
        "DELETE FROM lsdedup_owner_storage_ref "
        "WHERE logical_tag = ? AND user_id = ? "
        "AND active_physical_id = ?",
        (logical_tag, uploader, lc_id),
    )

    cursor.execute(
        "UPDATE lsdedup_index "
        "SET owner_count = owner_count - 1 "
        "WHERE file_tag = ?",
        (logical_tag,),
    )

    cursor.execute(
        "UPDATE lsdedup_lc_pending "
        "SET status = ? WHERE id = ?",
        (status, pending_id),
    )

    if flag:
        cursor.execute(
            "INSERT OR REPLACE INTO lsdedup_flagged_users "
            "(user_id, logical_tag, reason) "
            "VALUES (?, ?, ?)",
            (uploader, logical_tag, reason),
        )
