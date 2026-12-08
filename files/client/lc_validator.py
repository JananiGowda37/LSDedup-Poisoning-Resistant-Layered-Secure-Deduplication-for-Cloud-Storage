"""
CLIENT-side check for LSDedup+ deferred-deletion validation.

An existing SC owner receives (from the server) only CIPHERTEXT:
  * the pending LC blob, and
  * the validator's own SC ciphertext.
It decrypts its own SC copy with the key it holds locally, recomputes the canonical
LC object id and ACE ciphertext from the plaintext, and compares them with the
pending blob. The server never sees a key or a plaintext; it only receives the
verdict (ACCEPT / REJECT).
"""
import os
import sys
import hmac

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from client.encryption import decrypt_scfile
from client.convergent_encryption import encrypt_lcfile_ace, lc_object_id
from client.ce_keystore import get_sc_key


def check_pending_lc(user_id, material):
    """
    material: dict from server.lc_validation.fetch_validation_material
              (lc_id, blob, sc_id, sc_ciphertext).
    Returns "ACCEPT", "REJECT", or None if this client cannot validate
    (no local key, or its own SC copy does not decrypt).
    """
    key_info = get_sc_key(user_id, material["sc_id"])
    if not key_info:
        return None
    key, nonce, auth_tag = key_info
    try:
        plaintext = decrypt_scfile(key, nonce, auth_tag, material["sc_ciphertext"])
    except Exception:
        return None

    blob = material["blob"]
    ok = (
        bool(blob)
        and material["lc_id"] == lc_object_id(plaintext)
        and hmac.compare_digest(blob, encrypt_lcfile_ace(plaintext))
    )
    return "ACCEPT" if ok else "REJECT"
