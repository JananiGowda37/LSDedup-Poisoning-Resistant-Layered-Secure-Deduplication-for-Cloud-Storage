
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(BASE_DIR, "client"))

from encryption import decrypt_scfile
from convergent_encryption import decrypt_lcfile
from ce_keystore import get_key_hex, get_sc_key
from server.database import get_scfile_key, file_exists, get_owners, connect
from server.storage import read_file

def download_scfile(object_id, user_id, output_path):
    """
    Retrieve and decrypt an SCFile or LCFile through the configured
    storage backend, resolving superseded references.
    """
    conn = connect()
    cursor = conn.cursor()

    try:
        # Check whether the requested object has been superseded.
        cursor.execute(
            "SELECT lifecycle_state, superseded_by "
            "FROM lsdedup_storage_lifecycle WHERE physical_id = ?",
            (object_id,),
        )
        row = cursor.fetchone()

        if row and row[0] in ("SUPERSEDED", "PRUNED") and row[1]:
            active_id = row[1]
        else:
            active_id = object_id

        # Find the storage type of the active object.
        cursor.execute(
            "SELECT storage_type, lifecycle_state "
            "FROM lsdedup_storage_lifecycle WHERE physical_id = ?",
            (active_id,),
        )
        row = cursor.fetchone()
        storage_type = row[0] if row else "SC"

        # A pending LC object must never be served.
        if row and row[1] == "PENDING":
            print("Error: LC object is pending validation.")
            return False

        # Verify authorization.
        authorized = False

        cursor.execute(
            "SELECT 1 FROM owners WHERE file_tag = ? AND user_id = ?",
            (active_id, user_id),
        )
        if cursor.fetchone():
            authorized = True
        else:
            cursor.execute(
                "SELECT 1 FROM lsdedup_owner_storage_ref "
                "WHERE active_physical_id = ? AND user_id = ?",
                (active_id, user_id),
            )
            if cursor.fetchone():
                authorized = True

    finally:
        conn.close()

    if not authorized:
        print("Error: Access denied.")
        return False

    # Retrieve ciphertext using the configured storage backend.
    try:
        ciphertext = read_file(active_id)
    except FileNotFoundError:
        print("Error: File does not exist in storage.")
        return False
    except Exception as e:
        print("Error reading encrypted object:", str(e))
        return False

    # Decrypt using the client's locally held key material.
    try:
        if storage_type == "LC":
            key_hex = get_key_hex(user_id, active_id)
            if not key_hex:
                print("Error: Client has no CE key for this LCFile.")
                return False

            plaintext = decrypt_lcfile(key_hex, ciphertext)

        else:
            key_info = get_sc_key(user_id, object_id)

            if not key_info:
                key_info = get_sc_key(user_id, active_id)

            if not key_info:
                print("Error: Key information not found.")
                return False

            key, nonce, auth_tag = key_info
            plaintext = decrypt_scfile(
                key, nonce, auth_tag, ciphertext
            )

    except Exception as e:
        print("Error during decryption.", str(e))
        return False

    output_directory = os.path.dirname(output_path)
    if output_directory:
        os.makedirs(output_directory, exist_ok=True)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return True
