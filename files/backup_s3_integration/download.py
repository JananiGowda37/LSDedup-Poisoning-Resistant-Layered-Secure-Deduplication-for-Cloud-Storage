import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(BASE_DIR, "client"))

from encryption import decrypt_scfile
from convergent_encryption import decrypt_lcfile
from ce_keystore import get_key_hex, get_sc_key
from database import get_scfile_key, file_exists, get_owners, connect
from storage import STORAGE_FOLDER

def download_scfile(object_id, user_id, output_path):
    """
    Retrieve and decrypt an SCFile or LCFile, resolving superseded references.
    """
    conn = connect()
    cursor = conn.cursor()
    
    # Check if object_id is superseded
    cursor.execute("SELECT lifecycle_state, superseded_by FROM lsdedup_storage_lifecycle WHERE physical_id = ?", (object_id,))
    row = cursor.fetchone()
    if row and row[0] in ('SUPERSEDED', 'PRUNED') and row[1]:
        active_id = row[1]
    else:
        active_id = object_id

    # Find the storage type of active_id
    cursor.execute("SELECT storage_type, lifecycle_state FROM lsdedup_storage_lifecycle WHERE physical_id = ?", (active_id,))
    row = cursor.fetchone()
    storage_type = row[0] if row else "SC" # Fallback if not found

    # LSDedup+: an LC object that has not been validated yet is never served
    if row and row[1] == "PENDING":
        conn.close()
        print("Error: LC object is pending validation.")
        return False

    # Verify authorization
    # It could be in owners table or lsdedup_owner_storage_ref
    authorized = False
    cursor.execute("SELECT 1 FROM owners WHERE file_tag = ? AND user_id = ?", (active_id, user_id))
    if cursor.fetchone():
        authorized = True
    else:
        cursor.execute("SELECT 1 FROM lsdedup_owner_storage_ref WHERE active_physical_id = ? AND user_id = ?", (active_id, user_id))
        if cursor.fetchone():
            authorized = True
            
    conn.close()

    if not authorized:
        print("Error: Access denied.")
        return False

    file_path = os.path.join(STORAGE_FOLDER, active_id + ".enc")
    if not os.path.exists(file_path):
        print("Error: File does not exist physically.")
        return False
        
    with open(file_path, "rb") as f:
        ciphertext = f.read()

    try:
        if storage_type == "LC":
            # The CE key is held by the client, NOT derived from the object id.
            key_hex = get_key_hex(user_id, active_id)
            if not key_hex:
                print("Error: Client has no CE key for this LCFile.")
                return False
            plaintext = decrypt_lcfile(key_hex, ciphertext)
        else:
            # SC keys are held by the client (never stored on the server)
            key_info = get_sc_key(user_id, object_id)
            if not key_info:
                # Fallback to active_id if it's SC
                key_info = get_sc_key(user_id, active_id)
            if not key_info:
                print("Error: Key information not found.")
                return False
            key, nonce, auth_tag = key_info
            plaintext = decrypt_scfile(key, nonce, auth_tag, ciphertext)
    except Exception as e:
        print("Error during decryption.", str(e))
        return False

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(plaintext)

    return True

