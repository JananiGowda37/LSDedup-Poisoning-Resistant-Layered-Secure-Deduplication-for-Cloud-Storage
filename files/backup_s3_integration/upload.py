import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(BASE_DIR, "client"))

from convergent_encryption import encrypt_lcfile, file_tag, lc_object_id, derive_key
from ce_keystore import put_key, put_sc_key
from storage import store_file, file_exists as storage_file_exists
from database import (
    initialize_database,
    file_exists as database_file_exists,
    add_file,
    add_owner,
    add_scfile_key
)
import uuid
from encryption import encrypt_scfile


def upload_file(file_path, confidentiality_level, user_id):

    # Make sure database exists
    initialize_database()

    # Read file
    with open(file_path, "rb") as f:
        data = f.read()

    # Generate file tag. For LCFiles the server-visible id is a one-way hash of the CE key
    # (it used to be SHA-256(data), which is the AES key itself); the client keeps the key.
    if confidentiality_level == "LC":
        tag = lc_object_id(data)
        put_key(user_id, tag, derive_key(data))
    else:
        tag = file_tag(data)

    print("\nFile:", os.path.basename(file_path))
    print("File tag:", tag)
    print("Confidentiality level:", confidentiality_level)
    print("User ID:", user_id)

    # LCFile
    if confidentiality_level == "LC":

        print("Type: LCFile")
        print("Encryption: Convergent Encryption")

        # Encrypt
        ciphertext = encrypt_lcfile(data)

        # Check whether file already exists in database
        if database_file_exists(tag):

            print("Result: DUPLICATE LCFile")
            print("Action: Existing ciphertext reused")

            # Add this user as another owner
            add_owner(tag, user_id)

        else:

            # Store encrypted file
            stored = store_file(tag, ciphertext)

            if stored:

                storage_path = os.path.join("storage", tag + ".enc")

                # Store file metadata
                add_file(
                    tag,
                    "LC",
                    storage_path
                )

                # Store first owner
                add_owner(tag, user_id)

                print("Result: NEW LCFile stored")

            else:

                print("Storage already contains this file.")

        return tag

    elif confidentiality_level == "SC":

        print("Type: SCFile")
        print("Encryption: AES-256-GCM")

        # Encrypt with random key/nonce
        key, nonce, auth_tag, ciphertext = encrypt_scfile(data)

        # Generate unique random ID for SCFile
        sc_id = uuid.uuid4().hex

        # Store encrypted file
        store_file(sc_id, ciphertext)

        storage_path = os.path.join("storage", sc_id + ".enc")

        # Store file metadata
        add_file(sc_id, "SC", storage_path)
        
        # Store first owner
        add_owner(sc_id, user_id)

        # Store key information
        put_sc_key(user_id, sc_id, key, nonce, auth_tag)   # client-side keystore

        print("Result: NEW SCFile stored")
        print("Deduplication: DISABLED for SCFile")

        return sc_id

    else:

        print("Only LCFile is being tested in this step.")
        print("Use confidentiality level: LC")


if __name__ == "__main__":

    print("LSDedup Upload Test")

    upload_file(
        "../test_files/file_B.txt",
        "LC",
        "User2"
    )