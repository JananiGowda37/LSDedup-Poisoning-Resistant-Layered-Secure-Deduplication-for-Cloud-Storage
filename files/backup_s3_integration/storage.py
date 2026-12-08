
"""Local encrypted-object storage for LSDedup and LSDedup+."""

import os
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORAGE_FOLDER = os.path.join(BASE_DIR, "storage")


def _object_path(file_id):
    """Return the path for an encrypted object."""
    if not isinstance(file_id, str) or not file_id:
        raise ValueError("file_id must be a non-empty string")

    if os.path.basename(file_id) != file_id or file_id in (".", ".."):
        raise ValueError("Invalid file_id")

    return os.path.join(STORAGE_FOLDER, file_id + ".enc")


def store_file(file_id, ciphertext):
    """
    Store ciphertext without overwriting an existing object.

    Returns True if a new object is stored, False if it already exists.
    """
    if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
        raise TypeError("ciphertext must be bytes-like")

    os.makedirs(STORAGE_FOLDER, exist_ok=True)
    path = _object_path(file_id)

    try:
        # Exclusive creation prevents accidental replacement of stale objects.
        with open(path, "xb") as file:
            file.write(bytes(ciphertext))
        return True
    except FileExistsError:
        return False


def file_exists(file_id):
    """Check whether an encrypted object exists."""
    return os.path.isfile(_object_path(file_id))
