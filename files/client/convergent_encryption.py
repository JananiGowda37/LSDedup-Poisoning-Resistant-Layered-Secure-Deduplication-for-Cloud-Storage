import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def derive_key(data):
    """
    Derive a deterministic 256-bit key from the file data.
    """

    return hashlib.sha256(data).digest()


def lc_object_id_from_key(key):
    """
    Server-visible id of an LCFile: SHA-256("LSDedup-LCID" || key).
    Unlike the old id (= SHA-256(data) = the AES key) it cannot be used to decrypt.
    """
    return hashlib.sha256(b"LSDedup-LCID" + key).hexdigest()


def lc_object_id(data):
    """LC object id for this content (deterministic, so identical files still deduplicate)."""
    return lc_object_id_from_key(derive_key(data))


def encrypt_lcfile(data):
    """
    Encrypt an LCFile using a deterministic key.

    Same file -> same key -> same ciphertext.
    """

    key = derive_key(data)

    # Deterministic IV for this initial prototype
    iv = hashlib.sha256(b"LSDedup-IV" + key).digest()[:16]

    # Add simple padding
    padding_length = 16 - (len(data) % 16)
    padded_data = data + bytes([padding_length]) * padding_length

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    )

    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return ciphertext

# ---------------------------------------------------------------------------
# LSDedup+ : Authenticated Convergent Encryption (ACE)
#
# Deterministic, SIV-style encrypt-then-MAC. The master key is the same
# content-derived key as the legacy scheme (derive_key), so the existing
# file tag / physical id (= SHA-256 of the plaintext) is unchanged.
#
#   blob = MAGIC || iv(16) || AES-256-CTR(ct) || HMAC-SHA256 tag(32)
#
# * iv is a synthetic IV = HMAC(mac_key, data)  -> deterministic, so identical
#   plaintexts still give identical ciphertexts (deduplication preserved).
# * the MAC covers iv||ct  -> any tampering is detected before decryption.
# * after decryption the key is re-derived from the recovered plaintext and
#   compared -> the blob must be THE canonical encryption of the file.
# ---------------------------------------------------------------------------
ACE_MAGIC = b"ACE1"
_ACE_MAC_LEN = 32


def _ace_subkeys(master_key):
    enc_key = hmac.new(master_key, b"LSDedup+:enc", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"LSDedup+:mac", hashlib.sha256).digest()
    return enc_key, mac_key


def encrypt_lcfile_ace(data):
    """Deterministic authenticated convergent encryption of an LCFile."""
    master = derive_key(data)
    enc_key, mac_key = _ace_subkeys(master)
    iv = hmac.new(mac_key, b"siv" + data, hashlib.sha256).digest()[:16]
    encryptor = Cipher(algorithms.AES(enc_key), modes.CTR(iv)).encryptor()
    ct = encryptor.update(data) + encryptor.finalize()
    tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return ACE_MAGIC + iv + ct + tag


def is_ace_blob(blob):
    return blob[:4] == ACE_MAGIC


def decrypt_lcfile_ace(tag_hex, blob):
    """
    Verify and decrypt an ACE blob. Raises ValueError on any integrity failure.
    """
    master = bytes.fromhex(tag_hex)
    if len(blob) < 4 + 16 + _ACE_MAC_LEN or not is_ace_blob(blob):
        raise ValueError("Not a valid ACE blob")
    iv = blob[4:20]
    ct = blob[20:-_ACE_MAC_LEN]
    tag = blob[-_ACE_MAC_LEN:]
    enc_key, mac_key = _ace_subkeys(master)
    expected = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("LCFile integrity check failed (MAC mismatch)")
    decryptor = Cipher(algorithms.AES(enc_key), modes.CTR(iv)).decryptor()
    data = decryptor.update(ct) + decryptor.finalize()
    if derive_key(data) != master:
        raise ValueError("LCFile key/content mismatch")
    return data


def verify_lcfile_canonical(blob, plaintext):
    """
    Owner-side check used by LSDedup+ validation: is `blob` exactly the
    deterministic ACE encryption of `plaintext`?
    """
    return hmac.compare_digest(blob, encrypt_lcfile_ace(plaintext))


def decrypt_lcfile(tag_hex, ciphertext):
    """
    Decrypt an LCFile using the tag (which is the hex representation of the deterministic key).
    ACE blobs (LSDedup+) are verified and decrypted; legacy AES-CBC blobs keep
    their original behaviour.
    """
    if is_ace_blob(ciphertext):
        return decrypt_lcfile_ace(tag_hex, ciphertext)

    key = bytes.fromhex(tag_hex)
    iv = hashlib.sha256(b"LSDedup-IV" + key).digest()[:16]

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    )

    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove padding
    padding_length = padded_data[-1]
    return padded_data[:-padding_length]

def file_tag(data):
    """
    Generate a file identifier/tag.
    """

    return hashlib.sha256(data).hexdigest()