"""
LSDedup+ tests: authenticated convergent encryption and deferred-deletion
validation of the SC -> LC transition.

Run:  python test_lsdedup_plus.py      (or: python -m pytest test_lsdedup_plus.py)
"""
import os
import sys
import hashlib
import traceback

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)
sys.path.append(os.path.join(BASE_DIR, "client"))

from server.database import initialize_database, connect, clear_plus_test_data
from server.lsdedup_workflow import process_lsdedup_upload, LSDedupState
import server.lc_validation as lcv
from server.lc_validation import (validate_pending_lc, get_pending_lc, is_flagged,
                                  fetch_validation_material, expire_stale_pending)
from server.lifecycle import prune_superseded_sc_objects
from server.download import download_scfile
from lsdedup_crypto import key_manager
from client.convergent_encryption import (
    encrypt_lcfile, decrypt_lcfile, encrypt_lcfile_ace, decrypt_lcfile_ace,
    verify_lcfile_canonical, file_tag, ACE_MAGIC, derive_key, lc_object_id,
)
from client.ce_keystore import clear_keystore, get_key_hex, get_sc_key, KEYSTORE_PATH
import sqlite3

ALL_TABLES = [
    "files", "owners", "scfile_keys", "lsdedup_index",
    "lsdedup_clv_owners", "lsdedup_clv_evidence",
    "lsdedup_pow_state", "lsdedup_pow_aux",
    "lsdedup_storage_lifecycle", "lsdedup_owner_storage_ref",
]
T = 3  # threshold used throughout


# ----------------------------------------------------------------- helpers
def reset():
    initialize_database()
    conn = connect()
    for t in ALL_TABLES:
        conn.execute(f"DELETE FROM {t}")
    conn.commit()
    conn.close()
    clear_plus_test_data()
    clear_keystore()
    os.makedirs("test_files", exist_ok=True)
    os.makedirs("downloads", exist_ok=True)
    for i in range(1, 8):
        key_manager.register_user(f"U{i}")


def fresh_file(name):
    """Unique random content per scenario so tags never collide with leftovers."""
    data = os.urandom(300)
    path = os.path.join("test_files", f"plus_{name}.bin")
    with open(path, "wb") as f:
        f.write(data)
    return path, data


def upload(path, user, **kw):
    kw.setdefault("threshold", T)
    return process_lsdedup_upload(path, user, **kw)


def logical_tag():
    conn = connect()
    row = conn.execute("SELECT file_tag FROM lsdedup_index").fetchone()
    conn.close()
    return row[0]


def sc_id_of(user):
    conn = connect()
    row = conn.execute(
        "SELECT active_physical_id FROM lsdedup_owner_storage_ref "
        "WHERE user_id = ? AND storage_type = 'SC'", (user,)).fetchone()
    conn.close()
    return row[0] if row else None


def any_ref_id(user):
    conn = connect()
    row = conn.execute(
        "SELECT active_physical_id FROM lsdedup_owner_storage_ref WHERE user_id = ?",
        (user,)).fetchone()
    conn.close()
    return row[0] if row else None


def recovers(obj_id, user, original):
    """True only if the user gets the exact original plaintext back."""
    out = os.path.join("downloads", f"plus_{user}.out")
    if os.path.exists(out):
        os.remove(out)
    ok = download_scfile(obj_id, user, out)
    if not ok or not os.path.exists(out):
        return False
    return open(out, "rb").read() == original


def owner_count():
    conn = connect()
    n = conn.execute("SELECT owner_count FROM lsdedup_index").fetchone()[0]
    conn.close()
    return n


def sc_files_on_disk():
    conn = connect()
    ids = [r[0] for r in conn.execute(
        "SELECT physical_id FROM lsdedup_storage_lifecycle WHERE storage_type = 'SC'")]
    conn.close()
    return [i for i in ids if os.path.exists(os.path.join("storage", i + ".enc"))]


# ----------------------------------------------------------------- ACE unit tests
def test_ace_roundtrip_deterministic_and_dedup_preserving():
    data = os.urandom(1000)
    b1, b2 = encrypt_lcfile_ace(data), encrypt_lcfile_ace(data)
    assert b1 == b2, "ACE must be deterministic so identical files deduplicate"
    assert b1[:4] == ACE_MAGIC
    assert decrypt_lcfile(file_tag(data), b1) == data           # dispatch path
    assert decrypt_lcfile_ace(file_tag(data), b1) == data
    assert encrypt_lcfile_ace(data) != encrypt_lcfile_ace(data + b"x")


def test_ace_detects_every_tampered_region():
    data = os.urandom(500)
    blob = encrypt_lcfile_ace(data)
    for pos in (0, 5, 19, 20, len(blob) // 2, len(blob) - 33, len(blob) - 1):
        t = bytearray(blob)
        t[pos] ^= 0x01
        try:
            decrypt_lcfile(file_tag(data), bytes(t))
        except Exception:
            continue
        raise AssertionError(f"tampering at byte {pos} was not detected")


def test_ace_rejects_wrong_key_and_truncation():
    data = os.urandom(200)
    blob = encrypt_lcfile_ace(data)
    for bad in (file_tag(b"other"), "00" * 32):
        try:
            decrypt_lcfile_ace(bad, blob)
        except ValueError:
            pass
        else:
            raise AssertionError("wrong key accepted")
    try:
        decrypt_lcfile_ace(file_tag(data), blob[:30])
    except ValueError:
        pass
    else:
        raise AssertionError("truncated blob accepted")


def test_legacy_cbc_still_decrypts_and_has_no_integrity():
    data = os.urandom(100)
    legacy = encrypt_lcfile(data)
    assert decrypt_lcfile(file_tag(data), legacy) == data       # backward compatible
    t = bytearray(legacy)
    t[0] ^= 0x01                                                # corrupt first block
    out = decrypt_lcfile(file_tag(data), bytes(t))              # no exception raised...
    assert out != data                                          # ...but silently wrong data


def test_canonical_check():
    data = os.urandom(120)
    assert verify_lcfile_canonical(encrypt_lcfile_ace(data), data)
    assert not verify_lcfile_canonical(encrypt_lcfile_ace(os.urandom(120)), data)
    assert not verify_lcfile_canonical(os.urandom(160), data)


# ----------------------------------------------------------------- workflow tests
def test_plus_honest_flow_pending_then_promoted():
    reset()
    path, data = fresh_file("honest")
    assert upload(path, "U1", plus_mode=True)["state"] == LSDedupState.SCINI
    assert upload(path, "U2", plus_mode=True)["state"] == LSDedupState.SCSUB
    sc1, sc2 = sc_id_of("U1"), sc_id_of("U2")

    r3 = upload(path, "U3", plus_mode=True)
    assert r3["success"] and r3["state"] == LSDedupState.LCINI
    assert r3["lc_pending"] and "migration" not in r3
    ltag = logical_tag()
    assert get_pending_lc(ltag) is not None

    # SC copies are retained and still downloadable while LC is pending
    assert len(sc_files_on_disk()) == 2
    assert recovers(sc1, "U1", data) and recovers(sc2, "U2", data)
    # the pending LC object is never served (not even to its own uploader)
    assert not recovers(any_ref_id("U3"), "U3", data)

    # an LCSub arriving during validation is deferred, not attached to unvalidated data
    r4 = upload(path, "U4", plus_mode=True)
    assert not r4["success"] and "pending" in r4["storage_action"].lower()

    v = validate_pending_lc(ltag, "U1")
    assert v["success"] and v["verdict"] == "ACCEPT" and v["status"] == "PROMOTED"
    assert v["migration"]["success"]
    assert get_pending_lc(ltag) is None
    assert sc_files_on_disk() == [], "SC copies must be pruned after promotion"

    # every owner (old SC ids are redirected) gets the file back
    assert recovers(sc1, "U1", data) and recovers(sc2, "U2", data)
    assert recovers(any_ref_id("U3"), "U3", data)

    # the deferred LCSub can now join and reuse the validated LC ciphertext
    r4b = upload(path, "U4", plus_mode=True)
    assert r4b["success"] and r4b["state"] == LSDedupState.LCSUB and r4b["lc_duplicate_reused"]
    # (existing behaviour: an LCSub is recorded in `owners`, so it downloads by the LC tag)
    assert recovers(lc_object_id(data), "U4", data)


def test_ATTACK_original_scheme_poisoned_lc_destroys_file():
    """Baseline behaviour: one malicious LCIni-uploader destroys the file for everyone."""
    reset()
    path, data = fresh_file("attack_base")
    upload(path, "U1")
    upload(path, "U2")
    sc1, sc2 = sc_id_of("U1"), sc_id_of("U2")
    assert recovers(sc1, "U1", data) and recovers(sc2, "U2", data)

    garbage = os.urandom(320)                              # malicious "ciphertext"
    r3 = upload(path, "U3", lc_blob=garbage)               # original behaviour (plus_mode off)
    assert r3["success"], "the original scheme accepts the poisoned upload"
    assert r3["migration"]["success"], "...and migrates every owner onto it"
    prune_superseded_sc_objects(logical_tag())             # SC copies deleted, as in the paper
    assert sc_files_on_disk() == []

    assert not recovers(sc1, "U1", data), "U1 lost the file"
    assert not recovers(sc2, "U2", data), "U2 lost the file"
    assert not recovers(any_ref_id("U3"), "U3", data)


def test_DEFENCE_plus_rejects_poisoned_lc_and_keeps_file():
    reset()
    path, data = fresh_file("attack_plus")
    upload(path, "U1", plus_mode=True)
    upload(path, "U2", plus_mode=True)
    sc1, sc2 = sc_id_of("U1"), sc_id_of("U2")

    r3 = upload(path, "U3", plus_mode=True, lc_blob=os.urandom(320))   # same attack
    assert r3["success"] and r3["lc_pending"]
    ltag = logical_tag()
    assert owner_count() == 3

    v = validate_pending_lc(ltag, "U2")
    assert v["verdict"] == "REJECT" and v["status"] == "REJECTED" and v["uploader_flagged"]
    assert is_flagged("U3")
    assert owner_count() == 2, "owner count must be restored after rejection"
    assert get_pending_lc(ltag) is None
    assert len(sc_files_on_disk()) == 2, "SC copies must survive a rejected LC upload"

    assert recovers(sc1, "U1", data), "U1 keeps the file"
    assert recovers(sc2, "U2", data), "U2 keeps the file"

    # the poisoner stays locked out; the poisoned blob and its db rows are gone
    again = upload(path, "U3", plus_mode=True)
    assert not again["success"] and "flagged" in again["storage_action"].lower()
    assert not os.path.exists(os.path.join("storage", lc_object_id(data) + ".enc"))

    # the system recovers: an honest user becomes the new LCIni and is validated
    r5 = upload(path, "U5", plus_mode=True)
    assert r5["success"] and r5["state"] == LSDedupState.LCINI and r5["lc_pending"]
    v2 = validate_pending_lc(ltag, "U1")
    assert v2["status"] == "PROMOTED"
    assert recovers(sc1, "U1", data) and recovers(sc2, "U2", data)
    assert recovers(any_ref_id("U5"), "U5", data)


def test_DEFENCE_valid_looking_blob_of_a_different_file_is_rejected():
    """Attacker uploads a perfectly well-formed ACE blob, but for other content."""
    reset()
    path, data = fresh_file("wrongblob")
    upload(path, "U1", plus_mode=True)
    upload(path, "U2", plus_mode=True)
    other = encrypt_lcfile_ace(os.urandom(300))
    upload(path, "U3", plus_mode=True, lc_blob=other)
    v = validate_pending_lc(logical_tag(), "U1")
    assert v["status"] == "REJECTED"
    assert recovers(sc_id_of("U1"), "U1", data)


def test_quorum_two_needs_two_agreeing_owners():
    # honest blob
    reset()
    path, data = fresh_file("q2_ok")
    upload(path, "U1", plus_mode=True)
    upload(path, "U2", plus_mode=True)
    upload(path, "U3", plus_mode=True, validation_quorum=2)   # quorum is set at the LCIni upload
    ltag = logical_tag()
    assert validate_pending_lc(ltag, "U1")["status"] == "PENDING"
    assert len(sc_files_on_disk()) == 2
    assert validate_pending_lc(ltag, "U2")["status"] == "PROMOTED"
    assert sc_files_on_disk() == []

    # poisoned blob
    reset()
    path, data = fresh_file("q2_bad")
    upload(path, "U1", plus_mode=True)
    upload(path, "U2", plus_mode=True)
    upload(path, "U3", plus_mode=True, validation_quorum=2, lc_blob=os.urandom(320))
    ltag = logical_tag()
    assert validate_pending_lc(ltag, "U1")["status"] == "PENDING"
    assert validate_pending_lc(ltag, "U2")["status"] == "REJECTED"
    assert recovers(sc_id_of("U1"), "U1", data) and recovers(sc_id_of("U2"), "U2", data)


def test_only_existing_sc_owners_can_validate():
    reset()
    path, data = fresh_file("who")
    upload(path, "U1", plus_mode=True)
    upload(path, "U2", plus_mode=True)
    upload(path, "U3", plus_mode=True)
    ltag = logical_tag()
    for who in ("U3", "U6"):                       # uploader itself, and a stranger
        v = validate_pending_lc(ltag, who)
        assert not v["success"] and v["status"] == "PENDING"
    assert get_pending_lc(ltag) is not None and len(sc_files_on_disk()) == 2


def test_default_mode_is_unchanged_original_behaviour():
    reset()
    path, data = fresh_file("default")
    upload(path, "U1")
    upload(path, "U2")
    r3 = upload(path, "U3")
    assert r3["success"] and not r3.get("lc_pending")
    assert r3["migration"]["success"], "without plus_mode the LC object is promoted immediately"
    prune_superseded_sc_objects(logical_tag())
    assert recovers(any_ref_id("U1"), "U1", data)


# ----------------------------------------------------------------- key-separation fix
def _promote_honest(name, plus=True):
    reset()
    path, data = fresh_file(name)
    upload(path, "U1", plus_mode=plus)
    upload(path, "U2", plus_mode=plus)
    upload(path, "U3", plus_mode=plus)
    if plus:
        assert validate_pending_lc(logical_tag(), "U1")["status"] == "PROMOTED"
    else:
        prune_superseded_sc_objects(logical_tag())
    return path, data


def test_KEYFIX_server_visible_id_is_not_the_key():
    for plus in (True, False):
        path, data = _promote_honest(f"keyid_{plus}", plus)
        lc_id = lc_object_id(data)
        assert lc_id != file_tag(data), "id must not equal SHA-256(plaintext)"
        assert lc_id != derive_key(data).hex(), "id must not equal the AES key"
        assert os.path.exists(os.path.join("storage", lc_id + ".enc"))
        assert not os.path.exists(os.path.join("storage", file_tag(data) + ".enc"))


def test_KEYFIX_server_cannot_decrypt_from_what_it_stores():
    """An attacker with the whole storage folder + DB, but no plaintext and no client key."""
    path, data = _promote_honest("srvdec")
    lc_id = lc_object_id(data)
    blob = open(os.path.join("storage", lc_id + ".enc"), "rb").read()
    # the old attack: treat the object id as the AES key
    try:
        decrypt_lcfile(lc_id, blob)
    except Exception:
        pass
    else:
        raise AssertionError("object id decrypted the LCFile: key is still derivable from the id")
    # nothing in the server database contains the key
    conn = connect()
    key_hex = derive_key(data).hex()
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        for row in conn.execute(f"SELECT * FROM {table}").fetchall():
            for cell in row:
                text = cell.hex() if isinstance(cell, bytes) else str(cell)
                assert key_hex not in text, f"CE key leaked in server table {table}"
    conn.close()
    # and the key is not inside the server database file itself
    from server.database import DATABASE as DB_PATH
    assert derive_key(data) not in open(DB_PATH, "rb").read()


def test_KEYFIX_download_needs_the_clients_own_key():
    path, data = _promote_honest("needkey")
    lc_id = lc_object_id(data)
    assert recovers(lc_id, "U2", data)
    # U2 loses their key store entry: the server alone must not be able to help
    import sqlite3
    c = sqlite3.connect(KEYSTORE_PATH)
    c.execute("DELETE FROM ce_keys WHERE user_id = ?", ("U2",))
    c.commit(); c.close()
    assert get_key_hex("U2", lc_id) is None
    assert not recovers(lc_id, "U2", data)
    assert recovers(lc_id, "U1", data), "other users are unaffected"


def test_KEYFIX_every_user_type_stores_a_key_at_upload():
    reset()
    path, data = fresh_file("allkeys")
    for u in ("U1", "U2", "U3"):
        upload(path, u, plus_mode=True)
    validate_pending_lc(logical_tag(), "U1")
    upload(path, "U4", plus_mode=True)                       # LCSub
    for u in ("U1", "U2", "U3", "U4"):                       # SCIni, SCSub, LCIni, LCSub
        assert get_key_hex(u, lc_object_id(data)) == derive_key(data).hex(), u
    assert get_key_hex("U6", lc_object_id(data)) is None     # a non-owner has no key


def test_KEYFIX_dedup_still_works_one_lc_object_for_many_users():
    path, data = _promote_honest("dedup")
    upload(path, "U4", plus_mode=True)
    upload(path, "U5", plus_mode=True)
    lc_files = [f for f in os.listdir("storage") if f == lc_object_id(data) + ".enc"]
    assert len(lc_files) == 1
    conn = connect()
    n = conn.execute("SELECT COUNT(*) FROM files WHERE file_tag = ?", (lc_object_id(data),)).fetchone()[0]
    conn.close()
    assert n == 1
    assert recovers(lc_object_id(data), "U5", data)


# ----------------------------------------------------------------- SC keys client-side + split validator
def _db_bytes():
    from server.database import DATABASE
    return open(DATABASE, "rb").read()


def test_SCKEYS_server_stores_no_sc_key_and_cannot_read_sc_files():
    reset()
    path, data = fresh_file("sckeys")
    upload(path, "U1", plus_mode=True)
    upload(path, "U2", plus_mode=True)
    conn = connect()
    assert conn.execute("SELECT COUNT(*) FROM scfile_keys").fetchone()[0] == 0, \
        "server table scfile_keys must stay empty"
    conn.close()
    sc1 = sc_id_of("U1")
    key, nonce, tag = get_sc_key("U1", sc1)                 # the CLIENT has it
    db = _db_bytes()
    assert key not in db and nonce not in db, "SC key/nonce found inside the server database"
    assert recovers(sc1, "U1", data)
    # a user without the local key cannot read even their own SC ciphertext
    c = sqlite3.connect(KEYSTORE_PATH); c.execute("DELETE FROM sc_keys WHERE user_id='U1'")
    c.commit(); c.close()
    assert not recovers(sc1, "U1", data)


def test_SPLIT_material_sent_to_validator_contains_no_keys():
    reset()
    path, data = fresh_file("material")
    for u in ("U1", "U2", "U3"):
        upload(path, u, plus_mode=True)
    m = fetch_validation_material(logical_tag(), "U1")
    assert set(m) == {"lc_id", "blob", "sc_id", "sc_ciphertext"}, set(m)
    flat = b"".join(v if isinstance(v, bytes) else v.encode() for v in m.values())
    assert derive_key(data) not in flat and data not in flat
    assert "error" in fetch_validation_material(logical_tag(), "U3")      # the uploader
    assert "error" in fetch_validation_material(logical_tag(), "U6")      # a stranger


def test_SPLIT_validator_without_local_key_cannot_vote():
    reset()
    path, data = fresh_file("nokeyvote")
    for u in ("U1", "U2", "U3"):
        upload(path, u, plus_mode=True)
    c = sqlite3.connect(KEYSTORE_PATH); c.execute("DELETE FROM sc_keys WHERE user_id='U1'")
    c.commit(); c.close()
    v = validate_pending_lc(logical_tag(), "U1")
    assert not v["success"] and v["status"] == "PENDING"
    assert get_pending_lc(logical_tag()) is not None
    assert validate_pending_lc(logical_tag(), "U2")["status"] == "PROMOTED"   # another owner can


# ----------------------------------------------------------------- timeout
def test_TIMEOUT_unvalidated_pending_expires_and_file_survives():
    reset()
    clock = {"t": 1000.0}
    lcv.CLOCK = lambda: clock["t"]
    try:
        path, data = fresh_file("ttl")
        upload(path, "U1", plus_mode=True)
        upload(path, "U2", plus_mode=True)
        sc1, sc2 = sc_id_of("U1"), sc_id_of("U2")
        upload(path, "U3", plus_mode=True)                       # LCIni at t=1000
        ltag = logical_tag()

        clock["t"] = 1000.0 + 99
        assert expire_stale_pending(ttl_seconds=100) == [], "must not expire before the ttl"
        assert get_pending_lc(ltag) is not None

        clock["t"] = 1000.0 + 100
        assert expire_stale_pending(ttl_seconds=100) == [ltag]
        assert get_pending_lc(ltag) is None
        assert not is_flagged("U3"), "a timeout is not evidence of misbehaviour"
        assert owner_count() == 2
        assert len(sc_files_on_disk()) == 2
        assert recovers(sc1, "U1", data) and recovers(sc2, "U2", data)
        assert not os.path.exists(os.path.join("storage", lc_object_id(data) + ".enc"))

        # U3 may simply try again, and this time an owner is online
        r = upload(path, "U3", plus_mode=True)
        assert r["success"] and r["lc_pending"]
        assert validate_pending_lc(ltag, "U1")["status"] == "PROMOTED"
        assert recovers(lc_object_id(data), "U3", data)
    finally:
        lcv.CLOCK = __import__("time").time


def test_TIMEOUT_promoted_files_are_never_expired():
    reset()
    clock = {"t": 0.0}
    lcv.CLOCK = lambda: clock["t"]
    try:
        path, data = fresh_file("ttl2")
        for u in ("U1", "U2", "U3"):
            upload(path, u, plus_mode=True)
        validate_pending_lc(logical_tag(), "U1")
        clock["t"] = 10 ** 9
        assert expire_stale_pending(ttl_seconds=1) == []
        assert recovers(lc_object_id(data), "U2", data)
    finally:
        lcv.CLOCK = __import__("time").time


# ----------------------------------------------------------------- dishonest validators
def test_DISHONEST_lying_validator_flags_honest_uploader_at_quorum_1_only():
    # (a) quorum 1: one lying REJECT kills a perfectly good LC upload (false rejection)
    reset()
    path, data = fresh_file("lie1")
    upload(path, "U1", plus_mode=True); upload(path, "U2", plus_mode=True)
    upload(path, "U3", plus_mode=True, validation_quorum=1)
    v = validate_pending_lc(logical_tag(), "U1", forced_verdict="REJECT")
    assert v["status"] == "REJECTED" and is_flagged("U3"), "documented limitation of quorum=1"

    # (b) quorum 2: the liar can still force the (honest) LC object to be DISCARDED
    #     (availability grief: the file stays an SCFile, so storage savings are lost),
    #     but cannot get the honest uploader flagged, and no data is lost.
    reset()
    path, data = fresh_file("lie2")
    upload(path, "U1", plus_mode=True); upload(path, "U2", plus_mode=True)
    upload(path, "U3", plus_mode=True, validation_quorum=2)
    ltag = logical_tag()
    assert validate_pending_lc(ltag, "U1", forced_verdict="REJECT")["status"] == "PENDING"
    r = validate_pending_lc(ltag, "U2")                       # honest ACCEPT
    assert r["status"] == "REJECTED" and not r["uploader_flagged"], \
        "a split vote must discard the LC object WITHOUT flagging the uploader"
    assert recovers(sc_id_of("U1"), "U1", data) and recovers(sc_id_of("U2"), "U2", data)
    assert not is_flagged("U3")


def test_DISHONEST_colluding_accept_validator_cannot_promote_garbage_alone_at_quorum_2():
    reset()
    path, data = fresh_file("collude")
    upload(path, "U1", plus_mode=True); upload(path, "U2", plus_mode=True)
    upload(path, "U3", plus_mode=True, validation_quorum=2, lc_blob=os.urandom(320))
    ltag = logical_tag()
    assert validate_pending_lc(ltag, "U1", forced_verdict="ACCEPT")["status"] == "PENDING"
    r = validate_pending_lc(ltag, "U2")                       # honest REJECT
    assert r["status"] == "REJECTED"
    assert recovers(sc_id_of("U1"), "U1", data) and recovers(sc_id_of("U2"), "U2", data)


# ----------------------------------------------------------------- runner
TESTS = [
    test_ace_roundtrip_deterministic_and_dedup_preserving,
    test_ace_detects_every_tampered_region,
    test_ace_rejects_wrong_key_and_truncation,
    test_legacy_cbc_still_decrypts_and_has_no_integrity,
    test_canonical_check,
    test_plus_honest_flow_pending_then_promoted,
    test_ATTACK_original_scheme_poisoned_lc_destroys_file,
    test_DEFENCE_plus_rejects_poisoned_lc_and_keeps_file,
    test_DEFENCE_valid_looking_blob_of_a_different_file_is_rejected,
    test_quorum_two_needs_two_agreeing_owners,
    test_only_existing_sc_owners_can_validate,
    test_default_mode_is_unchanged_original_behaviour,
    test_KEYFIX_server_visible_id_is_not_the_key,
    test_KEYFIX_server_cannot_decrypt_from_what_it_stores,
    test_KEYFIX_download_needs_the_clients_own_key,
    test_KEYFIX_every_user_type_stores_a_key_at_upload,
    test_KEYFIX_dedup_still_works_one_lc_object_for_many_users,
    test_SCKEYS_server_stores_no_sc_key_and_cannot_read_sc_files,
    test_SPLIT_material_sent_to_validator_contains_no_keys,
    test_SPLIT_validator_without_local_key_cannot_vote,
    test_TIMEOUT_unvalidated_pending_expires_and_file_survives,
    test_TIMEOUT_promoted_files_are_never_expired,
    test_DISHONEST_lying_validator_flags_honest_uploader_at_quorum_1_only,
    test_DISHONEST_colluding_accept_validator_cannot_promote_garbage_alone_at_quorum_2,
]


def run_tests():
    print("=" * 60)
    print("LSDedup+ : ACE + deferred-deletion validation tests")
    print("=" * 60)
    lines, failed = [], 0
    for fn in TESTS:
        try:
            fn()
            msg = f"PASS  {fn.__name__}"
        except Exception:
            failed += 1
            msg = f"FAIL  {fn.__name__}\n{traceback.format_exc()}"
        print(msg)
        lines.append(msg)
    summary = f"\n{len(TESTS) - failed}/{len(TESTS)} passed"
    print(summary)
    os.makedirs("results", exist_ok=True)
    with open("results/lsdedup_plus_test_results.txt", "w") as f:
        f.write("\n".join(lines) + summary + "\n")
    return failed


if __name__ == "__main__":
    sys.exit(1 if run_tests() else 0)
