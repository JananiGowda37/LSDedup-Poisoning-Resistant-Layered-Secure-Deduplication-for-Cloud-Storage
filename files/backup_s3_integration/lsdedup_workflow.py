import os
import sys
import uuid
import hashlib

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)
sys.path.append(os.path.join(BASE_DIR, "client"))

sys.path.append(os.path.join(BASE_DIR, "server"))

from server.database import connect
from server.storage import store_file
from server.cli import compute_CC_blocks, serialize_CC, inquire_confidential_level
from lsdedup_crypto import sys_params, key_manager, SymbolicElement, deserialize_gt
from client.encryption import encrypt_scfile
from client.convergent_encryption import encrypt_lcfile, encrypt_lcfile_ace, derive_key, lc_object_id
from client.ce_keystore import put_key, put_sc_key
from client.pow import generate_pow_auxiliary_data, generate_ownership_proof
from client.clv import generate_threshold_signature, generate_outsourcing_proof, verify_confidential_level
from server.pow import generate_pow_seed, create_pow_challenge, verify_ownership_proof
from server.lifecycle import record_physical_object, mark_sc_cleanup_eligible, migrate_owners_to_lc, LifecycleState
from server.lc_validation import is_flagged, get_pending_lc, register_pending_lc


class LSDedupState:
    SCINI = "SCIni"
    SCSUB = "SCSub"
    LCINI = "LCIni"
    LCSUB = "LCSub"
    SC = "SC"
    LC = "LC"


def process_lsdedup_upload(file_path, user_id, manual_sc=False, threshold=None, key_manager_instance=None,
                           plus_mode=False, validation_quorum=1, lc_blob=None):
    """
    plus_mode        -- LSDedup+: use authenticated convergent encryption and keep the
                        LC ciphertext PENDING (SC copies retained) until an existing
                        owner validates it (see server/lc_validation.py).
                        Default False = original LSDedup behaviour.
    validation_quorum-- number of agreeing owner votes needed (plus_mode only).
    lc_blob          -- ciphertext supplied by the client for the LCIni upload. Normally
                        None (the honest client encrypts the file). Tests pass garbage here
                        to model a malicious LCIni-uploader.
    """
    if key_manager_instance is None:
        key_manager_instance = key_manager
        
    with open(file_path, "rb") as f:
        data = f.read()

    # CLIENT SIDE: remember this file's CE key before anything is sent. The key must
    # exist for every user type, because an SC owner needs it after SC->LC migration.
    # The server only ever learns lc_object_id (a one-way hash of the key).
    put_key(user_id, lc_object_id(data), derive_key(data))

    cc_blocks = compute_CC_blocks(data)
    cc_bytes = serialize_CC(cc_blocks)
    sh_bits = 16
    
    cli_result = inquire_confidential_level(file_path, user_id, short_hash_bits=sh_bits)
    
    prospective_on = 0
    t = 0
    initial_uploader = None
    
    if not cli_result["found"]:
        state = LSDedupState.SCINI
        classification = LSDedupState.SC
        if threshold is None or threshold < 1:
            raise ValueError("Threshold must be >= 1 for new files")
        t = threshold
    else:
        t = cli_result["security_threshold"]
        initial_uploader = cli_result["initial_uploader"]
        protected_tag_str = cli_result["matched_file_tag"]
        
        connection = connect()
        cursor = connection.cursor()
        # Count actual owners via lsdedup_index owner_count for canonical count
        cursor.execute("SELECT owner_count FROM lsdedup_index WHERE file_tag = ?", (protected_tag_str,))
        row = cursor.fetchone()
        persistent_on = row[0] if row else 0
        connection.close()
        
        prospective_on = persistent_on + 1
        
        if prospective_on < t:
            state = LSDedupState.SCSUB
            classification = LSDedupState.SC
        elif prospective_on == t:
            state = LSDedupState.LCINI
            classification = LSDedupState.LC
        else:
            state = LSDedupState.LCSUB
            classification = LSDedupState.LC
            
    if manual_sc:
        classification = LSDedupState.SC
        
    result = {
        "success": False,
        "state": state,
        "classification": classification,
        "prospective_on": prospective_on if cli_result["found"] else 1,
        "threshold": t,
        "pow_required": False,
        "pow_valid": None,
        "clv_required": False,
        "clv_valid": None,
        "storage_action": None,
        "owner_added": False,
        "persistent_owner_count": 0,
        "lc_duplicate_reused": False
    }

    connection = connect()
    cursor = connection.cursor()
    transaction_active = False
    
    try:
        if state == LSDedupState.SCINI:
            result["pow_required"] = False
            result["clv_required"] = False
            
            protected_tag = key_manager_instance.compute_initial_protected_tag(user_id, cc_bytes)
            protected_tag_str = protected_tag.serialize()
            sh = sys_params.SH(cc_bytes, bits=sh_bits)
            
            cursor.execute("BEGIN TRANSACTION")
            
            key, nonce, auth_tag, ciphertext = encrypt_scfile(data)
            sc_id = uuid.uuid4().hex
            
            store_success = store_file(sc_id, ciphertext)
            if not store_success:
                raise Exception("Storage collision for SCFile")
                
            storage_path = os.path.join("storage", sc_id + ".enc")
            
            cursor.execute("INSERT INTO files (file_tag, confidentiality_level, storage_path) VALUES (?, ?, ?)", 
                           (sc_id, LSDedupState.SC, storage_path))
            cursor.execute("INSERT INTO owners (file_tag, user_id) VALUES (?, ?)", (sc_id, user_id))
            put_sc_key(user_id, sc_id, key, nonce, auth_tag)   # CLIENT-side: the server never sees SC keys
            cursor.execute("INSERT INTO lsdedup_owner_storage_ref (logical_tag, user_id, active_physical_id, storage_type) VALUES (?, ?, ?, ?)",
                           (protected_tag_str, user_id, sc_id, "SC"))
                           
            cursor.execute("INSERT INTO lsdedup_index (short_hash, file_tag, initial_uploader, owner_count, security_threshold) VALUES (?, ?, ?, ?, ?)",
                           (sh, protected_tag_str, user_id, 1, t))
                           
            record_physical_object(sc_id, protected_tag_str, "SC", cursor)
                           
            sign_t = generate_threshold_signature(cc_bytes, t, user_id, key_manager_instance)
            p_1 = generate_outsourcing_proof(cc_bytes, user_id, key_manager_instance)
            cursor.execute("INSERT INTO lsdedup_clv_evidence (file_tag, threshold_signature, aggregated_proof) VALUES (?, ?, ?)",
                           (protected_tag_str, sign_t.serialize(), p_1.serialize()))
            cursor.execute("INSERT INTO lsdedup_clv_owners (file_tag, user_id) VALUES (?, ?)",
                           (protected_tag_str, user_id))
                           
            theta = generate_pow_seed()
            cursor.execute("INSERT INTO lsdedup_pow_state (file_tag, initial_uploader, theta) VALUES (?, ?, ?)",
                           (protected_tag_str, user_id, theta))
            sigma_vals = generate_pow_auxiliary_data(cc_blocks, theta, user_id, key_manager_instance)
            for j, sig in sigma_vals:
                cursor.execute("INSERT INTO lsdedup_pow_aux (file_tag, block_index, sigma) VALUES (?, ?, ?)",
                               (protected_tag_str, j, sig.serialize()))
                               
            cursor.execute("COMMIT")
            
            result["success"] = True
            result["storage_action"] = "NEW SCFile stored"
            result["owner_added"] = True
            result["persistent_owner_count"] = 1
            
        elif state == LSDedupState.SCSUB:
            result["pow_required"] = True
            protected_tag_str = cli_result["matched_file_tag"]
            
            # Check duplicate user
            cursor.execute("SELECT 1 FROM lsdedup_clv_owners WHERE file_tag = ? AND user_id = ?", (protected_tag_str, user_id))
            if cursor.fetchone():
                result["success"] = False
                result["storage_action"] = "Duplicate owner rejected"
                return result
            
            cursor.execute("SELECT theta FROM lsdedup_pow_state WHERE file_tag = ?", (protected_tag_str,))
            theta = cursor.fetchone()[0]
            
            cursor.execute("SELECT block_index, sigma FROM lsdedup_pow_aux WHERE file_tag = ?", (protected_tag_str,))
            sigma_vals = cursor.fetchall()
            
            challenge = create_pow_challenge(initial_uploader, theta)
            theta_prime = challenge["theta_prime"]
            
            proof = generate_ownership_proof(cc_blocks, theta, theta_prime, user_id, initial_uploader, key_manager_instance)
            pow_res = verify_ownership_proof(proof, theta_prime, sigma_vals)
            
            result["pow_valid"] = pow_res["valid"]
            if not pow_res["valid"]:
                return result
                
            cursor.execute("BEGIN TRANSACTION")
            
            key, nonce, auth_tag, ciphertext = encrypt_scfile(data)
            sc_id = uuid.uuid4().hex
            store_file(sc_id, ciphertext)
            storage_path = os.path.join("storage", sc_id + ".enc")
            
            cursor.execute("INSERT INTO files (file_tag, confidentiality_level, storage_path) VALUES (?, ?, ?)", 
                           (sc_id, LSDedupState.SC, storage_path))
            cursor.execute("INSERT INTO owners (file_tag, user_id) VALUES (?, ?)", (sc_id, user_id))
            put_sc_key(user_id, sc_id, key, nonce, auth_tag)   # CLIENT-side: the server never sees SC keys
            cursor.execute("INSERT INTO lsdedup_owner_storage_ref (logical_tag, user_id, active_physical_id, storage_type) VALUES (?, ?, ?, ?)",
                           (protected_tag_str, user_id, sc_id, "SC"))
                           
            record_physical_object(sc_id, protected_tag_str, "SC", cursor)
                           
            p_i = generate_outsourcing_proof(cc_bytes, user_id, key_manager_instance)
            cursor.execute("SELECT aggregated_proof FROM lsdedup_clv_evidence WHERE file_tag = ?", (protected_tag_str,))
            op_str = cursor.fetchone()[0]
            op = deserialize_gt(op_str)
            new_op = op * p_i
            cursor.execute("UPDATE lsdedup_clv_evidence SET aggregated_proof = ? WHERE file_tag = ?", (new_op.serialize(), protected_tag_str))
            cursor.execute("INSERT INTO lsdedup_clv_owners (file_tag, user_id) VALUES (?, ?)", (protected_tag_str, user_id))
            
            cursor.execute("UPDATE lsdedup_index SET owner_count = owner_count + 1 WHERE file_tag = ?", (protected_tag_str,))
            
            cursor.execute("COMMIT")
            
            result["success"] = True
            result["storage_action"] = "NEW SCFile stored"
            result["owner_added"] = True
            result["persistent_owner_count"] = prospective_on
            
        elif state == LSDedupState.LCINI or state == LSDedupState.LCSUB:
            result["pow_required"] = True
            protected_tag_str = cli_result["matched_file_tag"]
            
            # Check duplicate user
            cursor.execute("SELECT 1 FROM lsdedup_clv_owners WHERE file_tag = ? AND user_id = ?", (protected_tag_str, user_id))
            if cursor.fetchone():
                result["success"] = False
                result["storage_action"] = "Duplicate owner rejected"
                return result

            if plus_mode and is_flagged(user_id):
                result["storage_action"] = "Uploader flagged for an invalid LC ciphertext"
                return result

            if plus_mode and state == LSDedupState.LCSUB and get_pending_lc(protected_tag_str):
                result["storage_action"] = "LC validation pending, retry later"
                result["lc_pending"] = True
                return result

            cursor.execute("SELECT theta FROM lsdedup_pow_state WHERE file_tag = ?", (protected_tag_str,))
            theta = cursor.fetchone()[0]

            cursor.execute("SELECT block_index, sigma FROM lsdedup_pow_aux WHERE file_tag = ?", (protected_tag_str,))
            sigma_vals = cursor.fetchall()

            challenge = create_pow_challenge(initial_uploader, theta)
            theta_prime = challenge["theta_prime"]

            proof = generate_ownership_proof(cc_blocks, theta, theta_prime, user_id, initial_uploader, key_manager_instance)
            pow_res = verify_ownership_proof(proof, theta_prime, sigma_vals)

            result["pow_valid"] = pow_res["valid"]
            if not pow_res["valid"]:
                return result

            if state == LSDedupState.LCINI and not manual_sc:
                result["clv_required"] = True
                cursor.execute("SELECT threshold_signature, aggregated_proof FROM lsdedup_clv_evidence WHERE file_tag = ?", (protected_tag_str,))
                row = cursor.fetchone()
                sign_t_str, op_str = row
                
                cursor.execute("SELECT user_id FROM lsdedup_clv_owners WHERE file_tag = ?", (protected_tag_str,))
                clv_owners = [r[0] for r in cursor.fetchall()]
                
                result["pre_clv_o"] = clv_owners
                result["pre_clv_len"] = len(clv_owners)
                result["pre_clv_op"] = op_str
                
                clv_res = verify_confidential_level(
                    cc_bytes, user_id, initial_uploader, t, prospective_on,
                    clv_owners, sign_t_str, op_str, key_manager_instance
                )
                
                result["clv_valid"] = clv_res["valid"]
                if not clv_res["valid"]:
                    result["classification"] = LSDedupState.SC
                    result["storage_action"] = "CLV Failed, fallback to SC"
                    cursor.execute("BEGIN TRANSACTION")
                    transaction_active = True
                    key, nonce, auth_tag, ciphertext = encrypt_scfile(data)
                    sc_id = uuid.uuid4().hex
                    store_file(sc_id, ciphertext)
                    storage_path = os.path.join("storage", sc_id + ".enc")
                    
                    cursor.execute("INSERT INTO files (file_tag, confidentiality_level, storage_path) VALUES (?, ?, ?)", 
                                   (sc_id, LSDedupState.SC, storage_path))
                    cursor.execute("INSERT INTO owners (file_tag, user_id) VALUES (?, ?)", (sc_id, user_id))
                    put_sc_key(user_id, sc_id, key, nonce, auth_tag)   # CLIENT-side: the server never sees SC keys
                    cursor.execute("INSERT INTO lsdedup_owner_storage_ref (logical_tag, user_id, active_physical_id, storage_type) VALUES (?, ?, ?, ?)",
                                   (protected_tag_str, user_id, sc_id, "SC"))
                    record_physical_object(sc_id, protected_tag_str, "SC", cursor)
                    cursor.execute("COMMIT")
                    result["success"] = True
                    result["owner_added"] = True
                    # Do not increment CLV evidence or owner count logically for the protocol
                    # Because they didn't pass LC protocol. They are just a fallback isolated owner.
                    result["persistent_owner_count"] = prospective_on - 1
                    return result

            if state == LSDedupState.LCSUB and not manual_sc:
                result["clv_required"] = True
                result["clv_valid"] = True # CLV skipped if LCSub in our verification, but wait, LCSub does require CLV per instructions: "CLV REQUIRED according to established workflow".
                
                # Verify CLV for LCSub too
                cursor.execute("SELECT threshold_signature, aggregated_proof FROM lsdedup_clv_evidence WHERE file_tag = ?", (protected_tag_str,))
                row = cursor.fetchone()
                sign_t_str, op_str = row
                
                cursor.execute("SELECT user_id FROM lsdedup_clv_owners WHERE file_tag = ?", (protected_tag_str,))
                clv_owners = [r[0] for r in cursor.fetchall()]
                
                clv_res = verify_confidential_level(
                    cc_bytes, user_id, initial_uploader, t, prospective_on,
                    clv_owners, sign_t_str, op_str, key_manager_instance
                )
                result["clv_valid"] = clv_res["valid"]
                if not clv_res["valid"]:
                    result["classification"] = LSDedupState.SC
                    result["storage_action"] = "CLV Failed, fallback to SC"
                    return result


            if manual_sc:
                result["classification"] = LSDedupState.SC
                result["storage_action"] = "Manual SC override"
                cursor.execute("BEGIN TRANSACTION")
                key, nonce, auth_tag, ciphertext = encrypt_scfile(data)
                sc_id = uuid.uuid4().hex
                store_file(sc_id, ciphertext)
                storage_path = os.path.join("storage", sc_id + ".enc")
                cursor.execute("INSERT INTO files (file_tag, confidentiality_level, storage_path) VALUES (?, ?, ?)", 
                               (sc_id, LSDedupState.SC, storage_path))
                cursor.execute("INSERT INTO owners (file_tag, user_id) VALUES (?, ?)", (sc_id, user_id))
                put_sc_key(user_id, sc_id, key, nonce, auth_tag)   # CLIENT-side: the server never sees SC keys
                cursor.execute("INSERT INTO lsdedup_owner_storage_ref (logical_tag, user_id, active_physical_id, storage_type) VALUES (?, ?, ?, ?)",
                               (protected_tag_str, user_id, sc_id, "SC"))
                record_physical_object(sc_id, protected_tag_str, "SC", cursor)
                cursor.execute("COMMIT")
                result["success"] = True
                result["owner_added"] = True
                result["persistent_owner_count"] = prospective_on - 1
                return result

            cursor.execute("BEGIN TRANSACTION")
            tag = lc_object_id(data)    # one-way hash of the CE key (was SHA-256(data) == the key)

            cursor.execute("SELECT file_tag FROM files WHERE file_tag = ?", (tag,))
            lc_exists = cursor.fetchone() is not None
            
            if lc_exists:
                result["lc_duplicate_reused"] = True
                result["storage_action"] = "Existing ciphertext reused"
                cursor.execute("INSERT OR IGNORE INTO owners (file_tag, user_id) VALUES (?, ?)", (tag, user_id))
            else:
                defer_lc = plus_mode and state == LSDedupState.LCINI and not manual_sc
                if lc_blob is not None:
                    ciphertext = lc_blob            # client-supplied (models a malicious uploader)
                elif plus_mode:
                    ciphertext = encrypt_lcfile_ace(data)
                else:
                    ciphertext = encrypt_lcfile(data)
                store_file(tag, ciphertext)
                storage_path = os.path.join("storage", tag + ".enc")
                cursor.execute("INSERT INTO files (file_tag, confidentiality_level, storage_path) VALUES (?, ?, ?)",
                               (tag, LSDedupState.LC, storage_path))
                cursor.execute("INSERT INTO owners (file_tag, user_id) VALUES (?, ?)", (tag, user_id))
                cursor.execute("INSERT INTO lsdedup_owner_storage_ref (logical_tag, user_id, active_physical_id, storage_type) VALUES (?, ?, ?, ?)",
                               (protected_tag_str, user_id, tag, "LC"))
                if defer_lc:
                    record_physical_object(tag, protected_tag_str, "LC", cursor,
                                           state=LifecycleState.PENDING)
                    register_pending_lc(protected_tag_str, tag, user_id, validation_quorum, cursor)
                    result["lc_pending"] = True
                    result["storage_action"] = "NEW LCFile stored (PENDING validation, SC copies retained)"
                else:
                    record_physical_object(tag, protected_tag_str, "LC", cursor)
                    result["storage_action"] = "NEW LCFile stored"
                result["lc_duplicate_reused"] = False
                
            cursor.execute("UPDATE lsdedup_index SET owner_count = owner_count + 1 WHERE file_tag = ?", (protected_tag_str,))
                
            cursor.execute("COMMIT")
            
            if state == LSDedupState.LCINI and not manual_sc and not plus_mode:
                migration_res = migrate_owners_to_lc(protected_tag_str, tag)
                result["migration"] = migration_res
            
            result["success"] = True
            result["owner_added"] = True
            result["persistent_owner_count"] = prospective_on

    except Exception as e:
        try:
            cursor.execute("ROLLBACK")
        except:
            pass
        result["success"] = False
        result["storage_action"] = str(e)
    finally:
        connection.close()
        
    return result
