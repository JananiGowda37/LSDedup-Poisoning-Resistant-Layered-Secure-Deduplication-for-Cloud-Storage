import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from lsdedup_crypto import sys_params, SymbolicElement, deserialize_gt

def encode_threshold_message(cc_bytes: bytes, threshold: int) -> bytes:
    """
    Canonical encoding of CC || t to prevent ambiguous byte parsing.
    """
    if not isinstance(cc_bytes, bytes):
        raise TypeError("cc_bytes must be bytes")

    if not isinstance(threshold, int):
        raise TypeError("threshold must be an integer")

    if threshold <= 0:
        raise ValueError("threshold must be positive")

    t_bytes = threshold.to_bytes(
        max(1, (threshold.bit_length() + 7) // 8),
        byteorder="big",
        signed=False
    )

    domain = b"LSDedup:CLV:threshold:v1"

    return (
        domain
        + len(cc_bytes).to_bytes(8, "big")
        + cc_bytes
        + len(t_bytes).to_bytes(4, "big")
        + t_bytes
    )

def generate_threshold_signature(cc_bytes, threshold, initial_uploader_id, key_manager):
    """
    Sign_t = e(H1(CC || t)^x_r, g)
    """
    x_r = key_manager.secret_keys[initial_uploader_id]
    msg = encode_threshold_message(cc_bytes, threshold)
    h1_msg = sys_params.H1(msg)
    h1_msg_pow = h1_msg ** x_r
    return sys_params.e(h1_msg_pow, sys_params.g)

def generate_outsourcing_proof(cc_bytes, uploader_id, key_manager):
    """
    p_j = e(H1(CC)^x_j, g)
    """
    x_j = key_manager.secret_keys[uploader_id]
    h1 = sys_params.H1(cc_bytes)
    h1_pow = h1 ** x_j
    return sys_params.e(h1_pow, sys_params.g)

def aggregate_outsourcing_proofs(proofs):
    """
    op = PRODUCT p_j
    """
    if not proofs:
        return None
    result = proofs[0]
    for p in proofs[1:]:
        result = result * p
    return result

def verify_threshold_signature(cc_bytes, threshold, signature, querying_user, initial_uploader, key_manager):
    """
    Eq. (1): Sign_t ?= e(H1(CC || t)^x_i, uk_(i,r))
    where uk_(i,r) = pk_i^x_r = g^(x_r / x_i)
    """
    if not signature:
        return False
    msg = encode_threshold_message(cc_bytes, threshold)
    x_i = key_manager.secret_keys[querying_user]
    h1_msg = sys_params.H1(msg)
    h1_msg_pow = h1_msg ** x_i
    
    # uk_(i,r) is computed via get_joint_key(user_i, initial_uploader) which returns pk_i^x_r
    uk_ir = key_manager.get_joint_key(querying_user, initial_uploader)
    expected_sig = sys_params.e(h1_msg_pow, uk_ir)
    
    # We allow signature to be either string or SymbolicElement for robustness
    if isinstance(signature, str):
        signature = deserialize_gt(signature)
        
    return signature == expected_sig

def verify_aggregated_proof(cc_bytes, aggregated_proof, owner_set, querying_user, key_manager):
    """
    Eq. (2): op ?= PRODUCT e(H1(CC)^x_i, uk_(i,j)) for j in O
    where uk_(i,j) = pk_i^x_j = g^(x_j / x_i)
    """
    x_i = key_manager.secret_keys[querying_user]
    h1 = sys_params.H1(cc_bytes)
    h1_pow = h1 ** x_i
    
    terms = []
    # If owner_set is empty, then PRODUCT is empty, handled below
    for j in owner_set:
        uk_ij = key_manager.get_joint_key(querying_user, j)
        term = sys_params.e(h1_pow, uk_ij)
        terms.append(term)
        
    if not terms:
        return aggregated_proof is None
        
    expected_op = aggregate_outsourcing_proofs(terms)
    
    if isinstance(aggregated_proof, str):
        aggregated_proof = deserialize_gt(aggregated_proof)
        
    return aggregated_proof == expected_op

def verify_confidential_level(
    cc,
    querying_user,
    initial_uploader,
    threshold,
    reported_owner_number,
    owner_set,
    threshold_signature,
    aggregated_proof,
    key_manager
):
    """
    Structured verifier for CLV according to LSDedup paper.
    """
    # If on < t, CLV is not required.
    if reported_owner_number < threshold:
        return {
            "required": False,
            "reason": "reported owner number is below threshold",
            "threshold_signature_valid": None,
            "owner_cardinality_valid": None,
            "aggregated_proof_valid": None,
            "valid": True,
            "classification": "SC"
        }
        
    # 1. Check |O| == t - 1
    # Check for uniqueness to prevent fake cardinality via duplicates
    unique_owners = set(owner_set)
    owner_cardinality_valid = (len(owner_set) == (threshold - 1)) and (len(unique_owners) == len(owner_set))
    
    # 2. Check Eq 1 (Threshold signature)
    try:
        threshold_signature_valid = verify_threshold_signature(
            cc, threshold, threshold_signature, querying_user, initial_uploader, key_manager
        )
    except Exception:
        threshold_signature_valid = False
        
    # 3. Check Eq 2 (Aggregated Proof)
    try:
        aggregated_proof_valid = verify_aggregated_proof(
            cc, aggregated_proof, unique_owners, querying_user, key_manager
        )
    except Exception:
        aggregated_proof_valid = False
        
    valid = owner_cardinality_valid and threshold_signature_valid and aggregated_proof_valid
    
    return {
        "required": True,
        "reason": "CLV performed",
        "threshold_signature_valid": threshold_signature_valid,
        "owner_cardinality_valid": owner_cardinality_valid,
        "aggregated_proof_valid": aggregated_proof_valid,
        "valid": valid,
        "classification": "LC" if valid else "REJECT"
    }
