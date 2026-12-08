import os
import sys
import hashlib

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(BASE_DIR, "client"))

from lsdedup_crypto import sys_params, key_manager, SymbolicElement, deserialize_gt
from database import add_cli_index, get_cli_candidates

# Block size for CLI/PoW.  The paper uses 256 KB; override with LSDEDUP_BLOCK_SIZE (bytes).
DEFAULT_BLOCK_SIZE = int(os.environ.get("LSDEDUP_BLOCK_SIZE", 256 * 1024))

def split_blocks(data: bytes, block_size=None):
    """Deterministic block splitting for CLI."""
    block_size = block_size or DEFAULT_BLOCK_SIZE
    if not data:
        return [b""]
    blocks = []
    for i in range(0, len(data), block_size):
        blocks.append(data[i:i+block_size])
    return blocks

def _ce_encrypt_block(ck: bytes, m: bytes) -> bytes:
    """
    Real deterministic convergent encryption of one block: AES-256-CTR under the block's own
    key ck_j = H2(m_j) with an IV derived from ck_j (same block -> same ciphertext).
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    iv = hashlib.sha256(b"LSDedup:CE:iv:" + ck).digest()[:16]
    enc = Cipher(algorithms.AES(ck), modes.CTR(iv)).encryptor()
    return enc.update(m) + enc.finalize()

def compute_CC_blocks(data: bytes):
    """
    CC = {cc_j} where ck_j = H2(m_j) and cc_j = Enc(ck_j, m_j) (real AES-256 convergent
    encryption of each block, as in the paper).
    """
    cc_list = []
    for m in split_blocks(data):
        ck = sys_params.H2(m)
        cc_list.append(_ce_encrypt_block(ck, m))
    return cc_list

def serialize_CC(blocks: list) -> bytes:
    """Canonical concatenation of CC blocks."""
    return b"".join(blocks)

def compute_CC(data: bytes):
    """
    Backwards-compatible complete serialized CC.
    """
    return serialize_CC(compute_CC_blocks(data))

def register_initial_file_for_cli(file_path, user_id, security_threshold, short_hash_bits=16):
    """
    Registers the initial file as an SCIni-uploader.
    """
    if security_threshold <= 0:
        raise ValueError("Security threshold must be > 0")

    with open(file_path, "rb") as f:
        data = f.read()
        
    # 1. Compute deterministic CE representation CC
    CC_bytes = compute_CC(data)
    
    # 2. Compute sh = SH(CC)
    sh = sys_params.SH(CC_bytes, bits=short_hash_bits)
    
    # 3 & 4. Compute protected file tag ID
    protected_tag = key_manager.compute_initial_protected_tag(user_id, CC_bytes)
    
    # 5. Store in CLI index
    # Note: owner_count is initially 1 for the SCIni-uploader
    add_cli_index(
        short_hash=sh, 
        file_tag=protected_tag.serialize(),
        initial_uploader=user_id,
        owner_count=1,
        security_threshold=security_threshold
    )
    
    return protected_tag

def inquire_confidential_level(file_path, user_id, short_hash_bits=16):
    """
    Implementation of Algorithm 1: Confidential-Level Inquiry
    """
    # ==========================================
    # USER (CLIENT-SIDE PROTOCOL OPERATION)
    # ==========================================
    with open(file_path, "rb") as f:
        data = f.read()
        
    CC_bytes = compute_CC(data)
    sh = sys_params.SH(CC_bytes, bits=short_hash_bits)
    
    # ==========================================
    # CSP (CSP-SIDE PROTOCOL OPERATION)
    # ==========================================
    candidates = get_cli_candidates(sh)
    candidate_count = len(candidates)
    
    found = False
    matched_file_tag = None
    initial_uploader = None
    security_threshold = 0
    reported_owner_number = 0
    
    for candidate in candidates:
        db_file_tag_str = candidate[0]
        db_initial_uploader = candidate[1]
        db_owner_count = candidate[2]
        db_security_threshold = candidate[3]
        
        # ==========================================
        # USER (CLIENT-SIDE PROTOCOL OPERATION)
        # ==========================================
        # User computes candidate protected file tag ID'
        candidate_tag = key_manager.compute_candidate_protected_tag(
            user_i=user_id, 
            candidate_user_r=db_initial_uploader, 
            CC_bytes=CC_bytes
        )
        
        # ==========================================
        # CSP (CSP-SIDE PROTOCOL OPERATION)
        # ==========================================
        db_file_tag = deserialize_gt(db_file_tag_str)
        if candidate_tag == db_file_tag:
            found = True
            matched_file_tag = db_file_tag_str
            initial_uploader = db_initial_uploader
            security_threshold = db_security_threshold
            # The paper reports current owners + 1 for the inquiring user
            reported_owner_number = db_owner_count + 1
            break
            
    if not found:
        return {
            "found": False,
            "short_hash": sh,
            "candidate_count": candidate_count,
            "matched_file_tag": None,
            "initial_uploader": None,
            "security_threshold": 0,
            "reported_owner_number": 0,
            "classification": "SC"
        }
        
    # Determine classification
    if reported_owner_number < security_threshold:
        classification = "SC"
    else:
        classification = "LC"
        
    return {
        "found": True,
        "short_hash": sh,
        "candidate_count": candidate_count,
        "matched_file_tag": matched_file_tag,
        "initial_uploader": initial_uploader,
        "security_threshold": security_threshold,
        "reported_owner_number": reported_owner_number,
        "classification": classification
    }
