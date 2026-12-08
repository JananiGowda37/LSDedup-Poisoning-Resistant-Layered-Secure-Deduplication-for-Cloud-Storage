import os
import sys
import hmac
import hashlib

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from lsdedup_crypto import sys_params, SymbolicElement, SymbolicProduct, gt_identity

def encode_pow_block_message(cc_j: bytes, pi_value: int) -> bytes:
    """Canonical encoding of cc_j || pi(j, theta)"""
    if not isinstance(cc_j, bytes):
        raise TypeError("cc_j must be bytes")
    if not isinstance(pi_value, int):
        raise TypeError("pi_value must be an integer")
    if pi_value <= 0:
        raise ValueError("pi_value must be positive")
    
    pi_bytes = pi_value.to_bytes(max(1, (pi_value.bit_length() + 7) // 8), byteorder="big", signed=False)
    domain = b"LSDedup:PoW:block:v1"
    
    return (
        domain
        + len(cc_j).to_bytes(8, "big")
        + cc_j
        + len(pi_bytes).to_bytes(4, "big")
        + pi_bytes
    )

def pi(j: int, seed: bytes) -> int:
    """Deterministic PRF mapping (block index j, seed) to a positive integer."""
    if j < 1:
        raise ValueError("Block index j must be >= 1")
    domain = b"LSDedup:PoW:pi:v1"
    msg = domain + j.to_bytes(8, "big")
    mac = hmac.new(seed, msg, hashlib.sha256).digest()
    return int.from_bytes(mac, "big") + 1

def generate_pow_auxiliary_data(cc_blocks, theta, initial_uploader_id, key_manager):
    """
    Generate sigma_j for each block.
    sigma_j = e(H1(cc_j || pi(j, theta))^x_r, g)
    """
    if not cc_blocks:
        raise ValueError("PoW requires at least one block")
        
    x_r = key_manager.secret_keys[initial_uploader_id]
    sigma_values = []
    
    for idx, cc_j in enumerate(cc_blocks):
        j = idx + 1 # 1-based indexing
        alpha_j = pi(j, theta)
        msg = encode_pow_block_message(cc_j, alpha_j)
        h1 = sys_params.H1(msg)
        h1_pow = h1 ** x_r
        sigma_j = sys_params.e(h1_pow, sys_params.g)
        sigma_values.append((j, sigma_j))
        
    return sigma_values

def generate_ownership_proof(cc_blocks, theta, theta_prime, querying_user_id, initial_uploader_id, key_manager):
    """
    Generate user proof (Eq. 3).
    proof = PRODUCT e(H1(cc_j || pi(j, theta))^(pi(j, theta') * x_i), uk_(i,r))
    """
    if not cc_blocks:
        raise ValueError("PoW requires at least one block")
        
    x_i = key_manager.secret_keys[querying_user_id]
    uk_ir = key_manager.get_joint_key(querying_user_id, initial_uploader_id)
    
    proof = gt_identity()
    
    for idx, cc_j in enumerate(cc_blocks):
        j = idx + 1
        alpha_j = pi(j, theta)
        beta_j = pi(j, theta_prime)
        
        msg = encode_pow_block_message(cc_j, alpha_j)
        h1 = sys_params.H1(msg)
        
        h1_pow = h1 ** (beta_j * x_i)
        term_j = sys_params.e(h1_pow, uk_ir)
        
        proof = proof * term_j
            
    return proof
