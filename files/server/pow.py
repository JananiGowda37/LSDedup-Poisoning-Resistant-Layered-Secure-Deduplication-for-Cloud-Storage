import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from client.lsdedup_crypto import SymbolicElement, SymbolicProduct, deserialize_gt, gt_identity, gt_is_empty
from client.pow import pi

def generate_pow_seed() -> bytes:
    """Generate a secure 256-bit random seed."""
    return os.urandom(32)

def create_pow_challenge(initial_uploader_id, theta, theta_prime_override=None):
    """CSP-side challenge generation."""
    theta_prime = theta_prime_override if theta_prime_override else generate_pow_seed()
    return {
        "theta_prime": theta_prime,
        "initial_uploader": initial_uploader_id,
        "theta": theta
    }

def verify_ownership_proof(proof, theta_prime, sigma_values):
    """
    Verify the proof against stored sigma values.
    Eq. (4): proof ?= PRODUCT sigma_j ^ pi(j, theta_prime)
    """
    if not proof:
        return {"valid": False, "result": "Reject", "reason": "No proof provided"}
        
    if not sigma_values:
        return {"valid": False, "result": "Reject", "reason": "No auxiliary data found"}

    # Ensure uniqueness of block indices
    indices = [j for j, _ in sigma_values]
    if len(indices) != len(set(indices)):
        return {"valid": False, "result": "Reject", "reason": "Duplicate block index in evidence"}

    expected = gt_identity()
    
    for j, sigma_j in sigma_values:
        beta_j = pi(j, theta_prime)
        
        if isinstance(sigma_j, str):
            sigma_j = deserialize_gt(sigma_j)
            
        term_j = sigma_j ** beta_j
        expected = expected * term_j
            
    if gt_is_empty(expected):
        return {"valid": False, "result": "Reject", "reason": "Expected product is empty"}
        
    if isinstance(proof, str):
        try:
            proof = deserialize_gt(proof)
        except Exception:
            return {"valid": False, "result": "Reject", "reason": "Malformed proof format"}

    if proof == expected:
        return {"valid": True, "result": "Accept", "block_count": len(sigma_values)}
    else:
        return {"valid": False, "result": "Reject", "reason": "Proof mismatch"}
