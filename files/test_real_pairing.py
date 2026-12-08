"""
Tests that the base LSDedup protocols (CLI tag, CLV, PoW) work with REAL bilinear pairings
(BN254 via mclbn256) and the paper's 256 KB blocks on multi-block files.

Run:  python test_real_pairing.py
"""
import os
import sys
import time

sys.path.append("server")
sys.path.append("client")

import lsdedup_crypto as lc
from lsdedup_crypto import key_manager, sys_params
from cli import compute_CC_blocks, serialize_CC, DEFAULT_BLOCK_SIZE
from client.pow import generate_pow_auxiliary_data, generate_ownership_proof
from server.pow import generate_pow_seed, verify_ownership_proof
from client.clv import (generate_threshold_signature, verify_threshold_signature,
                        generate_outsourcing_proof, aggregate_outsourcing_proofs,
                        verify_aggregated_proof)

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS  " if cond else "FAIL  ") + name)


def main():
    check("backend is REAL pairing (BN254)", lc.USING_REAL)
    check("block size is 256 KB as in the paper", DEFAULT_BLOCK_SIZE == 256 * 1024)

    for u in ("U1", "U2", "U3", "U4"):
        key_manager.register_user(u)

    # a 700 KB file -> 3 blocks of up to 256 KB
    data = os.urandom(700 * 1024)
    other = os.urandom(700 * 1024)
    blocks = compute_CC_blocks(data)
    cc = serialize_CC(blocks)
    check("file of 700 KB splits into 3 blocks", len(blocks) == 3)
    check("CC is a real ciphertext (same length as the file, not a digest)", len(cc) == len(data))
    check("CC is deterministic", serialize_CC(compute_CC_blocks(data)) == cc)
    check("different files give different CC", serialize_CC(compute_CC_blocks(other)) != cc)

    # --- bilinearity and the paper's key identity ---
    h = sys_params.H1(cc)
    g = sys_params.g
    x1, x2 = key_manager.secret_keys["U1"], key_manager.secret_keys["U2"]
    check("bilinearity: e(H^a, g^b) = e(H, g)^(ab)",
          sys_params.e(h ** x1, g ** x2) == sys_params.e(h, g) ** (x1 * x2 % sys_params.N))

    # --- CLI file tag: same file from two users matches, different file does not ---
    tag_r = key_manager.compute_initial_protected_tag("U1", cc)
    tag_i = key_manager.compute_candidate_protected_tag("U2", "U1", cc)
    check("CLI: duplicate file gives the same tag for another user", tag_r == tag_i)
    cc_other = serialize_CC(compute_CC_blocks(other))
    tag_o = key_manager.compute_candidate_protected_tag("U2", "U1", cc_other)
    check("CLI: different file gives a different tag", tag_r != tag_o)
    check("file tag does not reveal H1(CC): a user without the right key cannot match",
          key_manager.compute_candidate_protected_tag("U3", "U2", cc) != tag_r)

    # --- CLV: threshold signature and aggregated outsourcing proof ---
    t = 3
    sig = generate_threshold_signature(cc, t, "U1", key_manager)
    check("CLV Eq.1: threshold signature verifies", verify_threshold_signature(cc, t, sig, "U4", "U1", key_manager))
    check("CLV Eq.1: forged threshold (t=2) is rejected", not verify_threshold_signature(cc, 2, sig, "U4", "U1", key_manager))
    p1 = generate_outsourcing_proof(cc, "U1", key_manager)
    p2 = generate_outsourcing_proof(cc, "U2", key_manager)
    op = aggregate_outsourcing_proofs([p1, p2])
    check("CLV Eq.2: aggregated proof of t-1 owners verifies",
          verify_aggregated_proof(cc, op, ["U1", "U2"], "U4", key_manager))
    check("CLV Eq.2: wrong owner set is rejected",
          not verify_aggregated_proof(cc, op, ["U1", "U3"], "U4", key_manager))

    # --- PoW on a multi-block file ---
    theta = generate_pow_seed()
    theta_p = generate_pow_seed()
    sigma = generate_pow_auxiliary_data(blocks, theta, "U1", key_manager)
    sigma_ser = [(j, s.serialize()) for j, s in sigma]          # as stored in the CSP database
    proof = generate_ownership_proof(blocks, theta, theta_p, "U2", "U1", key_manager)
    check("PoW: honest owner (all 3 blocks) accepted", verify_ownership_proof(proof.serialize(), theta_p, sigma_ser)["valid"])
    wrong_blocks = compute_CC_blocks(other)
    bad = generate_ownership_proof(wrong_blocks, theta, theta_p, "U2", "U1", key_manager)
    check("PoW: user with a different file rejected", not verify_ownership_proof(bad.serialize(), theta_p, sigma_ser)["valid"])
    partial = [blocks[0], blocks[1], wrong_blocks[2]]
    part = generate_ownership_proof(partial, theta, theta_p, "U2", "U1", key_manager)
    check("PoW: user knowing only 2 of 3 blocks rejected", not verify_ownership_proof(part.serialize(), theta_p, sigma_ser)["valid"])
    check("PoW: stale proof under a fresh challenge rejected",
          not verify_ownership_proof(proof.serialize(), generate_pow_seed(), sigma_ser)["valid"])
    check("PoW: tampered proof rejected", not verify_ownership_proof((proof ** 2).serialize(), theta_p, sigma_ser)["valid"])

    # --- timing of the real operations on this 3-block file ---
    t0 = time.perf_counter(); generate_ownership_proof(blocks, theta, theta_p, "U2", "U1", key_manager); tp = time.perf_counter() - t0
    t0 = time.perf_counter(); verify_ownership_proof(proof.serialize(), theta_p, sigma_ser); tv = time.perf_counter() - t0
    print("PoW proof generation: %.1f ms, verification: %.1f ms (3 blocks)" % (tp * 1000, tv * 1000))

    failed = [n for n, ok in results if not ok]
    print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
    if failed:
        print("FAILED:", failed)
        sys.exit(1)


if __name__ == "__main__":
    main()
