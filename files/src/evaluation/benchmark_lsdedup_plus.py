"""
LSDedup+ evaluation: cost and benefit of authenticated CE + deferred-deletion validation.

Produces (in results/evaluation/plus/):
  plus_crypto.csv    ACE vs legacy CBC: encrypt/decrypt time, throughput, ciphertext size
  plus_workflow.csv  LCIni upload time, validation time, extra storage while pending
  plus_attack.csv    poisoned-LCIni attack: fraction of honest owners who still recover the file

NOTE: this script resets the project database/test tables (like the project's tests do).
Run from anywhere:  python src/evaluation/benchmark_lsdedup_plus.py
"""
import os
import sys
import csv
import time
import statistics

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(BASE_DIR)
for p in (BASE_DIR, os.path.join(BASE_DIR, "client")):
    if p not in sys.path:
        sys.path.append(p)

from client.convergent_encryption import (
    encrypt_lcfile, decrypt_lcfile, encrypt_lcfile_ace, file_tag)
from server.lc_validation import validate_pending_lc
from server.lifecycle import prune_superseded_sc_objects
from test_lsdedup_plus import (            # reuse the test helpers
    reset, upload, logical_tag, sc_id_of, any_ref_id, recovers)

OUT_DIR = os.path.join(BASE_DIR, "results", "evaluation", "plus")
REPS = 5
WORKFLOW_REPS = 3


def make_file(size, name):
    data = os.urandom(size)
    path = os.path.join("test_files", f"bench_plus_{name}.bin")
    with open(path, "wb") as f:
        f.write(data)
    return path, data


def timed(fn):
    t0 = time.perf_counter()
    out = fn()
    return (time.perf_counter() - t0) * 1000.0, out


def stats(xs):
    return statistics.mean(xs), (statistics.stdev(xs) if len(xs) > 1 else 0.0)


# ---------------------------------------------------------------- 1. crypto
def bench_crypto():
    rows = []
    for size in (1024, 64 * 1024, 1024 * 1024, 10 * 1024 * 1024):
        data = os.urandom(size)
        tag = file_tag(data)
        schemes = {
            "AES-CBC (original)": (encrypt_lcfile, lambda c: decrypt_lcfile(tag, c)),
            "ACE (LSDedup+)": (encrypt_lcfile_ace, lambda c: decrypt_lcfile(tag, c)),
        }
        for name, (enc, dec) in schemes.items():
            c = enc(data); dec(c)                      # warm-up
            et, dt = [], []
            for _ in range(REPS):
                e, c = timed(lambda: enc(data)); et.append(e)
                d, _ = timed(lambda: dec(c)); dt.append(d)
            em, es = stats(et); dm, ds = stats(dt)
            mb = size / 1048576.0
            rows.append(dict(
                scheme=name, size_bytes=size, ct_bytes=len(c), overhead_bytes=len(c) - size,
                enc_ms_mean=round(em, 3), enc_ms_std=round(es, 3),
                dec_ms_mean=round(dm, 3), dec_ms_std=round(ds, 3),
                enc_MBps=round(mb / (em / 1000), 1), dec_MBps=round(mb / (dm / 1000), 1),
                integrity="yes" if "ACE" in name else "no"))
    return rows


# ---------------------------------------------------------------- 2. workflow
def disk_bytes_for(ids):
    return sum(os.path.getsize(os.path.join("storage", i + ".enc"))
               for i in ids if os.path.exists(os.path.join("storage", i + ".enc")))


def bench_workflow(t=3):
    rows = []
    # CLI/PoW use the paper's 256 KB blocks and real BN254 pairings (client/real_pairing.py);
    # cost grows with the number of blocks.
    for size in (64 * 1024, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024):
        res = {"baseline": dict(up=[], val=[], pend=[], after=[]),
               "plus": dict(up=[], val=[], pend=[], after=[])}
        for rep in range(WORKFLOW_REPS):
            for mode in ("baseline", "plus"):
                reset()
                path, data = make_file(size, f"{mode}_{size}_{rep}")
                plus = mode == "plus"
                for k in range(1, t):
                    upload(path, f"U{k}", threshold=t, plus_mode=plus)
                ms, r = timed(lambda: upload(path, f"U{t}", threshold=t, plus_mode=plus))
                assert r["success"]
                res[mode]["up"].append(ms)
                conn_ids = lambda: [row[0] for row in __import__("server.database", fromlist=["connect"]).connect().execute(
                    "SELECT physical_id FROM lsdedup_storage_lifecycle")]
                res[mode]["pend"].append(disk_bytes_for(conn_ids()))
                if plus:
                    vms, v = timed(lambda: validate_pending_lc(logical_tag(), "U1"))
                    assert v["status"] == "PROMOTED"
                    res[mode]["val"].append(vms)
                else:
                    prune_superseded_sc_objects(logical_tag())
                res[mode]["after"].append(disk_bytes_for(conn_ids()))
        for mode in ("baseline", "plus"):
            um, us = stats(res[mode]["up"])
            vm = stats(res[mode]["val"])[0] if res[mode]["val"] else 0.0
            rows.append(dict(
                mode=mode, threshold=t, file_bytes=size,
                lcini_upload_ms_mean=round(um, 2), lcini_upload_ms_std=round(us, 2),
                validation_ms_mean=round(vm, 2),
                bytes_on_disk_right_after_lcini=int(statistics.mean(res[mode]["pend"])),
                bytes_on_disk_after_prune=int(statistics.mean(res[mode]["after"]))))
    return rows



# ---------------------------------------------------------------- head-to-head per state
def bench_states(t=3, reps=7):
    """Base LSDedup vs LSDedup+ (median of 7 runs): wall-clock time of one upload in each of the four states, plus the
    time to reach the final shared state (LSDedup+ adds one owner validation) and the bytes on disk."""
    rows = []
    reset(); _w, _ = make_file(64 * 1024, "warm"); upload(_w, "W1", threshold=t, plus_mode=True)   # warm-up (imports, caches)
    for size in (256 * 1024, 1024 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024):
        acc = {m: {s: [] for s in ("SCIni", "SCSub", "LCIni", "LCSub", "validate", "peak", "final")}
               for m in ("baseline", "plus")}
        for rep in range(reps):
            for mode in ("baseline", "plus"):
                reset()
                plus = mode == "plus"
                path, data = make_file(size, f"st_{mode}_{size}_{rep}")
                ids = lambda: [r[0] for r in __import__("server.database", fromlist=["connect"]).connect().execute(
                    "SELECT physical_id FROM lsdedup_storage_lifecycle")]
                ms, r = timed(lambda: upload(path, "U1", threshold=t, plus_mode=plus)); acc[mode]["SCIni"].append(ms)
                for k in range(2, t):
                    ms, r = timed(lambda: upload(path, f"U{k}", threshold=t, plus_mode=plus))
                acc[mode]["SCSub"].append(ms)
                ms, r = timed(lambda: upload(path, f"U{t}", threshold=t, plus_mode=plus)); acc[mode]["LCIni"].append(ms)
                acc[mode]["peak"].append(disk_bytes_for(ids()))
                if plus:
                    vms, v = timed(lambda: validate_pending_lc(logical_tag(), "U1")); acc[mode]["validate"].append(vms)
                else:
                    prune_superseded_sc_objects(logical_tag()); acc[mode]["validate"].append(0.0)
                acc[mode]["final"].append(disk_bytes_for(ids()))
                ms, r = timed(lambda: upload(path, f"U{t+1}", threshold=t, plus_mode=plus)); acc[mode]["LCSub"].append(ms)
        for mode in ("baseline", "plus"):
            a = acc[mode]; m = lambda k: round(statistics.median(a[k]), 2)
            rows.append(dict(mode=mode, threshold=t, file_bytes=size,
                             sc_ini_ms=m("SCIni"), sc_sub_ms=m("SCSub"), lc_ini_ms=m("LCIni"), lc_sub_ms=m("LCSub"),
                             validation_ms=m("validate"),
                             total_to_shared_ms=round(statistics.median(a["SCIni"]) + statistics.median(a["SCSub"]) * (t - 2)
                                                       + statistics.median(a["LCIni"]) + statistics.median(a["validate"]), 2),
                             peak_disk_bytes=int(statistics.median(a["peak"])), final_disk_bytes=int(statistics.median(a["final"]))))
    return rows

# ---------------------------------------------------------------- 3. attack
def bench_attack():
    rows = []
    for t in (2, 3, 4, 5, 6):
        for mode in ("baseline", "plus"):
            reset()
            path, data = make_file(2048, f"attack_{mode}_{t}")
            plus = mode == "plus"
            for k in range(1, t):
                upload(path, f"U{k}", threshold=t, plus_mode=plus)
            sc_ids = {f"U{k}": sc_id_of(f"U{k}") for k in range(1, t)}
            r = upload(path, f"U{t}", threshold=t, plus_mode=plus, lc_blob=os.urandom(2100))
            if plus:
                validate_pending_lc(logical_tag(), "U1")
            else:
                prune_superseded_sc_objects(logical_tag())
            ok = sum(recovers(sc_ids[u], u, data) for u in sc_ids)
            rows.append(dict(
                mode=mode, threshold=t, honest_owners=t - 1,
                poisoned_upload_accepted=r["success"],
                honest_owners_recovering=ok,
                recovery_rate=round(ok / (t - 1), 2)))
    return rows


def write_csv(name, rows):
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, name)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("wrote", os.path.relpath(path, BASE_DIR))


# ---------------------------------------------------------------- 4. base protocol, real pairings
def bench_protocol():
    """Cost of the BASE LSDedup protocols with real pairings, by number of 256 KB blocks."""
    import lsdedup_crypto as lc
    from cli import compute_CC_blocks, serialize_CC
    from lsdedup_crypto import key_manager
    from client.pow import generate_pow_auxiliary_data, generate_ownership_proof
    from server.pow import generate_pow_seed, verify_ownership_proof
    from client.clv import (generate_threshold_signature, verify_threshold_signature,
                            generate_outsourcing_proof, aggregate_outsourcing_proofs,
                            verify_aggregated_proof)
    for u in ("P1", "P2", "P3", "P4"):
        key_manager.register_user(u)
    rows = []
    for size in (256 * 1024, 1024 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024):
        data = os.urandom(size)
        acc = {k: [] for k in ("cc_ms", "tag_ms", "sigma_ms", "pow_gen_ms", "pow_ver_ms", "clv_ms")}
        for _ in range(WORKFLOW_REPS):
            ms, blocks = timed(lambda: compute_CC_blocks(data)); acc["cc_ms"].append(ms)
            cc = serialize_CC(blocks)
            ms, _ = timed(lambda: key_manager.compute_initial_protected_tag("P1", cc)); acc["tag_ms"].append(ms)
            theta, theta_p = generate_pow_seed(), generate_pow_seed()
            ms, sig = timed(lambda: generate_pow_auxiliary_data(blocks, theta, "P1", key_manager)); acc["sigma_ms"].append(ms)
            ser = [(j, s.serialize()) for j, s in sig]
            ms, pr = timed(lambda: generate_ownership_proof(blocks, theta, theta_p, "P2", "P1", key_manager)); acc["pow_gen_ms"].append(ms)
            ps = pr.serialize()
            ms, ok = timed(lambda: verify_ownership_proof(ps, theta_p, ser)); acc["pow_ver_ms"].append(ms)
            assert ok["valid"]
            def clv():
                s = generate_threshold_signature(cc, 3, "P1", key_manager)
                a = aggregate_outsourcing_proofs([generate_outsourcing_proof(cc, "P1", key_manager),
                                                  generate_outsourcing_proof(cc, "P2", key_manager)])
                assert verify_threshold_signature(cc, 3, s, "P4", "P1", key_manager)
                assert verify_aggregated_proof(cc, a, ["P1", "P2"], "P4", key_manager)
            ms, _ = timed(clv); acc["clv_ms"].append(ms)
        row = {"backend": "real BN254" if lc.USING_REAL else "symbolic", "size_bytes": size,
               "blocks": len(blocks)}
        for k, v in acc.items():
            row[k] = round(statistics.mean(v), 2)
        rows.append(row)
        print("protocol", row)
    write_csv("plus_protocol_real.csv", rows)


def main():
    stages = sys.argv[1:] or ["crypto", "workflow", "attack", "protocol", "states"]
    if "crypto" in stages:
        print("crypto ..."); write_csv("plus_crypto.csv", bench_crypto())
    if "workflow" in stages:
        print("workflow ..."); write_csv("plus_workflow.csv", bench_workflow())
    if "states" in stages:
        print("states ..."); write_csv("plus_states.csv", bench_states())
    if "protocol" in stages:
        bench_protocol()
    if "attack" in stages:
        print("attack ..."); write_csv("plus_attack.csv", bench_attack())


if __name__ == "__main__":
    main()
