"""
LSDedup+ experiments (all use the project's real upload / validation code; only
time and validator availability are simulated, with a logical clock).

  python src/evaluation/experiments_plus.py [quorum] [storage] [workload]

  quorum    dishonest-validator Monte Carlo: outcome vs quorum q and liar fraction f
  storage   bytes held by the CSP during the pending window vs threshold t
  workload  Zipf-popularity workload with malicious LCIni uploaders: original LSDedup
            vs LSDedup+ (identical event sequences, same seeds)

Output: results/evaluation/plus/plus_quorum.csv, plus_storage_window.csv,
        plus_workload.csv   (+ plus_workload_seeds.csv with per-seed rows)

NOTE: resets the project database/test tables, like the project's own tests.
"""
import os
import sys
import csv
import math
import random
import statistics

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(BASE_DIR)
for p in (BASE_DIR, os.path.join(BASE_DIR, "client"), os.path.join(BASE_DIR, "server")):
    if p not in sys.path:
        sys.path.append(p)

import server.lc_validation as lcv
from server.lc_validation import validate_pending_lc, expire_stale_pending, is_flagged, get_pending_lc
from server.lifecycle import prune_superseded_sc_objects
from server.database import connect
from server.download import download_scfile
from lsdedup_crypto import key_manager
from client.convergent_encryption import lc_object_id
from test_lsdedup_plus import reset, upload, logical_tag

OUT_DIR = os.path.join(BASE_DIR, "results", "evaluation", "plus")


# ------------------------------------------------------------------ helpers
def write_csv(name, rows):
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, name)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("wrote", os.path.relpath(path, BASE_DIR), flush=True)


def make_file(size, name, rng=None):
    data = (rng.randbytes(size) if rng else os.urandom(size))
    path = os.path.join("test_files", f"exp_{name}.bin")
    os.makedirs("test_files", exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return path, data


def physical_bytes():
    """Bytes the CSP actually holds: every object that is not PRUNED and exists on disk."""
    conn = connect()
    ids = [r[0] for r in conn.execute(
        "SELECT physical_id FROM lsdedup_storage_lifecycle WHERE lifecycle_state != 'PRUNED'")]
    conn.close()
    total = 0
    for i in ids:
        p = os.path.join("storage", i + ".enc")
        if os.path.exists(p):
            total += os.path.getsize(p)
    return total


def ensure_users(n):
    for i in range(1, n + 1):
        key_manager.register_user(f"U{i}")


# ================================================================== A. quorum
def trial(t, q, f, poisoned, rng):
    reset()
    ensure_users(t)
    path, data = make_file(256, f"q_{rng.random()}", rng)
    for k in range(1, t):
        upload(path, f"U{k}", threshold=t, plus_mode=True)
    upload(path, f"U{t}", threshold=t, plus_mode=True, validation_quorum=q,
           lc_blob=(os.urandom(320) if poisoned else None))
    ltag = logical_tag()
    status = "PENDING"
    for k in rng.sample(range(1, t), t - 1):
        forced = None
        if rng.random() < f:                      # worst-case liar for this scenario
            forced = "ACCEPT" if poisoned else "REJECT"
        r = validate_pending_lc(ltag, f"U{k}", forced_verdict=forced)
        if r["status"] in ("PROMOTED", "REJECTED"):
            status = r["status"]
            break
    flagged = is_flagged(f"U{t}")
    if poisoned:
        return {"PROMOTED": "poison_promoted (SECURITY FAILURE)",
                "REJECTED": "caught" if flagged else "caught_unflagged",
                "PENDING": "stuck"}[status]
    return {"PROMOTED": "ok",
            "REJECTED": "honest_uploader_FLAGGED" if flagged else "honest_discarded_unflagged",
            "PENDING": "stuck"}[status]


def run_quorum(t=5, trials=50):
    rng = random.Random(2024)
    rows = []
    for poisoned in (False, True):
        for q in (1, 2, 3, 4):
            for f in (0.0, 0.1, 0.25, 0.4):
                counts = {}
                for _ in range(trials):
                    o = trial(t, q, f, poisoned, rng)
                    counts[o] = counts.get(o, 0) + 1
                row = dict(threshold=t, eligible_validators=t - 1, quorum=q,
                           liar_fraction=f, scenario="poisoned_LCIni" if poisoned else "honest_LCIni",
                           trials=trials)
                for k in ("ok", "honest_uploader_FLAGGED", "honest_discarded_unflagged",
                          "caught", "caught_unflagged", "poison_promoted (SECURITY FAILURE)", "stuck"):
                    row[k] = counts.get(k, 0)
                rows.append(row)
                print(f"q={q} f={f} {row['scenario']}: {counts}", flush=True)
    write_csv("plus_quorum.csv", rows)


# ================================================================== B. storage window
def run_storage(size=16 * 1024):
    rows = []
    ensure_users(8)
    for t in range(2, 8):
        for mode in ("original", "plus"):
            plus = mode == "plus"
            reset()
            ensure_users(8)
            path, data = make_file(size, f"s_{mode}_{t}")
            for k in range(1, t):
                upload(path, f"U{k}", threshold=t, plus_mode=plus)
            sc_phase = physical_bytes()
            upload(path, f"U{t}", threshold=t, plus_mode=plus)
            ltag = logical_tag()
            if not plus:
                prune_superseded_sc_objects(ltag)          # original: CSP deletes SC copies at once
            window = physical_bytes()                       # what the CSP holds right after LCIni
            if plus:
                assert validate_pending_lc(ltag, "U1")["status"] == "PROMOTED"
            final = physical_bytes()
            rows.append(dict(
                mode=mode, threshold=t, file_bytes=size,
                bytes_before_LCIni=sc_phase,
                bytes_right_after_LCIni=window,
                bytes_after_validation=final,
                window_overhead_vs_final=round(window / final, 2)))
            print(rows[-1], flush=True)
    write_csv("plus_storage_window.csv", rows)


# ================================================================== C. workload
def zipf_weights(n, s):
    w = [1.0 / (k ** s) for k in range(1, n + 1)]
    z = sum(w)
    return [x / z for x in w]


def simulate(scheme, seed, malicious_frac, p_online, ttl, t=3, files=25, users=20,
             uploads=220, zipf_s=1.1, size_range=(512, 2048)):
    """One run. `scheme` is 'original' or 'plus'. Same seed => same event sequence."""
    rng = random.Random(seed)
    reset()
    ensure_users(users)
    plus = scheme == "plus"
    uid = [f"U{i}" for i in range(1, users + 1)]
    bad = set(rng.sample(uid, int(round(malicious_frac * users))))
    blobs = [make_file(rng.randint(*size_range), f"w{seed}_{i}", rng) for i in range(files)]
    weights = zipf_weights(files, zipf_s)
    # reset() wipes the DB but not storage/. A leftover ciphertext of the same content from an
    # earlier run (e.g. legacy CBC from the 'original' scheme) would otherwise be reused.
    for _, d in blobs:
        leftover = os.path.join("storage", lc_object_id(d) + ".enc")
        if os.path.exists(leftover):
            os.remove(leftover)

    clock = {"t": 0.0}
    lcv.CLOCK = lambda: clock["t"]

    ltag_of, owners, deferred_q, due = {}, {}, [], []   # due: (due_tick, ltag, uploader)
    m = dict(attempts=0, ok=0, deferred=0, flagged_blocked=0, poison_attempts=0,
             poison_caught=0, expired=0, validations=0, pending_ticks=[])
    pend_start, pend_uploader, fi_of = {}, {}, {}
    phys_series = []

    def step_validations():
        now = clock["t"]
        for item in sorted([d for d in due if d[0] <= now]):
            due.remove(item)
            _, lt, up = item
            if get_pending_lc(lt) is None:
                continue
            conn = connect()
            cands = [r[0] for r in conn.execute(
                "SELECT user_id FROM lsdedup_owner_storage_ref WHERE logical_tag=? "
                "AND storage_type='SC' AND user_id != ?", (lt, up))]
            conn.close()
            if not cands:
                continue
            v = rng_val.choice(cands)
            r = validate_pending_lc(lt, v)
            m["validations"] += 1
            if r["status"] in ("PROMOTED", "REJECTED"):
                m["pending_ticks"].append(now - pend_start.pop(lt, now))
                pend_uploader.pop(lt, None)
                if r["status"] == "REJECTED":
                    m["poison_caught"] += 1
                    owners[fi_of[lt]].discard(up)       # rejected uploader is not an owner
        gone = expire_stale_pending(ttl_seconds=ttl)
        for lt in gone:
            m["expired"] += 1
            m["pending_ticks"].append(now - pend_start.pop(lt, now))
            up = pend_uploader.pop(lt, None)
            if up is not None:                          # upload was undone: honest user retries
                owners[fi_of[lt]].discard(up)
                deferred_q.append((up, fi_of[lt]))

    rng_val = random.Random(seed + 1)        # validator availability stream, independent of uploads
    queue = []
    for _ in range(uploads):
        fi = rng.choices(range(files), weights)[0]
        queue.append((rng.choice(uid), fi))

    tick = 0
    while queue or deferred_q or (plus and (due or any(get_pending_lc(l) for l in ltag_of.values()))):
        tick += 1
        clock["t"] = float(tick)
        if tick > uploads + 400:
            break
        if plus:
            step_validations()

        work = deferred_q
        deferred_q = []
        if queue:
            work = work + [queue.pop(0)]
        for (u, fi) in work:
            path, data = blobs[fi]
            if u in owners.get(fi, set()):
                continue
            is_bad = u in bad
            m["attempts"] += 1
            r = upload(path, u, threshold=t, plus_mode=plus,
                       lc_blob=(os.urandom(len(data) + 48) if is_bad else None))
            if r.get("lc_pending") and r.get("success") is False:
                m["deferred"] += 1
                deferred_q.append((u, fi))
                continue
            if not r.get("success"):
                if "flagged" in str(r.get("storage_action", "")).lower():
                    m["flagged_blocked"] += 1
                continue
            m["ok"] += 1
            owners.setdefault(fi, set()).add(u)
            if fi not in ltag_of:
                conn = connect()
                row = conn.execute(
                    "SELECT logical_tag FROM lsdedup_owner_storage_ref WHERE user_id=? "
                    "ORDER BY rowid DESC LIMIT 1", (u,)).fetchone()
                conn.close()
                ltag_of[fi] = row[0]
                fi_of[row[0]] = fi
            if r.get("state") == "LCIni":
                if is_bad:
                    m["poison_attempts"] += 1
                if plus:
                    pend_start[ltag_of[fi]] = float(tick)
                    pend_uploader[ltag_of[fi]] = u
                    delay = 1
                    while rng_val.random() > p_online:
                        delay += 1
                    due.append((tick + delay, ltag_of[fi], u))
                elif r.get("migration", {}).get("success"):
                    prune_superseded_sc_objects(ltag_of[fi])    # original: SC copies deleted at once
        phys_series.append(physical_bytes())

    # ---- final accounting
    logical = sum(len(blobs[fi][1]) for fi, us in owners.items() for u in us if u not in bad)
    ok_pairs = tot_pairs = destroyed_files = 0
    for fi, us in owners.items():
        path, data = blobs[fi]
        lost = False
        for u in us:
            if u in bad:
                continue                                  # an attacker's own copy is irrelevant
            conn = connect()
            ref = conn.execute(
                "SELECT active_physical_id FROM lsdedup_owner_storage_ref "
                "WHERE logical_tag=? AND user_id=?", (ltag_of[fi], u)).fetchone()
            conn.close()
            oid = ref[0] if ref else lc_object_id(data)
            out = os.path.join("downloads", f"exp_{u}.out")
            if os.path.exists(out):
                os.remove(out)
            good = download_scfile(oid, u, out) and open(out, "rb").read() == data
            tot_pairs += 1
            ok_pairs += bool(good)
            lost |= not good
        destroyed_files += lost
    lcv.CLOCK = __import__("time").time

    phys_final = physical_bytes()
    conn = connect()
    leftovers = [r[0] for r in conn.execute("SELECT physical_id FROM lsdedup_storage_lifecycle")]
    conn.close()
    for i in leftovers:
        pth = os.path.join("storage", i + ".enc")
        if os.path.exists(pth):
            os.remove(pth)
    pt = m["pending_ticks"]
    return dict(
        scheme=scheme, seed=seed, malicious_frac=malicious_frac, p_online=p_online if plus else "",
        ttl=ttl if plus else "", threshold=t, users=users, files=files,
        uploads_ok=m["ok"], poison_attempts=m["poison_attempts"],
        poison_caught=m["poison_caught"], expired=m["expired"], deferred_events=m["deferred"],
        blocked_flagged_uploads=m["flagged_blocked"],
        files_with_data_loss=destroyed_files, files_total=len(owners),
        owner_copies_recoverable=ok_pairs, owner_copies_total=tot_pairs,
        recoverable_fraction=round(ok_pairs / tot_pairs, 4) if tot_pairs else 1.0,
        logical_bytes=logical, physical_bytes_final=phys_final,
        dedup_ratio=round(logical / phys_final, 2) if phys_final else 0,
        physical_bytes_peak=max(phys_series) if phys_series else 0,
        physical_bytes_mean=int(statistics.mean(phys_series)) if phys_series else 0,
        mean_pending_ticks=round(statistics.mean(pt), 2) if pt else 0,
    )


def run_workload(seeds=(1, 2, 3), suffix="", **sim_kw):
    per_seed = []
    configs = []
    for m_frac in (0.0, 0.1, 0.2):
        configs.append(("original", m_frac, None, None))
        for p in (0.5, 0.05):
            configs.append(("plus", m_frac, p, 10))
    for scheme, m_frac, p, ttl in configs:
        for sd in seeds:
            r = simulate(scheme, sd, m_frac, p if p else 1.0, ttl if ttl else 0, **sim_kw)
            per_seed.append(r)
            print({k: r[k] for k in ("scheme", "seed", "malicious_frac", "p_online", "files_with_data_loss",
                                     "files_total", "recoverable_fraction", "dedup_ratio",
                                     "expired", "mean_pending_ticks")}, flush=True)
    write_csv(f"plus_workload{suffix}_seeds.csv", per_seed)

    # mean over seeds
    keys = ("uploads_ok", "poison_attempts", "poison_caught", "expired", "deferred_events",
            "files_with_data_loss", "files_total", "recoverable_fraction", "logical_bytes",
            "physical_bytes_final", "dedup_ratio", "physical_bytes_peak", "physical_bytes_mean",
            "mean_pending_ticks")
    agg = []
    groups = {}
    for r in per_seed:
        groups.setdefault((r["scheme"], r["malicious_frac"], r["p_online"], r["ttl"]), []).append(r)
    for (scheme, mf, p, ttl), rs in groups.items():
        row = dict(scheme=scheme, malicious_frac=mf, p_online=p, ttl_ticks=ttl, seeds=len(rs))
        for k in keys:
            row[k] = round(statistics.mean(x[k] for x in rs), 3)
        agg.append(row)
    write_csv(f"plus_workload{suffix}.csv", agg)


if __name__ == "__main__":
    stages = sys.argv[1:] or ["quorum", "storage", "workload"]
    if "workload_large" in stages:
        # 100 files, 60 users, 1500 uploads, files 2-64 KB, 5 seeds (real BN254 pairings, 256 KB blocks)
        run_workload(seeds=(1, 2, 3, 4, 5), suffix="_large", files=100, users=60, uploads=1500,
                     size_range=(2048, 65536))
    if "quorum" in stages:
        run_quorum()
    if "storage" in stages:
        run_storage()
    if "workload" in stages:
        run_workload()
