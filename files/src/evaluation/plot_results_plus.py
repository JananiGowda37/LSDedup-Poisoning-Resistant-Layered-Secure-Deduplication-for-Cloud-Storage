"""Draw the LSDedup+ evaluation graphs from results/evaluation/plus/*.csv.
Run:  python src/evaluation/plot_results_plus.py   (needs: pip install matplotlib pandas)
Output: results/evaluation/plus/figures/*.png
"""
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
D = os.path.join(ROOT, "results", "evaluation", "plus")
OUT = os.path.join(D, "figures")
os.makedirs(OUT, exist_ok=True)
GREY, BLUE, RED = "#9a9a9a", "#2a6fdb", "#c0392b"

def save(name):
    plt.tight_layout(); plt.savefig(os.path.join(OUT, name), dpi=200); plt.close()

def workload_figs(suf):
    wl = pd.read_csv(os.path.join(D, f"plus_workload{suf}.csv"))
    orig = wl[wl.scheme == "original"].set_index("malicious_frac")
    p50 = wl[(wl.scheme == "plus") & (wl.p_online == 0.5)].set_index("malicious_frac")
    p05 = wl[(wl.scheme == "plus") & (wl.p_online == 0.05)].set_index("malicious_frac")
    fr = list(orig.index); x = range(len(fr)); lab = [f"{int(f*100)}%" for f in fr]

    # 1. honest copies recoverable
    plt.figure(figsize=(6, 4)); w = 0.38
    plt.bar([i - w/2 for i in x], orig.recoverable_fraction * 100, w, color=RED, label="Original LSDedup")
    plt.bar([i + w/2 for i in x], p50.recoverable_fraction * 100, w, color=BLUE, label="LSDedup+")
    for i, v in enumerate(orig.recoverable_fraction * 100): plt.text(i - w/2, v + 1, f"{v:.1f}", ha="center")
    for i, v in enumerate(p50.recoverable_fraction * 100): plt.text(i + w/2, v + 1, f"{v:.1f}", ha="center")
    plt.xticks(list(x), lab); plt.ylim(0, 125); plt.xlabel("Attacking users"); plt.ylabel("Honest copies recoverable (%)")
    plt.title("Data survival under poisoning"); plt.legend(loc="upper center", ncol=2); save("fig1_recoverable%s.png" % suf)

    # 2. dedup ratio
    plt.figure(figsize=(6, 4)); w = 0.38
    plt.bar([i - w/2 for i in x], orig.dedup_ratio, w, color=GREY, label="Original LSDedup")
    plt.bar([i + w/2 for i in x], p50.dedup_ratio, w, color=BLUE, label="LSDedup+")
    for i, v in enumerate(orig.dedup_ratio): plt.text(i - w/2, v + .05, f"{v:.2f}", ha="center")
    for i, v in enumerate(p50.dedup_ratio): plt.text(i + w/2, v + .05, f"{v:.2f}", ha="center")
    plt.xticks(list(x), lab); plt.xlabel("Attacking users"); plt.ylabel("Dedup ratio (logical / physical)")
    plt.ylim(0, 9.5 if suf else 6); plt.title("Deduplication ratio"); plt.legend(loc="upper center", ncol=2); save("fig2_dedup_ratio%s.png" % suf)

    # 3. storage overhead vs original
    plt.figure(figsize=(6, 4)); w = 0.38
    o50 = (p50.physical_bytes_mean / orig.physical_bytes_mean - 1) * 100
    o05 = (p05.physical_bytes_mean / orig.physical_bytes_mean - 1) * 100
    plt.bar([i - w/2 for i in x], o50, w, color=GREY, label="Validators online 50%")
    plt.bar([i + w/2 for i in x], o05, w, color=BLUE, label="Validators online 5%")
    for i, v in enumerate(o50): plt.text(i - w/2, v + .3, f"{v:.1f}", ha="center")
    for i, v in enumerate(o05): plt.text(i + w/2, v + .3, f"{v:.1f}", ha="center")
    plt.xticks(list(x), lab); plt.xlabel("Attacking users"); plt.ylabel("Extra mean CSP storage (%)")
    plt.ylim(0, 20); plt.title("Storage cost of LSDedup+"); plt.legend(loc="upper center", ncol=2); save("fig3_storage_overhead%s.png" % suf)


workload_figs("")
if os.path.exists(os.path.join(D, "plus_workload_large.csv")):
    workload_figs("_large")

# 4. quorum sweep (poisoned blobs promoted)
q = pd.read_csv(os.path.join(D, "plus_quorum.csv"))
q = q[q.scenario == "poisoned_LCIni"]
col = [c for c in q.columns if c.startswith("poison_promoted")][0]
plt.figure(figsize=(6, 4))
for qq, g in q.groupby("quorum"):
    plt.plot(g.liar_fraction * 100, g[col], marker="o", label=f"q = {qq}")
plt.xlabel("Dishonest validators (%)"); plt.ylabel("Poisoned blobs promoted (of 50)")
plt.title("Quorum vs lying validators (t=5, 4 validators)"); plt.legend(); save("fig4_quorum.png")

# 5. false discards of honest uploads
h = pd.read_csv(os.path.join(D, "plus_quorum.csv")); h = h[h.scenario == "honest_LCIni"]
plt.figure(figsize=(6, 4))
for qq, g in h.groupby("quorum"):
    plt.plot(g.liar_fraction * 100, g.honest_discarded_unflagged + g.honest_uploader_FLAGGED, marker="o", label=f"q = {qq}")
plt.xlabel("Dishonest validators (%)"); plt.ylabel("Honest uploads wrongly rejected (of 50)")
plt.title("Price of a larger quorum"); plt.legend(); save("fig5_false_rejects.png")

# 6. storage window
s = pd.read_csv(os.path.join(D, "plus_storage_window.csv"))
plt.figure(figsize=(6, 4))
for m, g in s.groupby("mode"):
    plt.plot(g.threshold, g.window_overhead_vs_final, marker="o", color=BLUE if m == "plus" else GREY,
             label="LSDedup+" if m == "plus" else "Original LSDedup")
plt.xlabel("Threshold t"); plt.ylabel("Storage held while pending / final size")
plt.title("Temporary storage window (16 KB file)"); plt.legend(); save("fig6_storage_window.png")

# 7. crypto throughput
c = pd.read_csv(os.path.join(D, "plus_crypto.csv"))
fig, ax = plt.subplots(1, 2, figsize=(9, 4))
for a, colname, t in ((ax[0], "enc_MBps", "Encryption"), (ax[1], "dec_MBps", "Decryption")):
    for sch, g in c.groupby("scheme"):
        a.plot(g.size_bytes / 1024, g[colname], marker="o", label=sch)
    a.set_xscale("log"); a.set_xlabel("File size (KB)"); a.set_ylabel("MB/s"); a.set_title(t); a.legend()
save("fig7_crypto_throughput.png")
print("figures written to", OUT)

# 8/9. cipher comparison (1 MB), written by benchmark_ciphers.py
cc = os.path.join(D, "plus_cipher_comparison.csv")
if os.path.exists(cc):
    k = pd.read_csv(cc); k = k[k.size_bytes == 1048576]
    for layer, fname, title in (("LC", "fig8_lc_ciphers.png", "LC layer (deterministic): 1 MB throughput"),
                                ("SC", "fig9_sc_ciphers.png", "SC layer (randomised): 1 MB throughput")):
        g = k[k.layer.str.startswith(layer)].iloc[::-1]
        fig, ax = plt.subplots(figsize=(8, 4.2)); y = range(len(g)); h = 0.38
        ax.barh([i + h/2 for i in y], g.enc_MBps, h, color=BLUE, label="Encrypt")
        ax.barh([i - h/2 for i in y], g.dec_MBps, h, color=GREY, label="Decrypt")
        lab = [c + ("" if t == "yes" else "  [no integrity]") for c, t in zip(g.cipher, g.tamper_detected)]
        ax.set_yticks(list(y)); ax.set_yticklabels(lab, fontsize=8); ax.set_xlabel("MB/s"); ax.set_title(title); ax.legend()
        save(fname)

# 10. base protocol with real pairings: cost vs number of 256 KB blocks
pr = os.path.join(D, "plus_protocol_real.csv")
if os.path.exists(pr):
    q2 = pd.read_csv(pr)
    plt.figure(figsize=(6, 4))
    for col, lab in (("clv_ms", "CLV (verify level)"), ("pow_gen_ms", "PoW proof (client)"),
                     ("sigma_ms", "PoW aux data (first uploader)"), ("tag_ms", "File tag"),
                     ("pow_ver_ms", "PoW verify (cloud)")):
        plt.plot(q2.blocks, q2[col], marker="o", label=lab)
    plt.xscale("log", base=2); plt.xlabel("Blocks of 256 KB (file size / 256 KB)"); plt.ylabel("Time (ms)")
    plt.title("Base protocol cost, real BN254 pairings"); plt.legend(fontsize=8); save("fig10_protocol_real.png")


def fig11_states():
    import pandas as pd, matplotlib.pyplot as plt, numpy as np, os
    d = pd.read_csv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "results", "evaluation", "plus", "plus_states.csv"))
    sizes = sorted(d.file_bytes.unique()); x = np.arange(len(sizes)); w = 0.38
    b = d[d["mode"] == "baseline"].set_index("file_bytes"); p = d[d["mode"] == "plus"].set_index("file_bytes")
    plt.figure(figsize=(6.4, 3.8))
    plt.bar(x - w / 2, [b.loc[s, "total_to_shared_ms"] for s in sizes], w, label="Original LSDedup", color="#999999")
    plt.bar(x + w / 2, [p.loc[s, "total_to_shared_ms"] - p.loc[s, "validation_ms"] for s in sizes], w, label="LSDedup+ uploads", color="#2a6fdb")
    plt.bar(x + w / 2, [p.loc[s, "validation_ms"] for s in sizes], w, bottom=[p.loc[s, "total_to_shared_ms"] - p.loc[s, "validation_ms"] for s in sizes], label="LSDedup+ validation (extra)", color="#e8833a")
    plt.xticks(x, ["%g MB" % (s / 1048576) for s in sizes]); plt.ylabel("Time to reach shared state (ms)")
    plt.title("Original LSDedup vs LSDedup+: cost of one file's first t = 3 uploads"); plt.legend(fontsize=8)
    save("fig11_states.png")


fig11_states()
