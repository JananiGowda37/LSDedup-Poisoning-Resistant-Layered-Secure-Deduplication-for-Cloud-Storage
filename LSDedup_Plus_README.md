# LSDedup+ — integration notes (v4: real pairings + large-scale evaluation)

Contribution: **LSDedup+**, a poisoning-resistant SC→LC transition for LSDedup, built from
(1) authenticated convergent encryption, (2) deferred-deletion validation by existing owners with a quorum and a timeout, and (3) strict key separation (the server holds no keys).
The threat model and security argument are in `docs/LSDedup_Plus_Threat_Model_and_Security_Argument.md`.

## 1. How to apply
1. **Back up** your project folder.
2. Extract the zip **over** the project (paths inside match your layout). `CHANGES_to_existing_files.patch` shows exactly what changed in your existing files.
3. **Pairing backend (new in v4).** The base protocol (CLI tag, CLV, PoW) now uses REAL bilinear pairings on BN254 and the paper's 256 KB blocks. `pip install -r requirements.txt`.
   - Linux / WSL / Google Colab / Docker: installs `mclbn256` (fast, about 0.4 ms per pairing). Use this for the experiments.
   - Windows (native): `mclbn256` has no Windows wheel, so the code falls back automatically to `py_ecc` (pure Python, same curve, about 0.25 s per pairing). Correct but slow: fine for the tests, use WSL or Colab for the experiments.
   - Force a backend with the environment variable `LSDEDUP_PAIRING` = `real` (default: mcl, then py_ecc) / `mcl` / `pyecc` / `symbolic` (the old fast model, for quick checks). `python test_real_pairing.py` prints which backend is active.
4. Run the tests (I ran everything in a Linux sandbox):
   - `python test_real_pairing.py` → expect **19/19** (new: bilinearity, tag match, CLV, PoW on a 3-block file with 256 KB blocks, tamper and stale-proof rejection)
   - `python test_lsdedup_plus.py` → expect **24/24**
   - your existing scripts (`test_cli_workflow`, `test_clv_workflow`, `test_pow_workflow`, `test_full_lsdedup_workflow`, `test_storage_lifecycle`, `test_owner_storage_migration`, `client/test_lcfile`) → all pass
   - `test_scfile_workflow` **already failed on your original files** (it asserts `file_A.txt` == `file_B.txt`, which differ). Not touched.
5. Reproduce the experiments (a few minutes with mclbn256):
   - `python src/evaluation/benchmark_lsdedup_plus.py` (crypto cost, attack and workflow stages; pass `crypto`, `workflow` or `attack` to run one)
   - `python src/evaluation/experiments_plus.py` (or one stage: `quorum`, `storage`, `workload`, `workload_large`)
   - `python src/evaluation/benchmark_ciphers.py` compares AES with other ciphers (AES-SIV, AES-GCM-SIV, ChaCha20, Camellia, 3DES, ...) → `plus_cipher_comparison.csv` (needs `cryptography` >= 43; 3DES uses its `decrepit` module)
   - `pip install matplotlib pandas`, then `python src/evaluation/plot_results_plus.py` redraws the 10 graphs (plus `_large` variants of the workload figures) from the CSVs into `results/evaluation/plus/figures/` (fig1 recoverable copies, fig2 dedup ratio, fig3 storage overhead, fig4 quorum vs liars, fig5 false rejects, fig6 storage window, fig7 crypto throughput, fig10 real-pairing protocol cost). The finished PNGs are already in the zip.
   These scripts reset the database tables like your tests do. They do not delete your files in `storage/` except objects they created.

Usage: `process_lsdedup_upload(path, user, plus_mode=True, validation_quorum=2)`; an existing SC owner then calls `validate_pending_lc(logical_tag, owner_id)`; run `expire_stale_pending(ttl_seconds)` periodically. `plus_mode` defaults to **False** (original behaviour).

**Compatibility:** objects stored by earlier versions (LC ids that were SHA-256 of the plaintext, SC keys in the server DB) cannot be downloaded after this change; re-upload them.

## 2. What was built
| Piece | Where |
|---|---|
| ACE (deterministic encrypt-then-MAC CE) | `client/convergent_encryption.py` |
| One-way LC object id; client-side key store for **LC (CE) keys and SC keys** | `client/convergent_encryption.py`, `client/ce_keystore.py` |
| Client-side validator (decrypts own SC copy locally, returns a verdict) | `client/lc_validator.py` |
| Server side: pending state, fetch material (ciphertext only), vote recording, quorum, flagging, **timeout** | `server/lc_validation.py`, `server/lifecycle.py`, `server/database.py` |
| Workflow switch `plus_mode`; downloads use client keys; pending objects never served | `server/lsdedup_workflow.py`, `server/download.py`, `server/upload.py` |
| 24 tests | `test_lsdedup_plus.py` |
| Experiments | `src/evaluation/benchmark_lsdedup_plus.py`, `src/evaluation/experiments_plus.py` |

## 3. Results (`results/evaluation/plus/*.csv`)
**Attack and defence (workload, 25 files, 20 users, Zipf popularity, 220 uploads, threshold 3, 3 seeds, identical event sequences per scheme):**

| scheme | attackers | validators online per tick | honest copies lost | files with loss | dedup ratio |
|---|---|---|---|---|---|
| original | 0 % | – | 0 % | 0.0 / 24.7 | 4.29 |
| LSDedup+ | 0 % | 0.5 / 0.05 | 0 % | 0.0 | 4.20 |
| original | 10 % | – | **13.8 %** | 2.7 / 23.3 | 4.36 |
| LSDedup+ | 10 % | 0.5 / 0.05 | **0 %** | 0.0 | 4.17 |
| original | 20 % | – | **10.3 %** | 3.3 / 23.0 | 4.19 |
| LSDedup+ | 20 % | 0.5 / 0.05 | **0 %** | 0.0 | 3.86 |

(With validators rarely online (0.05), 12–14 pending objects per run expired and users retried; still no data loss.)

**Large workload with REAL pairings (about 97 files of 64 KB–1 MB, 30 runs; `plus_workload_large*.csv`):**

| scheme | attackers | honest copies recoverable | dedup ratio | mean CSP storage vs original |
|---|---|---|---|---|
| original | 0 % | 100 % | 7.78 | – |
| LSDedup+ | 0 % | 100 % | 7.77 | +0.3 % (validators online) / +1.7 % (rarely) |
| original | 10 % | **90.1 %** (9.9 % lost) | 7.48 | – |
| LSDedup+ | 10 % | **100 %** | 7.31 | +1.5 % / +2.8 % |
| original | 20 % | **78.8 %** (21.2 % lost) | 6.98 | – |
| LSDedup+ | 20 % | **100 %** | 6.84 | +3.2 % / +4.7 % |

**Cost of the real base protocol (BN254, mclbn256; `plus_protocol_real.csv`)**, per file: 256 KB (1 block) tag 0.7 ms, PoW proof 1.3 ms, verify 0.5 ms, CLV 3.6 ms; 16 MB (64 blocks) tag 17 ms, aux data 33 ms, PoW proof 33 ms, verify 6.5 ms, CLV 81 ms. Cost grows linearly with the number of blocks.

**Cost of LSDedup+:**
- Storage window: while pending, the CSP holds about *t*× the final size (2× at t=2 … 7× at t=7, 16 KB files) and drops to 1× after validation (`plus_storage_window.csv`). In the workload, mean CSP storage +3–6 % (validators usually online) to +9–15 % (rarely online); peak +5–22 %.
- Latency: LCSub uploads for a pending file are deferred; 64–87 deferrals per 220 uploads when validators are rarely online, almost none otherwise.
- Crypto: ACE ≈ 1.2–1.6× CBC encryption and ≈ 3.5× CBC decryption time, still hundreds of MB/s; ciphertext +36 B (`plus_crypto.csv`). Validation ≈ 5–6 ms (independent of file size).

**Quorum vs lying validators (t=5, 50 trials per cell; `plus_quorum.csv`):** a larger quorum reduces garbage promotions (permanent data loss) but increases false discards (lost dedup saving only). With 10 % liars: q=1 promoted garbage 5/50 and flagged an honest uploader 4/50; q=2 promoted 1/50 and flagged 0/50; q=4 promoted 0/50 but discarded 18/50 honest uploads. The trials are few, so read these as trends.

## 4. Limitations (state these in the report)
- **Formal security:** the security argument is a sketch backed by tests and simulation, not a reduction.
- **Pairings are now real, but not the paper's exact group.** We use a prime-order Type-3 BN254 pairing (H1 into G1; g, pk and uk in G2) instead of the paper's composite-order symmetric pairing. All the paper's equations hold unchanged (they only use bilinearity) and the tests check them, but BN254 gives about 100-bit security, and the base scheme's security proofs are inherited, not re-proved. CC is now a real convergent ciphertext (AES-256-CTR per 256 KB block).
- **Liars:** verdicts are unauthenticated; quorum mitigates but does not remove false rejection or collusion (see the table above). With t=2 there is only one eligible validator.
- **Liveness:** needs an honest, online SC owner; otherwise the object expires (safe, but no saving). Records created before the timeout column existed never expire.
- Convergent-encryption guessing (anyone who can guess a file can confirm it) is inherent and not addressed.
- Prototype scope: single machine, local disk, logical-time simulation in the workload (validators online with an independent per-tick probability). Block size is now the paper's 256 KB; the small workload uses 0.5–2 KB files and the large one 64 KB–1 MB. Not yet done: a networked client–server run and a real-cloud test (a deployment package for free-tier VMs is planned).
- The experiment scripts wipe the database but not `storage/`; a stale ciphertext of the same content (for example legacy CBC from another run) would be reused, which can make an honest LC upload fail validation. The workload script removes the objects it created; if you rerun by hand across modes, clear `storage/` first.

## 5. Also noticed (not changed)
- LCSub users get no `lsdedup_owner_storage_ref` row (only `owners`), unlike SCIni/SCSub/LCIni.
- `test_scfile_workflow` fixture failure (above).
