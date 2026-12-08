# LSDedup+ — Threat model and security argument (draft for the report)

Status: **argument sketch, not a formal proof.** Every claim below names the test or experiment that backs it, and the limits are stated in section 6.

## 1. System and parties
- **CSP (server):** stores ciphertext and metadata only. Semi-honest: follows the protocol, but may inspect everything it stores. It holds **no decryption key of any kind** (SC keys and CE keys live in the client key store; the LC object id is a one-way hash of the CE key).
- **Users (clients):** each holds the plaintext of files they upload and their own keys. A file has an owner set; once `owner_count` reaches the threshold *t* the file moves from SC (randomised AES-256-GCM, per-user copy) to LC (deterministic convergent encryption, one shared copy).
- **Base scheme:** LSDedup (layered SC/LC, threshold *t*). The pairing-based CLI/CLV/PoW machinery is implemented here with **real BN254 pairings** (prime-order Type-3, not the paper's composite-order group) and 256 KB blocks; its security guarantees are inherited from the paper and are not re-proved by this work.

## 2. Adversaries considered
| ID | Adversary | Capability |
|---|---|---|
| A1 | **Poisoning LCIni-uploader** | A user who legitimately reaches the LCIni step uploads an arbitrary blob instead of the correct convergent ciphertext |
| A2 | **Lying validator** | An existing SC owner who votes ACCEPT/REJECT regardless of the blob |
| A3 | **Storage/DB reader** | Anyone who can read the CSP's `storage/` folder and database (insider, breach, semi-honest CSP) |
| A4 | **Tampering storage** | Anyone who modifies a stored LC ciphertext |
| A5 | **Absent validators** | No SC owner comes online to validate |

Out of scope: a CSP that deviates from the protocol (drops, reorders or forges messages), CSP–user collusion, network attackers, side channels, and the confirmation/guessing attack that is inherent to convergent encryption (anyone who can guess a plaintext can recompute its key and id and test the guess).

## 3. The weakness in the base scheme (A1)
At the SC→LC transition the CSP replaces all SC copies with the LCIni-uploader's ciphertext, and the CSP cannot check it (my reading of paper Sections III-F/III-G; **re-verify against the paper**). One poisoning uploader therefore destroys the file for every owner.
*Evidence:* `test_ATTACK_original_scheme_poisoned_lc_destroys_file`; in the workload experiment the original scheme loses **10–14 %** of honest owners' copies (2.7–3.3 files per run) with 10–20 % attackers.

## 4. Design of LSDedup+
1. **Authenticated convergent encryption (ACE).** Deterministic encrypt-then-MAC with content-derived keys; decryption checks the MAC and re-derives the key from the recovered plaintext.
2. **Deferred-deletion validation.** The LC blob is stored `PENDING`; SC copies are retained. Eligible validators (SC owners other than the uploader) receive only ciphertext (the pending blob and their own SC ciphertext), decrypt their own copy locally, recompute the canonical ACE ciphertext and object id, and return ACCEPT/REJECT. *q* ACCEPT votes promote (migrate owners, prune SC copies); *q* REJECT votes, or a split once all validators have voted, discard the blob.
3. **Timeout.** A pending object not validated within `ttl` is dropped; SC copies stay; the uploader is not flagged.
4. **Key separation.** LC id = SHA-256("LSDedup-LCID" ‖ key); CE keys and SC keys are stored client-side only.

## 5. Security argument

**Claim 1 — No poisoned blob is promoted unless the adversary controls at least *q′* validators** (*q′* = min(*q*, number of eligible validators)).
*Argument.* The only path that deletes SC copies is promotion, and promotion needs *q′* ACCEPT votes. An honest validator ACCEPTs only if `blob == ACE(P)` and `lc_id == id(P)`, where *P* is obtained by decrypting its own SC copy with AES-GCM (authenticated, so *P* is the file). ACE is deterministic, so equality means the blob is exactly the correct encryption of the file, which decrypts under the key H(*P*). A non-canonical blob therefore receives no honest ACCEPT, and can be promoted only with *q′* dishonest ACCEPTs. With *q′* = 1, a single lying validator suffices; this is quantified below.
*Evidence:* `test_DEFENCE_*`, `test_DISHONEST_colluding_accept_validator…`; quorum experiment, poisoned LCIni, t = 5, 50 trials per cell:

| quorum *q* | liars 0 % | 10 % | 25 % | 40 % |
|---|---|---|---|---|
| 1 | 0/50 promoted | 5/50 | 15/50 | 21/50 |
| 2 | 0/50 | 1/50 | 8/50 | 13/50 |
| 3 | 0/50 | 1/50 | 5/50 | 11/50 |
| 4 | 0/50 | 0/50 | 0/50 | 0/50 |

(The trials are few, so read these as trends, not exact rates.)

**Claim 2 — No data loss through the transition when validators are honest or absent.**
SC copies are retained while the LC object is pending, after a rejection and after expiry; the file stays an SCFile and every owner can still download it.
*Evidence:* workload experiment, 3 seeds × (10 %, 20 % attackers) × (validators online with probability 0.5 or 0.05 per tick): **0 files with data loss and 100 % of honest owners' copies recoverable in every run**, including 12–14 expirations per run when validators were rarely online.

**Claim 3 — Integrity of stored LC ciphertext (A4).** Any modification of an ACE blob is detected before decryption (HMAC over IV ‖ ciphertext) and a wrong key is detected by the key/content re-check. The base scheme's AES-CBC returns silent garbage (`test_legacy_cbc_still_decrypts_and_has_no_integrity`). *Evidence:* `test_ace_detects_every_tampered_region`.

**Claim 4 — The server holds no keys (A3).** The server-visible LC id is a one-way hash of the key; SC keys and CE keys are never sent to the server; the validation protocol ships only ciphertext. *Evidence:* `test_KEYFIX_*`, `test_SCKEYS_*`, `test_SPLIT_material_sent_to_validator_contains_no_keys` (no table and no byte of the database file contains a key; the old id-as-key attack no longer decrypts).

## 6. Costs and limitations (must be stated in the paper)
- **Storage window.** While a file is pending the CSP holds the *t*−1 SC copies plus the LC copy: about *t*× the final size (2× at *t* = 2 up to 7× at *t* = 7, measured with 16 KB files), falling to 1× after validation. In the workload the mean storage held by the CSP rose by 3–6 % (validators usually online) to 9–15 % (rarely online); peak storage rose 5–22 %.
- **Latency.** While pending, LCSub uploads for that file are deferred. With validators rarely online (p = 0.05 per tick) this was 64–87 deferrals per 220 uploads; with p = 0.5 almost none.
- **Dedup.** Final dedup ratio is slightly lower with attackers (3.86 vs 4.19 at 20 % attackers), because discarded or expired attempts delay the transition.
- **Liars.** A verdict is an unauthenticated claim. A lying validator can force false rejections (and, with *q* = 1, get an honest uploader flagged: 4/50, 13/50, 23/50 at 10/25/40 % liars) or, with *q′* colluding validators, promote garbage. Raising *q* trades false promotions (permanent data loss) against false discards (lost dedup saving only); *q* = 2 is a reasonable default when liars are rare.
- **Liveness.** Needs at least one honest, online SC owner; otherwise the object expires and the file stays SC (safe, but no saving). With *t* = 2 there is exactly one eligible validator.
- **Not formally proven.** Claims 1–4 are arguments plus tests and simulation, not reductions. Pairings are real but on BN254 (about 100-bit security, not the paper's group), so the base scheme's CFA/PoW guarantees are inherited, not re-proved here.
- **Prototype scope.** Single machine, 256 KB blocks as in the paper, files of 0.5–2 KB (small workload) and 64 KB–1 MB (large workload), simulated logical time, validator availability modelled as an independent per-tick probability.
