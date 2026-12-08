"""Why AES? Compare candidate ciphers for the two LSDedup layers.
 - LC layer (convergent, must be deterministic so identical files deduplicate)
 - SC layer (randomised, per user)
Metrics: encrypt/decrypt throughput, ciphertext overhead, deterministic?, tamper detected?
Run: python src/evaluation/benchmark_ciphers.py    -> results/evaluation/plus/plus_cipher_comparison.csv
"""
import os, sys, time, hmac, hashlib, csv, statistics
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "client"))
import convergent_encryption as ce
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives import padding

def pad(d, bs): p = padding.PKCS7(bs).padder(); return p.update(d) + p.finalize()
def unpad(d, bs): u = padding.PKCS7(bs).unpadder(); return u.update(d) + u.finalize()
def sub(k, label): return hashlib.sha256(label + k).digest()
def hmac_(k, *parts):
    h = hmac.new(k, digestmod=hashlib.sha256)
    for p in parts: h.update(p)
    return h.digest()

# ---------------- deterministic (convergent) candidates: key derived from the data -------------
def det_project_cbc():
    return (lambda d: ce.encrypt_lcfile(d), lambda d, c: ce.decrypt_lcfile(ce.derive_key(d).hex(), c))
def det_project_ace():
    return (lambda d: ce.encrypt_lcfile_ace(d), lambda d, c: ce.decrypt_lcfile_ace(ce.derive_key(d).hex(), c))
def det_siv():
    enc = lambda d: AESSIV(hashlib.sha512(d).digest()).encrypt(d, None)
    dec = lambda d, c: AESSIV(hashlib.sha512(d).digest()).decrypt(c, None)
    return enc, dec
def det_gcmsiv():
    enc = lambda d: AESGCMSIV(hashlib.sha256(d).digest()).encrypt(b"\0"*12, d, None)
    dec = lambda d, c: AESGCMSIV(hashlib.sha256(d).digest()).decrypt(b"\0"*12, c, None)
    return enc, dec
def det_chacha_hmac():
    def enc(d):
        k = hashlib.sha256(d).digest(); ke, km = sub(k, b"e"), sub(k, b"m")
        n = hmac_(km, d)[:16]
        ct = Cipher(algorithms.ChaCha20(ke, n), mode=None).encryptor().update(d)
        return n + ct + hmac_(km, n, ct)
    def dec(d, c):
        k = hashlib.sha256(d).digest(); ke, km = sub(k, b"e"), sub(k, b"m")
        n, ct, tag = c[:16], c[16:-32], c[-32:]
        if not hmac.compare_digest(tag, hmac_(km, n, ct)): raise ValueError("bad tag")
        return Cipher(algorithms.ChaCha20(ke, n), mode=None).decryptor().update(ct)
    return enc, dec
def det_cbc(alg, keylen, bs, name):
    def mk(d):
        k = hashlib.sha256(d).digest()[:keylen]; return alg(k), hashlib.sha256(b"iv" + d).digest()[:bs // 8]
    def enc(d):
        a, iv = mk(d); e = Cipher(a, modes.CBC(iv)).encryptor(); return e.update(pad(d, bs)) + e.finalize()
    def dec(d, c):
        a, iv = mk(d); x = Cipher(a, modes.CBC(iv)).decryptor(); return unpad(x.update(c) + x.finalize(), bs)
    return enc, dec
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
DET = [
 ("AES-256-CBC fixed IV (original LSDedup)", det_project_cbc(), True),
 ("AES-256-CTR + HMAC, SIV-style (ACE, LSDedup+)", det_project_ace(), True),
 ("AES-256-SIV (RFC 5297)", det_siv(), True),
 ("AES-256-GCM-SIV (RFC 8452)", det_gcmsiv(), True),
 ("ChaCha20 + HMAC, SIV-style", det_chacha_hmac(), True),
 ("AES-128-CBC fixed IV", det_cbc(algorithms.AES, 16, 128, "a"), True),
 ("Camellia-256-CBC fixed IV", det_cbc(algorithms.Camellia, 32, 128, "c"), True),
 ("3DES-CBC fixed IV", det_cbc(lambda k: TripleDES(k[:24]), 24, 64, "t"), True),
]

# ---------------- randomised (SC layer) candidates: random key + nonce per file ---------------
def rnd_aead(cls, keylen):
    def enc(d):
        k = os.urandom(keylen); n = os.urandom(12); return k, n + cls(k).encrypt(n, d, None)
    def dec(k, c): return cls(k).decrypt(c[:12], c[12:], None)
    return enc, dec
def rnd_cbc_hmac():
    def enc(d):
        k = os.urandom(64); iv = os.urandom(16); e = Cipher(algorithms.AES(k[:32]), modes.CBC(iv)).encryptor()
        ct = e.update(pad(d, 128)) + e.finalize(); return k, iv + ct + hmac_(k[32:], iv, ct)
    def dec(k, c):
        iv, ct, tag = c[:16], c[16:-32], c[-32:]
        if not hmac.compare_digest(tag, hmac_(k[32:], iv, ct)): raise ValueError("bad tag")
        x = Cipher(algorithms.AES(k[:32]), modes.CBC(iv)).decryptor(); return unpad(x.update(ct) + x.finalize(), 128)
    return enc, dec
def rnd_cbc_plain():
    def enc(d):
        k = os.urandom(32); iv = os.urandom(16); e = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()
        return k, iv + e.update(pad(d, 128)) + e.finalize()
    def dec(k, c):
        x = Cipher(algorithms.AES(k), modes.CBC(c[:16])).decryptor(); return unpad(x.update(c[16:]) + x.finalize(), 128)
    return enc, dec
RND = [
 ("AES-256-GCM (SC layer, original LSDedup)", rnd_aead(AESGCM, 32), True),
 ("AES-128-GCM", rnd_aead(AESGCM, 16), True),
 ("ChaCha20-Poly1305", rnd_aead(ChaCha20Poly1305, 32), True),
 ("AES-256-CBC + HMAC", rnd_cbc_hmac(), True),
 ("AES-256-CBC (no MAC)", rnd_cbc_plain(), True),
]

def timeit(f, reps):
    ts = []
    for _ in range(reps):
        t = time.perf_counter(); f(); ts.append(time.perf_counter() - t)
    return statistics.median(ts)

def run():
    rows = []; sizes = {64 * 1024: 12, 1024 * 1024: 6, 8 * 1024 * 1024: 3}
    for layer, table in (("LC (convergent, deterministic)", DET), ("SC (randomised)", RND)):
        for name, (enc, dec), _ in table:
            probe = os.urandom(4096)
            if layer.startswith("LC"):
                c1, c2 = enc(probe), enc(probe); determ = c1 == c2
                bad = bytearray(c1); bad[len(bad) // 2] ^= 1
                try: out = dec(probe, bytes(bad)); tamper = "no (silent garbage)" if out != probe else "no"
                except Exception: tamper = "yes"
                assert dec(probe, c1) == probe, name; ovh = len(c1) - len(probe)
            else:
                k, c1 = enc(probe); k2, c2 = enc(probe); determ = c1 == c2
                bad = bytearray(c1); bad[len(bad) // 2] ^= 1
                try: out = dec(k, bytes(bad)); tamper = "no (silent garbage)" if out != probe else "no"
                except Exception: tamper = "yes"
                assert dec(k, c1) == probe, name; ovh = len(c1) - len(probe)
            for size, reps in sizes.items():
                data = os.urandom(size)
                if layer.startswith("LC"):
                    c = enc(data); te = timeit(lambda: enc(data), reps); td = timeit(lambda: dec(data, c), reps)
                else:
                    k, c = enc(data); te = timeit(lambda: enc(data), reps); td = timeit(lambda: dec(k, c), reps)
                rows.append(dict(layer=layer, cipher=name, size_bytes=size, overhead_bytes=ovh,
                                 deterministic="yes" if determ else "no", tamper_detected=tamper,
                                 enc_MBps=round(size / te / 1e6, 1), dec_MBps=round(size / td / 1e6, 1)))
            print("done", name)
    out = os.path.join(ROOT, "results", "evaluation", "plus", "plus_cipher_comparison.csv")
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print("wrote", out)

if __name__ == "__main__": run()
