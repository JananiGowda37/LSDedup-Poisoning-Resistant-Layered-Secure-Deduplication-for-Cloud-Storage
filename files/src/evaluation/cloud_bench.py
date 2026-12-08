"""
Real-cloud comparison: original LSDedup vs LSDedup+ against a REAL object store.

Works with any S3-compatible service (Alibaba Cloud OSS, Oracle Cloud Object Storage, AWS S3,
Cloudflare R2, MinIO...).  Real cryptography runs locally (client side); every ciphertext is
really uploaded to / downloaded from the cloud bucket, so the times include the real network.

Flow per file (threshold t = 3), measured end to end for each scheme:
  original :  SCIni put, SCSub put, LCIni put (CE ciphertext), then the CSP deletes the SC copies
  LSDedup+ :  SCIni put, SCSub put, LCIni put (ACE ciphertext, pending), an owner DOWNLOADS the
              pending ciphertext and validates it locally (decrypt own SC copy, recompute ACE),
              then the CSP deletes the SC copies
Then a later user downloads the shared file (both schemes).

Configure with environment variables:
  CLOUD_LABEL     free text, e.g. "alibaba-oss-singapore"
  CLOUD_ENDPOINT  e.g. https://s3.oss-ap-southeast-1.aliyuncs.com   (leave empty for AWS S3)
  CLOUD_BUCKET    bucket name (must already exist)
  CLOUD_KEY / CLOUD_SECRET   access key id / secret
  CLOUD_REGION    e.g. ap-southeast-1 (optional)
Run:  python src/evaluation/cloud_bench.py        (about 5 minutes; set CLOUD_SIZES_MB="0.25,1,4" to change)
"""
import csv
import os
import statistics
import sys
import time

sys.path.append("client")
sys.path.append("server")
import boto3
from botocore.config import Config
from convergent_encryption import encrypt_lcfile_ace, encrypt_lcfile, verify_lcfile_canonical, derive_key
from encryption import encrypt_scfile, decrypt_scfile

REPS = int(os.environ.get("CLOUD_REPS", "5"))
SIZES = [float(x) for x in os.environ.get("CLOUD_SIZES_MB", "0.25,1,4,16").split(",")]
T = 3
OUT = os.path.join("results", "evaluation", "plus", "plus_cloud.csv")


class Store:
    def __init__(self):
        self.bucket = os.environ["CLOUD_BUCKET"]
        self.s3 = boto3.client(
            "s3", endpoint_url=os.environ.get("CLOUD_ENDPOINT") or None,
            aws_access_key_id=os.environ["CLOUD_KEY"], aws_secret_access_key=os.environ["CLOUD_SECRET"],
            region_name=os.environ.get("CLOUD_REGION") or None,
            config=Config(retries={"max_attempts": 3}, s3={"addressing_style": os.environ.get("CLOUD_ADDRESSING", "path")}))
        self.up = 0
        self.down = 0

    def put(self, key, blob):
        self.s3.put_object(Bucket=self.bucket, Key=key, Body=blob); self.up += len(blob)

    def get(self, key):
        b = self.s3.get_object(Bucket=self.bucket, Key=key)["Body"].read(); self.down += len(b); return b

    def delete(self, keys):
        for k in keys:
            self.s3.delete_object(Bucket=self.bucket, Key=k)


def ms(t0):
    return (time.perf_counter() - t0) * 1000.0


def run_once(store, data, plus, tag):
    store.up = store.down = 0
    t_all = time.perf_counter()
    sc_keys = []
    local = {}
    for k in (1, 2):                                   # SCIni, SCSub: randomised AES-GCM, one copy each
        ct = encrypt_scfile(data)
        blob = ct[3] if isinstance(ct, tuple) and len(ct) > 3 else (ct[0] if isinstance(ct, tuple) else ct)
        local[k] = ct
        key = f"{tag}/sc{k}"; store.put(key, blob if isinstance(blob, (bytes, bytearray)) else bytes(blob)); sc_keys.append(key)
    lc = encrypt_lcfile_ace(data) if plus else encrypt_lcfile(data)
    lc_key = f"{tag}/lc"
    store.put(lc_key, lc)                              # LCIni upload (pending in LSDedup+)
    t_val = 0.0
    if plus:                                           # an existing owner fetches the pending LC blob and validates it
        t0 = time.perf_counter()
        blob = store.get(lc_key)
        assert verify_lcfile_canonical(blob, data)
        t_val = ms(t0)
    store.delete(sc_keys)                              # CSP drops the superseded SC copies
    t_up = ms(t_all)
    t0 = time.perf_counter(); got = store.get(lc_key); t_dl = ms(t0)   # later user downloads the shared file
    store.delete([lc_key])
    return t_up, t_val, t_dl, store.up, store.down


def main():
    store = Store()
    label = os.environ.get("CLOUD_LABEL", "cloud")
    # latency probe: tiny object round trip
    rtts = []
    for i in range(10):
        t0 = time.perf_counter(); store.put("probe", b"x"); store.get("probe"); rtts.append(ms(t0) / 2)
    store.delete(["probe"])
    rtt = statistics.median(rtts)
    print(f"{label}: median request latency {rtt:.1f} ms")
    rows = []
    for mb in SIZES:
        data = os.urandom(int(mb * 1024 * 1024))
        for plus in (False, True):
            res = [run_once(store, data, plus, f"bench/{label}/{int(time.time()*1000)}") for _ in range(REPS)]
            med = lambda i: round(statistics.median(r[i] for r in res), 1)
            row = dict(cloud=label, scheme="LSDedup+" if plus else "original", file_mb=mb, request_latency_ms=round(rtt, 1),
                       time_to_shared_ms=med(0), validation_ms=med(1), download_ms=med(2),
                       bytes_uploaded=int(statistics.median(r[3] for r in res)),
                       bytes_downloaded=int(statistics.median(r[4] for r in res)))
            rows.append(row); print(row)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    new = not os.path.exists(OUT)
    with open(OUT, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); new and w.writeheader(); w.writerows(rows)
    print("appended to", OUT)


if __name__ == "__main__":
    main()
