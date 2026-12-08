
"""
LSDedup+ Moto S3 Tampering Detection Benchmark
Tests whether the actual client-side validator rejects
an LC ciphertext that has been modified.
"""

import os
import sys
import time
import uuid
import csv

BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import boto3

from client.encryption import encrypt_scfile, decrypt_scfile
from client.convergent_encryption import (
    encrypt_lcfile_ace,
    lc_object_id,
)
from client.ce_keystore import put_sc_key
from client.lc_validator import check_pending_lc


ENDPOINT = "http://127.0.0.1:5000"
BUCKET = "lsdedup-test-bucket"
REGION = "us-east-1"

OUTPUT_DIR = os.path.join(BASE_DIR, "results", "evaluation", "moto")
OUTPUT_CSV = os.path.join(OUTPUT_DIR, "moto_tamper.csv")


def main():
    s3 = boto3.client(
        "s3",
        endpoint_url=ENDPOINT,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name=REGION,
    )

    buckets = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    if BUCKET not in buckets:
        raise RuntimeError("Test bucket not found: " + BUCKET)

    user_id = "moto_tamper_" + uuid.uuid4().hex[:8]
    sc_id = uuid.uuid4().hex
    prefix = "lsdedup-plus-tamper/" + uuid.uuid4().hex

    sc_object = prefix + "/" + sc_id + ".enc"
    lc_id = None
    lc_object = None

    data = os.urandom(1024 * 1024)

    key, nonce, auth_tag, sc_ciphertext = encrypt_scfile(data)
    put_sc_key(user_id, sc_id, key, nonce, auth_tag)

    lc_id = lc_object_id(data)
    valid_lc_blob = encrypt_lcfile_ace(data)

    # Modify one byte in the LC ciphertext.
    tampered_lc_blob = bytearray(valid_lc_blob)
    tampered_lc_blob[-1] ^= 0x01
    tampered_lc_blob = bytes(tampered_lc_blob)

    lc_object = prefix + "/" + lc_id + ".enc"

    try:
        s3.put_object(Bucket=BUCKET, Key=sc_object, Body=sc_ciphertext)
        s3.put_object(Bucket=BUCKET, Key=lc_object, Body=tampered_lc_blob)

        downloaded_sc = s3.get_object(
            Bucket=BUCKET, Key=sc_object
        )["Body"].read()

        downloaded_lc = s3.get_object(
            Bucket=BUCKET, Key=lc_object
        )["Body"].read()

        material = {
            "lc_id": lc_id,
            "blob": downloaded_lc,
            "sc_id": sc_id,
            "sc_ciphertext": downloaded_sc,
        }

        start = time.perf_counter()
        verdict = check_pending_lc(user_id, material)
        validation_ms = (time.perf_counter() - start) * 1000

        recovered = decrypt_scfile(
            key, nonce, auth_tag, downloaded_sc
        )
        sc_integrity = recovered == data

        result = {
            "storage": "Local Moto S3 emulator",
            "file_size_bytes": len(data),
            "tampering": "Last byte of LC ciphertext modified",
            "validator_verdict": verdict,
            "sc_integrity_verified": sc_integrity,
            "validation_ms": round(validation_ms, 3),
            "result": (
                "PASS"
                if verdict == "REJECT" and sc_integrity
                else "FAIL"
            ),
        }

        os.makedirs(OUTPUT_DIR, exist_ok=True)
        file_exists = os.path.exists(OUTPUT_CSV)

        with open(OUTPUT_CSV, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(result.keys()))
            if not file_exists:
                writer.writeheader()
            writer.writerow(result)

        print("\n========== LSDedup+ MOTO TAMPERING RESULT ==========")
        for name, value in result.items():
            print(f"{name}: {value}")
        print("\nCSV saved to:", OUTPUT_CSV)

        if result["result"] != "PASS":
            raise RuntimeError("Tampering detection test did not pass.")

    finally:
        for obj in (sc_object, lc_object):
            if obj:
                s3.delete_object(Bucket=BUCKET, Key=obj)


if __name__ == "__main__":
    main()
