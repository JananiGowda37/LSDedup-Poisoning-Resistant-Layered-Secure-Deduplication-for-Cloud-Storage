
"""
LSDedup+ Moto S3 Missing-Key Validation Benchmark

Tests whether a client without the required SC key
is prevented from validating a pending LC ciphertext.
"""

import os
import sys
import uuid
import csv
import time

BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import boto3

from client.encryption import encrypt_scfile
from client.convergent_encryption import (
    encrypt_lcfile_ace,
    lc_object_id,
)
from client.lc_validator import check_pending_lc


ENDPOINT = "http://127.0.0.1:5000"
BUCKET = "lsdedup-test-bucket"
REGION = "us-east-1"

OUTPUT_DIR = os.path.join(BASE_DIR, "results", "evaluation", "moto")
OUTPUT_CSV = os.path.join(OUTPUT_DIR, "moto_missing_key.csv")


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

    # This user intentionally will NOT receive the SC key.
    user_id = "moto_no_key_" + uuid.uuid4().hex[:8]
    sc_id = uuid.uuid4().hex
    prefix = "lsdedup-plus-missing-key/" + uuid.uuid4().hex

    data = os.urandom(1024 * 1024)

    # Create ciphertexts, but deliberately do not call put_sc_key().
    key, nonce, auth_tag, sc_ciphertext = encrypt_scfile(data)

    lc_id = lc_object_id(data)
    lc_blob = encrypt_lcfile_ace(data)

    sc_object = prefix + "/" + sc_id + ".enc"
    lc_object = prefix + "/" + lc_id + ".enc"

    try:
        s3.put_object(Bucket=BUCKET, Key=sc_object, Body=sc_ciphertext)
        s3.put_object(Bucket=BUCKET, Key=lc_object, Body=lc_blob)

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

        result = {
            "storage": "Local Moto S3 emulator",
            "file_size_bytes": len(data),
            "key_available_to_validator": False,
            "validator_verdict": verdict,
            "validation_ms": round(validation_ms, 3),
            "result": "PASS" if verdict is None else "FAIL",
        }

        os.makedirs(OUTPUT_DIR, exist_ok=True)
        file_exists = os.path.exists(OUTPUT_CSV)

        with open(OUTPUT_CSV, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(result.keys()))
            if not file_exists:
                writer.writeheader()
            writer.writerow(result)

        print("\n========== LSDedup+ MOTO MISSING-KEY RESULT ==========")
        for name, value in result.items():
            print(f"{name}: {value}")
        print("\nCSV saved to:", OUTPUT_CSV)

        if result["result"] != "PASS":
            raise RuntimeError("Missing-key test did not pass.")

    finally:
        s3.delete_object(Bucket=BUCKET, Key=sc_object)
        s3.delete_object(Bucket=BUCKET, Key=lc_object)


if __name__ == "__main__":
    main()
