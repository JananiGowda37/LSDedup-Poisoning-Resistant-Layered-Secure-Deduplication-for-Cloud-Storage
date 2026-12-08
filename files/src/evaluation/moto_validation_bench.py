
"""
LSDedup+ Moto S3 Validation Benchmark
Tests the actual client-side check_pending_lc() using ciphertext
uploaded to and downloaded from a local Moto S3-compatible server.

This is a local S3-emulator experiment, NOT a real-cloud benchmark.
"""

import os
import sys
import time
import uuid
import csv
import statistics

# Ensure project root is importable when run from the project directory.
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import boto3

from client.encryption import encrypt_scfile, decrypt_scfile
from client.convergent_encryption import (
    encrypt_lcfile_ace,
    lc_object_id,
)
from client.ce_keystore import put_sc_key, clear_keystore
from client.lc_validator import check_pending_lc


ENDPOINT = "http://127.0.0.1:5000"
BUCKET = "lsdedup-test-bucket"
REGION = "us-east-1"

OUTPUT_DIR = os.path.join(BASE_DIR, "results", "evaluation", "moto")
OUTPUT_CSV = os.path.join(OUTPUT_DIR, "moto_validation.csv")


def milliseconds(start):
    return (time.perf_counter() - start) * 1000.0


def main():
    s3 = boto3.client(
        "s3",
        endpoint_url=ENDPOINT,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name=REGION,
    )

    # Confirm the test bucket exists.
    buckets = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    if BUCKET not in buckets:
        raise RuntimeError("Test bucket not found: " + BUCKET)

    user_id = "moto_validator_" + uuid.uuid4().hex[:8]
    sc_id = uuid.uuid4().hex
    prefix = "lsdedup-plus-validation/" + uuid.uuid4().hex

    # Use reproducible test content for this run.
    data = os.urandom(1024 * 1024)  # 1 MiB

    # 1. Create the owner's SC ciphertext and retain its key locally.
    key, nonce, auth_tag, sc_ciphertext = encrypt_scfile(data)
    put_sc_key(user_id, sc_id, key, nonce, auth_tag)

    # 2. Create the deterministic authenticated LC ciphertext.
    lc_id = lc_object_id(data)
    lc_blob = encrypt_lcfile_ace(data)

    sc_object = prefix + "/" + sc_id + ".enc"
    lc_object = prefix + "/" + lc_id + ".enc"

    upload_start = time.perf_counter()
    s3.put_object(Bucket=BUCKET, Key=sc_object, Body=sc_ciphertext)
    s3.put_object(Bucket=BUCKET, Key=lc_object, Body=lc_blob)
    upload_ms = milliseconds(upload_start)

    try:
        # 3. Download both ciphertexts from the S3-compatible object store.
        download_start = time.perf_counter()

        downloaded_sc = s3.get_object(
            Bucket=BUCKET, Key=sc_object
        )["Body"].read()

        downloaded_lc = s3.get_object(
            Bucket=BUCKET, Key=lc_object
        )["Body"].read()

        download_ms = milliseconds(download_start)

        # 4. Construct the same material structure used by server validation.
        material = {
            "lc_id": lc_id,
            "blob": downloaded_lc,
            "sc_id": sc_id,
            "sc_ciphertext": downloaded_sc,
        }

        # 5. Run the actual client-side validator.
        validation_start = time.perf_counter()
        verdict = check_pending_lc(user_id, material)
        validation_ms = milliseconds(validation_start)

        # 6. Independently verify that the downloaded SC ciphertext
        #    decrypts to the original test data using the local key.
        recovered = decrypt_scfile(key, nonce, auth_tag, downloaded_sc)
        sc_integrity = recovered == data

        result = {
            "storage": "Local Moto S3 emulator",
            "file_size_bytes": len(data),
            "sc_ciphertext_bytes": len(sc_ciphertext),
            "lc_ciphertext_bytes": len(lc_blob),
            "uploaded_bytes": len(sc_ciphertext) + len(lc_blob),
            "downloaded_bytes": len(downloaded_sc) + len(downloaded_lc),
            "upload_ms": round(upload_ms, 3),
            "download_ms": round(download_ms, 3),
            "validation_ms": round(validation_ms, 3),
            "validator_verdict": verdict,
            "sc_integrity_verified": sc_integrity,
            "result": "PASS" if verdict == "ACCEPT" and sc_integrity else "FAIL",
        }

        os.makedirs(OUTPUT_DIR, exist_ok=True)
        file_exists = os.path.exists(OUTPUT_CSV)

        with open(OUTPUT_CSV, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(result.keys()))
            if not file_exists:
                writer.writeheader()
            writer.writerow(result)

        print("\n========== LSDedup+ MOTO VALIDATION RESULT ==========")
        for name, value in result.items():
            print(f"{name}: {value}")
        print("\nCSV saved to:", OUTPUT_CSV)

        if result["result"] != "PASS":
            raise RuntimeError("Validation benchmark did not pass.")

    finally:
        # Remove only objects created by this run.
        s3.delete_object(Bucket=BUCKET, Key=sc_object)
        s3.delete_object(Bucket=BUCKET, Key=lc_object)


if __name__ == "__main__":
    main()
