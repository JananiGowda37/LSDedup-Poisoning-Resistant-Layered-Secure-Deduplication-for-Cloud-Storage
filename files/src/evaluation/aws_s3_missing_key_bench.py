
"""
LSDedup+ AWS S3 Missing-Key Benchmark
Expected outcome: validator returns None when SC key is unavailable.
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

from client.encryption import encrypt_scfile
from client.convergent_encryption import (
    encrypt_lcfile_ace,
    lc_object_id,
)
from client.lc_validator import check_pending_lc


BUCKET = "lsdedup-plus-realcloud-2026"
REGION = "ap-southeast-2"

OUTPUT_DIR = os.path.join(
    BASE_DIR, "results", "evaluation", "aws"
)
OUTPUT_CSV = os.path.join(
    OUTPUT_DIR, "aws_s3_missing_key.csv"
)


def milliseconds(start):
    return (time.perf_counter() - start) * 1000.0


def main():

    s3 = boto3.client("s3", region_name=REGION)

    print("Checking AWS S3 bucket access...")
    s3.get_bucket_location(Bucket=BUCKET)

    # Unique user and SC ID; deliberately do not save the key.
    user_id = "aws_missing_key_" + uuid.uuid4().hex[:8]
    sc_id = uuid.uuid4().hex
    prefix = "lsdedup-plus-missing-key/" + uuid.uuid4().hex

    data = os.urandom(1024 * 1024)

    objects_to_delete = []

    try:
        # 1. Generate SC ciphertext but DO NOT store its key.
        key, nonce, auth_tag, sc_ciphertext = encrypt_scfile(data)

        # 2. Generate authenticated LC ciphertext.
        lc_id = lc_object_id(data)
        lc_blob = encrypt_lcfile_ace(data)

        sc_object = prefix + "/" + sc_id + ".enc"
        lc_object = prefix + "/" + lc_id + ".enc"

        objects_to_delete.extend([sc_object, lc_object])

        # 3. Upload both ciphertexts to real AWS S3.
        upload_start = time.perf_counter()

        s3.put_object(
            Bucket=BUCKET, Key=sc_object, Body=sc_ciphertext
        )
        s3.put_object(
            Bucket=BUCKET, Key=lc_object, Body=lc_blob
        )

        upload_ms = milliseconds(upload_start)

        # 4. Download both ciphertexts.
        download_start = time.perf_counter()

        downloaded_sc = s3.get_object(
            Bucket=BUCKET, Key=sc_object
        )["Body"].read()

        downloaded_lc = s3.get_object(
            Bucket=BUCKET, Key=lc_object
        )["Body"].read()

        download_ms = milliseconds(download_start)

        # 5. Run actual client-side validation.
        # No SC key exists for this unique user_id and sc_id.
        material = {
            "lc_id": lc_id,
            "blob": downloaded_lc,
            "sc_id": sc_id,
            "sc_ciphertext": downloaded_sc,
        }

        validation_start = time.perf_counter()
        verdict = check_pending_lc(user_id, material)
        validation_ms = milliseconds(validation_start)

        result = {
            "storage": "Real AWS S3",
            "region": REGION,
            "file_size_bytes": len(data),
            "uploaded_bytes": len(sc_ciphertext) + len(lc_blob),
            "downloaded_bytes": len(downloaded_sc) + len(downloaded_lc),
            "upload_ms": round(upload_ms, 3),
            "download_ms": round(download_ms, 3),
            "validation_ms": round(validation_ms, 3),
            "key_available_to_validator": False,
            "validator_verdict": verdict,
            "result": "PASS" if verdict is None else "FAIL",
        }

        os.makedirs(OUTPUT_DIR, exist_ok=True)
        file_exists = os.path.exists(OUTPUT_CSV)

        with open(
            OUTPUT_CSV, "a", newline="", encoding="utf-8"
        ) as f:
            writer = csv.DictWriter(
                f, fieldnames=list(result.keys())
            )
            if not file_exists:
                writer.writeheader()
            writer.writerow(result)

        print("\n========== LSDedup+ AWS MISSING-KEY RESULT ==========")

        for name, value in result.items():
            print(f"{name}: {value}")

        print("\nCSV saved to:", OUTPUT_CSV)

        if result["result"] != "PASS":
            raise RuntimeError("Missing-key benchmark failed.")

    finally:
        # Delete only objects created by this run.
        for object_key in objects_to_delete:
            try:
                s3.delete_object(Bucket=BUCKET, Key=object_key)
                print("Cleaned up:", object_key)
            except Exception as exc:
                print("WARNING: Cleanup failed:", object_key, exc)


if __name__ == "__main__":
    main()
