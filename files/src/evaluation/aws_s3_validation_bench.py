
"""
LSDedup+ AWS S3 Validation Benchmark
Tests client-side LC validation using real AWS S3 storage.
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


BUCKET = "lsdedup-plus-realcloud-2026"
REGION = "ap-southeast-2"

OUTPUT_DIR = os.path.join(
    BASE_DIR, "results", "evaluation", "aws"
)
OUTPUT_CSV = os.path.join(
    OUTPUT_DIR, "aws_s3_validation.csv"
)


def milliseconds(start):
    return (time.perf_counter() - start) * 1000.0


def main():

    # Uses AWS CLI configured credentials.
    s3 = boto3.client("s3", region_name=REGION)

    print("Checking AWS S3 bucket access...")
    s3.get_bucket_location(Bucket=BUCKET)

    user_id = "aws_validator_" + uuid.uuid4().hex[:8]
    sc_id = uuid.uuid4().hex
    prefix = "lsdedup-plus-validation/" + uuid.uuid4().hex

    data = os.urandom(1024 * 1024)  # 1 MiB

    objects_to_delete = []

    try:
        # 1. Generate SC ciphertext and retain key locally.
        key, nonce, auth_tag, sc_ciphertext = encrypt_scfile(data)
        put_sc_key(user_id, sc_id, key, nonce, auth_tag)

        # 2. Generate authenticated LC ciphertext.
        lc_id = lc_object_id(data)
        lc_blob = encrypt_lcfile_ace(data)

        sc_object = prefix + "/" + sc_id + ".enc"
        lc_object = prefix + "/" + lc_id + ".enc"

        # Track objects before upload for safe cleanup.
        objects_to_delete.extend([sc_object, lc_object])

        # 3. Upload ciphertext to real AWS S3.
        upload_start = time.perf_counter()

        s3.put_object(
            Bucket=BUCKET, Key=sc_object, Body=sc_ciphertext
        )
        s3.put_object(
            Bucket=BUCKET, Key=lc_object, Body=lc_blob
        )

        upload_ms = milliseconds(upload_start)

        # 4. Download ciphertext from AWS S3.
        download_start = time.perf_counter()

        downloaded_sc = s3.get_object(
            Bucket=BUCKET, Key=sc_object
        )["Body"].read()

        downloaded_lc = s3.get_object(
            Bucket=BUCKET, Key=lc_object
        )["Body"].read()

        download_ms = milliseconds(download_start)

        # 5. Run actual LSDedup+ client-side validation.
        material = {
            "lc_id": lc_id,
            "blob": downloaded_lc,
            "sc_id": sc_id,
            "sc_ciphertext": downloaded_sc,
        }

        validation_start = time.perf_counter()
        verdict = check_pending_lc(user_id, material)
        validation_ms = milliseconds(validation_start)

        # 6. Independently verify downloaded SC ciphertext.
        recovered = decrypt_scfile(
            key, nonce, auth_tag, downloaded_sc
        )
        sc_integrity = recovered == data

        result = {
            "storage": "Real AWS S3",
            "region": REGION,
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
            "result": (
                "PASS"
                if verdict == "ACCEPT" and sc_integrity
                else "FAIL"
            ),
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

        print("\n========== LSDedup+ AWS S3 RESULT ==========")
        for name, value in result.items():
            print(f"{name}: {value}")

        print("\nCSV saved to:", OUTPUT_CSV)

        if result["result"] != "PASS":
            raise RuntimeError("AWS validation benchmark failed.")

    finally:
        # Delete only objects created by this benchmark run.
        for object_key in objects_to_delete:
            try:
                s3.delete_object(
                    Bucket=BUCKET, Key=object_key
                )
                print("Cleaned up:", object_key)
            except Exception as exc:
                print("WARNING: Cleanup failed:", object_key, exc)


if __name__ == "__main__":
    main()
