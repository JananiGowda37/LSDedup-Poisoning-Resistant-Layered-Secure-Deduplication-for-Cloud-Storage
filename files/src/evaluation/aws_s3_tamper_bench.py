
"""
LSDedup+ AWS S3 Tamper-Resistance Benchmark
Expected outcome: modified LC ciphertext is REJECTED.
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
from client.ce_keystore import put_sc_key
from client.lc_validator import check_pending_lc


BUCKET = "lsdedup-plus-realcloud-2026"
REGION = "ap-southeast-2"

OUTPUT_DIR = os.path.join(
    BASE_DIR, "results", "evaluation", "aws"
)
OUTPUT_CSV = os.path.join(
    OUTPUT_DIR, "aws_s3_tamper.csv"
)


def milliseconds(start):
    return (time.perf_counter() - start) * 1000.0


def main():

    s3 = boto3.client("s3", region_name=REGION)

    print("Checking AWS S3 bucket access...")
    s3.get_bucket_location(Bucket=BUCKET)

    user_id = "aws_tamper_" + uuid.uuid4().hex[:8]
    sc_id = uuid.uuid4().hex
    prefix = "lsdedup-plus-tamper/" + uuid.uuid4().hex

    data = os.urandom(1024 * 1024)

    objects_to_delete = []

    try:
        # 1. Create SC ciphertext and store its key locally.
        key, nonce, auth_tag, sc_ciphertext = encrypt_scfile(data)
        put_sc_key(user_id, sc_id, key, nonce, auth_tag)

        # 2. Create authenticated LC ciphertext.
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

        # 4. Download ciphertext from AWS S3.
        download_start = time.perf_counter()

        downloaded_sc = s3.get_object(
            Bucket=BUCKET, Key=sc_object
        )["Body"].read()

        downloaded_lc = bytearray(
            s3.get_object(
                Bucket=BUCKET, Key=lc_object
            )["Body"].read()
        )

        download_ms = milliseconds(download_start)

        # 5. Tamper with one byte of LC ciphertext.
        downloaded_lc[-1] ^= 0x01

        # 6. Run actual client-side validation.
        material = {
            "lc_id": lc_id,
            "blob": bytes(downloaded_lc),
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
            "downloaded_bytes": len(downloaded_sc) + len(lc_blob),
            "upload_ms": round(upload_ms, 3),
            "download_ms": round(download_ms, 3),
            "validation_ms": round(validation_ms, 3),
            "tampering": "One byte modified in downloaded LC ciphertext",
            "validator_verdict": verdict,
            "result": "PASS" if verdict == "REJECT" else "FAIL",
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

        print("\n========== LSDedup+ AWS TAMPER RESULT ==========")

        for name, value in result.items():
            print(f"{name}: {value}")

        print("\nCSV saved to:", OUTPUT_CSV)

        if result["result"] != "PASS":
            raise RuntimeError("Tamper-resistance test failed.")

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
