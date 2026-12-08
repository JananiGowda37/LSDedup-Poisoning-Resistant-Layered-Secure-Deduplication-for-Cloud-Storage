
import os
import sys
import csv
import time
import hashlib
from datetime import datetime

# =========================================================
# 1. ISOLATED DATABASE, KEYSTORE AND AWS CONFIGURATION
# =========================================================

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)
)))

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

SESSION = datetime.now().strftime("%Y%m%d_%H%M%S")

WORK_DIR = os.path.join(
    ROOT, "database", "aws_full_workflow_" + SESSION
)

INPUT_DIR = os.path.join(WORK_DIR, "input")
os.makedirs(INPUT_DIR, exist_ok=True)

os.environ["AWS_PROFILE"] = "lsdedup-aws"
os.environ["LSDEDUP_STORAGE_BACKEND"] = "s3"
os.environ["LSDEDUP_S3_BUCKET"] = "lsdedup-plus-realcloud-2026"
os.environ["LSDEDUP_S3_REGION"] = "ap-southeast-2"

os.environ["LSDEDUP_S3_PREFIX"] = (
    "lsdedup_plus_full_workflow_" + SESSION
)

os.environ["LSDEDUP_DATABASE_PATH"] = os.path.join(
    WORK_DIR, "benchmark.db"
)

os.environ["LSDEDUP_CLIENT_KEYSTORE"] = os.path.join(
    WORK_DIR, "client_keystore.db"
)

# =========================================================
# 2. IMPORT ACTUAL PROJECT IMPLEMENTATION
# =========================================================

import boto3
import server.storage as storage

from server.database import initialize_database, connect

from server.lsdedup_workflow import (
    process_lsdedup_upload,
    key_manager
)

from server.lc_validation import validate_pending_lc

from server.lifecycle import prune_superseded_sc_objects

from server.download import download_scfile


BUCKET = os.environ["LSDEDUP_S3_BUCKET"]
BASE_PREFIX = os.environ["LSDEDUP_S3_PREFIX"]

s3 = boto3.client(
    "s3",
    region_name=os.environ["LSDEDUP_S3_REGION"]
)

# =========================================================
# 3. HELPER FUNCTIONS
# =========================================================

def sha256_file(path):

    h = hashlib.sha256()

    with open(path, "rb") as f:

        for block in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            h.update(block)

    return h.hexdigest()


def latest_logical_tag():

    conn = connect()

    try:

        row = conn.execute(
            "SELECT file_tag FROM lsdedup_index "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()

        if not row:
            raise RuntimeError(
                "Logical tag not found"
            )

        return row[0]

    finally:
        conn.close()


def active_lc_id(logical_tag):

    conn = connect()

    try:

        row = conn.execute(
            "SELECT physical_id "
            "FROM lsdedup_storage_lifecycle "
            "WHERE logical_tag=? "
            "AND storage_type='LC' "
            "AND lifecycle_state='ACTIVE' "
            "LIMIT 1",
            (logical_tag,)
        ).fetchone()

        return row[0] if row else None

    finally:
        conn.close()


def s3_storage_stats(prefix):

    paginator = s3.get_paginator(
        "list_objects_v2"
    )

    count = 0
    total_bytes = 0

    for page in paginator.paginate(
        Bucket=BUCKET,
        Prefix=prefix + "/"
    ):

        for obj in page.get("Contents", []):

            count += 1
            total_bytes += obj["Size"]

    return count, total_bytes


def timed_upload(
    path,
    user_id,
    threshold,
    plus_mode
):

    start = time.perf_counter()

    result = process_lsdedup_upload(
        file_path=path,
        user_id=user_id,
        threshold=threshold,
        plus_mode=plus_mode,
        validation_quorum=2
    )

    elapsed = (
        time.perf_counter() - start
    ) * 1000

    if not isinstance(result, dict):

        raise RuntimeError(
            "Unexpected upload result: " + str(result)
        )

    if not result.get("success", True):

        raise RuntimeError(
            "Upload failed: " + str(result)
        )

    return elapsed, result


# =========================================================
# 4. COMPLETE EXPERIMENT
# =========================================================

def run_experiment(scheme, size, repetition):

    run_name = f"{scheme}_{size}_{repetition}"

    run_prefix = BASE_PREFIX + "/" + run_name

    # Use a separate S3 prefix for every experiment.
    storage.S3_PREFIX = run_prefix

    original_path = os.path.join(
        INPUT_DIR,
        run_name + ".bin"
    )

    downloaded_path = os.path.join(
        INPUT_DIR,
        run_name + "_downloaded.bin"
    )

    # Generate random test file.
    data = os.urandom(size)

    with open(original_path, "wb") as f:
        f.write(data)

    original_hash = sha256_file(original_path)

    # Four independent owners.
    owners = [
        f"{SESSION}_{run_name}_OWNER_{i}"
        for i in range(1, 5)
    ]

    for owner in owners:
        key_manager.register_user(owner)

    plus_mode = scheme == "LSDedup+"

    upload_times = []

    validation1_ms = 0.0
    validation2_ms = 0.0
    cleanup_ms = 0.0

    print(
        f"\nStarting {run_name} "
        f"({size} bytes)"
    )

    sys.stdout.flush()

    # -----------------------------------------------------
    # Four owners upload identical content.
    # -----------------------------------------------------

    for index, owner in enumerate(owners):

        threshold = 4 if index == 0 else None

        elapsed, result = timed_upload(
            original_path,
            owner,
            threshold,
            plus_mode
        )

        upload_times.append(elapsed)

        print(
            f"  Upload {index + 1}: "
            f"{elapsed:.2f} ms "
            f"| state={result.get('state', 'unknown')}"
        )

        sys.stdout.flush()

        if index == 0:
            logical_tag = latest_logical_tag()

    # -----------------------------------------------------
    # LSDedup+ quorum validation.
    # Original-LSDedup cleanup.
    # -----------------------------------------------------

    if plus_mode:

        print("  Starting quorum validation...")

        start = time.perf_counter()

        vote1 = validate_pending_lc(
            logical_tag,
            owners[0]
        )

        validation1_ms = (
            time.perf_counter() - start
        ) * 1000

        start = time.perf_counter()

        vote2 = validate_pending_lc(
            logical_tag,
            owners[1]
        )

        validation2_ms = (
            time.perf_counter() - start
        ) * 1000

        print("  Validation 1:", vote1)
        print("  Validation 2:", vote2)

        if not isinstance(vote1, dict):
            raise RuntimeError(
                "Unexpected first validation result"
            )

        if not isinstance(vote2, dict):
            raise RuntimeError(
                "Unexpected second validation result"
            )

        if not vote1.get("success"):
            raise RuntimeError(
                "First validation failed: " + str(vote1)
            )

        if not vote2.get("success"):
            raise RuntimeError(
                "Second validation failed: " + str(vote2)
            )

        if vote2.get("status") != "PROMOTED":

            raise RuntimeError(
                "LC was not promoted: " + str(vote2)
            )

    else:

        print(
            "  Starting Original-LSDedup cleanup..."
        )

        start = time.perf_counter()

        cleanup_result = prune_superseded_sc_objects(
            logical_tag
        )

        cleanup_ms = (
            time.perf_counter() - start
        ) * 1000

        print(
            "  Original cleanup:",
            cleanup_result
        )

        if cleanup_result.get("status") != "SUCCESS":

            raise RuntimeError(
                "Original cleanup failed: "
                + str(cleanup_result)
            )

    # -----------------------------------------------------
    # Verify active LC object.
    # -----------------------------------------------------

    lc_id = active_lc_id(logical_tag)

    if not lc_id:

        raise RuntimeError(
            "No ACTIVE LC object found"
        )

    # -----------------------------------------------------
    # Actual download and decryption.
    # -----------------------------------------------------

    start = time.perf_counter()

    downloaded = download_scfile(
        lc_id,
        owners[0],
        downloaded_path
    )

    download_ms = (
        time.perf_counter() - start
    ) * 1000

    if not downloaded:

        raise RuntimeError(
            "LC download/decryption failed"
        )

    downloaded_hash = sha256_file(
        downloaded_path
    )

    integrity = (
        downloaded_hash == original_hash
    )

    if not integrity:

        raise RuntimeError(
            "SHA-256 integrity verification failed"
        )

    # -----------------------------------------------------
    # Measure final S3 storage.
    # -----------------------------------------------------

    object_count, s3_bytes = s3_storage_stats(
        run_prefix
    )

    object_key = f"{run_prefix}/{lc_id}.enc"

    lc_bytes = s3.head_object(
        Bucket=BUCKET,
        Key=object_key
    )["ContentLength"]

    total_upload_ms = sum(upload_times)

    total_validation_ms = (
        validation1_ms + validation2_ms
    )

    total_protocol_ms = (
        total_upload_ms
        + total_validation_ms
        + cleanup_ms
    )

    return {

        "session": SESSION,
        "scheme": scheme,
        "file_size_bytes": size,
        "repetition": repetition,

        "upload_1_ms": round(
            upload_times[0], 3
        ),

        "upload_2_ms": round(
            upload_times[1], 3
        ),

        "upload_3_ms": round(
            upload_times[2], 3
        ),

        "upload_4_ms": round(
            upload_times[3], 3
        ),

        "total_upload_ms": round(
            total_upload_ms, 3
        ),

        "validation_1_ms": round(
            validation1_ms, 3
        ),

        "validation_2_ms": round(
            validation2_ms, 3
        ),

        "cleanup_ms": round(
            cleanup_ms, 3
        ),

        "total_protocol_ms": round(
            total_protocol_ms, 3
        ),

        "download_ms": round(
            download_ms, 3
        ),

        "lc_ciphertext_bytes": lc_bytes,

        "final_s3_object_count": object_count,

        "final_s3_bytes": s3_bytes,

        "integrity": integrity,

        "status": "PASS"
    }


# =========================================================
# 5. FULL AWS BENCHMARK
# =========================================================

def main():

    initialize_database()

    output_dir = os.path.join(
        ROOT,
        "results",
        "evaluation",
        "aws"
    )

    os.makedirs(
        output_dir,
        exist_ok=True
    )

    csv_path = os.path.join(
        output_dir,
        "aws_full_workflow_" + SESSION + ".csv"
    )

    # -----------------------------------------------------
    # FULL EXPERIMENT CONFIGURATION
    # -----------------------------------------------------

    sizes = [
        65536,       # 64 KB
        262144,      # 256 KB
        1048576,     # 1 MB
        4194304      # 4 MB
    ]

    repetitions = [1, 2, 3]

    schemes = [
        "Original-LSDedup",
        "LSDedup+"
    ]

    total_workflows = (
        len(sizes)
        * len(repetitions)
        * len(schemes)
    )

    print("\n======================================")
    print(" AWS REAL-CLOUD FULL WORKFLOW BENCHMARK")
    print("======================================")

    print("Bucket:", BUCKET)
    print("Region:", os.environ["LSDEDUP_S3_REGION"])
    print("Prefix:", BASE_PREFIX)

    print(
        "Database:",
        os.environ["LSDEDUP_DATABASE_PATH"]
    )

    print("CSV:", csv_path)

    print("File sizes:", sizes)
    print("Repetitions:", repetitions)
    print("Schemes:", schemes)

    print("Total workflows:", total_workflows)
    print("Total owner uploads:", total_workflows * 4)

    fieldnames = [
        "session",
        "scheme",
        "file_size_bytes",
        "repetition",

        "upload_1_ms",
        "upload_2_ms",
        "upload_3_ms",
        "upload_4_ms",

        "total_upload_ms",

        "validation_1_ms",
        "validation_2_ms",

        "cleanup_ms",
        "total_protocol_ms",
        "download_ms",

        "lc_ciphertext_bytes",
        "final_s3_object_count",
        "final_s3_bytes",

        "integrity",
        "status"
    ]

    completed = 0
    failed = 0

    with open(
        csv_path,
        "w",
        newline=""
    ) as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for size in sizes:

            for repetition in repetitions:

                for scheme in schemes:

                    try:

                        row = run_experiment(
                            scheme,
                            size,
                            repetition
                        )

                    except Exception as exc:

                        failed += 1

                        row = {
                            "session": SESSION,
                            "scheme": scheme,
                            "file_size_bytes": size,
                            "repetition": repetition,
                            "integrity": False,
                            "status": "ERROR"
                        }

                        print(
                            "\nEXPERIMENT FAILED:",
                            scheme,
                            size,
                            repetition,
                            repr(exc)
                        )

                    else:
                        completed += 1

                    writer.writerow(row)

                    csv_file.flush()

                    print("\n--------------------------------------")

                    print(
                        "RESULT:",
                        scheme,
                        size,
                        "bytes",
                        "repetition",
                        repetition,
                        "=>",
                        row["status"]
                    )

                    print(
                        "Completed:",
                        completed,
                        "/",
                        total_workflows
                    )

                    print(
                        "Failed:",
                        failed
                    )

                    print("--------------------------------------")

    print("\n======================================")
    print(" BENCHMARK FINISHED")
    print("======================================")

    print("Total workflows:", total_workflows)
    print("Passed:", completed)
    print("Failed:", failed)

    print("CSV:", csv_path)

    print(
        "Database:",
        os.environ["LSDEDUP_DATABASE_PATH"]
    )

    print(
        "Keystore:",
        os.environ["LSDEDUP_CLIENT_KEYSTORE"]
    )


if __name__ == "__main__":
    main()
