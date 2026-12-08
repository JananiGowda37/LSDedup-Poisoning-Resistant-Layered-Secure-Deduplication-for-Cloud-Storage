
"""Encrypted-object storage for LSDedup and LSDedup+.

Backends:
    local - local filesystem (default)
    s3    - Amazon S3

Select the backend with LSDEDUP_STORAGE_BACKEND.
"""

import os
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORAGE_FOLDER = os.path.join(BASE_DIR, "storage")

BACKEND = os.getenv("LSDEDUP_STORAGE_BACKEND", "local").strip().lower()

S3_BUCKET = os.getenv("LSDEDUP_S3_BUCKET", "")
S3_REGION = os.getenv("LSDEDUP_S3_REGION", "ap-southeast-2")
S3_PREFIX = os.getenv("LSDEDUP_S3_PREFIX", "objects").strip("/")


def _validate_file_id(file_id):
    if not isinstance(file_id, str) or not file_id:
        raise ValueError("file_id must be a non-empty string")

    if os.path.basename(file_id) != file_id or file_id in (".", ".."):
        raise ValueError("Invalid file_id")


def _object_path(file_id):
    _validate_file_id(file_id)
    return os.path.join(STORAGE_FOLDER, file_id + ".enc")


def _s3_client():
    if not S3_BUCKET:
        raise RuntimeError("LSDEDUP_S3_BUCKET is not configured")

    import boto3

    endpoint_url = os.getenv("LSDEDUP_S3_ENDPOINT_URL") or None

    return boto3.client(
        "s3",
        region_name=S3_REGION,
        endpoint_url=endpoint_url,
    )


def _s3_key(file_id):
    _validate_file_id(file_id)
    return f"{S3_PREFIX}/{file_id}.enc" if S3_PREFIX else f"{file_id}.enc"


def store_file(file_id, ciphertext):
    """Store ciphertext without overwriting an existing object."""
    _validate_file_id(file_id)

    if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
        raise TypeError("ciphertext must be bytes-like")

    payload = bytes(ciphertext)

    if BACKEND == "local":
        os.makedirs(STORAGE_FOLDER, exist_ok=True)
        path = _object_path(file_id)

        try:
            with open(path, "xb") as file:
                file.write(payload)
            return True
        except FileExistsError:
            return False

    if BACKEND == "s3":
        from botocore.exceptions import ClientError

        try:
            _s3_client().put_object(
                Bucket=S3_BUCKET,
                Key=_s3_key(file_id),
                Body=payload,
                IfNoneMatch="*",
                ServerSideEncryption="AES256",
            )
            return True
        except ClientError as exc:
            code = str(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", ""))
            error_code = exc.response.get("Error", {}).get("Code", "")
            if code == "412" or error_code in ("PreconditionFailed", "ConditionalRequestConflict"):
                return False
            raise

    raise RuntimeError(f"Unsupported storage backend: {BACKEND}")


def read_file(file_id):
    """Read encrypted ciphertext from the selected storage backend."""
    _validate_file_id(file_id)

    if BACKEND == "local":
        path = _object_path(file_id)
        with open(path, "rb") as file:
            return file.read()

    if BACKEND == "s3":
        from botocore.exceptions import ClientError

        try:
            response = _s3_client().get_object(
                Bucket=S3_BUCKET,
                Key=_s3_key(file_id),
            )
            return response["Body"].read()
        except ClientError as exc:
            code = str(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", ""))
            if code == "404" or exc.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                raise FileNotFoundError(file_id) from exc
            raise

    raise RuntimeError(f"Unsupported storage backend: {BACKEND}")


def file_exists(file_id):
    """Check whether an encrypted object exists."""
    _validate_file_id(file_id)

    if BACKEND == "local":
        return os.path.isfile(_object_path(file_id))

    if BACKEND == "s3":
        from botocore.exceptions import ClientError

        try:
            _s3_client().head_object(
                Bucket=S3_BUCKET,
                Key=_s3_key(file_id),
            )
            return True
        except ClientError as exc:
            code = str(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", ""))
            if code == "404" or exc.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                return False
            raise

    raise RuntimeError(f"Unsupported storage backend: {BACKEND}")


def delete_file(file_id):
    """Delete an encrypted object from the selected storage backend."""
    _validate_file_id(file_id)

    if BACKEND == "local":
        path = _object_path(file_id)
        if not os.path.isfile(path):
            return False
        os.remove(path)
        return True

    if BACKEND == "s3":
        existed = file_exists(file_id)
        if not existed:
            return False

        _s3_client().delete_object(
            Bucket=S3_BUCKET,
            Key=_s3_key(file_id),
        )
        return True

    raise RuntimeError(f"Unsupported storage backend: {BACKEND}")
