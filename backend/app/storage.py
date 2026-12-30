"""
Where encrypted file attachments are kept (step 11). The app encrypts every file before upload,
so whatever is stored here is already ciphertext. The server never has the file key.

Two backends, chosen by FILE_STORAGE in secrets/.env:
- "local" (default): files in backend/data/blobs/ (git-ignored), next to the database.
- "s3": an S3 bucket. For development this is Floci, a local AWS emulator (S3_ENDPOINT_URL=http://localhost:4566);
  later the real AWS free tier by changing only the endpoint and credentials.
"""

import os
import re

from .database import DB_PATH

# Next to the database (backend/data/blobs by default; a temp folder when tests set MESSENGER_DB_PATH).
_BLOB_DIR = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "blobs")
_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


class LocalStorage:
    def __init__(self, folder: str = _BLOB_DIR):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)

    def _path(self, file_id: str) -> str:
        if not _SAFE_ID.match(file_id):          # ids are ours, but never let one become "../something"
            raise ValueError("bad file id")
        return os.path.join(self.folder, file_id + ".bin")

    def put(self, file_id: str, data: bytes):
        with open(self._path(file_id), "wb") as f:
            f.write(data)

    def get(self, file_id: str) -> bytes:
        with open(self._path(file_id), "rb") as f:
            return f.read()

    def delete(self, file_id: str):
        try:
            os.remove(self._path(file_id))
        except FileNotFoundError:
            pass


class S3Storage:
    """An S3 bucket. With S3_ENDPOINT_URL=http://localhost:4566 this is Floci (AWS emulator on this laptop, in Docker);
    without it, real AWS. Credentials come from the usual AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY variables
    (Floci accepts any values, e.g. "test"). Objects are already ciphertext; S3 never sees a file key."""

    def __init__(self):
        import boto3                       # only needed when FILE_STORAGE=s3
        self.bucket = os.environ.get("S3_BUCKET", "secure-messenger-files")
        self.client = boto3.client(
            "s3",
            endpoint_url=os.environ.get("S3_ENDPOINT_URL") or None,
            region_name=os.environ.get("AWS_REGION", "us-east-1"),
        )
        # The bucket is checked on the first file upload/download, not here: if Floci (or the network) is down, the
        # server still starts and chats keep working; only file routes fail until storage is back.
        self._ready = False

    def _ensure_bucket(self):
        if self._ready:
            return
        from botocore.exceptions import ClientError
        try:
            self.client.head_bucket(Bucket=self.bucket)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") not in ("404", "NoSuchBucket", "NotFound"):
                raise                      # wrong credentials, no permission: say so instead of hiding it
            self.client.create_bucket(Bucket=self.bucket)
            try:                           # real AWS: never public, encrypted at rest (on top of our own encryption)
                self.client.put_public_access_block(Bucket=self.bucket, PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
                self.client.put_bucket_encryption(Bucket=self.bucket, ServerSideEncryptionConfiguration={
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
            except ClientError:
                pass                       # an emulator may not support these settings
        self._ready = True

    def _key(self, file_id: str) -> str:
        if not _SAFE_ID.match(file_id):
            raise ValueError("bad file id")
        return "files/" + file_id + ".bin"

    def put(self, file_id: str, data: bytes):
        self._ensure_bucket()
        self.client.put_object(Bucket=self.bucket, Key=self._key(file_id), Body=data,
                               ContentType="application/octet-stream")

    def get(self, file_id: str) -> bytes:
        from botocore.exceptions import ClientError
        self._ensure_bucket()
        try:
            return self.client.get_object(Bucket=self.bucket, Key=self._key(file_id))["Body"].read()
        except ClientError:
            raise FileNotFoundError(file_id)

    def delete(self, file_id: str):
        self.client.delete_object(Bucket=self.bucket, Key=self._key(file_id))


def make_storage():
    # An empty value (FILE_STORAGE= copied from .env.example) means the default: local disk.
    kind = (os.environ.get("FILE_STORAGE") or "local").strip().lower()
    if kind == "local":
        return LocalStorage()
    if kind == "s3":
        return S3Storage()
    raise RuntimeError(f"FILE_STORAGE={kind!r} is not supported (use 'local' or 's3')")
