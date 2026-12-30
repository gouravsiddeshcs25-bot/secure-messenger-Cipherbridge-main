"""
Run by start.sh only when the database restore fails. Prints WHY the bucket can't be read, never a key or a secret.
Bucket names are not secrets, so the names this account can see are printed to help spot a typo.
"""
import os

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError


def shape(name, value, show_length=True):
    v = value or ""
    has_quotes = bool(v) and (v[0] in "\"'" or v[-1] in "\"'")
    length = f" length={len(v)}" if show_length else ""
    print(f"[diag] {name}: set={bool(v)}{length} quotes={has_quotes} spaces_at_ends={v != v.strip()}")


def call(label, fn):
    try:
        result = fn()
        print(f"[diag] OK   {label}" + (f" -> {result}" if result is not None else ""))
    except ClientError as e:
        err = e.response.get("Error", {})
        print(f"[diag] FAIL {label}: HTTP {e.response.get('ResponseMetadata', {}).get('HTTPStatusCode')} {err.get('Code')}")
    except BotoCoreError as e:
        print(f"[diag] FAIL {label}: {type(e).__name__}")


bucket = os.environ.get("S3_BUCKET", "")
endpoint = os.environ.get("AWS_ENDPOINT_URL_S3", "")
shape("S3_BUCKET", bucket)
shape("AWS_ENDPOINT_URL_S3", endpoint)
shape("AWS_ACCESS_KEY_ID", os.environ.get("AWS_ACCESS_KEY_ID"), show_length=False)
shape("AWS_SECRET_ACCESS_KEY", os.environ.get("AWS_SECRET_ACCESS_KEY"), show_length=False)
print(f"[diag] endpoint starts with https://: {endpoint.startswith('https://')}  region: {os.environ.get('AWS_REGION')}")

s3 = boto3.client("s3", endpoint_url=endpoint.strip().strip('"').strip("'") or None,
                  region_name=os.environ.get("AWS_REGION", "us-east-2"), config=Config(s3={"addressing_style": "path"}))
call("list buckets", lambda: [b["Name"] for b in s3.list_buckets().get("Buckets", [])])
call("head bucket", lambda: s3.head_bucket(Bucket=bucket) and None)
call("list existing-or-empty prefix", lambda: s3.list_objects_v2(Bucket=bucket, Prefix="db-backup/").get("KeyCount"))
call("list empty prefix with delimiter (what Litestream does)",
     lambda: s3.list_objects_v2(Bucket=bucket, Prefix="db-backup/generations/", Delimiter="/").get("KeyCount"))
