"""
Check that an S3-compatible bucket (Neon Object Storage, Floci, AWS) accepts what our app needs.

Run it yourself, pointing at a file with the storage keys (for example the Notepad file you saved OUTSIDE the project):

    python scripts\\check_s3.py C:\\Users\\harsh\\neon-keys.txt

It reads lines like  AWS_ENDPOINT_URL_S3="https://..."  and never prints a key or a secret.
It writes, reads and deletes one tiny test object under "selftest/" and changes nothing else.
"""
import os
import sys


def load_env_file(path):
    for line in open(path, encoding="utf-8-sig"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ[key.strip()] = value.strip().strip('"').strip("'")


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python scripts\\check_s3.py <path to the file with the storage keys>")
    load_env_file(sys.argv[1])
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError

    endpoint = os.environ.get("AWS_ENDPOINT_URL_S3") or os.environ.get("S3_ENDPOINT_URL")
    bucket = os.environ.get("S3_BUCKET") or os.environ.get("AWS_S3_BUCKET") or os.environ.get("BUCKET")
    print("endpoint set:", bool(endpoint), "| key id set:", bool(os.environ.get("AWS_ACCESS_KEY_ID")),
          "| secret set:", bool(os.environ.get("AWS_SECRET_ACCESS_KEY")), "| bucket name set:", bool(bucket))
    if not (endpoint and bucket):
        sys.exit("Missing the endpoint or the bucket name in that file. Add a line  S3_BUCKET=<bucket name>  and run again.")

    s3 = boto3.client("s3", endpoint_url=endpoint, region_name=os.environ.get("AWS_REGION", "us-east-2"),
                      config=Config(s3={"addressing_style": "path"}))
    steps = [
        ("head bucket", lambda: s3.head_bucket(Bucket=bucket)),
        ("put object", lambda: s3.put_object(Bucket=bucket, Key="selftest/hello.bin", Body=b"ciphertext-like bytes")),
        ("get object", lambda: s3.get_object(Bucket=bucket, Key="selftest/hello.bin")["Body"].read()),
        ("list objects", lambda: s3.list_objects_v2(Bucket=bucket, Prefix="selftest/").get("KeyCount")),
        ("delete object", lambda: s3.delete_object(Bucket=bucket, Key="selftest/hello.bin")),
    ]
    for name, call in steps:
        try:
            result = call()
            print(f"OK    {name}" + (f" -> {result!r}" if name in ("get object", "list objects") else ""))
        except ClientError as e:
            print(f"FAIL  {name}: {e.response.get('Error', {}).get('Code')}")
            sys.exit(1)
    print("All good: the bucket accepts the calls our app makes.")


if __name__ == "__main__":
    main()
