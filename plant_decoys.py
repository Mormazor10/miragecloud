import json

import boto3

AWS = {
    "endpoint_url": "http://localhost:5000",
    "region_name": "us-east-1",
    "aws_access_key_id": "test",
    "aws_secret_access_key": "test",
}
USER = "backup-admin"
SECRET = "prod/db/password"
BUCKET = "company-finance-backup"
FILE = "salaries-2026.csv"

iam = boto3.client("iam", **AWS)
secrets = boto3.client("secretsmanager", **AWS)
s3 = boto3.client("s3", **AWS)

# Decoy 1: a user with an access key
iam.create_user(UserName=USER)
key = iam.create_access_key(UserName=USER)["AccessKey"]

# Decoy 2: a fake database password
secrets.create_secret(Name=SECRET, SecretString="not-a-real-password")

# Decoy 3: a fake salary file
s3.create_bucket(Bucket=BUCKET)
s3.put_object(Bucket=BUCKET, Key=FILE, Body="name,salary\nDana Example,10000\n")

# Save the list, so the sensor knows what to watch
decoys = {
    "access_key_id": key["AccessKeyId"],
    "secret_access_key": key["SecretAccessKey"],
    "secret_name": SECRET,
    "bucket": BUCKET,
    "file": FILE,
}
with open("decoys.json", "w") as f:
    json.dump(decoys, f, indent=2)

print("3 decoys planted")