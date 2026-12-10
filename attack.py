import json

import boto3
from botocore.exceptions import ClientError

# Simulated attack. It only talks to our own lab, through the sensor.
with open("decoys.json") as f:
    stolen = json.load(f)

LAB = {
    "endpoint_url": "http://localhost:4000",
    "region_name": "us-east-1",
    "aws_access_key_id": stolen["access_key_id"],
    "aws_secret_access_key": stolen["secret_access_key"],
}
sts = boto3.client("sts", **LAB)
s3 = boto3.client("s3", **LAB)
secrets = boto3.client("secretsmanager", **LAB)


def attempt(name, action):
    try:
        action()
        print(f"[+] {name}: success")
    except ClientError as e:
        print(f"[-] {name}: blocked ({e.response['Error']['Code']})")


attempt("Who am I?", lambda: sts.get_caller_identity())
attempt("List buckets", lambda: s3.list_buckets())
attempt("Steal salary file", lambda: s3.get_object(Bucket=stolen["bucket"], Key=stolen["file"]))
attempt("Steal DB password", lambda: secrets.get_secret_value(SecretId=stolen["secret_name"]))