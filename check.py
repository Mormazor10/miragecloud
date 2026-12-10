import boto3

s3 = boto3.client(
    "s3",
    endpoint_url="http://localhost:5000",
    region_name="us-east-1",
    aws_access_key_id="test",
    aws_secret_access_key="test",
)
s3.create_bucket(Bucket="mirage-test")
print([b["Name"] for b in s3.list_buckets()["Buckets"]])