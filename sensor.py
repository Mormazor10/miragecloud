import json
import re
from datetime import datetime, timezone

import requests
from flask import Flask, Response, request

CLOUD = "http://localhost:5000"
LOG_FILE = "events.jsonl"

app = Flask(__name__, static_folder=None)
with open("decoys.json") as f:
    DECOYS = json.load(f)

BLOCKED_KEYS = set()


def get_key_id():
    # Every signed AWS request contains the ID of the key that was used
    auth = request.headers.get("Authorization", "")
    match = re.search(r"Credential=([^/]+)/", auth)
    return match.group(1) if match else "unknown"


def get_action(body):
    target = request.headers.get("X-Amz-Target")
    if target:
        return target.split(".")[-1]
    match = re.search(r"(?:^|&)Action=(\w+)", body)
    if match:
        return match.group(1)
    return f"{request.method} {request.path}"


def find_decoys(key_id, body):
    touched = []
    if key_id == DECOYS["access_key_id"]:
        touched.append("access key")
    if DECOYS["secret_name"] in body:
        touched.append("database secret")
    if request.path.split("/")[1] == DECOYS["bucket"]:
        touched.append("salary bucket")
    return touched


def forward(data):
    skip = {"connection", "expect", "transfer-encoding"}
    headers = {k: v for k, v in request.headers if k.lower() not in skip}
    reply = requests.request(
        request.method,
        CLOUD + request.environ["RAW_URI"],
        headers=headers,
        data=data,
        allow_redirects=False,
        stream=True,
        timeout=30,
    )
    content = reply.raw.read(decode_content=False)
    out = [(k, v) for k, v in reply.headers.items() if k.lower() not in skip]
    return Response(content, reply.status_code, out)


def deny(body):
    # Answer in the same format that AWS uses for each type of service
    if request.headers.get("X-Amz-Target"):
        reply = json.dumps({"__type": "AccessDeniedException", "message": "Access Denied"})
        return Response(reply, 403, content_type="application/x-amz-json-1.1")
    reply = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"
    if "Action=" in body:
        reply = f"<ErrorResponse>{reply}</ErrorResponse>"
    return Response(reply, 403, content_type="application/xml")


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "HEAD"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "HEAD"])
def sensor(path):
    data = request.get_data()
    body = data.decode("utf-8", errors="ignore")
    key_id = get_key_id()
    blocked = key_id in BLOCKED_KEYS
    event = {
        "time": datetime.now(timezone.utc).isoformat(),
        "source_ip": request.remote_addr,
        "key_id": key_id,
        "action": get_action(body),
        "decoys": find_decoys(key_id, body),
        "status": "blocked" if blocked else "allowed",
    }
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")
    if blocked:
        print(f"BLOCKED! {event['action']}", flush=True)
        return deny(body)
    if event["decoys"]:
        print(f"ALERT! {event['action']} touched: {', '.join(event['decoys'])}", flush=True)
        BLOCKED_KEYS.add(key_id)
        print(f"RESPONSE: key {key_id} is now blocked", flush=True)
    return forward(data)


if __name__ == "__main__":
    print("Mirage sensor is watching on port 4000")
    app.run(port=4000)