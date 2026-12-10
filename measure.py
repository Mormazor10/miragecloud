import contextlib
import io
import os
import statistics
import time

import sensor

ROUNDS = 100
sensor.LOG_FILE = os.devnull  # keep test traffic out of the real log
client = sensor.app.test_client()
DECOYS = sensor.DECOYS
finished = {}


def fake_forward(data):
    # The sensor blocks the key before it forwards, so the clock stops here
    finished["time"] = time.perf_counter()
    return "ok"


sensor.forward = fake_forward


def send(key, method="GET", path="/", target=None, body=""):
    sensor.BLOCKED_KEYS.clear()
    headers = {"Authorization": f"AWS4-HMAC-SHA256 Credential={key}/20260101/x"}
    if target:
        headers["X-Amz-Target"] = target
    start = time.perf_counter()
    with contextlib.redirect_stdout(io.StringIO()):
        client.open(path, method=method, headers=headers, data=body)
    return key in sensor.BLOCKED_KEYS, (finished["time"] - start) * 1000


GET_SECRET = "secretsmanager.GetSecretValue"
attacks = [
    dict(key=DECOYS["access_key_id"]),
    dict(key="ATTACKER", path=f"/{DECOYS['bucket']}/{DECOYS['file']}"),
    dict(key="ATTACKER", method="POST", target=GET_SECRET,
         body='{"SecretId": "' + DECOYS["secret_name"] + '"}'),
]
normal = [
    dict(key="EMPLOYEE"),
    dict(key="EMPLOYEE", path="/team-photos/party.jpg"),
    dict(key="EMPLOYEE", method="POST", target=GET_SECRET,
         body='{"SecretId": "dev/app/token"}'),
]

attack_results = [send(**a) for _ in range(ROUNDS) for a in attacks]
normal_results = [send(**n) for _ in range(ROUNDS) for n in normal]
times = [ms for _, ms in attack_results]

print(f"Attacks caught:     {sum(hit for hit, _ in attack_results)}/{len(attack_results)}")
print(f"False alarms:       {sum(hit for hit, _ in normal_results)}/{len(normal_results)}")
print(f"Median block time:  {statistics.median(times):.2f} ms")
print(f"Slowest block time: {max(times):.2f} ms")