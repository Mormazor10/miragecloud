# MirageCloud

**A cloud deception lab that plants fake AWS credentials and data, detects the first touch, and blocks the attacker automatically.**

![MirageCloud dashboard](dashboard.png)

## The idea

Stolen cloud keys are hard to spot, because the attacker looks like a normal user.
MirageCloud plants decoys that no real user needs. Any access to one is a strong sign of an attack.

## How it works

1. `plant_decoys.py` creates a fake access key, database secret and salary file.
2. `sensor.py` sits in front of the cloud and logs every request.
3. On the first decoy touch, it raises an alert and blocks the key.
4. `dashboard.py` shows the attack live, mapped to MITRE ATT&CK.

See the diagram in [ARCHITECTURE.md](ARCHITECTURE.md).

## Results

| Test | Result |
|---|---|
| Decoy touches caught | 300 / 300 |
| False alarms on normal requests | 0 / 300 |
| Median time to block | 0.22 ms |
| Attack steps that succeeded, before and after blocking | 4 of 4, then 1 of 4 |

Measured with `measure.py` on scripted traffic inside the lab, without network time.

## MITRE ATT&CK coverage

| Attacker action | Technique |
|---|---|
| Checks whose key it is | T1087.004 Cloud Account Discovery |
| Lists storage buckets | T1580 Cloud Infrastructure Discovery |
| Downloads the salary file | T1530 Data from Cloud Storage |
| Reads the database secret | T1555.006 Cloud Secrets Management Stores |

## Run it

```bash
pip install -r requirements.txt
moto_server -p 5000        # terminal 1: simulated AWS
python plant_decoys.py     # terminal 2: run once
python sensor.py           # terminal 2: keep running
python dashboard.py        # terminal 3: open port 3000
python attack.py           # terminal 4: simulated attack
```

## Limitations and next steps

- The cloud is simulated with Moto. Nothing here runs on a real AWS account.
- Blocked keys are kept in memory and reset when the sensor restarts.
- The sensor does not verify request signatures, so a forged request could get a real key blocked.
- Next: deploy to AWS with Terraform, CloudTrail and EventBridge.

## Built with

Python, Flask, boto3, Moto