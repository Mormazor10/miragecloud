# Project Journal

## Stage 1: Lab setup (2026-12-10)

**What I built:**
A local lab that simulates AWS. Moto runs as the fake cloud on port 5000,
and a short Python script (check.py) connects to it, creates an S3 bucket
and lists it.

**Why I chose a simulated cloud:**
It is free, needs no AWS account, and lets me practice attacks and
detection safely without touching real systems.

**What I learned:**
- boto3 is the Python library used to talk to AWS.
- endpoint_url decides whether my code talks to real AWS or to my lab.
- The server needs its own terminal, because it keeps running.