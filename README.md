# Secure CI/CD Pipeline + Security Metrics Dashboard

A GitHub Actions pipeline that scans every push for security issues, plus a Flask dashboard that tracks
whether the findings are actually getting fixed over time.

## Pipeline (Project 1)
| Check | Tool |
|---|---|
| SAST | Bandit |
| SCA | pip-audit |
| Secrets | Gitleaks |
| Container scan | Trivy |
| IaC scan | Checkov |

The build fails if any open finding is HIGH or CRITICAL (`--fail-on HIGH` in the workflow).

## Dashboard (Project 7)
`metrics/collect.py` merges all scanner reports into `data/history.json`, giving each finding a stable
fingerprint, a first-seen date and a fixed date (a finding that stops appearing is marked fixed).
`metrics/dashboard.py` reads that file and shows open vs fixed, severity breakdown, trend and mean time to remediate.

## Run the dashboard locally
    pip install flask
    python metrics/seed_demo.py     # fake demo data
    python metrics/dashboard.py     # http://127.0.0.1:5000
    rm data/history.json            # before the real pipeline runs

## Demo flow (this is your interview story)
1. Push as-is. The app contains planted issues, so the first run fails the gate:
   - `app/app.py`: SQL injection (f-string query), `debug=True`, binds to `0.0.0.0`
   - `app/requirements.txt`: old Flask/Werkzeug/requests with known CVEs
   - `Dockerfile`: old `python:3.8` base image, runs as root
   - `terraform/main.tf`: public S3 bucket, no encryption
2. Optional: add a fake key such as `AWS_KEY = "AKIAIOSFODNN7EXAMPLE"` (or a random 40-character string) on a branch to see Gitleaks fire.
3. Fix them in separate commits:
   - parameterised query: `conn.execute("select * from users where name = ?", (name,))`
   - `debug=False`, bind `127.0.0.1` (use gunicorn in the container)
   - upgrade pinned dependencies to the versions pip-audit suggests
   - `FROM python:3.12-slim` plus a non-root `USER`
   - S3: remove `acl`, add `aws_s3_bucket_public_access_block` and server-side encryption
4. The gate turns green and the dashboard shows findings moving from open to fixed.

## Notes
- pip-audit gives no severity, so those findings are treated as HIGH.
- Checkov's free output often has no severity, so those findings default to MEDIUM.
- To view the live dashboard from CI data, pull the repo (the workflow commits `data/history.json` on `main`)
  and run `python metrics/dashboard.py`.
