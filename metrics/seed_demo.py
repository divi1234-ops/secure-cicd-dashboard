"""Writes fake history so the dashboard has data before the pipeline has run. Delete data/history.json afterwards."""
import json
from datetime import datetime, timedelta, timezone

t0 = datetime.now(timezone.utc) - timedelta(days=6)
d = lambda days: (t0 + timedelta(days=days)).isoformat(timespec="seconds")
F = lambda fp, tool, title, sev, a, fixed: {"tool": tool, "title": title, "severity": sev, "first_seen": d(a),
                                             "last_seen": d(fixed or 6), "fixed_at": d(fixed) if fixed else None}
findings = {
    "1": F("1", "Bandit (SAST)", "B608: Possible SQL injection", "MEDIUM", 0, 3),
    "2": F("2", "Bandit (SAST)", "B201: Flask debug mode enabled", "HIGH", 0, 2),
    "3": F("3", "pip-audit (SCA)", "PYSEC-2023-62 in flask 2.0.1", "HIGH", 0, 4),
    "4": F("4", "Trivy (Container)", "CVE-2023-0001 in openssl", "CRITICAL", 0, None),
    "5": F("5", "Checkov (IaC)", "CKV_AWS_20: S3 bucket is public", "HIGH", 0, 5),
    "6": F("6", "Gitleaks (Secrets)", "AWS key in config.py", "HIGH", 1, 1.5),
    "7": F("7", "Trivy (Container)", "CVE-2024-0002 in libc", "MEDIUM", 1, None),
}
runs = [{"time": d(i), "commit": f"a1b2c{i}", "open": n, "by_severity": {}} for i, n in enumerate([5, 7, 5, 4, 3, 2, 2])]
json.dump({"findings": findings, "runs": runs}, open("data/history.json", "w"), indent=2)
