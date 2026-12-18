"""Normalise scanner reports, track findings over time, and enforce the severity gate."""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def sev(value, default="MEDIUM"):
    value = (value or default).upper()
    return value if value in ORDER else default


def parse_bandit(d):
    for r in (d or {}).get("results", []):
        yield {"fp": f"bandit|{r['test_id']}|{r['filename']}", "tool": "Bandit (SAST)",
               "title": f"{r['test_id']}: {r['issue_text']}", "severity": sev(r.get("issue_severity"))}


def parse_pip_audit(d):
    # pip-audit reports no severity, so vulnerable packages are conservatively treated as HIGH.
    for dep in (d or {}).get("dependencies", []):
        for v in dep.get("vulns", []):
            yield {"fp": f"pip-audit|{v['id']}|{dep['name']}", "tool": "pip-audit (SCA)",
                   "title": f"{v['id']} in {dep['name']} {dep.get('version', '')}", "severity": "HIGH"}


def parse_gitleaks(d):
    for r in d or []:
        yield {"fp": f"gitleaks|{r.get('RuleID')}|{r.get('File')}", "tool": "Gitleaks (Secrets)",
               "title": f"{r.get('Description', 'Secret')} in {r.get('File')}", "severity": "HIGH"}


def parse_trivy(d):
    for res in (d or {}).get("Results", []):
        for v in res.get("Vulnerabilities") or []:
            yield {"fp": f"trivy|{v['VulnerabilityID']}|{v['PkgName']}", "tool": "Trivy (Container)",
                   "title": f"{v['VulnerabilityID']} in {v['PkgName']} {v.get('InstalledVersion', '')}",
                   "severity": sev(v.get("Severity"))}


def parse_checkov(d):
    for item in d if isinstance(d, list) else [d or {}]:
        for c in item.get("results", {}).get("failed_checks", []):
            yield {"fp": f"checkov|{c['check_id']}|{c['resource']}|{c['file_path']}", "tool": "Checkov (IaC)",
                   "title": f"{c['check_id']}: {c['check_name']} ({c['resource']})", "severity": sev(c.get("severity"))}


PARSERS = {"bandit.json": parse_bandit, "pip-audit.json": parse_pip_audit, "gitleaks.json": parse_gitleaks,
           "trivy.json": parse_trivy, "results_json.json": parse_checkov}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default="reports")
    ap.add_argument("--history", default="data/history.json")
    ap.add_argument("--fail-on", default="HIGH", choices=ORDER)
    a = ap.parse_args()

    current = {}
    for fname, parser in PARSERS.items():
        for f in parser(load(os.path.join(a.reports, fname))):
            current[f["fp"]] = f

    hist = load(a.history) or {"findings": {}, "runs": []}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    for fp, f in current.items():
        old = hist["findings"].get(fp)
        if old is None:
            hist["findings"][fp] = {**f, "first_seen": now, "last_seen": now, "fixed_at": None}
        else:
            old.update(severity=f["severity"], last_seen=now, fixed_at=None)
    for fp, old in hist["findings"].items():
        if fp not in current and old["fixed_at"] is None:
            old["fixed_at"] = now  # no longer reported, so it was fixed

    by_sev = {s: 0 for s in ORDER}
    for f in current.values():
        by_sev[f["severity"]] += 1
    hist["runs"].append({"time": now, "commit": os.environ.get("GITHUB_SHA", "local")[:7],
                         "open": len(current), "by_severity": by_sev})

    os.makedirs(os.path.dirname(a.history) or ".", exist_ok=True)
    with open(a.history, "w") as f:
        json.dump(hist, f, indent=2)

    blocking = [f for f in current.values() if ORDER.index(f["severity"]) >= ORDER.index(a.fail_on)]
    print(f"Open findings: {len(current)} | by severity: {by_sev}")
    if blocking:
        print(f"GATE FAILED: {len(blocking)} finding(s) at {a.fail_on} or above")
        for f in blocking[:20]:
            print(f"  [{f['severity']}] {f['tool']}: {f['title']}")
        return 1
    print("Gate passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
