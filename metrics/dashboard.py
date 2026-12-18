"""Flask dashboard: open vs fixed findings, severity breakdown, mean time to remediate."""
import json
import os
from datetime import datetime

from flask import Flask, jsonify, render_template

app = Flask(__name__)
HISTORY = os.environ.get("HISTORY_FILE", os.path.join(os.path.dirname(__file__), "..", "data", "history.json"))
ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def compute():
    try:
        with open(HISTORY) as f:
            h = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        h = {"findings": {}, "runs": []}
    findings = list(h["findings"].values())
    open_ = [f for f in findings if not f["fixed_at"]]
    fixed = [f for f in findings if f["fixed_at"]]
    hours = [(datetime.fromisoformat(f["fixed_at"]) - datetime.fromisoformat(f["first_seen"])).total_seconds() / 3600
             for f in fixed]
    return {
        "open": len(open_), "fixed": len(fixed),
        "mttr_hours": round(sum(hours) / len(hours), 1) if hours else None,
        "by_severity": {s: sum(1 for f in open_ if f["severity"] == s) for s in ORDER},
        "open_findings": sorted(open_, key=lambda f: ORDER.index(f["severity"])),
        "runs": h["runs"],
    }


@app.get("/")
def index():
    return render_template("index.html", s=compute())


@app.get("/api/stats")
def api():
    return jsonify(compute())


if __name__ == "__main__":
    app.run(debug=False)
