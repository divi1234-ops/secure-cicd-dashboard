import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/user")
def user():
    name = request.args.get("name", "")
    conn = sqlite3.connect(":memory:")
    conn.execute("create table users(name text)")
    # PLANTED ISSUE: SQL injection (Bandit B608)
    rows = conn.execute(f"select * from users where name = '{name}'").fetchall()
    return jsonify(rows)


if __name__ == "__main__":
    # PLANTED ISSUES: debug mode (B201) and binding to all interfaces (B104)
    app.run(host="0.0.0.0", debug=True)
