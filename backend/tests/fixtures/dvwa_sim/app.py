# Simulated DVWA-style vulnerable Flask app
# Known vulnerabilities: SQLi, XSS, Command Injection, Path Traversal

from flask import Flask, request, render_template_string
import sqlite3
import subprocess
import os

app = Flask(__name__)

DB_PATH = "dvwa.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    return conn


# ── CWE-89: SQL Injection ──────────────────────────────
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # VULNERABLE: string concatenation in SQL query
    conn = get_db()
    cursor = conn.execute(
        f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    )
    user = cursor.fetchone()
    if user:
        return "Login successful"
    return "Login failed", 401


# ── CWE-79: Reflected XSS ─────────────────────────────
@app.route("/search")
def search():
    query = request.args.get("q", "")
    # VULNERABLE: unescaped user input in template
    return render_template_string(
        f"<h1>Results for: {query}</h1><p>No results found.</p>"
    )


# ── CWE-78: Command Injection ─────────────────────────
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABLE: user input directly in shell command
    result = subprocess.check_output(
        f"ping -c 1 {host}", shell=True, text=True
    )
    return f"<pre>{result}</pre>"


# ── CWE-22: Path Traversal ────────────────────────────
@app.route("/download")
def download():
    filename = request.args.get("file", "")
    # VULNERABLE: no path sanitization
    filepath = os.path.join("/var/www/files", filename)
    with open(filepath, "r") as f:
        return f.read()


# ── CWE-502: Insecure Deserialization ─────────────────
import pickle
import base64


@app.route("/load_session", methods=["POST"])
def load_session():
    data = request.form.get("session_data", "")
    # VULNERABLE: deserializing untrusted data
    session = pickle.loads(base64.b64decode(data))
    return f"Session loaded: {session}"


# ── CWE-287: Broken Authentication ────────────────────
@app.route("/admin")
def admin_panel():
    # VULNERABLE: no authentication check
    return "<h1>Admin Panel</h1><p>All users data here...</p>"


@app.route("/api/user/<int:user_id>")
def get_user(user_id):
    # VULNERABLE: IDOR — no authorization check
    conn = get_db()
    cursor = conn.execute(f"SELECT * FROM users WHERE id={user_id}")
    user = cursor.fetchone()
    return {"id": user[0], "username": user[1], "email": user[3]}


if __name__ == "__main__":
    app.run(debug=True)  # VULNERABLE: debug mode in production
