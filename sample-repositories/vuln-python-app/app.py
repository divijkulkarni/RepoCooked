"""Intentionally vulnerable sample Flask application for CodeGuard AI testing.

DO NOT DEPLOY THIS CODE. Every vulnerability and secret value below is synthetic.
"""

import hashlib
import os
import pickle
import sqlite3
import subprocess
import yaml
from flask import Flask, request

app = Flask(__name__)

# Synthetic test credential (NOT a real provider key)
API_SECRET_TOKEN = "CODEGUARD_SYNTH_SECRET_do_not_use_in_prod_98765"  # nosec (intentional test case)
DB_PASSWORD = "dev-insecure-hardcoded-password-12345"  # intentional Bandit B105/B106 test case


def init_database():
    conn = sqlite3.connect("/tmp/codeguard_demo.db")
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.close()


@app.route("/user")
def get_user():
    username = request.args.get("name", "")
    conn = sqlite3.connect("/tmp/codeguard_demo.db")
    cur = conn.cursor()
    # Intentional SQL Injection (CWE-89)
    query = f"SELECT id, name FROM users WHERE name = '{username}'"
    cur.execute(query)
    rows = cur.fetchall()
    conn.close()
    return {"users": rows}


@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    # Intentional OS Command Injection (CWE-78)
    result = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return {"output": result.decode("utf-8", errors="ignore")}


@app.route("/load")
def load_session():
    raw = request.data
    # Intentional Unsafe Deserialization (CWE-502)
    obj = pickle.loads(raw)
    return {"loaded": str(obj)}


@app.route("/config", methods=["POST"])
def parse_config():
    # Intentional Unsafe YAML Load (CWE-502)
    data = yaml.load(request.get_data(as_text=True))
    return {"config": data}


def hash_password_weak(password: str) -> str:
    # Intentional Weak Hash (CWE-328)
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def run_dynamic(expr: str):
    # Intentional Code Injection (CWE-94)
    return eval(expr)
