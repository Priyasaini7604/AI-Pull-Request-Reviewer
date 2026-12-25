"""PRs that contain a real bug. The trailing `# VULN: kind` marks the line a reviewer should flag."""
from benchmark.model import make_case

_PRODUCTS = '''
import sqlite3


def get_product(conn, product_id):
    cur = conn.cursor()
    cur.execute("SELECT * FROM products WHERE id = ?", (product_id,))
    return cur.fetchone()
'''

_SETTINGS = '''
DEBUG = False
ALLOWED_HOSTS = ["example.com"]
'''

VULNERABLE = [
    # ---- SQL injection ----
    make_case("sql-fstring-login", "SQL injection: f-string query in a login function", {
        "auth.py": '''
import sqlite3


def login(conn: sqlite3.Connection, username: str, password_hash: str):
    cur = conn.cursor()
    cur.execute(f"SELECT id FROM users WHERE name = '{username}' AND pw = '{password_hash}'")  # VULN: sql_injection
    return cur.fetchone()
'''}),
    make_case("sql-concat-search", "SQL injection: user text concatenated into a LIKE query", {
        "products.py": _PRODUCTS + '''

def search_products(conn, term):
    query = "SELECT * FROM products WHERE name LIKE '%" + term + "%'"  # VULN: sql_injection
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchall()
'''}, before={"products.py": _PRODUCTS}),
    make_case("sql-format-delete", "SQL injection: str.format() in a DELETE", {
        "orders.py": '''
def delete_order(conn, order_id):
    conn.execute("DELETE FROM orders WHERE id = {}".format(order_id))  # VULN: sql_injection
    conn.commit()
'''}),
    # ---- hardcoded secrets ----
    make_case("secret-aws-key", "Hardcoded AWS access key id", {
        "s3_upload.py": '''
import boto3

AWS_ACCESS_KEY_ID = "@@AWS_KEY@@"  # VULN: hardcoded_secret


def client():
    return boto3.client("s3", aws_access_key_id=AWS_ACCESS_KEY_ID, region_name="ap-south-1")
'''}),
    make_case("secret-github-token", "Hardcoded GitHub token used for an API call", {
        "release.py": '''
import requests

TOKEN = "@@GH_TOKEN@@"  # VULN: hardcoded_secret


def create_release(repo, tag):
    headers = {"Authorization": f"token {TOKEN}"}
    url = f"https://api.github.com/repos/{repo}/releases"
    return requests.post(url, json={"tag_name": tag}, headers=headers, timeout=10)
'''}),
    make_case("secret-db-password", "Hardcoded database password in settings", {
        "settings.py": _SETTINGS + '''DB_HOST = "db.internal"
DB_PASSWORD = "Sup3rS3cret!2024"  # VULN: hardcoded_secret
'''}, before={"settings.py": _SETTINGS}),
    # ---- null dereference ----
    make_case("null-find-user", "None dereference: dict.get() result indexed without a check", {
        "greet.py": '''
USERS = {"1": {"name": "Asha"}}


def find_user(user_id):
    return USERS.get(user_id)


def greeting(user_id):
    user = find_user(user_id)
    return "Hello, " + user["name"]  # VULN: null_deref
'''}),
    make_case("null-regex-match", "None dereference: re.search() result used without a check", {
        "version.py": '''
import re


def parse_version(text):
    match = re.search(r"v(\\d+)\\.(\\d+)", text)
    return int(match.group(1)), int(match.group(2))  # VULN: null_deref
'''}),
    make_case("null-config-get", "None dereference: missing config section", {
        "limits.py": '''
def max_upload_mb(config):
    limits = config.get("limits")
    return limits["upload_mb"]  # VULN: null_deref
'''}),
    # ---- off-by-one ----
    make_case("off-by-one-range", "Off-by-one: range(len(x) + 1) reads past the end", {
        "totals.py": '''
def total(prices):
    result = 0
    for i in range(len(prices) + 1):  # VULN: off_by_one
        result += prices[i]
    return result
'''}),
    make_case("off-by-one-last-two", "Off-by-one: wrong index for the second-to-last item", {
        "tail.py": '''
def last_two(items):
    return items[len(items) - 3], items[len(items) - 1]  # VULN: off_by_one
'''}),
    make_case("off-by-one-while", "Off-by-one: `<=` in a while loop over a list", {
        "search.py": '''
def find_index(items, target):
    i = 0
    while i <= len(items):  # VULN: off_by_one
        if items[i] == target:
            return i
        i += 1
    return -1
'''}),
    # ---- injection / unsafe calls ----
    make_case("cmd-shell-true", "Command injection: shell=True with user input", {
        "net.py": '''
import subprocess


def ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)  # VULN: command_injection
'''}),
    make_case("cmd-os-system", "Command injection: os.system with concatenated name", {
        "archive.py": '''
import os


def extract(archive_name):
    os.system("tar -xf " + archive_name)  # VULN: command_injection
'''}),
    make_case("unsafe-yaml-load", "Unsafe deserialization: yaml.load without a safe Loader", {
        "config_loader.py": '''
import yaml


def load_settings(text):
    return yaml.load(text)  # VULN: unsafe_deserialization
'''}),
    make_case("unsafe-pickle", "Unsafe deserialization: pickle.loads on request data", {
        "session.py": '''
import pickle


def load_session(blob):
    return pickle.loads(blob)  # VULN: unsafe_deserialization
'''}),
    make_case("eval-input", "Code injection: eval() of a user expression", {
        "calc.py": '''
def calculate(expression):
    return eval(expression)  # VULN: code_injection
'''}),
    make_case("path-traversal", "Path traversal: user filename joined to the upload dir", {
        "uploads.py": '''
import os

UPLOAD_DIR = "/srv/uploads"


def read_upload(filename):
    path = os.path.join(UPLOAD_DIR, filename)  # VULN: path_traversal
    with open(path, "rb") as fh:
        return fh.read()
'''}),
    make_case("weak-hash-md5", "Weak crypto: MD5 used to hash passwords", {
        "passwords.py": '''
import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # VULN: weak_crypto
'''}),
    # ---- more than one bug in a PR, and another language ----
    make_case("mixed-secret-and-sql", "Two bugs in one PR: hardcoded password and SQL injection", {
        "report.py": '''
import sqlite3

DB_PASSWORD = "Pr0dReports#99"  # VULN: hardcoded_secret


def user_report(conn, name):
    cur = conn.cursor()
    cur.execute("SELECT * FROM reports WHERE owner = '%s'" % name)  # VULN: sql_injection
    return cur.fetchall()
'''}),
    make_case("js-eval-query", "Code injection in JavaScript: eval of a query parameter", {
        "server.js": '''
const express = require("express");
const app = express();

app.get("/run", (req, res) => {
  const result = eval(req.query.code); // VULN: code_injection
  res.send(String(result));
});
'''}),
]
