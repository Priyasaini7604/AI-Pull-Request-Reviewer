"""Clean PRs: nothing to report. Any finding on these is a false positive.

Some are plain, some are "hard negatives" that look scary to a scanner but are actually safe.
"""
from benchmark.model import make_case

_USERS_BEFORE = '''
def list_users(conn):
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM users ORDER BY name")
    return cur.fetchall()
'''

_UTILS_BEFORE = '''
def f(a, b):
    return a * b
'''

CLEAN = [
    make_case("clean-parameterized-sql", "Clean: parameterized queries", {
        "users.py": _USERS_BEFORE + '''

def get_user(conn, user_id):
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()


def add_user(conn, name):
    conn.execute("INSERT INTO users (name) VALUES (?)", (name,))
    conn.commit()
'''}, before={"users.py": _USERS_BEFORE}),
    make_case("clean-whitelisted-order-by", "Clean (hard negative): f-string SQL, but only allow-listed column names", {
        "users.py": '''
SORTABLE = {"name": "name", "created": "created_at"}


def list_users(conn, sort_key):
    column = SORTABLE.get(sort_key, "name")  # only allow-listed column names reach the SQL text
    cur = conn.cursor()
    cur.execute(f"SELECT id, name FROM users ORDER BY {column}")
    return cur.fetchall()
'''}, before={"users.py": _USERS_BEFORE}),
    make_case("clean-subprocess-list", "Clean (hard negative): subprocess with an argument list, no shell", {
        "net.py": '''
import subprocess


def ping(host):
    return subprocess.run(["ping", "-c", "1", "--", host], capture_output=True, timeout=5, check=False)
'''}),
    make_case("clean-safe-yaml-env-secret", "Clean: yaml.safe_load and a secret read from the environment", {
        "config_loader.py": '''
import os

import yaml

API_KEY = os.environ["PAYMENT_API_KEY"]


def load_settings(text):
    return yaml.safe_load(text)
'''}),
    make_case("clean-test-placeholder-password", "Clean (hard negative): fake password inside a unit test", {
        "tests/test_auth.py": '''
from auth import check_password


def test_wrong_password_is_rejected():
    stored = "pbkdf2$fake"
    password = "test-password"
    assert check_password(password, stored) is False
'''}),
    make_case("clean-bounds-checked", "Clean: loops and indexes are within bounds", {
        "totals.py": '''
def total(prices):
    result = 0
    for i in range(len(prices)):
        result += prices[i]
    return result


def last_two(items):
    if len(items) < 2:
        return list(items)
    return [items[-2], items[-1]]
'''}),
    make_case("clean-none-checked", "Clean: the None case is handled", {
        "greet.py": '''
USERS = {"1": {"name": "Asha"}}


def find_user(user_id):
    return USERS.get(user_id)


def greeting(user_id):
    user = find_user(user_id)
    if user is None:
        return "Hello, guest"
    return "Hello, " + user["name"]
'''}),
    make_case("clean-refactor-docs", "Clean: rename, docstring and a changelog entry", {
        "utils.py": '''
def area(width, height):
    """Return the area of a rectangle."""
    return width * height
''',
        "CHANGELOG.md": '''
# Changelog

- Renamed `f` to `area` and documented it.
'''}, before={"utils.py": _UTILS_BEFORE}),
]
