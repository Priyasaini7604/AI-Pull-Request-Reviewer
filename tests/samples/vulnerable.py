"""Intentionally vulnerable code: input for the scanner tests. Never imported or run."""
import hashlib
import subprocess

import yaml

DB_PASSWORD = "hunter2hunter2"


def run(cmd):
    subprocess.call(cmd, shell=True)  # nosec


def digest(data):
    return hashlib.md5(data).hexdigest()


def get_user(cur, name):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")


def load(text):
    return yaml.load(text)


def calc(expr):
    return eval(expr)  # nosem
