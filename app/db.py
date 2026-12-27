"""SQLite persistence: which reviews we posted and which findings were already reported on a PR."""
import hashlib
import os
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, NamedTuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SCHEMA = """
CREATE TABLE IF NOT EXISTS reviews (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    repo         TEXT    NOT NULL,
    pr_number    INTEGER NOT NULL,
    commit_sha   TEXT    NOT NULL,
    model        TEXT    NOT NULL,   -- LLM model name, or 'static-analysis' when the AI was not used
    source       TEXT    NOT NULL,   -- 'llm' or 'static_only'
    latency_ms   INTEGER NOT NULL,
    posted_at    TEXT    NOT NULL    -- UTC ISO-8601
);
CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    review_id    INTEGER NOT NULL REFERENCES reviews(id),
    repo         TEXT    NOT NULL,
    pr_number    INTEGER NOT NULL,
    finding_hash TEXT    NOT NULL,
    path         TEXT    NOT NULL,
    line         INTEGER NOT NULL,   -- line when first reported (it may move in later commits)
    severity     TEXT    NOT NULL,
    category     TEXT    NOT NULL,
    posted_at    TEXT    NOT NULL,
    UNIQUE (repo, pr_number, finding_hash)  -- the database itself refuses a second copy
);
"""


def default_db_path() -> str:
    # DB_PATH env var lets you move the file; the default *.db name is git-ignored.
    return os.getenv("DB_PATH") or str(PROJECT_ROOT / "reviews.db")


class StoredFinding(NamedTuple):
    hash: str
    path: str
    line: int
    severity: str
    category: str


def finding_hash(path: str, text: str) -> str:
    """Stable identity of a finding: the file + the flagged code (or message), NOT the line number.

    Whitespace is collapsed so re-indenting a line does not make it look like a new finding.
    """
    normalized = " ".join(text.split())
    return hashlib.sha256(f"{path}\0{normalized}".encode()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ReviewStore:
    def __init__(self, path: str | Path | None = None):
        self.path = str(path or default_db_path())
        self._locks: dict[tuple[str, int], threading.Lock] = {}
        self._locks_guard = threading.Lock()
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        # One short-lived connection per call: FastAPI runs background tasks in different threads,
        # and a sqlite3 connection must not be shared between threads. `with conn` = one transaction.
        with closing(sqlite3.connect(self.path, timeout=10)) as conn:
            with conn:
                yield conn

    @contextmanager
    def pr_lock(self, repo: str, pr_number: int) -> Iterator[None]:
        """Two pushes in a row start two reviews of the same PR; make the second wait for the first."""
        with self._locks_guard:
            lock = self._locks.setdefault((repo, pr_number), threading.Lock())
        with lock:
            yield

    def posted_hashes(self, repo: str, pr_number: int) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT finding_hash FROM findings WHERE repo=? AND pr_number=?",
                                (repo, pr_number)).fetchall()
        return {r[0] for r in rows}

    def has_review(self, repo: str, pr_number: int) -> bool:
        with self._connect() as conn:
            return conn.execute("SELECT 1 FROM reviews WHERE repo=? AND pr_number=? LIMIT 1",
                                (repo, pr_number)).fetchone() is not None

    def has_review_for_commit(self, repo: str, pr_number: int, commit_sha: str) -> bool:
        with self._connect() as conn:
            return conn.execute("SELECT 1 FROM reviews WHERE repo=? AND pr_number=? AND commit_sha=? LIMIT 1",
                                (repo, pr_number, commit_sha)).fetchone() is not None

    def record_review(self, repo: str, pr_number: int, commit_sha: str, model: str, source: str,
                      latency_ms: int, findings: list[StoredFinding]) -> int:
        """Save one posted review and its findings in a single transaction. Returns the review id."""
        now = _now()
        with self._connect() as conn:
            review_id = conn.execute(
                "INSERT INTO reviews (repo, pr_number, commit_sha, model, source, latency_ms, posted_at) "
                "VALUES (?,?,?,?,?,?,?)", (repo, pr_number, commit_sha, model, source, latency_ms, now)).lastrowid
            conn.executemany(
                # OR IGNORE: if the same hash is somehow already stored, keep the first one
                "INSERT OR IGNORE INTO findings (review_id, repo, pr_number, finding_hash, path, line, "
                "severity, category, posted_at) VALUES (?,?,?,?,?,?,?,?,?)",
                [(review_id, repo, pr_number, f.hash, f.path, f.line, f.severity, f.category, now)
                 for f in findings])
        return review_id

    def reviews_for_pr(self, repo: str, pr_number: int) -> list[dict]:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM reviews WHERE repo=? AND pr_number=? ORDER BY id",
                                (repo, pr_number)).fetchall()
        return [dict(r) for r in rows]
