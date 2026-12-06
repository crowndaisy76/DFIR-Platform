"""Short-lived connections keep SQLite transactions local to one request."""
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
import sqlite3

DB_PATH = Path(__file__).with_name("portal.db")


def now():
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@contextmanager
def connection(*, write=False):
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn, conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield conn


def initialize():
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn, conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS checkpoint_progress (
                case_id TEXT NOT NULL, cp_id TEXT NOT NULL, solved INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0, revealed_hints_count INTEGER NOT NULL DEFAULT 0,
                last_submission TEXT, updated_at TEXT NOT NULL, PRIMARY KEY(case_id, cp_id)
            );
            CREATE TABLE IF NOT EXISTS detection_evals (
                id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, rule_id TEXT NOT NULL,
                spl TEXT NOT NULL, passed INTEGER NOT NULL, tp INTEGER NOT NULL, fp INTEGER NOT NULL,
                fn INTEGER NOT NULL, precision REAL NOT NULL, recall REAL NOT NULL, f1 REAL NOT NULL,
                red_herring_hits INTEGER NOT NULL, execution_ms INTEGER NOT NULL, created_at TEXT NOT NULL,
                result_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS eval_history ON detection_evals(case_id, rule_id, id);
            CREATE TABLE IF NOT EXISTS case_notes (
                case_id TEXT PRIMARY KEY, content TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ir_reports (
                id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, root_cause TEXT NOT NULL,
                timeline_utc TEXT NOT NULL, iocs TEXT NOT NULL, containment TEXT NOT NULL,
                eradication TEXT NOT NULL, recovery_lessons TEXT NOT NULL,
                rubric_score_json TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS report_history ON ir_reports(case_id, id);
        """)
