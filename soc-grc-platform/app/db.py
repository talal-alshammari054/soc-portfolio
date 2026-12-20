"""SQLite access with the standard library sqlite3 module."""
import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# Columns added after a table was first released: (table, column, definition).
# CREATE TABLE IF NOT EXISTS does not add them to an existing database.
ADDED_COLUMNS = (
    ("tasks", "request_type", "TEXT NOT NULL DEFAULT 'other'"),
    ("tasks", "translation_source", "TEXT NOT NULL DEFAULT 'rules'"),
)


def create_schema(conn):
    """Idempotent: every statement uses IF NOT EXISTS, and missing columns are added."""
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    for table, column, definition in ADDED_COLUMNS:
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    conn.commit()


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_app(app):
    app.teardown_appcontext(close_db)
    # Add any tables introduced since the database was created (no data is changed).
    conn = connect(app.config["DATABASE"])
    try:
        create_schema(conn)
    finally:
        conn.close()
