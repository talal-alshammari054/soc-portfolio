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


# Bump when a migration step is added; stored in PRAGMA user_version.
SCHEMA_VERSION = 4

# Columns added after a table was first released: (table, column, definition).
# CREATE TABLE IF NOT EXISTS does not add them to an existing database.
ADDED_COLUMNS = (
    ("tasks", "request_type", "TEXT NOT NULL DEFAULT 'other'"),           # Phase 3
    ("tasks", "translation_source", "TEXT NOT NULL DEFAULT 'rules'"),     # Phase 3
    ("incidents", "technical_description", "TEXT NOT NULL DEFAULT ''"),   # Phase 4
    ("incidents", "soc_steps", "TEXT NOT NULL DEFAULT ''"),               # Phase 4
    ("incidents", "control_ids", "TEXT NOT NULL DEFAULT '[]'"),           # Phase 4
    ("incidents", "translation_engine", "TEXT NOT NULL DEFAULT ''"),      # Phase 4
    ("incidents", "translated_at", "TEXT"),                               # Phase 4
)


def create_schema(conn):
    """Create or upgrade the database in place. Safe to run on every start:
    tables use IF NOT EXISTS, missing columns are added, and incidents saved
    before Phase 4 get their stored translations. No existing data is removed."""
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    for table, column, definition in ADDED_COLUMNS:
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    conn.commit()

    from .incidents import backfill_translations  # local import: incidents uses no db code
    backfill_translations(conn)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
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
