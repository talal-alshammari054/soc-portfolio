"""Create the database and the demo accounts. DEVELOPMENT ONLY.

Usage (from the soc-grc-platform folder, with APP_ENV=development in .env):
    python seed.py

Demo passwords come from SEED_SOC_PASSWORD / SEED_GRC_PASSWORD, or fall back
to the demo values below. Never deploy publicly with these accounts.
"""
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.auth import create_user  # noqa: E402
from app.db import connect, create_schema  # noqa: E402

DEFAULT_DB = PROJECT_ROOT / "instance" / "platform.db"

DEMO_USERS = (
    # (username, role, env var for the password, fallback demo password)
    ("soc_analyst", "soc", "SEED_SOC_PASSWORD", "soc-demo-only"),
    ("grc_officer", "grc", "SEED_GRC_PASSWORD", "grc-demo-only"),
)


class SeedRefused(RuntimeError):
    pass


def seed(db_path=DEFAULT_DB, env=None):
    """Create the schema and demo users. Returns the usernames created."""
    env = os.environ if env is None else env
    if env.get("APP_ENV", "").strip().lower() != "development":
        raise SeedRefused("seed.py runs only when APP_ENV=development.")

    conn = connect(str(db_path))
    try:
        create_schema(conn)
        created = []
        for username, role, env_var, fallback in DEMO_USERS:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if exists:
                continue
            create_user(conn, username, env.get(env_var) or fallback, role, is_demo=True)
            created.append(username)
        return created
    finally:
        conn.close()


def main():
    load_dotenv(PROJECT_ROOT / ".env")
    try:
        created = seed()
    except SeedRefused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    print("Database ready.")
    for name in created:
        print(f"  created demo user: {name}")
    if not created:
        print("  demo users already exist.")
    print("Demo accounts only. Never deploy publicly with them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
