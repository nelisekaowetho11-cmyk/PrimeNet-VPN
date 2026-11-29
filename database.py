
import os
import sqlite3
import hashlib
import hmac
from contextlib import contextmanager
from datetime import datetime, timezone


DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
DATABASE_PATH = os.getenv("DATABASE_PATH", "primenet.db")

PBKDF2_ITERATIONS = 200000


# =========================================================
# DATABASE TYPE
# =========================================================

def is_postgres():
    return DATABASE_URL.startswith(("postgres://", "postgresql://"))


def id_column():
    if is_postgres():
        return "BIGSERIAL PRIMARY KEY"
    return "INTEGER PRIMARY KEY"


# =========================================================
# PASSWORD SECURITY
# =========================================================

def password_hash(password):
    password = str(password or "")
    salt = os.urandom(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    )

    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}"
        f"${salt.hex()}${digest.hex()}"
    )


def verify_password(password, stored_hash):
    if not password or not stored_hash:
        return False

    try:
        algorithm, iterations, salt_hex, digest_hex = stored_hash.split("$")

        if algorithm != "pbkdf2_sha256":
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            str(password).encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations)
        )

        return hmac.compare_digest(
            actual,
            bytes.fromhex(digest_hex)
        )

    except Exception:
        return False


# =========================================================
# DATABASE CONNECTION
# =========================================================

@contextmanager
def database():
    connection = None

    if is_postgres():
        try:
            import psycopg
            from psycopg.rows import dict_row

            url = DATABASE_URL.replace(
                "postgres://",
                "postgresql://",
                1
            )

            connection = psycopg.connect(
                url,
                row_factory=dict_row
            )

        except ImportError:
            import psycopg2
            from psycopg2.extras import RealDictCursor

            url = DATABASE_URL.replace(
                "postgres://",
                "postgresql://",
                1
            )

            connection = psycopg2.connect(url)
            connection.cursor_factory = RealDictCursor

    else:
        connection = sqlite3.connect(
            DATABASE_PATH,
            timeout=30
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 30000")

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# =========================================================
# SQL EXECUTION
# =========================================================

def execute(connection, query, params=()):
    params = params or ()

    if is_postgres():
        cursor = connection.cursor()
        cursor.execute(query.replace("?", "%s"), params)
        return cursor

    return connection.execute(query, params)


# =========================================================
# COLUMN MIGRATIONS
# =========================================================

def _columns(connection, table):
    if is_postgres():
        rows = execute(
            connection,
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema()
            AND table_name = ?
            """,
            (table,)
        ).fetchall()

        return {row["column_name"] for row in rows}

    rows = connection.execute(
        f"PRAGMA table_info({table})"
    ).fetchall()

    return {row["name"] for row in rows}


def _add_column(connection, table, column, definition):
    if column in _columns(connection, table):
        return

    execute(
        connection,
        f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
    )


# =========================================================
# INITIALIZE DATABASE
# =========================================================

def init_db():
    pk = id_column()

    with database() as connection:

        # -------------------------------------------------
        # ADMIN USERS
        # -------------------------------------------------

        execute(connection, f"""
            CREATE TABLE IF NOT EXISTS admins (
                id {pk},
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created TEXT
            )
        """)

        # -------------------------------------------------
        # VPN ACCOUNTS
        # -------------------------------------------------

        execute(connection, f"""
            CREATE TABLE IF NOT EXISTS accounts (
                id {pk},
                username TEXT UNIQUE,
                password_hash TEXT,
                device_id TEXT UNIQUE,
                device_name TEXT,
                protocol TEXT,
                expires TEXT,
                status TEXT DEFAULT 'Active',
                created TEXT,
                password_text TEXT,
                config_json TEXT,
                creator_name TEXT,
                ip_limit INTEGER DEFAULT 1,
                ended INTEGER DEFAULT 0,
                dead_reason TEXT,
                quota_bytes BIGINT DEFAULT 0,
                traffic_used_bytes BIGINT DEFAULT 0
            )
        """)

        account_columns = {
            "username": "TEXT",
            "password_hash": "TEXT",
            "device_id": "TEXT",
            "device_name": "TEXT",
            "protocol": "TEXT",
            "expires": "TEXT",
            "status": "TEXT DEFAULT 'Active'",
            "created": "TEXT",
            "password_text": "TEXT",
            "config_json": "TEXT",
            "creator_name": "TEXT",
            "ip_limit": "INTEGER DEFAULT 1",
            "ended": "INTEGER DEFAULT 0",
            "dead_reason": "TEXT",
            "quota_bytes": "BIGINT DEFAULT 0",
            "traffic_used_bytes": "BIGINT DEFAULT 0"
        }

        for column, definition in account_columns.items():
            _add_column(
                connection,
                "accounts",
                column,
                definition
            )

        # -------------------------------------------------
        # CLIENT SESSIONS
        # -------------------------------------------------

        execute(connection, f"""
            CREATE TABLE IF NOT EXISTS client_sessions (
                id {pk},
                account_id BIGINT NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                device_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen TEXT,
                FOREIGN KEY(account_id)
                    REFERENCES accounts(id)
                    ON DELETE CASCADE
            )
        """)

        # -------------------------------------------------
        # REGISTERED DEVICES
        # -------------------------------------------------

        execute(connection, f"""
            CREATE TABLE IF NOT EXISTS client_devices (
                id {pk},
                account_id BIGINT NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT,
                created_at TEXT NOT NULL,
                last_seen TEXT,
                UNIQUE(account_id, device_id),
                FOREIGN KEY(account_id)
                    REFERENCES accounts(id)
                    ON DELETE CASCADE
            )
        """)

        # -------------------------------------------------
        # TRAFFIC EVENTS
        # -------------------------------------------------

        execute(connection, f"""
            CREATE TABLE IF NOT EXISTS traffic_usage_events (
                id {pk},
                account_id BIGINT NOT NULL,
                bytes_used BIGINT NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY(account_id)
                    REFERENCES accounts(id)
                    ON DELETE CASCADE
            )
        """)

        # -------------------------------------------------
        # TRAFFIC SNAPSHOTS
        # -------------------------------------------------

        execute(connection, f"""
            CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                id {pk},
                account_id BIGINT NOT NULL,
                traffic_used_bytes BIGINT NOT NULL DEFAULT 0,
                snapshot_at TEXT NOT NULL,
                FOREIGN KEY(account_id)
                    REFERENCES accounts(id)
                    ON DELETE CASCADE
            )
        """)

        # -------------------------------------------------
        # INDEXES
        # -------------------------------------------------

        indexes = [
            """
            CREATE INDEX IF NOT EXISTS idx_accounts_device_id
            ON accounts(device_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_accounts_status
            ON accounts(status)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_sessions_account
            ON client_sessions(account_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_sessions_device
            ON client_sessions(device_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_devices_device
            ON client_devices(device_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_traffic_account
            ON traffic_usage_events(account_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_snapshots_account
            ON traffic_usage_snapshots(account_id)
            """
        ]

        for statement in indexes:
            execute(connection, statement)

        # -------------------------------------------------
        # ADMIN ENVIRONMENT LOGIN
        # -------------------------------------------------

        admin_user = os.getenv("ADMIN_USER", "").strip()
        admin_pass = os.getenv("ADMIN_PASS", "")

        if admin_user and admin_pass:
            existing = execute(
                connection,
                "SELECT id FROM admins WHERE username = ?",
                (admin_user,)
            ).fetchone()

            hashed_password = password_hash(admin_pass)

            if existing:
                execute(
                    connection,
                    """
                    UPDATE admins
                    SET password_hash = ?
                    WHERE username = ?
                    """,
                    (hashed_password, admin_user)
                )
            else:
                execute(
                    connection,
                    """
                    INSERT INTO admins
                    (username, password_hash, created)
                    VALUES (?, ?, ?)
                    """,
                    (
                        admin_user,
                        hashed_password,
                        datetime.now(timezone.utc).isoformat()
                    )
                )


# =========================================================
# DEVICE ID HELPERS
# =========================================================

def normalize_device_id(device_id):
    return str(device_id or "").strip()


def device_id_exists(device_id, exclude_account_id=None):
    device_id = normalize_device_id(device_id)

    if not device_id:
        return False

    with database() as connection:
        if exclude_account_id is None:
            row = execute(
                connection,
                """
                SELECT id FROM accounts
                WHERE device_id = ?
                LIMIT 1
                """,
                (device_id,)
            ).fetchone()
        else:
            row = execute(
                connection,
                """
                SELECT id FROM accounts
                WHERE device_id = ?
                AND id != ?
                LIMIT 1
                """,
                (device_id, exclude_account_id)
            ).fetchone()

        return row is not None
