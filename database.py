
import os
import re
import hmac
import sqlite3
import hashlib
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
DATABASE_PATH = os.getenv("DATABASE_PATH", "primenet.db")
USE_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def normalize_device_id(value):
    value = re.sub(r"[^A-Z0-9-]", "", str(value or "").strip().upper())
    return value or None


def connect():
    if USE_POSTGRES:
        if not DATABASE_URL:
            raise RuntimeError("DATABASE_URL is required for PostgreSQL.")

        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "Psycopg 3 is missing. Install psycopg[binary]."
            ) from exc

        try:
            return psycopg.connect(
                DATABASE_URL,
                row_factory=dict_row,
                connect_timeout=15,
            )
        except Exception as exc:
            raise RuntimeError(
                "Could not connect to the configured PostgreSQL database. "
                "Check DATABASE_URL in the Render environment settings."
            ) from exc

    conn = sqlite3.connect(DATABASE_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


class CursorResult:
    def __init__(self, cursor):
        self.cursor = cursor

    @property
    def lastrowid(self):
        return getattr(self.cursor, "lastrowid", None)

    @property
    def rowcount(self):
        return self.cursor.rowcount

    def fetchone(self):
        return self.cursor.fetchone()

    def fetchall(self):
        return self.cursor.fetchall()


def execute(conn, sql, params=()):
    if USE_POSTGRES:
        sql = sql.replace("?", "%s")

    cursor = conn.cursor()
    cursor.execute(sql, params)
    return CursorResult(cursor)


@contextmanager
def database():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        str(password or "").encode("utf-8"),
        salt.encode("utf-8"),
        260000,
    ).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def password_hash(password):
    return hash_password(password)


def verify_password(password, stored_hash):
    if not password or not stored_hash:
        return False

    try:
        algorithm, salt, expected = str(stored_hash).split("$", 2)

        if algorithm != "pbkdf2_sha256":
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            str(password).encode("utf-8"),
            salt.encode("utf-8"),
            260000,
        ).hex()

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError):
        return False


def _columns(conn, table):
    if USE_POSTGRES:
        rows = execute(
            conn,
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = ?
            """,
            (table,),
        ).fetchall()

        return {row["column_name"] for row in rows}

    return {
        row["name"]
        for row in execute(
            conn,
            f"PRAGMA table_info({table})",
        ).fetchall()
    }


def _required_columns(conn, table):
    if USE_POSTGRES:
        rows = execute(
            conn,
            """
            SELECT column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = ?
              AND is_nullable = 'NO'
              AND column_default IS NULL
              AND is_identity = 'NO'
              AND is_generated = 'NEVER'
            """,
            (table,),
        ).fetchall()

        return {
            row["column_name"]: row["data_type"]
            for row in rows
        }

    rows = execute(
        conn,
        f"PRAGMA table_info({table})",
    ).fetchall()

    result = {}

    for row in rows:
        if row["notnull"] and row["dflt_value"] is None and not row["pk"]:
            result[row["name"]] = row["type"]

    return result


def _legacy_device_value(
    column,
    data_type,
    account_id,
    device_id,
    device_name,
    now,
):
    name = column.lower()

    if name in ("account_id", "user_id"):
        return account_id

    if name in ("device_id", "android_id"):
        return device_id

    if name in ("name", "device_name", "display_name"):
        return device_name

    if name == "platform":
        return "android"

    if name in ("ip", "ip_address", "address"):
        return ""

    if name in (
        "created",
        "created_at",
        "registered_at",
        "last_seen",
        "updated_at",
    ):
        return now

    if name in ("is_active", "active", "enabled"):
        return 1

    if name == "status":
        return "active"

    if name == "id":
        return None

    if data_type and any(
        word in data_type.lower()
        for word in ("int", "numeric", "decimal", "real", "double")
    ):
        return 0

    if data_type and data_type.lower() in ("boolean", "bool"):
        return False

    return ""


def _add_columns(conn, table, definitions):
    existing = _columns(conn, table)

    for name, definition in definitions.items():
        if name not in existing:
            execute(
                conn,
                f"ALTER TABLE {table} ADD COLUMN {name} {definition}",
            )


def _create_tables(conn):
    id_type = (
        "BIGSERIAL PRIMARY KEY"
        if USE_POSTGRES
        else "INTEGER PRIMARY KEY AUTOINCREMENT"
    )

    big_type = "BIGINT" if USE_POSTGRES else "INTEGER"

    statements = [
        f"""
        CREATE TABLE IF NOT EXISTS admins (
            id {id_type},
            username TEXT UNIQUE NOT NULL,
            password TEXT,
            password_hash TEXT,
            role TEXT DEFAULT 'admin',
            is_active INTEGER DEFAULT 1,
            session_version INTEGER DEFAULT 1,
            avatar_id TEXT DEFAULT '1',
            created TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS accounts (
            id {id_type},
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT,
            protocol TEXT,
            expires TEXT,
            status TEXT DEFAULT 'Active',
            created TEXT,
            password_text TEXT,
            config_json TEXT,
            creator_name TEXT,
            ip_limit INTEGER DEFAULT 1,
            ended TEXT,
            dead_reason TEXT,
            quota_bytes {big_type} DEFAULT 0,
            traffic_used_bytes {big_type} DEFAULT 0,
            device_id TEXT,
            device_activated_at TEXT,
            device_name TEXT,
            visible_name TEXT,
            creation_method TEXT,
            trial_code TEXT,
            avatar_id INTEGER,
            owner_admin_id {big_type},
            account_limit INTEGER DEFAULT 1,
            custom_message TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS client_sessions (
            id {id_type},
            account_id {big_type} NOT NULL,
            session_token TEXT UNIQUE NOT NULL,
            device_id TEXT,
            created_at TEXT,
            last_seen TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS client_devices (
            id {id_type},
            account_id {big_type} NOT NULL,
            device_id TEXT NOT NULL,
            name TEXT NOT NULL DEFAULT 'Android device',
            device_name TEXT,
            platform TEXT DEFAULT 'android',
            ip TEXT DEFAULT '',
            created_at TEXT,
            last_seen TEXT,
            UNIQUE(account_id, device_id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS traffic_usage_events (
            id {id_type},
            account_id {big_type} NOT NULL,
            bytes_used {big_type} DEFAULT 0,
            created_at TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
            id {id_type},
            account_id {big_type} NOT NULL,
            bytes_used {big_type} DEFAULT 0,
            snapshot_at TEXT
        )
        """,
    ]

    for statement in statements:
        execute(conn, statement)


def _migrate_schema(conn):
    big_type = "BIGINT" if USE_POSTGRES else "INTEGER"

    _add_columns(conn, "admins", {
        "password": "TEXT",
        "password_hash": "TEXT",
        "role": "TEXT DEFAULT 'admin'",
        "is_active": "INTEGER DEFAULT 1",
        "session_version": "INTEGER DEFAULT 1",
        "avatar_id": "TEXT DEFAULT '1'",
        "created": "TEXT",
    })

    _add_columns(conn, "accounts", {
        "password_hash": "TEXT",
        "protocol": "TEXT",
        "expires": "TEXT",
        "status": "TEXT DEFAULT 'Active'",
        "created": "TEXT",
        "password_text": "TEXT",
        "config_json": "TEXT",
        "creator_name": "TEXT",
        "ip_limit": "INTEGER DEFAULT 1",
        "ended": "TEXT",
        "dead_reason": "TEXT",
        "quota_bytes": f"{big_type} DEFAULT 0",
        "traffic_used_bytes": f"{big_type} DEFAULT 0",
        "device_id": "TEXT",
        "device_activated_at": "TEXT",
        "device_name": "TEXT",
        "visible_name": "TEXT",
        "creation_method": "TEXT",
        "trial_code": "TEXT",
        "avatar_id": "INTEGER",
        "owner_admin_id": big_type,
        "account_limit": "INTEGER DEFAULT 1",
        "custom_message": "TEXT",
    })

    _add_columns(conn, "client_sessions", {
        "account_id": big_type,
        "session_token": "TEXT",
        "device_id": "TEXT",
        "created_at": "TEXT",
        "last_seen": "TEXT",
    })

    _add_columns(conn, "client_devices", {
        "account_id": big_type,
        "device_id": "TEXT",
        "name": "TEXT NOT NULL DEFAULT 'Android device'",
        "device_name": "TEXT",
        "platform": "TEXT DEFAULT 'android'",
        "ip": "TEXT DEFAULT ''",
        "created_at": "TEXT",
        "last_seen": "TEXT",
    })

    _add_columns(conn, "traffic_usage_events", {
        "account_id": big_type,
        "bytes_used": f"{big_type} DEFAULT 0",
        "created_at": "TEXT",
    })

    _add_columns(conn, "traffic_usage_snapshots", {
        "account_id": big_type,
        "bytes_used": f"{big_type} DEFAULT 0",
        "snapshot_at": "TEXT",
    })


def _create_indexes(conn):
    duplicates = execute(
        conn,
        """
        SELECT account_id, device_id
        FROM client_devices
        GROUP BY account_id, device_id
        HAVING COUNT(*) > 1
        LIMIT 1
        """,
    ).fetchone()

    if not duplicates:
        execute(
            conn,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_client_devices_unique
            ON client_devices(account_id, device_id)
            """,
        )

    statements = [
        """
        CREATE INDEX IF NOT EXISTS idx_client_devices_device
        ON client_devices(device_id)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_client_sessions_account
        ON client_sessions(account_id)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_usage_events_account
        ON traffic_usage_events(account_id)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_traffic_events_created
        ON traffic_usage_events(created_at)
        """,
    ]

    for statement in statements:
        execute(conn, statement)


def _insert_legacy_device(
    conn,
    account_id,
    device_id,
    device_name,
    created_at=None,
):
    columns = _columns(conn, "client_devices")
    required = _required_columns(conn, "client_devices")
    now = utc_now()

    fields = []
    values = []

    known_values = {
        "account_id": account_id,
        "user_id": account_id,
        "device_id": device_id,
        "android_id": device_id,
        "name": device_name,
        "device_name": device_name,
        "display_name": device_name,
        "platform": "android",
        "ip": "",
        "ip_address": "",
        "address": "",
        "created_at": created_at or now,
        "created": created_at or now,
        "registered_at": created_at or now,
        "last_seen": now,
        "updated_at": now,
    }

    for column, data_type in required.items():
        if column == "id":
            continue

        if column in known_values:
            fields.append(column)
            values.append(known_values[column])
        elif column in columns:
            fields.append(column)
            values.append(
                _legacy_device_value(
                    column,
                    data_type,
                    account_id,
                    device_id,
                    device_name,
                    now,
                )
            )

    for column, value in (
        ("account_id", account_id),
        ("device_id", device_id),
        ("name", device_name),
        ("device_name", device_name),
        ("platform", "android"),
        ("ip", ""),
        ("created_at", created_at or now),
        ("last_seen", now),
    ):
        if column in columns and column not in fields:
            fields.append(column)
            values.append(value)

    if not fields:
        raise RuntimeError("No usable columns found in client_devices.")

    placeholders = ", ".join(["?"] * len(fields))

    execute(
        conn,
        f"""
        INSERT INTO client_devices ({', '.join(fields)})
        VALUES ({placeholders})
        """,
        tuple(values),
    )


def _migrate_legacy_devices(conn):
    rows = execute(
        conn,
        """
        SELECT id, device_id, device_name, device_activated_at
        FROM accounts
        WHERE device_id IS NOT NULL
          AND device_id != ''
        """,
    ).fetchall()

    for row in rows:
        device_id = normalize_device_id(row["device_id"])

        if not device_id:
            continue

        exists = execute(
            conn,
            """
            SELECT 1 AS present
            FROM client_devices
            WHERE account_id = ?
              AND device_id = ?
            LIMIT 1
            """,
            (row["id"], device_id),
        ).fetchone()

        if exists:
            continue

        _insert_legacy_device(
            conn,
            row["id"],
            device_id,
            str(row["device_name"] or "Android device"),
            row["device_activated_at"],
        )


def init_db():
    with database() as conn:
        _create_tables(conn)
        _migrate_schema(conn)
        _create_indexes(conn)
        _migrate_legacy_devices(conn)

        columns = _columns(conn, "client_devices")

        if "name" in columns:
            execute(
                conn,
                """
                UPDATE client_devices
                SET name = 'Android device'
                WHERE name IS NULL OR name = ''
                """,
            )

        username = os.getenv("ADMIN_USER", "admin").strip() or "admin"
        password = os.getenv("ADMIN_PASS", "").strip()

        owner = execute(
            conn,
            """
            SELECT *
            FROM admins
            WHERE LOWER(username) = LOWER(?)
            LIMIT 1
            """,
            (username,),
        ).fetchone()

        if owner is None:
            if password:
                hashed = hash_password(password)

                execute(
                    conn,
                    """
                    INSERT INTO admins
                    (
                        username,
                        password,
                        password_hash,
                        role,
                        is_active,
                        session_version,
                        avatar_id,
                        created
                    )
                    VALUES (?, ?, ?, 'owner', 1, 1, '5', ?)
                    """,
                    (username, hashed, hashed, utc_now()),
                )

        else:
            stored_hash = owner["password_hash"] or ""
            legacy_hash = owner["password"] or ""

            password_is_current = (
                verify_password(password, stored_hash)
                or verify_password(password, legacy_hash)
            ) if password else True

            if password and not password_is_current:
                hashed = hash_password(password)

                execute(
                    conn,
                    """
                    UPDATE admins
                    SET password = ?,
                        password_hash = ?,
                        role = 'owner',
                        is_active = 1,
                        avatar_id = '5',
                        session_version = COALESCE(session_version, 0) + 1
                    WHERE id = ?
                    """,
                    (hashed, hashed, owner["id"]),
                )
            else:
                execute(
                    conn,
                    """
                    UPDATE admins
                    SET role = 'owner',
                        is_active = 1,
                        avatar_id = '5'
                    WHERE id = ?
                    """,
                    (owner["id"],),
                )


def get_admin_by_username(username):
    with database() as conn:
        return execute(
            conn,
            """
            SELECT *
            FROM admins
            WHERE LOWER(username) = LOWER(?)
            LIMIT 1
            """,
            (username,),
        ).fetchone()


def get_admin_by_id(admin_id):
    with database() as conn:
        return execute(
            conn,
            "SELECT * FROM admins WHERE id = ? LIMIT 1",
            (admin_id,),
        ).fetchone()


def create_admin(username, password, role="admin"):
    username = str(username or "").strip()

    if not username or not password:
        raise ValueError("Username and password are required.")

    hashed = hash_password(password)

    with database() as conn:
        if USE_POSTGRES:
            row = execute(
                conn,
                """
                INSERT INTO admins
                (
                    username,
                    password,
                    password_hash,
                    role,
                    is_active,
                    session_version,
                    created
                )
                VALUES (?, ?, ?, ?, 1, 1, ?)
                RETURNING id
                """,
                (username, hashed, hashed, role, utc_now()),
            ).fetchone()

            return row["id"]

        result = execute(
            conn,
            """
            INSERT INTO admins
            (
                username,
                password,
                password_hash,
                role,
                is_active,
                session_version,
                created
            )
            VALUES (?, ?, ?, ?, 1, 1, ?)
            """,
            (username, hashed, hashed, role, utc_now()),
        )

        return result.lastrowid


def list_admins():
    with database() as conn:
        return execute(
            conn,
            """
            SELECT id, username, role, is_active, created, avatar_id
            FROM admins
            ORDER BY id
            """,
        ).fetchall()


def deactivate_admin(admin_id):
    with database() as conn:
        execute(
            conn,
            """
            UPDATE admins
            SET is_active = 0,
                session_version = COALESCE(session_version, 0) + 1
            WHERE id = ? AND role != 'owner'
            """,
            (admin_id,),
        )


def reactivate_admin(admin_id):
    with database() as conn:
        execute(
            conn,
            """
            UPDATE admins
            SET is_active = 1
            WHERE id = ? AND role != 'owner'
            """,
            (admin_id,),
        )


def get_account(account_id):
    with database() as conn:
        return execute(
            conn,
            "SELECT * FROM accounts WHERE id = ? LIMIT 1",
            (account_id,),
        ).fetchone()


def get_accounts():
    with database() as conn:
        return execute(
            conn,
            "SELECT * FROM accounts ORDER BY id DESC",
        ).fetchall()


def find_account_by_device_id(device_id):
    device_id = normalize_device_id(device_id)

    if not device_id:
        return None

    with database() as conn:
        row = execute(
            conn,
            """
            SELECT a.*
            FROM client_devices d
            JOIN accounts a ON a.id = d.account_id
            WHERE d.device_id = ?
            LIMIT 1
            """,
            (device_id,),
        ).fetchone()

        if row:
            return row

        return execute(
            conn,
            """
            SELECT *
            FROM accounts
            WHERE device_id = ?
            LIMIT 1
            """,
            (device_id,),
        ).fetchone()


def register_account_device(account_id, device_id, device_name=None):
    device_id = normalize_device_id(device_id)

    if not device_id:
        raise ValueError("A valid Device ID is required.")

    device_name = (
        str(device_name or "Android device").strip()[:120]
        or "Android device"
    )

    with database() as conn:
        account = execute(
            conn,
            "SELECT * FROM accounts WHERE id = ?",
            (account_id,),
        ).fetchone()

        if not account:
            raise ValueError("Account not found.")

        if str(account["status"] or "").lower() != "active":
            raise ValueError("Account is not active.")

        existing = execute(
            conn,
            """
            SELECT account_id
            FROM client_devices
            WHERE device_id = ?
            LIMIT 1
            """,
            (device_id,),
        ).fetchone()

        if existing and int(existing["account_id"]) != int(account_id):
            raise ValueError("Device ID belongs to another account.")

        legacy = execute(
            conn,
            """
            SELECT id
            FROM accounts
            WHERE device_id = ? AND id != ?
            LIMIT 1
            """,
            (device_id, account_id),
        ).fetchone()

        if legacy:
            raise ValueError("Device ID belongs to another account.")

        registered = execute(
            conn,
            """
            SELECT 1 AS present
            FROM client_devices
            WHERE account_id = ? AND device_id = ?
            LIMIT 1
            """,
            (account_id, device_id),
        ).fetchone()

        if not registered:
            count = execute(
                conn,
                """
                SELECT COUNT(*) AS total
                FROM client_devices
                WHERE account_id = ?
                """,
                (account_id,),
            ).fetchone()["total"]

            limit = max(1, int(account["account_limit"] or 1))

            if int(count) >= limit:
                raise ValueError("Device limit reached.")

            _insert_legacy_device(
                conn,
                account_id,
                device_id,
                device_name,
            )

        execute(
            conn,
            """
            UPDATE accounts
            SET device_id = COALESCE(device_id, ?),
                device_name = COALESCE(?, device_name),
                device_activated_at = COALESCE(device_activated_at, ?)
            WHERE id = ?
            """,
            (device_id, device_name, utc_now(), account_id),
        )

    return True


def bind_account_device(account_id, device_id, device_name=None):
    return register_account_device(account_id, device_id, device_name)


def release_account_device(account_id, device_id):
    device_id = normalize_device_id(device_id)

    if not device_id:
        return False

    with database() as conn:
        execute(
            conn,
            """
            DELETE FROM client_sessions
            WHERE account_id = ? AND device_id = ?
            """,
            (account_id, device_id),
        )

        result = execute(
            conn,
            """
            DELETE FROM client_devices
            WHERE account_id = ? AND device_id = ?
            """,
            (account_id, device_id),
        )

        execute(
            conn,
            """
            UPDATE accounts
            SET device_id = NULL,
                device_name = NULL,
                device_activated_at = NULL
            WHERE id = ? AND device_id = ?
            """,
            (account_id, device_id),
        )

        return result.rowcount > 0


def list_account_devices(account_id):
    with database() as conn:
        columns = _columns(conn, "client_devices")
        order_column = (
            "created_at"
            if "created_at" in columns
            else "device_id"
        )

        return execute(
            conn,
            f"""
            SELECT *
            FROM client_devices
            WHERE account_id = ?
            ORDER BY {order_column}
            """,
            (account_id,),
        ).fetchall()


def create_client_session(account_id, device_id, device_name=None):
    register_account_device(account_id, device_id, device_name)

    token = secrets.token_urlsafe(48)
    now = utc_now()

    with database() as conn:
        execute(
            conn,
            """
            INSERT INTO client_sessions
            (
                account_id,
                session_token,
                device_id,
                created_at,
                last_seen
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                account_id,
                token,
                normalize_device_id(device_id),
                now,
                now,
            ),
        )

    return token


def get_client_session(token):
    if not token:
        return None

    with database() as conn:
        row = execute(
            conn,
            """
            SELECT
                s.*,
                a.username,
                a.status,
                a.expires,
                a.quota_bytes,
                a.traffic_used_bytes,
                a.custom_message
            FROM client_sessions s
            JOIN accounts a ON a.id = s.account_id
            WHERE s.session_token = ?
            LIMIT 1
            """,
            (token,),
        ).fetchone()

        if row:
            columns = _columns(conn, "client_sessions")

            if "id" in columns:
                execute(
                    conn,
                    """
                    UPDATE client_sessions
                    SET last_seen = ?
                    WHERE id = ?
                    """,
                    (utc_now(), row["id"]),
                )
            else:
                execute(
                    conn,
                    """
                    UPDATE client_sessions
                    SET last_seen = ?
                    WHERE session_token = ?
                    """,
                    (utc_now(), token),
                )

        return row


def revoke_client_session(token):
    with database() as conn:
        execute(
            conn,
            "DELETE FROM client_sessions WHERE session_token = ?",
            (token,),
        )


def revoke_account_sessions(account_id):
    with database() as conn:
        execute(
            conn,
            "DELETE FROM client_sessions WHERE account_id = ?",
            (account_id,),
        )


def record_traffic_usage(account_id, bytes_used):
    amount = max(0, int(bytes_used or 0))

    with database() as conn:
        execute(
            conn,
            """
            UPDATE accounts
            SET traffic_used_bytes =
                COALESCE(traffic_used_bytes, 0) + ?
            WHERE id = ?
            """,
            (amount, account_id),
        )

        execute(
            conn,
            """
            INSERT INTO traffic_usage_events
            (account_id, bytes_used, created_at)
            VALUES (?, ?, ?)
            """,
            (account_id, amount, utc_now()),
        )


def format_bytes(value):
    size = float(max(0, int(value or 0)))

    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.2f} {unit}"

        size /= 1024
