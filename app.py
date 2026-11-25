import os
import sqlite3
import secrets
import hashlib
import hmac
import json
import base64
from datetime import datetime, date, timezone
from contextlib import contextmanager
from functools import wraps
from urllib.parse import urlsplit, parse_qs, unquote, urlencode, quote

from flask import (
    Flask, request, redirect, url_for, session,
    flash, render_template_string, jsonify
)

from protocol_form import PROTOCOL_FORM

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1"
)


# =========================================================
# DATABASE
# =========================================================

def connect():
    url = os.environ.get("DATABASE_URL")
    if url:
        import psycopg
        from psycopg.rows import dict_row
        url = url.replace("postgres://", "postgresql://", 1)
        return psycopg.connect(url, row_factory=dict_row)

    db = sqlite3.connect("primenet.db")
    db.row_factory = sqlite3.Row
    return db


@contextmanager
def database():
    db = connect()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def execute(db, sql, params=()):
    if os.environ.get("DATABASE_URL"):
        sql = sql.replace("?", "%s")
    return db.execute(sql, params)


# =========================================================
# PASSWORDS
# =========================================================

def password_hash(password):
    salt = secrets.token_bytes(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, 200000
    )
    return salt.hex() + ":" + hashed.hex()


def verify_password(password, stored):
    try:
        salt, expected = stored.split(":", 1)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(),
            bytes.fromhex(salt), 200000
        ).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def init_db():
    with database() as db:
        if os.environ.get("DATABASE_URL"):
            db.execute("""
                CREATE TABLE IF NOT EXISTS admins (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    expires TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created TEXT NOT NULL,
                    password_text TEXT,
                    config_json TEXT,
                    creator_name TEXT,
                    ip_limit INTEGER DEFAULT 0,
                    ended TEXT,
                    dead_reason TEXT,
                    quota_bytes BIGINT DEFAULT 0,
                    traffic_used_bytes BIGINT DEFAULT 0
                )
            """)
            additions = [
                "password_text TEXT",
                "config_json TEXT",
                "creator_name TEXT",
                "ip_limit INTEGER DEFAULT 0",
                "ended TEXT",
                "dead_reason TEXT",
                "quota_bytes BIGINT DEFAULT 0",
                "traffic_used_bytes BIGINT DEFAULT 0"
            ]
            for item in additions:
                db.execute(
                    "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS " + item
                )
        else:
            db.execute("""
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    expires TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created TEXT NOT NULL,
                    password_text TEXT,
                    config_json TEXT,
                    creator_name TEXT,
                    ip_limit INTEGER DEFAULT 0,
                    ended TEXT,
                    dead_reason TEXT,
                    quota_bytes INTEGER DEFAULT 0,
                    traffic_used_bytes INTEGER DEFAULT 0
                )
            """)
            columns = {
                row["name"]
                for row in db.execute("PRAGMA table_info(accounts)")
            }
            additions = {
                "password_text": "TEXT",
                "config_json": "TEXT",
                "creator_name": "TEXT",
                "ip_limit": "INTEGER DEFAULT 0",
                "ended": "TEXT",
                "dead_reason": "TEXT",
                "quota_bytes": "INTEGER DEFAULT 0",
                "traffic_used_bytes": "INTEGER DEFAULT 0"
            }
            for name, definition in additions.items():
                if name not in columns:
                    db.execute(
                        "ALTER TABLE accounts ADD COLUMN "
                        + name + " " + definition
                    )

        # Timestamped observations of cumulative account usage.
        if os.environ.get("DATABASE_URL"):
            db.execute("""
                CREATE TABLE IF NOT EXISTS traffic_usage_events (
                    id BIGSERIAL PRIMARY KEY,
                    account_id BIGINT NOT NULL,
                    delta_bytes BIGINT NOT NULL,
                    observed_at TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                    account_id BIGINT PRIMARY KEY,
                    last_used_bytes BIGINT NOT NULL DEFAULT 0
                )
            """)
        else:
            db.execute("""
                CREATE TABLE IF NOT EXISTS traffic_usage_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id INTEGER NOT NULL,
                    delta_bytes INTEGER NOT NULL,
                    observed_at TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                    account_id INTEGER PRIMARY KEY,
                    last_used_bytes INTEGER NOT NULL DEFAULT 0
                )
            """)

        admin = execute(
            db, "SELECT id FROM admins LIMIT 1"
        ).fetchone()

        if not admin:
            username = os.environ.get("ADMIN_USER", "")
            password = os.environ.get("ADMIN_PASS", "")
            if not username or not password:
                raise RuntimeError(
                    "ADMIN_USER and ADMIN_PASS must be configured."
                )
            execute(
                db,
                "INSERT INTO admins (username,password) VALUES (?,?)",
                (username, password_hash(password))
            )


init_db()


# =========================================================
# ACCOUNT HELPERS
# =========================================================

def refresh_expired_accounts():
    today = date.today().isoformat()
    stamp = datetime.now(timezone.utc).isoformat()
    with database() as db:
        execute(db, """
            UPDATE accounts
            SET status='Dead', ended=?, dead_reason='Time ended'
            WHERE lower(status)='active' AND expires < ?
        """, (stamp, today))


def get_account(account_id):
    with database() as db:
        return execute(
            db, "SELECT * FROM accounts WHERE id=?", (account_id,)
        ).fetchone()


def account_limit_value(value):
    try:
        return max(0, int(value or 0))
    except (ValueError, TypeError):
        return 0


def bytes_from_form(amount, unit):
    try:
        amount = float(amount or 0)
    except (ValueError, TypeError):
        raise ValueError("Enter a valid quota amount.")
    if amount < 0:
        raise ValueError("Quota cannot be negative.")
    factors = {
        "MB": 1024 ** 2,
        "GB": 1024 ** 3,
        "TB": 1024 ** 4
    }
    unit = str(unit or "GB").upper()
    if unit not in factors:
        raise ValueError("Choose MB, GB or TB.")
    return int(amount * factors[unit])


def format_bytes(value):
    try:
        value = max(0, int(value or 0))
    except (ValueError, TypeError):
        value = 0
    if value >= 1024 ** 4:
        return f"{value / (1024 ** 4):.2f} TB"
    if value >= 1024 ** 3:
        return f"{value / (1024 ** 3):.2f} GB"
    if value >= 1024 ** 2:
        return f"{value / (1024 ** 2):.2f} MB"
    return f"{value} bytes"


def account_status(row):
    if not row or str(row["status"]).lower() != "active":
        return "Dead"
    try:
        expiry = date.fromisoformat(str(row["expires"])[:10])
    except Exception:
        return "Dead"
    quota = int(row["quota_bytes"] or 0)
    used = int(row["traffic_used_bytes"] or 0)
    if quota > 0 and used >= quota:
        return "Quota reached"
    return "Active" if expiry >= date.today() else "Dead"


def account_message(row):
    limit = account_limit_value(row["ip_limit"])
    devices = "Unlimited" if limit == 0 else str(limit) + " Devices"
    creator = row["creator_name"] or "PrimeNet"
    return (
        "✞𝐏𝐫𝐢𝐦𝐞𝐍𝐞𝐭 𝐕𝐏𝐍 𝐋𝐨𝐠𝐢𝐧𝐬✞\n\n"
        "➮𝐀𝐜𝐜𝐨𝐮𝐧𝐭𝐬: " + devices + "\n"
        "➮𝐔𝐬𝐞𝐫𝐧𝐚𝐦𝐞: " + row["username"] + "\n"
        "➮𝐏𝐚𝐬𝐬𝐰𝐨𝐫𝐝: " + (row["password_text"] or "") + "\n"
        "➮𝐐𝐮𝐨𝐭𝐚: " + (
            "Unlimited" if not row["quota_bytes"]
            else format_bytes(row["quota_bytes"])
        ) + "\n"
        "➮𝐄𝐱𝐩𝐢𝐫𝐲: " + str(row["expires"]) + "\n\n"
        "𝐂𝐫𝐞𝐚𝐭𝐞𝐝 𝐁𝐲 : " + creator + "\n"
        "> 𝐄𝐧𝐣𝐨𝐲 𝐎𝐮𝐫 𝐏𝐥𝐮𝐠"
    )


def load_config(row):
    try:
        data = json.loads(row["config_json"] or "{}")
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}


# =========================================================
# TRAFFIC HISTORY OBSERVATIONS
# =========================================================

def capture_usage_observations():
    """
    Records increases in cumulative usage when the panel checks accounts.
    These are observation-time estimates, not exact per-packet timestamps.
    """
    stamp = datetime.now(timezone.utc).isoformat()

    with database() as db:
        rows = execute(db, """
            SELECT id, traffic_used_bytes FROM accounts
        """).fetchall()

        for row in rows:
            account_id = int(row["id"])
            current = max(0, int(row["traffic_used_bytes"] or 0))

            previous = execute(db, """
                SELECT last_used_bytes
                FROM traffic_usage_snapshots
                WHERE account_id=?
            """, (account_id,)).fetchone()

            if previous:
                old_value = max(0, int(previous["last_used_bytes"] or 0))
                delta = current - old_value

                if delta > 0:
                    execute(db, """
                        INSERT INTO traffic_usage_events
                        (account_id,delta_bytes,observed_at)
                        VALUES (?,?,?)
                    """, (account_id, delta, stamp))

                execute(db, """
                    UPDATE traffic_usage_snapshots
                    SET last_used_bytes=?
                    WHERE account_id=?
                """, (current, account_id))
            else:
                execute(db, """
                    INSERT INTO traffic_usage_snapshots
                    (account_id,last_used_bytes)
                    VALUES (?,?)
                """, (account_id, current))


def traffic_period_totals():
    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0,
                              microsecond=0)
    year_start = now.replace(month=1, day=1, hour=0, minute=0,
                             second=0, microsecond=0)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    totals = {"daily": 0, "monthly": 0, "yearly": 0}

    with database() as db:
        rows = execute(db, """
            SELECT delta_bytes,observed_at
            FROM traffic_usage_events
        """).fetchall()

    for row in rows:
        try:
            stamp = datetime.fromisoformat(
                str(row["observed_at"]).replace("Z", "+00:00")
            )
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            amount = max(0, int(row["delta_bytes"] or 0))
        except Exception:
            continue

        if stamp >= day_start:
            totals["daily"] += amount
        if stamp >= month_start:
            totals["monthly"] += amount
        if stamp >= year_start:
            totals["yearly"] += amount

    return totals


# =========================================================
# CONFIGURATION IMPORT AND GENERATION
# =========================================================

def decode_config(link):
    link = str(link or "").strip()
    try:
        scheme = urlsplit(link).scheme.lower()

        if scheme == "vmess":
            raw = link[len("vmess://"):].split("#", 1)[0]
            raw = raw.split("?", 1)[0]
            raw += "=" * (-len(raw) % 4)
            data = json.loads(
                base64.urlsafe_b64decode(raw).decode()
            )
            return {
                "protocol": "VMESS",
                "server": data.get("add", ""),
                "port": str(data.get("port", "")),
                "secret": data.get("id", ""),
                "transport": data.get("net", "tcp"),
                "security": "tls" if data.get("tls") else "none",
                "name": data.get("ps", ""),
                "path": data.get("path", ""),
                "host": data.get("host", ""),
                "alterid": data.get("aid", "0"),
                "encryption": data.get("scy", "auto"),
                "sni": data.get("sni", "")
            }

        if scheme in ("vless", "trojan"):
            parsed = urlsplit(link)
            query = parse_qs(parsed.query, keep_blank_values=True)
            return {
                "protocol": scheme.upper(),
                "server": parsed.hostname or "",
                "port": str(parsed.port or ""),
                "secret": unquote(parsed.username or ""),
                "transport": query.get("type", ["tcp"])[0],
                "security": query.get("security", ["none"])[0],
                "sni": query.get(
                    "sni", query.get("serverName", [""])
                )[0],
                "path": query.get("path", [""])[0],
                "host": query.get("host", [""])[0],
                "flow": query.get("flow", [""])[0],
                "public_key": query.get("pbk", [""])[0],
                "short_id": query.get("sid", [""])[0],
                "fingerprint": query.get("fp", [""])[0],
                "spider_x": query.get("spx", [""])[0],
                "alpn": query.get("alpn", [""])[0],
                "service_name": query.get("serviceName", [""])[0],
                "grpc_mode": query.get("mode", [""])[0],
                "name": unquote(parsed.fragment)
            }

        if scheme == "ss":
            parsed = urlsplit(link)
            user_info = unquote(parsed.username or "")
            if ":" not in user_info and "@" in parsed.netloc:
                raw = parsed.netloc.split("@", 1)[0]
                raw += "=" * (-len(raw) % 4)
                user_info = base64.urlsafe_b64decode(raw).decode()
            method, separator, password = user_info.partition(":")
            return {
                "protocol": "SHADOWSOCKS",
                "server": parsed.hostname or "",
                "port": str(parsed.port or ""),
                "method": method if separator else "",
                "secret": password if separator else "",
                "transport": "tcp",
                "security": "none",
                "link": link,
                "name": unquote(parsed.fragment)
            }
    except Exception:
        app.logger.exception("Configuration import failed")
    return None


def make_config(config):
    if config.get("mode") == "clipboard":
        return config.get("link", "")

    protocol = str(config.get("protocol", "")).upper()
    server = str(config.get("server", "")).strip()
    port = str(config.get("port", "")).strip()
    secret = str(config.get("secret", "")).strip()

    if not server or not port or not secret:
        return ""

    try:
        port_number = int(port)
        if not 1 <= port_number <= 65535:
            return ""
    except (ValueError, TypeError):
        return ""

    profile = quote(
        str(config.get("profile_name") or "PRIME-NET"), safe=""
    )
    transport = str(config.get("transport") or "tcp").lower()
    security = str(config.get("security") or "none").lower()
    query = {"type": transport, "security": security}

    fields = {
        "sni": "sni", "flow": "flow", "path": "path",
        "host": "host", "public_key": "pbk",
        "short_id": "sid", "fingerprint": "fp",
        "spider_x": "spx", "alpn": "alpn",
        "service_name": "serviceName", "grpc_mode": "mode"
    }

    for source, target in fields.items():
        if config.get(source):
            query[target] = str(config[source])

    if protocol == "VLESS":
        query["encryption"] = "none"
        return (
            f"vless://{quote(secret, safe='')}@{server}:{port}"
            f"?{urlencode(query)}#{profile}"
        )

    if protocol == "TROJAN":
        return (
            f"trojan://{quote(secret, safe='')}@{server}:{port}"
            f"?{urlencode(query)}#{profile}"
        )

    if protocol == "VMESS":
        data = {
            "v": "2",
            "ps": str(config.get("profile_name") or "PRIME-NET"),
            "add": server,
            "port": port,
            "id": secret,
            "aid": str(config.get("alterid", "0")),
            "scy": str(config.get("encryption", "auto")),
            "net": transport,
            "type": "none",
            "host": str(config.get("host", "")),
            "path": str(config.get("path", "")),
            "tls": "" if security == "none" else security,
            "sni": str(config.get("sni", ""))
        }
        raw = base64.b64encode(
            json.dumps(data, separators=(",", ":")).encode()
        ).decode()
        return "vmess://" + raw

    if protocol == "SHADOWSOCKS":
        method = str(config.get("method", "aes-256-gcm"))
        raw = base64.urlsafe_b64encode(
            f"{method}:{secret}".encode()
        ).decode().rstrip("=")
        return f"ss://{raw}@{server}:{port}#{profile}"

    return ""


# =========================================================
# FORM VALIDATION AND SAVING
# =========================================================

def validate_customer_fields():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    expires = request.form.get("expires", "")
    creator = request.form.get("creator_name", "").strip()
    raw_limit = request.form.get("ip_limit", "0").strip()

    if not username or len(username) > 100:
        return None, "Enter a valid customer username."
    if len(password) < 8:
        return None, "Customer password must be at least 8 characters."
    if not creator:
        return None, "Enter the Creator Name."

    try:
        if date.fromisoformat(expires) < date.today():
            raise ValueError()
    except Exception:
        return None, "Choose a valid expiry date."

    try:
        limit = int(raw_limit or 0)
        if limit < 0:
            raise ValueError()
    except ValueError:
        return None, "Device limit must be zero or a positive number."

    try:
        quota = bytes_from_form(
            request.form.get("quota_amount", "0"),
            request.form.get("quota_unit", "GB")
        )
    except ValueError as exc:
        return None, str(exc)

    return {
        "username": username,
        "password": password,
        "expires": expires,
        "creator_name": creator,
        "ip_limit": limit,
        "quota_bytes": quota
    }, None


def save_account(username, password, expires, protocol,
                 config, creator_name, ip_limit, quota_bytes=0):
    with database() as db:
        result = execute(db, """
            INSERT INTO accounts (
                username,password_hash,password_text,protocol,
                expires,status,created,config_json,creator_name,
                ip_limit,quota_bytes,traffic_used_bytes
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            RETURNING id
        """, (
            username, password_hash(password), password,
            protocol, expires, "Active",
            datetime.now(timezone.utc).isoformat(),
            json.dumps(config), creator_name, ip_limit,
            quota_bytes, 0
        ))
        return result.fetchone()["id"]


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped


def page(title, body, **data):
    inner = render_template_string(body, **data)
    return render_template_string(
        BASE, title=title, body=inner
    )


def account_created(account_id):
    row = get_account(account_id)
    return page(
        "Account Created",
        """
        <div class="card">
          <h2 class="green">Account Created Successfully</h2>
          <div class="output" id="customerMessage">{{ message }}</div>
          <button onclick="copyText(
            document.getElementById('customerMessage').innerText,
            'copyStatus')">Copy Login Details</button>
          <p id="copyStatus" class="small"></p>
          <a class="btn secondary" href="/account/{{ account_id }}">View Account</a>
          <a class="btn secondary" href="/create">Create Another</a>
        </div>
        """,
        account_id=account_id,
        message=account_message(row)
)# =========================================================
# SHARED PAGE DESIGN
# =========================================================

BASE = r"""
<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} - PRIME-NET ADMIN</title>
<style>
*{box-sizing:border-box}
:root{color-scheme:dark}
body{
 margin:0;background:#070d1d;color:#edf2ff;
 font-family:Arial,sans-serif;padding-bottom:25px;
 transition:background .2s,color .2s
}
body.light{background:#edf2fb;color:#17223a;color-scheme:light}
header{
 background:linear-gradient(120deg,#101a35,#20204a,#102b50);
 min-height:76px;padding:13px 14px;
 display:flex;align-items:center;justify-content:space-between;
 gap:10px;position:relative;border-bottom:1px solid #394b82
}
.brand{min-width:0}
header h1{margin:0;color:#55aaff;font-size:21px}
.brand-panel{color:#bd91ff;font-weight:bold;letter-spacing:3px;font-size:11px}
.header-actions{display:flex;align-items:center;gap:7px}
.header-actions button{
 background:#172747;color:#fff;border:1px solid #6073a7;
 width:39px;height:39px;border-radius:10px;font-size:21px;
 cursor:pointer
}
.header-actions a{
 color:#fff;text-decoration:none;font-size:12px;
 border:1px solid #6073a7;border-radius:9px;padding:10px
}
.menu-box{
 display:none;position:absolute;right:14px;top:62px;
 width:min(290px,calc(100vw - 28px));
 max-height:75vh;overflow-y:auto;
 background:#111c35;border:1px solid #53658e;
 border-radius:13px;z-index:50;
 box-shadow:0 15px 40px #0008
}
.menu-box.open{display:block}
.menu-box a{
 display:block;padding:14px 16px;color:#edf2ff;
 text-decoration:none;border-bottom:1px solid #293a5d
}
.menu-box a:last-child{border-bottom:0}
.menu-box a:active,.menu-box a:hover{background:#263a65}
.menu-heading{
 color:#9b8bff;font-size:11px;font-weight:bold;
 letter-spacing:2px;padding:13px 16px 7px
}
.menu-divider{height:1px;background:#3b4d70;margin:5px 0}
main{max-width:980px;margin:18px auto;padding:12px}
.card{
 background:#111b32;border:1px solid #283c69;
 padding:19px;border-radius:16px;margin:13px 0;
 box-shadow:0 8px 24px #0003
}
.card h2{margin-top:0;color:#8a9dff}
label{display:block;color:#cbd7f5;font-size:14px;margin-top:8px}
input,select,textarea{
 width:100%;padding:13px;margin:7px 0 14px;
 background:#091329;color:#fff;border:1px solid #3a4f7d;
 border-radius:9px;font-size:16px
}
textarea{min-height:110px}
button,.btn{
 background:linear-gradient(110deg,#8054dc,#247be0);
 color:white;padding:12px 17px;border:0;border-radius:9px;
 font-weight:bold;cursor:pointer;text-decoration:none;
 display:inline-block;margin:3px
}
button:disabled{opacity:.5;cursor:not-allowed}
.secondary{background:#25395e}
.danger{background:#a83e59}
.option{
 display:block;background:#101e3b;border:1px solid #425b91;
 border-radius:13px;padding:19px;margin:13px 0;
 color:#edf2ff;text-decoration:none
}
.option strong{display:block;color:#9b8bff;font-size:18px;margin-bottom:7px}
.output{
 white-space:pre-wrap;overflow-wrap:anywhere;background:#091329;
 border:1px solid #3a4f7d;padding:14px;border-radius:10px;margin:12px 0
}
.small{color:#aab8d6;font-size:13px}
.green{color:#54d6a2}.red{color:#ff7c91}
.setting-row{padding:10px 0;border-bottom:1px solid #34466c;overflow-wrap:anywhere}
.setting-row strong{color:#a99aff}
table{width:100%;border-collapse:collapse}
td,th{padding:10px;border-bottom:1px solid #34466c;text-align:left;overflow-wrap:anywhere}
.flash{background:#26385d;padding:13px;border-radius:9px;margin:10px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px}
.stat{background:#0c1730;border:1px solid #344a7b;border-radius:12px;padding:16px}
.stat b{display:block;font-size:25px;color:#9b8bff;margin-top:6px}
body.light header{background:linear-gradient(120deg,#dbe5ff,#e6dcff)}
body.light header h1{color:#245fae}
body.light .brand-panel{color:#7044b9}
body.light .header-actions button,body.light .header-actions a{
 background:#fff;color:#17223a;border-color:#c8d3eb
}
body.light .menu-box{background:#fff;border-color:#c8d3eb}
body.light .menu-box a{color:#17223a;border-color:#e1e7f2}
body.light .card,body.light .stat{background:#fff;color:#17223a;border-color:#c8d3eb}
body.light label,body.light .small{color:#52617d}
body.light input,body.light select,body.light textarea{
 background:#f7f9ff;color:#17223a;border-color:#b8c6e1
}
body.light .option{background:#f7f8ff;color:#17223a}
body.light .output{background:#f5f7ff;color:#17223a}
@media(max-width:600px){
 main{padding:8px}
 header h1{font-size:18px}
 header{padding:11px 9px}
 .header-actions{gap:4px}
 .header-actions button{width:36px;height:36px}
 .header-actions a{padding:9px 7px}
 td,th{padding:7px;font-size:13px}
}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>✞ PRIME-NET ✞</h1>
    <div class="brand-panel">ADMIN PANEL</div>
  </div>

  {% if session.get('admin') %}
  <div class="header-actions">
    <button type="button" title="All pages"
      onclick="toggleBox('pagesMenu')">☰</button>
    <button type="button" title="Login settings"
      onclick="toggleBox('settingsMenu')">⋮</button>
    <a href="/logout">Logout</a>
  </div>

  <div class="menu-box" id="pagesMenu">
    <div class="menu-heading">PRIME-NET PAGES</div>
    <a href="/prime-speed">PRIME SPEED</a>
    <a href="/overview">Overview</a>
    <a href="/create">Create Account</a>
    <a href="/manual">Set Manually</a>
    <a href="/clipboard">Paste Config</a>
    <a href="/create-plugs">Create Plugs</a>
    <a href="/renew">Renew Servers</a>
    <a href="/check-accounts">Check Accounts</a>
    <a href="/active">Active Accounts</a>
    <a href="/dead">Dead Accounts</a>
    <a href="/kill">Kill Accounts</a>
    <a href="/control">Control Center</a>
  </div>

  <div class="menu-box" id="settingsMenu">
    <div class="menu-heading">ADMIN SETTINGS</div>
    <a href="/settings">Change Login Method</a>
  </div>
  {% endif %}
</header>

<main>
{% for message in get_flashed_messages() %}
  <div class="flash">{{ message }}</div>
{% endfor %}
{{ body|safe }}
</main>

<script>
function closeMenus(){
 document.querySelectorAll(".menu-box").forEach(
  box=>box.classList.remove("open")
 );
}
function toggleBox(id){
 const box=document.getElementById(id);
 const wasOpen=box.classList.contains("open");
 closeMenus();
 if(!wasOpen)box.classList.add("open");
}
document.addEventListener("click",function(event){
 if(!event.target.closest(".header-actions") &&
    !event.target.closest(".menu-box")){
  closeMenus();
 }
});
function toggleTheme(){
 document.body.classList.toggle("light");
 localStorage.setItem(
  "prime-theme",
  document.body.classList.contains("light")?"light":"dark"
 );
}
(function(){
 if(localStorage.getItem("prime-theme")==="light"){
  document.body.classList.add("light");
 }
})();
function copyText(text,id){
 const status=document.getElementById(id);
 function fallback(){
  const a=document.createElement("textarea");
  a.value=text;
  document.body.appendChild(a);
  a.select();
  const ok=document.execCommand("copy");
  a.remove();
  if(status)status.innerText=ok?"Copied.":"Copy failed.";
 }
 if(navigator.clipboard&&window.isSecureContext){
  navigator.clipboard.writeText(text)
   .then(()=>{if(status)status.innerText="Copied."})
   .catch(fallback);
 }else fallback();
}
</script>
</body>
</html>
"""


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        with database() as db:
            admin = execute(
                db,
                "SELECT * FROM admins WHERE username=?",
                (request.form.get("username", ""),)
            ).fetchone()

        if admin and verify_password(
            request.form.get("password", ""), admin["password"]
        ):
            session.clear()
            session["admin"] = admin["username"]
            return redirect(url_for("prime_speed"))

        flash("Incorrect username or password.")

    return page("Admin Login", """
    <div class="card">
      <h2>PRIME-NET ADMIN SIGN IN</h2>
      <form method="post">
        <label>Username</label>
        <input name="username" autocomplete="username" required>
        <label>Password</label>
        <input name="password" type="password"
          autocomplete="current-password" required>
        <button type="submit">Sign In</button>
      </form>
    </div>
    """)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# HOME AND PRIME SPEED
# =========================================================

@app.route("/")
@login_required
def dashboard():
    return redirect(url_for("prime_speed"))


@app.route("/prime-speed")
@login_required
def prime_speed():
    return page("PRIME SPEED", """
    <section class="speed-screen">
      <div class="speed-brand">PRIME SPEED</div>
      <div class="speed-subtitle">INTERNET SPEED TEST</div>

      <div class="speed-circle-wrap">
        <button id="speedStart" class="speed-circle"
          onclick="startSpeedTest()">
          <span id="speedAction">TEST</span>
          <small id="speedActionSmall">SPEED</small>
        </button>
      </div>

      <div id="speedStatus" class="speed-status">
        Ready to test your internet connection
      </div>

      <div id="speedResults" class="speed-results" hidden>
        <div class="speed-main-result">
          <span id="downloadValue">--</span>
          <small>DOWNLOAD Mbps</small>
        </div>
        <div class="speed-result-grid">
          <div><b id="uploadValue">--</b><small>UPLOAD Mbps</small></div>
          <div><b id="latencyValue">--</b><small>LATENCY ms</small></div>
        </div>
      </div>

      <div id="speedControls" class="speed-controls" hidden>
        <button id="pauseSpeed" onclick="pauseSpeedTest()">Pause</button>
        <button onclick="restartSpeedTest()">Test Again</button>
      </div>

      <p class="speed-note">
        The test measures your internet connection through Cloudflare's
        network. It is not a measurement of an individual PRIME-NET VPN server.
      </p>
      <p class="speed-note">
        The test transfers data and may use part of your mobile data allowance.
        Cloudflare receives your IP address and measurement information.
      </p>
    </section>

    <style>
    .speed-screen{
      min-height:calc(100vh - 125px);
      display:flex;flex-direction:column;
      align-items:center;justify-content:center;
      text-align:center;padding:22px 8px 35px
    }
    .speed-brand{
      font-size:clamp(27px,7vw,42px);
      font-weight:800;letter-spacing:3px;color:#67aaff
    }
    .speed-subtitle{
      color:#a9b8d8;font-size:11px;
      letter-spacing:4px;margin-top:8px
    }
    .speed-circle-wrap{margin:36px 0 22px}
    .speed-circle{
      width:min(70vw,270px);height:min(70vw,270px);
      border-radius:50%;padding:0;margin:0;
      border:8px solid #405e9c;
      outline:5px solid #1c2e54;
      background:radial-gradient(circle at 35% 25%,#4b9cff,#3153bd 55%,#171f61);
      box-shadow:0 0 35px #317cff55,inset 0 0 25px #b5d7ff33;
      display:flex;flex-direction:column;
      align-items:center;justify-content:center;
      font-size:35px;font-weight:900;letter-spacing:2px
    }
    .speed-circle small{font-size:15px;letter-spacing:5px}
    .speed-circle:disabled{opacity:1}
    .speed-status{color:#c5d2ed;font-size:14px;min-height:22px}
    .speed-results{
      width:min(100%,520px);margin-top:25px;
      background:#101b34;border:1px solid #344a7b;
      border-radius:18px;padding:22px
    }
    .speed-main-result span{
      display:block;font-size:clamp(42px,12vw,65px);
      font-weight:800;color:#73b6ff
    }
    .speed-main-result small,.speed-result-grid small{
      display:block;color:#9eafd0;font-size:11px;
      letter-spacing:2px;margin-top:5px
    }
    .speed-result-grid{
      display:grid;grid-template-columns:1fr 1fr;
      gap:12px;margin-top:24px
    }
    .speed-result-grid b{font-size:27px;color:#c4a4ff}
    .speed-controls{margin-top:15px}
    .speed-note{
      max-width:470px;color:#8798ba;
      font-size:11px;line-height:1.6;margin:17px auto 0
    }
    body.light .speed-results{background:#fff;color:#17223a}
    body.light .speed-status{color:#52617d}
    body.light .speed-note{color:#61708a}
    </style>

    <script type="module">
    import SpeedTest from
      "https://esm.sh/@cloudflare/speedtest";

    let engine=null;
    let state="ready";
    let lastResults=null;

    const $=id=>document.getElementById(id);

    function mbps(value){
      if(value===null||value===undefined||!Number.isFinite(value)){
        return "--";
      }
      return (value/1000000).toFixed(2);
    }

    function showValues(results){
      if(!results)return;
      try{
        const down=results.getDownloadBandwidth();
        const up=results.getUploadBandwidth();
        const latency=results.getUnloadedLatency();

        if(Number.isFinite(down))$("downloadValue").textContent=mbps(down);
        if(Number.isFinite(up))$("uploadValue").textContent=mbps(up);
        if(Number.isFinite(latency))$("latencyValue").textContent=
          Math.round(latency);
      }catch(e){}
    }

    function showControls(){
      $("speedControls").hidden=false;
      $("speedResults").hidden=false;
    }

    function updateButton(text,small,disabled){
      $("speedAction").textContent=text;
      $("speedActionSmall").textContent=small;
      $("speedStart").disabled=!!disabled;
    }

    function finishTest(results){
      lastResults=results;
      showValues(results);
      state="finished";
      $("speedStatus").textContent="Speed test completed";
      updateButton("DONE","",true);
      $("pauseSpeed").textContent="Completed";
      showControls();
    }

    function handleError(error,status){
      $("speedStatus").textContent=
        "A measurement could not be completed. " +
        (error||"Check your connection.");
      if(status)$("speedStatus").textContent+=" (HTTP "+status+")";
    }

    function startSpeedTest(){
      if(state==="running"||state==="paused")return;

      if(state==="finished"){
        restartSpeedTest();
        return;
      }

      state="running";
      $("speedResults").hidden=false;
      $("speedControls").hidden=false;
      $("speedStatus").textContent="Testing your connection...";
      updateButton("TESTING","",true);
      $("pauseSpeed").textContent="Pause";

      try{
        engine=new SpeedTest({
          autoStart:false,
          abortTestDuration:60000,
          bandwidthFinishRequestDuration:900,
          measurements:[
            {type:"latency",numPackets:5},
            {type:"download",bytes:100000,count:3,bypassMinDuration:true},
            {type:"download",bytes:1000000,count:3},
            {type:"upload",bytes:100000,count:2},
            {type:"upload",bytes:1000000,count:2},
            {type:"download",bytes:5000000,count:2},
            {type:"upload",bytes:5000000,count:1}
          ]
        });

        engine.onRunningChange=running=>{
          if(running){
            state="running";
            $("speedStatus").textContent="Measuring connection...";
          }
        };
        engine.onResultsChange=()=>{
          showValues(engine.results);
        };
        engine.onFinish=results=>finishTest(results);
        engine.onError=(error,status)=>handleError(error,status);
        engine.play();
      }catch(error){
        state="ready";
        updateButton("TEST","SPEED",false);
        $("speedStatus").textContent=
          "Could not load the speed-test engine. Check your internet connection.";
        console.error(error);
      }
    }

    function pauseSpeedTest(){
      if(!engine)return;

      if(state==="running"){
        engine.pause();
        state="paused";
        $("speedStatus").textContent="Test paused";
        $("pauseSpeed").textContent="Resume";
        updateButton("PAUSED","",false);
      }else if(state==="paused"){
        engine.play();
        state="running";
        $("speedStatus").textContent="Resuming test...";
        $("pauseSpeed").textContent="Pause";
        updateButton("TESTING","",true);
      }
    }

    function restartSpeedTest(){
      if(engine){
        try{engine.pause();}catch(e){}
      }
      engine=null;
      state="ready";
      lastResults=null;
      $("downloadValue").textContent="--";
      $("uploadValue").textContent="--";
      $("latencyValue").textContent="--";
      $("speedResults").hidden=true;
      $("speedControls").hidden=true;
      $("speedStatus").textContent="Ready to test your internet connection";
      updateButton("TEST","SPEED",false);
    }

    window.startSpeedTest=startSpeedTest;
    window.pauseSpeedTest=pauseSpeedTest;
    window.restartSpeedTest=restartSpeedTest;
    </script>
    """)# =========================================================
# OVERVIEW
# =========================================================

@app.route("/overview")
@login_required
def overview():
    return redirect(url_for("control"))


@app.route("/create")
@login_required
def create():
    refresh_expired_accounts()
    return page("Create Account", """
    <div class="card">
      <h2>Create Customer Account</h2>
      <a class="option" href="/clipboard">
        <strong>Paste Config</strong>
        Import a supported VLESS, VMess, Trojan or Shadowsocks link.
      </a>
      <a class="option" href="/manual">
        <strong>Set Manually</strong>
        Build a configuration using the selected protocol and fields.
      </a>
      <a class="option" href="/create-plugs">
        <strong>Create Plugs</strong>
        Save a supported PRIME-NET JSON configuration.
      </a>
    </div>
    """)


# =========================================================
# MANUAL ACCOUNT
# =========================================================

@app.route("/manual", methods=["GET", "POST"])
@login_required
def manual():
    if request.method == "POST":
        fields, problem = validate_customer_fields()
        if problem:
            flash(problem)
            return redirect(url_for("manual"))

        protocol = request.form.get("protocol", "").upper()
        if protocol not in ("VLESS", "VMESS", "TROJAN", "SHADOWSOCKS"):
            flash("Select a supported protocol.")
            return redirect(url_for("manual"))

        excluded = {
            "username", "password", "expires", "creator_name",
            "ip_limit", "quota_amount", "quota_unit
        }
        config = {
            key: value.strip()
            for key, value in request.form.items()
            if key not in excluded
        }
        config["protocol"] = protocol
        config["mode"] = "manual"

        if not config.get("server") or not config.get("port") or not config.get("secret"):
            flash("Server, port and protocol credential are required.")
            return redirect(url_for("manual"))

        try:
            port = int(config["port"])
            if not 1 <= port <= 65535:
                raise ValueError()
        except (ValueError, TypeError):
            flash("Enter a valid port from 1 to 65535.")
            return redirect(url_for("manual"))

        if protocol == "SHADOWSOCKS":
            config["transport"] = "tcp"
            config["security"] = "none"
            if not config.get("method"):
                flash("Choose a Shadowsocks method.")
                return redirect(url_for("manual"))
        else:
            if not config.get("transport") or not config.get("security"):
                flash("Choose a transport and security setting.")
                return redirect(url_for("manual"))

        if config.get("security") == "reality":
            if protocol != "VLESS":
                flash("REALITY is only supported for VLESS.")
                return redirect(url_for("manual"))
            if not config.get("public_key"):
                flash("Enter the REALITY public key.")
                return redirect(url_for("manual"))

        if config.get("transport") == "grpc" and not config.get("service_name"):
            flash("Enter the gRPC service name.")
            return redirect(url_for("manual"))

        if config.get("security") == "tls" and not config.get("sni"):
            flash("Enter the TLS SNI.")
            return redirect(url_for("manual"))

        config["proxy"] = str(config.get("proxy", "")).strip()
        config["proxy_port"] = str(config.get("proxy_port") or "8080")

        if config["proxy"]:
            try:
                pport = int(config["proxy_port"])
                if not 1 <= pport <= 65535:
                    raise ValueError()
            except ValueError:
                flash("Enter a valid proxy port.")
                return redirect(url_for("manual"))

        config["mux"] = "true" if config.get("mux") == "true" else "false"

        try:
            account_id = save_account(
                fields["username"], fields["password"],
                fields["expires"], protocol, config,
                fields["creator_name"], fields["ip_limit"],
                fields["quota_bytes"]
            )
        except Exception:
            app.logger.exception("Manual account creation failed")
            flash("Could not create account. The username may already exist.")
            return redirect(url_for("manual"))

        return account_created(account_id)

    return page("Set Manually", """
    <div class="card">
      <h2>Set Manually</h2>
      <form method="post">
        <label>Customer Username</label>
        <input name="username" required>

        <label>Customer Password</label>
        <input name="password" type="password" minlength="8" required>

        <label>Expiry Date</label>
        <input name="expires" type="date" min="{{ today }}" required>

        <label>Device Limit</label>
        <input name="ip_limit" type="number" min="0" value="0" required>
        <p class="small">0 means unlimited devices.</p>

        <label>Data Quota Amount</label>
        <input name="quota_amount" type="number" min="0" step="any" value="0" required>

        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option>
          <option selected>GB</option>
          <option>TB</option>
        </select>

        <p class="small">
          0 means unlimited quota. Accurate usage enforcement requires
          a connected traffic feed.
        </p>

        <label>Creator Name</label>
        <input name="creator_name" required>

        """ + PROTOCOL_FORM + """
        <button type="submit">Create Account</button>
      </form>
    </div>
    """, today=date.today().isoformat())


# =========================================================
# CLIPBOARD IMPORT
# =========================================================

@app.route("/clipboard", methods=["GET", "POST"])
@login_required
def clipboard():
    if request.method == "POST":
        fields, problem = validate_customer_fields()
        if problem:
            flash(problem)
            return redirect(url_for("clipboard"))

        link = request.form.get("config", "").strip()
        if len(link) > 50000:
            flash("Configuration link is too large.")
            return redirect(url_for("clipboard"))

        parsed = decode_config(link)
        if not parsed:
            flash("Unsupported or invalid configuration link.")
            return redirect(url_for("clipboard"))

        config = {
            "mode": "clipboard",
            "link": link,
            "parsed": parsed
        }

        try:
            account_id = save_account(
                fields["username"], fields["password"],
                fields["expires"], parsed.get("protocol", "UNKNOWN"),
                config, fields["creator_name"], fields["ip_limit"],
                fields["quota_bytes"]
            )
        except Exception:
            app.logger.exception("Clipboard account creation failed")
            flash("Could not create account. The username may already exist.")
            return redirect(url_for("clipboard"))

        return account_created(account_id)

    return page("Paste Config", """
    <div class="card">
      <h2>Paste Config</h2>
      <form method="post">
        <label>VPN Configuration Link</label>
        <textarea name="config" placeholder="Paste a supported VPN link" required></textarea>

        <label>Customer Username</label>
        <input name="username" required>

        <label>Customer Password</label>
        <input name="password" type="password" minlength="8" required>

        <label>Expiry Date</label>
        <input name="expires" type="date" min="{{ today }}" required>

        <label>Device Limit</label>
        <input name="ip_limit" type="number" min="0" value="0" required>
        <p class="small">0 means unlimited devices.</p>

        <label>Data Quota Amount</label>
        <input name="quota_amount" type="number" min="0" step="any" value="0" required>

        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option>
          <option selected>GB</option>
          <option>TB</option>
        </select>

        <label>Creator Name</label>
        <input name="creator_name" required>

        <button type="submit">Import Account</button>
      </form>
    </div>
    """, today=date.today().isoformat())


# =========================================================
# CREATE PLUGS
# =========================================================

@app.route("/create-plugs", methods=["GET", "POST"])
@login_required
def create_plugs():
    if request.method == "POST":
        fields, problem = validate_customer_fields()
        if problem:
            flash(problem)
            return redirect(url_for("create_plugs"))

        raw = request.form.get("config_json", "").strip()
        if len(raw) > 100000:
            flash("Configuration JSON is too large.")
            return redirect(url_for("create_plugs"))

        try:
            config = json.loads(raw)
            if not isinstance(config, dict):
                raise ValueError("The JSON root must be an object.")

            protocol = str(config.get("protocol", "")).upper()
            if protocol not in ("VLESS", "VMESS", "TROJAN", "SHADOWSOCKS"):
                raise ValueError("Unsupported protocol in JSON.")

            if config.get("mode") == "clipboard":
                raise ValueError("Use Paste Config for imported share links.")

            required = ("server", "port", "secret")
            if any(not str(config.get(k, "")).strip() for k in required):
                raise ValueError("JSON must contain server, port and secret.")

            config["protocol"] = protocol
            config["mode"] = "manual"

            try:
                port = int(config["port"])
                if not 1 <= port <= 65535:
                    raise ValueError()
            except Exception:
                raise ValueError("JSON contains an invalid port.")

            if protocol == "SHADOWSOCKS":
                config["transport"] = "tcp"
                config["security"] = "none"
                if not config.get("method"):
                    raise ValueError("Shadowsocks JSON needs method.")
            elif config.get("security") == "reality":
                if protocol != "VLESS" or not config.get("public_key"):
                    raise ValueError("REALITY requires VLESS and public_key.")

            if not make_config(config):
                raise ValueError("Could not generate a share link from this JSON.")

        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            flash("Invalid configuration: " + str(exc))
            return redirect(url_for("create_plugs"))

        try:
            account_id = save_account(
                fields["username"], fields["password"],
                fields["expires"], protocol, config,
                fields["creator_name"], fields["ip_limit"],
                fields["quota_bytes"]
            )
        except Exception:
            app.logger.exception("Create Plugs failed")
            flash("Could not create account. The username may already exist.")
            return redirect(url_for("create_plugs"))

        return account_created(account_id)

    example = {
        "profile_name": "PrimeNet Server",
        "protocol": "VLESS",
        "server": "server.example.com",
        "port": 443,
        "secret": "YOUR-UUID",
        "transport": "ws",
        "security": "tls",
        "sni": "server.example.com",
        "path": "/",
        "host": "server.example.com",
        "proxy": "",
        "proxy_port": "8080",
        "payload": "",
        "mux": "false"
    }

    return page("Create Plugs", """
    <div class="card">
      <h2>Create Plugs</h2>
      <p class="small">
        Enter a JSON object using supported PRIME-NET configuration keys.
        This is not an arbitrary Xray JSON importer.
      </p>

      <form method="post">
        <label>Customer Username</label>
        <input name="username" required>

        <label>Customer Password</label>
        <input name="password" type="password" minlength="8" required>

        <label>Expiry Date</label>
        <input name="expires" type="date" min="{{ today }}" required>

        <label>Device Limit</label>
        <input name="ip_limit" type="number" min="0" value="0" required>

        <label>Data Quota Amount</label>
        <input name="quota_amount" type="number" min="0" step="any" value="0" required>

        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option>
          <option selected>GB</option>
          <option>TB</option>
        </select>

        <label>Creator Name</label>
        <input name="creator_name" required>

        <label>Configuration JSON</label>
        <textarea name="config_json" rows="15" required>{{ example }}</textarea>

        <button type="submit">Validate and Create Plug</button>
      </form>
    </div>
    """, today=date.today().isoformat(),
    example=json.dumps(example, indent=2))


# =========================================================
# ACCOUNT DETAILS
# =========================================================

@app.route("/account/<int:account_id>")
@login_required
def account(account_id):
    refresh_expired_accounts()
    row = get_account(account_id)

    if not row:
        flash("Account not found.")
        return redirect(url_for("active_accounts"))

    config = load_config(row)
    output = make_config(config)
    settings_list = []

    labels = {
        "transport": "Transport",
        "security": "Security",
        "flow": "Flow",
        "path": "Path",
        "host": "Host",
        "sni": "SNI",
        "fingerprint": "Fingerprint",
        "alpn": "ALPN",
        "public_key": "REALITY Public Key",
        "short_id": "REALITY Short ID",
        "spider_x": "SpiderX",
        "service_name": "gRPC Service Name",
        "grpc_mode": "gRPC Mode",
        "alterid": "Alter ID",
        "encryption": "Encryption",
        "method": "Shadowsocks Method",
        "proxy": "Proxy",
        "proxy_port": "Proxy Port",
        "payload": "Payload",
        "mux": "Mux"
    }

    for key, label in labels.items():
        value = config.get(key)
        if value not in (None, ""):
            settings_list.append({
                "label": label,
                "value": str(value)
            })

    quota = int(row["quota_bytes"] or 0)
    used = int(row["traffic_used_bytes"] or 0)

    return page("Account Details", """
    <div class="card">
      <h2>Account Details</h2>
      <p><b>Username:</b> {{ row.username }}</p>
      <p><b>Password:</b> {{ row.password_text or 'Unavailable' }}</p>
      <p><b>Protocol:</b> {{ row.protocol }}</p>
      <p><b>Created:</b> {{ row.created }}</p>
      <p><b>Expiry:</b> {{ row.expires }}</p>
      <p><b>Creator:</b> {{ row.creator_name or 'Not recorded' }}</p>
      <p><b>Device Limit:</b> {{ 'Unlimited' if not row.ip_limit else row.ip_limit }}</p>
      <p><b>Quota:</b> {{ quota_text }}</p>
      <p><b>Recorded Usage:</b> {{ used_text }}</p>
      <p><b>Status:</b> {{ status }}</p>
      <p class="small">Usage is only as accurate as the traffic data supplied to this panel.</p>
      {% if row.dead_reason %}
        <p><b>Reason:</b> {{ row.dead_reason }}</p>
      {% endif %}
    </div>

    <div class="card">
      <h2>Customer Login Message</h2>
      <div class="output" id="loginMessage">{{ message }}</div>
      <button onclick="copyText(
        document.getElementById('loginMessage').innerText,
        'messageStatus')">Copy Login Message</button>
      <p id="messageStatus" class="small"></p>
    </div>

    <div class="card">
      <h2>VPN Configuration</h2>
      {% if output %}
        <div class="output" id="configOutput">{{ output }}</div>
        <button onclick="copyText(
          document.getElementById('configOutput').innerText,
          'configStatus')">Copy Configuration</button>
        <p id="configStatus" class="small"></p>
      {% else %}
        <p class="red">No valid share link could be generated.</p>
      {% endif %}
    </div>

    <div class="card">
      <h2>Saved Configuration Settings</h2>
      {% for item in settings_list %}
        <div class="setting-row">
          <strong>{{ item.label }}:</strong> {{ item.value }}
        </div>
      {% else %}
        <p>No additional settings recorded.</p>
      {% endfor %}
    </div>

    <a class="btn secondary"
       href="/renew?username={{ row.username|urlencode }}">Renew Account</a>
    <a class="btn secondary" href="/active">Active Accounts</a>
    """,
    row=row, output=output, settings_list=settings_list,
    message=account_message(row),
    quota_text="Unlimited" if not quota else format_bytes(quota),
    used_text=format_bytes(used),
    status=account_status(row))


# =========================================================
# ACTIVE ACCOUNTS
# =========================================================

@app.route("/active")
@login_required
def active_accounts():
    refresh_expired_accounts()
    with database() as db:
        rows = execute(db, """
            SELECT * FROM accounts
            WHERE status='Active'
            ORDER BY id DESC
        """).fetchall()

    return page("Active Accounts", """
    <div class="card">
      <h2 class="green">Active Accounts</h2>
      {% for row in rows %}
        <div class="card">
          <h3 class="green">{{ row.username }}</h3>
          <p>Password: {{ row.password_text or 'Unavailable' }}</p>
          <p>Expiry: {{ row.expires }}</p>
          <p>Quota: {{ 'Unlimited' if not row.quota_bytes else quota(row.quota_bytes) }}</p>
          <p>Recorded usage: {{ quota(row.traffic_used_bytes or 0) }}</p>
          <p>Device limit: {{ 'Unlimited' if not row.ip_limit else row.ip_limit }}</p>
          <p>Protocol: {{ row.protocol }}</p>
          <a class="btn" href="/account/{{ row.id }}">View / Copy</a>
          <a class="btn secondary"
             href="/renew?username={{ row.username|urlencode }}">Renew</a>
        </div>
      {% else %}
        <p>No active accounts.</p>
      {% endfor %}
    </div>
    """, rows=rows, quota=format_bytes)


# =========================================================
# DEAD ACCOUNTS
# =========================================================

@app.route("/dead")
@login_required
def dead_accounts():
    refresh_expired_accounts()
    with database() as db:
        rows = execute(db, """
            SELECT * FROM accounts
            WHERE status IN ('Dead','Killed')
            ORDER BY id DESC
        """).fetchall()

    return page("Dead Accounts", """
    <div class="card">
      <h2 class="red">Dead Accounts</h2>
      {% for row in rows %}
        <div class="card">
          <h3 class="red">{{ row.username }}</h3>
          <p>Protocol: {{ row.protocol }}</p>
          <p>Expiry: {{ row.expires }}</p>
          <p>Ended: {{ row.ended or 'Not recorded' }}</p>
          <p>Reason: {{ row.dead_reason or row.status }}</p>
          <a class="btn secondary" href="/account/{{ row.id }}">View Record</a>
          <a class="btn secondary"
             href="/renew?username={{ row.username|urlencode }}">Renew</a>
        </div>
      {% else %}
        <p>No dead accounts.</p>
      {% endfor %}
    </div>
    """, rows=rows)


@app.route("/records")
@login_required
def records():
    return redirect(url_for("check_accounts"))


# =========================================================
# CHECK ACCOUNTS
# =========================================================

@app.route("/check-accounts")
@login_required
def check_accounts():
    refresh_expired_accounts()
    query = request.args.get("q", "").strip()

    with database() as db:
        if query:
            rows = execute(db, """
                SELECT * FROM accounts
                WHERE username LIKE ?
                ORDER BY id DESC
            """, ("%" + query + "%",)).fetchall()
        else:
            rows = execute(db, """
                SELECT * FROM accounts ORDER BY id DESC
            """).fetchall()

    return page("Check Accounts", """
    <div class="card">
      <h2>Check Accounts</h2>
      <form method="get">
        <label>Search Customer Username</label>
        <input name="q" value="{{ query }}" placeholder="Enter username">
        <button type="submit">Search</button>
      </form>
      {% for row in rows %}
        <div class="card">
          <h3>{{ row.username }}</h3>
          <p>Status: <b>{{ row.status }}</b></p>
          <p>Expiry: {{ row.expires }}</p>
          <p>Quota: {{ 'Unlimited' if not row.quota_bytes else quota(row.quota_bytes) }}</p>
          <p>Recorded usage: {{ quota(row.traffic_used_bytes or 0) }}</p>
          <p>Protocol: {{ row.protocol }}</p>
          <a class="btn" href="/account/{{ row.id }}">Open Account</a>
        </div>
      {% else %}
        <p>No matching accounts.</p>
      {% endfor %}
    </div>
    """, rows=rows, query=query, quota=format_bytes)


# =========================================================
# RENEW SERVERS
# =========================================================

@app.route("/renew", methods=["GET", "POST"])
@login_required
def renew():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        expiry = request.form.get("expires", "")

        try:
            new_date = date.fromisoformat(expiry)
            if new_date < date.today():
                raise ValueError("Expiry date cannot be in the past.")

            quota = bytes_from_form(
                request.form.get("quota_amount", "0"),
                request.form.get("quota_unit", "GB")
            )
        except Exception as exc:
            flash("Check the expiry date and quota amount: " + str(exc))
            return redirect(url_for("renew"))

        with database() as db:
            row = execute(db, """
                SELECT * FROM accounts WHERE username=?
            """, (username,)).fetchone()

            if not row or not verify_password(password, row["password_hash"]):
                flash("Customer username or password is incorrect.")
            else:
                execute(db, """
                    UPDATE accounts
                    SET expires=?,status='Active',ended=NULL,
                        dead_reason=NULL,quota_bytes=?,traffic_used_bytes=0
                    WHERE id=?
                """, (expiry, quota, row["id"]))

                try:
                    execute(db, """
                        DELETE FROM client_sessions WHERE account_id=?
                    """, (row["id"],))
                except Exception:
                    app.logger.info(
                        "Session table not present during renewal."
                    )

                flash("Account renewed. Recorded usage was reset to zero.")
                return redirect(url_for(
                    "account", account_id=row["id"]
                ))

    return page("Renew Servers", """
    <div class="card">
      <h2>Renew Customer Account</h2>
      <form method="post">
        <label>Customer Username</label>
        <input name="username" value="{{ username }}" required>

        <label>Customer Password</label>
        <input name="password" type="password" required>

        <label>New Expiry Date</label>
        <input name="expires" type="date" min="{{ today }}" required>

        <label>New Quota Amount</label>
        <input name="quota_amount" type="number" min="0" step="any" value="0" required>

        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option>
          <option selected>GB</option>
          <option>TB</option>
        </select>

        <p class="small">
          0 means unlimited. Resetting panel usage does not reset usage
          on a separate VPN server.
        </p>
        <button type="submit">Renew Account</button>
      </form>
    </div>
    """, username=request.args.get("username", ""),
    today=date.today().isoformat())


# =========================================================
# KILL ACCOUNT
# =========================================================

@app.route("/kill", methods=["GET", "POST"])
@login_required
def kill():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with database() as db:
            row = execute(db, """
                SELECT * FROM accounts WHERE username=?
            """, (username,)).fetchone()

            if not row or not verify_password(password, row["password_hash"]):
                flash("Customer username or password is incorrect.")
            else:
                execute(db, """
                    UPDATE accounts
                    SET status='Killed',ended=?,dead_reason='Killed'
                    WHERE id=?
                """, (
                    datetime.now(timezone.utc).isoformat(),
                    row["id"]
                ))

                try:
                    execute(db, """
                        DELETE FROM client_sessions WHERE account_id=?
                    """, (row["id"],))
                except Exception:
                    app.logger.warning("Session cleanup unavailable.")

                flash("Account killed. Its record has been preserved.")

        return redirect(url_for("dead_accounts"))

    return page("Kill Account", """
    <div class="card">
      <h2 class="red">Kill Customer Account</h2>
      <form method="post">
        <label>Customer Username</label>
        <input name="username" required>

        <label>Customer Password</label>
        <input name="password" type="password" required>

        <button class="danger">Kill Account</button>
      </form>
    </div>
    """)# =========================================================
# CONTROL CENTER
# =========================================================

@app.route("/control")
@login_required
def control():
    refresh_expired_accounts()
    capture_usage_observations()
    periods = traffic_period_totals()

    with database() as db:
        total = execute(
            db, "SELECT COUNT(*) AS n FROM accounts"
        ).fetchone()["n"]

        active = execute(
            db, "SELECT COUNT(*) AS n FROM accounts WHERE status='Active'"
        ).fetchone()["n"]

        dead = execute(
            db, """
            SELECT COUNT(*) AS n FROM accounts
            WHERE status IN ('Dead','Killed')
            """
        ).fetchone()["n"]

        quota_total = execute(
            db, """
            SELECT COALESCE(SUM(quota_bytes),0) AS n
            FROM accounts
            """
        ).fetchone()["n"]

        used_total = execute(
            db, """
            SELECT COALESCE(SUM(traffic_used_bytes),0) AS n
            FROM accounts
            """
        ).fetchone()["n"]

    largest = max(
        periods["daily"],
        periods["monthly"],
        periods["yearly"],
        1
    )

    rings = [
        {
            "name": "DAILY USAGE",
            "value": periods["daily"],
            "percent": min(100, periods["daily"] * 100 / largest)
        },
        {
            "name": "MONTHLY USAGE",
            "value": periods["monthly"],
            "percent": min(100, periods["monthly"] * 100 / largest)
        },
        {
            "name": "YEARLY USAGE",
            "value": periods["yearly"],
            "percent": min(100, periods["yearly"] * 100 / largest)
        }
    ]

    return page("Control Center", """
    <div class="card">
      <h2>Control Center</h2>
      <div class="grid">
        <div class="stat">
          Total Accounts
          <b>{{ total }}</b>
        </div>
        <div class="stat">
          Active Accounts
          <b>{{ active }}</b>
        </div>
        <div class="stat">
          Dead / Killed
          <b>{{ dead }}</b>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Traffic Overview</h2>
      <p>Recorded cumulative usage: <b>{{ used }}</b></p>
      <p>Sum of assigned quotas: <b>{{ quota }}</b></p>
      <p class="small">
        These rings show increases in recorded account usage observed
        by the panel. They are not exact per-packet carrier records.
        A connected VPN traffic feed is needed for accurate live
        daily, monthly and yearly accounting.
      </p>

      <div class="usage-rings">
        {% for ring in rings %}
        <div class="usage-item">
          <div class="usage-circle"
               style="--progress:{{ ring.percent }}%">
            <div class="usage-inner">
              <strong>{{ bytes_text(ring.value) }}</strong>
            </div>
          </div>
          <div class="usage-label">{{ ring.name }}</div>
        </div>
        {% endfor %}
      </div>

      <p class="small">
        Ring fill compares the three recorded periods with the
        largest period shown. It is not a percentage of a data quota.
      </p>
    </div>

    <div class="card">
      <h2>Individual Customer Speeds</h2>
      <p class="small">
        Individual customer upload and download speeds are unavailable
        until a VPN server traffic feed supplies per-customer speed data.
        The PRIME SPEED page tests the device's internet connection,
        not each customer's VPN tunnel.
      </p>
    </div>

    <div class="card">
      <h2>Panel Connectivity Check</h2>
      <p class="small">
        This checks whether the panel responds. It does not test VPN
        server health or internet throughput.
      </p>
      <button onclick="checkPanel()">Test Panel</button>
      <p id="panelResult" class="small"></p>
    </div>

    <style>
    .usage-rings{
      display:grid;
      grid-template-columns:repeat(3,minmax(0,1fr));
      gap:12px;margin:25px 0 12px
    }
    .usage-item{text-align:center;min-width:0}
    .usage-circle{
      width:min(25vw,125px);
      height:min(25vw,125px);
      margin:auto;border-radius:50%;
      display:grid;place-items:center;
      background:conic-gradient(
        #438cff var(--progress),
        #293957 0
      );
      box-shadow:0 0 17px #347bff25
    }
    .usage-inner{
      width:76%;height:76%;border-radius:50%;
      display:grid;place-items:center;
      background:#111b32;padding:5px
    }
    .usage-inner strong{
      color:#fff;font-size:clamp(10px,2.7vw,15px);
      overflow-wrap:anywhere
    }
    .usage-label{
      margin-top:12px;font-size:10px;
      font-weight:bold;letter-spacing:1px;
      color:#aebfe0
    }
    body.light .usage-inner{background:#fff}
    body.light .usage-inner strong{color:#17223a}
    body.light .usage-label{color:#52617d}
    @media(max-width:380px){
      .usage-rings{gap:5px}
      .usage-label{font-size:9px}
    }
    </style>

    <script>
    async function checkPanel(){
      const out=document.getElementById("panelResult");
      const start=performance.now();
      try{
        const response=await fetch("/health",{cache:"no-store"});
        const ms=Math.round(performance.now()-start);
        out.innerText=response.ok
          ?"Panel responded in "+ms+" ms"
          :"Panel returned HTTP "+response.status;
      }catch(error){
        out.innerText="Panel check failed.";
      }
    }
    </script>
    """,
    total=total,
    active=active,
    dead=dead,
    used=format_bytes(used_total),
    quota=format_bytes(quota_total),
    rings=rings,
    bytes_text=format_bytes)


# =========================================================
# HEALTH
# =========================================================

@app.route("/health")
def health():
    return jsonify({
        "ok": True,
        "service": "PRIME-NET admin panel"
    })


# =========================================================
# CHANGE ADMIN LOGIN
# =========================================================

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        pin = request.form.get("pin", "")
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        expected = os.environ.get("ADMIN_PIN", "")

        if not expected or not hmac.compare_digest(pin, expected):
            flash("Incorrect security PIN.")
        elif not username or len(password) < 8:
            flash("Enter a username and password of at least 8 characters.")
        else:
            try:
                with database() as db:
                    result = execute(db, """
                        UPDATE admins
                        SET username=?,password=?
                        WHERE username=?
                    """, (
                        username,
                        password_hash(password),
                        session["admin"]
                    ))

                    if result.rowcount != 1:
                        raise RuntimeError("Admin record not found.")

                session.clear()
                flash("Admin login changed. Sign in again.")
                return redirect(url_for("login"))

            except Exception:
                app.logger.exception("Admin login update failed")
                flash("Could not update login. The username may already exist.")

    return page("Change Login Method", """
    <div class="card">
      <h2>Change Admin Login</h2>
      <form method="post">
        <label>Existing Security PIN</label>
        <input name="pin" type="password"
          minlength="5" maxlength="5" required>

        <label>New Admin Username</label>
        <input name="username" required>

        <label>New Admin Password</label>
        <input name="password" type="password"
          minlength="8" required>

        <button type="submit">Save New Login</button>
      </form>
    </div>
    """)


# =========================================================
# ANDROID CLIENT API
# =========================================================

from client_api import register_client_api

register_client_api(
    app,
    database,
    execute,
    verify_password,
    make_config,
    decode_config
)


# =========================================================
# ERROR HANDLING
# =========================================================

@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/api/"):
        return jsonify({
            "error": "API endpoint not found.",
            "code": "not_found"
        }), 404

    return page(
        "Not Found",
        "<div class='card'>Page not found.</div>"
    ), 404


@app.errorhandler(500)
def server_error(error):
    app.logger.exception("Internal server error")

    if request.path.startswith("/api/"):
        return jsonify({
            "error": "Internal server error.",
            "code": "server_error"
        }), 500

    return page(
        "Error",
        "<div class='card'>Something went wrong. Check the deployment logs.</div>"
    ), 500


# =========================================================
# START APPLICATION
# =========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000))
)
