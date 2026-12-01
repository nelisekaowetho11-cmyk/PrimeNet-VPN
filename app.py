import os
import json
import secrets
import hashlib
from datetime import datetime, date, timedelta
from functools import wraps
from html import escape

from flask import (
    Flask, request, session, redirect, url_for,
    render_template_string, jsonify, flash, abort
)

from database import (
    database, execute, init_db,
    password_hash, verify_password,
    get_admin_by_username, get_admin_by_id,
    create_admin, deactivate_admin,
    list_admins,
    normalize_device_id, find_account_by_device_id
)

from vpn_config import (
    make_config, decode_config,
    bytes_from_form, format_bytes
)


# =========================================================
# APP CONFIGURATION
# =========================================================

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "true").lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12)
)

init_db()
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USE_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))


# =========================================================
# AVATARS - EACH ADMINISTRATOR HAS A SAVED CHOICE
# =========================================================

AVATARS = [
    {"id": "1", "name": "Blue Robot", "emoji": "🤖", "color": "#1768d1"},
    {"id": "2", "name": "Astronaut", "emoji": "🧑‍🚀", "color": "#5145c8"},
    {"id": "3", "name": "Fox", "emoji": "🦊", "color": "#c65b25"},
    {"id": "4", "name": "Tiger", "emoji": "🐯", "color": "#bd7b18"},
    {"id": "5", "name": "Dolphin", "emoji": "🐬", "color": "#087eaa"},
    {"id": "6", "name": "Owl", "emoji": "🦉", "color": "#76512f"},
    {"id": "7", "name": "Rocket", "emoji": "🚀", "color": "#a13d72"},
    {"id": "8", "name": "Alien", "emoji": "👾", "color": "#38834d"},
    {"id": "9", "name": "Lion", "emoji": "🦁", "color": "#a16a16"},
    {"id": "10", "name": "Crystal", "emoji": "💎", "color": "#167e91"}
]
AVATAR_BY_ID = {item["id"]: item for item in AVATARS}


def avatar_for(admin):
    admin_id = int(admin.get("id") or 1)
    avatar_id = str(admin.get("avatar_id") or ((admin_id - 1) % 10 + 1))
    return AVATAR_BY_ID.get(avatar_id, AVATARS[0])


# =========================================================
# DATABASE MIGRATIONS - ADD COLUMNS, NEVER DROP TABLES
# =========================================================

def get_table_columns(connection, table_name):
    if USE_POSTGRES:
        rows = execute(
            connection,
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema() AND table_name = ?
            """,
            (table_name,)
        ).fetchall()
        return {row["column_name"] for row in rows}

    rows = execute(connection, f"PRAGMA table_info({table_name})").fetchall()
    return {row["name"] for row in rows}


def make_trial_code(connection):
    for _ in range(10):
        code = "PRIME-" + secrets.token_hex(6).upper()
        exists = execute(
            connection,
            "SELECT id FROM accounts WHERE trial_code = ? LIMIT 1",
            (code,)
        ).fetchone()
        if not exists:
            return code
    raise RuntimeError("Could not generate a unique trial code. Please try again.")


def ensure_app_columns():
    with database() as connection:
        account_columns = get_table_columns(connection, "accounts")
        account_additions = {
            "visible_name": "TEXT DEFAULT ''",
            "creation_method": "TEXT DEFAULT 'Clipboard'",
            "trial_code": "TEXT DEFAULT ''"
        }
        for column, definition in account_additions.items():
            if column not in account_columns:
                execute(connection, f"ALTER TABLE accounts ADD COLUMN {column} {definition}")

        admin_columns = get_table_columns(connection, "admins")
        avatar_column_was_added = "avatar_id" not in admin_columns
        if avatar_column_was_added:
            execute(connection, "ALTER TABLE admins ADD COLUMN avatar_id TEXT DEFAULT '1'")

        # Every existing account receives a code without changing its other data.
        old_accounts = execute(
            connection,
            "SELECT id FROM accounts WHERE trial_code IS NULL OR trial_code = ''"
        ).fetchall()
        for row in old_accounts:
            execute(
                connection,
                "UPDATE accounts SET trial_code = ? WHERE id = ?",
                (make_trial_code(connection), row["id"])
            )

        # On the first upgrade, assign existing administrators different
        # starting avatars. On later restarts, preserve each saved choice.
        if avatar_column_was_added:
            old_admins = execute(connection, "SELECT id FROM admins ORDER BY id ASC").fetchall()
        else:
            old_admins = execute(
                connection,
                "SELECT id FROM admins WHERE avatar_id IS NULL OR avatar_id = '' ORDER BY id ASC"
            ).fetchall()
        for row in old_admins:
            avatar_id = str((int(row["id"]) - 1) % len(AVATARS) + 1)
            execute(connection, "UPDATE admins SET avatar_id = ? WHERE id = ?", (avatar_id, row["id"]))

        execute(
            connection,
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_trial_code ON accounts(trial_code)"
        )
        execute(
            connection,
            "CREATE INDEX IF NOT EXISTS idx_traffic_events_created ON traffic_usage_events(created_at)"
        )


ensure_app_columns()


# =========================================================
# GENERAL HELPERS
# =========================================================

def as_dict(row):
    return dict(row) if row is not None else None


def safe_text(value):
    return escape(str(value if value is not None else ""))


def current_admin():
    admin_id = session.get("admin_id")
    if not admin_id:
        return None

    with database() as connection:
        admin = get_admin_by_id(connection, admin_id)

    if not admin:
        session.clear()
        return None

    admin = as_dict(admin)
    if not admin.get("is_active"):
        session.clear()
        return None

    if int(admin.get("session_version") or 0) != int(session.get("session_version", -1)):
        session.clear()
        return None

    avatar = avatar_for(admin)
    admin["avatar_id"] = avatar["id"]
    admin["avatar_name"] = avatar["name"]
    admin["avatar_emoji"] = avatar["emoji"]
    admin["avatar_color"] = avatar["color"]
    return admindef login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not current_admin():
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


def owner_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        admin = current_admin()
        if not admin:
            return redirect(url_for("login"))
        if admin.get("role") != "owner":
            abort(403)
        return function(*args, **kwargs)
    return wrapper


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def check_csrf():
    supplied = str(request.form.get("csrf_token", ""))
    expected = str(session.get("csrf_token", ""))
    return bool(expected) and secrets.compare_digest(supplied, expected)


def parse_expiry(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        raise ValueError("Invalid expiry date.")


def account_status(account):
    account = as_dict(account)
    if not account:
        return "Not found"

    stored_status = str(account.get("status") or "Active")
    if stored_status != "Active":
        return stored_status

    expiry = account.get("expires")
    if expiry:
        try:
            expiry_date = date.fromisoformat(str(expiry)[:10])
            if expiry_date < date.today():
                return "Expired"
        except ValueError:
            return "Invalid expiry"

    quota = int(account.get("quota_bytes") or 0)
    used = int(account.get("traffic_used_bytes") or 0)
    if quota > 0 and used >= quota:
        return "Quota reached"
    return "Active"


def get_accounts():
    with database() as connection:
        rows = execute(connection, "SELECT * FROM accounts ORDER BY id DESC").fetchall()
    return [as_dict(row) for row in rows]


def get_account(account_id):
    with database() as connection:
        row = execute(
            connection,
            "SELECT * FROM accounts WHERE id = ? LIMIT 1",
            (account_id,)
        ).fetchone()
    return as_dict(row)


def render_content(template, **values):
    return render_template_string(template, **values)


def page(title, content, active=""):
    admin = current_admin()
    return render_template_string(
        BASE_TEMPLATE,
        title=title,
        content=content,
        admin=admin,
        active=active,
        csrf=csrf_token()
    )


def usage_total(start_date, end_date):
    start = datetime.combine(start_date, datetime.min.time()).strftime("%Y-%m-%d %H:%M:%S")
    end = datetime.combine(end_date, datetime.min.time()).strftime("%Y-%m-%d %H:%M:%S")
    with database() as connection:
        row = execute(
            connection,
            """
            SELECT COALESCE(SUM(bytes_used), 0) AS total
            FROM traffic_usage_events
            WHERE created_at >= ? AND created_at < ?
            """,
            (start, end)
        ).fetchone()
    return int(row["total"] or 0)


def get_usage_summary():
    today = date.today()
    tomorrow = today + timedelta(days=1)
    month_start = today.replace(day=1)
    year_start = today.replace(month=1, day=1)
    return {
        "daily": usage_total(today, tomorrow),
        "monthly": usage_total(month_start, tomorrow),
        "yearly": usage_total(year_start, tomorrow)
    }


def total_assigned_quota(accounts):
    # Unlimited accounts (quota = 0) are not included in the percentage denominator.
    return sum(int(a.get("quota_bytes") or 0) for a in accounts if int(a.get("quota_bytes") or 0) > 0)


def usage_percent(used, assigned_quota):
    if assigned_quota <= 0:
        return 0
    return max(0, min(100, round((used / assigned_quota) * 100)))


def normalize_proxy(value):
    proxy = str(value or "").strip()
    if not proxy:
        return ""
    if any(ch.isspace() for ch in proxy):
        raise ValueError("Proxy address cannot contain spaces.")
    if ":" in proxy.rsplit("]", 1)[-1]:
        if not proxy.endswith(":8080"):
            raise ValueError("Proxy must use port 8080.")
        return proxy
    return proxy + ":8080"


# =========================================================
# JSON CONFIGURATION IMPORT
# =========================================================

def parse_json_config(raw_json):
    try:
        data = json.loads(raw_json)
    except (ValueError, TypeError):
        raise ValueError("The JSON configuration is invalid.")

    if isinstance(data, list):
        if not data:
            raise ValueError("The JSON file contains no configurations.")
        data = data[0]
    if not isinstance(data, dict):
        raise ValueError("The JSON configuration must be an object.")
    if isinstance(data.get("config"), dict):
        data = data["config"]

    protocol = str(data.get("protocol") or data.get("type") or "").upper()
    if protocol in ("VLESS", "VMESS", "TROJAN", "SHADOWSOCKS"):
        normalized = {
            "protocol": protocol,
            "server": data.get("server") or data.get("address") or data.get("add"),
            "port": data.get("port"),
            "secret": data.get("secret") or data.get("uuid") or data.get("id") or data.get("password"),
            "transport": data.get("transport", data.get("network", "tcp")),
            "security": data.get("security", "none"),
            "sni": data.get("sni", data.get("serverName", "")),
            "path": data.get("path", ""),
            "host": data.get("host", ""),
            "flow": data.get("flow", ""),
            "public_key": data.get("public_key", data.get("publicKey", data.get("pbk", ""))),
            "short_id": data.get("short_id", data.get("shortId", data.get("sid", ""))),
            "fingerprint": data.get("fingerprint", data.get("fp", "")),
            "alpn": data.get("alpn", ""),
            "service_name": data.get("service_name", data.get("serviceName", "")),
            "method": data.get("method", ""),
            "proxy": bool(data.get("proxy", False)),
            "proxy_port": data.get("proxy_port", 8080),
            "mux": data.get("mux", False)
        }
        if isinstance(normalized["mux"], dict):
            normalized["mux"] = normalized["mux"].get("enabled", False)
        return make_config(normalized)

    outbounds = data.get("outbounds", [])
    if not isinstance(outbounds, list) or not outbounds:        raise ValueError("JSON needs a supported protocol object or an outbounds list.")

    outbound = None
    for item in outbounds:
        if isinstance(item, dict) and str(item.get("protocol", "")).lower() in ("vless", "vmess", "trojan", "shadowsocks"):
            outbound = item
            break
    if not outbound:
        raise ValueError("No VLESS, VMess, Trojan or Shadowsocks outbound was found.")

    protocol = str(outbound["protocol"]).upper()
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    server = port = secret = method = flow = None

    if protocol in ("VLESS", "VMESS"):
        servers = settings.get("vnext") or []
        if not servers:
            raise ValueError("JSON has no vnext server.")
        first = servers[0]
        users = first.get("users") or []
        if not users:
            raise ValueError("JSON has no server user.")
        user = users[0]
        server, port, secret, flow = first.get("address"), first.get("port"), user.get("id"), user.get("flow", "")
    else:
        servers = settings.get("servers") or []
        if not servers:
            raise ValueError("JSON has no server.")
        first = servers[0]
        server, port, secret = first.get("address"), first.get("port"), first.get("password")
        if protocol == "SHADOWSOCKS":
            method = first.get("method", "")

    network = str(stream.get("network", "tcp")).lower()
    security = str(stream.get("security", "none")).lower()
    tls = stream.get("tlsSettings") or {}
    reality = stream.get("realitySettings") or {}
    ws = stream.get("wsSettings") or {}
    grpc = stream.get("grpcSettings") or {}
    xhttp = stream.get("xhttpSettings") or {}
    http_upgrade = stream.get("httpupgradeSettings") or {}
    headers = ws.get("headers") or {}
    sni = reality.get("serverName") or tls.get("serverName") or ""

    if network == "ws":
        path, host = ws.get("path", ""), headers.get("Host", "")
    elif network == "grpc":
        path, host = "", ""
    elif network == "xhttp":
        path, host = xhttp.get("path", ""), xhttp.get("host", "")
    elif network == "httpupgrade":
        path, host = http_upgrade.get("path", ""), http_upgrade.get("host", "")
    else:
        path, host = "", ""

    mux = outbound.get("mux") or {}
    return make_config({
        "protocol": protocol, "server": server, "port": port, "secret": secret,
        "transport": network, "security": security, "sni": sni,
        "path": path, "host": host, "flow": flow,
        "public_key": reality.get("publicKey", ""),
        "short_id": reality.get("shortId", ""),
        "fingerprint": reality.get("fingerprint") or tls.get("fingerprint", ""),
        "alpn": ",".join(tls.get("alpn", []) or []),
        "service_name": grpc.get("serviceName", ""),
        "method": method, "proxy": False, "proxy_port": 8080,
        "mux": bool(mux.get("enabled", False))
    })


# =========================================================
# CREATE ACCOUNT HANDLER
# =========================================================

def save_account(method):
    if not check_csrf():
        flash("Invalid request. Please try again.", "error")
        return redirect(request.path)

    try:
        device_id = normalize_device_id(request.form.get("device_id", ""))
        visible_name = request.form.get("visible_name", "").strip()
        if not visible_name:
            raise ValueError("Account visible name is required.")
        if len(visible_name) > 100:
            raise ValueError("Account name is too long.")

        expiry = parse_expiry(request.form.get("expires", ""))
        quota = bytes_from_form(request.form.get("quota", "0"), request.form.get("quota_unit", "GB"))
        ip_limit = int(request.form.get("ip_limit", "0"))
        if ip_limit < 0:
            raise ValueError("IP limit cannot be negative.")

        if method == "Clipboard":
            link = request.form.get("config_link", "").strip()
            if not link:
                raise ValueError("Paste a VPN account link.")
            config = decode_config(link)
            if config["protocol"] not in ("VLESS", "VMESS", "TROJAN", "SHADOWSOCKS"):
                raise ValueError("Unsupported protocol.")

        elif method == "Manually":
            protocol = request.form.get("protocol", "").upper()
            if protocol not in ("VLESS", "TROJAN"):
                raise ValueError("Manual creation supports VLESS and Trojan only.")

            server = request.form.get("server", "").strip()
            port_text = request.form.get("port", "").strip()
            uuid_value = request.form.get("uuid", "").strip()
            sni = request.form.get("sni", "").strip()
            proxy_address = normalize_proxy(request.form.get("proxy", ""))
            payload = request.form.get("payload", "").strip()

            if not proxy_address:
                raise ValueError("Proxy is required and must use port 8080.")
            if not server:
                raise ValueError("Target Server is required.")
            try:
                port = int(port_text)
            except (TypeError, ValueError):
                raise ValueError("Enter a valid server port.")
            if not 1 <= port <= 65535:
                raise ValueError("Server port must be between 1 and 65535.")
            if not uuid_value:
                raise ValueError("UUID is required. For Trojan, enter its password in this field.")
            if len(payload) > 5000:
                raise ValueError("Payload is too long.")

            # The panel exposes only the six requested manual fields.
            # The Android client must read proxy_address/payload to apply them.
            config = make_config({
                "protocol": protocol,
                "server": server,
                "port": port,
                "secret": uuid_value,
                "transport": "tcp",
                "security": "tls" if sni else "none",
                "sni": sni,
                "path": "",
                "host": "",
                "flow": "",
                "public_key": "",
                "short_id": "",
                "fingerprint": "",
                "alpn": "",
                "service_name": "",
                "method": "",
                "proxy": bool(proxy_address),
                "proxy_port": 8080,
                "mux": False
            })
            config["proxy_address"] = proxy_address
            config["payload"] = payload
            config["credential_field"] = "password" if protocol == "TROJAN" else "uuid"

        elif method == "Format JSON":
            raw_json = request.form.get("config_json", "").strip()
            if not raw_json:
                raise ValueError("Paste your JSON configuration.")
            config = parse_json_config(raw_json)
        else:
            raise ValueError("Unknown account creation method.")

        admin = current_admin()
        internal_username = "device_" + secrets.token_hex(12)
        internal_password = secrets.token_urlsafe(32)

        with database() as connection:
            if find_account_by_device_id(connection, device_id):
                raise ValueError("This Device ID already has an account.")

            trial_code = make_trial_code(connection)
            execute(
                connection,
                """
                INSERT INTO accounts (
                    username, password_hash, protocol, expires, status, created,
                    password_text, config_json, creator_name, ip_limit,
                    quota_bytes, traffic_used_bytes, device_id,
                    device_activated_at, device_name, visible_name,
                    creation_method, trial_code
                )
                VALUES (
                    ?, ?, ?, ?, 'Active', CURRENT_TIMESTAMP,
                    '', ?, ?, ?, ?, 0, ?, CURRENT_TIMESTAMP, ?, ?, ?, ?
                )
                """,
                (
                    internal_username,
                    password_hash(internal_password),
                    config["protocol"],
                    expiry.isoformat() if expiry else None,
                    json.dumps(config),
                    admin["username"],
                    ip_limit,
                    quota,
                    device_id,
                    request.form.get("device_name", "").strip(),
                    visible_name,
                    method,
                    trial_code
                )
            )

        flash(f"{visible_name} was activated. Trial code: {trial_code}", "success")
        return redirect(url_for("accounts_page"))

    except Exception as exc:
        flash(str(exc), "error")
        return redirect(request.path)# =========================================================
# DESIGN / BASE TEMPLATE
# =========================================================

BASE_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} - PRIME NET ADMIN</title>
<style>
:root{--bg:#071224;--panel:#101f36;--panel2:#142945;--blue:#168cff;--cyan:#00c8ff;--gold:#d3ab4b;--text:#edf5ff;--muted:#8fa5c2;--border:#263e5d;--red:#ff596b;--green:#35d49a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:Arial,sans-serif}
a{color:var(--cyan);text-decoration:none}
button,.button{border:0;border-radius:10px;padding:12px 16px;background:linear-gradient(110deg,#168cff,#6255e9);color:white;font-weight:bold;cursor:pointer;display:inline-block;font-size:13px}
button.danger,.button.danger{background:#a92d46}button.secondary,.button.secondary{background:#203957;border:1px solid var(--border)}
input,select,textarea{width:100%;padding:13px;margin:7px 0 15px;border-radius:9px;border:1px solid var(--border);background:#09182b;color:var(--text);outline:none;font-size:14px}
textarea{min-height:110px;resize:vertical}textarea.json-box{min-height:300px;font-family:monospace;font-size:13px}
label{color:var(--muted);font-size:13px;font-weight:bold}
.header{height:68px;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:0 18px;background:#0b1a30;border-bottom:1px solid var(--border);position:sticky;top:0;z-index:20}
.header-left,.header-right{display:flex;align-items:center;gap:13px}.brand{font-size:16px;font-weight:900;letter-spacing:1px;white-space:nowrap}.brand span{color:var(--gold)}
.menu-button,.dots-button{width:42px;height:42px;padding:0;background:#142945;border:1px solid var(--border);font-size:22px;display:flex;align-items:center;justify-content:center}.dots-button{font-size:24px}
.sidebar{position:fixed;z-index:30;left:0;top:68px;bottom:0;width:270px;background:#0b1a30;border-right:1px solid var(--border);padding:18px 13px;overflow-y:auto;transform:translateX(-105%);transition:transform .2s ease}.sidebar.open{transform:translateX(0)}
.sidebar-title{color:var(--muted);font-size:11px;font-weight:bold;letter-spacing:1.5px;padding:9px 12px 13px}.sidebar a{display:block;padding:13px;border-radius:9px;margin-bottom:5px;color:#b9cce3;font-size:14px}.sidebar a.active,.sidebar a:hover{background:#142e4e;color:white}
.overlay{position:fixed;inset:68px 0 0;background:#0009;z-index:25;display:none}.overlay.show{display:block}
main{padding:25px;max-width:1450px;margin:0 auto;min-width:0}h1{font-size:25px;margin:0 0 8px}h2{font-size:18px}.muted{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:22px 0}.card{background:var(--panel);border:1px solid var(--border);padding:19px;border-radius:14px;margin-bottom:16px;min-width:0}
.stat{font-size:26px;font-weight:900;margin-top:10px;overflow-wrap:anywhere}.stat-label{color:var(--muted);font-size:13px}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{padding:13px 10px;text-align:left;border-bottom:1px solid var(--border);font-size:13px;white-space:nowrap}th{color:var(--muted)}
.badge{padding:5px 9px;border-radius:20px;background:#203957;font-size:11px}.badge.green{color:#54e2aa}.badge.red{color:#ff7885}.badge.gold{color:var(--gold)}
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.notice{padding:12px;border-radius:9px;background:#142e4e;margin:12px 0;font-size:13px}.notice.error{background:#46202d}.notice.success{background:#123d35}
.actions{display:flex;flex-wrap:wrap;gap:8px}.flash-area{padding:0 25px;max-width:1450px;margin:15px auto 0}.flash{padding:12px;border-radius:9px;margin-bottom:8px;background:#123d35;font-size:13px}.flash.error{background:#46202d}
.kebab-wrap{position:relative}.kebab-menu{position:absolute;top:50px;right:0;width:210px;padding:8px;background:#142945;border:1px solid var(--border);border-radius:12px;display:none;box-shadow:0 10px 30px #0008}.kebab-menu.open{display:block}.kebab-menu a{display:block;padding:12px;border-radius:8px;color:var(--text);font-size:13px}.kebab-menu a:hover{background:#203957}
.profile-head{display:flex;align-items:center;gap:17px}.avatar{width:76px;height:76px;min-width:76px;border-radius:50%;display:flex;align-items:center;justify-content:center;color:white;font-size:34px;border:3px solid #ffffff24;box-shadow:0 6px 22px #0005}.small{font-size:12px}.inline-form{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.inline-form input{max-width:150px}
.check-row{display:flex;align-items:center;gap:9px;margin:10px 0 16px;color:var(--muted);font-size:13px}.check-row input{width:auto;margin:0}
.login-page{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}.login-card{width:100%;max-width:410px;background:var(--panel);border:1px solid #31547b;border-radius:20px;padding:28px;box-shadow:0 15px 55px #0007}
.login-logo{height:105px;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;margin-bottom:8px;line-height:1}.login-crown{font-size:28px;color:var(--gold);height:30px;text-shadow:0 2px 12px #d3ab4b55}.login-letter{font-size:72px;font-weight:900;color:var(--blue);text-shadow:0 4px 20px #168cff55;line-height:.9}
.ring-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:18px 0 22px}.ring-card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:17px 10px;text-align:center;min-width:0}.usage-ring{width:150px;height:150px;max-width:100%;aspect-ratio:1;border-radius:50%;margin:4px auto 12px;background:conic-gradient(var(--blue) calc(var(--progress)*1%),#263e5d 0);display:grid;place-items:center;position:relative}.usage-ring:before{content:"";position:absolute;inset:10px;background:var(--panel);border-radius:50%}.ring-inside{position:relative;z-index:1;display:flex;flex-direction:column;align-items:center;gap:5px;padding:5px}.ring-percent{font-size:24px;font-weight:900;color:var(--blue)}.ring-amount{font-size:13px;font-weight:bold;overflow-wrap:anywhere}.ring-label{font-size:13px;color:var(--muted);font-weight:bold}
.avatar-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;margin:14px 0}.avatar-choice{background:#0b1a30;border:1px solid var(--border);border-radius:12px;padding:10px 4px;display:flex;flex-direction:column;align-items:center;gap:7px;min-width:0}.avatar-choice.selected{border:2px solid var(--cyan);background:#123052}.avatar-choice .avatar{width:48px;height:48px;min-width:48px;font-size:24px}.avatar-choice small{font-size:10px;color:var(--muted)}
.protocol-picker{display:flex;gap:10px;margin:12px 0 18px}.protocol-picker button{flex:1;background:#203957;border:1px solid var(--border)}.protocol-picker button.selected{background:linear-gradient(110deg,#168cff,#6255e9);border-color:#65bdff}
.copy-button{padding:8px 11px;font-size:11px}.code-text{font-family:monospace;letter-spacing:.3px;color:#7dc5ff}
@media(max-width:720px){main{padding:16px}.header{padding:0 12px}.brand{font-size:13px}.header-right .user-label{display:none}.form-grid{grid-template-columns:1fr}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.stat{font-size:21px}.flash-area{padding:0 16px}.ring-grid{grid-template-columns:1fr}.usage-ring{width:145px}.avatar-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:390px){.grid{grid-template-columns:1fr}.avatar-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
</head>
<body>
{% if admin %}
<header class="header"><div class="header-left">
<button class="menu-button" type="button" onclick="toggleSidebar()" aria-label="Open menu">☰</button>
<div class="brand"><span>PRIME NET</span> ADMIN</div>
</div><div class="header-right">
<span class="muted small user-label">{{ admin.username }}</span>
<div class="avatar" style="width:38px;height:38px;min-width:38px;font-size:19px;background:{{ admin.avatar_color }}">{{ admin.avatar_emoji }}</div>
{% if admin.role == 'owner' %}<div class="kebab-wrap">
<button type="button" class="dots-button" onclick="toggleKebab()">⋮</button>
<div class="kebab-menu" id="kebabMenu"><a href="{{ url_for('owner_login_method') }}">Change Login Method</a></div>
</div>{% endif %}
</div></header>
<div class="overlay" id="overlay" onclick="toggleSidebar()"></div>
<aside class="sidebar" id="sidebar"><div class="sidebar-title">MAIN MENU</div>
<a class="{{ 'active' if active == 'dashboard' else '' }}" href="{{ url_for('dashboard') }}">⌂ &nbsp; Overview</a>
<a class="{{ 'active' if active == 'clipboard' else '' }}" href="{{ url_for('create_clipboard') }}">＋ &nbsp; Create Account (Clipboard)</a>
<a class="{{ 'active' if active == 'manual' else '' }}" href="{{ url_for('create_manual') }}">＋ &nbsp; Create Account (Manually)</a>
<a class="{{ 'active' if active == 'json' else '' }}" href="{{ url_for('create_json') }}">＋ &nbsp; Create Account (Format JSON)</a>
<a class="{{ 'active' if active == 'accounts' else '' }}" href="{{ url_for('accounts_page') }}">▣ &nbsp; Accounts</a>
{% if admin.role == 'owner' %}<a class="{{ 'active' if active == 'administrators' else '' }}" href="{{ url_for('administrators') }}">♙ &nbsp; Administrators</a>{% endif %}
<a class="{{ 'active' if active == 'profile' else '' }}" href="{{ url_for('profile') }}">◉ &nbsp; My Profile</a>
<form method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf_token" value="{{ csrf }}"><button class="secondary" type="submit" style="width:100%;margin-top:13px;text-align:left">↪ &nbsp; Logout</button></form>
</aside>
<div class="flash-area">{% with messages = get_flashed_messages(with_categories=true) %}{% for category,message in messages %}<div class="flash {{ 'error' if category == 'error' else '' }}">{{ message }}</div>{% endfor %}{% endwith %}</div>
<main>{{ content|safe }}</main>
<script>
function toggleSidebar(){document.getElementById('sidebar').classList.toggle('open');document.getElementById('overlay').classList.toggle('show')}
function toggleKebab(){document.getElementById('kebabMenu').classList.toggle('open')}
async function copyText(value,button){try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(value)}else{const box=document.createElement('textarea');box.value=value;document.body.appendChild(box);box.select();document.execCommand('copy');box.remove()}if(button){const old=button.textContent;button.textContent='COPIED';setTimeout(()=>button.textContent=old,1400)}}catch(e){alert('Copy failed. Please select and copy the code manually.')}}
document.addEventListener('click',function(event){const menu=document.getElementById('kebabMenu');const button=document.querySelector('.dots-button');if(menu&&button&&!menu.contains(event.target)&&!button.contains(event.target)){menu.classList.remove('open')}})
</script>
{% else %}{{ content|safe }}{% endif %}
</body></html>
"""


# =========================================================
# LOGIN
# =========================================================

LOGIN_TEMPLATE = """
<div class="login-page"><div class="login-card">
<div class="login-logo"><span class="login-crown">♛</span><span class="login-letter">P</span></div>
<h1 style="text-align:center">PRIME NET</h1>
<p class="muted" style="text-align:center">ADMIN CONTROL PANEL</p>
{% for category,message in messages %}<div class="notice {{ 'error' if category == 'error' else 'success' }}">{{ message }}</div>{% endfor %}
<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}">
<label>Username</label><input name="username" required autocomplete="username">
<label>Password</label><input type="password" name="password" required autocomplete="current-password">
<button style="width:100%">LOGIN</button></form></div></div>
"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_admin():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        if not check_csrf():
            flash("Invalid request. Please try again.", "error")
            return redirect(url_for("login"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with database() as connection:
            admin = get_admin_by_username(connection, username)
        admin = as_dict(admin) if admin else None

        if admin and admin.get("is_active") and verify_password(password, admin.get("password_hash")):
            session.clear()
            session.permanent = True
            session["admin_id"] = admin["id"]
            session["session_version"] = int(admin.get("session_version") or 0)
            csrf_token()
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password.", "error")

    messages = session.pop("_flashes", [])
    content = render_template_string(LOGIN_TEMPLATE, csrf=csrf_token(), messages=messages)
    return render_template_string(BASE_TEMPLATE, title="Login", content=content, admin=None, active="", csrf=csrf_token())


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("dashboard"))
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# OVERVIEW - ONE FILE COUNT + THREE CIRCULAR USAGE RINGS
# =========================================================

@app.route("/")
@login_required
def dashboard():
    accounts = get_accounts()
    usage = get_usage_summary()
    quota_total = total_assigned_quota(accounts)
    ring_items = [
        {"label": "Daily", "used": usage["daily"]},
        {"label": "Monthly", "used": usage["monthly"]},
        {"label": "Yearly", "used": usage["yearly"]}
    ]
    for item in ring_items:
        item["amount"] = format_bytes(item["used"])
        item["percent"] = usage_percent(item["used"], quota_total)

    content = render_content("""
    <h1>Overview</h1><p class="muted">Combined data usage across all accounts.</p>
    <div class="card"><div class="stat-label">Total Files Created</div><div class="stat">{{ total }}</div></div>
    <h2>Combined Data Usage</h2>
    <div class="ring-grid">{% for item in rings %}
      <div class="ring-card"><div class="usage-ring" style="--progress:{{ item.percent }}"><div class="ring-inside"><div class="ring-percent">{{ item.percent }}%</div><div class="ring-amount">{{ item.amount }}</div><div class="small muted">Data used</div></div></div><div class="ring-label">{{ item.label }} Usage</div></div>
    {% endfor %}</div>
    <div class="notice">Percentages compare recorded usage with the combined assigned limits of accounts that have a finite data quota. Unlimited accounts are excluded from that percentage calculation. Traffic figures update when the Android client reports usage.</div>
    """, total=len(accounts), rings=ring_items)
    return page("Overview", content, "dashboard")


# =========================================================
# CREATE ACCOUNT - CLIPBOARD
# =========================================================

CLIPBOARD_TEMPLATE = """
<h1>Create Account (Clipboard)</h1><p class="muted">Paste a VLESS, VMess, Trojan or Shadowsocks account link.</p>
<div class="card"><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}">
<h2>VPN Account Link</h2><label>Paste Account Link</label>
<textarea name="config_link" required placeholder="Paste your vless://, vmess://, trojan:// or ss:// link here"></textarea>
<h2>Account Information</h2><label>Account Visible Name</label><input name="visible_name" required maxlength="100" placeholder="Example: MTN PREMIUM">
<label>Customer Device ID</label><input name="device_id" required placeholder="Paste the customer's Device ID">
<label>Device Name (optional)</label><input name="device_name" placeholder="Customer device">
<div class="form-grid"><div><label>Expiry Date</label><input type="date" name="expires"></div>
<div><label>Data Limit</label><input type="number" name="quota" min="0" step="any" value="0"></div>
<div><label>Limit Unit</label><select name="quota_unit"><option>B</option><option>KB</option><option>MB</option><option selected>GB</option><option>TB</option></select></div><div><label>IP Limit (0 = unlimited)</label><input type="number" name="ip_limit" min="0" value="0"></div></div>
<p class="muted small">A quota of 0 means unlimited. An empty expiry date means no expiry date.</p><button type="submit">ACTIVATE ACCOUNT</button>
</form></div>
"""


@app.route("/create/clipboard", methods=["GET", "POST"])
@login_required
def create_clipboard():
    if request.method == "POST":
        return save_account("Clipboard")
    return page("Create Account - Clipboard", render_content(CLIPBOARD_TEMPLATE, csrf=csrf_token()), "clipboard")


# =========================================================
# CREATE ACCOUNT - MANUAL (VLESS / TROJAN, SIX CONFIG FIELDS)
# =========================================================

MANUAL_TEMPLATE = """
<h1>Create Account (Manually)</h1><p class="muted">Manual creation supports VLESS and Trojan only.</p>
<div class="card"><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}">
<h2>Protocol</h2><input type="hidden" name="protocol" id="protocol" value="VLESS">
<div class="protocol-picker"><button type="button" id="vlessButton" class="selected" onclick="chooseProtocol('VLESS')">VLESS</button><button type="button" id="trojanButton" onclick="chooseProtocol('TROJAN')">TROJAN</button></div>
<h2>Server Configuration</h2>
<label>Target Server</label><input name="server" required placeholder="server.example.com">
<label>Port</label><input type="number" name="port" required min="1" max="65535" placeholder="443">
<label>UUID</label><input name="uuid" required placeholder="VLESS UUID or Trojan password">
<label>Server Name Indication</label><input name="sni" placeholder="example.com">
<label>Proxy (port 8080)</label><input name="proxy" required placeholder="proxy.example.com:8080">
<label>Payload</label><textarea name="payload" placeholder="Paste payload here"></textarea>
<div class="notice">The Proxy address is saved with port 8080. If you enter only a hostname, the panel adds :8080 automatically. For Trojan, enter the Trojan password in the UUID box; the label stays the same as requested.</div>
<h2>Account Information</h2>
<label>Account Visible Name</label><input name="visible_name" required maxlength="100" placeholder="Example: VLESS PREMIUM">
<label>Customer Device ID</label><input name="device_id" required placeholder="Paste the customer's Device ID">
<label>Device Name (optional)</label><input name="device_name" placeholder="Customer device">
<div class="form-grid"><div><label>Expiry Date</label><input type="date" name="expires"></div>
<div><label>Data Limit</label><input type="number" name="quota" min="0" step="any" value="0"></div>
<div><label>Limit Unit</label><select name="quota_unit"><option>B</option><option>KB</option><option>MB</option><option selected>GB</option><option>TB</option></select></div>
<div><label>IP Limit (0 = unlimited)</label><input type="number" name="ip_limit" min="0" value="0"></div></div>
<button type="submit">ACTIVATE ACCOUNT</button></form></div>
<script>
function chooseProtocol(value){document.getElementById('protocol').value=value;document.getElementById('vlessButton').classList.toggle('selected',value==='VLESS');document.getElementById('trojanButton').classList.toggle('selected',value==='TROJAN')}
</script>
"""


@app.route("/create/manual", methods=["GET", "POST"])
@login_required
def create_manual():
    if request.method == "POST":
        return save_account("Manually")
    return page("Create Account - Manually", render_content(MANUAL_TEMPLATE, csrf=csrf_token()), "manual")


# =========================================================
# CREATE ACCOUNT - JSON
# =========================================================

JSON_TEMPLATE = """
<h1>Create Account (Format JSON)</h1><p class="muted">Paste a supported JSON configuration and activate it.</p>
<div class="card"><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}">
<label>JSON Configuration</label><textarea class="json-box" name="config_json" required placeholder='Paste your complete JSON configuration here'></textarea>
<h2>Account Information</h2><label>Account Visible Name</label><input name="visible_name" required maxlength="100" placeholder="Example: JSON CONFIG 01">
<label>Expiry Date</label><input type="date" name="expires">
<label>Customer Device ID</label><input name="device_id" required placeholder="Paste the customer's Device ID">
<label>Device Name (optional)</label><input name="device_name">
<div class="form-grid"><div><label>Data Limit</label><input type="number" name="quota" min="0" step="any" value="0"></div>
<div><label>Limit Unit</label><select name="quota_unit"><option>B</option><option>KB</option><option>MB</option><option selected>GB</option><option>TB</option></select></div>
<div><label>IP Limit (0 = unlimited)</label><input type="number" name="ip_limit" min="0" value="0"></div></div>
<p class="muted small">Supported JSON: normalized protocol JSON and Xray/V2Ray outbound configurations for VLESS, VMess, Trojan and Shadowsocks.</p><button type="submit">ACTIVATE ACCOUNT</button>
</form></div>
"""


@app.route("/create/json", methods=["GET", "POST"])
@login_required
def create_json():
    if request.method == "POST":
        return save_account("Format JSON")
    return page("Create Account - JSON", render_content(JSON_TEMPLATE, csrf=csrf_token()), "json")


@app.route("/accounts/new")
@login_required
def create_account():
    return redirect(url_for("create_clipboard"))


# =========================================================
# ACCOUNTS LIST - COPY PRIME TRIAL CODE
# =========================================================

@app.route("/accounts")
@login_required
def accounts_page():
    rows = []
    for account in get_accounts():
        status = account_status(account)
        quota = int(account.get("quota_bytes") or 0)
        used = int(account.get("traffic_used_bytes") or 0)
        rows.append({
            "id": account["id"],
            "name": account.get("visible_name") or ("Account #" + str(account["id"])),
            "method": account.get("creation_method") or "Clipboard",
            "protocol": account.get("protocol") or "-",
            "quota": format_bytes(quota) if quota else "Unlimited",
            "used": format_bytes(used),
            "status": status,
            "badge": "green" if status == "Active" else "red",
            "trial_code": account.get("trial_code") or ""
        })

    content = render_content("""
    <h1>Accounts</h1><p class="muted">All customer accounts created in PRIME NET ADMIN.</p>
    <div class="card"><div class="actions">
    <a class="button" href="{{ url_for('create_clipboard') }}">＋ Clipboard</a>
    <a class="button secondary" href="{{ url_for('create_manual') }}">＋ Manually</a>
    <a class="button secondary" href="{{ url_for('create_json') }}">＋ Format JSON</a>
    </div><div class="table-wrap"><table><thead><tr><th>Visible Name</th><th>Method</th><th>Protocol</th><th>Data Limit</th><th>Data Used</th><th>Trial Code</th><th>Status</th><th>Manage</th></tr></thead><tbody>
    {% for account in accounts %}<tr><td>{{ account.name }}</td><td>{{ account.method }}</td><td>{{ account.protocol }}</td><td>{{ account.quota }}</td><td>{{ account.used }}</td>
    <td><span class="code-text">{{ account.trial_code }}</span> <button type="button" class="copy-button" data-copy="{{ account.trial_code }}" onclick="copyText(this.dataset.copy,this)">COPY</button></td>
    <td><span class="badge {{ account.badge }}">{{ account.status }}</span></td><td><a href="{{ url_for('account_detail', account_id=account.id) }}">Manage</a></td></tr>
    {% else %}<tr><td colspan="8">No accounts have been created yet.</td></tr>{% endfor %}
    </tbody></table></div></div>
    """, accounts=rows)
    return page("Accounts", content, "accounts")


# =========================================================
# ACCOUNT DETAILS
# =========================================================

@app.route("/accounts/<int:account_id>")
@login_required
def account_detail(account_id):
    account = get_account(account_id)
    if not account:
        flash("Account not found.", "error")
        return redirect(url_for("accounts_page"))

    status = account_status(account)
    quota = int(account.get("quota_bytes") or 0)
    used = int(account.get("traffic_used_bytes") or 0)
    try:
        config = json.loads(account.get("config_json") or "{}")
    except ValueError:
        config = {}

    details = {
        "id": account["id"],
        "name": account.get("visible_name") or ("Account #" + str(account["id"])),
        "method": account.get("creation_method") or "Clipboard",
        "protocol": account.get("protocol") or "-",
        "status": status,
        "device_id": account.get("device_id") or "-",
        "device_name": account.get("device_name") or "-",
        "activated": account.get("device_activated_at") or "-",
        "created": account.get("created") or "-",
        "expires": account.get("expires") or "Never",
        "quota": format_bytes(quota) if quota else "Unlimited",
        "used": format_bytes(used),
        "ip_limit": account.get("ip_limit") or "Unlimited",
        "server": config.get("server", "-"),
        "port": config.get("port", "-"),
        "transport": config.get("transport", "-"),
        "security": config.get("security", "-"),
        "sni": config.get("sni", "-"),
        "proxy_address": config.get("proxy_address", "-"),
        "payload": config.get("payload", "-"),
        "trial_code": account.get("trial_code") or "",
        "stored_status": account.get("status") or "Active"
    }

    content = render_content("""
    <h1>{{ account.name }}</h1><p class="muted">Account #{{ account.id }} · {{ account.method }}</p>
    <div class="grid"><div class="card"><div class="stat-label">Status</div><div class="stat">{{ account.status }}</div></div>
    <div class="card"><div class="stat-label">Data Used</div><div class="stat">{{ account.used }}</div></div>
    <div class="card"><div class="stat-label">Data Limit</div><div class="stat">{{ account.quota }}</div></div></div>
    <div class="card"><h2>Trial Code</h2><p class="code-text" style="font-size:21px">{{ account.trial_code }}</p>
    <button type="button" data-copy="{{ account.trial_code }}" onclick="copyText(this.dataset.copy,this)">COPY TRIAL CODE</button></div>
    <div class="card"><h2>Account Information</h2><p><b>Visible Name:</b> {{ account.name }}</p><p><b>Creation Method:</b> {{ account.method }}</p><p><b>Protocol:</b> {{ account.protocol }}</p><p><b>Customer Device ID:</b> {{ account.device_id }}</p><p><b>Device Name:</b> {{ account.device_name }}</p><p><b>Activated:</b> {{ account.activated }}</p><p><b>Created:</b> {{ account.created }}</p></div>
    <div class="card"><h2>Account Limits</h2><p><b>Expiry:</b> {{ account.expires }}</p><p><b>Data Limit:</b> {{ account.quota }}</p><p><b>Data Used:</b> {{ account.used }}</p><p><b>IP Limit:</b> {{ account.ip_limit }}</p></div>
    <div class="card"><h2>VPN Configuration</h2><p><b>Server:</b> {{ account.server }}</p><p><b>Port:</b> {{ account.port }}</p><p><b>Transport:</b> {{ account.transport }}</p><p><b>Security:</b> {{ account.security }}</p><p><b>SNI:</b> {{ account.sni }}</p><p><b>Proxy:</b> {{ account.proxy_address }}</p><p><b>Payload:</b> {{ account.payload }}</p></div>
    <div class="card"><h2>Add More Data</h2><p class="muted">The added amount increases the account's assigned quota. An unlimited account becomes limited when data is added.</p>
    <form method="post" action="{{ url_for('add_account_quota', account_id=account.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf }}"><label>Additional Data</label><input type="number" name="amount" min="0.000001" step="any" required placeholder="Example: 5"><label>Unit</label><select name="unit"><option>B</option><option>KB</option><option>MB</option><option>GB</option><option>TB</option></select><button>ADD DATA</button></form></div>
    <div class="card"><h2>Account Controls</h2>
    <form method="post" action="{{ url_for('renew_account', account_id=account.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf }}"><label>New Expiry Date</label><input type="date" name="expires" required><button>RENEW ACCOUNT</button></form>
    <hr style="border-color:#263e5d;margin:22px 0">
    <form method="post" action="{{ url_for('reset_quota', account_id=account.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf }}"><button class="secondary">RESET TRAFFIC USAGE</button></form>
    <hr style="border-color:#263e5d;margin:22px 0">
    <form method="post" action="{{ url_for('toggle_account', account_id=account.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf }}"><button class="{{ 'danger' if account.stored_status == 'Active' else 'secondary' }}">{{ 'DISABLE ACCOUNT' if account.stored_status == 'Active' else 'ENABLE ACCOUNT' }}</button></form></div>
    <a class="button secondary" href="{{ url_for('accounts_page') }}">BACK TO ACCOUNTS</a>
    """, account=details, csrf=csrf_token())
    return page("Account Details", content, "accounts")


# =========================================================
# ACCOUNT CONTROLS
# =========================================================@app.route("/accounts/<int:account_id>/renew", methods=["POST"])
@login_required
def renew_account(account_id):
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("account_detail", account_id=account_id))
    try:
        expiry = parse_expiry(request.form.get("expires"))
        if not expiry:
            raise ValueError("Choose an expiry date.")
        with database() as connection:
            execute(connection, "UPDATE accounts SET expires = ?, status = 'Active', ended = NULL, dead_reason = NULL WHERE id = ?", (expiry.isoformat(), account_id))
        flash("Account renewed.", "success")
    except Exception as exc:
        flash(str(exc), "error")
    return redirect(url_for("account_detail", account_id=account_id))


@app.route("/accounts/<int:account_id>/quota", methods=["POST"])
@login_required
def reset_quota(account_id):
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("account_detail", account_id=account_id))
    with database() as connection:
        execute(connection, "UPDATE accounts SET traffic_used_bytes = 0, status = 'Active', dead_reason = NULL WHERE id = ?", (account_id,))
        execute(connection, "INSERT INTO traffic_usage_snapshots (account_id, traffic_used_bytes, snapshot_at) VALUES (?, 0, CURRENT_TIMESTAMP)", (account_id,))
    flash("Traffic usage reset.", "success")
    return redirect(url_for("account_detail", account_id=account_id))


@app.route("/accounts/<int:account_id>/add-quota", methods=["POST"])
@login_required
def add_account_quota(account_id):
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("account_detail", account_id=account_id))
    try:
        amount = bytes_from_form(request.form.get("amount"), request.form.get("unit", "GB"))
        if amount <= 0:
            raise ValueError("Enter an amount greater than zero.")
        with database() as connection:
            account = execute(connection, "SELECT quota_bytes FROM accounts WHERE id = ? LIMIT 1", (account_id,)).fetchone()
            if not account:
                raise ValueError("Account not found.")
            current_quota = int(account["quota_bytes"] or 0)
            new_quota = amount if current_quota == 0 else current_quota + amount
            execute(connection, "UPDATE accounts SET quota_bytes = ? WHERE id = ?", (new_quota, account_id))
        flash("Additional data was added.", "success")
    except Exception as exc:
        flash(str(exc), "error")
    return redirect(url_for("account_detail", account_id=account_id))


@app.route("/accounts/<int:account_id>/toggle", methods=["POST"])
@login_required
def toggle_account(account_id):
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("account_detail", account_id=account_id))
    account = get_account(account_id)
    if not account:
        flash("Account not found.", "error")
        return redirect(url_for("accounts_page"))
    if account["status"] == "Active":
        new_status, reason = "Disabled", "Disabled by administrator"
    else:
        new_status, reason = "Active", None
    with database() as connection:
        execute(connection, "UPDATE accounts SET status = ?, dead_reason = ? WHERE id = ?", (new_status, reason, account_id))
        if new_status != "Active":
            execute(connection, "DELETE FROM client_sessions WHERE account_id = ?", (account_id,))
    flash("Account status updated.", "success")
    return redirect(url_for("account_detail", account_id=account_id))


# =========================================================
# ADMINISTRATORS - OWNER ONLY, DISMISS REVOKES EXISTING SESSIONS
# =========================================================

@app.route("/administrators", methods=["GET", "POST"])
@owner_required
def administrators():
    if request.method == "POST":
        if not check_csrf():
            flash("Invalid request.", "error")
            return redirect(url_for("administrators"))
        try:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            with database() as connection:
                create_admin(connection, username, password)
                created_admin = get_admin_by_username(connection, username)
                if created_admin:
                    created_admin = as_dict(created_admin)
                    default_avatar = str((int(created_admin["id"]) - 1) % len(AVATARS) + 1)
                    execute(connection, "UPDATE admins SET avatar_id = ? WHERE id = ?", (default_avatar, created_admin["id"]))
            flash("Administrator created successfully.", "success")
        except Exception as exc:
            flash(str(exc), "error")
        return redirect(url_for("administrators"))

    with database() as connection:
        admins = [as_dict(row) for row in list_admins(connection)]
    for item in admins:
        avatar = avatar_for(item)
        item["avatar_emoji"] = avatar["emoji"]
        item["avatar_color"] = avatar["color"]

    content = render_content("""
    <h1>Administrators</h1><p class="muted">This page is visible and accessible only to the Owner.</p>
    <div class="card"><h2>＋ Add Administrator</h2><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}">
    <label>Username</label><input name="username" required minlength="3" maxlength="60"><label>Password</label><input type="password" name="password" required minlength="8"><button>ADD ADMINISTRATOR</button></form></div>
    <div class="card"><h2>Administrator Accounts</h2><div class="table-wrap"><table><thead><tr><th>Avatar</th><th>Username</th><th>Role</th><th>Status</th><th>Action</th></tr></thead><tbody>
    {% for item in admins %}<tr><td><span class="avatar" style="display:inline-flex;width:38px;height:38px;min-width:38px;font-size:19px;background:{{ item.avatar_color }}">{{ item.avatar_emoji }}</span></td><td>{{ item.username }}</td><td>{{ item.role|upper }}</td><td>{{ 'Active' if item.is_active else 'Dismissed' }}</td><td>
    {% if item.role != 'owner' and item.is_active %}<form method="post" action="{{ url_for('administrator_deactivate', admin_id=item.id) }}" onsubmit="return confirm('Dismiss this administrator? They will be logged out and will not be able to log in.');"><input type="hidden" name="csrf_token" value="{{ csrf }}"><button class="danger">DISMISS ACCOUNT</button></form>
    {% elif item.role == 'owner' %}<span class="badge gold">Protected Owner</span>{% else %}<span class="badge red">Dismissed</span>{% endif %}</td></tr>
    {% else %}<tr><td colspan="5">No administrators found.</td></tr>{% endfor %}
    </tbody></table></div></div>
    """, admins=admins, csrf=csrf_token())
    return page("Administrators", content, "administrators")


@app.route("/administrators/<int:admin_id>/deactivate", methods=["POST"])
@owner_required
def administrator_deactivate(admin_id):
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("administrators"))
    try:
        owner = current_admin()
        with database() as connection:
            deactivate_admin(connection, admin_id, owner["id"])
        flash("Administrator dismissed. Their active sessions have been revoked and they cannot log in while dismissed.", "success")
    except Exception as exc:
        flash(str(exc), "error")
    return redirect(url_for("administrators"))


# =========================================================
# MY PROFILE - OWN LOGIN DETAILS + 10 PERSONAL AVATARS
# =========================================================

def update_own_profile():
    admin = current_admin()
    if not admin:
        raise ValueError("Please log in again.")

    username = request.form.get("username", "").strip()
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")
    selected_avatar = request.form.get("avatar_id", admin.get("avatar_id", "1"))

    if len(username) < 3 or len(username) > 60:
        raise ValueError("Username must contain 3 to 60 characters.")
    if not username.replace("_", "").replace("-", "").replace(".", "").isalnum():
        raise ValueError("Username can use letters, numbers, dots, underscores and hyphens.")
    if selected_avatar not in AVATAR_BY_ID:
        raise ValueError("Choose one of the 10 available avatars.")
    if new_password:
        if len(new_password) < 8:
            raise ValueError("New password must contain at least 8 characters.")
        if new_password != confirm_password:
            raise ValueError("The passwords do not match.")

    with database() as connection:
        duplicate = execute(connection, "SELECT id FROM admins WHERE LOWER(username) = LOWER(?) AND id != ? LIMIT 1", (username, admin["id"])).fetchone()
        if duplicate:
            raise ValueError("That username is already in use.")
        if new_password:
            execute(connection, "UPDATE admins SET username = ?, password_hash = ?, avatar_id = ?, session_version = COALESCE(session_version, 0) + 1 WHERE id = ?", (username, password_hash(new_password), selected_avatar, admin["id"]))
        else:
            execute(connection, "UPDATE admins SET username = ?, avatar_id = ?, session_version = COALESCE(session_version, 0) + 1 WHERE id = ?", (username, selected_avatar, admin["id"]))
        updated = as_dict(get_admin_by_id(connection, admin["id"]))

    # Keep this browser session active while invalidating other sessions.
    session["admin_id"] = updated["id"]
    session["session_version"] = int(updated.get("session_version") or 0)
    flash("Your profile has been updated.", "success")


PROFILE_TEMPLATE = """
<h1>My Profile</h1><p class="muted">Your personal PRIME NET panel profile.</p>
<div class="card"><div class="profile-head"><div class="avatar" style="background:{{ avatar.color }}">{{ avatar.emoji }}</div><div><h2 style="margin:0">{{ username }}</h2><p class="muted" style="margin:6px 0">{{ role }}</p><span class="badge green">Account Active</span></div></div></div>
<div class="card"><h2>Choose Your Avatar</h2><p class="muted small">Your avatar belongs to your login account. Other administrators have their own saved avatar.</p>
<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}"><input type="hidden" name="username" value="{{ username }}">
<div class="avatar-grid">{% for item in avatars %}<button type="submit" name="avatar_id" value="{{ item.id }}" class="avatar-choice {{ 'selected' if item.id == avatar.id else '' }}"><span class="avatar" style="background:{{ item.color }}">{{ item.emoji }}</span><small>{{ item.name }}</small>{% if item.id == avatar.id %}<small>SELECTED</small>{% endif %}</button>{% endfor %}</div></form></div>
<div class="card"><h2>Edit Login Details</h2><div class="notice">Changing these details affects only your own panel login. It does not change other administrators or customer VPN accounts.</div>
<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf }}"><input type="hidden" name="avatar_id" value="{{ avatar.id }}">
<label>Username</label><input name="username" value="{{ username }}" required minlength="3" maxlength="60"><label>New Password</label><input type="password" name="new_password" minlength="8" placeholder="Leave empty to keep your current password"><label>Confirm New Password</label><input type="password" name="confirm_password" minlength="8" placeholder="Repeat new password"><button>UPDATE MY LOGIN</button></form>
<p class="muted small">For security, your existing password is never displayed.</p></div>
"""


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        if not check_csrf():
            flash("Invalid request.", "error")
            return redirect(url_for("profile"))
        try:            update_own_profile()
            return redirect(url_for("profile"))
        except Exception as exc:
            flash(str(exc), "error")

    admin = current_admin()
    avatar = avatar_for(admin)
    content = render_content(PROFILE_TEMPLATE, csrf=csrf_token(), username=admin["username"], role=admin["role"].upper(), avatar=avatar, avatars=AVATARS)
    return page("My Profile", content, "profile")


@app.route("/owner/login-method", methods=["GET", "POST"])
@owner_required
def owner_login_method():
    if request.method == "POST":
        if not check_csrf():
            flash("Invalid request.", "error")
            return redirect(url_for("owner_login_method"))
        try:
            update_own_profile()
            return redirect(url_for("dashboard"))
        except Exception as exc:
            flash(str(exc), "error")
    admin = current_admin()
    avatar = avatar_for(admin)
    content = render_content(PROFILE_TEMPLATE, csrf=csrf_token(), username=admin["username"], role="OWNER", avatar=avatar, avatars=AVATARS)
    return page("Change Login Method", content, "profile")


# =========================================================
# ANDROID CLIENT API - GET CONFIGURATION
# =========================================================

@app.route("/api/client/config", methods=["POST"])
def client_config():
    data = request.get_json(silent=True) or {}
    try:
        device_id = normalize_device_id(data.get("device_id", ""))
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    with database() as connection:
        account = find_account_by_device_id(connection, device_id)
        if not account:
            return jsonify({"success": False, "message": "Device ID is not activated."}), 404
        account = as_dict(account)
        status = account_status(account)
        if status != "Active":
            return jsonify({"success": False, "message": status}), 403
        try:
            config = json.loads(account.get("config_json") or "{}")
        except ValueError:
            return jsonify({"success": False, "message": "Stored VPN configuration is invalid."}), 500

        token = secrets.token_urlsafe(48)
        execute(connection, "INSERT INTO client_sessions (account_id, session_token, device_id, created_at, last_seen) VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)", (account["id"], token, device_id))

    return jsonify({
        "success": True,
        "message": "Account activated.",
        "session_token": token,
        "account_name": account.get("visible_name") or "",
        "creation_method": account.get("creation_method") or "",
        "trial_code": account.get("trial_code") or "",
        "protocol": account["protocol"],
        "config": config,
        "expires": account.get("expires"),
        "quota_bytes": int(account.get("quota_bytes") or 0),
        "traffic_used_bytes": int(account.get("traffic_used_bytes") or 0)
    })


# =========================================================
# ANDROID CLIENT API - STATUS
# =========================================================

@app.route("/api/client/status", methods=["POST"])
def client_status():
    data = request.get_json(silent=True) or {}
    try:
        device_id = normalize_device_id(data.get("device_id", ""))
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400
    with database() as connection:
        account = find_account_by_device_id(connection, device_id)
    if not account:
        return jsonify({"success": False, "message": "Device ID not activated."}), 404
    account = as_dict(account)
    return jsonify({
        "success": True,
        "status": account_status(account),
        "account_name": account.get("visible_name") or "",
        "protocol": account["protocol"],
        "expires": account.get("expires"),
        "quota_bytes": int(account.get("quota_bytes") or 0),
        "traffic_used_bytes": int(account.get("traffic_used_bytes") or 0)
    })


# =========================================================
# ANDROID CLIENT API - TRAFFIC REPORTING
# =========================================================

@app.route("/api/client/usage", methods=["POST"])
def client_usage():
    data = request.get_json(silent=True) or {}
    try:
        device_id = normalize_device_id(data.get("device_id", ""))
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    token = str(data.get("session_token") or request.headers.get("Authorization", "").replace("Bearer ", "", 1)).strip()
    if not token:
        return jsonify({"success": False, "message": "Session token is required."}), 401
    try:
        if "bytes_used" in data:
            bytes_used = int(data["bytes_used"])
        else:
            bytes_used = int(data.get("bytes_sent", 0)) + int(data.get("bytes_received", 0))
    except (ValueError, TypeError):
        return jsonify({"success": False, "message": "Invalid traffic amount."}), 400
    if bytes_used <= 0 or bytes_used > 1_000_000_000_000:
        return jsonify({"success": False, "message": "Traffic amount is outside the allowed range."}), 400

    with database() as connection:
        saved_session = execute(connection, "SELECT * FROM client_sessions WHERE session_token = ? AND device_id = ? LIMIT 1", (token, device_id)).fetchone()
        if not saved_session:
            return jsonify({"success": False, "message": "Invalid client session."}), 401
        saved_session = as_dict(saved_session)
        account = execute(connection, "SELECT * FROM accounts WHERE id = ? LIMIT 1", (saved_session["account_id"],)).fetchone()
        account = as_dict(account)
        if not account or account.get("device_id") != device_id:
            return jsonify({"success": False, "message": "Device/account mismatch."}), 403
        status = account_status(account)
        if status != "Active":
            return jsonify({"success": False, "message": status}), 403

        execute(connection, "INSERT INTO traffic_usage_events (account_id, bytes_used, source, created_at) VALUES (?, ?, 'android_client', CURRENT_TIMESTAMP)", (account["id"], bytes_used))
        execute(connection, "UPDATE accounts SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ? WHERE id = ?", (bytes_used, account["id"]))
        execute(connection, "UPDATE client_sessions SET last_seen = CURRENT_TIMESTAMP WHERE id = ?", (saved_session["id"],))
        updated = execute(connection, "SELECT traffic_used_bytes, quota_bytes FROM accounts WHERE id = ?", (account["id"],)).fetchone()

    updated_used = int(updated["traffic_used_bytes"] or 0)
    updated_quota = int(updated["quota_bytes"] or 0)
    return jsonify({"success": True, "traffic_used_bytes": updated_used, "quota_bytes": updated_quota, "quota_reached": updated_quota > 0 and updated_used >= updated_quota})


# =========================================================
# HEALTH CHECK / ERRORS / LOCAL START
# =========================================================

@app.route("/health")
def health():
    return jsonify({"success": True, "service": "PRIME NET ADMIN", "status": "online"})


@app.errorhandler(403)
def forbidden(error):
    if current_admin():
        return page("Access Denied", "<div class='card'><h1>Access Denied</h1><p class='muted'>You do not have permission to view this page.</p><a class='button' href='/'>Return to Overview</a></div>"), 403
    return redirect(url_for("login"))


@app.errorhandler(404)
def not_found(error):
    if current_admin():
        return page("Not Found", "<div class='card'><h1>404</h1><p class='muted'>The requested page was not found.</p><a class='button' href='/'>Overview</a></div>"), 404
    return "<h1>404 - Page not found</h1>", 404


@app.errorhandler(500)
def server_error(error):
    app.logger.exception("Unhandled server error")
    return "<html><body style='background:#071224;color:#edf5ff;font-family:Arial;padding:30px'><h1>Server Error</h1><p>Something went wrong. Check the Render logs.</p><a href='/' style='color:#00c8ff'>Return to panel</a></body></html>", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
