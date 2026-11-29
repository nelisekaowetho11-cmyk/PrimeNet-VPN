
import os
import json
import secrets
import hmac
from datetime import datetime, date, timezone, timedelta
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, session,
    flash, render_template_string, jsonify
)

from database import (
    database,
    execute,
    password_hash,
    verify_password,
    init_db,
    normalize_device_id,
    bind_account_device
)

from vpn_config import (
    decode_config,
    make_config,
    format_bytes,
    bytes_from_form
)


# =========================================================
# APPLICATION
# =========================================================

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(32)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.getenv("COOKIE_SECURE", "false").lower() == "true"
)

app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)

init_db()


# =========================================================
# PRIME NET ADMIN WEB DESIGN
# =========================================================

BASE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} - PRIME NET ADMIN</title>

<style>
:root {
    --blue: #168CFF;
    --cyan: #00C8FF;
    --purple: #7657FF;
    --navy: #071224;
    --panel: #101F36;
    --panel2: #142944;
    --text: #EAF3FF;
    --muted: #8FA5C2;
    --border: rgba(100,160,230,.19);
    --danger: #FF526B;
    --success: #28D99A;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    min-height: 100vh;
    background:
        radial-gradient(ellipse at top left, #102B50 0%, transparent 42%),
        linear-gradient(145deg, #050B17, var(--navy));
    color: var(--text);
    font-family: Arial, Helvetica, sans-serif;
}

a {
    color: var(--cyan);
    text-decoration: none;
}

a:hover {
    color: white;
}

header {
    min-height: 70px;
    padding: 15px 22px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    background: rgba(7,18,36,.94);
    border-bottom: 1px solid var(--border);
}

.brand {
    font-size: 19px;
    font-weight: 900;
    letter-spacing: 1.5px;
}

.brand span {
    color: var(--cyan);
}

.brand small {
    display: block;
    margin-top: 4px;
    color: var(--muted);
    font-size: 10px;
    letter-spacing: 4px;
}

nav {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding: 12px 18px;
    background: rgba(9,24,44,.94);
    border-bottom: 1px solid var(--border);
}

nav a {
    padding: 9px 12px;
    border-radius: 9px;
    color: var(--muted);
    font-size: 12px;
    font-weight: bold;
}

nav a:hover {
    background: #17365C;
    color: white;
}

main {
    width: min(1120px, 94%);
    margin: 28px auto;
}

h1 {
    font-size: 25px;
    margin: 0 0 8px;
}

h2 {
    font-size: 19px;
    margin-top: 0;
}

h3 {
    font-size: 15px;
}

.small {
    color: var(--muted);
    font-size: 12px;
    line-height: 1.6;
}

.card {
    background: linear-gradient(145deg, var(--panel), #0B192D);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 21px;
    margin-bottom: 18px;
    box-shadow: 0 12px 35px rgba(0,0,0,.15);
}

.grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 14px;
    margin: 20px 0;
}

.stat {
    background: linear-gradient(145deg, #142B49, #0C1B30);
    border: 1px solid var(--border);
    padding: 19px;
    border-radius: 14px;
}

.stat strong {
    display: block;
    font-size: 25px;
    margin-top: 9px;
    color: var(--cyan);
    overflow-wrap: anywhere;
}

.stat span {
    color: var(--muted);
    font-size: 12px;
}

label {
    display: block;
    margin: 15px 0 7px;
    font-size: 12px;
    font-weight: bold;
    color: #BFD8F5;
}

input, select, textarea {
    width: 100%;
    padding: 12px;
    border-radius: 9px;
    border: 1px solid #294668;
    background: #081629;
    color: white;
    outline: none;
    font: inherit;
    font-size: 13px;
}

input:focus, select:focus, textarea:focus {
    border-color: var(--blue);
    box-shadow: 0 0 0 2px rgba(22,140,255,.12);
}

textarea {
    min-height: 110px;
    resize: vertical;
}

button, .button {
    display: inline-block;
    border: 0;
    border-radius: 9px;
    padding: 12px 17px;
    margin-top: 15px;
    background: linear-gradient(100deg, var(--blue), var(--purple));
    color: white;
    font-size: 13px;
    font-weight: bold;
    cursor: pointer;
}

button:hover, .button:hover {
    filter: brightness(1.13);
    color: white;
}

.button.secondary {
    background: #203A5A;
}

.button.danger {
    background: #A82D48;
}

.button.success {
    background: #087C61;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
}

th, td {
    text-align: left;
    padding: 12px 9px;
    border-bottom: 1px solid var(--border);
    overflow-wrap: anywhere;
}

th {
    color: var(--cyan);
}

.table-wrap {
    overflow-x: auto;
}

.flash {
    padding: 12px 15px;
    border-radius: 9px;
    margin-bottom: 12px;
    background: #17365C;
    border: 1px solid #2B6194;
    font-size: 13px;
}

.status {
    display: inline-block;
    padding: 5px 9px;
    border-radius: 20px;
    font-size: 11px;
    background: #183C35;
    color: var(--success);
}

.status.dead {
    background: #482333;
    color: #FF91A2;
}

.status.warning {
    background: #493B1D;
    color: #FFD77A;
}

.login-wrap {
    width: min(430px, 92%);
    margin: 9vh auto;
}

.login-logo {
    text-align: center;
    margin-bottom: 25px;
}

.login-logo .p {
    display: inline-grid;
    place-items: center;
    width: 75px;
    height: 75px;
    border-radius: 50%;
    background: linear-gradient(145deg, #123E70, #071629);
    border: 2px solid var(--blue);
    color: var(--cyan);
    font-size: 42px;
    font-weight: 900;
    box-shadow: 0 0 28px rgba(22,140,255,.2);
}

footer {
    text-align: center;
    padding: 25px;
    color: var(--muted);
    font-size: 11px;
}

@media(max-width:600px) {
    header {
        padding: 14px;
    }
    nav {
        gap: 3px;
        padding: 8px;
    }
    nav a {
        padding: 8px;
        font-size: 11px;
    }
    main {
        margin-top: 18px;
    }
    .card {
        padding: 16px;
    }
}
</style>
</head>

<body>
{% if logged_in %}
<header>
    <div class="brand">
        PRIME <span>NET</span> ADMIN
        <small>VPN CONTROL PANEL</small>
    </div>
    <a class="button secondary" href="{{ url_for('logout') }}">Logout</a>
</header>

<nav>
    <a href="{{ url_for('dashboard') }}">Dashboard</a>
    <a href="{{ url_for('create') }}">Create</a>
    <a href="{{ url_for('active') }}">Active</a>
    <a href="{{ url_for('dead') }}">Dead</a>
    <a href="{{ url_for('records') }}">Records</a>
    <a href="{{ url_for('check_accounts') }}">Check Accounts</a>
    <a href="{{ url_for('control') }}">Control Center</a>
    <a href="{{ url_for('settings') }}">Settings</a>
</nav>
{% endif %}

<main>
{% with messages = get_flashed_messages() %}
    {% for message in messages %}
        <div class="flash">{{ message }}</div>
    {% endfor %}
{% endwith %}

{{ body|safe }}
</main>

<footer>PRIME NET ADMIN · VPN MANAGEMENT PANEL</footer>
</body>
</html>
"""


def page(title, template, **context):
    body = render_template_string(template, **context)

    return render_template_string(
        BASE,
        title=title,
        body=body,
        logged_in=bool(session.get("admin_id"))
    )


# =========================================================
# ADMIN AUTHENTICATION
# =========================================================

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with database() as connection:
            admin = execute(
                connection,
                "SELECT * FROM admins WHERE username = ? LIMIT 1",
                (username,)
            ).fetchone()

        if admin and verify_password(password, admin["password_hash"]):
            session.clear()
            session["admin_id"] = admin["id"]
            session["admin_username"] = admin["username"]
            session.permanent = True
            return redirect(url_for("dashboard"))

        flash("Incorrect administrator username or password.")

    return page("Admin Login", """
    <div class="login-wrap">
      <div class="login-logo">
        <div class="p">P</div>
        <h1>PRIME NET ADMIN</h1>
        <p class="small">SECURE PANEL ACCESS</p>
      </div>

      <div class="card">
        <h2>Administrator Login</h2>
        <form method="post">
          <label>Admin Username</label>
          <input name="username" autocomplete="username" required>

          <label>Admin Password</label>
          <input name="password" type="password"
                 autocomplete="current-password" required>

          <button type="submit" style="width:100%">Login</button>
        </form>
      </div>
    </div>
    """)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# ACCOUNT HELPERS
# =========================================================

def refresh_expired_accounts():
    today = date.today().isoformat()

    with database() as connection:
        execute(
            connection,
            """
            UPDATE accounts
            SET status = 'Dead',
                dead_reason = 'Expired'
            WHERE expires IS NOT NULL
              AND expires != ''
              AND expires < ?
              AND status = 'Active'
            """,
            (today,)
        )


def get_account(account_id):
    with database() as connection:
        return execute(
            connection,
            "SELECT * FROM accounts WHERE id = ?",
            (account_id,)
        ).fetchone()


def account_status(account):
    if not account:
        return "Unknown"

    if account["status"] != "Active":
        return account["status"]

    expires = account["expires"]

    if expires:
        try:
            if date.fromisoformat(str(expires)[:10]) < date.today():
                return "Dead"
        except ValueError:
            pass

    quota = int(account["quota_bytes"] or 0)
    used = int(account["traffic_used_bytes"] or 0)

    if quota > 0 and used >= quota:
        return "Quota reached"

    return "Active"


def account_limit_value(value):
    try:
        return max(0, int(value or 0))
    except (ValueError, TypeError):
        return 0


def load_config(account):
    try:
        return json.loads(account["config_json"] or "{}")
    except (ValueError, TypeError):
        return {}


def account_message(account):
    device = account["device_id"] or "Not activated"

    return (
        f"Account #{account['id']} created successfully. "
        f"Device ID: {device}"
    )


def validate_customer_fields():
    try:
        device_id = normalize_device_id(
            request.form.get("device_id", "")
        )
    except ValueError as exc:
        return None, str(exc)

    expires = request.form.get("expires", "").strip()
    creator = request.form.get("creator_name", "").strip()

    if not expires:
        return None, "Expiry date is required."

    try:
        expiry_date = date.fromisoformat(expires)
        if expiry_date < date.today():
            return None, "Expiry date cannot be in the past."
    except ValueError:
        return None, "Invalid expiry date."

    if not creator:
        return None, "Creator name is required."

    try:
        ip_limit = int(request.form.get("ip_limit", "0"))
        if ip_limit < 0:
            raise ValueError()
    except ValueError:
        return None, "Device limit must be zero or greater."

    try:
        quota_bytes = bytes_from_form(
            request.form.get("quota_amount", "0"),
            request.form.get("quota_unit", "GB")
        )
    except ValueError as exc:
        return None, str(exc)

    return {
        "device_id": device_id,
        "expires": expires,
        "creator_name": creator,
        "ip_limit": ip_limit,
        "quota_bytes": quota_bytes
    }, None


def save_account(device_id, expires, protocol, config,
                 creator_name, ip_limit, quota_bytes):

    device_id = normalize_device_id(device_id)

    if not isinstance(config, dict):
        raise ValueError("Invalid VPN configuration.")

    if not make_config(config):
        raise ValueError("Could not generate the VPN configuration link.")

    now = datetime.now(timezone.utc).isoformat()

    # Random internal compatibility values are stored only to
    # support older database schemas. They are never customer
    # login credentials and are never shown to customers.

    internal_id = "internal-" + secrets.token_hex(20)
    internal_password = password_hash(secrets.token_urlsafe(48))

    with database() as connection:
        existing = execute(
            connection,
            "SELECT id FROM accounts WHERE device_id = ? LIMIT 1",
            (device_id,)
        ).fetchone()

        if existing:
            raise ValueError("That Device ID already has an account.")

        cursor = execute(
            connection,
            """
            INSERT INTO accounts (
                username,
                password_hash,
                protocol,
                expires,
                status,
                created,
                password_text,
                config_json,
                creator_name,
                ip_limit,
                quota_bytes,
                traffic_used_bytes,
                device_id,
                device_activated_at
            )
            VALUES (?, ?, ?, ?, 'Active', ?, '', ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                internal_id,
                internal_password,
                protocol,
                expires,
                now,
                json.dumps(config),
                creator_name,
                ip_limit,
                quota_bytes,
                device_id,
                now
            )
        )

        account_id = cursor.lastrowid

        if account_id is None:
            row = execute(
                connection,
                "SELECT id FROM accounts WHERE device_id = ?",
                (device_id,)
            ).fetchone()
            account_id = row["id"]

    return account_id


def account_created(account_id):
    account = get_account(account_id)

    flash(account_message(account))

    return redirect(url_for("account_detail", account_id=account_id))


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/")
@login_required
def dashboard():
    refresh_expired_accounts()

    with database() as connection:
        total = execute(
            connection,
            "SELECT COUNT(*) AS n FROM accounts"
        ).fetchone()["n"]

        active_count = execute(
            connection,
            "SELECT COUNT(*) AS n FROM accounts WHERE status = 'Active'"
        ).fetchone()["n"]

        dead_count = execute(
            connection,
            "SELECT COUNT(*) AS n FROM accounts WHERE status != 'Active'"
        ).fetchone()["n"]

        used = execute(
            connection,
            "SELECT COALESCE(SUM(traffic_used_bytes), 0) AS n FROM accounts"
        ).fetchone()["n"]

        recent = execute(
            connection,
            "SELECT * FROM accounts ORDER BY id DESC LIMIT 8"
        ).fetchall()

    return page("Dashboard", """
    <h1>Dashboard</h1>
    <p class="small">Welcome to PRIME NET ADMIN Control Panel.</p>

    <div class="grid">
      <div class="stat"><span>Total Accounts</span><strong>{{ total }}</strong></div>
      <div class="stat"><span>Active Accounts</span><strong>{{ active }}</strong></div>
      <div class="stat"><span>Dead Accounts</span><strong>{{ dead }}</strong></div>
      <div class="stat"><span>Total Recorded Usage</span><strong>{{ usage }}</strong></div>
    </div>

    <div class="card">
      <h2>Quick Actions</h2>
      <a class="button" href="{{ url_for('create') }}">Create Account</a>
      <a class="button secondary" href="{{ url_for('check_accounts') }}">Check Accounts</a>
      <a class="button secondary" href="{{ url_for('control') }}">Control Center</a>
    </div>

    <div class="card">
      <h2>Recent Accounts</h2>
      <div class="table-wrap">
      <table>
        <tr><th>ID</th><th>Device ID</th><th>Protocol</th><th>Status</th><th>Details</th></tr>
        {% for a in recent %}
        <tr>
          <td>{{ a.id }}</td>
          <td>{{ a.device_id or "Not activated" }}</td>
          <td>{{ a.protocol }}</td>
          <td>{{ a.status }}</td>
          <td><a href="{{ url_for('account_detail', account_id=a.id) }}">Open</a></td>
        </tr>
        {% endfor %}
      </table>
      </div>
    </div>
    """, total=total, active=active_count, dead=dead_count,
    usage=format_bytes(used), recent=recent)


@app.route("/overview")
@login_required
def overview():
    return redirect(url_for("dashboard"))


# =========================================================
# CREATE MENU
# =========================================================

@app.route("/create")
@login_required
def create():
    return page("Create Account", """
    <h1>Create VPN Account</h1>
    <p class="small">Register a customer's Device ID and activate a VPN configuration.</p>

    <div class="grid">
      <div class="card">
        <h2>Manual Creation</h2>
        <p class="small">Enter VPN server and protocol details manually.</p>
        <a class="button" href="{{ url_for('manual') }}">Set Manually</a>
      </div>

      <div class="card">
        <h2>Clipboard Import</h2>
        <p class="small">Import a supported VPN configuration link.</p>
        <a class="button" href="{{ url_for('clipboard') }}">Paste Config</a>
      </div>

      <div class="card">
        <h2>Create Plugs</h2>
        <p class="small">Validate and create an account using configuration JSON.</p>
        <a class="button" href="{{ url_for('create_plugs') }}">Create Plugs</a>
      </div>
    </div>
    """)

# =========================================================
# MANUAL ACCOUNT CREATION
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
            "device_id", "expires", "creator_name",
            "ip_limit", "quota_amount", "quota_unit"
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
        config["mux"] = "true" if config.get("mux") == "true" else "false"

        if config["proxy"]:
            try:
                proxy_port = int(config["proxy_port"])
                if not 1 <= proxy_port <= 65535:
                    raise ValueError()
            except ValueError:
                flash("Enter a valid proxy port.")
                return redirect(url_for("manual"))

        try:
            account_id = save_account(
                fields["device_id"],
                fields["expires"],
                protocol,
                config,
                fields["creator_name"],
                fields["ip_limit"],
                fields["quota_bytes"]
            )
        except Exception as exc:
            app.logger.exception("Manual account creation failed")
            flash(str(exc) or "Could not create account.")
            return redirect(url_for("manual"))

        return account_created(account_id)

    return page("Set Manually", """
    <div class="card">
      <h2>Set Manually</h2>
      <form method="post">

        <label>Customer Device ID</label>
        <input name="device_id" required minlength="8" maxlength="200">

        <label>Expiry Date</label>
        <input name="expires" type="date"
               min="{{ today }}" required>

        <label>Device Limit</label>
        <input name="ip_limit" type="number" min="0" value="0" required>
        <p class="small">0 means unlimited devices.</p>

        <label>Data Quota Amount</label>
        <input name="quota_amount" type="number"
               min="0" step="any" value="0" required>

        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option>
          <option selected>GB</option>
          <option>TB</option>
        </select>

        <p class="small">0 means unlimited quota.</p>

        <label>Creator Name</label>
        <input name="creator_name" required>

        <label>Protocol</label>
        <select name="protocol" required>
          <option value="VLESS">VLESS</option>
          <option value="VMESS">VMess</option>
          <option value="TROJAN">Trojan</option>
          <option value="SHADOWSOCKS">Shadowsocks</option>
        </select>

        <label>Profile Name</label>
        <input name="profile_name" value="PrimeNet Server">

        <label>Server / IP</label>
        <input name="server" required>

        <label>Port</label>
        <input name="port" type="number" min="1" max="65535" required>

        <label>UUID / Password / Secret</label>
        <input name="secret" required>

        <label>Transport</label>
        <select name="transport">
          <option value="tcp">TCP</option>
          <option value="ws">WebSocket</option>
          <option value="grpc">gRPC</option>
          <option value="httpupgrade">HTTPUpgrade</option>
          <option value="xhttp">XHTTP</option>
        </select>

        <label>Security</label>
        <select name="security">
          <option value="none">None</option>
          <option value="tls">TLS</option>
          <option value="reality">REALITY</option>
        </select>

        <label>TLS SNI</label>
        <input name="sni">

        <label>Host</label>
        <input name="host">

        <label>Path</label>
        <input name="path">

        <label>Flow</label>
        <input name="flow">

        <label>REALITY Public Key</label>
        <input name="public_key">

        <label>REALITY Short ID</label>
        <input name="short_id">

        <label>Fingerprint</label>
        <input name="fingerprint" value="chrome">

        <label>ALPN</label>
        <input name="ALPN">

        <label>gRPC Service Name</label>
        <input name="service_name">

        <label>Shadowsocks Method</label>
        <input name="method" placeholder="aes-128-gcm">

        <label>Proxy / Payload</label>
        <input name="proxy">

        <label>Proxy Port</label>
        <input name="proxy_port" value="8080">

        <label>Multiplexing</label>
        <select name="mux">
          <option value="false">Disabled</option>
          <option value="true">Enabled</option>
        </select>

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
            "parsed": parsed,
            **parsed
        }

        try:
            account_id = save_account(
                fields["device_id"],
                fields["expires"],
                parsed.get("protocol", "UNKNOWN"),
                config,
                fields["creator_name"],
                fields["ip_limit"],
                fields["quota_bytes"]
            )
        except Exception as exc:
            app.logger.exception("Clipboard account creation failed")
            flash(str(exc) or "Could not create account.")
            return redirect(url_for("clipboard"))

        return account_created(account_id)

    return page("Paste Config", """
    <div class="card">
      <h2>Paste Config</h2>

      <form method="post">
        <label>Customer Device ID</label>
        <input name="device_id" required minlength="8" maxlength="200">

        <label>VPN Configuration Link</label>
        <textarea name="config"
                  placeholder="Paste VLESS, VMess, Trojan or Shadowsocks link"
                  required></textarea>

        <label>Expiry Date</label>
        <input name="expires" type="date" min="{{ today }}" required>

        <label>Device Limit</label>
        <input name="ip_limit" type="number" min="0" value="0" required>
        <p class="small">0 means unlimited devices.</p>

        <label>Data Quota Amount</label>
        <input name="quota_amount" type="number"
               min="0" step="any" value="0" required>

        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option>
          <option selected>GB</option>
          <option>TB</option>
        </select>

        <label>Creator Name</label>
        <input name="creator_name" required>

        <button type="submit">Import and Activate Account</button>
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
                fields["device_id"],
                fields["expires"],
                protocol,
                config,
                fields["creator_name"],
                fields["ip_limit"],
                fields["quota_bytes"]
            )
        except Exception as exc:
            app.logger.exception("Create Plugs failed")
            flash(str(exc) or "Could not create account.")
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
        Enter a supported PRIME NET configuration JSON object.
      </p>

      <form method="post">
        <label>Customer Device ID</label>
        <input name="device_id" required minlength="8" maxlength="200">

        <label>Expiry Date</label>
        <input name="expires" type="date" min="{{ today }}" required>

        <label>Device Limit</label>
        <input name="ip_limit" type="number" min="0" value="0" required>

        <label>Data Quota Amount</label>
        <input name="quota_amount" type="number"
               min="0" step="any" value="0" required>

        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option>
          <option selected>GB</option>
          <option>TB</option>
        </select>

        <label>Creator Name</label>
        <input name="creator_name" required>

        <label>Configuration JSON</label>
        <textarea name="config_json" rows="16" required>{{ example }}</textarea>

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
def account_detail(account_id):
    account = get_account(account_id)

    if not account:
        flash("Account not found.")
        return redirect(url_for("records"))

    config = load_config(account)
    share_link = make_config(config)

    return page("Account Details", """
    <h1>Account Details</h1>

    <div class="card">
      <h2>Account #{{ a.id }}</h2>

      <p><b>Device ID:</b> {{ a.device_id or "Not activated" }}</p>
      <p><b>Protocol:</b> {{ a.protocol }}</p>
      <p><b>Status:</b> {{ status }}</p>
      <p><b>Expiry:</b> {{ a.expires or "Not set" }}</p>
      <p><b>Creator:</b> {{ a.creator_name or "Unknown" }}</p>
      <p><b>Device Limit:</b> {{ a.ip_limit }}</p>
      <p><b>Quota:</b> {{ quota }}</p>
      <p><b>Usage:</b> {{ used }}</p>
      <p><b>Created:</b> {{ a.created }}</p>

      <h3>Configuration Link</h3>
      <textarea id="sharelink" readonly>{{ share_link or "No valid share link available." }}</textarea>

      {% if share_link %}
      <button onclick="copyLink()">Copy Configuration Link</button>
      {% endif %}
    </div>

    <div class="card">
      <h2>Account Actions</h2>

      <form method="post" action="{{ url_for('renew') }}">
        <input type="hidden" name="account_id" value="{{ a.id }}">
        <label>New Expiry Date</label>
        <input type="date" name="expires" min="{{ today }}" required>
        <label>New Quota Amount (0 = unlimited)</label>
        <input type="number" name="quota_amount" min="0" step="any" value="0">
        <label>Quota Unit</label>
        <select name="quota_unit">
          <option>MB</option><option selected>GB</option><option>TB</option>
        </select>
        <button type="submit" class="success">Renew Account</button>
      </form>

      <form method="post" action="{{ url_for('kill') }}"
            onsubmit="return confirm('Disable this account?')">
        <input type="hidden" name="account_id" value="{{ a.id }}">
        <button class="danger" type="submit">Kill Account</button>
      </form>
    </div>

    <script>
    function copyLink() {
      const field = document.getElementById("sharelink");
      field.select();
      document.execCommand("copy");
      alert("Configuration link copied.");
    }
    </script>
    """, a=account, config=config, status=account_status(account),
    quota="Unlimited" if not account["quota_bytes"] else format_bytes(account["quota_bytes"]),
    used=format_bytes(account["traffic_used_bytes"]),
    share_link=share_link, today=date.today().isoformat())


# =========================================================
# ACCOUNT LISTS
# =========================================================

def account_list(title, where_clause, params=()):
    refresh_expired_accounts()

    with database() as connection:
        accounts = execute(
            connection,
            "SELECT * FROM accounts WHERE " + where_clause + " ORDER BY id DESC",
            params
        ).fetchall()

    return page(title, """
    <h1>{{ heading }}</h1>

    <div class="card">
      <div class="table-wrap">
      <table>
        <tr>
          <th>ID</th><th>Device ID</th><th>Protocol</th>
          <th>Expiry</th><th>Status</th><th>Details</th>
        </tr>
        {% for a in accounts %}
        <tr>
          <td>{{ a.id }}</td>
          <td>{{ a.device_id or "Not activated" }}</td>
          <td>{{ a.protocol }}</td>
          <td>{{ a.expires }}</td>
          <td>{{ a.status }}</td>
          <td><a href="{{ url_for('account_detail', account_id=a.id) }}">Open</a></td>
        </tr>
        {% else %}
        <tr><td colspan="6">No accounts found.</td></tr>
        {% endfor %}
      </table>
      </div>
    </div>
    """, heading=title, accounts=accounts)


@app.route("/active")
@login_required
def active():
    refresh_expired_accounts()
    return account_list("Active Accounts", "status = 'Active'")


@app.route("/dead")
@login_required
def dead():
    refresh_expired_accounts()
    return account_list("Dead Accounts", "status != 'Active'")


@app.route("/records")
@login_required
def records():
    return account_list("All Account Records", "1 = 1")


# =========================================================
# CHECK ACCOUNTS
# =========================================================

@app.route("/check-accounts", methods=["GET", "POST"])
@login_required
def check_accounts():
    result = None

    if request.method == "POST":
        device_id = request.form.get("device_id", "").strip()

        try:
            device_id = normalize_device_id(device_id)
        except ValueError as exc:
            flash(str(exc))
            return redirect(url_for("check_accounts"))

        with database() as connection:
            result = execute(
                connection,
                "SELECT * FROM accounts WHERE device_id = ? LIMIT 1",
                (device_id,)
            ).fetchone()

    return page("Check Accounts", """
    <h1>Check Accounts</h1>

    <div class="card">
      <form method="post">
        <label>Customer Device ID</label>
        <input name="device_id" required>
        <button type="submit">Check Device ID</button>
      </form>
    </div>

    {% if result %}
    <div class="card">
      <h2>Account Found</h2>
      <p><b>Account:</b> #{{ result.id }}</p>
      <p><b>Device ID:</b> {{ result.device_id }}</p>
      <p><b>Protocol:</b> {{ result.protocol }}</p>
      <p><b>Expiry:</b> {{ result.expires }}</p>
      <p><b>Status:</b> {{ status }}</p>
      <a class="button" href="{{ url_for('account_detail', account_id=result.id) }}">Open Account</a>
    </div>
    {% elif result is not none %}
    <div class="card">No account found for this Device ID.</div>
    {% endif %}
    """, result=result,
    status=account_status(result) if result else "")

# =========================================================
# RENEW ACCOUNT
# =========================================================

@app.route("/renew", methods=["POST"])
@login_required
def renew():
    try:
        account_id = int(request.form.get("account_id", "0"))
    except ValueError:
        flash("Invalid account ID.")
        return redirect(url_for("records"))

    expires = request.form.get("expires", "").strip()

    try:
        expiry_date = date.fromisoformat(expires)

        if expiry_date < date.today():
            raise ValueError()

    except ValueError:
        flash("Enter a valid future expiry date.")
        return redirect(url_for("account_detail", account_id=account_id))

    try:
        quota = bytes_from_form(
            request.form.get("quota_amount", "0"),
            request.form.get("quota_unit", "GB")
        )
    except ValueError as exc:
        flash(str(exc))
        return redirect(url_for("account_detail", account_id=account_id))

    with database() as connection:
        account = execute(
            connection,
            "SELECT id FROM accounts WHERE id = ?",
            (account_id,)
        ).fetchone()

        if not account:
            flash("Account not found.")
            return redirect(url_for("records"))

        execute(
            connection,
            """
            UPDATE accounts
            SET expires = ?,
                quota_bytes = ?,
                traffic_used_bytes = 0,
                status = 'Active',
                dead_reason = NULL,
                ended = NULL
            WHERE id = ?
            """,
            (expires, quota, account_id)
        )

        execute(
            connection,
            "DELETE FROM client_sessions WHERE account_id = ?",
            (account_id,)
        )

    flash("Account renewed successfully.")
    return redirect(url_for("account_detail", account_id=account_id))


# =========================================================
# KILL ACCOUNT
# =========================================================

@app.route("/kill", methods=["POST"])
@login_required
def kill():
    try:
        account_id = int(request.form.get("account_id", "0"))
    except ValueError:
        flash("Invalid account ID.")
        return redirect(url_for("records"))

    now = datetime.now(timezone.utc).isoformat()

    with database() as connection:
        account = execute(
            connection,
            "SELECT id FROM accounts WHERE id = ?",
            (account_id,)
        ).fetchone()

        if not account:
            flash("Account not found.")
            return redirect(url_for("records"))

        execute(
            connection,
            """
            UPDATE accounts
            SET status = 'Dead',
                dead_reason = 'Disabled by administrator',
                ended = ?
            WHERE id = ?
            """,
            (now, account_id)
        )

        execute(
            connection,
            "DELETE FROM client_sessions WHERE account_id = ?",
            (account_id,)
        )

    flash("Account disabled successfully.")
    return redirect(url_for("account_detail", account_id=account_id))


# =========================================================
# TRAFFIC OBSERVATIONS
# =========================================================

def capture_usage_observations():
    """
    Records the current usage counters as snapshots.
    This does not independently measure network traffic.
    A connected traffic feed must update accounts.traffic_used_bytes.
    """

    now = datetime.now(timezone.utc).isoformat()

    with database() as connection:
        accounts = execute(
            connection,
            """
            SELECT id, traffic_used_bytes
            FROM accounts
            """
        ).fetchall()

        for account in accounts:
            execute(
                connection,
                """
                INSERT INTO traffic_usage_snapshots
                (account_id, traffic_used_bytes, snapshot_at)
                VALUES (?, ?, ?)
                """,
                (
                    account["id"],
                    int(account["traffic_used_bytes"] or 0),
                    now
                )
            )


def traffic_period_totals():
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    month_start = now.replace(day=1).date().isoformat()

    with database() as connection:
        total = execute(
            connection,
            """
            SELECT COALESCE(SUM(traffic_used_bytes), 0) AS n
            FROM accounts
            """
        ).fetchone()["n"]

        today_total = execute(
            connection,
            """
            SELECT COALESCE(SUM(bytes_used), 0) AS n
            FROM traffic_usage_events
            WHERE substr(created_at, 1, 10) = ?
            """,
            (today,)
        ).fetchone()["n"]

        month_total = execute(
            connection,
            """
            SELECT COALESCE(SUM(bytes_used), 0) AS n
            FROM traffic_usage_events
            WHERE substr(created_at, 1, 10) >= ?
            """,
            (month_start,)
        ).fetchone()["n"]

    return {
        "total": int(total or 0),
        "today": int(today_total or 0),
        "month": int(month_total or 0)
    }


# =========================================================
# CONTROL CENTER
# =========================================================

@app.route("/control")
@login_required
def control():
    refresh_expired_accounts()
    capture_usage_observations()

    totals = traffic_period_totals()

    with database() as connection:
        total_accounts = execute(
            connection,
            "SELECT COUNT(*) AS n FROM accounts"
        ).fetchone()["n"]

        active_accounts = execute(
            connection,
            "SELECT COUNT(*) AS n FROM accounts WHERE status = 'Active'"
        ).fetchone()["n"]

        dead_accounts = execute(
            connection,
            "SELECT COUNT(*) AS n FROM accounts WHERE status != 'Active'"
        ).fetchone()["n"]

        quota_accounts = execute(
            connection,
            """
            SELECT COUNT(*) AS n
            FROM accounts
            WHERE quota_bytes > 0
              AND traffic_used_bytes >= quota_bytes
            """
        ).fetchone()["n"]

    return page("Control Center", """
    <h1>Control Center</h1>
    <p class="small">PRIME NET account and traffic overview.</p>

    <div class="grid">
      <div class="stat">
        <span>Total Accounts</span>
        <strong>{{ total_accounts }}</strong>
      </div>

      <div class="stat">
        <span>Active Accounts</span>
        <strong>{{ active_accounts }}</strong>
      </div>

      <div class="stat">
        <span>Dead Accounts</span>
        <strong>{{ dead_accounts }}</strong>
      </div>

      <div class="stat">
        <span>Quota Reached</span>
        <strong>{{ quota_accounts }}</strong>
      </div>

      <div class="stat">
        <span>Total Recorded Usage</span>
        <strong>{{ total_usage }}</strong>
      </div>

      <div class="stat">
        <span>Today's Recorded Usage</span>
        <strong>{{ today_usage }}</strong>
      </div>

      <div class="stat">
        <span>This Month's Recorded Usage</span>
        <strong>{{ month_usage }}</strong>
      </div>
    </div>

    <div class="card">
      <h2>Traffic Monitoring</h2>
      <p class="small">
        Traffic values depend on a connected usage feed.
        Snapshot records alone do not measure live network traffic.
      </p>
    </div>
    """,
    total_accounts=total_accounts,
    active_accounts=active_accounts,
    dead_accounts=dead_accounts,
    quota_accounts=quota_accounts,
    total_usage=format_bytes(totals["total"]),
    today_usage=format_bytes(totals["today"]),
    month_usage=format_bytes(totals["month"]))


# =========================================================
# PRIME SPEED PAGE
# =========================================================

@app.route("/prime-speed")
@login_required
def prime_speed():
    return page("Prime Speed", """
    <h1>PRIME SPEED</h1>

    <div class="card">
      <h2>Connection Speed</h2>
      <p class="small">
        This panel does not currently have a connected speed-test service.
        Live download and upload measurements are not available yet.
      </p>
    </div>
    """)


# =========================================================
# ADMIN SETTINGS
# =========================================================

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_username = request.form.get("new_username", "").strip()
        new_password = request.form.get("new_password", "")
        pin = request.form.get("admin_pin", "")

        if not new_username:
            flash("Administrator username is required.")
            return redirect(url_for("settings"))

        with database() as connection:
            admin = execute(
                connection,
                "SELECT * FROM admins WHERE id = ?",
                (session["admin_id"],)
            ).fetchone()

            if not admin or not verify_password(
                current_password,
                admin["password_hash"]
            ):
                flash("Current administrator password is incorrect.")
                return redirect(url_for("settings"))

            configured_pin = os.getenv("ADMIN_PIN", "")

            if configured_pin and not hmac.compare_digest(
                pin,
                configured_pin
            ):
                flash("Administrator PIN is incorrect.")
                return redirect(url_for("settings"))

            if new_password and len(new_password) < 8:
                flash("New password must contain at least 8 characters.")
                return redirect(url_for("settings"))

            try:
                if new_password:
                    execute(
                        connection,
                        """
                        UPDATE admins
                        SET username = ?, password_hash = ?
                        WHERE id = ?
                        """,
                        (
                            new_username,
                            password_hash(new_password),
                            session["admin_id"]
                        )
                    )
                else:
                    execute(
                        connection,
                        """
                        UPDATE admins
                        SET username = ?
                        WHERE id = ?
                        """,
                        (new_username, session["admin_id"])
                    )

            except Exception:
                app.logger.exception("Admin settings update failed")
                flash("Could not update administrator settings.")
                return redirect(url_for("settings"))

        session["admin_username"] = new_username
        flash("Administrator login updated successfully.")
        return redirect(url_for("settings"))

    return page("Settings", """
    <h1>Admin Settings</h1>

    <div class="card">
      <h2>Change Login Method</h2>

      <form method="post">
        <label>Current Admin Password</label>
        <input name="current_password" type="password" required>

        <label>New Admin Username</label>
        <input name="new_username"
               value="{{ username }}" required>

        <label>New Admin Password</label>
        <input name="new_password" type="password"
               minlength="8"
               placeholder="Leave empty to keep current password">

        <label>Admin PIN</label>
        <input name="admin_pin" type="password"
               placeholder="Only required if ADMIN_PIN is configured">

        <button type="submit">Save Login Settings</button>
      </form>
    </div>
    """, username=session.get("admin_username", ""))


# =========================================================
# DEVICE ACTIVATION API PLACEHOLDER
# =========================================================

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "success": True,
        "service": "PRIME NET ADMIN",
        "panel": "online"
    })


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "message": "API endpoint not found."
        }), 404

    return page("Not Found", """
    <div class="card">
      <h1>Page Not Found</h1>
      <p class="small">The requested panel page does not exist.</p>
      <a class="button" href="{{ url_for('dashboard') }}">Dashboard</a>
    </div>
    """), 404


@app.errorhandler(500)
def server_error(error):
    app.logger.exception("Panel server error")

    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "message": "Internal server error."
        }), 500

    return page("Server Error", """
    <div class="card">
      <h1>Panel Error</h1>
      <p class="small">
        An internal error occurred. Check the Render application logs.
      </p>
      <a class="button" href="{{ url_for('dashboard') }}">Dashboard</a>
    </div>
    """), 500


# =========================================================
# START APPLICATION
# =========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5000")),
        debug=False
    )
