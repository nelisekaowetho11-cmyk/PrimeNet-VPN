
import os
import json
import secrets
from datetime import datetime, date, timedelta
from functools import wraps

from flask import (
    Flask, request, session, redirect, url_for,
    render_template_string, jsonify, flash
)

from database import (
    database, execute, init_db,
    password_hash, verify_password,
    get_admin_by_username, get_admin_by_id,
    create_admin, deactivate_admin,
    reactivate_admin, list_admins,
    normalize_device_id, bind_account_device,
    find_account_by_device_id
)

from vpn_config import (
    make_config, decode_config,
    bytes_from_form, format_bytes,
    SUPPORTED_PROTOCOLS
)


# =========================================================
# APP CONFIGURATION
# =========================================================

app = Flask(__name__)

app.secret_key = os.getenv(
    "SECRET_KEY",
    secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.getenv("COOKIE_SECURE", "true").lower() == "true"
    ),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12)
)

init_db()


# =========================================================
# HELPERS
# =========================================================

def as_dict(row):
    if row is None:
        return None
    return dict(row)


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

        if not admin["is_active"]:
            session.clear()
            return None

        if admin["session_version"] != session.get(
            "session_version"
        ):
            session.clear()
            return None

        return admin


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        admin = current_admin()

        if not admin:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def owner_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        admin = current_admin()

        if not admin:
            return redirect(url_for("login"))

        if admin["role"] != "owner":
            flash("Owner access is required.", "error")
            return redirect(url_for("dashboard"))

        return function(*args, **kwargs)

    return wrapper


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return session["csrf_token"]


def check_csrf():
    supplied = request.form.get("csrf_token", "")

    return secrets.compare_digest(
        str(supplied),
        str(session.get("csrf_token", ""))
    )


def parse_expiry(value):
    if not value:
        return None

    try:
        return datetime.strptime(
            value,
            "%Y-%m-%d"
        ).date()
    except ValueError:
        raise ValueError("Invalid expiry date.")


def account_status(account):
    account = as_dict(account)

    if not account:
        return "Not found"

    if account.get("status") != "Active":
        return account.get("status") or "Disabled"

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
        rows = execute(
            connection,
            """
            SELECT *
            FROM accounts
            ORDER BY id DESC
            """
        ).fetchall()

        return [as_dict(row) for row in rows]


def get_account(account_id):
    with database() as connection:
        row = execute(
            connection,
            """
            SELECT *
            FROM accounts
            WHERE id = ?
            LIMIT 1
            """,
            (account_id,)
        ).fetchone()

        return as_dict(row)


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


# =========================================================
# DESIGN
# =========================================================

BASE_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} - PRIME NET ADMIN</title>
<style>
:root {
    --bg:#071224;
    --panel:#101f36;
    --panel2:#142945;
    --blue:#168cff;
    --cyan:#00c8ff;
    --gold:#d3ab4b;
    --text:#edf5ff;
    --muted:#8fa5c2;
    --border:#263e5d;
    --red:#ff596b;
    --green:#35d49a;
}
* { box-sizing:border-box; }
body {
    margin:0;
    background:var(--bg);
    color:var(--text);
    font-family:Arial,sans-serif;
}
a { color:var(--cyan); text-decoration:none; }
button,.button {
    border:0;
    border-radius:10px;
    padding:12px 16px;
    background:linear-gradient(110deg,#168cff,#6255e9);
    color:white;
    font-weight:bold;
    cursor:pointer;
    display:inline-block;
}
button.danger,.button.danger { background:#a92d46; }
button.secondary,.button.secondary {
    background:#203957;
    border:1px solid var(--border);
}
input,select,textarea {
    width:100%;
    padding:13px;
    margin:7px 0 15px;
    border-radius:9px;
    border:1px solid var(--border);
    background:#09182b;
    color:var(--text);
    outline:none;
}
textarea { min-height:110px; resize:vertical; }
label {
    color:var(--muted);
    font-size:13px;
    font-weight:bold;
}
header {
    height:68px;
    display:flex;
    align-items:center;
    justify-content:space-between;
    padding:0 20px;
    background:#0b1a30;
    border-bottom:1px solid var(--border);
    position:sticky;
    top:0;
    z-index:5;
}
.brand {
    font-size:17px;
    font-weight:900;
    letter-spacing:1px;
}
.brand span { color:var(--gold); }
.layout { display:flex; min-height:calc(100vh - 68px); }
nav {
    width:225px;
    padding:18px 12px;
    background:#0b1a30;
    border-right:1px solid var(--border);
    flex-shrink:0;
}
nav a {
    display:block;
    padding:13px;
    border-radius:9px;
    margin-bottom:5px;
    color:#b9cce3;
}
nav a.active,nav a:hover {
    background:#142e4e;
    color:white;
}
main { flex:1; padding:24px; min-width:0; }
h1 { font-size:25px; margin:0 0 8px; }
h2 { font-size:18px; }
.muted { color:var(--muted); }
.grid {
    display:grid;
    grid-template-columns:repeat(auto-fit,minmax(170px,1fr));
    gap:14px;
    margin:22px 0;
}
.card {
    background:var(--panel);
    border:1px solid var(--border);
    padding:19px;
    border-radius:14px;
    margin-bottom:16px;
}
.stat {
    font-size:25px;
    font-weight:900;
    margin-top:10px;
}
table { width:100%; border-collapse:collapse; }
th,td {
    padding:13px 10px;
    text-align:left;
    border-bottom:1px solid var(--border);
    font-size:13px;
}
th { color:var(--muted); }
.table-wrap { overflow-x:auto; }
.badge {
    padding:5px 9px;
    border-radius:20px;
    background:#203957;
    font-size:11px;
}
.badge.green { color:#54e2aa; }
.badge.red { color:#ff7885; }
.badge.gold { color:var(--gold); }
.form-grid {
    display:grid;
    grid-template-columns:repeat(2,minmax(0,1fr));
    gap:12px;
}
.notice {
    padding:12px;
    border-radius:9px;
    background:#142e4e;
    margin:12px 0;
}
.notice.error { background:#46202d; }
.notice.success { background:#123d35; }
.actions { display:flex; flex-wrap:wrap; gap:8px; }
.login-page {
    min-height:100vh;
    display:flex;
    align-items:center;
    justify-content:center;
    padding:20px;
}
.login-card {
    width:100%;
    max-width:410px;
    background:var(--panel);
    border:1px solid #31547b;
    border-radius:20px;
    padding:28px;
    box-shadow:0 15px 55px #0007;
}
.login-logo {
    text-align:center;
    font-size:35px;
    color:var(--blue);
    font-weight:900;
    margin-bottom:8px;
}
.small { font-size:12px; }
@media(max-width:720px) {
    .layout { display:block; }
    nav {
        width:100%;
        display:flex;
        overflow-x:auto;
        border-right:0;
        border-bottom:1px solid var(--border);
        padding:8px;
    }
    nav a {
        white-space:nowrap;
        margin:0 4px;
        padding:11px;
        font-size:12px;
    }
    main { padding:16px; }
    header { padding:0 14px; }
    .form-grid { grid-template-columns:1fr; }
}
</style>
</head>
<body>

{% if admin %}
<header>
    <div class="brand">♛ <span>PRIME NET</span> ADMIN</div>
    <div class="small">
        {{ admin.username }} · {{ admin.role|upper }}
    </div>
</header>

<div class="layout">
<nav>
    <a class="{{ 'active' if active == 'dashboard' else '' }}"
       href="{{ url_for('dashboard') }}">⌂ Dashboard</a>

    <a class="{{ 'active' if active == 'create' else '' }}"
       href="{{ url_for('create_account') }}">＋ Create Account</a>

    <a class="{{ 'active' if active == 'accounts' else '' }}"
       href="{{ url_for('accounts_page') }}">▣ Accounts</a>

    {% if admin.role == 'owner' %}
    <a class="{{ 'active' if active == 'administrators' else '' }}"
       href="{{ url_for('administrators') }}">♙ Administrators</a>
    {% endif %}

    <a href="{{ url_for('logout') }}">↪ Logout</a>
</nav>

<main>
{% with messages = get_flashed_messages(with_categories=true) %}
{% for category,message in messages %}
<div class="notice {{ 'error' if category == 'error' else 'success' }}">
    {{ message }}
</div>
{% endfor %}
{% endwith %}
{{ content|safe }}
</main>
</div>

{% else %}
{{ content|safe }}
{% endif %}

</body>
</html>
"""


# =========================================================
# LOGIN
# =========================================================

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

            if admin:
                admin = as_dict(admin)

            if (
                admin
                and admin["is_active"]
                and verify_password(
                    password,
                    admin.get("password_hash")
                )
            ):
                session.clear()
                session.permanent = True
                session["admin_id"] = admin["id"]
                session["session_version"] = admin["session_version"]
                csrf_token()

                return redirect(url_for("dashboard"))

        flash("Incorrect username or password.", "error")

    content = """
    <div class="login-page">
    <div class="login-card">
        <div class="login-logo">♛ P</div>
        <h1 style="text-align:center">PRIME NET</h1>
        <p class="muted" style="text-align:center">
            ADMIN CONTROL PANEL
        </p>

        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf }}">
            <label>Username</label>
            <input name="username" required autocomplete="username">

            <label>Password</label>
            <input type="password" name="password" required
                   autocomplete="current-password">

            <button style="width:100%">LOGIN</button>
        </form>
    </div>
    </div>
    """

    return render_template_string(
        BASE_TEMPLATE,
        title="Login",
        content=render_template_string(
            content,
            csrf=csrf_token()
        ),
        admin=None,
        active="",
        csrf=csrf_token()
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/")
@login_required
def dashboard():
    accounts = get_accounts()

    total = len(accounts)
    active = sum(
        1 for account in accounts
        if account_status(account) == "Active"
    )
    expired = sum(
        1 for account in accounts
        if account_status(account) == "Expired"
    )
    disabled = sum(
        1 for account in accounts
        if account_status(account) in (
            "Disabled", "Quota reached"
        )
    )

    content = f"""
    <h1>Dashboard</h1>
    <p class="muted">PRIME NET system overview</p>

    <div class="grid">
        <div class="card">
            <div class="muted">Total Accounts</div>
            <div class="stat">{total}</div>
        </div>
        <div class="card">
            <div class="muted">Active Accounts</div>
            <div class="stat">{active}</div>
        </div>
        <div class="card">
            <div class="muted">Expired Accounts</div>
            <div class="stat">{expired}</div>
        </div>
        <div class="card">
            <div class="muted">Disabled / Quota</div>
            <div class="stat">{disabled}</div>
        </div>
    </div>

    <div class="card">
        <h2>Control Center</h2>
        <p class="muted">
            Manage customer Device IDs, VPN configurations,
            account expiry and data quotas.
        </p>
        <div class="actions">
            <a class="button" href="/accounts/new">＋ Create Account</a>
            <a class="button secondary" href="/accounts">View Accounts</a>
        </div>
    </div>

    <div class="card">
        <h2>System Information</h2>
        <p class="muted">Panel: PRIME NET ADMIN</p>
        <p class="muted">Account activation: Device ID</p>
        <p class="muted">Supported protocols: VLESS, VMess, Trojan, Shadowsocks</p>
    </div>
    """

    return page("Dashboard", content, "dashboard")


# =========================================================
# CREATE ACCOUNT
# =========================================================

@app.route("/accounts/new", methods=["GET", "POST"])
@login_required
def create_account():
    if request.method == "POST":
        if not check_csrf():
            flash("Invalid request.", "error")
            return redirect(url_for("create_account"))

        try:
            device_id = normalize_device_id(
                request.form.get("device_id", "")
            )

            if request.form.get("config_link", "").strip():
                config = decode_config(
                    request.form["config_link"]
                )
            else:
                config = make_config(request.form)

            expiry = parse_expiry(
                request.form.get("expires", "")
            )

            quota = bytes_from_form(
                request.form.get("quota", "0"),
                request.form.get("quota_unit", "GB")
            )

            ip_limit = int(
                request.form.get("ip_limit", "0")
            )

            if ip_limit < 0:
                raise ValueError("IP limit cannot be negative.")

            with database() as connection:
                existing = find_account_by_device_id(
                    connection,
                    device_id
                )

                if existing:
                    raise ValueError(
                        "This Device ID already has an account."
                    )

                internal_username = (
                    "device_" + secrets.token_hex(12)
                )

                internal_password = secrets.token_urlsafe(32)

                execute(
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
                        device_activated_at,
                        device_name
                    )
                    VALUES (
                        ?, ?, ?, ?, 'Active',
                        CURRENT_TIMESTAMP, '', ?, ?, ?,
                        ?, 0, ?, CURRENT_TIMESTAMP, ?
                    )
                    """,
                    (
                        internal_username,
                        password_hash(internal_password),
                        config["protocol"],
                        expiry.isoformat() if expiry else None,
                        json.dumps(config),
                        current_admin()["username"],
                        ip_limit,
                        quota,
                        device_id,
                        request.form.get("device_name", "").strip()
                    )
                )

            flash(
                "Account created and Device ID activated successfully.",
                "success"
            )
            return redirect(url_for("accounts_page"))

        except Exception as exc:
            flash(str(exc), "error")

    content = """
    <h1>Create Account</h1>
    <p class="muted">
        Activate a customer using their app Device ID.
    </p>

    <div class="card">
    <form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf }}">

        <h2>Device Information</h2>

        <label>Customer Device ID</label>
        <input name="device_id" required
               placeholder="Paste customer's Device ID">

        <label>Device Name (optional)</label>
        <input name="device_name" placeholder="Customer device">

        <h2>VPN Configuration</h2>

        <label>Import VPN Link (optional)</label>
        <textarea name="config_link"
          placeholder="Paste VLESS, VMess, Trojan or Shadowsocks link. If importing, leave manual fields below empty."></textarea>

        <div class="notice">
            Alternatively, enter the configuration manually.
        </div>

        <div class="form-grid">
            <div>
                <label>Protocol</label>
                <select name="protocol">
                    <option>VLESS</option>
                    <option>VMESS</option>
                    <option>TROJAN</option>
                    <option>SHADOWSOCKS</option>
                </select>
            </div>
            <div>
                <label>Server Address</label>
                <input name="server" placeholder="server.example.com">
            </div>
            <div>
                <label>Port</label>
                <input name="port" type="number" placeholder="443">
            </div>
            <div>
                <label>UUID / Password / Secret</label>
                <input name="secret">
            </div>
            <div>
                <label>Transport</label>
                <select name="transport">
                    <option value="tcp">TCP</option>
                    <option value="ws">WebSocket</option>
                    <option value="grpc">gRPC</option>
                    <option value="httpupgrade">HTTPUpgrade</option>
                    <option value="xhttp">XHTTP</option>
                </select>
            </div>
            <div>
                <label>Security</label>
                <select name="security">
                    <option value="none">None</option>
                    <option value="tls">TLS</option>
                    <option value="reality">REALITY</option>
                </select>
            </div>
            <div>
                <label>SNI</label>
                <input name="sni">
            </div>
            <div>
                <label>Flow</label>
                <input name="flow">
            </div>
            <div>
                <label>WebSocket / XHTTP Path</label>
                <input name="path">
            </div>
            <div>
                <label>Host Header</label>
                <input name="host">
            </div>
            <div>
                <label>REALITY Public Key</label>
                <input name="public_key">
            </div>
            <div>
                <label>REALITY Short ID</label>
                <input name="short_id">
            </div>
            <div>
                <label>Fingerprint</label>
                <input name="fingerprint" value="chrome">
            </div>
            <div>
                <label>ALPN</label>
                <input name="alpn">
            </div>
            <div>
                <label>gRPC Service Name</label>
                <input name="service_name">
            </div>
            <div>
                <label>Shadowsocks Method</label>
                <input name="method" placeholder="aes-128-gcm">
            </div>
        </div>

        <label>
            <input type="checkbox" name="mux" value="1"
                   style="width:auto">
            Enable MUX
        </label>

        <h2>Account Limits</h2>

        <div class="form-grid">
            <div>
                <label>Expiry Date (optional)</label>
                <input type="date" name="expires">
            </div>
            <div>
                <label>Data Quota</label>
                <input type="number" name="quota" min="0"
                       step="any" value="0">
            </div>
            <div>
                <label>Quota Unit</label>
                <select name="quota_unit">
                    <option>MB</option>
                    <option selected>GB</option>
                    <option>TB</option>
                </select>
            </div>
            <div>
                <label>IP Limit (0 = unlimited)</label>
                <input type="number" name="ip_limit" min="0" value="0">
            </div>
        </div>

        <p class="muted small">
            A quota of 0 means unlimited. An empty expiry date
            means no expiry date.
        </p>

        <button type="submit">ACTIVATE ACCOUNT</button>
    </form>
    </div>
    """

    return page(
        "Create Account",
        render_template_string(content, csrf=csrf_token()),
        "create"
    )


# =========================================================
# ACCOUNTS
# =========================================================

@app.route("/accounts")
@login_required
def accounts_page():
    accounts = get_accounts()

    rows = ""

    for account in accounts:
        status = account_status(account)
        badge = (
            "green" if status == "Active"
            else "red"
        )

        device = account.get("device_id") or "Not activated"
        expiry = account.get("expires") or "Never"

        rows += f"""
        <tr>
            <td>#{account['id']}</td>
            <td>{account['protocol']}</td>
            <td>{device}</td>
            <td>{expiry}</td>
            <td><span class="badge {badge}">{status}</span></td>
            <td>
                <a href="/accounts/{account['id']}">Manage</a>
            </td>
        </tr>
        """

    if not rows:
        rows = """
        <tr><td colspan="6">No accounts have been created yet.</td></tr>
        """

    content = f"""
    <h1>Accounts</h1>
    <p class="muted">Manage customer VPN accounts.</p>

    <div class="card">
        <div class="actions">
            <a class="button" href="/accounts/new">＋ Create Account</a>
        </div>
        <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Protocol</th>
                    <th>Device ID</th>
                    <th>Expiry</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
        </div>
    </div>
    """

    return page("Accounts", content, "accounts")


# =========================================================
# ACCOUNT DETAILS AND CONTROLS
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

    config = json.loads(account.get("config_json") or "{}")

    content = f"""
    <h1>Account #{account_id}</h1>
    <p class="muted">Account information and controls</p>

    <div class="grid">
        <div class="card">
            <div class="muted">Status</div>
            <div class="stat">{status}</div>
        </div>
        <div class="card">
            <div class="muted">Protocol</div>
            <div class="stat">{account['protocol']}</div>
        </div>
        <div class="card">
            <div class="muted">Data Used</div>
            <div class="stat">{format_bytes(used)}</div>
        </div>
    </div>

    <div class="card">
        <h2>Device Information</h2>
        <p><b>Device ID:</b> {account.get('device_id') or 'Not activated'}</p>
        <p><b>Device Name:</b> {account.get('device_name') or 'Not supplied'}</p>
        <p><b>Activated:</b> {account.get('device_activated_at') or 'Not activated'}</p>
        <p><b>Created:</b> {account.get('created') or '-'}</p>
    </div>

    <div class="card">
        <h2>Account Limits</h2>
        <p><b>Expiry:</b> {account.get('expires') or 'Never'}</p>
        <p><b>Quota:</b> {format_bytes(quota) if quota else 'Unlimited'}</p>
        <p><b>Traffic Used:</b> {format_bytes(used)}</p>
        <p><b>IP Limit:</b> {account.get('ip_limit') or 'Unlimited'}</p>
    </div>

    <div class="card">
        <h2>VPN Configuration</h2>
        <p><b>Server:</b> {config.get('server', '-')}</p>
        <p><b>Port:</b> {config.get('port', '-')}</p>
        <p><b>Transport:</b> {config.get('transport', '-')}</p>
        <p><b>Security:</b> {config.get('security', '-')}</p>
        <p><b>SNI:</b> {config.get('sni', '-')}</p>
    </div>

    <div class="card">
        <h2>Account Controls</h2>

        <form method="post" action="/accounts/{account_id}/renew">
            <input type="hidden" name="csrf_token" value="{csrf_token()}">
            <label>New Expiry Date</label>
            <input type="date" name="expires" required>
            <button>RENEW ACCOUNT</button>
        </form>

        <hr style="border-color:#263e5d;margin:22px 0">

        <form method="post" action="/accounts/{account_id}/quota">
            <input type="hidden" name="csrf_token" value="{csrf_token()}">
            <label>Reset Traffic Usage</label>
            <button class="secondary">RESET QUOTA USAGE</button>
        </form>

        <hr style="border-color:#263e5d;margin:22px 0">

        <form method="post" action="/accounts/{account_id}/toggle">
            <input type="hidden" name="csrf_token" value="{csrf_token()}">
            <button class="{'secondary' if account.get('status') != 'Active' else 'danger'}">
                {'ENABLE ACCOUNT' if account.get('status') != 'Active' else 'DISABLE ACCOUNT'}
            </button>
        </form>
    </div>

    <a class="button secondary" href="/accounts">BACK TO ACCOUNTS</a>
    """

    return page(
        "Account Details",
        content,
        "accounts"
    )


@app.route("/accounts/<int:account_id>/renew", methods=["POST"])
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
            execute(
                connection,
                """
                UPDATE accounts
                SET expires = ?,
                    status = 'Active',
                    ended = NULL,
                    dead_reason = NULL
                WHERE id = ?
                """,
                (expiry.isoformat(), account_id)
            )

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
        execute(
            connection,
            """
            UPDATE accounts
            SET traffic_used_bytes = 0,
                status = 'Active',
                dead_reason = NULL
            WHERE id = ?
            """,
            (account_id,)
        )

        execute(
            connection,
            """
            INSERT INTO traffic_usage_snapshots (
                account_id,
                traffic_used_bytes,
                snapshot_at
            )
            VALUES (?, 0, CURRENT_TIMESTAMP)
            """,
            (account_id,)
        )

    flash("Traffic usage reset.", "success")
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
        new_status = "Disabled"
        reason = "Disabled by administrator"
    else:
        new_status = "Active"
        reason = None

    with database() as connection:
        execute(
            connection,
            """
            UPDATE accounts
            SET status = ?,
                dead_reason = ?
            WHERE id = ?
            """,
            (new_status, reason, account_id)
        )

        if new_status != "Active":
            execute(
                connection,
                """
                DELETE FROM client_sessions
                WHERE account_id = ?
                """,
                (account_id,)
            )

    flash("Account status updated.", "success")
    return redirect(url_for("account_detail", account_id=account_id))


# =========================================================
# OWNER-ONLY ADMINISTRATORS
# =========================================================

@app.route("/administrators", methods=["GET", "POST"])
@owner_required
def administrators():
    if request.method == "POST":
        if not check_csrf():
            flash("Invalid request.", "error")
            return redirect(url_for("administrators"))

        try:
            username = request.form.get("username", "")
            password = request.form.get("password", "")

            with database() as connection:
                create_admin(
                    connection,
                    username,
                    password
                )

            flash("Administrator created successfully.", "success")

        except Exception as exc:
            flash(str(exc), "error")

        return redirect(url_for("administrators"))

    with database() as connection:
        admins = [
            as_dict(row)
            for row in list_admins(connection)
        ]

    rows = ""

    for admin in admins:
        status = (
            "Active" if admin["is_active"]
            else "Deactivated"
        )

        action = ""

        if admin["role"] != "owner":
            if admin["is_active"]:
                action = f"""
                <form method="post"
                      action="/administrators/{admin['id']}/deactivate">
                    <input type="hidden" name="csrf_token"
                           value="{csrf_token()}">
                    <button class="danger">DEACTIVATE</button>
                </form>
                """
            else:
                action = f"""
                <form method="post"
                      action="/administrators/{admin['id']}/reactivate">
                    <input type="hidden" name="csrf_token"
                           value="{csrf_token()}">
                    <button>REACTIVATE</button>
                </form>
                """

        rows += f"""
        <tr>
            <td>{admin['username']}</td>
            <td>{admin['role'].upper()}</td>
            <td>{status}</td>
            <td>{action}</td>
        </tr>
        """

    content = f"""
    <h1>Administrators</h1>
    <p class="muted">Owner-only administrator management.</p>

    <div class="card">
        <h2>＋ Add Administrator</h2>
        <form method="post">
            <input type="hidden" name="csrf_token"
                   value="{csrf_token()}">

            <label>Username</label>
            <input name="username" required minlength="3"
                   maxlength="60">

            <label>Password</label>
            <input type="password" name="password"
                   required minlength="8">

            <button>ADD ADMINISTRATOR</button>
        </form>
    </div>

    <div class="card">
        <h2>Administrator Accounts</h2>
        <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Username</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
        </div>
    </div>
    """

    return page(
        "Administrators",
        content,
        "administrators"
    )


@app.route(
    "/administrators/<int:admin_id>/deactivate",
    methods=["POST"]
)
@owner_required
def administrator_deactivate(admin_id):
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("administrators"))

    try:
        owner = current_admin()

        with database() as connection:
            deactivate_admin(
                connection,
                admin_id,
                owner["id"]
            )

        flash(
            "Administrator deactivated. Their existing sessions are revoked.",
            "success"
        )

    except Exception as exc:
        flash(str(exc), "error")

    return redirect(url_for("administrators"))


@app.route(
    "/administrators/<int:admin_id>/reactivate",
    methods=["POST"]
)
@owner_required
def administrator_reactivate(admin_id):
    if not check_csrf():
        flash("Invalid request.", "error")
        return redirect(url_for("administrators"))

    try:
        with database() as connection:
            reactivate_admin(connection, admin_id)

        flash("Administrator reactivated.", "success")

    except Exception as exc:
        flash(str(exc), "error")

    return redirect(url_for("administrators"))


# =========================================================
# ANDROID CLIENT API
# =========================================================

@app.route("/api/client/config", methods=["POST"])
def client_config():
    data = request.get_json(silent=True) or {}

    try:
        device_id = normalize_device_id(
            data.get("device_id", "")
        )
    except ValueError as exc:
        return jsonify({
            "success": False,
            "message": str(exc)
        }), 400

    with database() as connection:
        account = find_account_by_device_id(
            connection,
            device_id
        )

        if not account:
            return jsonify({
                "success": False,
                "message": "Device ID is not activated."
            }), 404

        account = as_dict(account)

        status = account_status(account)

        if status != "Active":
            return jsonify({
                "success": False,
                "message": status
            }), 403

        config = json.loads(
            account.get("config_json") or "{}"
        )

        token = secrets.token_urlsafe(32)

        execute(
            connection,
            """
            INSERT INTO client_sessions (
                account_id,
                session_token,
                device_id,
                created_at,
                last_seen
            )
            VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            """,
            (
                account["id"],
                token,
                device_id
            )
        )

        execute(
            connection,
            """
            INSERT INTO traffic_usage_snapshots (
                account_id,
                traffic_used_bytes,
                snapshot_at
            )
            VALUES (?, ?, CURRENT_TIMESTAMP)
            """,
            (
                account["id"],
                int(account.get("traffic_used_bytes") or 0)
            )
        )

    return jsonify({
        "success": True,
        "message": "Account activated.",
        "session_token": token,
        "protocol": account["protocol"],
        "config": config,
        "expires": account.get("expires"),
        "quota_bytes": int(account.get("quota_bytes") or 0),
        "traffic_used_bytes": int(
            account.get("traffic_used_bytes") or 0
        )
    })


@app.route("/api/client/status", methods=["POST"])
def client_status():
    data = request.get_json(silent=True) or {}

    try:
        device_id = normalize_device_id(
            data.get("device_id", "")
        )
    except ValueError as exc:
        return jsonify({
            "success": False,
            "message": str(exc)
        }), 400

    with database() as connection:
        account = find_account_by_device_id(
            connection,
            device_id
        )

        if not account:
            return jsonify({
                "success": False,
                "message": "Device ID not activated."
            }), 404

        account = as_dict(account)

        return jsonify({
            "success": True,
            "status": account_status(account),
            "protocol": account["protocol"],
            "expires": account.get("expires"),
            "quota_bytes": int(account.get("quota_bytes") or 0),
            "traffic_used_bytes": int(
                account.get("traffic_used_bytes") or 0
            )
        })


# =========================================================
# HEALTH CHECK
# =========================================================

@app.route("/health")
def health():
    return jsonify({
        "success": True,
        "service": "PRIME NET ADMIN",
        "status": "online"
    })


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(404)
def not_found(error):
    return page(
        "Not Found",
        """
        <div class="card">
            <h1>404</h1>
            <p class="muted">The requested page was not found.</p>
            <a class="button" href="/">Dashboard</a>
        </div>
        """
    ), 404


@app.errorhandler(500)
def server_error(error):
    return page(
        "Server Error",
        """
        <div class="card">
            <h1>Server Error</h1>
            <p class="muted">
                Something went wrong. Check the Render logs.
            </p>
            <a class="button" href="/">Dashboard</a>
        </div>
        """
    ), 500


# =========================================================
# LOCAL START
# =========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5000")),
        debug=False
    )
