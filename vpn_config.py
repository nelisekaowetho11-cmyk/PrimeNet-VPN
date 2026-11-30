
import json
import base64
import uuid
from urllib.parse import (
    urlparse,
    parse_qs,
    unquote,
    quote
)


SUPPORTED_PROTOCOLS = {
    "VLESS",
    "VMESS",
    "TROJAN",
    "SHADOWSOCKS"
}


def format_bytes(value):
    value = float(value or 0)

    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024:
            return f"{value:.2f} {unit}"
        value /= 1024

    return f"{value:.2f} PB"


def bytes_from_form(value, unit="MB"):
    try:
        amount = float(value or 0)
    except (ValueError, TypeError):
        raise ValueError("Invalid quota amount.")

    if amount < 0:
        raise ValueError("Quota cannot be negative.")

    multipliers = {
        "B": 1,
        "KB": 1024,
        "MB": 1024 ** 2,
        "GB": 1024 ** 3,
        "TB": 1024 ** 4
    }

    unit = str(unit).upper()

    if unit not in multipliers:
        raise ValueError("Invalid quota unit.")

    return int(amount * multipliers[unit])


def _decode_vmess(link):
    encoded = link[8:].strip()

    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        raw = base64.urlsafe_b64decode(padded)
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValueError("Invalid VMess configuration.")

    server = data.get("add")
    port = data.get("port")
    secret = data.get("id")

    if not server or not port or not secret:
        raise ValueError("VMess configuration is incomplete.")

    return {
        "protocol": "VMESS",
        "server": server,
        "port": int(port),
        "secret": secret,
        "transport": data.get("net", "tcp").lower(),
        "security": data.get("tls", "none").lower(),
        "sni": data.get("sni", ""),
        "path": data.get("path", ""),
        "host": data.get("host", ""),
        "flow": "",
        "public_key": "",
        "short_id": "",
        "fingerprint": "",
        "alpn": "",
        "service_name": "",
        "method": "",
        "proxy": False,
        "proxy_port": 8080,
        "mux": False,
        "name": data.get("ps", "VMess")
    }


def _decode_shadowsocks(link):
    value = link[len("ss://"):].split("#", 1)[0]

    try:
        if "@" not in value:
            padded = value + "=" * (-len(value) % 4)
            decoded = base64.urlsafe_b64decode(padded).decode()
            value = decoded

        credentials, address = value.rsplit("@", 1)

        if ":" not in credentials:
            padded = credentials + "=" * (-len(credentials) % 4)
            credentials = base64.urlsafe_b64decode(
                padded
            ).decode()

        method, secret = credentials.split(":", 1)
        parsed = urlparse("ss://" + address)

        server = parsed.hostname
        port = parsed.port

    except Exception:
        raise ValueError("Invalid Shadowsocks configuration.")

    if not server or not port or not method or not secret:
        raise ValueError("Shadowsocks configuration is incomplete.")

    return {
        "protocol": "SHADOWSOCKS",
        "server": server,
        "port": int(port),
        "secret": secret,
        "method": method,
        "transport": "tcp",
        "security": "none",
        "sni": "",
        "path": "",
        "host": "",
        "flow": "",
        "public_key": "",
        "short_id": "",
        "fingerprint": "",
        "alpn": "",
        "service_name": "",
        "proxy": False,
        "proxy_port": 8080,
        "mux": False,
        "name": "Shadowsocks"
    }


def decode_config(value):
    link = str(value or "").strip()

    if not link:
        raise ValueError("Configuration is empty.")

    if link.startswith("vmess://"):
        return _decode_vmess(link)

    if link.startswith("ss://"):
        return _decode_shadowsocks(link)

    if link.startswith(("vless://", "trojan://")):

        protocol = (
            "VLESS" if link.startswith("vless://")
            else "TROJAN"
        )

        parsed = urlparse(link)
        query = parse_qs(parsed.query)

        secret = unquote(parsed.username or "")

        if not parsed.hostname or not parsed.port or not secret:
            raise ValueError("Configuration is incomplete.")

        security = query.get("security", ["none"])[0].lower()

        transport = query.get(
            "type",
            ["tcp"]
        )[0].lower()

        return {
            "protocol": protocol,
            "server": parsed.hostname,
            "port": int(parsed.port),
            "secret": secret,
            "transport": transport,
            "security": security,
            "sni": query.get("sni", [""])[0],
            "path": query.get("path", [""])[0],
            "host": query.get("host", [""])[0],
            "flow": query.get("flow", [""])[0],
            "public_key": query.get("pbk", [""])[0],
            "short_id": query.get("sid", [""])[0],
            "fingerprint": query.get("fp", [""])[0],
            "alpn": query.get("alpn", [""])[0],
            "service_name": query.get("serviceName", [""])[0],
            "method": "",
            "proxy": False,
            "proxy_port": 8080,
            "mux": False,
            "name": unquote(parsed.fragment or protocol)
        }

    raise ValueError("Unsupported VPN configuration link.")


def make_config(data):
    data = dict(data or {})

    protocol = str(
        data.get("protocol", "")
    ).upper()

    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError("Unsupported protocol.")

    server = str(data.get("server", "")).strip()
    secret = str(data.get("secret", "")).strip()

    try:
        port = int(data.get("port"))
    except (ValueError, TypeError):
        raise ValueError("Invalid server port.")

    if not server:
        raise ValueError("Server address is required.")

    if not 1 <= port <= 65535:
        raise ValueError("Invalid server port.")

    if not secret:
        raise ValueError("VPN secret is required.")

    transport = str(
        data.get("transport", "tcp")
    ).lower()

    security = str(
        data.get("security", "none")
    ).lower()

    if transport not in (
        "tcp", "ws", "grpc", "httpupgrade", "xhttp"
    ):
        raise ValueError("Unsupported transport.")

    if security not in ("none", "tls", "reality"):
        raise ValueError("Unsupported security.")

    if protocol == "SHADOWSOCKS":
        security = "none"
        transport = "tcp"

        if not data.get("method"):
            raise ValueError("Shadowsocks method is required.")

    if security == "reality":
        if protocol != "VLESS":
            raise ValueError("REALITY is supported only for VLESS.")

        if not data.get("public_key"):
            raise ValueError("REALITY public key is required.")

    if security == "tls" and not data.get("sni"):
        raise ValueError("TLS SNI is required.")

    if transport == "grpc" and not data.get("service_name"):
        raise ValueError("gRPC service name is required.")

    result = {
        "protocol": protocol,
        "server": server,
        "port": port,
        "secret": secret,
        "transport": transport,
        "security": security,
        "sni": str(data.get("sni", "")),
        "path": str(data.get("path", "")),
        "host": str(data.get("host", "")),
        "flow": str(data.get("flow", "")),
        "public_key": str(data.get("public_key", "")),
        "short_id": str(data.get("short_id", "")),
        "fingerprint": str(data.get("fingerprint", "")),
        "alpn": str(data.get("alpn", "")),
        "service_name": str(data.get("service_name", "")),
        "method": str(data.get("method", "")),
        "proxy": bool(data.get("proxy", False)),
        "proxy_port": int(data.get("proxy_port") or 8080),
        "mux": bool(data.get("mux", False))
    }

    return result
