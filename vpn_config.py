import base64
import json
from urllib.parse import urlparse, parse_qs, unquote

SUPPORTED_PROTOCOLS = {"VLESS", "VMESS", "TROJAN", "SHADOWSOCKS"}
SUPPORTED_TRANSPORTS = {"tcp", "ws", "grpc", "httpupgrade"}


def format_bytes(value):
    value = max(0.0, float(value or 0))
    units = ["B", "KB", "MB", "GB", "TB"]
    index = 0
    while value >= 1024 and index < len(units) - 1:
        value /= 1024
        index += 1
    return f"{int(value)} {units[index]}" if index == 0 else f"{value:.2f} {units[index]}"


def bytes_from_form(value, unit="GB"):
    try:
        amount = float(value or 0)
    except (TypeError, ValueError):
        raise ValueError("Enter a valid traffic quota.")
    if amount < 0:
        raise ValueError("Traffic quota cannot be negative.")
    multipliers = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}
    unit = str(unit or "GB").upper()
    if unit not in multipliers:
        raise ValueError("Unsupported traffic quota unit.")
    return int(amount * multipliers[unit])


def _decode_base64(value):
    value = str(value or "").strip().replace("-", "+").replace("_", "/")
    if not value:
        raise ValueError("Empty encoded configuration.")
    value += "=" * (-len(value) % 4)
    try:
        return base64.b64decode(value, validate=True).decode("utf-8")
    except Exception:
        raise ValueError("Invalid Base64 configuration.")


def _query_value(query, key, default=""):
    values = query.get(key)
    return values[0] if values else default


def _decode_vmess(link):
    raw = _decode_base64(link[len("vmess://"):])
    try:
        data = json.loads(raw)
    except Exception:
        raise ValueError("Invalid VMess JSON data.")
    if not isinstance(data, dict):
        raise ValueError("Invalid VMess configuration.")
    return make_config({
        "protocol": "VMESS", "server": data.get("add") or data.get("address"),
        "port": data.get("port"), "secret": data.get("id") or data.get("uuid"),
        "alter_id": data.get("aid", 0), "encryption": data.get("scy") or data.get("encryption") or "auto",
        "transport": data.get("net", "tcp"), "security": data.get("tls") or "none",
        "sni": data.get("sni") or data.get("host") or "", "path": data.get("path") or "",
        "host": data.get("host") or "", "name": data.get("ps") or "VMess",
    })


def _decode_shadowsocks(link):
    value = link[len("ss://"):].strip()
    value, _, fragment = value.partition("#")
    name = unquote(fragment) if fragment else "Shadowsocks"
    if "@" in value:
        credentials, address = value.rsplit("@", 1)
        credentials = unquote(credentials)
        if ":" not in credentials:
            credentials = _decode_base64(credentials)
        parsed = urlparse("//" + address)
    else:
        decoded = _decode_base64(value)
        credentials, address = decoded.rsplit("@", 1)
        parsed = urlparse("//" + address)
    if ":" not in credentials:
        raise ValueError("Invalid Shadowsocks credentials.")
    method, password = credentials.split(":", 1)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Shadowsocks server port is invalid.")
    return make_config({"protocol": "SHADOWSOCKS", "server": parsed.hostname, "port": port,
                        "secret": password, "method": method, "name": name,
                        "transport": "tcp", "security": "none"})


def decode_config(link):
    link = str(link or "").strip()
    if not link:
        raise ValueError("VPN configuration is empty.")
    if link.lower().startswith("vless://") or link.lower().startswith("trojan://"):
        parsed = urlparse(link)
        try:
            port = parsed.port
        except ValueError:
            raise ValueError("Server port is invalid.")
        query = parse_qs(parsed.query, keep_blank_values=True)
        protocol = "VLESS" if link.lower().startswith("vless://") else "TROJAN"
        return make_config({
            "protocol": protocol, "server": parsed.hostname, "port": port,
            "secret": unquote(parsed.username or ""), "transport": _query_value(query, "type", "tcp"),
            "security": _query_value(query, "security", "tls" if protocol == "TROJAN" else "none"),
            "sni": _query_value(query, "sni"), "path": _query_value(query, "path"),
            "host": _query_value(query, "host"), "flow": _query_value(query, "flow"),
            "public_key": _query_value(query, "pbk"), "short_id": _query_value(query, "sid"),
            "fingerprint": _query_value(query, "fp"), "alpn": _query_value(query, "alpn"),
            "service_name": _query_value(query, "serviceName"),
            "name": unquote(parsed.fragment or protocol),
        })
    if link.lower().startswith("vmess://"):
        return _decode_vmess(link)
    if link.lower().startswith("ss://"):
        return _decode_shadowsocks(link)
    if link.startswith("{") or link.startswith("["):
        try:
            data = json.loads(link)
        except Exception:
            raise ValueError("Invalid JSON configuration.")
        if isinstance(data, list):
            if not data:
                raise ValueError("JSON configuration is empty.")
            data = data[0]
        if not isinstance(data, dict):
            raise ValueError("JSON configuration must be an object.")
        if isinstance(data.get("config"), dict):
            data = data["config"]
        return make_config(data)
    raise ValueError("Unsupported configuration. Use VLESS, VMess, Trojan, Shadowsocks or supported JSON.")


def _as_bool(value):
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "enabled"}
    return bool(value)


def make_config(data):
    if not isinstance(data, dict):
        raise ValueError("Configuration must be an object.")
    protocol = str(data.get("protocol") or data.get("type") or "").upper()
    if protocol in ("SS", "SHADOWSOCKS"):
        protocol = "SHADOWSOCKS"
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError("Unsupported VPN protocol.")
    server = str(data.get("server") or data.get("address") or data.get("add") or "").strip()
    if not server or any(ch.isspace() for ch in server):
        raise ValueError("A valid server address is required.")
    try:
        port = int(data.get("port"))
    except (TypeError, ValueError):
        raise ValueError("Server port is invalid.")
    if not 1 <= port <= 65535:
        raise ValueError("Server port must be between 1 and 65535.")
    secret = str(data.get("secret") or data.get("uuid") or data.get("id") or data.get("password") or "").strip()
    if not secret:
        raise ValueError("UUID or password is required.")
    transport = str(data.get("transport") or data.get("network") or "tcp").lower().strip()
    if transport not in SUPPORTED_TRANSPORTS:
        raise ValueError("Unsupported transport.")
    security = str(data.get("security") or "none").lower().strip()
    if security in ("", "false", "0"):
        security = "none"
    if security not in {"none", "tls", "reality"}:
        raise ValueError("Unsupported security type.")
    if security == "reality" and protocol != "VLESS":
        raise ValueError("REALITY is supported only with VLESS.")
    method = str(data.get("method") or "").strip()
    if protocol == "SHADOWSOCKS" and not method:
        raise ValueError("Shadowsocks encryption method is required.")
    try:
        alter_id = int(data.get("alter_id", data.get("aid", 0)) or 0)
        proxy_port = int(data.get("proxy_port") or 8080)
    except (TypeError, ValueError):
        raise ValueError("VMess alter ID or proxy port is invalid.")
    if alter_id < 0:
        raise ValueError("VMess alter ID cannot be negative.")
    if not 1 <= proxy_port <= 65535:
        raise ValueError("Proxy port must be between 1 and 65535.")
    alpn_value = data.get("alpn", "")
    alpn = [str(x).strip() for x in alpn_value if str(x).strip()] if isinstance(alpn_value, list) else [x.strip() for x in str(alpn_value or "").split(",") if x.strip()]
    proxy_value = data.get("proxy")
    proxy_address = data.get("proxy_address") or ""
    if isinstance(proxy_value, str) and proxy_value.strip().lower() not in {"", "true", "false", "1", "0", "yes", "no", "on", "off", "enabled", "disabled"}:
        proxy_address = proxy_address or proxy_value.strip()
    result = {
        "protocol": protocol, "server": server, "port": port, "secret": secret,
        "transport": transport, "security": security,
        "sni": str(data.get("sni") or data.get("server_name") or "").strip(),
        "path": str(data.get("path") or "").strip(), "host": str(data.get("host") or "").strip(),
        "flow": str(data.get("flow") or "").strip(),
        "public_key": str(data.get("public_key") or data.get("publicKey") or data.get("pbk") or "").strip(),
        "short_id": str(data.get("short_id") or data.get("shortId") or data.get("sid") or "").strip(),
        "fingerprint": str(data.get("fingerprint") or data.get("fp") or "").strip(),
        "alpn": alpn, "service_name": str(data.get("service_name") or data.get("serviceName") or "").strip(),
        "spider_x": str(data.get("spider_x") or data.get("spiderX") or "").strip(),
        "method": method, "alter_id": alter_id,
        "encryption": str(data.get("encryption") or data.get("scy") or "auto").strip(),
        "proxy": _as_bool(data.get("proxy", False)),
        "proxy_address": str(proxy_address).strip(),
        "proxy_port": proxy_port, "proxy_username": str(data.get("proxy_username") or "").strip(),
        "proxy_password": str(data.get("proxy_password") or ""),
        "payload": str(data.get("payload") or "").strip(),
        "name": str(data.get("name") or data.get("profile_name") or protocol),
        "mux": _as_bool(data.get("mux", False)),
    }
    if result["proxy"] and not result["proxy_address"]:
        raise ValueError("Proxy address is required when proxy is enabled.")
    if len(result["payload"]) > 5000:
        raise ValueError("Proxy payload is too long.")
    if security == "reality" and not result["public_key"]:
        raise ValueError("REALITY public key is required.")
    return result


def _build_transport(config):
    transport = config["transport"]
    if transport == "tcp":
        return None
    if transport == "ws":
        result = {"type": "ws", "path": config["path"] or "/"}
        if config["host"]:
            result["headers"] = {"Host": config["host"]}
        return result
    if transport == "grpc":
        return {"type": "grpc", "service_name": config["service_name"]}
    if transport == "httpupgrade":
        result = {"type": "httpupgrade", "path": config["path"] or "/"}
        if config["host"]:
            result["host"] = config["host"]
        return result
    raise ValueError("Unsupported transport.")


def _build_tls(config):
    if config["security"] == "none":
        return None
    tls = {"enabled": True, "server_name": config["sni"] or config["server"]}
    if config["alpn"]:
        tls["alpn"] = config["alpn"]
    if config["fingerprint"]:
        tls["utls"] = {"enabled": True, "fingerprint": config["fingerprint"]}
    if config["security"] == "reality":
        reality = {"enabled": True, "public_key": config["public_key"]}
        if config["short_id"]:
            reality["short_id"] = config["short_id"]
        if config["spider_x"]:
            reality["spider_x"] = config["spider_x"]
        tls["reality"] = reality
    return tls


def _build_proxy_outbound(config):
    address = config["proxy_address"]
    parsed = urlparse(address if "://" in address else "http://" + address)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "socks5"}:
        raise ValueError("Proxy must use HTTP, HTTPS or SOCKS5.")
    host = parsed.hostname
    try:
        port = parsed.port or config["proxy_port"]
    except ValueError:
        raise ValueError("Proxy port is invalid.")
    if not host or not 1 <= int(port) <= 65535:
        raise ValueError("Proxy address or port is invalid.")
    outbound = {"type": "socks" if scheme == "socks5" else "http", "tag": "prime-proxy", "server": host, "server_port": int(port)}
    username = config["proxy_username"] or unquote(parsed.username or "")
    password = config["proxy_password"] or unquote(parsed.password or "")
    if username:
        outbound["username"] = username
    if password:
        outbound["password"] = password
    if scheme == "https":
        outbound["tls"] = {"enabled": True, "server_name": host}
    return outbound


def build_outbound(data, account_id=None):
    config = make_config(data)
    protocol = config["protocol"].lower()
    outbound = {"type": protocol, "tag": "primenet", "server": config["server"], "server_port": config["port"]}
    if protocol in {"vless", "vmess"}:
        outbound["uuid"] = config["secret"]
    if protocol == "vless" and config["flow"]:
        outbound["flow"] = config["flow"]
    elif protocol == "vmess":
        outbound["security"] = config["encryption"] or "auto"
        outbound["alter_id"] = config["alter_id"]
    elif protocol == "trojan":
        outbound["password"] = config["secret"]
    elif protocol == "shadowsocks":
        outbound["method"] = config["method"]
        outbound["password"] = config["secret"]
    transport = _build_transport(config)
    if transport:
        outbound["transport"] = transport
    tls = _build_tls(config)
    if tls:
        outbound["tls"] = tls
    if config["mux"]:
        outbound["multiplex"] = {"enabled": True}
    if config["proxy"]:
        outbound["detour"] = "prime-proxy"
    return outbound


def build_outbounds(data, account_id=None):
    config = make_config(data)
    result = []
    if config["proxy"]:
        result.append(_build_proxy_outbound(config))
    result.append(build_outbound(config, account_id))
    return result


def build_sing_box_config(data, account_id=None):
    config = make_config(data)
    outbounds = build_outbounds(config, account_id)
    outbounds.extend([{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}])
    return {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "udp", "tag": "prime-dns", "server": "1.1.1.1", "detour": "primenet"}], "final": "prime-dns"},
        "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "tun0", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": True, "strict_route": True, "stack": "mixed"}],
        "outbounds": outbounds,
        "route": {"auto_detect_interface": True, "final": "primenet"},
    }
