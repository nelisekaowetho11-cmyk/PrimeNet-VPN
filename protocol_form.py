
PROTOCOL_FORM = r"""
<div class="card">
  <h2>Server Configuration</h2>

  <label>Profile name</label>
  <input name="profile_name" placeholder="My PrimeNet server">

  <label>Protocol</label>
  <select name="protocol" id="proto" onchange="buildFields()" required>
    <option value="VLESS">VLESS</option>
    <option value="VMESS">VMess</option>
    <option value="TROJAN">Trojan</option>
    <option value="SHADOWSOCKS">Shadowsocks</option>
  </select>

  <label>Server address</label>
  <input name="server" placeholder="server.example.com" required>

  <label>Server port</label>
  <input name="port" type="number" min="1" max="65535"
         placeholder="443" required>

  <div id="credentialFields"></div>

  <label>Transport</label>
  <select name="transport" id="transport" onchange="buildFields()">
    <option value="tcp">TCP</option>
    <option value="ws">WebSocket</option>
    <option value="grpc">gRPC</option>
    <option value="httpupgrade">HTTPUpgrade</option>
  </select>

  <div id="transportFields"></div>

  <label>Security</label>
  <select name="security" id="security" onchange="buildFields()">
    <option value="none">None</option>
    <option value="tls">TLS</option>
    <option value="reality">REALITY</option>
  </select>

  <div id="securityFields"></div>

  <label>
    <input type="checkbox" name="proxy" id="proxyEnabled"
           value="1" onchange="toggleProxyFields()">
    Enable upstream proxy
  </label>

  <input type="hidden" name="proxy" value="0">

  <div id="proxyFields" style="display:none">
    <label>Proxy address</label>
    <input name="proxy_address" placeholder="proxy.example.com">

    <label>Proxy port</label>
    <input name="proxy_port" type="number" min="1" max="65535"
           value="8080">

    <label>Proxy username (optional)</label>
    <input name="proxy_username">

    <label>Proxy password (optional)</label>
    <input name="proxy_password" type="password">

    <label>Custom HTTP payload (optional)</label>
    <textarea name="payload" rows="5"
      placeholder="CONNECT [host_port] HTTP/1.1&#10;Host: [host_port]"></textarea>
  </div>
</div>

<script>
function field(label, name, placeholder, type="text") {
  return `
    <label>${label}</label>
    <input name="${name}" type="${type}" placeholder="${placeholder}">
  `;
}

function buildFields() {
  const protocol = document.getElementById("proto").value;
  const transport = document.getElementById("transport").value;
  const security = document.getElementById("security").value;

  let credentials = "";

  if (protocol === "VLESS") {
    credentials += field("UUID", "secret", "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");
    credentials += field("Flow (optional)", "flow", "xtls-rprx-vision");
  } else if (protocol === "VMESS") {
    credentials += field("UUID", "secret", "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");
    credentials += field("Alter ID", "alter_id", "0", "number");
    credentials += `
      <label>VMess encryption</label>
      <select name="encryption">
        <option value="auto">auto</option>
        <option value="none">none</option>
        <option value="zero">zero</option>
      </select>`;
  } else if (protocol === "TROJAN") {
    credentials += field("Password", "secret", "Trojan password");
  } else if (protocol === "SHADOWSOCKS") {
    credentials += field("Password", "secret", "Shadowsocks password");
    credentials += `
      <label>Encryption method</label>
      <select name="method">
        <option value="aes-128-gcm">aes-128-gcm</option>
        <option value="aes-256-gcm">aes-256-gcm</option>
        <option value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</option>
        <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</option>
        <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</option>
      </select>`;
  }

  document.getElementById("credentialFields").innerHTML = credentials;

  let transportHtml = "";

  if (transport === "ws" || transport === "httpupgrade") {
    transportHtml += field("Path", "path", "/");
    transportHtml += field("Host header", "host", "example.com");
  } else if (transport === "grpc") {
    transportHtml += field("gRPC service name", "service_name", "grpc-service");
  }

  document.getElementById("transportFields").innerHTML = transportHtml;

  let securityHtml = "";

  if (security === "tls" || security === "reality") {
    securityHtml += field("SNI / Server name", "sni", "example.com");
    securityHtml += field("TLS fingerprint", "fingerprint", "chrome");
    securityHtml += field("ALPN (comma separated)", "alpn", "h2,http/1.1");
  }

  if (security === "reality") {
    securityHtml += field("REALITY public key", "public_key", "Public key");
    securityHtml += field("REALITY short ID", "short_id", "Short ID");
    securityHtml += field("SpiderX", "spider_x", "/");
  }

  document.getElementById("securityFields").innerHTML = securityHtml;
}

function toggleProxyFields() {
  const enabled = document.getElementById("proxyEnabled").checked;
  document.getElementById("proxyFields").style.display =
    enabled ? "block" : "none";
}

document.addEventListener("DOMContentLoaded", function() {
  buildFields();
  toggleProxyFields();
});
</script>
"""
