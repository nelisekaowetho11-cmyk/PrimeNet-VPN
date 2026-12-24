
PROTOCOL_FORM = r"""
<div class="card">
  <h2>Server Configuration</h2>

  <label>Profile name</label>
  <input name="profile_name" placeholder="Prime Server" required>

  <label>Protocol</label>
  <select name="protocol" id="proto" onchange="buildFields()" required>
    <option value="VLESS">VLESS</option>
    <option value="TROJAN">Trojan</option>
    <option value="SHADOWSOCKS">Shadowsocks</option>
    <option value="VMESS">VMess</option>
  </select>

  <label>Server address</label>
  <input name="server" required placeholder="Server domain or IP">

  <label>Port</label>
  <input name="port" type="number" min="1" max="65535"
         required placeholder="443">

  <div id="protocolfields"></div>

  <div id="networkBlock">
    <label>Network</label>
    <select name="transport" id="transport" onchange="buildFields()">
      <option value="tcp">TCP</option>
      <option value="ws">WebSocket</option>
      <option value="grpc">gRPC</option>
      <option value="httpupgrade">HTTPUpgrade</option>
    </select>
    <div id="transportfields"></div>
  </div>

  <div id="securityBlock">
    <label>Security</label>
    <select name="security" id="security" onchange="buildFields()">
      <option value="none">None</option>
      <option value="tls">TLS</option>
      <option value="reality">REALITY</option>
    </select>
    <div id="securityfields"></div>
  </div>

  <hr>

  <h3>Proxy Configuration</h3>

  <label>Use proxy</label>
  <select name="proxy" id="proxy" onchange="toggleProxyFields()">
    <option value="false">No</option>
    <option value="true">Yes</option>
  </select>

  <div id="proxyfields" style="display:none">
    <label>Proxy address</label>
    <input name="proxy_address"
           placeholder="http://proxy.example.com:8080">

    <label>Proxy port (optional if included in address)</label>
    <input name="proxy_port" type="number"
           min="1" max="65535" placeholder="8080">

    <label>Custom payload</label>
    <textarea name="payload" rows="6"
      placeholder="CONNECT [host_port] HTTP/1.1[crlf]Host: example.com[crlf][crlf]"
      style="width:100%;box-sizing:border-box"></textarea>

    <p class="help">
      Proxy address supports http://, https:// and socks5://.
      Enter the custom payload exactly as supplied by your proxy provider.
      Use [crlf] for line breaks where required.
    </p>
  </div>
</div>

<script>
function inputField(label, name, placeholder="", type="text"){
  return `<label>${label}</label>
          <input name="${name}" type="${type}"
                 placeholder="${placeholder}">`;
}

function selectField(label, name, items){
  return `<label>${label}</label>
          <select name="${name}">
            ${items.map(x =>
              `<option value="${x.value}">${x.label}</option>`
            ).join("")}
          </select>`;
}

function buildFields(){
  const p = document.getElementById("proto").value;
  const t = document.getElementById("transport").value;
  const s = document.getElementById("security").value;

  let pf = "";
  let tf = "";
  let sf = "";

  if(p === "VLESS"){
    pf += inputField("UUID", "secret", "VLESS UUID");
    pf += inputField(
      "Flow (optional)", "flow", "e.g. xtls-rprx-vision"
    );
  } else if(p === "TROJAN"){
    pf += inputField(
      "Trojan password", "secret", "Password", "password"
    );
  } else if(p === "VMESS"){
    pf += inputField("UUID", "secret", "VMess UUID");

    pf += selectField("Alter ID", "alterid", [
      {value:"0", label:"0"},
      {value:"1", label:"1"},
      {value:"16", label:"16"},
      {value:"32", label:"32"}
    ]);

    pf += selectField("Encryption", "encryption", [
      {value:"auto", label:"auto"},
      {value:"none", label:"none"},
      {value:"zero", label:"zero"}
    ]);
  } else if(p === "SHADOWSOCKS"){
    pf += selectField("Encryption method", "method", [
      {value:"aes-128-gcm", label:"aes-128-gcm"},
      {value:"aes-256-gcm", label:"aes-256-gcm"},
      {value:"chacha20-ietf-poly1305",
       label:"chacha20-ietf-poly1305"},
      {value:"2022-blake3-aes-128-gcm",
       label:"2022-blake3-aes-128-gcm"},
      {value:"2022-blake3-aes-256-gcm",
       label:"2022-blake3-aes-256-gcm"}
    ]);

    pf += inputField(
      "Shadowsocks password", "secret", "Password", "password"
    );
  }

  if(["ws", "httpupgrade"].includes(t)){
    tf += inputField("Path", "path", "/");
    tf += inputField("Host header (optional)", "host", "Host name");
  } else if(t === "grpc"){
    tf += inputField(
      "gRPC service name", "service_name", "Service name"
    );

    tf += selectField("gRPC mode", "grpc_mode", [
      {value:"gun", label:"gun"},
      {value:"multi", label:"multi"}
    ]);
  } else if(t === "tcp"){
    tf += selectField("TCP header type", "header_type", [
      {value:"none", label:"none"},
      {value:"http", label:"http"}
    ]);
  }

  if(s === "tls"){
    sf += inputField("Server name (SNI)", "sni", "example.com");
    sf += inputField(
      "TLS fingerprint (optional)", "fingerprint", "chrome"
    );
    sf += inputField(
      "ALPN (optional)", "alpn", "h2,http/1.1"
    );
  } else if(s === "reality"){
    sf += inputField("Server name (SNI)", "sni", "example.com");
    sf += inputField(
      "REALITY public key", "public_key", "Public key"
    );
    sf += inputField(
      "REALITY short ID", "short_id", "Short ID"
    );
    sf += inputField(
      "Fingerprint", "fingerprint", "chrome"
    );
    sf += inputField(
      "SpiderX (optional)", "spider_x", "/"
    );
  }

  const isShadowsocks = p === "SHADOWSOCKS";

  document.getElementById("networkBlock").style.display =
    isShadowsocks ? "none" : "block";

  document.getElementById("securityBlock").style.display =
    isShadowsocks ? "none" : "block";

  document.getElementById("protocolfields").innerHTML = pf;
  document.getElementById("transportfields").innerHTML = tf;
  document.getElementById("securityfields").innerHTML = sf;

  if(isShadowsocks){
    document.getElementById("transport").value = "tcp";
    document.getElementById("security").value = "none";
  }
}

function toggleProxyFields(){
  const enabled = document.getElementById("proxy").value === "true";

  document.getElementById("proxyfields").style.display =
    enabled ? "block" : "none";
}

buildFields();
toggleProxyFields();
</script>
"""
