# The request-judging and hostile-input parts of the e2e-proxy-http-* checks:
# the origins they need beside `plainOrigins`, the preamble they share and the
# scenarios themselves. proxy-http.nix merges them into its parts.
{
  lib,
  pkgs,
}:
let
  # A CA for upstream client certificates, one identity it signed, and the
  # proxy's identities file binding it to the port 8450 origin alone.
  clientIdentity =
    pkgs.runCommand "agent-sandbox-vm-client-identity" { nativeBuildInputs = [ pkgs.openssl ]; }
      ''
        mkdir -p "$out"
        openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
          -subj '/CN=agent-sandbox VM client CA' \
          -addext 'basicConstraints=critical,CA:true' \
          -addext 'keyUsage=critical,keyCertSign' \
          -keyout ca-key.pem -out "$out/ca-cert.pem" >/dev/null 2>&1
        openssl req -new -newkey rsa:2048 -sha256 -nodes -subj '/CN=agent-sandbox-vm-client' \
          -keyout "$out/client-key.pem" -out client.csr >/dev/null 2>&1
        printf 'extendedKeyUsage=clientAuth\n' > client.ext
        openssl x509 -req -sha256 -days 3650 -in client.csr \
          -CA "$out/ca-cert.pem" -CAkey ca-key.pem -CAcreateserial \
          -extfile client.ext -out "$out/client-cert.pem" >/dev/null 2>&1
        printf '[{"origin":"https://169.254.100.1:8450","certificate":"client-cert.pem","private_key":"client-key.pem"}]' \
          > "$out/identities.json"
      '';
  # Malformed TLS openings, each on its own connection, then the sender closes
  # its side; prints `<name> <first response line>`.
  garbageTls = pkgs.writeText "agent-sandbox-vm-garbage-tls.py" ''
    import socket
    import ssl
    import sys

    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    handshake = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname="h3-allowed.test")
    try:
        handshake.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = outgoing.read()
    payloads = {
        "bad-record": b"\x16\x03\x01\xff\xff" + bytes(range(256)),
        "huge-handshake": b"\x16\x03\x01\x00\x09\x01\xff\xff\xff\x03\x03abc",
        "truncated-hello": hello[: len(hello) // 2],
        "bad-sni": hello.replace(b"h3-allowed.test", b"h3\x00allowed\xff\xfe.te"),
        "noise": bytes((i * 197 + 13) % 256 for i in range(4096)),
    }
    for name, payload in payloads.items():
        reply = b""
        with socket.create_connection(("169.254.100.1", int(sys.argv[1])), timeout=30) as sock:
            try:
                sock.sendall(payload)
                sock.shutdown(socket.SHUT_WR)
                while chunk := sock.recv(4096):
                    reply += chunk
            except (BrokenPipeError, ConnectionResetError):
                pass
        print(name, reply.split(b"\r\n")[0][:40])
  '';
  get = url: {
    inherit url;
    methods = [ "GET" ];
  };
  # One TLS HTTP/2 connection carrying every request at once; prints
  # `H2 <json>` with a [status, body] pair per request. Header validation is
  # off so a request can contradict itself.
  h2Client = pkgs.writeText "agent-sandbox-vm-h2-client.py" ''
    import json
    import socket
    import ssl
    import sys

    import h2.config
    import h2.connection
    import h2.events

    port, sni, requests = int(sys.argv[1]), sys.argv[2], json.loads(sys.argv[3])
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2"])
    sock = context.wrap_socket(
        socket.create_connection(("169.254.100.1", port), timeout=20), server_hostname=sni
    )
    assert sock.selected_alpn_protocol() == "h2"
    conn = h2.connection.H2Connection(h2.config.H2Configuration(
        client_side=True,
        header_encoding="utf-8",
        validate_outbound_headers=False,
        normalize_outbound_headers=False,
    ))
    conn.initiate_connection()
    results = {}
    for headers in requests:
        stream = conn.get_next_available_stream_id()
        # "fill:N" stands for N bytes, too long for a command line.
        headers = [(k, "a" * int(v[5:]) if v.startswith("fill:") else v) for k, v in headers]
        conn.send_headers(stream, headers, end_stream=dict(headers)[":method"] != "CONNECT")
        results[stream] = [None, ""]
    pending = set(results)
    sock.sendall(conn.data_to_send())
    while pending:
        data = sock.recv(65535)
        if not data:
            break
        for event in conn.receive_data(data):
            if isinstance(event, h2.events.ResponseReceived):
                results[event.stream_id][0] = dict(event.headers)[":status"]
            elif isinstance(event, h2.events.DataReceived):
                results[event.stream_id][1] += event.data.decode()
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset)):
                pending.discard(event.stream_id)
            elif isinstance(event, h2.events.ConnectionTerminated):
                pending.clear()
        sock.sendall(conn.data_to_send())
    print("H2 " + json.dumps(list(results.values())))
  '';
  h2Python = pkgs.python3.withPackages (ps: [ ps.h2 ]);
  # HTTPS origin that asks for a client certificate and answers with the
  # common name it was shown.
  mtlsOrigin = pkgs.writeText "agent-sandbox-vm-mtls-origin.py" ''
    import ssl
    import sys
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    port, certificate, key, client_ca = int(sys.argv[1]), *sys.argv[2:]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            peer = self.connection.getpeercert()
            name = dict(field[0] for field in peer["subject"])["commonName"] if peer else "none"
            body = f"client={name}\n".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    context.load_verify_locations(client_ca)
    context.verify_mode = ssl.CERT_OPTIONAL
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
  '';
  mtlsService =
    port: certificate: key:
    originService (
      lib.escapeShellArgs [
        "${pkgs.python3}/bin/python3"
        mtlsOrigin
        (toString port)
        certificate
        key
        "${clientIdentity}/ca-cert.pem"
      ]
    );
  originService = execStart: {
    serviceConfig = {
      ExecStart = execStart;
      Restart = "on-failure";
    };

    wantedBy = [ "multi-user.target" ];
  };
  # Request heads far past any limit; prints `<name> <status or closed>`.
  oversizedHeads = pkgs.writeText "agent-sandbox-vm-oversized-heads.py" ''
    import socket

    start = b"GET /leading HTTP/1.1\r\nHost: 169.254.100.1:8009\r\n"
    heads = {
        "huge-header": start + b"X-Big: " + b"a" * (2 << 20) + b"\r\n\r\n",
        "many-headers": start + b"".join(b"X-%d: a\r\n" % i for i in range(20000)) + b"\r\n",
        "endless-line": b"GET /leading/" + b"a" * (2 << 20),
    }
    for name, head in heads.items():
        reply = b""
        with socket.create_connection(("169.254.100.1", 8009), timeout=30) as sock:
            try:
                sock.sendall(head)
            except (BrokenPipeError, ConnectionResetError):
                pass
            try:
                reply = sock.recv(4096)
            except ConnectionResetError:
                pass
        print(name, reply.split()[1].decode() if reply else "closed")
  '';
  # One request per connection, the path sent exactly as given; prints
  # `<status> <path>`.
  pathProbe = pkgs.writeText "agent-sandbox-vm-path-probe.py" ''
    import http.client
    import sys

    for path in sys.argv[2:]:
        conn = http.client.HTTPConnection("169.254.100.1", int(sys.argv[1]), timeout=20)
        conn.request("GET", path)
        response = conn.getresponse()
        response.read()
        conn.close()
        print(response.status, path)
  '';
  # Every path over one keep-alive connection, which must stay the same
  # socket; prints `<status> <path>`.
  reusedProbe = pkgs.writeText "agent-sandbox-vm-reused-probe.py" ''
    import http.client
    import sys

    conn = http.client.HTTPConnection("169.254.100.1", 8009, timeout=20)
    conn.connect()
    sock = conn.sock
    for path in sys.argv[1:]:
        conn.request("GET", path)
        response = conn.getresponse()
        response.read()
        assert conn.sock is sock, f"connection was not reused after {path}"
        print(response.status, path)
  '';
  # One HTTP/1.1 request over TLS with independent SNI and Host; prints the
  # status line.
  tlsProbe = pkgs.writeText "agent-sandbox-vm-tls-probe.py" ''
    import socket
    import ssl
    import sys

    sni, host = sys.argv[1], sys.argv[2]
    sock = ssl.create_default_context().wrap_socket(
        socket.create_connection(("169.254.100.1", 8443), timeout=20), server_hostname=sni
    )
    sock.sendall(f"GET /allowed HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    print(sock.makefile("rb").readline().decode().strip())
  '';
  # Upgrades to a WebSocket and exchanges data in both directions.
  wsClient = pkgs.writeText "agent-sandbox-vm-ws-client.py" ''
    import socket
    import sys

    sock = socket.create_connection(("169.254.100.1", 8012), timeout=20)
    sock.sendall((
        f"GET {sys.argv[1]} HTTP/1.1\r\nHost: 169.254.100.1:8012\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ).encode())
    stream = sock.makefile("rb")
    status = stream.readline().split()[1].decode()
    while stream.readline() not in (b"\r\n", b""):
        pass
    print("status", status)
    if status == "101":
        print(stream.readline().decode().strip())
        for message in (b"ping-1\n", b"ping-2\n"):
            sock.sendall(message)
            print(stream.readline().decode().strip())
  '';
  wsOrigin = pkgs.writeText "agent-sandbox-vm-ws-origin.py" ''
    import base64
    import hashlib
    import socket
    import threading

    log = open("/var/log/ws-origin.log", "a", buffering=1)

    def serve(conn):
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                head += chunk
            lines = head.split(b"\r\n\r\n")[0].decode().split("\r\n")
            log.write(lines[0] + "\n")
            headers = {
                name.strip().lower(): value.strip()
                for name, _, value in (line.partition(":") for line in lines[1:])
            }
            key = headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()
            conn.sendall((
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode())
            conn.sendall(b"server-first\n")
            while data := conn.recv(4096):
                log.write("data " + data.decode())
                conn.sendall(b"echo:" + data)

    listener = socket.create_server(("0.0.0.0", 8012))
    while True:
        threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
  '';
in
{
  # The policy rules and origins these parts add to the `plain` node.
  nodeModule = tlsFixture: {
    agent-sandbox.network.httpProxy = {
      declarativeAllow =
        map get [
          "http://169.254.100.1:8009/glob/*/leaf"
          "http://169.254.100.1:8009/tail/*"
          "http://169.254.100.1:8012/ws"
          "https://h3-allowed.test:8443/allowed"
          "https://169.254.100.1:8450/id"
          "https://169.254.100.1:8451/id"
          "https://h3-allowed.test:8450/id"
        ]
        ++ [
          {
            allMethods = true;
            url = "http://169.254.100.1:8009/tunnel";
          }
        ];

      upstreamClientIdentitiesFile = "${clientIdentity}/identities.json";
    };

    systemd.services = {
      agent-sandbox-vm-mtls-8450 =
        mtlsService 8450 "${tlsFixture}/server-cert.pem"
          "${tlsFixture}/server-key.pem";

      agent-sandbox-vm-mtls-8451 =
        mtlsService 8451 "${tlsFixture}/server-cert.pem"
          "${tlsFixture}/server-key.pem";

      agent-sandbox-vm-raw-sink = originService "${pkgs.socat}/bin/socat -u TCP4-LISTEN:8013,fork,reuseaddr OPEN:/var/log/raw-sink.log,creat,append";
      agent-sandbox-vm-ws-origin = originService "${pkgs.python3}/bin/python3 ${wsOrigin}";
    };
  };

  parts = {
    authority.script = ''
      # The SNI, the Host header and the request target's authority must name
      # one origin. Each name here is allowed on its own; a request that names
      # two of them is refused and reaches no origin.
      before = len(origin_a_log())
      control = raw_http("GET http://plain-a.test:8009/dial HTTP/1.1", "plain-a.test:8009")
      assert control.startswith("HTTP/1.1 200"), control
      for target, host in [
          ("http://plain-a.test:8009/dial", "plain-h.test:8009"),
          ("http://169.254.100.1:8009/leading", "plain-a.test:8009"),
      ]:
          conflict = raw_http(f"GET {target} HTTP/1.1", host)
          assert conflict.startswith("HTTP/1.1 502"), f"{target} with Host {host}: {conflict!r}"
      assert len(origin_a_log()) == before + 1, origin_a_log()[before:]
      assert proxy_log_lines("conflicting origin authorities") == 2

      before = len(https_origin_requests())
      control = sh("python3 ${tlsProbe} h3-allowed.test h3-allowed.test:8443")
      assert "HTTP/1.1 200" in control, control
      for host in ("169.254.100.1:8443", "allowed.test:8443"):
          conflict = sh(f"python3 ${tlsProbe} h3-allowed.test {host}")
          assert "HTTP/1.1 502" in conflict, f"Host {host} under another SNI: {conflict!r}"

      results = h2_requests("h3-allowed.test", [
          h2_get("h3-allowed.test:8443"),
          h2_get("169.254.100.1:8443"),
          h2_get("h3-allowed.test:8443", host="169.254.100.1:8443"),
      ])
      assert [status for status, _ in results] == ["200", "502", "502"], results
      assert proxy_log_lines("conflicts with TLS server identity") == 3
      assert len(https_origin_requests()) == before + 2, https_origin_requests()[before:]
    '';

    garbage.script = ''
      # Malformed TLS openings and oversized request heads are refused without
      # reaching any origin, and every daemon keeps running.
      def daemon_state():
          return [
              proxy.succeed(f"systemctl show -p MainPID -p NRestarts agent-sandbox-{unit}.service")
              for unit in ("dns", "nfq", "policy", "proxy")
          ]

      state = daemon_state()
      before = len(origin_a_log()), len(https_origin_requests())
      for port in (8013, 8443, 8009):
          output = sh(f"python3 ${garbageTls} {port}")
          assert "bad-record" in output and "noise" in output, output
          assert "HTTP/1.1 200" not in output, f"port {port}: {output}"
      output = sh("python3 ${oversizedHeads}")
      results = dict(line.split() for line in output.splitlines() if len(line.split()) == 2)
      assert set(results) == {"huge-header", "many-headers", "endless-line"}, output
      assert all(status in ("400", "414", "431", "closed") for status in results.values()), output
      [(status, _)] = h2_requests("169.254.100.1", [h2_get("169.254.100.1:8443", **{"x-big": "fill:200000"})])
      assert status != "200", status
      assert (len(origin_a_log()), len(https_origin_requests())) == before

      # The sink behind the raw port records what reaches it: nothing from the
      # sandbox, and the host's own probe.
      proxy.succeed("test ! -s /var/log/raw-sink.log")
      proxy.wait_until_succeeds("printf host-probe | ${pkgs.socat}/bin/socat -u - TCP4:127.0.0.1:8013 && grep -q host-probe /var/log/raw-sink.log")

      assert daemon_state() == state, f"a daemon restarted: {state} -> {daemon_state()}"
      proxy.fail("journalctl --no-pager -b -u agent-sandbox-proxy.service | grep -q panicked")
      assert raw_http("GET /leading HTTP/1.1", "169.254.100.1:8009").startswith("HTTP/1.1 200")
    '';

    mtls.script = ''
      # The proxy shows its upstream client certificate to the configured
      # origin only: not to another port of the same host, and not to another
      # name for the same server.
      def client_seen(url):
          return sh(f"curl --noproxy '*' --fail --silent --show-error --max-time 30 {url}").strip()

      assert client_seen("https://169.254.100.1:8450/id") == "client=agent-sandbox-vm-client"
      assert client_seen("https://169.254.100.1:8451/id") == "client=none"
      assert client_seen("--connect-to h3-allowed.test:8450:169.254.100.1:8450 https://h3-allowed.test:8450/id") == "client=none"
      # The origin does not require one, so these show what each request
      # carried: the same one from the host arrives without.
      direct = proxy.succeed("curl --fail --silent --insecure https://127.0.0.1:8450/id").strip()
      assert direct == "client=none", direct
    '';

    paths.script = ''
      # An allow rule covers its path by whole segments after normalisation,
      # `*` stays inside one segment, encoded separators are refused, and a
      # rule for one port does not reach another.
      def probe(port, paths):
          return statuses(sh(f"python3 ${pathProbe} {port} {shlex.join(paths)}"))

      before = len(origin_a_log())
      reaching = ["/leading", "/leading/sub", "/leading/x/../sub", "/glob/a/leaf", "/tail/a"]
      assert probe(8009, reaching) == [200] * len(reaching)
      assert origin_a_log()[before:] == [f"GET {path} 169.254.100.1:8009" for path in reaching]

      denied = [
          "/leadingx", "/Leading", "//leading", "/leading/..", "/leading/../dav",
          "/leading/%2e%2e/dav", "/leading/.%2E/%2E./x", "/glob/a/b/leaf", "/glob/leaf",
          "/tail/a/b", "/allowed",
      ]
      refused = probe(8009, denied)
      assert refused == [403] * len(denied), list(zip(denied, refused))

      encoded = [
          "/leading%2F..%2Fdav", "/leading/%2fdav", "/leading/%5Cdav",
          "/leading/%252e%252e/dav", "/leading/%00",
      ]
      logged = proxy_log_lines("encoded path separator")
      refused = probe(8009, encoded)
      assert refused == [502] * len(encoded), list(zip(encoded, refused))
      assert proxy_log_lines("encoded path separator") == logged + len(encoded)
      assert len(origin_a_log()) == before + len(reaching), origin_a_log()[before:]

      # The server on 8008 answers /allowed for that port's rule, and refuses
      # the path allowed on 8009.
      assert probe(8008, ["/allowed", "/leading"]) == [200, 403]
    '';

    reuse.script = ''
      # Every request on a reused connection is judged on its own URL.
      before = len(origin_a_log())
      paths = ["/leading", "/leadingx", "/leading/sub", "/allowed", "/leading/%2e%2e/dav", "/leading"]
      output = sh(f"python3 ${reusedProbe} {shlex.join(paths)}")
      assert statuses(output) == [200, 403, 200, 403, 403, 200], output
      assert [line.split()[1] for line in origin_a_log()[before:]] == ["/leading", "/leading/sub", "/leading"]

      before = len(https_origin_requests())
      results = h2_requests("169.254.100.1", [
          h2_get("169.254.100.1:8443", path) for path in ("/allowed", "/denied", "/unlisted", "/allowed")
      ])
      assert [status for status, _ in results] == ["200", "403", "403", "200"], results
      assert https_origin_requests()[before:] == ["GET /allowed HTTP/1.1"] * 2, https_origin_requests()[before:]
    '';

    tunnels.script = ''
      # CONNECT and protocol upgrades other than WebSocket are refused even on a
      # URL allowed for every method.
      before = len(origin_a_log())
      control = raw_http("GET /tunnel HTTP/1.1", "169.254.100.1:8009")
      assert control.startswith("HTTP/1.1 200"), control
      websocket_key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\\r\\nSec-WebSocket-Version: 13\\r\\n"
      for request_line, extra in [
          ("CONNECT 169.254.100.1:8009 HTTP/1.1", ""),
          ("GET /tunnel HTTP/1.1", "Upgrade: h2c\\r\\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\\r\\nConnection: Upgrade, HTTP2-Settings\\r\\n"),
          ("GET /tunnel HTTP/1.1", "Upgrade: h2c\\r\\n"),
          ("GET /tunnel HTTP/1.1", "Upgrade: websocket\\r\\nConnection: Upgrade\\r\\n"),
          ("GET /tunnel HTTP/1.1", "Upgrade: irc\\r\\nConnection: Upgrade\\r\\n"),
          ("POST /tunnel HTTP/1.1", "Upgrade: websocket\\r\\nConnection: Upgrade\\r\\nContent-Length: 0\\r\\n" + websocket_key),
      ]:
          refused = raw_http(request_line, "169.254.100.1:8009", extra)
          assert refused.startswith("HTTP/1.1 403"), f"{request_line} {extra!r}: {refused!r}"
          assert "x-agent-sandbox-policy: blocked" in refused, refused
      assert len(origin_a_log()) == before + 1, origin_a_log()[before:]
      proxy.fail("journalctl --no-pager -b -u agent-sandbox-vm-plain-origin-a.service | grep -q CONNECT")

      before = len(https_origin_requests())
      connect = {":method": "CONNECT", ":authority": "169.254.100.1:8443"}
      extended = {**connect, ":scheme": "https", ":path": "/allowed"}
      results = h2_requests("169.254.100.1", [
          h2_get("169.254.100.1:8443"),
          connect,
          {**extended, ":protocol": "connect-udp"},
          {**extended, ":protocol": "webtransport"},
      ])
      assert results[0][0] == "200", results
      assert all(status != "200" for status, _ in results[1:]), results
      assert https_origin_requests()[before:] == ["GET /allowed HTTP/1.1"], https_origin_requests()[before:]
    '';

    websocket.script = ''
      # An allowed WebSocket upgrade relays both ways; a denied one never
      # reaches the origin.
      output = sh("python3 ${wsClient} /ws")
      assert output.split("\n")[:4] == ["status 101", "server-first", "echo:ping-1", "echo:ping-2"], output
      proxy.succeed("grep -Fx 'GET /ws HTTP/1.1' /var/log/ws-origin.log")
      proxy.succeed("grep -Fx 'data ping-2' /var/log/ws-origin.log")
      output = sh("python3 ${wsClient} /ws-denied")
      assert output.strip() == "status 403", output
      proxy.fail("grep -q ws-denied /var/log/ws-origin.log")
    '';
  };

  # Runs after the `plain` preamble.
  ready = ''
    import json

    for port in (8012, 8013, 8443, 8450, 8451):
        proxy.wait_for_open_port(port)

    def origin_a_log():
        return proxy.succeed("cat /var/log/plain-origin-a.log").splitlines()

    def https_origin_requests():
        return [
            line.split('"')[1]
            for line in proxy.succeed("journalctl --no-pager -b -o cat -u agent-sandbox-vm-https-8443.service").splitlines()
            if line.count('"') >= 2
        ]

    def raw_http(request_line, host, extra=""):
        return sh(
            "exec 4<>/dev/tcp/169.254.100.1/8009; "
            f"printf '{request_line}\\r\\nHost: {host}\\r\\n{extra}Connection: close\\r\\n\\r\\n' >&4; "
            "timeout 15 cat <&4; true"
        )

    def statuses(output):
        return [int(line.split()[0]) for line in output.splitlines() if line[:3].isdigit()]

    def h2_requests(sni, requests):
        headers = [list(request.items()) for request in requests]
        output = sh(f"${h2Python}/bin/python3 ${h2Client} 8443 {sni} {shlex.quote(json.dumps(headers))} 2>&1 || true")
        line = next((line for line in output.splitlines() if line.startswith("H2 ")), None)
        assert line, output
        return json.loads(line[3:])

    def h2_get(authority, path="/allowed", **extra):
        return {":method": "GET", ":scheme": "https", ":authority": authority, ":path": path, **extra}

    def proxy_log_lines(needle):
        return int(proxy.succeed(
            f"journalctl --no-pager -b -u agent-sandbox-proxy.service | grep -c -F {shlex.quote(needle)} || true"
        ).strip())
  '';
}
