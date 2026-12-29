{
  lib,
  pkgs,
  self,
}:
let
  boot = ''
    start_all()
    ${e2e.pySessionWrapper}
    proxy.wait_for_unit("multi-user.target")
  '';
  # A system update that changes policyd and every proxy unit.
  changedProxy = {
    specialisation.changed-proxy.configuration.systemd.services =
      lib.genAttrs
        [
          "agent-sandbox-dns"
          "agent-sandbox-policy"
          "agent-sandbox-proxy"
          "agent-sandbox-proxy-firewall"
          "agent-sandbox-proxy-init"
          "agent-sandbox-proxy-route"
        ]
        (_: {
          environment.AGENT_SANDBOX_TEST_GENERATION = "changed";
        });
  };
  e2e = import ./_common.nix { inherit lib pkgs self; };
  helpers = ''
    import shlex

    ${e2e.pySandboxHelpers}
    ${e2e.pyLoopbackBridgeHelper}
  '';
  httpAllow = methods: url: { inherit methods url; };
  keepaliveScenarios = ''
    for p in (8008, 8080, 8443):
        proxy.wait_for_open_port(p)
    # One keep-alive connection, held by a running sandbox, sends a request
    # before and after a policyd restart and a system switch. Each request
    # needs the proxy's claim on that connection, so it answers only if the
    # proxy kept running and resumed its policy session.
    proxy.succeed("mkfifo -m 0666 /tmp/keepalive-input")
    keepalive = (
        "exec 4<>/dev/tcp/169.254.100.1/8008; "
        "while read -r token; do "
        "printf 'GET /allowed HTTP/1.1\\r\\nHost: 169.254.100.1:8008\\r\\n\\r\\n' >&4; "
        "status=; body=; "
        "read -r -t 15 status <&4 && "
        "while read -r -t 15 header <&4 && [ \"$header\" != $'\\r' ]; do :; done && "
        "read -r -t 15 body <&4; "
        "printf '%s %s %s\\n' \"$token\" \"$body\" \"$status\"; done"
    )
    launch = command("runuser", "-u", "sandbox", "--", *session_wrapper, "sandbox-proxy-bash", "-c", keepalive)
    # Detached from the driver's console, which a backgrounded runuser holds.
    detached = f"exec {launch} < /tmp/keepalive-input > /tmp/keepalive-output 2>/tmp/keepalive-errors"
    proxy.succeed(command("setsid", "-f", "sh", "-c", detached) + " </dev/null >/dev/null 2>&1")
    proxy.succeed("sh -c 'exec 3>/tmp/keepalive-input; sleep 600' >/dev/null 2>&1 &")

    def keepalive_request(token):
        proxy.succeed(command("printf", "%s\\n", token) + " > /tmp/keepalive-input")
        try:
            proxy.wait_until_succeeds(command("grep", "-q", f"^{token} ", "/tmp/keepalive-output"), timeout=60)
        except Exception:
            print(proxy.succeed("cat /tmp/keepalive-errors"))
            raise
        line = proxy.succeed(command("grep", f"^{token} ", "/tmp/keepalive-output")).strip()
        assert line.startswith(f"{token} allowed-get") and " 200 " in line, f"keep-alive request {token}: {line!r}"

    def unit(prop, name):
        return proxy.succeed(command("systemctl", "show", "-p", prop, "--value", name)).strip()

    keepalive_request("before")
    proxy_pid = unit("MainPID", "agent-sandbox-proxy.service")
    route_invocation = unit("InvocationID", "agent-sandbox-proxy-route.service")
    firewall_invocation = unit("InvocationID", "agent-sandbox-proxy-firewall.service")

    proxy.succeed("systemctl restart agent-sandbox-policy.service")
    proxy.wait_for_unit("agent-sandbox-policy.service")
    keepalive_request("after-restart")
    assert unit("MainPID", "agent-sandbox-proxy.service") == proxy_pid, "policyd restart restarted the proxy"

    policyd_pid = unit("MainPID", "agent-sandbox-policy.service")
    proxy.succeed("/run/booted-system/specialisation/changed-proxy/bin/switch-to-configuration test")
    proxy.wait_for_unit("agent-sandbox-policy.service")
    assert unit("MainPID", "agent-sandbox-policy.service") != policyd_pid
    assert unit("MainPID", "agent-sandbox-proxy.service") == proxy_pid, "switch restarted the proxy"
    assert unit("InvocationID", "agent-sandbox-proxy-route.service") == route_invocation, "switch re-ran the route"
    assert unit("InvocationID", "agent-sandbox-proxy-firewall.service") == firewall_invocation, "switch restarted the firewall"
    keepalive_request("after-switch")
    sh("curl --fail --silent --show-error --max-time 30 http://169.254.100.1:8008/allowed | grep -q allowed-get")
    curl_exec("--fail", "--silent", "--show-error", "--max-time", "15", "http://169.254.100.1:8008/unlisted", expect_success=False)

  '';
  # One VM check running the named parts' scenarios in order on one boot.
  # Parts must agree on `plain`, which changes the node; `requests` adds the
  # origins and rules of proxy-requests.nix on top of it. `switch` only adds
  # a specialisation that the keepalive part switches to at runtime, so a
  # part that needs it goes last.
  mkCheck =
    name: partNames:
    let
      has = flag: lib.any (p: p.${flag} or false) selected;
      plain = has "plain";
      selected = map (n: (requestParts // parts).${n}) partNames;
    in
    assert lib.assertMsg (lib.all (
      p: (p.plain or false) == plain
    ) selected) "e2e-proxy-http-${name}: parts have different node configs";
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-proxy-http-${name}";

      nodes.proxy.imports = [
        e2e.proxyNode
      ]
      ++ lib.optional plain plainOrigins
      ++ lib.optional (has "requests") (requests.nodeModule e2e.tlsFixture)
      ++ lib.optional (has "switch") changedProxy
      ++ lib.concatMap (p: lib.optional (p ? nodeModule) p.nodeModule) selected;

      testScript = lib.concatStringsSep "\n" (
        [ ready ]
        ++ lib.optional plain readyPlain
        ++ lib.optional (has "requests") requests.ready
        ++ map (p: p.script) selected
      );
    });
  parts = {
    conncap = {
      plain = true;

      script = ''
        # One sandbox opens 300 connections and leaves each with an unfinished
        # request head. The proxy admits 256 per sandbox and refuses the rest;
        # a second sandbox is unaffected while the first holds its slots.
        holder = (
            "fds=(); for i in $(seq 1 300); do "
            "exec {fd}<>/dev/tcp/169.254.100.1/8009 || break; "
            "printf 'GET /leading HTTP/1.1\\r\\nHost: 169.254.100.1:8009\\r\\n' >&$fd; "
            "fds+=($fd); done; echo opened=''${#fds[@]} > /tmp/conncap.opened; "
            "sleep 6; closed=0; for fd in \"''${fds[@]}\"; do "
            "read -t 0.05 -n 1 -u $fd _ 2>/dev/null; [ $? -eq 1 ] && closed=$((closed + 1)); done; "
            "echo closed=$closed > /tmp/conncap.result; sleep 12"
        )
        launch = command("runuser", "-u", "sandbox", "--", *session_wrapper, "sandbox-proxy-bash", "-c", holder)
        proxy.succeed(command("setsid", "-f", "sh", "-c", f"exec {launch} </dev/null >/tmp/conncap.out 2>&1") + " </dev/null >/dev/null 2>&1")
        proxy.wait_until_succeeds("grep -q opened=300 /tmp/conncap.opened", timeout=60)

        # Another sandbox still gets through while the first sits at its cap.
        out = plain_curl("http://169.254.100.1:8009/leading")
        assert out.strip() == "a", f"another sandbox was refused: {out!r}"

        proxy.wait_until_succeeds("test -s /tmp/conncap.result", timeout=60)
        result = proxy.succeed("cat /tmp/conncap.result").strip()
        assert result == "closed=44", result
        # The refusals are logged once, not once per connection.
        refusals = proxy.succeed(
            "journalctl --no-pager -b -u agent-sandbox-proxy.service | grep -c 'concurrent connection cap' || true"
        ).strip()
        assert refusals == "1", f"expected one refusal log line, got {refusals}"

        # The holder's exit frees its slots.
        proxy.wait_until_succeeds("! pgrep -f 'dev/tcp/169.254.100.1/800[9]'", timeout=60)
        out = plain_curl("http://169.254.100.1:8009/leading")
        assert out.strip() == "a", f"slots were not freed: {out!r}"
      '';
    };

    dial = {
      plain = true;

      script = ''
        # Plain HTTP is dialed at an address the checked host maps to, not at the
        # IP the client chose. The client names plain-a.test but connects to
        # origin b; the proxy resolves the name (to origin a) and dials that.
        out = plain_curl("--connect-to plain-a.test:8009:169.254.100.50:8009 http://plain-a.test:8009/dial")
        assert out.strip() == "a", f"plain-a.test request reached {out!r}, not origin a"
        proxy.succeed("grep -Fx 'GET /dial plain-a.test:8009' /var/log/plain-origin-a.log")
        proxy.succeed("test ! -s /var/log/plain-origin-b.log")

        # A host that does not resolve is denied instead of dialed at the client's IP.
        plain_curl("--connect-to plain-nx.test:8009:169.254.100.50:8009 http://plain-nx.test:8009/dial", expect_success=False)
        proxy.succeed("test ! -s /var/log/plain-origin-b.log && ! grep -q plain-nx /var/log/plain-origin-a.log")

        # The proxy resolves through the sandbox's DNS path. plain-a.test is in no
        # hosts file and only the DNS upstream behind the forwarder knows it, so
        # the dial above can only have worked through that path. The forwarder
        # cached the proxy's lookup, and the proxy sees the sandbox's nsswitch
        # and no nscd socket.
        proxy.succeed("grep -F 'query[A] plain-a.test' /var/log/plain-dns.log")
        proxy.succeed("${pkgs.jq}/bin/jq -e '.entries[\"169.254.100.1\"][] | select(.host == \"plain-a.test\")' /run/agent-sandbox/dns-cache.json")
        # Read inside the proxy's mount namespace: /proc/<pid>/root would follow
        # the /etc/static symlinks in the host's.
        proxy.succeed(
            "pid=$(systemctl show --property=MainPID --value agent-sandbox-proxy.service); "
            "in_proxy() { ${pkgs.util-linux}/bin/nsenter --mount --target $pid -- \"$@\"; }; "
            "in_proxy ${pkgs.coreutils}/bin/test ! -e /run/nscd/socket && "
            "in_proxy ${pkgs.coreutils}/bin/cat /etc/nsswitch.conf | grep -Fx 'hosts: files dns' && "
            "in_proxy ${pkgs.coreutils}/bin/cat /etc/resolv.conf | grep -Fx 'nameserver 169.254.100.1'"
        )

        # The hosts file is honoured ahead of DNS, as in the sandbox: plain-h.test
        # is in the host's hosts file only and never reaches the DNS upstream.
        out = plain_curl("--connect-to plain-h.test:8009:169.254.100.50:8009 http://plain-h.test:8009/dial")
        assert out.strip() == "a", f"plain-h.test request reached {out!r}, not origin a"
        proxy.succeed("! grep -q plain-h /var/log/plain-dns.log && test ! -s /var/log/plain-origin-b.log")
      '';
    };

    dns-churn = {
      plain = true;

      script = ''
        # Every new DNS mapping retires the cached destination verdicts. A
        # connect made meanwhile, which no cached denial covers, must not fail.
        # UDP connects reach the same kernel gate as TCP and send no packet.
        churn = sh("${pkgs.python3}/bin/python3 ${pkgs.writeText "dns-churn.py" ''
          import socket
          import threading

          def resolve():
              for n in range(300):
                  socket.getaddrinfo(f"churn-{n}.plain-a.test", None, socket.AF_INET)

          lookups = threading.Thread(target=resolve)
          lookups.start()
          sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
          connects = refused = 0
          while lookups.is_alive():
              connects += 1
              try:
                  sock.connect(("169.254.100.1", 53))
              except PermissionError:
                  refused += 1
          print(f"connects={connects} refused={refused}")
        ''}")
        print(f"dns-churn: {churn}")
        assert churn.strip().endswith(" refused=0"), churn
        proxy.succeed("grep -F 'query[A] churn-299.plain-a.test' /var/log/plain-dns.log")
      '';
    };

    halfclose = {
      plain = true;

      script = ''
        # A client that shuts down its write side right after a complete
        # request still gets the response: socat half-closes the socket when
        # its input ends and waits for the answer.
        out = sh("printf 'GET /leading HTTP/1.1\\r\\nHost: 169.254.100.1:8009\\r\\n\\r\\n' | socat -t 10 -T 30 - TCP4:169.254.100.1:8009")
        assert out.startswith("HTTP/1.1 200") and out.rstrip().endswith("a"), f"half-closed request got {out!r}"
        proxy.succeed("grep -Fx 'GET /leading 169.254.100.1:8009' /var/log/plain-origin-a.log")
      '';
    };

    keepalive = {
      script = keepaliveScenarios;
      switch = true;
    };

    leading-crlf = {
      plain = true;

      script = ''
        # Empty lines before the request line (RFC 9112 section 2.2) still select
        # the HTTP path.
        def raw_request(prefix):
            return sh(
                "exec 4<>/dev/tcp/169.254.100.1/8009; "
                f"printf '{prefix}GET /leading HTTP/1.1\\r\\nHost: 169.254.100.1:8009\\r\\nConnection: close\\r\\n\\r\\n' >&4; "
                "timeout 15 cat <&4; true"
            )

        control = raw_request("")
        assert control.startswith("HTTP/1.1 200"), f"request without empty lines: {control!r}"
        for prefix in ["\\r\\n", "\\r\\n\\r\\n", "\\n"]:
            raw = raw_request(prefix)
            assert raw.startswith("HTTP/1.1 200") and raw.rstrip().endswith("a"), f"bad HTTP response with prefix {prefix!r}: {raw!r}"
        proxy.succeed("grep -Fx 'GET /leading 169.254.100.1:8009' /var/log/plain-origin-a.log")
      '';
    };

    methods = {
      plain = true;

      script = ''
        # Extension methods are recognised as HTTP and judged by policy. Raw TCP to
        # this port is not allowed, so an answer proves the HTTP proxy path, and the
        # origin sees the method and path of the proxied request.
        for method in ["PROPFIND", "MKCOL", "REPORT"]:
            out = plain_curl(f"-X {method} http://169.254.100.1:8009/dav/collection")
            assert out.strip() == "a", f"{method} answered {out!r}"
            proxy.succeed(f"grep -Fx '{method} /dav/collection 169.254.100.1:8009' /var/log/plain-origin-a.log")
      '';
    };

    policy.script = policyScenarios;

    promptshare = {
      nodeModule.agent-sandbox.policy = {
        interactiveApproval = lib.mkForce true;

        # A sandbox opens the console it inherits; asking about it would hold
        # the whole sandbox frozen.
        resources.declarativeDeny = [
          {
            access = "all";
            kind = "device";
            path = "/dev/hvc0";
          }
        ];
      };

      script = ''
        # One sandbox holding as many unanswered HTTP prompts as the proxy lets
        # it does not stop another sandbox's checks from reaching policyd.
        import time

        proxy.wait_for_open_port(8008)
        approve = "runuser -u sandbox -- agent-sandbox-approve"

        def pending_count(needle):
            return int(proxy.succeed(f"{approve} pending | grep -c -F {needle} || true").strip())

        def detach(tag, script):
            launch = command("runuser", "-u", "sandbox", "--", *session_wrapper, "sandbox-proxy-bash", "-c", script)
            proxy.succeed(command("setsid", "-f", "sh", "-c", f"exec {launch} </dev/null >/tmp/{tag}.out 2>&1") + " </dev/null >/dev/null 2>&1")

        detach("flood", "exec python3 ${pkgs.writeText "http-flood.py" ''
          import os
          import socket
          import time

          socks = [socket.create_connection(("169.254.100.1", 8008)) for _ in range(60)]
          open("/tmp/flood.connected", "w").close()
          while not os.path.exists("/tmp/flood.go"):
              time.sleep(0.1)
          for index, sock in enumerate(socks):
              sock.sendall(f"GET /flood-{index} HTTP/1.1\r\nHost: 169.254.100.1:8008\r\n\r\n".encode())
          open("/tmp/flood.sent", "w").close()
          time.sleep(600)
        ''}")
        proxy.wait_until_succeeds("test -e /tmp/flood.connected", timeout=60)
        # The first prompt freezes the flooding sandbox, so the proxy reads
        # nothing until every request is sent.
        proxy.succeed("systemctl kill --signal=STOP agent-sandbox-proxy.service && touch /tmp/flood.go")
        proxy.wait_until_succeeds("test -e /tmp/flood.sent", timeout=60)
        proxy.succeed("systemctl kill --signal=CONT agent-sandbox-proxy.service")
        # A quarter of the proxy's 48 check permits.
        proxy.wait_until_succeeds(f"test $({approve} pending | grep -c -F /flood-) -ge 12", timeout=60)
        time.sleep(3)
        held = pending_count("/flood-")
        assert held == 12, f"the flooding sandbox holds {held} pending checks"

        # Another sandbox's allowed request is answered, and its unlisted one
        # raises its own prompt.
        sh("curl --fail --silent --show-error --max-time 10 http://169.254.100.1:8008/allowed | grep -q allowed-get")
        detach("victim", "curl --silent --max-time 60 http://169.254.100.1:8008/victim")
        proxy.wait_until_succeeds(f"{approve} pending | grep -q -F /victim", timeout=30)
        assert pending_count("/flood-") == 12
      '';
    };

    reused-port = {
      plain = true;

      script = ''
        # The kernel may give two connections one source port when their
        # destinations differ. The proxy must attribute each to its own flow.
        out = sh("${pkgs.python3}/bin/python3 ${pkgs.writeText "reused-port.py" ''
          import socket

          def dial(address):
              sock = socket.socket()
              sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
              sock.settimeout(15)
              sock.bind(("", 40123))
              sock.connect((address, 8009))
              return sock

          def get(sock, host, path):
              sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:8009\r\nConnection: close\r\n\r\n".encode())
              return sock.makefile("rb").readline().decode().strip()

          first = dial("169.254.100.1")
          second = dial("169.254.100.50")
          print(get(second, "plain-h.test", "/dial"))
          print(get(first, "169.254.100.1", "/leading"))
        ''}")
        statuses = [line.split()[1] for line in out.splitlines()]
        assert statuses == ["200", "200"], out
      '';
    };

    startup.script = startupScenarios;

    verdictcache = {
      # The proxy logs each check it sends to policyd and each one it answers
      # itself at debug level.
      nodeModule.systemd.services.agent-sandbox-proxy.environment.RUST_LOG =
        "info,agent_sandbox_proxy::policy=debug";

      script = verdictCacheScenarios;
    };
  };
  plainOrigin = address: label: extra: {
    after = [ "agent-sandbox-netns.service" ];
    requires = [ "agent-sandbox-netns.service" ];

    serviceConfig = {
      ExecStart = lib.escapeShellArgs [
        "${pkgs.python3}/bin/python"
        plainOriginScript
        address
        "8009"
        label
        "/var/log/plain-origin-${label}.log"
      ];

      Restart = "on-failure";
    }
    // extra;

    wantedBy = [ "multi-user.target" ];
  };
  # Plain HTTP origin that records "METHOD TARGET HOST" per request and
  # answers 200 with its label, for any method it is given.
  plainOriginScript = pkgs.writeText "agent-sandbox-vm-plain-origin.py" ''
    import sys
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    address, port, label, log = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    open(log, "a").close()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle_any(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            with open(log, "a") as out:
                out.write(f"{self.command} {self.path} {self.headers.get('Host')}\n")
            body = (label + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    for method in ["GET", "PROPFIND", "MKCOL", "REPORT"]:
        setattr(Handler, "do_" + method, Handler.handle_any)

    ThreadingHTTPServer((address, port), Handler).serve_forever()
  '';
  # Two plain HTTP origins on port 8009. Origin a listens on the host's
  # loopback, where traffic to 169.254.100.1 lands; origin b listens on a
  # second host-side address. plain-a.test is answered by the DNS the sandbox
  # uses and is in no hosts file; plain-h.test is in the host's hosts file
  # only; plain-nx.test resolves nowhere.
  plainOrigins = {
    agent-sandbox.network.httpProxy = {
      declarativeAllow = [
        (httpAllow [ "GET" ] "http://plain-a.test:8009/dial")
        (httpAllow [ "GET" ] "http://plain-nx.test:8009/dial")
        (httpAllow [ "GET" ] "http://plain-h.test:8009/dial")
        (httpAllow [
          "GET"
          "PROPFIND"
          "MKCOL"
          "REPORT"
        ] "http://169.254.100.1:8009/dav/collection")
        (httpAllow [ "GET" ] "http://169.254.100.1:8009/leading")
      ];

      upstreamAllowCidrs = [ "169.254.100.50/32" ];
    };

    networking = {
      firewall.interfaces.asbx-test-host.allowedTCPPorts = [ 8009 ];
      hosts."169.254.100.1" = [ "plain-h.test" ];
    };

    systemd.services = {
      # The DNS upstream behind the forwarder answers plain-a.test and logs
      # every query it receives, so the scenario can tell which resolver the
      # proxy used.
      agent-sandbox-vm-dns.serviceConfig.ExecStart = lib.mkForce "${e2e.dnsService.serviceConfig.ExecStart} --address=/plain-a.test/169.254.100.1 --log-queries --log-facility=/var/log/plain-dns.log";
      agent-sandbox-vm-plain-origin-a = plainOrigin "127.0.0.1" "a" { };

      agent-sandbox-vm-plain-origin-b = plainOrigin "169.254.100.50" "b" {
        ExecStartPre = "-${pkgs.iproute2}/bin/ip addr add 169.254.100.50/32 dev lo";
      };
    };
  };
  policyScenarios = ''
    for p in (8008, 8080, 8443):
        proxy.wait_for_open_port(p)
    proxy.succeed("curl --fail --silent -X POST http://127.0.0.1:8008/allowed | grep -q post-ok")
    proxy.succeed("curl --fail --silent http://127.0.0.1:8008/unlisted | grep -q unlisted-get")
    proxy.succeed("curl --fail --silent --cacert ${e2e.tlsFixture}/ca-cert.pem https://169.254.100.1:8443/allowed | grep -q allowed-get")
    def curl_deny(*args):
        return curl_exec("--fail", "--silent", "--show-error", "--max-time", "15", *args, expect_success=False)
    sh("test \"$SSL_CERT_FILE\" = /run/agent-sandbox/shared/proxy-ca-bundle.pem && test \"$NODE_EXTRA_CA_CERTS\" = /run/agent-sandbox/shared/proxy-ca-bundle.pem && test -r \"$SSL_CERT_FILE\"")
    sh("cmp -s /etc/ssl/certs/ca-certificates.crt /run/agent-sandbox/shared/proxy-ca-bundle.pem && cmp -s /etc/ssl/certs/ca-bundle.crt /run/agent-sandbox/shared/proxy-ca-bundle.pem")
    sh("env -u SSL_CERT_FILE -u CURL_CA_BUNDLE -u REQUESTS_CA_BUNDLE -u NODE_EXTRA_CA_CERTS curl --fail --silent --show-error --max-time 30 https://169.254.100.1:8443/allowed | grep -q allowed-get")
    print(proxy.succeed("ip netns exec agent-sandbox ${lib.getExe pkgs.nftables} -a list table inet agent_sandbox"))
    print(proxy.succeed("ip netns exec agent-sandbox ${lib.getExe pkgs.nftables} -a list ruleset"))
    for url in ["http://169.254.100.1:8008/allowed", "http://169.254.100.1:8080/allowed", "https://169.254.100.1:8443/allowed"]:
        sh(f"curl --fail --silent --show-error --max-time 30 {url} | grep -q allowed-get")
    sh("timeout 3 curl --no-buffer --fail --silent --show-error 'http://169.254.100.1:8008/stream?alt=sse' | grep -q 'data: first'")
    for scheme, port, tag in [("http", 8008, "http"), ("https", 8443, "https")]:
        sh(f"status=$(curl --silent --show-error --max-time 15 --dump-header /tmp/proxy-denied-{tag}.headers --output /tmp/proxy-denied-{tag}.body --write-out '%{{http_code}}' {scheme}://169.254.100.1:{port}/denied); test \"$status\" = 403 && grep -F -q 'x-agent-sandbox-policy: blocked' /tmp/proxy-denied-{tag}.headers && grep -F -x -q 'blocked by agent-sandbox policy' /tmp/proxy-denied-{tag}.body")
        curl_deny("-X", "POST", f"{scheme}://169.254.100.1:{port}/allowed")
        curl_deny(f"{scheme}://169.254.100.1:{port}/unlisted")
    curl_deny("-X", "POST", "http://169.254.100.1:8008/denied")
    # TLS identity: the SNI must match the origin certificate. The policy
    # target is allowed, but the certificate carries only IP SANs, so the
    # upstream handshake must fail closed.
    curl_deny("https://allowed.test:8443/allowed")
    sh("curl --silent --show-error --max-time 15 -o /dev/null -w '%{http_code}' https://allowed.test:8443/allowed | grep -q 502")
  '';
  proxyUnits = ''
    for u in ("proxy", "proxy-route", "nfq"):
        proxy.wait_for_unit(f"agent-sandbox-{u}.service", timeout=120)
  '';
  # Preconditions a group establishes once: units up, sandbox user session
  # running.
  ready = ''
    ${helpers}
    ${boot}
    ${proxyUnits}
    proxy.wait_for_unit("user@1000.service")

    def sh(cmd, **kw):
        return sandbox_shell(proxy, "sandbox-proxy-bash", cmd, wrapper=session_wrapper, **kw)

    def curl_exec(*args, **kw):
        return sandbox_exec(proxy, "sandbox-proxy-curl", *args, wrapper=session_wrapper, **kw)
  '';
  readyPlain = ''
    # Plain HTTP origins a and b, both on port 8009 and each logging every
    # request it receives. The sandbox reaches origin a at 169.254.100.1:8009,
    # which the host DNATs to its 127.0.0.1:8009; origin b listens on
    # 169.254.100.50.
    for label in ["a", "b"]:
        proxy.wait_for_unit(f"agent-sandbox-vm-plain-origin-{label}.service")
    for ip in ("127.0.0.1", "169.254.100.50"):
        proxy.wait_for_open_port(8009, ip)

    def plain_curl(args, *, expect_success=True):
        return sh(f"curl --noproxy '*' --fail --silent --show-error --max-time 30 {args}", expect_success=expect_success)
  '';
  requestParts = lib.mapAttrs (
    _: part:
    part
    // {
      plain = true;
      requests = true;
    }
  ) requests.parts;
  requests = import ./_proxy-requests.nix { inherit lib pkgs; };
  startupScenarios = ''
    # Transparent HTTP(S) policy: exercise the allow, deny, TLS, and
    # streaming contracts through the transparent proxy.
    print(proxy.succeed("systemctl --no-pager --full status agent-sandbox-proxy.service agent-sandbox-proxy-route.service agent-sandbox-nfq.service agent-sandbox-dns.service agent-sandbox-netns.service agent-sandbox-policy.service agent-sandbox-proxy-firewall.service agent-sandbox-proxy-init.service || true"))
    print(proxy.succeed("systemctl --failed --no-legend || true; journalctl --no-pager -b -u agent-sandbox-proxy-route.service -u agent-sandbox-nfq.service -u agent-sandbox-dns.service -u agent-sandbox-netns.service -u agent-sandbox-policy.service || true"))
    # The in-kernel verdict gate: the object loads and pins, the attach leaves
    # no fail-soft diagnostic behind, and nfq opens both pinned maps. nfq only
    # reports the cache as enabled after the map types and sizes match the Rust
    # layout contract, so this line is the C and Rust layouts agreeing.
    for name in ("verdicts", "namespace_state"):
        proxy.succeed(f"test -e /sys/fs/bpf/agent-sandbox-verdict/{name}")
    proxy.succeed("! journalctl --no-pager -b -u agent-sandbox-verdict-gate.service | grep -q 'continuing without kernel-side denial'")
    proxy.succeed("journalctl --no-pager -b -u agent-sandbox-nfq.service | grep -q 'verdict cache enabled'")
    check_loopback_bridge(proxy, "sandbox-proxy-bash", wrapper=session_wrapper)
    # Unlisted host localhost ports: policy decides per port.
    for p in (18094, 18095):
        proxy.wait_for_open_port(p)
    proxy.wait_for_unit("agent-sandbox-vm-localhost-udp-18096.service")
    sh("timeout 5 socat - TCP4:127.0.0.1:18094 </dev/null | grep -q host-18094")
    sh("timeout 5 socat - TCP4:127.0.0.1:18095 </dev/null | grep -q host-18095", expect_success=False)
    sh("printf host-udp-18096 | timeout 5 socat - UDP4:127.0.0.1:18096 | grep -q host-udp-18096")
    print(proxy.succeed("ip netns exec agent-sandbox sh -c 'ip rule show; ip route show table 51820' || true"))
    print(proxy.succeed("systemctl show --property=MainPID,ActiveState,SubState,ExecMainCode,ExecMainStatus agent-sandbox-proxy.service; systemctl --no-pager --full status agent-sandbox-proxy.service || true"))
    print(proxy.succeed("ip netns exec agent-sandbox sh -c 'cat /proc/net/tcp; cat /proc/net/tcp6'"))
    print(proxy.succeed("ip netns exec agent-sandbox ${lib.getExe pkgs.nftables} -a list table inet agent_sandbox_proxy_tproxy"))
    netns_exec = "ip netns exec agent-sandbox"
    netns_nft = f"{netns_exec} ${lib.getExe pkgs.nftables}"
    # An intercepted connection that outlives the interception table and its
    # route must not carry on to the destination past the proxy.
    holder = (
        "exec 4<>/dev/tcp/169.254.100.1/8008; : > /tmp/steer.open; "
        "until [ -e /tmp/steer.go ]; do sleep 0.2; done; printf stray >&4; sleep 60"
    )
    launch = command("runuser", "-u", "sandbox", "--", *session_wrapper, "sandbox-proxy-bash", "-c", holder)
    proxy.succeed(command("setsid", "-f", "sh", "-c", f"exec {launch} </dev/null >/tmp/steer.out 2>&1") + " </dev/null >/dev/null 2>&1")
    proxy.wait_until_succeeds("test -e /tmp/steer.open", timeout=60)
    proxy.succeed(f"{netns_nft} delete table inet agent_sandbox_proxy_tproxy")
    proxy.succeed("touch /tmp/steer.go")
    proxy.wait_until_succeeds(f"{netns_nft} list chain inet agent_sandbox proxied | grep -Eq 'counter packets [1-9][0-9]* .*drop'", timeout=30)
    # With the proxy stopped and no interception table in the namespace (the
    # state of a proxy that never came up), external TCP must still fail: the
    # sandbox chain accepts TCP only from the proxy or via its mark.
    proxy.succeed("systemctl stop agent-sandbox-proxy.service")
    proxy.succeed(f"{netns_nft} delete table inet agent_sandbox_proxy_tproxy || true")
    proxy.fail(f"{netns_nft} list table inet agent_sandbox_proxy_tproxy")
    proxy.fail("systemctl is-active --quiet agent-sandbox-proxy.service")
    sh("true")
    curl_exec("--fail", "--silent", "--show-error", "--max-time", "5", "http://169.254.100.1:8008/allowed", expect_success=False)
    # The proxy can find its port still held just after a stop; systemd
    # restarts it, and the route unit starts once it is up.
    proxy.wait_until_succeeds("systemctl start agent-sandbox-proxy-route.service", timeout=120)
    for u in ("proxy", "proxy-route"):
        proxy.wait_for_unit(f"agent-sandbox-{u}.service", timeout=120)
    sh("curl --fail --silent --show-error --max-time 30 http://169.254.100.1:8008/allowed | grep -q allowed-get")

    # A TCP segment to the handoff address without a SYN has no judged flow
    # behind it. A repair-mode socket sends one without a handshake (19 is
    # TCP_REPAIR). Without the handoff chain's drop rule the segment reaches
    # the host, which answers with a reset; with the rule nothing comes back.
    bare_ack = (
        "import select, socket\n"
        "s = socket.socket(); s.setsockopt(socket.IPPROTO_TCP, 19, 1); s.connect(('127.0.0.2', 18094))\n"
        "try:\n"
        "    s.setsockopt(socket.IPPROTO_TCP, 19, 0); s.send(b'x')\n"
        "    reset = bool(select.select([s], [], [], 3)[0])\n"
        "except ConnectionResetError:\n"
        "    reset = True\n"
        "print('reset' if reset else 'silent')\n"
    )
    bare_ack_probe = f"{netns_exec} ${pkgs.python3}/bin/python -c {shlex.quote(bare_ack)}"
    handoff_drop = "ip daddr 127.0.0.2 meta l4proto tcp drop"
    drop_handle = proxy.succeed(
        f"{netns_nft} -a list chain inet agent_sandbox handoff | sed -n 's/.*{handoff_drop} # handle //p'"
    ).strip()
    assert drop_handle.isdigit(), f"handoff drop rule not found: {drop_handle!r}"
    proxy.succeed(f"{netns_nft} delete rule inet agent_sandbox handoff handle {drop_handle}")
    unguarded = proxy.succeed(bare_ack_probe).strip()
    proxy.succeed(f"{netns_nft} add rule inet agent_sandbox handoff {handoff_drop}")
    assert unguarded == "reset", f"bare ACK without the drop rule got {unguarded!r}"
    guarded = proxy.succeed(bare_ack_probe).strip()
    assert guarded == "silent", f"bare ACK to the handoff address got {guarded!r}"
  '';
  verdictCacheScenarios = ''
    import json

    allowed = "http://169.254.100.1:8008/allowed"
    user_policy = "/home/user/.config/agent-sandbox/policy.json"
    curl_allowed = command("runuser", "-u", "sandbox", "--", *session_wrapper, "sandbox-proxy-curl", "--noproxy", "*", "--fail", "--silent", "--max-time", "15", allowed)

    def proxy_log_count(needle):
        return int(proxy.succeed(
            command("journalctl", "--no-pager", "-b", "-u", "agent-sandbox-proxy.service")
            + " | grep -c " + shlex.quote(needle) + " || true"
        ).strip())

    # Identical requests on one keep-alive connection reach policyd once: one
    # curl process sends all three on one connection, and the proxy answers
    # the repeats itself.
    sent = proxy_log_count("HTTP check sent to policyd")
    answered = proxy_log_count("HTTP check answered from the verdict cache")
    out = sh(f"curl --noproxy '*' --fail --silent --show-error --max-time 30 {allowed} {allowed} {allowed}")
    assert out.count("allowed-get") == 3, f"expected three answers: {out!r}"
    assert proxy_log_count("HTTP check sent to policyd") - sent == 1, "repeats reached policyd"
    assert proxy_log_count("HTTP check answered from the verdict cache") - answered == 2, "repeats were not answered from the cache"

    # A deny added to the user policy for that URL refuses the next requests:
    # the stored allow is retired by policyd's generation change, or by its
    # age at the latest.
    deny = {"network": {"http": {"deny": [{"methods": [], "port": 8008, "url": "http://169.254.100.1/allowed"}]}}}
    proxy.succeed(
        command("install", "-d", "-o", "sandbox", "-g", "users", "/home/user/.config/agent-sandbox")
        + " && " + command("printf", "%s", json.dumps(deny)) + f" > {user_policy}.next"
        + " && " + command("chown", "sandbox:users", f"{user_policy}.next") + f" && mv {user_policy}.next {user_policy}"
    )
    proxy.wait_until_fails(curl_allowed, timeout=30)
    curl_exec("--noproxy", "*", "--fail", "--silent", "--max-time", "15", allowed, expect_success=False)

    # Removing the deny allows the URL again.
    proxy.succeed(command("rm", "-f", user_policy))
    proxy.wait_until_succeeds(curl_allowed, timeout=30)
  '';

in
{
  e2e-proxy-http-plain = mkCheck "plain" [
    "conncap"
    "dial"
    "dns-churn"
    "halfclose"
    "leading-crlf"
    "methods"
    "reused-port"
  ];

  e2e-proxy-http-policy = mkCheck "policy" [
    "policy"
    "startup"
    "verdictcache"
    "keepalive"
  ];

  e2e-proxy-http-prompts = mkCheck "prompts" [
    "promptshare"
  ];

  e2e-proxy-http-requests = mkCheck "requests" [
    "authority"
    "garbage"
    "mtls"
    "paths"
    "reuse"
    "tunnels"
    "websocket"
  ];
}
