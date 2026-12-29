# Builder for the e2e-dns-attribution-* checks: one node, a scripted DNS
# upstream behind the forwarder, and the helpers every part shares.
{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    mkBash
    module
    observerScript
    tlsFixture
    ;
  # Sends the upstream names whose replies do not parse, all at once, and
  # prints each name's response code and answer count.
  badRepliesPy = pkgs.writeText "bad-replies.py" ''
    import socket, struct

    NAMES = ["garbage.test", "loop.test", "cut.test", "overcount.test"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(9)
        for qid, name in enumerate(NAMES):
            labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
            query = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)
            sock.sendto(query, ("169.254.100.1", 53))
        for _ in NAMES:
            reply = sock.recv(4096)
            qid, flags, _, answers = struct.unpack("!HHHH", reply[:8])
            print(f"{NAMES[qid]} rcode={flags & 0xF} answers={answers}")
  '';
  # Shared DNS query helper: over TCP sends one A query and prints rcode and
  # answered address; over UDP sends one A query per name argument as given (so
  # a name can carry bytes no resolver library would put in a query) and prints
  # each name with its response code.
  dnsQueryPy = pkgs.writeText "dns-query.py" ''
    import socket, struct, sys

    def encode_query(qid, name):
        labels = [bytes([len(label)]) + label.encode() for label in name.split(".")]
        return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(labels) + b"\x00" + struct.pack("!HH", 1, 1)

    def read_exact(sock, count):
        data = b""
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                raise SystemExit("short dns reply")
            data += chunk
        return data

    mode, names = sys.argv[1], sys.argv[2:]
    if mode == "tcp":
        query = encode_query(0x4242, names[0])
        with socket.create_connection(("169.254.100.1", 53), timeout=10) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            response = read_exact(sock, struct.unpack("!H", read_exact(sock, 2))[0])
        answers = struct.unpack("!H", response[6:8])[0]
        address = socket.inet_ntoa(response[-4:]) if answers else "none"
        print(f"rcode={response[3] & 0xF} address={address}")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(10)
            for name in names:
                sock.sendto(encode_query(0x4343, name), ("169.254.100.1", 53))
                print(f"{name} rcode={sock.recv(4096)[3] & 0xF}")
  '';
  dnsTcpQuery = pkgs.writeShellScriptBin "dns-tcp-query" "exec ${pkgs.python3}/bin/python3 ${dnsQueryPy} tcp \"$@\"";
  dnsUdpQuery = pkgs.writeShellScriptBin "dns-udp-query" "exec ${pkgs.python3}/bin/python3 ${dnsQueryPy} udp \"$@\"";
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };
  echoService = socatAddress: {
    serviceConfig = {
      ExecStart = "${pkgs.socat}/bin/socat ${socatAddress} EXEC:${pkgs.coreutils}/bin/cat";
      Restart = "on-failure";
      User = "sandbox";
    };

    wantedBy = [ "multi-user.target" ];
  };
  # Unparseable datagrams and TCP frames for the forwarder. Prints the replies
  # the datagrams drew and whether the junked connection still answers.
  hostileQueriesPy = pkgs.writeText "hostile-queries.py" ''
    import socket, struct, time

    SERVER = ("169.254.100.1", 53)

    def header(questions):
        return struct.pack("!HHHHHH", 0x6666, 0x0100, questions, 0, 0, 0)

    datagrams = [
        b"",
        b"\x01",
        header(1)[:11],
        header(65535),
        header(1) + b"\xc0\x0c" + struct.pack("!HH", 1, 1),
        header(1) + b"\x3f" + b"a" * 10,
        header(1) + b"\x07example",
        bytes(range(256)) * 200,
        header(1) + b"\xff" * 60000,
    ]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(7)
        for datagram in datagrams:
            sock.sendto(datagram, SERVER)
        replies = []
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            try:
                replies.append(sock.recv(4096).hex())
            except TimeoutError:
                break
        print(f"udp-replies={replies}")

    # A frame length longer than what follows, and half a length prefix.
    for junk in (b"\xff\xff" + b"x" * 10, b"\x00"):
        with socket.create_connection(SERVER, timeout=10) as sock:
            sock.sendall(junk)

    with socket.create_connection(SERVER, timeout=10) as sock:
        sock.sendall(b"\x00\x00" * 200)
        sock.sendall(struct.pack("!H", 5) + b"\xc0" * 5)
        query = header(1) + b"\x06tcp-ok\x04test\x00" + struct.pack("!HH", 1, 1)
        sock.sendall(struct.pack("!H", len(query)) + query)
        reply = sock.makefile("rb").read(6)
        print(f"tcp-after-junk rcode={reply[5] & 0xF}")
  '';
  # `parts` run one after another on one VM boot, in the order given.
  mkCheck =
    name: parts:
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-dns-attribution-${name}";
      nodes.attribution = _: node;
      testScript = preamble + lib.concatMapStrings (part: scenarios.${part} + "\n") parts;
    });
  node = lib.recursiveUpdate baseNode {
    imports = [
      module
      e2e.nfqueueOnly
    ];

    agent-sandbox = {
      enable = true;

      network = {
        enable = true;

        # Allowed destinations the second sandbox reaches while the first
        # sandbox's prompt is pending. `short.test` is allowed by name only.
        declarativeAllow = [
          {
            host = "short.test";
            port = 9701;
          }
          {
            host = "169.254.100.1";
            port = 18084;
          }
          {
            host = "169.254.100.1";
            port = 18086;
          }
        ];

        dnsForwardTarget = "169.254.100.1:5353";

        httpProxy = {
          enable = true;
          caCertificateFile = "${tlsFixture}/ca-cert.pem";
          caPrivateKeyFile = "${tlsFixture}/ca-key.pem";
          upstreamAllowCidrs = [ "169.254.100.1/32" ];
        };
      };

      packages = [
        (mkBash "dns-a-bash" { extraPkgs = sandboxTools; })
        (mkBash "dns-b-bash" { extraPkgs = sandboxTools; })
      ];

      # Pending requests are recorded but no UI is spawned; the scenario
      # answers them with agent-sandbox-approve.
      policy = {
        filesystem.declarativeAllow = e2e.allFiles;
        uiBackend = "none";
      };
    };

    networking.firewall.interfaces.asbx-test-host = {
      allowedTCPPorts = [ 18084 ];
      allowedUDPPorts = [ 18086 ];
    };

    systemd.services = {
      agent-sandbox-vm-dns-upstream = {
        after = [ "agent-sandbox-netns.service" ];
        requires = [ "agent-sandbox-netns.service" ];
        wantedBy = [ "multi-user.target" ];

        serviceConfig = {
          ExecStart = "${pkgs.python3}/bin/python3 ${upstreamScript}";
          Restart = "on-failure";
        };
      };

      agent-sandbox-vm-tcp-18084 = echoService "TCP4-LISTEN:18084,fork,reuseaddr";
      agent-sandbox-vm-udp-18086 = echoService "UDP4-RECVFROM:18086,fork,reuseaddr";
    };

    virtualisation.cores = 4;
  };
  preamble = ''
    import json
    import shlex
    import time

    DECOY = "198.51.100.66"
    DECOY_TCP = "198.51.100.67"
    SHARED = "198.51.100.50"
    approve = "runuser -u sandbox -- agent-sandbox-approve"
    session_env = [
        "XDG_RUNTIME_DIR=/run/user/1000",
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    ]

    start_all()
    attribution.wait_for_unit("multi-user.target")
    for unit in ("dns", "proxy", "proxy-route", "nfq"):
        attribution.wait_for_unit(f"agent-sandbox-{unit}.service", timeout=120)
    for unit in ("policy", "vm-dns-upstream", "vm-tcp-18084", "vm-udp-18086"):
        attribution.wait_for_unit(f"agent-sandbox-{unit}.service")
    attribution.wait_for_open_port(5353, "169.254.100.1")

    # Raw flows are judged per destination in the kernel verdict cache; the
    # shared-IP scenario below is only meaningful with the cache armed.
    attribution.succeed(
        "journalctl --no-pager -b -u agent-sandbox-nfq.service | grep -q 'verdict cache enabled'"
    )


    def sandbox_line(package, session, script):
        # The wrapper takes the session id from the environment, so the
        # scenario knows it before the sandbox starts.
        inner = f"cd /home/user && {shlex.join([package, '-c', script])}"
        return shlex.join([
            "runuser", "-u", "sandbox", "--", "env", *session_env,
            f"AGENT_SANDBOX_SESSION_ID={session}", "sh", "-c", inner,
        ])


    def run_sandbox(package, session, script):
        return attribution.succeed(sandbox_line(package, session, script), timeout=120)


    def start_sandbox(tag, package, session, script):
        # Detached, with the exit status recorded for later.
        inner = f"{sandbox_line(package, session, script)}; echo $? > /tmp/{tag}.status"
        attribution.succeed(shlex.join([
            "sh", "-c",
            f"nohup sh -c {shlex.quote(inner)} </dev/null >/tmp/{tag}.out 2>&1 &",
        ]))


    def exit_status(tag, timeout=60):
        attribution.wait_until_succeeds(f"test -s /tmp/{tag}.status", timeout=timeout)
        return int(attribution.succeed(f"cat /tmp/{tag}.status").strip())
    def journal_count(unit, *filters):
        pipeline = "".join(f" | grep -F {shlex.quote(f)}" for f in filters[:-1])
        return f"journalctl --no-pager -b -u agent-sandbox-{unit}.service{pipeline} | grep -c -F {shlex.quote(filters[-1])}"


    def denied(tag, destination, count=1, timeout=60):
        # A denied raw flow is closed by the proxy after the connection was
        # accepted, so the client exits cleanly; the proxy's denial is the
        # observable.
        exit_status(tag, timeout=timeout)
        check = journal_count("proxy", f"denied by policy destination={destination}")
        attribution.wait_until_succeeds(f'test "$({check})" -ge {count}', timeout=timeout)


    def pending_rows():
        return [
            (fields[0], fields[4])
            for line in attribution.succeed(f"{approve} pending").splitlines()
            if len(fields := line.split("\t")) >= 5 and fields[1] == "network"
        ]


    def wait_for(probe, message, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            value = probe()
            if value is not None:
                return value
            if time.monotonic() > deadline:
                raise Exception(message())
            time.sleep(1)


    def wait_pending(port, timeout=60):
        return wait_for(
            lambda: next((row for row in pending_rows() if row[1].endswith(f":{port}")), None),
            lambda: f"no pending prompt on port {port}; pending: {pending_rows()}",
            timeout=timeout,
        )


    def assert_no_pending(port, settle=4):
        # A flow's later datagrams can reach nfq after its sender has exited
        # and its first datagram was answered. Such a packet has no owner and
        # may not raise a prompt nobody can answer.
        time.sleep(settle)
        rows = [row for row in pending_rows() if row[1].endswith(f":{port}")]
        assert not rows, f"stale prompt left pending for port {port}: {rows}"


    def deny(prompt_id, *scope):
        attribution.succeed(f"{approve} deny {prompt_id} {shlex.join(scope)}")


    def start_observer(session):
        log = f"/tmp/ui-{session}.log"
        attribution.succeed(shlex.join([
            "sh", "-c",
            "nohup runuser -u sandbox -- ${pkgs.python3}/bin/python3 "
            f"${observerScript} {session} {log} </dev/null >/tmp/ui-{session}.err 2>&1 &",
        ]))
        attribution.wait_until_succeeds(f"grep -q '^registered ' {log}")
        return attribution.succeed(f"sed -n 's/^registered //p' {log}").strip()


    def wait_push(session, port, timeout=60):
        def find_push():
            out = attribution.succeed(f"cat /tmp/ui-{session}.log")
            for line in out.splitlines():
                if line.startswith("push "):
                    push = json.loads(line[5:])
                    if push.get("type") == "network_request" and push.get("port") == port:
                        return push
            return None

        return wait_for(
            find_push,
            lambda: f"no UI push for port {port}:\n{attribution.succeed(f'cat /tmp/ui-{session}.log')}",
            timeout=timeout,
        )


    def check_hostile(tag, port, send_cmd, scheme, unit, check_upstream=False):
        HOSTILE = "198.51.100.90"
        names = ["benign-h2.test", "benign-h.test", "evil?.test", "two words.test", "frag#x.test"]
        session = f"dns-{tag}"
        start_observer(session)
        script = "dns-udp-query " + " ".join(shlex.quote(n) for n in names) + "; " + send_cmd(port, HOSTILE)
        start_sandbox(tag, "dns-a-bash", session, script)
        prompt_id, destination = wait_pending(port)
        assert destination == f"benign-h.test:{port}", f"{tag} prompt named {destination!r}"
        push = wait_push(session, port)
        assert push["host"] == "benign-h.test", push
        if scheme == "udp":
            assert push["url"] == f"udp://{HOSTILE}:{port}", push
        else:
            assert push["scheme"] == scheme, push
        assert push["aliases"] == ["benign-h2.test"], push
        if check_upstream:
            for name in names[2:]:
                attribution.succeed(f"grep -qF {shlex.quote('query ' + name)} /var/log/dns-upstream.log")
        extra_files = " /run/agent-sandbox/dns-cache.json" if check_upstream else ""
        extra_units = " -u agent-sandbox-dns.service" if check_upstream else ""
        surfaces = attribution.succeed(
            f"{approve} pending; cat /tmp/ui-{session}.log{extra_files}; "
            f"journalctl --no-pager -b -u agent-sandbox-{unit}.service{extra_units} -u agent-sandbox-policy.service"
        )
        for needle in ("evil?", "two words", "two\\032words", "frag#x"):
            assert needle not in surfaces, f"hostile name fragment {needle!r} reached a surface"
        deny(prompt_id)
        if scheme == "udp":
            udp_denied(tag, "benign-h.test", port)
        else:
            denied(tag, f"{HOSTILE}:{port}")


    def raw_connect(port, address):
        return f"printf raw | socat -T 120 - TCP4:{address}:{port}"


    def raw_udp(port, address):
        # UDP to a port outside the HTTP/3 intercept set takes the nfq
        # transport check even in proxy mode, which is the path that names
        # shared IPs and publishes verdicts.
        return f"printf raw | socat -T 30 - UDP4:{address}:{port}"


    def udp_denied(tag, host, port, count=1, timeout=60):
        exit_status(tag, timeout=timeout)
        check = journal_count("nfq", "reject (policy)", f"host={host} ", f"port={port}")
        attribution.wait_until_succeeds(f'test "$({check})" -ge {count}', timeout=timeout)
  '';
  sandboxTools = commonExtraPkgs ++ [
    dnsTcpQuery
    dnsUdpQuery
    pkgs.getent
    pkgs.python3
  ];
  scenarios = {
    ambiguous = ''
      # A sandbox process that forks while holding an unconnected TCP socket
      # makes the socket's owner ambiguous. nfq rejects such a flow; the
      # reject must reach the client as a reset, once, and not send the packet
      # around the queueing chain again for as long as the ambiguity lasts.
      AMBIGUOUS_SCRIPT = (
          "import os, socket, time\n"
          "sock = socket.socket()\n"
          "sock.settimeout(15)\n"
          "child = os.fork()\n"
          "if child == 0:\n"
          "    time.sleep(60)\n"
          "    os._exit(0)\n"
          "start = time.monotonic()\n"
          "try:\n"
          "    sock.connect(('169.254.100.1', 18084))\n"
          "    outcome = 'connected'\n"
          "except ConnectionRefusedError:\n"
          "    outcome = 'refused'\n"
          "except OSError as error:\n"
          "    outcome = 'other ' + type(error).__name__\n"
          "print('outcome=' + outcome)\n"
          "print('elapsed=%d' % (time.monotonic() - start))\n"
          "os.kill(child, 9)\n"
          "os.waitpid(child, 0)\n"
      )
      # Earlier scenarios on this boot may have logged ambiguity rejects.
      ambiguity_cmd = journal_count("nfq", "rejecting ambiguous socket ownership") + " || true"
      rejects_before = int(attribution.succeed(ambiguity_cmd).strip())
      answer = run_sandbox(
          "dns-a-bash", "dns-ambiguous",
          f"python3 -c {shlex.quote(AMBIGUOUS_SCRIPT)}",
      )
      assert "outcome=refused" in answer, answer
      elapsed = int(answer.split("elapsed=")[1].split()[0])
      assert elapsed < 5, f"ambiguous flow took {elapsed}s to fail: {answer}"
      rejects = int(attribution.succeed(ambiguity_cmd).strip()) - rejects_before
      assert 1 <= rejects <= 3, f"nfq rejected the ambiguous flow {rejects} times"

      # With the second holder gone the same destination works again.
      answer = run_sandbox(
          "dns-a-bash", "dns-ambiguous-after",
          "printf tcp-ok | socat -T 5 - TCP4:169.254.100.1:18084",
      )
      assert "tcp-ok" in answer, answer
    '';

    bypass = ''
      # Only the configured resolver endpoint skips policy. Another resolver
      # on port 53, and the configured address on another port, receive nothing
      # from the sandbox until allowed.
      ROGUE = "198.51.100.53"
      attribution.succeed(f"ip addr add {ROGUE}/32 dev lo")
      attribution.succeed(
          f"systemd-run --unit=rogue-udp ${pkgs.socat}/bin/socat -u "
          f"UDP4-RECV:53,bind={ROGUE} OPEN:/tmp/rogue-udp.log,creat,append"
      )
      attribution.succeed(
          f"systemd-run --unit=rogue-tcp ${pkgs.socat}/bin/socat -u "
          f"TCP4-LISTEN:53,bind={ROGUE},fork,reuseaddr OPEN:/tmp/rogue-tcp.log,creat,append"
      )
      # The listeners work: the host reaches both.
      attribution.wait_until_succeeds(
          f"printf host-udp | ${pkgs.socat}/bin/socat -u - UDP4:{ROGUE}:53 && grep -q host-udp /tmp/rogue-udp.log"
      )
      attribution.wait_until_succeeds(
          f"printf host-tcp | ${pkgs.socat}/bin/socat -u - TCP4:{ROGUE}:53 && grep -q host-tcp /tmp/rogue-tcp.log"
      )

      start_sandbox(
          "rogue-udp", "dns-a-bash", "dns-rogue-udp",
          f"printf sandbox-udp | socat -T 30 - UDP4:{ROGUE}:53",
      )
      prompt_id, destination = wait_pending(53)
      assert destination == f"{ROGUE}:53", destination
      deny(prompt_id)
      udp_denied("rogue-udp", ROGUE, 53)
      assert_no_pending(53)

      # TCP to port 53 elsewhere is never steered to the proxy, so it is
      # dropped outright: no connection and no prompt.
      output = run_sandbox(
          "dns-a-bash", "dns-rogue-tcp",
          f"printf sandbox-tcp | socat -T 5 - TCP4:{ROGUE}:53,connect-timeout=5; echo exit=$?",
      )
      assert "exit=1" in output, output
      attribution.fail("grep -q sandbox- /tmp/rogue-udp.log /tmp/rogue-tcp.log")
      assert_no_pending(53)

      # An approved datagram arrives, so the path itself was open.
      start_sandbox(
          "rogue-ok", "dns-a-bash", "dns-rogue-ok",
          f"printf sandbox-ok | socat -T 5 - UDP4:{ROGUE}:53",
      )
      prompt_id, destination = wait_pending(53)
      attribution.succeed(f"{approve} approve {prompt_id} once")
      attribution.wait_until_succeeds("grep -q sandbox-ok /tmp/rogue-udp.log", timeout=30)
      exit_status("rogue-ok")
      attribution.succeed(f"systemctl stop rogue-udp rogue-tcp; ip addr del {ROGUE}/32 dev lo")

      # Ports other than 53 on the configured address reach the host's loopback
      # once allowed, and only then.
      attribution.succeed(
          "systemd-run --unit=port-udp ${pkgs.socat}/bin/socat -u "
          "UDP4-RECV:5454,bind=127.0.0.1 OPEN:/tmp/port-udp.log,creat,append"
      )
      attribution.succeed(
          "systemd-run --unit=port-tcp ${pkgs.socat}/bin/socat -u "
          "TCP4-LISTEN:5454,bind=127.0.0.1,fork,reuseaddr OPEN:/tmp/port-tcp.log,creat,append"
      )
      attribution.wait_until_succeeds("ss -Huln | grep -F 127.0.0.1:5454 && ss -Htln | grep -F 127.0.0.1:5454")

      start_sandbox(
          "port-udp", "dns-a-bash", "dns-port-udp",
          "dns-udp-query tcp-ok.test; printf sandbox-udp | socat -T 30 - UDP4:169.254.100.1:5454",
      )
      prompt_id, destination = wait_pending(5454)
      assert destination == "169.254.100.1:5454", destination
      # The query to the configured endpoint was answered without a prompt.
      attribution.succeed("grep -qx 'tcp-ok.test rcode=0' /tmp/port-udp.out")
      deny(prompt_id)
      udp_denied("port-udp", "169.254.100.1", 5454)
      assert_no_pending(5454)

      start_sandbox(
          "port-tcp", "dns-a-bash", "dns-port-tcp",
          "printf sandbox-tcp | socat -T 30 - TCP4:169.254.100.1:5454",
      )
      prompt_id, destination = wait_pending(5454)
      assert destination == "169.254.100.1:5454", destination
      deny(prompt_id)
      denied("port-tcp", "169.254.100.1:5454")
      attribution.fail("grep -q sandbox- /tmp/port-udp.log /tmp/port-tcp.log")

      start_sandbox(
          "port-ok", "dns-a-bash", "dns-port-ok",
          "printf sandbox-ok | socat -T 5 - UDP4:169.254.100.1:5454",
      )
      prompt_id, destination = wait_pending(5454)
      attribution.succeed(f"{approve} approve {prompt_id} once")
      attribution.wait_until_succeeds("grep -q sandbox-ok /tmp/port-udp.log", timeout=30)
      exit_status("port-ok")
      attribution.succeed("systemctl stop port-udp port-tcp")
    '';

    cross = ''
      # One sandbox's resolutions do not change the name another sandbox's raw
      # prompt shows. The first sandbox is attributed to x-a.test by its first
      # flow; the second resolves x-b.test, the newest name for the address,
      # while the first waits. Each prompt names the sandbox's own resolution.
      CROSS = "198.51.100.95"
      start_observer("dns-cross-a")
      cross_a_script = (
          "dns-udp-query x-a.test; " + raw_udp(9403, CROSS)
          + "; sleep 30; " + raw_udp(9405, CROSS)
      )
      start_sandbox("cross-a", "dns-a-bash", "dns-cross-a", cross_a_script)
      prompt_id, destination = wait_pending(9403)
      assert destination == "x-a.test:9403", destination
      deny(prompt_id)

      start_sandbox(
          "cross-b", "dns-b-bash", "dns-cross-b",
          "dns-udp-query x-b.test; " + raw_udp(9404, CROSS),
      )
      prompt_id, destination = wait_pending(9404)
      assert destination == "x-b.test:9404", destination
      deny(prompt_id)
      udp_denied("cross-b", "x-b.test", 9404)

      prompt_id, destination = wait_pending(9405, timeout=90)
      assert destination == "x-a.test:9405", f"first sandbox's prompt named {destination!r}"
      push = wait_push("dns-cross-a", 9405)
      assert push["host"] == "x-a.test", push
      assert push["aliases"] == ["x-b.test"], push
      deny(prompt_id)
      udp_denied("cross-a", "x-a.test", 9405)
      assert_no_pending(9405)
    '';

    expiry = ''
      # A rule naming a host allows its address only while the DNS answer is
      # live, and only while that is the name the address is known by.
      NAMED = "198.51.100.120"
      attribution.succeed(f"ip addr add {NAMED}/32 dev lo")
      attribution.succeed(
          f"systemd-run --unit=named-echo ${pkgs.socat}/bin/socat UDP4-RECVFROM:9701,bind={NAMED},fork EXEC:${pkgs.coreutils}/bin/cat"
      )
      attribution.wait_until_succeeds(f"ss -Huln | grep -F {NAMED}:9701")

      # short.test has a TTL of six seconds.
      start_sandbox(
          "expiry", "dns-a-bash", "dns-expiry",
          "getent ahostsv4 short.test >/dev/null; "
          f'echo "first=$(printf named | socat -t 3 - UDP4:{NAMED}:9701)"; '
          f"sleep 9; printf expired | socat -T 30 - UDP4:{NAMED}:9701",
      )
      prompt_id, destination = wait_pending(9701)
      assert destination == f"{NAMED}:9701", f"expired mapping still named the flow {destination!r}"
      attribution.succeed("grep -qx first=named /tmp/expiry.out")
      deny(prompt_id)
      udp_denied("expiry", NAMED, 9701)
      attribution.fail("grep -q expired /tmp/expiry.out")
      assert_no_pending(9701)

      # A second name now answers with the same address: the allow for the
      # first name does not cover a sandbox that resolved the second last.
      start_sandbox(
          "remap", "dns-b-bash", "dns-remap",
          "getent ahostsv4 short.test >/dev/null; getent ahostsv4 short-other.test >/dev/null; "
          f"printf remapped | socat -T 30 - UDP4:{NAMED}:9701",
      )
      prompt_id, destination = wait_pending(9701)
      assert destination == "short-other.test:9701", destination
      deny(prompt_id)
      udp_denied("remap", "short-other.test", 9701)
      attribution.fail("grep -q remapped /tmp/remap.out")
      attribution.succeed(f"systemctl stop named-echo; ip addr del {NAMED}/32 dev lo")
    '';

    forged = ''
      # Forged upstream replies. The upstream sends a reply with a wrong
      # transaction ID and one with a wrong question, both mapping the name to
      # the decoy, before the real answer.
      answer = run_sandbox("dns-a-bash", "dns-forged", "getent ahostsv4 forged.test")
      assert "198.51.100.10" in answer, answer
      assert DECOY not in answer, answer
      attribution.succeed("grep -q '^forged-udp ' /var/log/dns-upstream.log")

      # The decoy was never attributed: a raw flow to it names the bare IP.
      start_sandbox("decoy", "dns-a-bash", "dns-forged-decoy", raw_connect(9101, DECOY))
      prompt_id, destination = wait_pending(9101)
      assert destination == f"{DECOY}:9101", f"decoy prompt named {destination!r}"
      deny(prompt_id)
      denied("decoy", f"{DECOY}:9101")

      # Positive control: the real answer is attributed to the queried name.
      start_sandbox("real", "dns-a-bash", "dns-forged-real", raw_connect(9102, "198.51.100.10"))
      prompt_id, destination = wait_pending(9102)
      assert destination == "forged.test:9102", f"real-IP prompt named {destination!r}"
      deny(prompt_id)
      denied("real", "198.51.100.10:9102")
    '';

    forged-tcp = ''
      # Over TCP the forwarder takes the first reply: a forged one fails the
      # lookup instead of reaching the client, and nothing is attributed.
      answer = run_sandbox("dns-a-bash", "dns-forged-tcp", "dns-tcp-query tcp-forged.test")
      assert "rcode=2 address=none" in answer, answer
      attribution.succeed("grep -q '^forged-tcp ' /var/log/dns-upstream.log")
      answer = run_sandbox("dns-a-bash", "dns-tcp-ok", "dns-tcp-query tcp-ok.test")
      assert "rcode=0 address=198.51.100.11" in answer, answer
      start_sandbox("decoy-tcp", "dns-a-bash", "dns-forged-decoy-tcp", raw_connect(9103, DECOY_TCP))
      prompt_id, destination = wait_pending(9103)
      assert destination == f"{DECOY_TCP}:9103", f"tcp decoy prompt named {destination!r}"
      deny(prompt_id)
      denied("decoy-tcp", f"{DECOY_TCP}:9103")
    '';

    hostile = ''
      # Hostile names. A sandbox can query names no resolver library sends and
      # an attacker-run zone answers them. None may reach the cache, a prompt,
      # the pending list or a daemon log; the valid names on the same address
      # still do.
      check_hostile("hostile", 9401, raw_udp, "udp", "nfq", check_upstream=True)
    '';

    many = ''
      # Many names for one address. The cache file keeps 16 and a prompt shows
      # at most 8 other names.
      MANY = "198.51.100.91"
      many_names = [f"many-{index}.test" for index in range(60)]
      start_observer("dns-many")
      many_script = "dns-udp-query " + " ".join(many_names) + "; " + raw_udp(9402, MANY)
      start_sandbox("many", "dns-a-bash", "dns-many", many_script)
      prompt_id, destination = wait_pending(9402)
      assert destination == "many-59.test:9402", destination
      push = wait_push("dns-many", 9402)
      aliases = push["aliases"]
      assert aliases == [f"many-{index}.test" for index in range(58, 50, -1)], aliases
      cached = int(attribution.succeed(
          f"${pkgs.jq}/bin/jq '.entries[\"{MANY}\"] | length' /run/agent-sandbox/dns-cache.json"
      ))
      assert cached == 16, f"cache file holds {cached} names for one address"
      deny(prompt_id)
      udp_denied("many", "many-59.test", 9402)
    '';

    multi = ''
      # One answer with several records. All its addresses are attributed to the
      # queried name, so a raw flow to the last one is asked about by that name.
      start_observer("dns-multi")
      multi_script = "dns-udp-query multi.test; " + raw_udp(9601, "198.51.100.103")
      start_sandbox("multi", "dns-a-bash", "dns-multi", multi_script)
      prompt_id, destination = wait_pending(9601)
      assert destination == "multi.test:9601", destination
      cached = attribution.succeed(
          "${pkgs.jq}/bin/jq -r '.entries | keys[]' /run/agent-sandbox/dns-cache.json"
      )
      for address in ("198.51.100.101", "198.51.100.102", "198.51.100.103"):
          assert address in cached.split(), f"{address} missing from the cache file: {cached}"
      deny(prompt_id)
      udp_denied("multi", "multi.test", 9601)
    '';

    outage = ''
      # A stalled or stopped upstream yields SERVFAIL within the forwarder's
      # five second timeout, over UDP and TCP, and lookups work again after.
      def timed_lookup(tag, lookup):
          output = run_sandbox(
              "dns-a-bash", tag,
              f"start=$(date +%s); {lookup}; echo elapsed=$(( $(date +%s) - start ))",
          )
          return output, int(output.split("elapsed=")[1].split()[0])

      output, _ = timed_lookup("dns-before-outage", "dns-udp-query tcp-ok.test")
      assert "tcp-ok.test rcode=0" in output, output

      output, elapsed = timed_lookup("dns-stall-udp", "dns-udp-query stall.test")
      assert "stall.test rcode=2" in output, output
      assert 4 <= elapsed <= 8, f"stalled udp lookup took {elapsed}s"
      output, elapsed = timed_lookup("dns-stall-tcp", "dns-tcp-query stall.test")
      assert "rcode=2 address=none" in output, output
      assert 4 <= elapsed <= 8, f"stalled tcp lookup took {elapsed}s"

      attribution.succeed("systemctl stop agent-sandbox-vm-dns-upstream.service")
      output, elapsed = timed_lookup("dns-down", "dns-udp-query tcp-ok.test; dns-tcp-query tcp-ok.test")
      assert "tcp-ok.test rcode=2" in output and "rcode=2 address=none" in output, output
      assert elapsed <= 12, f"lookups with the upstream down took {elapsed}s"

      attribution.succeed("systemctl start agent-sandbox-vm-dns-upstream.service")
      attribution.wait_for_open_port(5353, "169.254.100.1")
      output, _ = timed_lookup("dns-after-outage", "dns-udp-query tcp-ok.test")
      assert "tcp-ok.test rcode=0" in output, output
    '';

    rawtcp = ''
      # Raw TCP in proxy mode goes through the proxy, not the NFQUEUE transport
      # check. Its prompt still names the host the DNS cache gave the address
      # and lists the other names the address is known by. The sandbox also
      # resolves three names no hostname can be spelled as; none may appear.
      check_hostile("rawtcp", 9501, raw_connect, "tcp", "proxy")
    '';

    sched = ''
      # NFQUEUE keeps judging other flows while one waits on a prompt. The
      # first sandbox holds an unlisted UDP flow pending; the second sandbox
      # resolves a name and opens allowed TCP and UDP flows meanwhile.
      start_sandbox(
          "sched-a", "dns-a-bash", "dns-sched-a",
          "printf pending | socat -T 120 - UDP4:198.51.100.77:9999",
      )
      held_id, destination = wait_pending(9999)
      assert destination == "198.51.100.77:9999", destination

      run_sandbox(
          "dns-b-bash", "dns-sched-b",
          "timeout 10 getent ahostsv4 probe.test | grep -q 198.51.100.200"
          " && printf tcp-ok | timeout 10 socat -T 5 - TCP4:169.254.100.1:18084 | grep -q tcp-ok"
          " && printf udp-ok | timeout 10 socat -T 5 - UDP4:169.254.100.1:18086 | grep -q udp-ok",
      )

      assert (held_id, "198.51.100.77:9999") in pending_rows(), pending_rows()
      attribution.succeed("test ! -e /tmp/sched-a.status")
      deny(held_id)
      exit_status("sched-a")
    '';

    shared = ''
      # Two names share one IP. A raw flow to it is judged under one of the
      # names, and the prompt carries the destination IP and the other name.
      shared_script = (
          "getent ahostsv4 shared-a.test >/dev/null; "
          "getent ahostsv4 shared-b.test >/dev/null; "
          + raw_udp(9201, SHARED)
      )
      start_observer("dns-shared")
      start_sandbox("shared", "dns-a-bash", "dns-shared", shared_script)
      prompt_id, destination = wait_pending(9201)
      chosen = destination.rsplit(":", 1)[0]
      assert chosen in ("shared-a.test", "shared-b.test"), f"shared-IP prompt named {destination!r}"
      other = ({"shared-a.test", "shared-b.test"} - {chosen}).pop()
      push = wait_push("dns-shared", 9201)
      assert push["host"] == chosen, f"push host {push['host']!r}, pending host {chosen!r}: {push}"
      assert push["url"] == f"udp://{SHARED}:9201", push
      assert push["aliases"] == [other], f"want [{other!r}]: {push}"
      deny(prompt_id)
      udp_denied("shared", chosen, 9201)
    '';

    verdict = ''
      # A verdict decided for one name is not replayed for another name on the
      # same IP and port. The second sandbox is attributed to shared-a.test by
      # a flow on another port while shared-a.test is the newest name; the
      # first sandbox then resolves shared-b.test last and is denied for the
      # session. The second sandbox then connects right after that denial and
      # must still be asked: the denial stands neither in the kernel reject nor
      # in a cached verdict for another sandbox.
      session_a_ui = start_observer("dns-deny-a")
      primed_script = (
          "getent ahostsv4 shared-b.test >/dev/null; "
          "getent ahostsv4 shared-a.test >/dev/null; "
          + raw_udp(9301, SHARED)
          + "; "
          + raw_udp(9302, SHARED)
      )
      start_sandbox("deny-b", "dns-b-bash", "dns-deny-b", primed_script)
      primed_id, destination = wait_pending(9301)
      assert destination == "shared-a.test:9301", f"sandbox B first prompt named {destination!r}"

      denied_script = (
          "getent ahostsv4 shared-a.test >/dev/null; "
          "getent ahostsv4 shared-b.test >/dev/null; "
          + raw_udp(9302, SHARED)
      )
      start_sandbox("deny-a", "dns-a-bash", "dns-deny-a", denied_script)
      denied_id, destination = wait_pending(9302)
      assert destination == "shared-b.test:9302", f"sandbox A prompt named {destination!r}"
      deny(denied_id, "session", "--session-id", session_a_ui)
      udp_denied("deny-a", "shared-b.test", 9302)
      assert_no_pending(9302)

      deny(primed_id)
      prompt_id, destination = wait_pending(9302, timeout=30)
      assert destination == "shared-a.test:9302", f"sandbox B second prompt named {destination!r}"
      deny(prompt_id)
      udp_denied("deny-b", "shared-a.test", 9302)
    '';

    wire = ''
      # Malformed queries from a sandbox get no answer and are not forwarded;
      # malformed upstream replies become SERVFAIL and attribute nothing. No
      # daemon restarts.
      def daemon_state():
          return [
              attribution.succeed(f"systemctl show -p MainPID -p NRestarts agent-sandbox-{unit}.service")
              for unit in ("dns", "nfq", "policy", "proxy")
          ]

      def upstream_queries():
          return attribution.succeed("grep '^query ' /var/log/dns-upstream.log || true").splitlines()

      before = daemon_state()
      seen = len(upstream_queries())
      output = run_sandbox("dns-a-bash", "dns-wire", "python3 ${hostileQueriesPy}")
      assert "udp-replies=[]" in output, output
      # The connection that carried zero-length and unparseable frames still
      # answers a good query.
      assert "tcp-after-junk rcode=0" in output, output
      output = run_sandbox("dns-a-bash", "dns-wire-ok", "dns-udp-query tcp-ok.test")
      assert "tcp-ok.test rcode=0" in output, output
      forwarded = upstream_queries()[seen:]
      assert forwarded == ["query tcp-ok.test"] * 2, f"malformed queries reached the upstream: {forwarded}"

      output = run_sandbox("dns-a-bash", "dns-bad-replies", "python3 ${badRepliesPy}; dns-tcp-query loop.test")
      for name in ("garbage.test", "loop.test", "cut.test", "overcount.test"):
          assert f"{name} rcode=2 answers=0" in output, output
          attribution.succeed(f"grep -qx 'query {name}' /var/log/dns-upstream.log")
      assert "rcode=2 address=none" in output, output
      output = run_sandbox("dns-a-bash", "dns-good-reply", "dns-udp-query wellformed.test")
      assert "wellformed.test rcode=0" in output, output
      cache = attribution.succeed("cat /run/agent-sandbox/dns-cache.json")
      assert "198.51.100.131" in cache, cache
      assert "198.51.100.130" not in cache, cache

      after = daemon_state()
      assert after == before, f"a daemon restarted: {before} -> {after}"
    '';

  };
  # DNS upstream behind the forwarder. Answers are fixed per name; two names
  # share one address, and the forged names make it send datagrams the
  # forwarder must ignore before the real answer.
  upstreamScript = pkgs.writeText "agent-sandbox-vm-dns-upstream.py" ''
    import socket
    import struct
    import threading
    import time

    ADDRESS = ("169.254.100.1", 5353)
    LOG = "/var/log/dns-upstream.log"
    DECOY = "198.51.100.66"
    DECOY_TCP = "198.51.100.67"
    ANSWERS = {
        "forged.test": "198.51.100.10",
        "tcp-forged.test": "198.51.100.12",
        "tcp-ok.test": "198.51.100.11",
        "shared-a.test": "198.51.100.50",
        "shared-b.test": "198.51.100.50",
        "probe.test": "198.51.100.200",
        "evil?.test": "198.51.100.90",
        "two words.test": "198.51.100.90",
        "frag#x.test": "198.51.100.90",
        "benign-h2.test": "198.51.100.90",
        "benign-h.test": "198.51.100.90",
        "x-a.test": "198.51.100.95",
        "x-b.test": "198.51.100.95",
        "multi.test": ["198.51.100.101", "198.51.100.102", "198.51.100.103"],
        "short.test": "198.51.100.120",
        "short-other.test": "198.51.100.120",
        "wellformed.test": "198.51.100.131",
    }


    def encode_name(name):
        labels = [bytes([len(label)]) + label.encode() for label in name.split(".")]
        return b"".join(labels) + b"\x00"


    OTHER_QUESTION = encode_name("other.test") + struct.pack("!HH", 1, 1)


    def log(event):
        with open(LOG, "a") as handle:
            handle.write(event + "\n")


    def parse(data):
        index = 12
        labels = []
        while data[index]:
            length = data[index]
            labels.append(data[index + 1 : index + 1 + length].decode())
            index += length + 1
        qtype = struct.unpack("!H", data[index + 1 : index + 3])[0]
        query_id = struct.unpack("!H", data[:2])[0]
        return query_id, ".".join(labels), qtype, data[12 : index + 5]


    def reply(query_id, question, addresses, ttl=300):
        if isinstance(addresses, str):
            addresses = [addresses]
        answer = b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(address)
            for address in addresses or []
        )
        header = struct.pack("!HHHHHH", query_id, 0x8180, 1, len(addresses or []), 0, 0)
        return header + question + answer


    def malformed(name, query_id, question):
        # The header and question answer the query; the record does not parse.
        header = struct.pack("!HHHHHH", query_id, 0x8180, 1, 1, 0, 0) + question
        record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton("198.51.100.130")
        if name == "garbage.test":
            return header + b"\xff" * 40
        if name == "loop.test":
            return header + struct.pack("!H", 0xC000 | len(header)) + record[2:]
        if name == "cut.test":
            return header + record[:-2]
        return struct.pack("!HHHHHH", query_id, 0x8180, 1, 5, 0, 0) + question + record


    def replies(data, tcp):
        query_id, name, qtype, question = parse(data)
        address = ANSWERS.get(name) if qtype == 1 else None
        if name.startswith("many-") and name.endswith(".test") and qtype == 1:
            address = "198.51.100.91"
        log("query " + name)
        if name == "stall.test":
            return []
        if name in ("garbage.test", "loop.test", "cut.test", "overcount.test"):
            return [malformed(name, query_id, question)]
        if name == "forged.test" and qtype == 1 and not tcp:
            log("forged-udp " + name)
            return [
                reply(query_id ^ 0xFFFF, question, DECOY),
                reply(query_id, OTHER_QUESTION, DECOY),
                reply(query_id, question, address),
            ]
        if name == "tcp-forged.test" and qtype == 1 and tcp:
            log("forged-tcp " + name)
            return [reply(query_id ^ 0xFFFF, question, DECOY_TCP)]
        return [reply(query_id, question, address, 6 if name == "short.test" else 300)]


    def read_exact(conn, count):
        data = b""
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if not chunk:
                return None
            data += chunk
        return data


    def handle_tcp(conn):
        with conn:
            while True:
                header = read_exact(conn, 2)
                if header is None:
                    return
                data = read_exact(conn, struct.unpack("!H", header)[0])
                if data is None:
                    return
                for message in replies(data, True):
                    conn.sendall(struct.pack("!H", len(message)) + message)


    def serve_tcp(listener):
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()


    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.bind(ADDRESS)

    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(ADDRESS)
    tcp.listen(16)
    threading.Thread(target=serve_tcp, args=(tcp,), daemon=True).start()

    while True:
        data, peer = udp.recvfrom(4096)
        for message in replies(data, False):
            udp.sendto(message, peer)
            time.sleep(0.05)
  '';

in
{
  e2e-dns-attribution-bounds = mkCheck "bounds" [
    "expiry"
    "bypass"
    "wire"
    "outage"
  ];

  e2e-dns-attribution-flows = mkCheck "flows" [
    "cross"
    "verdict"
    "sched"
    "ambiguous"
  ];

  e2e-dns-attribution-names = mkCheck "names" [
    "forged"
    "forged-tcp"
    "shared"
    "hostile"
    "many"
    "multi"
    "rawtcp"
  ];
}
