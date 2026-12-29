{
  lib,
  pkgs,
  self,
}:
let
  benchmark = pkgs.writeText "benchmark.c" ''
    #include <arpa/inet.h>
    #include <errno.h>
    #include <fcntl.h>
    #include <stdio.h>
    int main(void) {
      if (open("/tmp/remote-deny", O_RDONLY) != -1 || errno != EACCES) return 1;
      int fd = socket(AF_INET, SOCK_STREAM, 0);
      struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(19124),
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      if (fd < 0 || connect(fd, (void*)&addr, sizeof addr) != -1 || errno != EACCES) return 2;
      puts("benchmark ran");
      return 0;
    }
  '';
  # A close-delimited response larger than any buffer on the way.
  bigOrigin = pkgs.writeText "big-origin.py" ''
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"a" * (1 << 20))
    ThreadingHTTPServer(("127.0.0.3", 18081), Handler).serve_forever()
  '';
  brokerSocket = "/run/user/1000/agent-sandbox-ssh/remote.sock";
  cases = pkgs.writeText "remote-cases.py" ''
    import ctypes, errno, http.client, os, signal, socket, subprocess, sys, threading, time
    from pathlib import Path

    def denied(fn, why, expected=errno.EACCES):
        try:
            fn()
        except OSError as error:
            assert error.errno == expected, (why, error)
            return
        raise AssertionError(why)

    def dns_query(name):
        labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
        return b"\xbe\xef\x01\0\0\x01\0\0\0\0\0\0" + labels + b"\0\0\x01\0\x01"

    def resolver():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("127.0.0.1", 53))
        return sock

    def echo(address, payload):
        with socket.create_connection(address, timeout=60) as sock:
            sock.sendall(payload)
            assert sock.recv(len(payload)) == payload

    def full_socketpair():
        left, right = socket.socketpair()
        left.setblocking(False)
        try:
            while True:
                left.send(b"x" * 65536)
        except BlockingIOError:
            pass
        left.setblocking(True)
        return left, right

    def home():
        for name in [".ssh/authorized_keys", ".bashrc"]:
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            denied(lambda: os.open(Path.home() / name, flags, 0o600), name + " written")

    def gitconfig():
        git = "${lib.getExe pkgs.gitMinimal}"
        assert subprocess.check_output([git, "config", "--global", "user.name"]) == b"remote-user\n"
        subprocess.run([git, "init", "-q", "/tmp/repo"], check=True)
        subprocess.run([git, "-C", "/tmp/repo", "commit", "-q", "--allow-empty", "-m", "x"], check=True)
        subprocess.run([Path.home() / "bin/tool"], check=True)
        for name in [".gitconfig", "bin/tool"]:
            denied(lambda: os.open(Path.home() / name, os.O_WRONLY | os.O_APPEND), name + " written")

    def sleeper():
        class Alarm(Exception):
            pass
        def ring(*_):
            raise Alarm
        signal.signal(signal.SIGALRM, ring)
        signal.alarm(1)
        started = time.monotonic()
        try:
            time.sleep(30)
        except Alarm:
            pass
        assert time.monotonic() - started < 5, "handled signal waited for the sleep"

    def rename():
        denied(lambda: os.rename("/tmp/sv/secret", "/tmp/sv/stolen"), "read-denied file renamed")

    def interp():
        subprocess.run(["/tmp/sv/interp-allowed"], check=True)
        try:
            status = subprocess.run(["/tmp/sv/interp-denied"]).returncode
        except PermissionError:
            status = 126
        assert status != 0, "denied ELF interpreter ran"

    def shebang():
        assert subprocess.check_output(["/tmp/sv/outer"]) == b"nested\n"

    def sctp():
        sctp = lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
        denied(sctp, "SCTP socket created", errno.EAFNOSUPPORT)

    def x32():
        getpid = "import ctypes; ctypes.CDLL(None).syscall(ctypes.c_long(0x40000000 | 39))"
        status = subprocess.run([sys.executable, "-I", "-c", getpid]).returncode
        assert status == -signal.SIGSYS, ("x32 syscall survived", status)

    def umask():
        os.umask(0o077)
        Path("/tmp/sv/private").write_text("x")
        os.mkdir("/tmp/sv/private-dir")
        assert os.stat("/tmp/sv/private").st_mode & 0o777 == 0o600
        assert os.stat("/tmp/sv/private-dir").st_mode & 0o777 == 0o700

    def chmod():
        path = "/tmp/sv/bits"
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        denied(lambda: os.chmod(path, 0o644), "chmod added read bits", errno.EPERM)
        os.chmod(path, 0o400)

    def int_args():
        os.chdir("/tmp/sv")
        libc = ctypes.CDLL(None, use_errno=True)
        # openat with the kernel's 32-bit AT_FDCWD and -1 in a 64-bit register.
        openat = ctypes.c_long(257)
        fd = libc.syscall(openat, ctypes.c_long(0xffffff9c), b"secret-free", os.O_RDONLY)
        assert fd >= 0, ("AT_FDCWD", ctypes.get_errno())
        fd = libc.syscall(openat, ctypes.c_long(0xffffffff), b"secret-free", os.O_RDONLY)
        assert fd == -1 and ctypes.get_errno() == errno.EBADF, ("dirfd -1", fd, ctypes.get_errno())

    def fifo():
        denied(lambda: os.open("/tmp/sv/fifo", os.O_RDONLY), "FIFO opened")

    def recv():
        sock = resolver()
        sock.send(dns_query("echo.remote.test"))
        sock.recv(512)
        threading.Thread(target=lambda: sock.recv(512), daemon=True).start()
        time.sleep(1)
        started = time.monotonic()
        Path("/etc/hosts").read_text()
        assert time.monotonic() - started < 3, "a waiting receive stalled the session"

    def sendmsg():
        left, right = full_socketpair()
        sent = []
        sender = threading.Thread(target=lambda: sent.append(left.sendmsg([b"y" * 65536])), daemon=True)
        sender.start()
        time.sleep(1)
        started = time.monotonic()
        Path("/etc/hosts").read_text()
        assert time.monotonic() - started < 3, "a blocked send stalled the session"
        while sender.is_alive():
            right.recv(65536)
        assert sent == [65536], sent

    def interrupted():
        class Alarm(Exception):
            pass
        def ring(*_):
            raise Alarm
        signal.signal(signal.SIGALRM, ring)
        left, _right = full_socketpair()
        signal.alarm(1)
        started = time.monotonic()
        try:
            left.sendmsg([b"y" * 65536])
        except Alarm:
            pass
        else:
            raise AssertionError("sendmsg finished")
        assert time.monotonic() - started < 5, "sendmsg held back a signal"

    def naming():
        sock = resolver()
        sock.send(dns_query("slow.remote.test"))
        assert sock.recv(512)[-4:] == socket.inet_aton("127.0.0.6")
        echo(("127.0.0.6", 19123), b"named")

    def names():
        for index in range(10):
            found = socket.getaddrinfo(f"n{index}.many.remote.test", 19123, socket.AF_INET, socket.SOCK_STREAM)
            assert found[0][4][0] == "127.0.0.9"
        echo(("127.0.0.9", 19123), b"many")
        denied(lambda: socket.create_connection(("127.0.0.9", 19199), timeout=10), "a name deny was forgotten")

    def refresh():
        live = Path("/tmp/sv/live")
        live.read_text()
        Path("/tmp/sv/read").touch()
        while not Path("/tmp/sv/changed").exists():
            time.sleep(0.05)
        denied(live.read_text, "a cached allow outlived the policy")

    def rejected():
        started = time.monotonic()
        denied(Path("/var/tmp/ask-rejected").read_text, "a rejected file was read")
        assert time.monotonic() - started >= 1, "approval wait hidden from the command clock"

    def freeze():
        round_ = sys.argv[2]
        socket.getaddrinfo("h3-allowed.test", 80, socket.AF_INET, socket.SOCK_STREAM)
        with socket.create_connection(("127.0.0.3", 80)) as sock:
            request = f"GET /prompted-{round_} HTTP/1.1\r\nHost: h3-allowed.test\r\n\r\n"
            sock.sendall(request.encode())
            for index in range(4):
                assert Path(f"/var/tmp/ask-{index}").read_text() == "x\n"
            status = sock.makefile("rb").readline().split()
        # Refused without a prompt. The `big` case covers response bodies.
        assert status[1:2] != [b"403"], status

    def big():
        socket.getaddrinfo("h3-allowed.test", 18081, socket.AF_INET, socket.SOCK_STREAM)
        with socket.create_connection(("127.0.0.3", 18081), timeout=30) as sock:
            sock.sendall(b"GET /big HTTP/1.1\r\nHost: h3-allowed.test:18081\r\nConnection: close\r\n\r\n")
            response = http.client.HTTPResponse(sock)
            response.begin()
            body = response.read()
        assert response.status == 200 and len(body) == 1 << 20, (response.status, len(body))

    def quic(address, family, count):
        socket.getaddrinfo("h3-allowed.test", 443, family, socket.SOCK_STREAM)
        command = ["${curl}", "-q", "--http3-only", "--resolve", "h3-allowed.test:443:" + address, "-sS", "--max-time", "10",
                   "-o", "/dev/null", "-w", "%{http_version} %{http_code}", "https://h3-allowed.test/permitted"]
        for attempt in range(count):
            result = subprocess.run(command, capture_output=True)
            assert result.stdout == b"3 200", (attempt, result.stdout, result.stderr)

    def h3_denied():
        socket.getaddrinfo("h3-allowed.test", 8443, socket.AF_INET, socket.SOCK_STREAM)
        # A connection the proxy does not inspect has to show its status too:
        # -k for the origin's certificate, and a ClientHello that fits one
        # datagram, since a direct socket refuses segmentation offload.
        result = subprocess.run(["${curl}", "-q", "-k", "--curves", "X25519", "--http3-only", "--resolve", "h3-allowed.test:8443:127.0.0.3", "-sS", "--max-time", "10",
                                 "-o", "/dev/null", "-w", "%{http_code}", "https://h3-allowed.test:8443/denied"], capture_output=True)
        assert result.stdout == b"403", result

    def session_deny():
        path = Path("/var/tmp/prefix/file")
        assert path.read_text() == "a\n"
        denied(lambda: path.open("r+"), "a denied write open")
        denied(path.read_text, "a session deny left the file readable unasked")

    def quic_ipv6():
        quic("[::1]", socket.AF_INET6, 1)

    def quic_repeated():
        quic("127.0.0.3", socket.AF_INET, 150)

    globals()[sys.argv[1]]()
  '';
  curl = lib.getExe (pkgs.curl.override { http3Support = true; });
  custodyProbe = pkgs.writeText "custody-probe.py" ''
    import socket
    for host in ('127.0.0.1', '169.254.100.1'):
        try:
            s = socket.create_connection((host, 22), timeout=2)
        except OSError:
            continue
        s.close()
        raise SystemExit(f'custody bypass on {host}:22')
  '';
  descriptorFlood = pkgs.writeText "descriptor-flood.py" ''
    import socket
    for _ in range(20):
        sock = socket.socket(socket.AF_UNIX)
        sock.connect("${brokerSocket}")
        socket.send_fds(sock, [b"x"], [0] * 20)
        try:
            while sock.recv(4096):
                pass
        except ConnectionResetError:
            pass
        sock.close()
  '';
  devRule = access: path: {
    inherit access path;
    kind = "device";
  };
  deviceRules = [
    (devRule "open_read_write" "/dev/null")
    (devRule "open_read" "/dev/urand?m")
    (devRule "open_read_write" "/dev/pts/ptmx")
    (devRule "open_read_write" "/dev/ptmx")
    (devRule "open_read_write" "/dev/full")
  ];
  directRule = host: port: { inherit host port; };
  e2e = import ./_common.nix { inherit lib pkgs self; };
  fsRule = access: path: { inherit access path; };
  h3Origin =
    address: port: log:
    service "${e2e.sandboxPkg}/bin/h3-origin --address ${address} --port ${toString port} --certificate ${e2e.tlsFixture}/server-cert.pem --private-key ${e2e.tlsFixture}/server-key.pem --log /var/log/${log}";
  hostsHome = "/srv/cluster/alice";
  httpRule = methods: url: { inherit methods url; };
  interpreted =
    loader:
    pkgs.runCommandCC "interpreted-by-${loader}" { } ''
      echo 'int main(void) { return 0; }' > main.c
      $CC main.c -o $out -Wl,--dynamic-linker=/tmp/sv/${loader}
    '';
  lineFlood = pkgs.writeText "line-flood.py" ''
    import socket
    sock = socket.socket(socket.AF_UNIX)
    sock.connect("${brokerSocket}")
    socket.send_fds(sock, [b"\0"], [0, 1, 2])
    sent = 0
    try:
        while sent < 1 << 26:
            sent += sock.send(b"a" * 65536)
    except OSError:
        pass
    assert sent < 1 << 24, ("request line read without bound", sent)
  '';
  mkCheck =
    group: names:
    let
      node = builtins.head used;
      used = lib.unique (map (name: parts.${name}.node) names);
    in
    assert lib.length used == 1;
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-remote-${group}";
      nodes.machine = nodes.${node};

      testScript = lib.concatStrings (
        [ (preamble (if node == "hosts" then hostsHome else probeHome)) ]
        ++ map (name: parts.${name}.script) names
      );
    });
  mkNode =
    {
      home,
      pauseClock,
      rules,
      extra ? { },
      resolverArgs ? "",
    }:
    lib.recursiveUpdate e2e.baseNode {
      imports = [
        e2e.module
        extra
        (e2e.httpServers [
          { port = 80; }
          { port = 18080; }
          {
            certificate = "${e2e.tlsFixture}/server-cert.pem";
            port = 443;
            privateKey = "${e2e.tlsFixture}/server-key.pem";
            serviceName = "https";
          }
        ])
      ];

      agent-sandbox = {
        enable = true;
        gates.resources.enable = true;
        network.enable = true;
        packages = [ (e2e.mkBash "sandbox-ssh" { extraPkgs = e2e.commonExtraPkgs; }) ];

        policy = {
          filesystem.declarativeAllow = [ (fsRule "all" "/") ];
          remoteHosts.worker = rules;
          uiBackend = "none";
        };

        remoteHosts = {
          enable = true;
        }
        // lib.optionalAttrs pauseClock { pauseClockWhileFrozen = true; };
      };

      environment.etc = {
        "remote-deny.json".text = builtins.toJSON {
          filesystem.deny = [
            (fsRule "execute" "~/blocked/**")
            (fsRule "all" "/tmp/remote-gr[oa]up")
          ];

          resources.deny = [ (devRule "open_write" "/dev/f*") ];
        };

        "resolv.conf".text = "nameserver 127.0.0.1\n";
      };

      networking = {
        hosts."127.0.0.4" = [ "legacy.remote.test" ];
        resolvconf.enable = false;
      };

      services.openssh.enable = true;

      systemd = {
        services = {
          agent-sandbox-vm-http-80.serviceConfig.AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          agent-sandbox-vm-https-443.serviceConfig.AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          remote-denied-echo = socatEcho 19124;
          remote-echo = socatEcho 19123;
          remote-h3 = h3Origin "127.0.0.3" 443 "remote-h3.log";
          remote-resolver = service "${pkgs.dnsmasq}/bin/dnsmasq --no-daemon --no-resolv --no-hosts --bind-interfaces --listen-address=127.0.0.1 --address=/echo.remote.test/127.0.0.2 --address=/h3-allowed.test/127.0.0.3 --local-ttl=60 ${resolverArgs}";
        };

        user.services.agent-sandbox-remote.environment.SSL_CERT_FILE = "${e2e.tlsFixture}/ca-cert.pem";
      };

      users.users.remote = {
        inherit home;
        isNormalUser = true;
      };
    };
  nodes = {
    # The policy of the custody scenario, with approval waits hidden from
    # command clocks.
    hosts = mkNode {
      home = hostsHome;
      pauseClock = true;

      rules = {
        filesystem = {
          allow = [
            (fsRule "all" "~/blocked")
            (fsRule "all" "~/.gitconfig")
            (fsRule "all" "~/bin")
            (fsRule "read" "/etc")
            (fsRule "read" "/proc/self/maps")
            (fsRule "all" "/dev")
            (fsRule "all" "/tmp")
          ];

          deny = [ (fsRule "read" "/tmp/remote-{deny,other}") ];
        };

        group_deny = [ "~/remote-deny.json" ];

        network = {
          direct = {
            allow = [
              (directRule "127.0.0.1" 53)
              (directRule "legacy.remote.test" 19123)
            ];

            deny = [ (directRule "127.0.0.1" 19124) ];
          };

          http = {
            allow = [ (httpRule [ "GET" ] "http://h3-allowed.test/allowed") ];

            deny =
              lib.concatMap
                (scheme: [
                  (httpRule [ "POST" ] "${scheme}://h3-allowed.test/allowed")
                  (httpRule [ "GET" ] "${scheme}://h3-allowed.test/denied")
                ])
                [
                  "http"
                  "https"
                ];
          };
        };

        resources.allow = deviceRules;
      };
    };

    # Broad grants, so only the broker's and supervisor's own guards and the
    # listed denies refuse anything. Approval clocks stay at their default.
    probe = mkNode {
      extra = {
        boot.kernelModules = [ "sctp" ];

        services.openssh = {
          extraConfig = "AcceptEnv MARK";

          ports = [
            22
            2222
          ];
        };

        systemd = {
          services = {
            remote-big = service "${python3} ${bigOrigin}";
            remote-echo-denied-name = socatEcho 19199;
            remote-h3-alt = h3Origin "127.0.0.3" 8443 "remote-h3-alt.log";
            remote-h3-six = h3Origin "::1" 443 "remote-h3-six.log";
            # Accepts connections and never says anything.
            remote-silent = service "${pkgs.socat}/bin/socat TCP4-LISTEN:2200,bind=127.0.0.8,fork,reuseaddr \"EXEC:${pkgs.coreutils}/bin/sleep 600\"";
            remote-slow-resolver = service "${python3} ${slowResolver}";
          };

          tmpfiles.rules = [
            "d /srv/cluster 0755 root root -"
            "L /srv/link - - - - /srv/cluster"
            "d /srv/cluster/alice 0700 remote users -"
          ];
        };

        users.users = {
          other.isNormalUser = true;

          remote = {
            createHome = false;
            packages = [ pkgs.hello ];
          };
        };
      };

      home = probeHome;
      pauseClock = false;
      resolverArgs = "--address=/h3-allowed.test/::1 --address=/many.remote.test/127.0.0.9 --server=/slow.remote.test/127.0.0.1#5353";

      rules = {
        filesystem = {
          allow = [
            (fsRule "all" "~")
            (fsRule "all" "/srv/cluster")
            (fsRule "read" "/etc")
            (fsRule "read" "/proc/self/maps")
            (fsRule "all" "/dev")
            (fsRule "all" "/tmp")
          ];

          deny = [
            (fsRule "read" "/tmp/sv/secret")
            (fsRule "execute" "/tmp/sv/ld-denied.so")
          ];
        };

        network = {
          direct = {
            allow = [
              (directRule "127.0.0.1" 53)
              (directRule "127.0.0.9" 19123)
              (directRule "127.0.0.9" 19199)
            ];

            deny = [ (directRule "n0.many.remote.test" 19199) ];
          };

          http.allow = [
            (httpRule [ "GET" ] "http://h3-allowed.test/allowed")
            (httpRule [ "GET" ] "http://h3-allowed.test:18081/big")
            (httpRule [ "GET" ] "https://h3-allowed.test/permitted")
          ];
        };

        resources.allow = deviceRules;
      };
    };
  };
  parts = {
    aliases = {
      node = "probe";

      script = ''
        user_policy = '/home/user/.config/agent-sandbox/policy.json'
        machine.succeed('install -d -o remote /tmp/sv; echo live > /tmp/sv/live; chmod 644 /tmp/sv/live')

        def check_added_alias():
            launch('added-alias', REMOTE + 'refresh')
            machine.wait_until_succeeds('test -e /tmp/sv/read', timeout=20)
            write_json(user_policy, {'remote_hosts': {'zed': {'filesystem': {'deny': [{'path': '/tmp/sv/live', 'access': 'read'}]}}}})
            machine.succeed('sleep 2; touch /tmp/sv/changed')
            finished('added-alias')
            write_json(user_policy, {})

        def check_moved_alias():
            launch('moved-alias', SSH + " worker 'exec sleep 7346'")
            machine.wait_until_succeeds('pgrep -u remote -f "^sleep 7346"', timeout=20)
            machine.succeed("runuser -u sandbox -- sed -i '/^Host worker$/,+1 s/127.0.0.1/127.0.0.5/' /home/user/.ssh/config")
            machine.wait_until_succeeds('systemctl is-failed --quiet moved-alias', timeout=15)
            machine.wait_until_fails('pgrep -u remote -f "sleep 7346"', timeout=10)
            machine.succeed('systemctl reset-failed moved-alias')
            machine.succeed('install -m600 -o sandbox ${sshConfig} /home/user/.ssh/config')

        scenario('an alias declared during a session brings its rules', check_added_alias)
        scenario('a session ends once no declared alias reaches it', check_moved_alias)
      '';
    };

    arguments = {
      node = "probe";

      script = ''
        def check_after_destination():
            output = sandbox(SSH + ' worker -- printf first && ' + SSH + ' worker -p 22 -- printf second')
            assert output == 'firstsecond', output

        def check_bytes():
            output = sandbox(SSH + " worker printf %s \"$(printf '\\377')\" | od -An -tx1")
            assert output.strip() == 'ff', output

        scenario('options and -- follow the destination', check_after_destination)
        scenario('an argument that is not UTF-8 arrives unchanged', check_bytes)
        scenario('a user name keeps its case', lambda: sandbox('! ' + SSH + ' -o User=REMOTE worker true'))
      '';
    };

    blocking = {
      node = "probe";

      script = ''
        machine.succeed('install -d -o remote /tmp/sv; runuser -u remote -- mkfifo /tmp/sv/fifo')

        scenario('opening a FIFO does not hang the session', lambda: remote('fifo'))
        scenario('a receive without a reply does not hang the session', lambda: remote('recv'))
        scenario('a blocked sendmsg does not hang the session', lambda: remote('sendmsg'))
      '';
    };

    custody = {
      node = "hosts";

      script = ''
        cache = '${hostsHome}/.agent-sandbox-remote'
        machine.fail('test -e ' + cache)
        binary = '${e2e.sandboxPkg}/bin/agent-sandbox-remote'
        helper = cache + '/$(uname -m)-$(sha256sum < ' + binary + ' | cut -d" " -f1)'
        machine.succeed('printf approved > ${hostsHome}/remote-read; touch /tmp/remote-deny /tmp/remote-group')
        machine.succeed('printf before > ${hostsHome}/live-file; install -d -o sandbox /home/user/.config/agent-sandbox/packages')
        get = {'methods': ['GET'], 'url': 'https://h3-allowed.test/allowed'}
        live = {'path': '~/live-file', 'access': 'read'}
        machine.succeed('install -d -o remote ${hostsHome}/{build,blocked}; install -m755 ${pkgs.coreutils}/bin/true ${hostsHome}/blocked/bench')
        machine.succeed('printf input > ${hostsHome}/build/input; printf shared > ${hostsHome}/build/shared')
        project = '/home/user/sandbox-cwd/.agent-sandbox'
        machine.succeed(f'install -d -o sandbox {project}/packages')
        write_json(f'{project}/policy.json', {'remote_hosts': {'worker': {'workspace': '~/build'}}})
        for package in ["", "sandbox-ssh"]:
            trust_project(machine, '/home/user/sandbox-cwd', package)
        machine.succeed('install -m755 ${pkgs.coreutils}/bin/true ${hostsHome}/build/true')
        machine.succeed('install -m644 -o sandbox /home/user/.ssh/worker.pub /home/user/sandbox-cwd/worker.pub')
        script = (
            'test -S "$SSH_AUTH_SOCK" && ! cat /home/user/.ssh/worker >/dev/null && '
            '! (printf "#tamper\\n" >> /home/user/.ssh/config 2>/dev/null) && '
            '! mv /home/user/.ssh /home/user/.ssh-moved 2>/dev/null && '
            '${pkgs.python3}/bin/python3 -I ${custodyProbe} && '
            'keys=$(${pkgs.openssh}/bin/ssh-add -l) && [[ $keys == *other* && $keys != *worker* ]] && '
            '! (printf hello | ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/user/sandbox-cwd/worker.pub -n git >/dev/null 2>&1) && '
            '(printf hello | ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/user/.ssh/other.pub -n git | grep -Fq "BEGIN SSH SIGNATURE") && '
            'ssh -F ~/.ssh/config worker ${pkgs.python3}/bin/python3 -I ${probe} && '
            'scp -F ~/.ssh/config worker:/tmp/remote-result /tmp/copied && grep -q finished /tmp/copied && '
            'scp -F ~/.ssh/config /tmp/copied worker:/tmp/uploaded && '
            '! scp -F ~/.ssh/config worker:/tmp/remote-deny /tmp/denied'
        )
        machine.succeed('systemd-run --unit=remote-test --working-directory=/home/user/sandbox-cwd --setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 sandbox-ssh -c ' + shlex.quote(script))
        machine.succeed(CLI + 'approve ' + take_pending('Sign in namespace "git"', 'remote-test') + ' once')
        for target in ['worker: /dev/zero', 'worker: ~/remote-read', 'worker: ./input', 'worker: ./shared', 'tcp://127.0.0.4:19123 (remote /etc/hosts: legacy.remote.test)', 'tcp://127.0.0.5:19123 (remote loopback)', 'tcp://echo.remote.test:19123 (127.0.0.2:19123)', 'tcp://h3-allowed.test:19123 (127.0.0.3:19123)', 'GET http://h3-allowed.test:18080/allowed', 'GET https://h3-allowed.test/allowed (127.0.0.3)']:
            request = take_pending(target, 'remote-test')
            machine.fail('test -e /tmp/remote-result')
            machine.succeed('size=$(stat -c%s /tmp/heartbeat); sleep 0.2; test "$size" -gt 0 && test "$size" = "$(stat -c%s /tmp/heartbeat)"')
            if target.endswith('remote-read'):
                machine.succeed(f'cmp {binary} {helper} && mv {helper} {cache}/old && install -o remote -m700 /bin/sh {helper}')
                machine.succeed(CLI + 'approve ' + request + ' global --home /home/user')
                machine.succeed("grep -F '~/remote-read' /home/user/.config/agent-sandbox/policy.json")
                continue
            if target.endswith('./input'):
                machine.succeed(CLI + 'approve ' + request + ' project --project-root /home/user/sandbox-cwd')
                machine.succeed(f"grep -F './input' {project}/policy.json && grep -F '~/build' {project}/policy.json")
                continue
            if target.endswith('./shared'):
                machine.succeed(CLI + 'approve ' + request + ' global --home /home/user')
                machine.succeed("grep -F '~/build/shared' /home/user/.config/agent-sandbox/policy.json")
                continue
            if target.startswith('tcp:'):
                machine.succeed(CLI + "pending | grep -F 'python' | grep -F 'requests tcp://'")
            if target.startswith('GET https:'):
                machine.fail(CLI + "pending | grep -F 'private=omitted'")
                write_json(f'{project}/packages/sandbox-ssh.json', {'remote_hosts': {'worker': {'filesystem': {'allow': [{'path': './', 'access': 'read_write'}]}}}}, chown=False)
                policy('policy', {'network': {'http': {'allow': [get]}}, 'filesystem': {'allow': [live]}})
            machine.succeed(CLI + 'approve ' + request + ' once')
        machine.wait_until_succeeds('test -e /tmp/connected', timeout=30)
        policy('packages/sandbox-ssh', {'filesystem': {'deny': [live, {'path': '~/**/tru?', 'access': 'read'}]}, 'network': {'http': {'deny': [get], 'allow': [
            {'methods': ['GET'], 'url': 'http://h3-allowed.test:18080/allowed'},
            {'methods': ['GET'], 'url': 'https://h3-allowed.test/permitted'}
        ]}}})
        machine.succeed('touch /tmp/reloaded')
        machine.wait_until_succeeds('systemctl is-failed --quiet remote-test.service || grep -q finished /tmp/remote-result', timeout=30)
        machine.wait_until_fails('systemctl is-active --quiet remote-test.service')
        machine.fail('systemctl is-failed --quiet remote-test.service')
        machine.succeed('grep -q finished /tmp/uploaded')
        machine.succeed("grep -F 'request GET /permitted' /var/log/remote-h3.log")
        machine.fail("grep -F 'request GET /allowed' /var/log/remote-h3.log")
        machine.succeed(f'cmp {binary} {helper}')
      '';
    };

    custodyRequests = {
      node = "probe";

      script = ''
        scenario('the broker bounds its request line', lambda: sandbox('${python3} ${lineFlood}'))
      '';
    };

    denies = {
      node = "probe";

      script = ''
        def check_group_deny_port():
            write_json('/srv/cluster/alice/http-deny.json', {'network': {'http': {'deny': [{'methods': ['GET'], 'url': 'https://h3-allowed.test:8443/denied'}]}}}, chown=False)
            policy('policy', {'group_deny': ['~/http-deny.json'], 'network': {'direct': {'allow': [{'host': '127.0.0.3', 'port': 8443}]}}})
            remote('h3_denied')
            policy('policy', {})

        def check_session_deny():
            machine.succeed('install -d -o remote /var/tmp/prefix; echo a > /var/tmp/prefix/file; chown remote /var/tmp/prefix/file')
            policy('policy', {'filesystem': {'allow': [{'path': '/var/tmp/prefix', 'access': 'read'}]}})
            # A session-wide answer needs the UI that session is registered with.
            machine.succeed('nohup runuser -u sandbox -- ${python3} ${e2e.observerScript} vm-session-deny /tmp/session-deny-ui </dev/null >/dev/null 2>&1 &')
            machine.wait_until_succeeds('grep -q "^registered " /tmp/session-deny-ui', timeout=20)
            ui = machine.succeed('cut -d" " -f2 /tmp/session-deny-ui | head -n1').strip()
            script = shlex.quote(REMOTE + 'session_deny')
            machine.succeed(f'{UNIT} --unit=session-deny --setenv=AGENT_SANDBOX_SESSION_ID=vm-session-deny {SANDBOX}{script}')
            request = take_pending('worker: /var/tmp/prefix/file', 'session-deny')
            machine.succeed(f'{CLI}deny {request} session --session-id {ui}')
            finished('session-deny')
            machine.succeed('pkill -u sandbox -f session-deny-ui; rm /tmp/session-deny-ui')
            policy('policy', {})

        def check_many_prefixes():
            launch('many-rules', SSH + " worker 'until [ -e /tmp/many-done ]; do sleep 0.2; done'")
            machine.wait_until_succeeds('pgrep -u remote -f many-done', timeout=20)
            policy('policy', {'filesystem': {'allow': [{'path': f'/var/tmp/many/{index:060}', 'access': 'read'} for index in range(600)]}})
            machine.succeed('sleep 2; touch /tmp/many-done')
            finished('many-rules')
            policy('policy', {})

        scenario('a group HTTP deny covers a port only it names', check_group_deny_port)
        scenario('a session deny takes back an unasked read', check_session_deny)
        scenario('more read rules than the supervisor lists', check_many_prefixes)
      '';
    };

    descriptors = {
      node = "probe";

      script = ''
        def check_descriptors():
            sandbox(SSH + ' worker true')
            broker = machine.succeed('pgrep -o -u sandbox -f bin/agent-sandbox-remote-broker').strip()
            count = f'ls /proc/{broker}/fd | wc -l'
            before = int(machine.succeed(count))
            sandbox('${python3} ${descriptorFlood}')
            machine.wait_until_succeeds(f'test $({count}) -le {before + 4}', timeout=10)

        scenario('truncated descriptor messages leak nothing', check_descriptors)
      '';
    };

    gitconfig = {
      node = "hosts";

      script = ''
        scenario('git with a protected ~/.gitconfig and ~/bin', lambda: remote('gitconfig'))
      '';
    };

    guards = {
      node = "probe";

      script = ''
        machine.succeed('install -d -o remote /tmp/sv; echo secret > /tmp/sv/secret; chmod 644 /tmp/sv/secret')
        for name in ['allowed', 'denied']:
            machine.succeed(f'install -m755 ${pkgs.stdenv.cc.libc}/lib/ld-linux-x86-64.so.2 /tmp/sv/ld-{name}.so')
        machine.succeed('install -m755 ${interpreted "ld-allowed.so"} /tmp/sv/interp-allowed')
        machine.succeed('install -m755 ${interpreted "ld-denied.so"} /tmp/sv/interp-denied')
        machine.succeed("printf '#!/tmp/sv/inner\\n' > /tmp/sv/outer; printf '#!/bin/sh\\necho nested\\n' > /tmp/sv/inner; chmod 755 /tmp/sv/outer /tmp/sv/inner")

        scenario('a symlinked home keeps its persistence files', lambda: remote('home'))
        scenario('a read-denied file cannot be renamed', lambda: remote('rename'))
        scenario('a denied ELF interpreter does not run', lambda: remote('interp'))
        scenario('a script interpreted by a script runs', lambda: remote('shebang'))
      '';
    };

    hung = {
      node = "probe";

      script = ''
        def check_hung_host():
            write_json('/home/user/.config/agent-sandbox/policy.json', {'remote_hosts': {'hang': {}, 'hangjump': {}}})
            sandbox('! ' + SSH + ' hang true', 60)
            machine.wait_until_fails('pgrep -u sandbox -f "hangjum[p]"', timeout=5)
            write_json('/home/user/.config/agent-sandbox/policy.json', {})

        scenario('a host that never answers leaves no ssh behind', check_hung_host)
      '';
    };

    kernel = {
      node = "probe";

      script = ''
        machine.succeed('install -d -o remote /tmp/sv; echo x > /tmp/sv/secret-free; chmod 644 /tmp/sv/secret-free')

        def check_sigpipe():
            output = sandbox(SSH + ' worker ${pipeStatus}')
            assert output == 'y\n141\n', output

        scenario('SCTP is refused', lambda: remote('sctp'))
        scenario('the x32 ABI is killed', lambda: remote('x32'))
        scenario("files are created with the caller's umask", lambda: remote('umask'))
        scenario('chmod cannot add read or write bits', lambda: remote('chmod'))
        scenario('int syscall arguments are 32 bits', lambda: remote('int_args'))
        scenario('a command gets the default SIGPIPE', check_sigpipe)
      '';
    };

    keys = {
      node = "probe";

      script = ''
        user_policy = '/home/user/.config/agent-sandbox/policy.json'
        machine.succeed('runuser -u sandbox -- ssh-keygen -q -t ed25519 -N "" -f /var/tmp/local-key')
        machine.succeed('install -d -m700 -o other /home/other/.ssh; cat /home/user/.ssh/other.pub /var/tmp/local-key.pub > /home/other/.ssh/authorized_keys; chown other /home/other/.ssh/authorized_keys')
        write_json(user_policy, {'network': {'direct': {'allow': [{'host': '169.254.100.1', 'port': 2222}]}}})

        def check_agent_login():
            launch('agent-login', 'ssh -F /dev/null -o IdentityFile=~/.ssh/other.pub -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 other@169.254.100.1 true')
            request = take_pending('Authenticate with SSH key', 'agent-login')
            print(machine.succeed(CLI + 'pending'))
            machine.succeed(CLI + 'approve ' + request + ' once')
            finished('agent-login')

        def check_multiplexed():
            sandbox(SSH + ' local true')

        scenario('an agent key logs in to a server that binds host keys', check_agent_login)
        scenario('a local ssh configured to share connections', check_multiplexed)
        write_json(user_policy, {})
      '';
    };

    lifetime = {
      node = "probe";

      script = ''
        def check_status():
            sandbox(SSH + ' worker exit 7; test $? = 7')
            sandbox(
                SSH + " worker 'trap \"echo trapped; exit 42\" TERM; echo ready; sleep 20 & wait' > /tmp/out & front=$!; "
                "until grep -q ready /tmp/out; do sleep 0.1; done; kill -TERM $front; wait $front; test $? = 42 && grep -q trapped /tmp/out"
            )

        def check_realtime_status():
            sandbox(SSH + " worker 'kill -RTMIN+3 $$'; test $? = 165")

        def check_background():
            sandbox(SSH + " worker 'sleep 7343 >/dev/null 2>&1 & exit 0'")
            machine.wait_until_fails('pgrep -u remote -f "^sleep 7343"', timeout=10)

        def check_transport():
            launch('survivors', SSH + " worker 'sleep 7341 & sleep 7341'")
            machine.wait_until_succeeds('test $(pgrep -c -u remote -f "^sleep 7341") = 2', timeout=20)
            machine.succeed("pkill -KILL -u sandbox -f -- \"--v10'$\"")
            machine.wait_until_fails('pgrep -u remote -f "^sleep 7341"', timeout=10)
            machine.wait_until_fails('systemctl is-active --quiet survivors', timeout=20)
            machine.execute('systemctl reset-failed survivors')

        scenario('exit status and signals are forwarded', check_status)
        scenario('a real-time signal death is reported', check_realtime_status)
        scenario('a finished command leaves no background process', check_background)
        scenario('no remote process outlives its SSH transport', check_transport)
      '';
    };

    names = {
      node = "probe";

      script = ''
        user_policy = '/home/user/.config/agent-sandbox/policy.json'

        def check_alias():
            write_json(user_policy, {'remote_hosts': {'zed': {}}})
            output = sandbox(SSH + " zed 'echo $MARK'")
            assert output == 'zed\n', output

        def check_ambiguous():
            write_json(user_policy, {'remote_hosts': {'zed': {}}})
            sandbox(SSH + ' remote@127.0.0.1 true 2>&1 | grep -q "different configurations"')

        def check_jump_host():
            write_json(user_policy, {'remote_hosts': {'zinner': {}}})
            sandbox(SSH + ' worker true')

        scenario('more than eight names on one address', lambda: remote('names'))
        scenario('a destination is reached through the alias asked for', check_alias)
        scenario('differing aliases of one destination are refused', check_ambiguous)
        scenario('a declared jump host stays usable', check_jump_host)
        write_json(user_policy, {})
      '';
    };

    naming = {
      node = "probe";

      script = ''
        def check_naming():
            launch('naming', REMOTE + 'naming')
            request = take_pending('tcp://slow.remote.test:19123 (127.0.0.6:19123)', 'naming')
            machine.succeed(CLI + 'approve ' + request + ' once')
            finished('naming')

        scenario('a receive started before the DNS reply names the prompt', check_naming)
      '';
    };

    policies = {
      node = "probe";

      script = ''
        machine.succeed('install -d -o remote /tmp/sv; echo live > /tmp/sv/live; chmod 644 /tmp/sv/live')

        def check_denied_operation():
            policy('policy', {'deny': ['sftp']})
            sandbox(SSH + ' worker true && ! scp -F ~/.ssh/config worker:/etc/hosts /tmp/copied 2>/tmp/errors && grep -q "refused by policy" /tmp/errors')
            policy('policy', {})
            sandbox('scp -F ~/.ssh/config worker:/etc/hosts /tmp/copied')

        def check_revoked():
            launch('revoked', SSH + " worker 'exec sleep 7344'")
            machine.wait_until_succeeds('pgrep -u remote -f "^sleep 7344"', timeout=20)
            policy('policy', {'deny': ['exec']})
            machine.wait_until_succeeds('systemctl is-failed --quiet revoked', timeout=10)
            machine.wait_until_fails('pgrep -u remote -f "sleep 7344"', timeout=10)
            machine.succeed('systemctl reset-failed revoked')
            policy('policy', {})

        def check_refresh():
            launch('refresh', REMOTE + 'refresh')
            machine.wait_until_succeeds('test -e /tmp/sv/read', timeout=20)
            units = 'agent-sandbox-policy.socket agent-sandbox-policy.service'
            # Longer than the broker retries a restarting policyd.
            machine.succeed(f'systemctl stop {units}; sleep 15; systemctl start {units}')
            policy('policy', {'filesystem': {'deny': [{'path': '/tmp/sv/live', 'access': 'read'}]}})
            machine.succeed('sleep 2; touch /tmp/sv/changed')
            finished('refresh')
            policy('policy', {})

        scenario('an operation denied by policy', check_denied_operation)
        scenario('a denial ends the running session', check_revoked)
        scenario('the policy watcher survives a policyd restart', check_refresh)
      '';
    };

    prompts = {
      node = "probe";

      script = ''
        import time
        machine.succeed('for i in 0 1 2 3 rejected; do echo x > /var/tmp/ask-$i; done; chmod 644 /var/tmp/ask-*')

        def check_freeze():
            for turn in range(3):
                unit = f'freeze-{turn}'
                launch(unit, REMOTE + f'freeze {turn}')
                answered: set[str] = set()
                shown = time.monotonic()
                while machine.execute(f'systemctl is-active --quiet {unit}')[0] == 0:
                    for line in machine.execute(CLI + 'pending')[1].splitlines():
                        request = line.split('\t')[0]
                        if request not in answered and ('ask-' in line or 'prompted-' in line):
                            answered.add(request)
                            machine.succeed(CLI + 'approve ' + request + ' once')
                            shown = time.monotonic()
                    assert time.monotonic() - shown < 10, f'no prompt for 10 s, answered {len(answered)}'
                    time.sleep(0.2)
                assert len(answered) == 5, f'{len(answered)} of 5 prompts shown'
                finished(unit)

        def check_rejected():
            launch('rejected', REMOTE + 'rejected')
            request = take_pending('worker: /var/tmp/ask-rejected', 'rejected')
            machine.succeed('sleep 1')
            machine.succeed(CLI + 'deny ' + request)
            finished('rejected')

        scenario('an HTTP prompt and file prompts are shown together', check_freeze)
        scenario('a rejected prompt refuses the call', check_rejected)
      '';
    };

    quic = {
      node = "probe";

      script = ''
        scenario('QUIC to an IPv6 destination', lambda: remote('quic_ipv6'))
        scenario('repeated QUIC connections', lambda: remote('quic_repeated', 90))
      '';
    };

    signals = {
      node = "probe";

      script = ''
        def check_interrupted():
            remote('interrupted')
            sandbox(SSH + ' worker ${sendRestart}')

        scenario('a handled signal interrupts a held sendmsg', check_interrupted)
      '';
    };

    sleeper = {
      node = "hosts";

      script = ''
        scenario('a handled signal ends a held sleep', lambda: remote('sleeper'))
      '';
    };

    teardown = {
      node = "probe";

      script = ''
        def check_stdin():
            # The second command lives long enough for the broker to be reading.
            # The input arrives while the caller is not, so a reader left over
            # from either session would take it.
            output = sandbox('{ sleep 4; echo later; } | { ' + SSH + ' worker true; ' + SSH + ' worker sleep 1; sleep 4; cat; }')
            assert output == 'later\n', output

        def check_closed_stdout():
            output = sandbox(SSH + ' worker yes | head -n1', 20)
            assert output == 'y\n', output

        def check_gone_front():
            launch('gone-front', SSH + " worker 'trap \"\" TERM HUP INT; sleep 7342; :'")
            machine.wait_until_succeeds('pgrep -u remote -f "^sleep 7342"', timeout=20)
            # The command line is the front's (and its parent shell's).
            machine.succeed('pkill -KILL -u sandbox -f "sleep 7342"')
            machine.wait_until_fails('pgrep -u remote -f "sleep 7342"', timeout=15)
            machine.wait_until_fails("pgrep -u sandbox -f -- \"--v10'$\"", timeout=15)
            machine.execute('systemctl reset-failed gone-front')

        scenario('later input stays with the caller', check_stdin)
        scenario('a closed stdout ends the session', check_closed_stdout)
        scenario('a vanished front ends a command that ignores SIGTERM', check_gone_front)
      '';
    };

    transfer = {
      node = "probe";

      script = ''
        def check_path():
            output = sandbox(SSH + ' worker hello')
            assert output == 'Hello, world!\n', output

        scenario('a close-delimited response arrives whole', lambda: remote('big'))
        scenario('remote commands keep the login PATH', check_path)
      '';
    };
  };
  pipeStatus = pkgs.writeShellScript "pipe-status" ''
    yes | head -n1
    echo "''${PIPESTATUS[0]}"
  '';
  preamble = home: ''
    import json, shlex
    ${e2e.pyTrustHelper}
    machine.wait_for_unit('multi-user.target')
    machine.wait_for_unit('user@1000.service')
    machine.wait_for_open_port(22)
    machine.succeed('install -d -m700 -o sandbox /home/user/.ssh; install -d -m700 -o remote ${home}/.ssh')
    for key in ['worker', 'other']:
        machine.succeed(f'runuser -u sandbox -- ssh-keygen -q -t ed25519 -C {key} -N "" -f /home/user/.ssh/{key}')
    machine.succeed("runuser -u sandbox -- ssh-agent -a /run/user/1000/remote-agent.sock >/dev/null")
    machine.succeed("runuser -u sandbox -- env SSH_AUTH_SOCK=/run/user/1000/remote-agent.sock ssh-add /home/user/.ssh/{worker,other}")
    machine.succeed('install -m600 -o remote /home/user/.ssh/worker.pub ${home}/.ssh/authorized_keys')
    machine.succeed('install -m644 /etc/remote-deny.json ${home}/remote-deny.json')
    machine.succeed('ssh-keyscan -t ed25519 127.0.0.1 > /home/user/.ssh/known_hosts')
    machine.succeed('install -m600 -o sandbox ${sshConfig} /home/user/.ssh/config')
    machine.succeed('install -d -o sandbox /home/user/.config/agent-sandbox')
    machine.succeed('mkdir -p /usr/libexec/openssh; ln -s ${pkgs.openssh}/libexec/sftp-server /usr/libexec/openssh/sftp-server')
    machine.succeed('printf "[user]\\n name = remote-user\\n email = remote@example.test\\n" > ${home}/.gitconfig')
    machine.succeed('install -d -o remote ${home}/bin; printf "#!/bin/sh\\nexit 0\\n" > ${home}/bin/tool; chmod 755 ${home}/bin/tool')
    CLI = 'runuser -u sandbox -- agent-sandbox-approve '
    SSH = 'ssh -F ~/.ssh/config'
    REMOTE = SSH + ' worker ${python3} -I ${cases} '
    UNIT = 'systemd-run --expand-environment=no --working-directory=/home/user/sandbox-cwd --setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin'
    SANDBOX = 'runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 sandbox-ssh -c '

    def write_json(path, doc, *, chown=True):
        data = shlex.quote(json.dumps(doc))
        step = f'printf %s {data} > {path}.new' + (f' && chown sandbox {path}.new' if chown else "") + f' && mv {path}.new {path}'
        machine.succeed(step)

    def policy(name, rules):
        write_json('/home/user/.config/agent-sandbox/' + name + '.json', {'remote_hosts': {'work*': rules}})

    def launch(unit, script):
        machine.succeed(f'{UNIT} --unit={unit} {SANDBOX}{shlex.quote(script)}')

    def finished(unit):
        machine.wait_until_fails(f'systemctl is-active --quiet {unit}', timeout=60)
        if machine.execute(f'systemctl is-failed --quiet {unit}')[0] == 0:
            raise Exception(machine.succeed(f'journalctl -u {unit} --no-pager | tail -30'))

    def sandbox(script, limit=30):
        """Run `script` in a sandbox to completion and return its stdout."""
        # Files, not the driver's pipe: a session that outlives its caller keeps
        # the descriptors open.
        status, _ = machine.execute(
            f'{UNIT} --wait --pipe --quiet --property=RuntimeMaxSec={limit} {SANDBOX}{shlex.quote(script)} </dev/null >/tmp/sandbox-output 2>/tmp/sandbox-errors',
            timeout=limit + 30,
        )
        output = machine.succeed('cat /tmp/sandbox-output')
        if status != 0:
            errors = machine.succeed('tail -30 /tmp/sandbox-errors')
            raise Exception(f'{script!r} exited {status}\n{output}\n{errors}\npending: {machine.succeed(CLI + "pending")}')
        return output

    def remote(case, limit=30):
        sandbox(REMOTE + case, limit)

    def take_pending(target, unit):
        q = shlex.quote(target)
        machine.wait_until_succeeds(f'systemctl is-failed --quiet {unit} || {CLI}pending | grep -Fq {q}', timeout=30)
        machine.fail(f'systemctl is-failed --quiet {unit}')
        return machine.succeed(f'{CLI}pending | grep -F {q} | cut -f1').strip()

    def scenario(name, body):
        with subtest(name):
            body()
  '';
  probe = pkgs.writeText "remote-probe.py" ''
    import ctypes, fcntl, http.client, os, resource, signal, socket, ssl, subprocess, sys, time
    from pathlib import Path
    sys.path.insert(0, '${python}/${pkgs.python3.sitePackages}')
    import h2.connection, h2.events
    def expect_denied(fn, msg):
        try:
            fn()
        except PermissionError:
            return
        raise AssertionError(msg)
    def http_req(port, req, ctx=None, split=False):
        with socket.create_connection(('127.0.0.3', port)) as raw:
            with (ctx.wrap_socket(raw, server_hostname='h3-allowed.test') if ctx else raw) as conn:
                if split:
                    conn.sendall(req[:2]); time.sleep(0.02); conn.sendall(req[2:])
                else:
                    conn.sendall(req)
                resp = http.client.HTTPResponse(conn)
                resp.begin()
                return resp.status, resp.read()
    heartbeat = os.open('/tmp/heartbeat', os.O_WRONLY | os.O_CREAT, 0o600)
    sibling = os.fork()
    if not sibling:
        while True:
            os.write(heartbeat, b'.')
            time.sleep(0.01)
    while os.fstat(heartbeat).st_size == 0:
        time.sleep(0.01)
    wall, mono = time.time(), time.monotonic()
    with open('/dev/zero', 'rb') as device:
        assert device.read(1) == b'\0'
    assert time.time() - wall - (time.monotonic() - mono) >= 0.15, 'approval counted against command clocks'
    with open('/dev/urandom', 'rb') as device:
        assert len(device.read(1)) == 1
    with open('/dev/ptmx', 'r+b', buffering=0) as device:
        assert len(fcntl.ioctl(device, 0x80045430, bytes(4))) == 4
    expect_denied(lambda: os.open('/dev/full', os.O_RDWR), 'device deny lost to filesystem allow')
    home = Path.home()
    assert home == Path('${hostsHome}')
    for _ in range(2):
        assert (home / 'remote-read').read_text() == 'approved'
    assert (home / 'build/input').read_text() == 'input'
    assert (home / 'build/shared').read_text() == 'shared'
    assert os.path.realpath('/proc/self/exe') in Path('/proc/self/maps').read_text()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as uvm:
        name = f'\0cuda-uvmfd-{os.stat("/proc/self/ns/pid").st_ino}-{os.getpid()}\0'
        uvm.bind(name); uvm.listen(128)
        assert uvm.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
        assert uvm.getsockname() != name and not os.path.exists(uvm.getsockname())
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as ipc, socket.socket() as tcp:
        for action in [lambda: ipc.bind('\0other'), lambda: ipc.connect(name),
                       lambda: tcp.bind(('127.0.0.1', 0)), tcp.listen]:
            expect_denied(action, 'unexpected host socket access')
    for path in ['/tmp/remote-deny', '/tmp/remote-group']:
        expect_denied(lambda p=path: Path(p).read_bytes(), path)
    for host in ['127.0.0.4', '127.0.0.5', 'echo.remote.test']:
        addr = socket.getaddrinfo(host, 19123, socket.AF_INET, socket.SOCK_STREAM)[0][4]
        with socket.create_connection(addr) as sock:
            sock.sendall(b'allowed')
            assert sock.recv(7) == b'allowed'
    query = bytes.fromhex('beef01000001000000000000') + b'\x0ah3-allowed\x04test\x00\x00\x01\x00\x01'
    with socket.create_connection(('127.0.0.1', 53)) as sock:
        packet = len(query).to_bytes(2, 'big') + query
        sock.sendall(packet[:1]); sock.sendall(packet[1:])
        with sock.makefile('rb') as answers:
            answer = answers.read(int.from_bytes(answers.read(2), 'big'))
            assert answer[-4:] == socket.inet_aton('127.0.0.3')
    with socket.create_connection(('127.0.0.3', 19123)) as sock:
        sock.sendall(b'tcpdns')
        assert sock.recv(6) == b'tcpdns'
    # No HTTP rule declares this port. Its first request must ask about the URL.
    req18080 = b'GET /allowed HTTP/1.1\r\nHost: h3-allowed.test:18080\r\n\r\n'
    assert http_req(18080, req18080, split=True) == (200, b'allowed-get\n')
    context = ssl.create_default_context(cafile=os.environ['SSL_CERT_FILE'])
    for port in [80, 443]:
        for method, path, status, body in [('GET', '/allowed', 200, b'allowed-get\n'),
                                           ('POST', '/allowed', 403, b""),
                                           ('GET', '/denied', 403, b"")]:
            req = f'{method} {path}?private=omitted HTTP/1.1\r\nHost: h3-allowed.test\r\nContent-Length: 0\r\n\r\n'.encode()
            got, result = http_req(port, req, context if port == 443 else None)
            assert got == status and (result == body if status == 200 else b'blocked' in result), (method, path, got, result)
    assert http_req(80, b'GET /allowed HTTP/1.1\r\nHost: unrelated.test\r\n\r\n')[0] == 403
    context.set_alpn_protocols(['h2'])
    with socket.create_connection(('127.0.0.3', 443)) as raw, context.wrap_socket(raw, server_hostname='h3-allowed.test') as conn:
        assert conn.selected_alpn_protocol() == 'h2'
        h2c = h2.connection.H2Connection()
        h2c.initiate_connection()
        def request(stream, method, status):
            h2c.send_headers(stream, [(':method', method), (':scheme', 'https'), (':authority', 'h3-allowed.test'), (':path', '/allowed')], end_stream=True)
            body = bytearray()
            while True:
                conn.sendall(h2c.data_to_send())
                data = conn.recv(16384)
                assert data, 'H2 closed between requests'
                for event in h2c.receive_data(data):
                    if isinstance(event, h2.events.ResponseReceived):
                        assert dict(event.headers)[b':status'] == status, event
                    elif isinstance(event, h2.events.DataReceived):
                        body.extend(event.data)
                    elif isinstance(event, h2.events.StreamEnded):
                        assert (b'allowed-get' if status == b'200' else b'blocked') in body, body
                        return
        request(1, 'GET', b'200')
        request(3, 'POST', b'403')
        subprocess.run([home / 'build/true'], check=True)
        assert (home / 'live-file').read_text() == 'before'
        Path('/tmp/connected').touch()
        while not Path('/tmp/reloaded').exists():
            time.sleep(0.05)
        request(5, 'GET', b'403')
        expect_denied(lambda: subprocess.run([home / 'build/true'], check=True), 'live read deny did not prevent loading an executable')
        expect_denied(lambda: (home / 'live-file').read_bytes(), 'package deny did not override user allow')
    assert http_req(18080, req18080) == (200, b'allowed-get\n')
    for path, status in [('allowed', b'403'), ('permitted', b'200')]:
        cmd = ['${curl}', '-q', '--http3-only', '--resolve', 'h3-allowed.test:443:127.0.0.3', '-sS', '--max-time', '15', '-w', '%{http_version} %{http_code}', 'https://h3-allowed.test/' + path]
        result = subprocess.check_output(cmd)
        assert result.endswith(b'3 ' + status), result
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        expect_denied(lambda: sock.sendto(b'no raw QUIC', ('127.0.0.3', 443)), 'uninspected datagram')
    # Self prlimit64 works; cross-PID prlimit64 and SysV IPC shmget are blocked.
    soft, hard = resource.prlimit(0, resource.RLIMIT_NOFILE)
    resource.prlimit(0, resource.RLIMIT_NOFILE, (soft, hard))
    expect_denied(lambda: resource.prlimit(sibling, resource.RLIMIT_NOFILE, (16, 16)), 'cross-PID prlimit64 was not blocked')
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.shmget(0x12345678, 4096, 0o600 | 0o1000) == -1 and ctypes.get_errno() == 1, 'SysV shmget was not blocked'
    # /dev/fd/0 duplicates the caller's own stdin without failing EACCES.
    with open('/dev/fd/0', 'rb'):
        pass
    os.kill(sibling, signal.SIGTERM); os.waitpid(sibling, 0)
    work = home / 'build/fresh'
    work.mkdir(); os.mkdir(str(work / 'trailing') + '/')
    mode_file = work / 'mode-test'; mode_file.write_text('ok')
    os.chmod(mode_file, 0o644)
    assert (mode_file.stat().st_mode & 0o777) == 0o644
    expect_denied(lambda: os.chmod(mode_file, 0o4755), 'setuid chmod was not blocked')
    subprocess.run(['${pkgs.stdenv.cc}/bin/cc', '${benchmark}', '-o', 'bench'], cwd=work, check=True)
    assert subprocess.check_output(['./bench'], cwd=work) == b'benchmark ran\n'
    (work / 'current').symlink_to('bench'); (work / 'current').rename(work / 'latest')
    os.utime(work / 'bench', (123, 123))
    assert (work / 'latest').stat().st_mtime == 123
    assert subprocess.check_output(['./latest'], cwd=work) == b'benchmark ran\n'
    expect_denied(lambda: subprocess.run([home / 'blocked/bench'], check=True), 'group deny lost to filesystem allow')
    expect_denied(lambda: socket.create_connection(('127.0.0.1', 19124)), 'missing egress deny')
    Path('/tmp/remote-result').write_text('finished')
  '';
  # A home reached through a symlink, as on clusters.
  probeHome = "/srv/link/alice";
  python = pkgs.python3.withPackages (ps: [ ps.h2 ]);
  python3 = "${pkgs.python3}/bin/python3";
  # A sendmsg that a handled signal interrupts restarts under SA_RESTART.
  sendRestart = pkgs.runCommandCC "send-restart" { } ''
    cat > main.c <<'EOF'
    #include <errno.h>
    #include <signal.h>
    #include <stdio.h>
    #include <sys/socket.h>
    #include <sys/wait.h>
    #include <unistd.h>
    static volatile sig_atomic_t rang;
    static void ring(int signo) { (void)signo; rang = 1; }
    int main(void) {
      int fd[2];
      char buf[4096] = {0};
      if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return 1;
      while (send(fd[0], buf, sizeof buf, MSG_DONTWAIT) > 0) {}
      pid_t reader = fork();
      if (!reader) {
        close(fd[0]);
        sleep(3);
        while (read(fd[1], buf, sizeof buf) > 0) {}
        _exit(0);
      }
      close(fd[1]);
      struct sigaction action = {.sa_handler = ring, .sa_flags = SA_RESTART};
      sigaction(SIGALRM, &action, 0);
      alarm(1);
      struct iovec iov = {buf, sizeof buf};
      struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
      if (sendmsg(fd[0], &msg, 0) != sizeof buf) { perror("sendmsg"); return 2; }
      if (!rang) return 3;
      close(fd[0]);
      waitpid(reader, 0, 0);
      return 0;
    }
    EOF
    $CC main.c -o $out
  '';
  service = command: {
    serviceConfig.ExecStart = command;
    wantedBy = [ "multi-user.target" ];
  };
  slowResolver = pkgs.writeText "slow-resolver.py" ''
    import socket, time
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 5353))
    while True:
        query, peer = server.recvfrom(512)
        time.sleep(1)
        question = query[12:query.index(b"\0", 12) + 5]
        answers = b""
        if question[-4:-2] == b"\0\1":
            answers = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton("127.0.0.6")
        header = query[:2] + b"\x81\x80\0\1\0" + bytes([bool(answers)]) + b"\0\0\0\0"
        server.sendto(header + question + answers, peer)
  '';
  socatEcho = port: {
    serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:${toString port},fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
    wantedBy = [ "multi-user.target" ];
  };
  sshConfig =
    let
      host = name: address: extra: ''
        Host ${name}
         HostName ${address}
         User remote
         IdentitiesOnly yes
         IdentityFile ~/.ssh/worker
         IdentityAgent /run/user/1000/remote-agent.sock
         ControlPath ~/.ssh/cm-%C
        ${extra}
      '';
    in
    pkgs.writeText "ssh-config" (
      host "worker" "127.0.0.1" ""
      + host "zed" "127.0.0.1" " SetEnv MARK=zed"
      + host "zinner" "127.0.0.2" " ProxyJump worker"
      + host "hang" "127.0.0.7" " ProxyJump hangjump"
      + host "hangjump" "127.0.0.8" " Port 2200"
      # Not a remote host: `ssh` runs inside the sandbox.
      + ''
        Host local
         HostName 169.254.100.1
         Port 2222
         User other
         IdentitiesOnly yes
         IdentityFile /var/tmp/local-key
         IdentityAgent none
         StrictHostKeyChecking no
         UserKnownHostsFile /dev/null
         ControlMaster auto
         ControlPath ~/.ssh/mux-%C
      ''
    );

in
{
  e2e-remote-destinations = mkCheck "destinations" [
    "arguments"
    "keys"
    "hung"
    "aliases"
    "denies"
  ];

  e2e-remote-hosts = mkCheck "hosts" [
    "custody"
    "gitconfig"
    "sleeper"
  ];

  e2e-remote-session = mkCheck "session" [
    "prompts"
    "transfer"
    "teardown"
    "names"
    "custodyRequests"
    "policies"
    "quic"
  ];

  e2e-remote-supervisor = mkCheck "supervisor" [
    "guards"
    "kernel"
    "blocking"
    "signals"
    "naming"
    "lifetime"
    "descriptors"
  ];
}
