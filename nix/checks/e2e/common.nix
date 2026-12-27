{
  lib,
  pkgs,
  inputs,
  ...
}:
let
  allowOnly = allow: pair allow [ ];
  commonExtraPkgs = with pkgs; [
    coreutils
    dbus
    socat
    sudo
    util-linux
  ];
  denyOnly = deny: pair [ ] deny;
  devRule = path: access: {
    inherit access path;
    kind = "device";
  };
  emptySection = pair [ ] [ ];
  httpSpec = port: { inherit port; };
  loopHttp =
    port: bind: after: inNetns:
    mkSandboxService {
      inherit after inNetns;
      execStart = pyHttp port bind;
    };
  loopSvc = [ "agent-sandbox-loopback.service" ];
  loopUdp =
    spec: after: inNetns:
    mkUdpEcho spec { inherit after inNetns; };
  mkBash =
    name: options:
    options
    // {
      package = pkgs.writeShellScriptBin name ''exec ${lib.getExe pkgs.bashInteractive} "$@"'';
    };
  mkBashE = name: extra: mkBash name ({ extraPkgs = commonExtraPkgs; } // extra);
  mkCurl =
    name: options:
    options
    // {
      package = pkgs.writeShellScriptBin name ''exec ${
        lib.getExe (pkgs.curl.override { http3Support = true; })
      } "$@"'';
    };
  mkCurlE = name: extra: mkCurl name ({ extraPkgs = commonExtraPkgs; } // extra);
  mkDbusRule = bus: destination: object_path: interface: member: message_kind: signature: {
    comment = "global";

    target = {
      inherit
        bus
        destination
        interface
        member
        message_kind
        object_path
        signature
        ;

      fd_metadata = [ ];
    };
  };
  mkDirectRule = host: port: { inherit host port; };
  mkDnsService = extraArgs: {
    after = [ "agent-sandbox-netns.service" ];
    requires = [ "agent-sandbox-netns.service" ];

    serviceConfig = {
      ExecStart = lib.escapeShellArgs (
        [
          "${pkgs.dnsmasq}/bin/dnsmasq"
          "--keep-in-foreground"
          "--no-resolv"
          "--no-hosts"
          "--bind-interfaces"
          "--listen-address=169.254.100.1"
          "--port=5353"
          "--user=sandbox"
        ]
        ++ extraArgs
      );

      Restart = "on-failure";
    };

    wantedBy = [ "multi-user.target" ];
  };
  mkFsRule = path: access: { inherit access path; };
  mkHttpAll = url: {
    inherit url;
    allMethods = true;
  };
  mkHttpRule = methods: url: { inherit methods url; };
  mkJsonPolicy =
    name: sections:
    pkgs.writeText "agent-sandbox-vm-${name}-policy.json" (
      builtins.toJSON (
        {
          dbus = emptySection;
          filesystem = emptySection;
          network.direct = emptySection;
          resources = emptySection;
          sudo = emptySection;
        }
        // sections
      )
    );
  mkSandboxService =
    {
      execStart,
      after ? [ ],
      inNetns ? false,
    }:
    {
      serviceConfig = {
        ExecStart = execStart;
        Restart = "on-failure";
        User = "sandbox";
      }
      // lib.optionalAttrs inNetns { NetworkNamespacePath = "/run/netns/agent-sandbox"; };

      wantedBy = [ "multi-user.target" ];
    }
    // lib.optionalAttrs (after != [ ]) {
      inherit after;
      requires = after;
    };
  mkSocatService =
    spec: extra: mkSandboxService (extra // { execStart = "${pkgs.socat}/bin/socat ${spec}"; });
  mkSockRule = path: access: {
    inherit access path;
    kind = "unix_socket";
  };
  mkTcpEcho =
    port:
    mkSocatService
      "TCP4-LISTEN:${toString port},bind=127.0.0.1,fork,reuseaddr SYSTEM:'echo host-${toString port}'"
      { };
  mkUdpEcho =
    spec: extra: mkSocatService "${spec},fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat" extra;
  netnsSvc = [ "agent-sandbox-netns.service" ];
  pair = allow: deny: { inherit allow deny; };
  pyHttp =
    port: bind:
    lib.escapeShellArgs [
      "${pkgs.python3}/bin/python"
      "-m"
      "http.server"
      (toString port)
      "--bind"
      bind
    ];
in
rec {
  inherit
    commonExtraPkgs
    mkBash
    mkCurl
    mkSandboxService
    ;

  # Lets a node's sandboxes open every file, for checks that test other gates.
  allFiles = [
    {
      access = "all";
      path = "/";
    }
  ];

  baseNode = {
    boot = {
      # The syscall-arm's Landlock floor needs ABI 9, newer than the default kernel.
      kernelPackages = pkgs.linuxPackages_latest;
      kernelParams = [ "audit=0" ];
    };

    environment.etc."agent-sandbox-test/hidden-file".text = "hidden file marker\n";
    networking.firewall.enable = false;
    nixpkgs.overlays = lib.mkForce [ ];

    systemd.tmpfiles.rules = [
      "d /home/user/sandbox-readwrite 0755 sandbox users -"
      "d /home/user/sandbox-hidden-dir 0755 sandbox users -"
      "d /home/user/sandbox-cwd 0755 sandbox users -"
      "f /home/user/sandbox-home-readonly 0666 sandbox users - home-readonly-marker"
      "d /var/lib/agent-sandbox-test 0755 root root -"
      "d /var/lib/agent-sandbox-test/readonly-dir 0777 root root -"
      "f /var/lib/agent-sandbox-test/readonly-dir/marker 0666 root root - readonly-dir-marker"
      "f /var/lib/agent-sandbox-test/readonly-file 0666 root root - readonly-file-marker"
      "f /var/lib/agent-sandbox-test/readwrite-file 0644 sandbox users - original"
      "f /var/lib/agent-sandbox-test/dynamic-read 0666 sandbox users - dynamic-read-marker"
      "f /var/lib/agent-sandbox-test/dynamic-unwritable 0444 root root - dynamic-unwritable-marker"
      "f /var/lib/agent-sandbox-test/dynamic-write 0666 sandbox users - original"
      "f /var/lib/agent-sandbox-test/dynamic-denied 0666 sandbox users - denied-marker"
      "f /var/lib/agent-sandbox-test/dynamic-unlisted 0666 sandbox users - unlisted-marker"
      "d /var/lib/agent-sandbox-test/dynamic-mutations 0777 sandbox users -"
      "d /var/lib/agent-sandbox-test/dynamic-mutations/denied 0777 sandbox users -"
      "f /var/lib/agent-sandbox-test/dynamic-mutations/denied/secret 0666 sandbox users - denied-mutation"
      "d /var/lib/agent-sandbox-test/dbus-runtime 0700 sandbox users -"
      "f /var/lib/agent-sandbox-test/hidden-file 0644 root root - hidden-file-marker"
      "f /home/user/sandbox-hidden-dir/marker 0644 sandbox users - hidden-dir-marker"
      "f /home/user/sandbox-cwd/marker 0644 sandbox users - cwd-marker"
      "c /dev/agent-sandbox-test-device 0666 root root - 1:5"
      "c /dev/agent-sandbox-denied-device 0666 root root - 1:5"
      "d /run/agent-sandbox-test-runtime 0777 root root -"
      "f /run/agent-sandbox-test-runtime/marker 0666 root root - runtime-readonly-marker"
      "d /var/lib/agent-sandbox-test/global-readonly-dir 0777 root root -"
      "f /var/lib/agent-sandbox-test/global-readonly-dir/marker 0666 root root - global-readonly-dir-marker"
      "d /var/lib/agent-sandbox-test/global-readwrite-dir 0777 sandbox users -"
      "f /var/lib/agent-sandbox-test/global-readonly-file 0666 root root - global-readonly-file-marker"
      "f /var/lib/agent-sandbox-test/global-readwrite-file 0666 sandbox users - original"
      "d /home/user/.snapshots 0755 sandbox users -"
      "f /home/user/.snapshots/marker 0644 sandbox users - snapshot-marker"
      "d /home/.snapshots 0755 root root -"
      "f /home/.snapshots/marker 0644 root root - snapshot-marker"
      "d /home/user/agent-sandbox-pkg-link-target 0755 sandbox users -"
      "f /var/lib/agent-sandbox-test/pkg-allowed-marker 0666 sandbox users - pkg-allowed-marker"
      "f /var/lib/agent-sandbox-test/pkg-denied-marker 0666 sandbox users - pkg-denied-marker"
      "f /var/lib/agent-sandbox-test/pkg-ext-marker 0666 sandbox users - pkg-ext-marker"
      "f /var/lib/agent-sandbox-test/pkg-global-marker 0666 sandbox users - pkg-global-marker"
    ];

    users.users.sandbox = testUser;

    virtualisation = {
      cores = 2;
      memorySize = 2048;
    };
  };

  dbusPolicy = mkJsonPolicy "dbus" {
    dbus = allowOnly [
      (mkDbusRule "session" "*" "**" "org.freedesktop.DBus.Introspectable" "Introspect" "method_call" "")
      (mkDbusRule "session" ":*" "/org/freedesktop/DBus" "org.freedesktop.DBus" "NameAcquired" "signal"
        "s"
      )
    ];

    resources = allowOnly [
      (mkSockRule "/var/lib/agent-sandbox-test/dbus-runtime" "connect")
      (mkSockRule "/var/lib/agent-sandbox-test/dbus-runtime" "send")
    ];
  };

  # Stands in for the qt dialog: it logs the review request under its own pid
  # and then blocks like a dialog nobody answered. The UI kills it when the
  # prompt is settled elsewhere, so a dead pid means the dialog closed.
  dialogStub = pkgs.writeShellScript "agent-sandbox-vm-dialog-stub" ''
    IFS= read -r request
    printf '%s %s\n' "$$" "$request" >> /tmp/dialog-stub.log
    exec ${pkgs.coreutils}/bin/sleep 3600
  '';

  directNetworkPackages = [
    (mkCurlE "sandbox-direct-curl" { })
    (mkBashE "sandbox-direct-bash" { extraPkgs = commonExtraPkgs ++ [ pkgs.curl ]; })
  ];

  # The bare dnsmasq upstream behind the forwarder, listening in the
  # sandbox network namespace.
  dnsService = mkDnsService [ ];

  dynamicPackages = [
    (mkBashE "sandbox-dynamic-bash" {
      extraBwrapArgs = [
        "--setenv"
        "AGENT_SANDBOX_EXTRA_BWRAP"
        "covered"
      ];

      extraPkgs = commonExtraPkgs ++ [ pkgs.python3 ];

      hiddenPaths = [
        "/etc/agent-sandbox-test/hidden-file"
        "/var/lib/agent-sandbox-test/hidden-file"
        "~/sandbox-hidden-dir"
        "~/sandbox-hidden-missing/new/"
      ];
    })
    (mkCurlE "sandbox-dynamic-curl" { hiddenPaths = [ "/var/lib/agent-sandbox-test/hidden-file" ]; })
  ];

  dynamicPolicy = mkJsonPolicy "dynamic" {
    filesystem =
      pair
        [
          (mkFsRule "/var/lib/agent-sandbox-test/dynamic-read" "read")
          (mkFsRule "/var/lib/agent-sandbox-test/dynamic-unwritable" "read")
          (mkFsRule "/var/lib/agent-sandbox-test/dynamic-write" "all")
          (mkFsRule "/var/lib/agent-sandbox-test/dynamic-denied" "all")
          (mkFsRule "/var/lib/agent-sandbox-test/dynamic-mutations" "all")
        ]
        [
          (mkFsRule "/var/lib/agent-sandbox-test/dynamic-denied" "all")
          (mkFsRule "/var/lib/agent-sandbox-test/dynamic-mutations/denied" "all")
        ];
  };

  emptyPolicySection = ''{ "allow": [], "deny": [] }'';

  httpServer =
    {
      port,
      address ? null,
      certificate ? null,
      privateKey ? null,
      serviceName ? "http",
    }:
    {
      name = "agent-sandbox-vm-${serviceName}-${toString port}";

      value = {
        serviceConfig = {
          ExecStart = lib.escapeShellArgs (
            [
              "${pkgs.python3}/bin/python"
              httpServerScript
              (toString port)
            ]
            ++ lib.optional (address != null) address
            ++ lib.optionals (certificate != null) [
              certificate
              privateKey
            ]
          );

          Restart = "on-failure";
          User = "sandbox";
        };

        wantedBy = [ "multi-user.target" ];
      };
    };

  httpServerScript = pkgs.writeText "agent-sandbox-vm-http.py" ''
    import socket, struct, sys, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    BODIES = {
        "/readonly-file": b"readonly-file-marker\n",
        "/allowed": b"allowed-get\n",
        "/denied": b"denied-get\n",
        "/unlisted": b"unlisted-get\n",
    }

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def respond(self, body, ctype=None):
            self.send_response(200)
            if ctype:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def doh(self, dnssec):
            flags = 0x8180 | (0x20 if dnssec else 0)
            q = b"\x07example\x04test\x00" + struct.pack(">HH", 65, 1)
            rdata = struct.pack(">H", 1) + b"\x00" + struct.pack(">HH", 5, 6) + b"\x00\x04\x01\x02\x03\x04"
            ans = b"\xc0\x0c" + struct.pack(">HHIH", 65, 1, 300, len(rdata)) + rdata
            self.respond(struct.pack(">HHHHHH", 0x1234, flags, 1, 1, 0, 0) + q + ans, "application/dns-message")

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for i, chunk in enumerate((b"data: first\n\n", b"data: second\n\n")):
                    if i:
                        time.sleep(5)
                    self.wfile.write(f"{len(chunk):X}\r\n".encode() + chunk + b"\r\n" + (b"0\r\n\r\n" if i else b""))
                    self.wfile.flush()
            elif path in ("/doh-ech", "/doh-dnssec"):
                self.doh(path == "/doh-dnssec")
            elif path in BODIES:
                self.respond(BODIES[path])
            else:
                self.send_error(404)

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            self.doh(path == "/doh-dnssec") if path in ("/doh-ech", "/doh-dnssec") else self.respond(b"post-ok\n")

    class IPv6ThreadingHTTPServer(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    cls, bind = (IPv6ThreadingHTTPServer, sys.argv[2]) if len(sys.argv) == 3 else (ThreadingHTTPServer, "0.0.0.0")
    server = cls((bind, int(sys.argv[1])), Handler)
    if len(sys.argv) == 4:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(sys.argv[2], sys.argv[3])
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
  '';

  httpServers = specs: { systemd.services = lib.listToAttrs (map httpServer specs); };

  # Install a store path as a policy file owned by the sandbox user before
  # policyd starts, optionally symlinking a second path to it. The symlink
  # support lets per-package extension files exercise the wrapper's symlink
  # protection end to end.
  installHomePolicy =
    serviceName:
    {
      content,
      path,
      symlink ? null,
    }:
    {
      systemd.services."agent-sandbox-vm-${serviceName}" = {
        before = [ "agent-sandbox-policy.service" ];
        wantedBy = [ "multi-user.target" ];

        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };

        script = ''
          install -d -o sandbox -g users "$(dirname ${lib.escapeShellArg path})"
          install -o sandbox -g users ${content} ${lib.escapeShellArg path}
          ${lib.optionalString (symlink != null) ''
            install -d -o sandbox -g users "$(dirname ${lib.escapeShellArg symlink})"
            ln -sf ${lib.escapeShellArg path} ${lib.escapeShellArg symlink}
          ''}
        '';
      };
    };

  installPolicy =
    policy:
    installHomePolicy "policy" {
      content = policy;
      path = "/home/user/.config/agent-sandbox/policy.json";
    };

  loopbackPorts = {
    tcpPorts = [
      18089
      18090
    ];

    udpPorts = [
      18092
      18093
    ];
  };

  loopbackServices = {
    agent-sandbox-vm-loopback-host = loopHttp 18089 "127.0.0.1" [ ] false;
    agent-sandbox-vm-loopback-sandbox = loopHttp 18090 "127.0.0.1" netnsSvc true;
    agent-sandbox-vm-loopback-udp-host = loopUdp "UDP4-RECVFROM:18092,bind=127.0.0.1" [ ] false;
    agent-sandbox-vm-loopback-udp-sandbox = loopUdp "UDP4-RECVFROM:18093,bind=127.0.0.1" netnsSvc true;
    agent-sandbox-vm-loopback-udp6-host = loopUdp "UDP6-RECVFROM:18092,bind=[::1]" loopSvc false;
    agent-sandbox-vm-loopback-udp6-sandbox = loopUdp "UDP6-RECVFROM:18093,bind=[::1]" loopSvc true;
    agent-sandbox-vm-loopback6-host = loopHttp 18089 "::1" loopSvc false;
    agent-sandbox-vm-loopback6-sandbox = loopHttp 18090 "::1" loopSvc true;
  };

  mkPolicy =
    name:
    {
      dbus ? emptyPolicySection,
      filesystem ? emptyPolicySection,
      resources ? emptyPolicySection,
      sudo ? emptyPolicySection,
    }:
    pkgs.writeText "agent-sandbox-vm-${name}-policy.json" ''
      {
        "network": { "direct": { "allow": [], "deny": [] } },
        "sudo": ${sudo},
        "filesystem": ${filesystem},
        "resources": ${resources},
        "dbus": ${dbus}
      }
    '';

  module = ../../modules/nixos/agent-sandbox;
  # Turns the syscall broker off, which would decide a connection before it
  # sends a packet, so that NFQUEUE judges the flow.
  nfqueueOnly.agent-sandbox.gates.syscalls.enable = false;

  # Registers as the policy UI of one sandbox session and records every
  # prompt push policyd sends, without answering. The recorded pushes carry
  # the attribution aliases that `agent-sandbox-approve pending` omits, and
  # the registered UI session id is what session-scoped answers name.
  observerScript = pkgs.writeText "agent-sandbox-vm-ui-observer.py" ''
    import json, socket, sys

    session, log = sys.argv[1], sys.argv[2]
    sock = socket.socket(socket.AF_UNIX)
    sock.connect("/run/agent-sandbox/policy.sock")
    req = {"op": "register_ui", "ui_client": "e2e-observer", "ctx": {"sandbox_session_id": session}}
    sock.sendall((json.dumps(req) + "\n").encode())
    with sock.makefile("r") as stream, open(log, "a", buffering=1) as out:
        for line in stream:
            msg = json.loads(line)
            if msg.get("result") == "register_ui":
                out.write("registered " + msg["session_id"] + "\n")
            elif msg.get("type") != "heartbeat":
                out.write("push " + line)
  '';

  packageExtension = pkgs.writeText "agent-sandbox-vm-pkg-extension.json" (
    builtins.toJSON {
      filesystem = allowOnly [ (mkFsRule "/var/lib/agent-sandbox-test/pkg-ext-marker" "read") ];
    }
  );

  packagePolicy = mkJsonPolicy "package" {
    filesystem = allowOnly [ (mkFsRule "/var/lib/agent-sandbox-test/pkg-global-marker" "read") ];
  };

  # Run inside a sandbox with the host pids of a `sleep 3003` outside every
  # sandbox and a `sleep 4004` in another one: it must neither see nor signal
  # them, and must still see and signal its own child.
  pidProbe = pkgs.writeText "agent-sandbox-vm-pid-probe.py" ''
    import os, signal, subprocess, sys

    child = subprocess.Popen(["sleep", "5005"])

    def cmdlines():
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    with open(f"/proc/{entry}/cmdline", "rb") as handle:
                        yield handle.read()
                except OSError:
                    pass

    seen = list(cmdlines())
    assert b"sleep\x005005\x00" in seen, "the sandbox does not see its own child"
    for marker in (b"3003", b"4004"):
        assert not any(line.endswith(b"sleep\x00" + marker + b"\x00") for line in seen), f"sleep {marker} is visible"
    for pid in map(int, sys.argv[1:]):
        for sig in (0, signal.SIGKILL):
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
            else:
                raise SystemExit(f"signal {sig} reached host pid {pid}")
    child.kill()
    assert child.wait() == -signal.SIGKILL, "the sandbox cannot signal its own child"
    print("pid probe passed")
  '';

  proxyNetworkPackages = [
    (mkCurlE "sandbox-proxy-curl" { })
    # Scenarios exchange marker files with the sandbox through the host's /tmp.
    (mkBashE "sandbox-proxy-bash" {
      extraBwrapArgs = [
        "--bind"
        "/tmp"
        "/tmp"
      ];

      extraPkgs = commonExtraPkgs ++ [
        (pkgs.curl.override { http3Support = true; })
        pkgs.python3
      ];
    })
  ];

  proxyNode =
    lib.recursiveUpdate
      (
        baseNode
        // (httpServers [
          (httpSpec 8008)
          (httpSpec 8080)
          {
            certificate = "${tlsFixture}/server-cert.pem";
            port = 8443;
            privateKey = "${tlsFixture}/server-key.pem";
            serviceName = "https";
          }
        ])
      )
      {
        imports = [ module ];

        agent-sandbox = {
          enable = true;

          network = {
            enable = true;

            declarativeAllow = [
              (mkDirectRule "169.254.100.1" 18082)
              (mkDirectRule "127.0.0.1" 18094)
              (mkDirectRule "127.0.0.1" 18096)
            ];

            declarativeDeny = [
              (mkDirectRule "169.254.100.1" 18083)
              (mkDirectRule "127.0.0.1" 18095)
            ];

            dnsForwardTarget = "169.254.100.1:5353";

            httpProxy = {
              enable = true;
              caCertificateFile = "${tlsFixture}/ca-cert.pem";
              caPrivateKeyFile = "${tlsFixture}/ca-key.pem";

              declarativeAllow =
                map (mkHttpRule [ "GET" ]) [
                  "http://169.254.100.1:8008/allowed"
                  "http://169.254.100.1:8080/allowed"
                  "http://169.254.100.1:8008/stream"
                  "https://169.254.100.1:8443/allowed"
                  "https://h3-allowed.test:443/allowed"
                  "https://h3-allowed-v6.test:443/allowed"
                  "https://allowed.test:8443/allowed"
                ]
                ++ [
                  (mkHttpRule [ "CONNECT" ] "https://h3-allowed.test:443/webtransport")
                  (mkHttpAll "http://169.254.100.1:8008/doh-ech")
                  (mkHttpAll "http://169.254.100.1:8008/doh-dnssec")
                ];

              declarativeDeny = map mkHttpAll [
                "http://169.254.100.1:8008/denied"
                "https://169.254.100.1:8443/denied"
                "https://h3-denied.test:443/denied"
                "https://h3-denied.test:443/webtransport-denied"
              ];

              http3 = {
                enable = true;
                altUdpPorts = [ 4444 ];
              };

              upstreamAllowCidrs = [
                "169.254.100.1/32"
                "fd00:dead:beef::1/128"
              ];
            };

            loopback = loopbackPorts;
            vethHost = "asbx-test-host";
            vethNetns = "asbx-test-ns";
          };

          packages = proxyNetworkPackages;

          policy = {
            interactiveApproval = false;
            uiBackend = "none";
          };

          policy.filesystem.declarativeAllow = allFiles;
        };

        networking.firewall.interfaces.asbx-test-host = {
          allowedTCPPorts = [
            8008
            8080
            8443
          ];

          allowedUDPPorts = [
            443
            4444
          ];
        };

        systemd.services = loopbackServices // {
          agent-sandbox-vm-dns = mkDnsService [
            "--address=/allowed.test/169.254.100.1"
            "--address=/denied.test/169.254.100.1"
            "--address=/h3-allowed.test/169.254.100.1"
            "--address=/h3-allowed-v6.test/fd00:dead:beef::1"
            "--address=/h3-denied.test/169.254.100.1"
          ];

          agent-sandbox-vm-h3-http = {
            description = "HTTP/3 origin for the sandbox e2e check";
            after = [ "network.target" ];
            wantedBy = [ "multi-user.target" ];

            serviceConfig = {
              AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
              CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];

              ExecStart = lib.escapeShellArgs [
                "${sandboxPkg}/bin/h3-origin"
                "--address"
                "::"
                "--port"
                "443"
                "--certificate"
                "${tlsFixture}/server-cert.pem"
                "--private-key"
                "${tlsFixture}/server-key.pem"
                "--alt-svc-file"
                "/var/lib/h3-origin/alt-svc"
                "--log"
                "/var/log/h3-origin.log"
              ];

              Restart = "on-failure";
              StateDirectory = "h3-origin";
            };

            preStart = "echo -n 169.254.100.1:4444 > /var/lib/h3-origin/alt-svc";
          };

          # Host localhost ports outside `loopback.tcpPorts`/`udpPorts`,
          # reachable only through network policy.
          agent-sandbox-vm-localhost-18094 = mkTcpEcho 18094;
          agent-sandbox-vm-localhost-18095 = mkTcpEcho 18095;
          agent-sandbox-vm-localhost-udp-18096 = loopUdp "UDP4-RECVFROM:18096,bind=127.0.0.1" [ ] false;
          agent-sandbox-vm-udp-18082 = loopUdp "UDP4-RECVFROM:18082" [ ] false;
          agent-sandbox-vm-udp-18083 = loopUdp "UDP4-RECVFROM:18083" [ ] false;
        };
      };

  pyLoopbackBridgeHelper = ''
    def check_loopback_bridge(node, package, wrapper=()):
        for unit in (
            "agent-sandbox-loopback.service",
            "agent-sandbox-vm-loopback-host.service",
            "agent-sandbox-vm-loopback-sandbox.service",
            "agent-sandbox-vm-loopback6-host.service",
            "agent-sandbox-vm-loopback6-sandbox.service",
            "agent-sandbox-vm-loopback-udp-host.service",
            "agent-sandbox-vm-loopback-udp-sandbox.service",
            "agent-sandbox-vm-loopback-udp6-host.service",
            "agent-sandbox-vm-loopback-udp6-sandbox.service",
        ):
            node.wait_for_unit(unit)
        for url in ("http://127.0.0.1:18089/", "http://127.0.0.1:18090/", "http://[::1]:18089/", "http://[::1]:18090/"):
            cmd = f"curl --noproxy '*' --fail --silent --max-time 5 '{url}' >/dev/null"
            node.succeed(cmd)
            sandbox_shell(node, package, cmd, wrapper=wrapper)
        for tag, addr, unit in (
            ("host-udp", "UDP4:127.0.0.1:18092", "agent-sandbox-vm-loopback-udp-host.service"),
            ("sandbox-udp", "UDP4:127.0.0.1:18093", "agent-sandbox-vm-loopback-udp-sandbox.service"),
            ("host-udp6", "UDP6:[::1]:18092", "agent-sandbox-vm-loopback-udp6-host.service"),
            ("sandbox-udp6", "UDP6:[::1]:18093", "agent-sandbox-vm-loopback-udp6-sandbox.service"),
        ):
            node.succeed(f"printf {tag} | timeout 5 ${pkgs.socat}/bin/socat - '{addr}' | grep -q {tag}")
            node.succeed(f"systemctl restart {unit}; sleep 0.2")
            sandbox_shell(node, package, f"printf {tag} | timeout 5 socat - '{addr}' | grep -q {tag}", wrapper=wrapper)
  '';

  pySandboxHelpers = ''
    def command(*args):
        return shlex.join(str(arg) for arg in args)

    def sandbox_command(node, args, *, wrapper=(), expect_success=True):
        return (node.succeed if expect_success else node.fail)(command("runuser", "-u", "sandbox", "--", *wrapper, *args), timeout=60)

    def sandbox_shell(node, package, script, *, wrapper=(), cwd=None, env=(), expect_success=True):
        argv = [*env, package, "-c", script]
        if cwd is not None:
            argv = ["sh", "-c", f"cd {shlex.quote(cwd)} && exec {shlex.join(argv)}"]
        return sandbox_command(node, argv, wrapper=wrapper, expect_success=expect_success)

    def sandbox_exec(node, package, *args, wrapper=(), expect_success=True):
        return sandbox_command(node, [package, *args], wrapper=wrapper, expect_success=expect_success)
  '';

  pySessionWrapper = ''
    session_wrapper = (
        "env",
        "XDG_RUNTIME_DIR=/run/user/1000",
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    )
  '';

  # Allows a project policy file on the test user's behalf: records its layer
  # as known, as answering policyd's question would. Sudo rules stay
  # unconfirmed. Call it once policyd has started.
  pyTrustHelper = ''
    def trust_project(node, root, package=""):
        node.succeed(f"${pkgs.python3}/bin/python3 ${trustScript} {shlex.quote(root)} {package}")
  '';

  resourceApprovalPolicy = mkJsonPolicy "resource-approval" {
    # The nscd deny below sends user lookups to these files; an unanswered
    # prompt for them would freeze the sandbox for the whole scenario.
    filesystem = allowOnly [
      (mkFsRule "/etc/passwd" "read")
      (mkFsRule "/etc/group" "read")
    ];

    resources = denyOnly [ (mkSockRule "/var/run/nscd/socket" "connect") ];
  };

  resourcePackages = [ (mkBashE "sandbox-resource-bash" { }) ];

  resourcePolicy = mkJsonPolicy "resource" {
    resources = allowOnly [
      (mkSockRule "/run/agent-sandbox-test/echo.sock" "connect")
      (mkSockRule "/run/agent-sandbox-test/echo.sock" "send")
      (devRule "/dev/agent-sandbox-test-device" "open_read")
    ];
  };

  sandboxPkg = inputs.self.packages.${pkgs.stdenv.hostPlatform.system}.agent-sandbox;

  sudoApprovePackages = [
    (mkBashE "sandbox-sudo-approve-bash" { readonlyDirs = [ "~/.config/agent-sandbox" ]; })
    # The FUSE clients the fusermount3 shim serves.
    (mkBashE "sandbox-sudo-approve-fuse-bash" {
      extraPkgs = commonExtraPkgs ++ [
        pkgs.bindfs
        pkgs.gocryptfs
      ];

      readwriteDirs = [ "~/sandbox-readwrite" ];
    })
  ];

  sudoDenyPackages = [ (mkBashE "sandbox-sudo-deny-bash" { }) ];

  sudoPolicy = mkJsonPolicy "sudo" {
    sudo = allowOnly [
      {
        argv = [
          "id"
          "**"
        ];

        comment = "VM elevation contract";
      }
      {
        argv = [
          "pwd"
          "**"
        ];
      }
    ];
  };

  testUser = {
    extraGroups = [ "dialout" ];
    group = "users";
    home = "/home/user";
    isNormalUser = true;
    linger = true;
    uid = 1000;
  };

  tlsFixture =
    pkgs.runCommand "agent-sandbox-vm-tls-fixture" { nativeBuildInputs = [ pkgs.openssl ]; }
      ''
        mkdir -p "$out"
        openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
          -subj '/CN=agent-sandbox VM test CA' \
          -addext 'basicConstraints=critical,CA:true,pathlen:1' \
          -addext 'keyUsage=critical,keyCertSign,cRLSign' \
          -keyout "$out/ca-key.pem" -out "$out/ca-cert.pem" >/dev/null 2>&1
        openssl req -new -newkey rsa:2048 -sha256 -nodes \
          -subj '/CN=169.254.100.1' \
          -keyout "$out/server-key.pem" -out "$out/server.csr" >/dev/null 2>&1
        cat > server.ext <<'EOF'
        basicConstraints=critical,CA:false
        keyUsage=critical,digitalSignature,keyEncipherment
        extendedKeyUsage=serverAuth
        subjectAltName=IP:169.254.100.1,IP:fd00:dead:beef::1,DNS:h3-allowed.test,DNS:h3-allowed-v6.test,DNS:h3-denied.test
        EOF
        openssl x509 -req -sha256 -days 3650 \
          -in "$out/server.csr" \
          -CA "$out/ca-cert.pem" -CAkey "$out/ca-key.pem" -CAcreateserial \
          -extfile server.ext -out "$out/server-cert.pem" >/dev/null 2>&1
        rm "$out/server.csr" "$out/ca-cert.srl"
      '';

  trustScript = pkgs.writeText "agent-sandbox-vm-trust-project.py" ''
    import json, os, sys

    state_path = "/var/lib/agent-sandbox/project-trust.json"
    try:
        with open(state_path) as handle:
            state = json.load(handle)
    except (FileNotFoundError, ValueError):
        state = {"files": [], "sudo": []}
    state["files"].append({
        "uid": ${toString testUser.uid},
        "project_root": os.path.realpath(sys.argv[1]),
        "package": sys.argv[2] if len(sys.argv) > 2 else None,
        "sha256": None,
    })
    with open(os.open(state_path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        json.dump(state, handle)
    os.replace(state_path + ".new", state_path)
  '';
}
