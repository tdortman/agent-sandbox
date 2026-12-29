{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    dnsService
    installPolicy
    mkBash
    module
    tlsFixture
    ;
  dialog = import ./_dialog-answer.nix { inherit pkgs; };
  e2e = import ./_common.nix { inherit lib pkgs self; };
  # Everything the probes may reach while policyd runs. Paths, sockets and URLs
  # outside these rules raise a prompt.
  globalPolicy = pkgs.writeText "agent-sandbox-vm-outage-policy.json" (
    builtins.toJSON {
      dbus =
        section
          [
            (mkDbusRule "*" "**" "org.freedesktop.DBus.Introspectable" "Introspect" "method_call" "")
            (mkDbusRule ":*" "/org/freedesktop/DBus" "org.freedesktop.DBus" "NameAcquired" "signal" "s")
          ]
          [ ];

      filesystem = section (map (path: mkRule path "read") [
        "/etc/passwd"
        "/etc/group"
        "/var/lib/agent-sandbox-test/dynamic-read"
      ]) [ ];

      network.direct = section [ ] [ ];

      resources = section (lib.concatMap
        (path: [
          (mkSock path "connect")
          (mkSock path "send")
        ])
        [
          "${socketDir}/allowed.sock"
          "/var/lib/agent-sandbox-test/dbus-runtime"
        ]
      ) [ (mkSock "/var/run/nscd/socket" "connect") ];

      sudo = section [ ] [ ];
    }
  );
  mkDbusRule = destination: object_path: interface: member: message_kind: signature: {
    comment = "global";

    target = {
      inherit
        destination
        interface
        member
        message_kind
        object_path
        signature
        ;

      bus = "session";
      fd_metadata = [ ];
    };
  };
  mkRule = path: access: { inherit access path; };
  mkSock = path: access: mkRule path access // { kind = "unix_socket"; };
  # A long-lived sandboxed client. It reads "<token> <operation> <argument>"
  # lines and answers "<token> <result>" on its open standard streams, so it
  # needs no new file or program while the daemon is away.
  probeClient =
    pkgs.writeScriptBin "outage-probe" # python
      ''
        #!${pkgs.python3.withPackages (ps: [ ps.dbus-fast ])}/bin/python
        import asyncio, errno, os, socket, sys

        from dbus_fast import BusType, Message, MessageType
        from dbus_fast.aio import MessageBus

        HOST = "169.254.100.1"
        loop = asyncio.new_event_loop()
        bus = None

        def fs(path):
            os.close(os.open(path, os.O_RDONLY))
            return "ok"

        def echo(sock, address):
            with sock:
                sock.settimeout(120)
                sock.connect(address)
                sock.sendall(b"ping")
                return "ok" if sock.recv(4) == b"ping" else "closed"

        def tcp(port):
            return echo(socket.socket(socket.AF_INET, socket.SOCK_STREAM), (HOST, int(port)))

        def unix(path):
            return echo(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM), path)

        def udp(port):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(3)
                sock.sendto(b"ping", (HOST, int(port)))
                return "ok" if sock.recv(4) == b"ping" else "closed"

        def http(path):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(120)
                sock.connect((HOST, 8008))
                sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}:8008\r\nConnection: close\r\n\r\n".encode())
                status = sock.makefile("rb").readline().split()
                return status[1].decode() if status else "closed"

        async def introspect():
            global bus
            if bus is None or not bus.connected:
                bus = await MessageBus(bus_type=BusType.SESSION).connect()
            reply = await bus.call(Message(
                destination="org.freedesktop.DBus",
                path="/org/freedesktop/DBus",
                interface="org.freedesktop.DBus.Introspectable",
                member="Introspect",
            ))
            return reply.error_name if reply.message_type == MessageType.ERROR else "ok"

        def dbus(_):
            return loop.run_until_complete(asyncio.wait_for(introspect(), 20))

        operations = {"fs": fs, "tcp": tcp, "unix": unix, "udp": udp, "http": http, "dbus": dbus}
        for line in iter(sys.stdin.readline, ""):
            token, operation, argument = line.split()
            try:
                result = operations[operation](argument)
            except OSError as error:
                result = errno.errorcode.get(error.errno) or type(error).__name__
            except Exception as error:
                result = type(error).__name__
            print(token, result, flush=True)
      '';
  section = allow: deny: { inherit allow deny; };
  socketDir = "/run/agent-sandbox-test";
in
{
  e2e-policyd-outage = pkgs.testers.runNixOSTest (_: {
    name = "e2e-policyd-outage";

    nodes.outage =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate
          (lib.recursiveUpdate (installPolicy globalPolicy) (e2e.httpServers [ { port = 8008; } ]))
          {
            # A module of its own, so these rules extend the base node's.
            imports = [
              module
              {
                systemd.tmpfiles.rules =
                  map (name: "f /var/lib/agent-sandbox-test/${name} 0666 sandbox users - ${name}")
                    [
                      "sess-allow-file"
                      "sess-deny-file"
                      "sess-other-file"
                    ];
              }
            ];

            agent-sandbox = {
              enable = true;
              gates.resources.enable = true;

              network = {
                enable = true;

                declarativeAllow =
                  map
                    (port: {
                      inherit port;
                      host = "169.254.100.1";
                    })
                    [
                      18082
                      18084
                    ];

                dnsForwardTarget = "169.254.100.1:5353";

                httpProxy = {
                  enable = true;
                  caCertificateFile = "${tlsFixture}/ca-cert.pem";
                  caPrivateKeyFile = "${tlsFixture}/ca-key.pem";

                  declarativeAllow = [
                    {
                      methods = [ "GET" ];
                      url = "http://169.254.100.1:8008/allowed";
                    }
                  ];

                  upstreamAllowCidrs = [ "169.254.100.1/32" ];
                };
              };

              packages = [
                (mkBash "sandbox-outage-bash" { extraPkgs = commonExtraPkgs ++ [ probeClient ]; })
              ];

              policy = {
                dbus = {
                  enable = true;
                  socketDirectory = "/var/lib/agent-sandbox-test/dbus-runtime";
                  upstreamAddress = "unix:path=/run/user/1000/bus";
                };

                uiBackend = "qt-dialog";
              };
            };

            services.dbus.enable = true;

            systemd.services =
              let
                echo = listen: service "${pkgs.socat}/bin/socat ${listen} EXEC:${pkgs.coreutils}/bin/cat";
                service = execStart: {
                  wantedBy = [ "multi-user.target" ];

                  serviceConfig = {
                    ExecStart = execStart;
                    Restart = "on-failure";
                    User = "sandbox";
                  };
                };
              in
              {
                agent-sandbox-policy.environment.AGENT_SANDBOX_QT_DIALOG = "${dialog.stub}";
                agent-sandbox-vm-dns = dnsService;

                agent-sandbox-vm-sockets = lib.recursiveUpdate (service (
                  pkgs.writeShellScript "agent-sandbox-vm-outage-sockets" ''
                    for name in allowed sess-allow sess-deny ask-restart ask-stop ask-crash; do
                      ${pkgs.socat}/bin/socat UNIX-LISTEN:${socketDir}/$name.sock,fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat &
                    done
                    wait
                  ''
                )) { serviceConfig.RuntimeDirectory = "agent-sandbox-test"; };

                agent-sandbox-vm-tcp = echo "TCP4-LISTEN:18084,fork,reuseaddr";
                agent-sandbox-vm-udp = echo "UDP4-RECVFROM:18082,fork,reuseaddr";
              };
          }
      );

    testScript = ''
      import itertools
      import json
      import shlex
      import time

      def command(*args):
          return shlex.join(str(arg) for arg in args)

      PENDING = "runuser -u sandbox -- agent-sandbox-approve pending"
      FILES = "/var/lib/agent-sandbox-test"
      SOCKETS = "${socketDir}"
      tokens = itertools.count()
      ${dialog.helpers}

      def start_probe(tag):
          fifo, out = f"/tmp/{tag}.in", f"/tmp/{tag}.out"
          launch = command(
              "runuser", "-u", "sandbox", "--", "env",
              "XDG_RUNTIME_DIR=/run/user/1000",
              "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
              f"AGENT_SANDBOX_SESSION_ID=vm-outage-{tag}",
              "sandbox-outage-bash", "-c", "exec outage-probe",
          )
          outage.succeed(f"mkfifo -m 0666 {fifo}")
          outage.succeed(command(
              "systemd-run", f"--unit=probe-{tag}", "--service-type=exec",
              "--working-directory=/home/user/sandbox-cwd",
              "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin",
              "sh", "-c", f"exec {launch} <{fifo} >{out} 2>/tmp/{tag}.err",
          ))
          outage.succeed(f"sh -c 'exec 3>{fifo}; sleep 900' >/dev/null 2>&1 &")

      def send(tag, operation, argument="-"):
          token = next(tokens)
          outage.succeed(f"printf '%s\\n' '{token} {operation} {argument}' > /tmp/{tag}.in")
          return token

      def receive(tag, token, timeout=60):
          try:
              outage.wait_until_succeeds(f"grep -q '^{token} ' /tmp/{tag}.out", timeout=timeout)
          except Exception:
              print(outage.execute(f"cat /tmp/{tag}.err /tmp/{tag}.out; {PENDING}; cat /tmp/dialog-stub.log")[1])
              raise
          return outage.succeed(f"grep '^{token} ' /tmp/{tag}.out").split()[1]

      def ask(tag, operation, argument="-"):
          return receive(tag, send(tag, operation, argument))

      def pending_ids(needle):
          lines = outage.succeed(PENDING).splitlines()
          return [line.split("\t")[0] for line in lines if needle in line]

      def wait_pending(needle, known=()):
          for _ in range(300):
              new = [ident for ident in pending_ids(needle) if ident not in known]
              if new:
                  return new[0]
              time.sleep(0.1)
          raise AssertionError(f"no prompt for {needle}: {outage.succeed(PENDING)}")

      def answer(verb, ident, *scope):
          outage.succeed(command("runuser", "-u", "sandbox", "--", "agent-sandbox-approve", verb, ident, *scope))

      def journal_count(unit, needle):
          return int(outage.succeed(
              f"journalctl -u {unit} --no-pager | grep -c {shlex.quote(needle)} || true"
          ).strip())

      POLICYD_UNITS = ["agent-sandbox-policy.socket", "agent-sandbox-policy-proxy.socket", "agent-sandbox-policy.service"]

      def drop_in(unit):
          return f"/run/systemd/system/{unit}.d"

      def stop_policyd():
          # The proxy restarts itself and wants policyd, so a plain stop does
          # not keep policyd down: an unmet condition does.
          for unit in POLICYD_UNITS:
              outage.succeed(
                  f"mkdir -p {drop_in(unit)} && "
                  f"printf '[Unit]\\nConditionPathExists=/run/never\\n' > {drop_in(unit)}/down.conf"
              )
          outage.succeed("systemctl daemon-reload")
          outage.succeed(command("systemctl", "stop", *POLICYD_UNITS))

      def start_policyd():
          for unit in POLICYD_UNITS:
              outage.succeed(f"rm -r {drop_in(unit)}")
          outage.succeed("systemctl daemon-reload && systemctl reset-failed")
          outage.succeed(command("systemctl", "start", *POLICYD_UNITS))
          for unit in ("policy", "proxy", "proxy-route"):
              outage.wait_for_unit(f"agent-sandbox-{unit}.service")

      start_all()
      outage.wait_for_unit("multi-user.target")
      outage.wait_for_unit("user@1000.service")
      for unit in ("policy", "proxy", "proxy-route", "nfq", "vm-dns", "vm-tcp", "vm-udp", "vm-sockets", "vm-http-8008"):
          outage.wait_for_unit(f"agent-sandbox-{unit}.service", timeout=120)
      outage.wait_until_succeeds(f"test -S {SOCKETS}/ask-crash.sock")

      # 1. With policyd stopped, every gate a running sandbox has refuses what it
      # allowed a moment before, and nothing reaches the origin. The same sandbox
      # gets everything back once policyd runs again.
      # Operation, argument, the answer with policyd and the refusal without it.
      everything = [
          ("fs", f"{FILES}/dynamic-read", "ok", "EPERM"),
          ("unix", f"{SOCKETS}/allowed.sock", "ok", "EACCES"),
          ("tcp", "18084", "ok", "ECONNREFUSED"),
          ("udp", "18082", "ok", "TimeoutError"),
          ("http", "/allowed", "200", "ECONNREFUSED"),
          ("dbus", "-", "ok", "org.freedesktop.DBus.Error.AccessDenied"),
      ]
      start_probe("down")
      for operation, argument, result, _ in everything:
          got = ask("down", operation, argument)
          assert got == result, f"{operation} {argument}: {got}"
      requests = journal_count("agent-sandbox-vm-http-8008", "GET /allowed")
      assert requests > 0, "the origin does not log the requests it serves"

      stop_policyd()
      # The monitor drops its local grants at its next policy refetch.
      time.sleep(3)
      for operation, argument, _, refusal in everything:
          got = ask("down", operation, argument)
          assert got == refusal, f"{operation} {argument} without policyd: {got}"
      assert journal_count("agent-sandbox-vm-http-8008", "GET /allowed") == requests, "a request reached the origin"
      outage.fail("systemctl is-active --quiet agent-sandbox-policy.service")
      outage.fail("pgrep -f '^[^ ]*agent-sandbox-policyd '")

      start_policyd()
      for operation, argument, result, _ in everything:
          for attempt in range(30):
              got = ask("down", operation, argument)
              if got == result:
                  break
              time.sleep(1)
          assert got == result, f"{operation} {argument} stayed refused after policyd came back: {got}"

      # 2. Session answers, allow and deny, for a file, a socket and a URL, still
      # hold after a restart: nothing is asked again.
      decided = [
          ("fs", f"{FILES}/sess-allow-file", "sess-allow-file", "allow", "ok"),
          ("fs", f"{FILES}/sess-deny-file", "sess-deny-file", "deny", "EPERM"),
          ("unix", f"{SOCKETS}/sess-allow.sock", "sess-allow.sock", "allow", "ok"),
          ("unix", f"{SOCKETS}/sess-deny.sock", "sess-deny.sock", "deny", "EACCES"),
          ("http", "/sess-allow", "8008/sess-allow", "allow", "404"),
          ("http", "/sess-deny", "8008/sess-deny", "deny", "403"),
      ]
      init_dialog_answers(outage)
      for _, _, match, action, _ in decided:
          queue_answer(outage, match, reply(action, "session"))
      start_probe("sess")
      for operation, argument, _, _, result in decided:
          got = ask("sess", operation, argument)
          assert got == result, f"{operation} {argument}: {got}"
      prompts = dialog_count(outage, "sess-")
      assert prompts == len(decided), f"expected one review per target, got {prompts}"

      outage.succeed("systemctl restart agent-sandbox-policy.service")
      outage.wait_for_unit("agent-sandbox-policy.service")
      # The running UI retries every two seconds, and takes its session, and its
      # answers, back once it reconnects.
      time.sleep(6)
      for operation, argument, _, _, result in decided:
          got = ask("sess", operation, argument)
          assert got == result, f"{operation} {argument} after the restart: {got}"
      assert dialog_count(outage, "sess-") == prompts, "an answered target was asked again"

      # A target without a decision is still asked, so the silence above came
      # from the restored answers.
      other = send("sess", "fs", f"{FILES}/sess-other-file")
      answer("deny", wait_pending(f"{FILES}/sess-other-file"))
      assert receive("sess", other) == "EPERM"

      # 3. A prompt holds the sandbox frozen. A restart, a stop and a crash of
      # policyd must each leave it running again, with the access refused or
      # asked anew.
      start_probe("freeze")
      assert ask("freeze", "fs", f"{FILES}/dynamic-read") == "ok"
      # The newest probe is this one.
      probe_pid = outage.succeed("pgrep -u sandbox -f '^[^ ]*python[^ ]* [^ ]*outage-probe$' | tail -n 1").strip()
      scope = "/sys/fs/cgroup" + outage.succeed(f"sed -n 's/^0:://p' /proc/{probe_pid}/cgroup").strip()
      assert "agent-sandbox-" in scope, scope

      def wait_frozen(state):
          outage.wait_until_succeeds(f"test $(cat {scope}/cgroup.freeze) = {state}", timeout=15)

      def prompt_for_socket(name):
          token = send("freeze", "unix", f"{SOCKETS}/{name}.sock")
          ident = wait_pending(f"{SOCKETS}/{name}.sock")
          wait_frozen(1)
          outage.fail(f"grep -q '^{token} ' /tmp/freeze.out")
          return token, ident

      def settle(name, token, ident):
          # Either the access was refused, or a new prompt asks for it again.
          for _ in range(600):
              if outage.execute(f"grep -q '^{token} ' /tmp/freeze.out")[0] == 0:
                  result = receive("freeze", token)
                  assert result == "EACCES", f"{name}: {result} without an answer"
                  break
              again = [other for other in pending_ids(f"{SOCKETS}/{name}.sock") if other != ident]
              if again:
                  answer("approve", again[0], "once")
                  result = receive("freeze", token)
                  assert result == "ok", f"{name}: approved anew but {result}"
                  break
              time.sleep(0.1)
          else:
              raise AssertionError(f"{name}: the sandbox stayed stuck: {outage.execute(f'cat {scope}/cgroup.freeze')}")
          print(f"{name} with a prompt open: {result}")
          wait_frozen(0)

      token, ident = prompt_for_socket("ask-restart")
      outage.succeed("systemctl restart agent-sandbox-policy.service")
      outage.wait_for_unit("agent-sandbox-policy.service")
      settle("ask-restart", token, ident)

      token, ident = prompt_for_socket("ask-stop")
      stop_policyd()
      wait_frozen(0)
      assert receive("freeze", token) == "EACCES", "a stopped policyd did not refuse the access"
      start_policyd()

      token, ident = prompt_for_socket("ask-crash")
      daemon = outage.succeed("systemctl show -p MainPID --value agent-sandbox-policy.service").strip()
      outage.succeed(f"kill -KILL {daemon}")
      outage.wait_until_succeeds(
          "pid=$(systemctl show -p MainPID --value agent-sandbox-policy.service); "
          f"test $pid != 0 && test $pid != {daemon}",
          timeout=30,
      )
      settle("ask-crash", token, ident)
      assert ask("freeze", "fs", f"{FILES}/dynamic-read") == "ok"
    '';
  });
}
