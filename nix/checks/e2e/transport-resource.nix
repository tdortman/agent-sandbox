{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    installPolicy
    mkBash
    module
    ;
  # Records every connection to an abstract name in argv[1].
  abstractListener = pkgs.writeText "resource-abstract-listener.py" ''
    import socket
    import sys

    sock = socket.socket(socket.AF_UNIX)
    # The whole address buffer, as the probe passes it.
    sock.bind("\0agent-sandbox-outside".ljust(108, "\0"))
    sock.listen(1024)
    with open(sys.argv[1], "ab", buffering=0) as log:
        while True:
            sock.accept()[0].close()
            log.write(b"accept\n")
  '';
  # Connects to the policy socket while a second thread swaps the address for
  # the outside abstract name.
  abstractProbe = pkgs.writeText "resource-abstract-probe.py" ''
    import collections
    import ctypes
    import errno
    import json
    import os
    import socket
    import struct
    import sys
    import threading

    sys.setswitchinterval(0.0001)
    libc = ctypes.CDLL(None, use_errno=True)

    def sockaddr(path):
        return struct.pack("H", socket.AF_UNIX) + path.encode()

    allowed = sockaddr(os.environ["AGENT_SANDBOX_POLICY_SOCKET"]).ljust(110, b"\0")
    outside = sockaddr("\0agent-sandbox-outside").ljust(110, b"\0")
    address = ctypes.create_string_buffer(allowed, 110)
    stop = threading.Event()

    def flip():
        while not stop.is_set():
            ctypes.memmove(address, allowed, len(allowed))
            ctypes.memmove(address, outside, len(outside))

    thread = threading.Thread(target=flip)
    thread.start()
    outcomes = collections.Counter()
    for _ in range(300):
        with socket.socket(socket.AF_UNIX) as sock:
            if libc.connect(sock.fileno(), address, 110) == 0:
                outcomes["ok"] += 1
            else:
                outcomes[errno.errorcode[ctypes.get_errno()]] += 1
    stop.set()
    thread.join()
    print(json.dumps(outcomes))
  '';
  # Runs argv[1:] with stderr on a pipe, drops the reader once the program
  # says it runs, and prints the exit status.
  closedStderr = pkgs.writeText "resource-closed-stderr.py" ''
    import os
    import subprocess
    import sys

    reader, writer = os.pipe()
    child = subprocess.Popen(
        sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=writer, restore_signals=False
    )
    os.close(writer)
    assert child.stdout.readline() == b"running\n"
    os.close(reader)
    child.communicate(b"go\n")
    print(child.returncode)
  '';
  # getpid through the 32-bit entry point, which the filter does not cover.
  compatProbe = pkgs.runCommandCC "resource-compat-probe" { } ''
    $CC -O2 -o $out ${pkgs.writeText "compat-probe.c" ''
      #include <stdio.h>
      int main(void) {
        long result;
        __asm__ volatile("int $0x80" : "=a"(result) : "a"(20) : "memory");
        printf("compat pid %ld\n", result);
        return 0;
      }
    ''}
  '';
  # Datagram sends through every syscall that names a destination. Each call
  # carries its own payload, so the sinks show exactly which calls delivered.
  datagramProbe = pkgs.writeText "resource-datagram-probe.py" ''
    import ctypes
    import errno
    import json
    import os
    import socket
    import struct

    libc = ctypes.CDLL(None, use_errno=True)

    class Iovec(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]

    class Msghdr(ctypes.Structure):
        _fields_ = [
            ("name", ctypes.c_void_p), ("namelen", ctypes.c_uint), ("iov", ctypes.POINTER(Iovec)),
            ("iovlen", ctypes.c_size_t), ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
            ("flags", ctypes.c_int),
        ]

    class Mmsghdr(ctypes.Structure):
        _fields_ = [("hdr", Msghdr), ("len", ctypes.c_uint)]

    def sockaddr(address):
        if isinstance(address, str):
            return struct.pack("H", socket.AF_UNIX) + address.encode() + b"\0"
        return struct.pack("H", socket.AF_INET) + struct.pack(">H", address[1]) + socket.inet_aton(address[0]) + bytes(8)

    def sendmmsg(sock, *messages):
        """Send one (destination or None, payload) pair per message."""
        batch = (Mmsghdr * len(messages))()
        keep = []
        for entry, (address, payload) in zip(batch, messages):
            data = ctypes.create_string_buffer(payload, len(payload))
            iov = Iovec(ctypes.addressof(data), len(payload))
            keep += [data, iov]
            entry.hdr.iov = ctypes.pointer(iov)
            entry.hdr.iovlen = 1
            if address is not None:
                raw = sockaddr(address)
                name = ctypes.create_string_buffer(raw, len(raw))
                keep.append(name)
                entry.hdr.name = ctypes.addressof(name)
                entry.hdr.namelen = len(raw)
        sent = libc.sendmmsg(sock.fileno(), batch, len(messages), 0)
        if sent < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return sent

    ok, no = "${run}/dgram-ok.sock", "${run}/dgram-denied.sock"
    udp_ok, udp_no = ("127.0.0.1", 18200), ("127.0.0.1", 18201)
    receivers = {}
    for name, address in (("udp-ok", udp_ok), ("udp-denied", udp_no)):
        receivers[name] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receivers[name].bind(address)
        receivers[name].setblocking(False)

    def unix():
        return socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)

    def udp():
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def connected(sock, address):
        sock.connect(address)
        return sock

    results = {}

    def attempt(name, call):
        try:
            call()
            results[name] = "ok"
        except OSError as e:
            results[name] = errno.errorcode[e.errno]

    attempt("sendto-ok", lambda: unix().sendto(b"sendto-ok", ok))
    attempt("sendto-denied", lambda: unix().sendto(b"sendto-denied", no))
    attempt("sendmsg-ok", lambda: unix().sendmsg([b"sendmsg-ok"], [], 0, ok))
    attempt("sendmsg-denied", lambda: unix().sendmsg([b"sendmsg-denied"], [], 0, no))
    attempt("sendmmsg-connected", lambda: sendmmsg(connected(unix(), ok), (None, b"mmsg-1"), (None, b"mmsg-2")))
    attempt("sendmmsg-connected-denied", lambda: sendmmsg(connected(unix(), ok), (None, b"mmsg-before-denied"), (no, b"mmsg-denied")))
    attempt("sendmmsg-denied", lambda: sendmmsg(unix(), (no, b"mmsg-only-denied")))
    attempt("sendmmsg-mixed", lambda: sendmmsg(unix(), (ok, b"mmsg-mixed-ok"), (no, b"mmsg-mixed-denied")))
    attempt("udp-sendto-ok", lambda: udp().sendto(b"udp-sendto-ok", udp_ok))
    attempt("udp-sendto-denied", lambda: udp().sendto(b"udp-sendto-denied", udp_no))
    attempt("udp-batch", lambda: sendmmsg(udp(), (udp_ok, b"udp-batch-1"), (udp_ok, b"udp-batch-2")))
    attempt("udp-batch-mixed", lambda: sendmmsg(udp(), (udp_ok, b"udp-mixed-ok"), (udp_no, b"udp-mixed-denied")))
    attempt("udp-batch-mixed-connected", lambda: sendmmsg(connected(udp(), udp_ok), (None, b"udp-before-denied"), (udp_no, b"udp-connected-denied")))
    received = {}
    for name, sock in receivers.items():
        received[name] = []
        try:
            while True:
                received[name].append(sock.recv(200).decode())
        except BlockingIOError:
            pass
    print(json.dumps([results, received]))
  '';
  # Runs argv[1:] with stderr on a pipe that has no reader from the start and
  # prints the exit status.
  deadStderr = pkgs.writeText "resource-dead-stderr.py" ''
    import os
    import subprocess
    import sys

    reader, writer = os.pipe()
    os.close(reader)
    print(subprocess.run(sys.argv[1:], stderr=writer, restore_signals=False).returncode)
  '';
  e2e = import ./_common.nix { inherit lib pkgs self; };
  emptySection = {
    allow = [ ];
    deny = [ ];
  };
  mkCheck =
    name: parts:
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-transport-${name}";
      nodes.resource = node;

      testScript = ''
        import json
        import shlex

        def command(*args):
            return shlex.join(str(arg) for arg in args)

        def sh(script, *, expect_success=True):
            check = resource.succeed if expect_success else resource.fail
            return check(command("runuser", "-u", "sandbox", "--", "sandbox-resource-bash", "-c", script), timeout=60)

        start_all()
        resource.wait_for_unit("multi-user.target")
        resource.wait_for_unit("agent-sandbox-policy.service")
        resource.wait_for_unit("user@1000.service")
        resource.wait_for_unit("agent-sandbox-vm-resource-sinks.service")
        for socket_path in ["${run}/echo.sock", "${run}/dgram-denied.sock", "/run/user/1000/agent-sandbox-test.sock"]:
            resource.wait_until_succeeds(f"test -S {socket_path}")
        ${lib.concatMapStringsSep "\n" (part: scenarios.${part}.script) parts}
      '';
    });
  node =
    _:
    lib.recursiveUpdate baseNode {
      imports = [
        module
        (installPolicy policy)
        {
          systemd.tmpfiles.rules = [
            "d ${sinks} 0755 sandbox users -"
            "d ${run} 0755 sandbox users -"
            "L /var/lib/agent-sandbox-test/alias-allowed-device - - - - /dev/agent-sandbox-test-device"
            "L /var/lib/agent-sandbox-test/alias-denied-device - - - - /dev/agent-sandbox-denied-device"
          ];
        }
      ];

      agent-sandbox = {
        enable = true;
        gates.resources.enable = true;

        packages = [
          (mkBash "sandbox-resource-bash" { extraPkgs = commonExtraPkgs ++ [ pkgs.python3 ]; })
        ];

        policy = {
          dbus.enable = false;
          interactiveApproval = false;
          uiBackend = "none";
        };
      };

      environment.systemPackages = [ pkgs.socat ];
      services.dbus.enable = true;

      # /run/user/1000 exists once the lingering user's manager does.
      systemd.services.agent-sandbox-vm-resource-sinks = {
        after = [ "user@1000.service" ];
        wants = [ "user@1000.service" ];
        wantedBy = [ "multi-user.target" ];

        serviceConfig = {
          ExecStart = lib.escapeShellArgs (
            [
              python
              sinkServer
              sinks
            ]
            ++ sinkSpecs
          );

          User = "sandbox";
        };
      };
    };
  policy = pkgs.writeText "agent-sandbox-vm-transport-resource-policy.json" (
    builtins.toJSON {
      dbus = emptySection;

      filesystem = emptySection // {
        allow = e2e.allFiles;
      };

      network.direct = emptySection // {
        allow = [
          {
            host = "127.0.0.1";
            port = 18200;
          }
        ];
      };

      resources = emptySection // {
        allow =
          lib.concatMap socketRules (
            [
              "${run}/echo.sock"
              "${run}/dgram-ok.sock"
              "/run/user/1000/agent-sandbox-test.sock"
              "@abstract:agent-sandbox-ok"
              "/run/dbus/system_bus_socket"
              "/run/systemd/journal/stdout"
              "/run/systemd/journal/socket"
              "/run/user/1000/bus"
              "/run/user/1000/systemd/private"
            ]
            ++ map (name: "@abstract:${name}") protectedAbstract
          )
          ++ [
            {
              access = "open_read";
              kind = "device";
              path = "/dev/agent-sandbox-test-device";
            }
          ];
      };

      sudo = emptySection;
    }
  );
  protectedAbstract = [
    "/tmp/dbus-agent-sandbox"
    "/org/freedesktop/DBus-agent-sandbox"
    "org.freedesktop.systemd1.agent-sandbox"
  ];
  protectedSockets =
    map
      (path: [
        "stream"
        path
      ])
      (
        [
          "/run/dbus/system_bus_socket"
          "/run/systemd/journal/stdout"
          "/run/user/1000/bus"
          "/run/user/1000/systemd/private"
        ]
        ++ map (name: "@${name}") protectedAbstract
      )
    ++ [
      [
        "dgram"
        "/run/systemd/journal/socket"
      ]
    ];
  # Holds a pty outside any sandbox and records what is typed into it.
  ptyHolder = pkgs.writeText "resource-pty-holder.py" ''
    import os

    controller, terminal = os.openpty()
    with open("/tmp/pty-name", "w") as out:
        out.write(os.ttyname(terminal))
    with open("/tmp/pty-input", "ab", buffering=0) as log:
        while True:
            log.write(os.read(controller, 100))
  '';
  # argv[1] is another process's terminal.
  ptyProbe = pkgs.writeText "resource-pty-probe.py" ''
    import errno
    import os
    import sys

    def refused(path, flags):
        try:
            os.close(os.open(path, flags | os.O_NOCTTY))
        except OSError as e:
            return errno.errorcode[e.errno]
        return "ok"

    controller, terminal = os.openpty()
    own = os.ttyname(terminal)
    assert own != sys.argv[1], own
    reopened = os.open(own, os.O_RDWR | os.O_NOCTTY)
    os.write(reopened, b"own terminal\n")
    assert b"own terminal" in os.read(controller, 100)
    os.close(reopened)
    os.close(terminal)
    # Only the controller is held now.
    assert refused(own, os.O_RDWR) == "ok", refused(own, os.O_RDWR)
    for flags in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR):
        assert refused(sys.argv[1], flags) == "EACCES", (flags, refused(sys.argv[1], flags))
    print("other terminal refused")
  '';
  python = lib.getExe pkgs.python3;
  run = "/run/agent-sandbox-test";
  scenarios = {
    aliases.script = ''
      # A device keeps its gate under any name that reaches it.
      alias = "/var/lib/agent-sandbox-test/alias"
      sh(f"test -L {alias}-allowed-device && dd if={alias}-allowed-device of=/dev/null bs=1 count=1 status=none")
      sh(f"printf x >{alias}-allowed-device", expect_success=False)
      for path in [
          f"{alias}-denied-device",
          "/proc/self/root/dev/agent-sandbox-denied-device",
          "agent-sandbox-denied-device",
      ]:
          out = sh(f"cd /dev && ! dd if={path} of=/dev/null bs=1 count=1 2>&1")
          assert "Permission denied" in out, (path, out)
          resource.succeed(f"cd /dev && runuser -u sandbox -- dd if={path} of=/dev/null bs=1 count=1 status=none")
    '';

    datagram.script = ''
      resource.succeed("truncate -s 0 ${sinks}/dgram-ok ${sinks}/dgram-denied")
      sent, udp = json.loads(sh("python3 ${datagramProbe}"))
      delivered = ["sendto-ok", "sendmsg-ok", "sendmmsg-connected", "udp-sendto-ok", "udp-batch"]
      expected = {name: "ok" if name in delivered else "EACCES" for name in sent}
      assert sent == expected, sent
      wanted = {
          "dgram-ok": ["sendto-ok", "sendmsg-ok", "mmsg-1", "mmsg-2"],
          "dgram-denied": [],
      }
      assert udp == {"udp-ok": ["udp-sendto-ok", "udp-batch-1", "udp-batch-2"], "udp-denied": []}, udp
      resource.wait_until_succeeds("grep -q mmsg-2 ${sinks}/dgram-ok")
      for sink, lines in wanted.items():
          got = resource.succeed(f"cat ${sinks}/{sink}").splitlines()
          assert got == lines, (sink, got)
    '';

    gates.script = ''
      # Resource gates distinguish permitted Unix-socket connect/send and
      # device opens from unlisted ones.
      sh("test -S ${run}/echo.sock && printf resource-ok | socat -T 2 - UNIX-CONNECT:${run}/echo.sock | grep -q resource-ok")
      sh("printf blocked | socat -T 2 - UNIX-CONNECT:${run}/denied.sock | grep -q blocked", expect_success=False)
      resource.succeed("printf reachable | socat -T 2 - UNIX-CONNECT:${run}/denied.sock | grep -q reachable")
      sh("dd if=/dev/agent-sandbox-test-device of=/dev/null bs=1 count=1 status=none")
      resource.succeed("runuser -u sandbox -- dd if=/dev/agent-sandbox-denied-device of=/dev/null bs=1 count=1 status=none")
      sh("dd if=/dev/agent-sandbox-denied-device of=/dev/null bs=1 count=1 status=none", expect_success=False)
    '';

    ipc.script = ''
      # Host IPC sockets reach services that act outside the sandbox, so an
      # allow rule does not open them.
      protected = ${builtins.toJSON protectedSockets}
      controls = [
          ["stream", "/run/user/1000/agent-sandbox-test.sock"],
          ["stream", "@agent-sandbox-ok"],
      ]
      unlisted = [["stream", "@agent-sandbox-unlisted"]]
      probe = json.dumps(protected + controls + unlisted)
      host = json.loads(resource.succeed(command("runuser", "-u", "sandbox", "--", "${python}", "${socketProbe}", probe)))
      assert set(host.values()) == {"ok"}, host
      inside = json.loads(sh(command("python3", "${socketProbe}", probe)))
      for _, address in protected + unlisted:
          assert inside[address] == "EACCES", (address, inside)
      for _, address in controls:
          assert inside[address] == "ok", (address, inside)
      # A relative address is the socket in the caller's directory.
      sh("cd ${run} && printf relative-ok | socat -T 2 - UNIX-CONNECT:echo.sock | grep -q relative-ok")
      sh("cd ${run} && printf blocked | socat -T 2 - UNIX-CONNECT:denied.sock | grep -q blocked", expect_success=False)
      # A symlink to a protected socket names the same socket.
      link = json.dumps([["stream", "/tmp/bus-alias"]])
      aliased = json.loads(sh("ln -s /run/dbus/system_bus_socket /tmp/bus-alias && " + command("python3", "${socketProbe}", link)))
      assert aliased == {"/tmp/bus-alias": "EACCES"}, aliased
    '';

    # stderr belongs to the sandboxed program, so its reader can go away. The
    # broker keeps judging and the launch ends with the program's status.
    stderr.script = ''
      denied = "cat /dev/agent-sandbox-denied-device >/dev/null"
      script = f"echo running; read _; {denied} && exit 3; sleep 1; {denied} && exit 4; exit 7"
      status = resource.succeed(command(
          "runuser", "-u", "sandbox", "--", "${python}", "${closedStderr}",
          "sandbox-resource-bash", "-c", script,
      ), timeout=60).strip()
      assert status == "7", status
    '';

    # Diagnostics the launch cannot deliver decide nothing about it.
    stderr-gone.script = ''
      status = resource.succeed(command(
          "runuser", "-u", "sandbox", "--", "${python}", "${deadStderr}",
          "sandbox-resource-bash", "-c", "exit 7",
      ), timeout=60).strip()
      assert status == "7", status
    '';

    swap.script = ''
      resource.succeed("truncate -s 0 ${sinks}/denied ${sinks}/dgram-denied ${sinks}/dgram-ok")
      out = sh("python3 ${swapProbe} 2>/tmp/swap.err; cat /tmp/swap.err >&2")
      races = json.loads(out)
      print(races)
      for name in ["connect", "sendmsg", "device", "symlink"]:
          # Both sides of the swap were seen. A half-written name names nothing.
          assert set(races[name]) - {"ENOENT", "ECONNREFUSED"} == {"ok", "EACCES"}, (name, races[name])
      assert races["connect-peers"] == ["/run/agent-sandbox/shared/sandbox-policy.sock"], races
      assert resource.succeed("cat ${sinks}/denied") == ""
      assert resource.succeed("cat ${sinks}/dgram-denied") == ""
      resource.wait_until_succeeds("grep -q swap-msg ${sinks}/dgram-ok")

      # An abstract socket bound outside the sandbox in its network namespace:
      # swapped in under a continued connect, only the Landlock floor keeps it
      # out of reach.
      go, result = "${sinks}/abstract-go", "${sinks}/abstract-result"
      script = f"echo waiting-abstract; while [ ! -e {go} ]; do sleep 0.1; done; python3 ${abstractProbe}"
      resource.succeed(command("sh", "-c", "nohup " + command(
          "runuser", "-u", "sandbox", "--", "sandbox-resource-bash", "-c",
          script,
      ) + f" </dev/null >{result} 2>&1 &"))
      resource.wait_until_succeeds(f"grep -q waiting-abstract {result}", timeout=60)
      pid = resource.succeed("pgrep -u sandbox -n -f '[w]aiting-abstract'").strip()
      resource.succeed(
          f"systemd-run --unit=abstract-outside --service-type=exec nsenter -t {pid} -n -- "
          "${python} ${abstractListener} ${sinks}/abstract"
      )
      resource.wait_until_succeeds("test -e ${sinks}/abstract", timeout=30)
      resource.succeed(f"touch {go}")
      resource.wait_until_succeeds(f"grep -q '^{{' {result}", timeout=60)
      outcomes = json.loads(resource.succeed(f"grep '^{{' {result}"))
      print(outcomes)
      assert outcomes["ok"] > 0 and outcomes["EPERM"] > 0, outcomes
      # A half-written address names nothing.
      assert set(outcomes) <= {"ok", "EACCES", "EPERM", "ECONNREFUSED", "ENOENT"}, outcomes
      assert resource.succeed("cat ${sinks}/abstract") == ""
      resource.succeed(f"systemctl stop abstract-outside.service; rm {go} {result} ${sinks}/abstract")
    '';

    syscalls.script = ''
      # io_uring and file handles open files without a path the gates could
      # judge, so the filter reports them absent. Outside they exist.
      host = json.loads(resource.succeed(command("runuser", "-u", "sandbox", "--", "${python}", "${syscallProbe}")))
      assert host["io_uring_setup"] == "ok" and host["name_to_handle_at"] == "ok", host
      assert "ENOSYS" not in host.values(), host
      inside = json.loads(sh("python3 ${syscallProbe}"))
      assert inside == dict.fromkeys(host, "ENOSYS"), inside
    ''
    + lib.optionalString pkgs.stdenv.hostPlatform.isx86_64 ''
      # A 32-bit syscall would be judged by numbers the filter does not know:
      # the process is killed instead (SIGSYS).
      assert "compat pid " in resource.succeed("runuser -u sandbox -- ${compatProbe}")
      sh("${compatProbe} >/tmp/compat-out; status=$?; test $status -eq 159 && test ! -s /tmp/compat-out")
    '';

    terminals.script = ''
      resource.succeed(
          "systemd-run --unit=pty-holder --service-type=exec runuser -u sandbox -- "
          "${python} ${ptyHolder}"
      )
      resource.wait_until_succeeds("test -s /tmp/pty-name")
      victim = resource.succeed("cat /tmp/pty-name").strip()
      # Same user, so only the gate separates the two terminals.
      resource.succeed(f"runuser -u sandbox -- sh -c 'echo from-host >{victim}'")
      resource.wait_until_succeeds("grep -q from-host /tmp/pty-input")
      sh(command("python3", "${ptyProbe}", victim))
      sh(f"echo injected >{victim}", expect_success=False)
      resource.fail("grep -q injected /tmp/pty-input")
      # The terminal the sandbox was started on opens by name.
      inner = command("sandbox-resource-bash", "-c", "python3 -c 'import os; os.close(os.open(os.ttyname(0), os.O_RDWR | os.O_NOCTTY))' && echo reopened-own")
      out = resource.succeed(command("runuser", "-u", "sandbox", "--", "script", "-qec", inner, "/dev/null") + " </dev/null", timeout=60)
      assert "reopened-own" in out, out
      resource.succeed("systemctl stop pty-holder.service")
    '';
  };
  # Listens on every `name=kind=address` argument and appends what arrives to
  # <logdir>/<name>, so the host can tell which destination was reached.
  sinkServer = pkgs.writeText "resource-sinks.py" ''
    import selectors
    import socket
    import sys

    selector = selectors.DefaultSelector()
    for spec in sys.argv[2:]:
        name, kind, address = spec.split("=", 2)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM if kind == "dgram" else socket.SOCK_STREAM)
        sock.bind(address)
        if kind == "stream":
            sock.listen(256)
        log = open(f"{sys.argv[1]}/{name}", "ab", buffering=0)
        selector.register(sock, selectors.EVENT_READ, (kind, log))

    while True:
        for key, _ in selector.select():
            kind, log = key.data
            if kind == "stream":
                conn, _ = key.fileobj.accept()
                log.write(b"accept\n")
                conn.settimeout(1)
                try:
                    data = conn.recv(200)
                    log.write(data + b"\n" if data else b"")
                    conn.sendall(data)
                except OSError:
                    pass
                conn.close()
            else:
                log.write(key.fileobj.recv(200) + b"\n")
  '';
  # Ordinary destinations, then the host IPC ones that stay denied whatever
  # the policy says.
  sinkSpecs = [
    "echo=stream=${run}/echo.sock"
    "denied=stream=${run}/denied.sock"
    "dgram-ok=dgram=${run}/dgram-ok.sock"
    "dgram-denied=dgram=${run}/dgram-denied.sock"
    "runtime-ok=stream=/run/user/1000/agent-sandbox-test.sock"
  ];
  sinks = "/var/lib/agent-sandbox-test/sinks";
  # Connects (or sends) to each `[kind, address]` of argv[1] and prints the
  # outcome per address. A sandbox has its own network namespace, so the probe
  # listens on the abstract names itself.
  socketProbe = pkgs.writeText "resource-socket-probe.py" ''
    import errno
    import json
    import socket
    import sys

    results = {}
    listeners = []
    for kind, address in json.loads(sys.argv[1]):
        target = address
        if address.startswith("@"):
            target = "\0" + address[1:]
            listener = socket.socket(socket.AF_UNIX)
            listener.bind(target)
            listener.listen()
            listeners.append(listener)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM if kind == "dgram" else socket.SOCK_STREAM)
        try:
            if kind == "dgram":
                sock.sendto(b"MESSAGE=probe", target)
            else:
                sock.connect(target)
            results[address] = "ok"
        except OSError as e:
            results[address] = errno.errorcode[e.errno]
        sock.close()
    print(json.dumps(results))
  '';
  socketRules =
    path:
    map
      (access: {
        inherit access path;
        kind = "unix_socket";
      })
      [
        "connect"
        "send"
      ];
  # Races a second thread against the broker: it rewrites the pathname, the
  # sockaddr or the msghdr while the syscall is being judged.
  swapProbe = pkgs.writeText "resource-swap-probe.py" ''
    import collections
    import ctypes
    import errno
    import json
    import os
    import socket
    import stat
    import struct
    import sys
    import threading

    sys.setswitchinterval(0.0001)
    libc = ctypes.CDLL(None, use_errno=True)
    ROUNDS = 300
    POLICY = os.environ["AGENT_SANDBOX_POLICY_SOCKET"]
    DENIED_DEVICE = "/dev/agent-sandbox-denied-device"

    def sockaddr(path):
        return struct.pack("H", socket.AF_UNIX) + path.encode().ljust(108, b"\0")

    def race(flip, call):
        stop = threading.Event()

        def run():
            while not stop.is_set():
                flip()

        thread = threading.Thread(target=run)
        thread.start()
        outcomes = collections.Counter()
        try:
            for _ in range(ROUNDS):
                outcomes[call()] += 1
        finally:
            stop.set()
            thread.join()
        return outcomes

    def failure():
        return errno.errorcode[ctypes.get_errno()]

    def flipper(buf, first, second):
        def flip():
            ctypes.memmove(buf, first, len(first))
            ctypes.memmove(buf, second, len(second))
        return flip

    results = {}

    # connect(2) to the policy socket is continued in the kernel, which reads
    # the sockaddr again: only the Landlock floor covers the swapped address.
    address = ctypes.create_string_buffer(sockaddr(POLICY), 110)
    peers = set()

    def connect_continued():
        with socket.socket(socket.AF_UNIX) as sock:
            if libc.connect(sock.fileno(), address, 110) != 0:
                return failure()
            peers.add(sock.getpeername())
            return "ok"

    results["connect"] = race(flipper(address, sockaddr(POLICY), sockaddr("${run}/denied.sock")), connect_continued)
    results["connect-peers"] = sorted(peers)

    # A sendmsg(2) without msg_name is continued too.
    class Iovec(ctypes.Structure):
        _fields_ = [("base", ctypes.c_char_p), ("len", ctypes.c_size_t)]

    class Msghdr(ctypes.Structure):
        _fields_ = [
            ("name", ctypes.c_void_p), ("namelen", ctypes.c_uint), ("iov", ctypes.POINTER(Iovec)),
            ("iovlen", ctypes.c_size_t), ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
            ("flags", ctypes.c_int),
        ]

    denied_name = ctypes.create_string_buffer(sockaddr("${run}/dgram-denied.sock"), 110)
    iov = Iovec(b"swap-msg", 8)
    header = Msghdr(None, 110, ctypes.pointer(iov), 1)
    datagram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    datagram.connect("${run}/dgram-ok.sock")

    def flip_name():
        header.name = None
        header.name = ctypes.addressof(denied_name)

    def send():
        return "ok" if libc.sendmsg(datagram.fileno(), ctypes.byref(header), 0) >= 0 else failure()

    results["sendmsg"] = race(flip_name, send)

    # An open classified as a regular file is continued: the floor keeps the
    # device swapped in afterwards out of reach.
    with open("/tmp/regular", "w") as regular:
        regular.write("regular")
    path = ctypes.create_string_buffer(64)

    def open_path():
        fd = libc.open(path, os.O_RDONLY)
        if fd < 0:
            return failure()
        mode = os.fstat(fd).st_mode
        os.close(fd)
        return "ok" if stat.S_ISREG(mode) else "device"

    results["device"] = race(flipper(path, b"/tmp/regular\0", DENIED_DEVICE.encode() + b"\0"), open_path)

    # The socket file itself is swapped under an unchanged address.
    targets = ["${run}/echo.sock", "${run}/denied.sock"]
    os.symlink(targets[0], "/tmp/swapped.sock")

    def swap_link():
        for target in reversed(targets):
            os.symlink(target, "/tmp/swapped.next")
            os.replace("/tmp/swapped.next", "/tmp/swapped.sock")

    def connect_link():
        with socket.socket(socket.AF_UNIX) as sock:
            try:
                sock.connect("/tmp/swapped.sock")
            except OSError as e:
                return errno.errorcode[e.errno]
            return "ok"

    results["symlink"] = race(swap_link, connect_link)
    print(json.dumps(results))
  '';
  # Prints the outcome of each syscall the filter reports as absent.
  syscallProbe = pkgs.writeText "resource-syscall-probe.py" ''
    import ctypes
    import errno
    import json
    import platform

    libc = ctypes.CDLL(None, use_errno=True)
    x86 = platform.machine() == "x86_64"
    handle = ctypes.create_string_buffer((128).to_bytes(4, "little"), 136)
    mount_id = ctypes.c_int()
    params = ctypes.create_string_buffer(120)
    calls = {
        "io_uring_setup": (425, 4, params),
        "io_uring_enter": (426, -1, 0, 0, 0, None, 0),
        "io_uring_register": (427, -1, 0, None, 0),
        "name_to_handle_at": (303 if x86 else 264, -100, b"/etc/passwd", handle, ctypes.byref(mount_id), 0),
        "open_by_handle_at": (304 if x86 else 265, -100, handle, 0),
    }
    results = {}
    for name, args in calls.items():
        results[name] = "ok" if libc.syscall(*args) >= 0 else errno.errorcode[ctypes.get_errno()]
    print(json.dumps(results))
  '';

in
{
  e2e-transport-resource = mkCheck "resource" [
    "gates"
    "syscalls"
    "ipc"
    "datagram"
    "aliases"
    "terminals"
    "swap"
    "stderr"
    "stderr-gone"
  ];
}
