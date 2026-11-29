{
  lib,
  pkgs,
  inputs,
  ...
}:
let
  inherit (e2e)
    baseNode
    dynamicPackages
    dynamicPolicy
    installPolicy
    module
    ;
  e2e = import ../e2e/common.nix {
    inherit inputs lib pkgs;
  };
in
pkgs.testers.runNixOSTest (_: {
  name = "e2e-filesystem-dynamic";
  node.specialArgs = { inherit inputs; };

  nodes.dynamic =
    _:
    lib.recursiveUpdate baseNode (
      lib.recursiveUpdate (installPolicy dynamicPolicy) {
        imports = [
          module

          # FUSE clients the sandbox mounts through the fusermount3 shim.
          {
            boot.kernelModules = [ "fuse" ];

            environment.systemPackages = [
              pkgs.bindfs
              pkgs.gocryptfs
            ];
          }
        ];

        agent-sandbox = {
          enable = true;
          gates.filesystem.enable = true;
          packages = dynamicPackages;

          policy = {
            exportedNix = "/var/lib/agent-sandbox/exported-policy.nix";

            filesystem.declarativeAllow = [
              {
                access = "read";
                path = "/var/lib/agent-sandbox-test/dynamic-unwritable";
              }
            ];

            interactiveApproval = false;
            uiBackend = "none";
          };
        };

        # The kernel default, pinned: the broker can read only its own
        # descendants' syscall arguments.
        boot.kernel.sysctl."kernel.yama.ptrace_scope" = 1;

        # Read-only superblock fixture for ignore-mark regressions: a tmpfs
        # remounted read-only reports `ro` in its mountinfo super options, so
        # fsmon may install inode ignore marks here. A read-only bind or bare
        # mode bits would still admit aliases through a writable mount.
        systemd.services.agent-sandbox-vm-ro-frozen = {
          before = [ "agent-sandbox-policy.service" ];
          wantedBy = [ "multi-user.target" ];

          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };

          script = ''
            install -d -m 0755 /var/lib/agent-sandbox-test/ro-frozen
            if ! mountpoint -q /var/lib/agent-sandbox-test/ro-frozen; then
              mount -t tmpfs -o size=16m tmpfs /var/lib/agent-sandbox-test/ro-frozen
              printf ro-frozen-marker > /var/lib/agent-sandbox-test/ro-frozen/marker
              chmod 0444 /var/lib/agent-sandbox-test/ro-frozen/marker
              mount -o remount,ro /var/lib/agent-sandbox-test/ro-frozen
            fi
          '';

          path = [ pkgs.util-linux ];
        };
      }
    );

  testScript = ''
    import shlex
    import re
    import json

    def command(*args):
        return shlex.join(str(arg) for arg in args)

    def counter(field, line):
        match = re.search(field + r"=(\d+)", line)
        assert match, f"{field} missing from {line}"
        return int(match.group(1))

    def sandbox_command(node, args, *, wrapper=(), expect_success=True):
        line = command("runuser", "-u", "sandbox", "--", *wrapper, *args)
        check = node.succeed if expect_success else node.fail
        return check(line, timeout=60)

    def sandbox_shell(node, package, script, *, wrapper=(), cwd=None, env=(), expect_success=True):
        argv = [*env, package, "-c", script]
        if cwd is not None:
            argv = ["sh", "-c", f"cd {shlex.quote(cwd)} && exec {shlex.join(argv)}"]
        return sandbox_command(
            node,
            argv,
            wrapper=wrapper,
            expect_success=expect_success,
        )

    def sandbox_exec(node, package, *args, wrapper=(), expect_success=True):
        return sandbox_command(node, [package, *args], wrapper=wrapper, expect_success=expect_success)

    def check_loopback_bridge(node, package, wrapper=()):
        node.wait_for_unit("agent-sandbox-loopback.service")
        node.wait_for_unit("agent-sandbox-vm-loopback-host.service")
        node.wait_for_unit("agent-sandbox-vm-loopback-sandbox.service")
        node.wait_for_unit("agent-sandbox-vm-loopback6-host.service")
        node.wait_for_unit("agent-sandbox-vm-loopback6-sandbox.service")
        node.wait_for_unit("agent-sandbox-vm-loopback-udp-host.service")
        node.wait_for_unit("agent-sandbox-vm-loopback-udp-sandbox.service")
        node.wait_for_unit("agent-sandbox-vm-loopback-udp6-host.service")
        node.wait_for_unit("agent-sandbox-vm-loopback-udp6-sandbox.service")
        node.succeed("curl --fail --silent --max-time 5 http://127.0.0.1:18089/ >/dev/null")
        node.succeed("curl --fail --silent --max-time 5 http://127.0.0.1:18090/ >/dev/null")
        sandbox_shell(node, package, "curl --fail --silent --max-time 5 http://127.0.0.1:18089/ >/dev/null", wrapper=wrapper)
        sandbox_shell(node, package, "curl --fail --silent --max-time 5 http://127.0.0.1:18090/ >/dev/null", wrapper=wrapper)
        node.succeed("printf host-udp | timeout 5 ${pkgs.socat}/bin/socat - UDP4:127.0.0.1:18092 | grep -q host-udp")
        node.succeed("printf sandbox-udp | timeout 5 ${pkgs.socat}/bin/socat - UDP4:127.0.0.1:18093 | grep -q sandbox-udp")
        node.succeed("systemctl restart agent-sandbox-vm-loopback-udp-host.service; sleep 0.2")
        sandbox_shell(node, package, "printf host-udp | timeout 5 socat - UDP4:127.0.0.1:18092 | grep -q host-udp", wrapper=wrapper)
        node.succeed("systemctl restart agent-sandbox-vm-loopback-udp-sandbox.service; sleep 0.2")
        sandbox_shell(node, package, "printf sandbox-udp | timeout 5 socat - UDP4:127.0.0.1:18093 | grep -q sandbox-udp", wrapper=wrapper)
        node.succeed("curl --noproxy '*' --fail --silent --max-time 5 'http://[::1]:18089/' >/dev/null")
        node.succeed("curl --noproxy '*' --fail --silent --max-time 5 'http://[::1]:18090/' >/dev/null")
        sandbox_shell(node, package, "curl --noproxy '*' --fail --silent --max-time 5 'http://[::1]:18089/' >/dev/null", wrapper=wrapper)
        sandbox_shell(node, package, "curl --noproxy '*' --fail --silent --max-time 5 'http://[::1]:18090/' >/dev/null", wrapper=wrapper)
        node.succeed("printf host-udp6 | timeout 5 ${pkgs.socat}/bin/socat - 'UDP6:[::1]:18092' | grep -q host-udp6")
        node.succeed("printf sandbox-udp6 | timeout 5 ${pkgs.socat}/bin/socat - 'UDP6:[::1]:18093' | grep -q sandbox-udp6")
        node.succeed("systemctl restart agent-sandbox-vm-loopback-udp6-host.service; sleep 0.2")
        sandbox_shell(node, package, "printf host-udp6 | timeout 5 socat - 'UDP6:[::1]:18092' | grep -q host-udp6", wrapper=wrapper)
        node.succeed("systemctl restart agent-sandbox-vm-loopback-udp6-sandbox.service; sleep 0.2")
        sandbox_shell(node, package, "printf sandbox-udp6 | timeout 5 socat - 'UDP6:[::1]:18093' | grep -q sandbox-udp6", wrapper=wrapper)

    start_all()
    session_wrapper = (
        "env",
        "XDG_RUNTIME_DIR=/run/user/1000",
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
    )

    for node in [dynamic]:
        node.wait_for_unit("multi-user.target")

    # Dynamic filesystem approval: static store access remains available,
    # unlisted host files are denied, and configured masks hide contents.
    dynamic.wait_for_unit("agent-sandbox-policy.service")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "test -r /nix/store")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "grep -q dynamic-read-marker /var/lib/agent-sandbox-test/dynamic-read")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf changed >/var/lib/agent-sandbox-test/dynamic-read", expect_success=False)
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf changed > /var/lib/agent-sandbox-test/dynamic-write")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "grep -q changed /var/lib/agent-sandbox-test/dynamic-write")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "! cat /var/lib/agent-sandbox-test/dynamic-denied >/dev/null")
    # Approved mutations are broker-emulated from the captured syscall
    # arguments; denied mutations fail closed and leave every artifact intact.
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf mutation > /var/lib/agent-sandbox-test/dynamic-mutations/rename-source")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "mv /var/lib/agent-sandbox-test/dynamic-mutations/rename-source /var/lib/agent-sandbox-test/dynamic-mutations/renamed")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/rename-source && test -f /var/lib/agent-sandbox-test/dynamic-mutations/renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf dirfd > dirfd-source", cwd="/var/lib/agent-sandbox-test/dynamic-mutations")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "python3 -c 'import os; d = os.open(\".\", os.O_RDONLY | os.O_DIRECTORY); os.rename(\"dirfd-source\", \"dirfd-renamed\", src_dir_fd=d, dst_dir_fd=d); os.close(d)'", cwd="/var/lib/agent-sandbox-test/dynamic-mutations")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/dirfd-source && test -f /var/lib/agent-sandbox-test/dynamic-mutations/dirfd-renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf relative > relative-source", cwd="/var/lib/agent-sandbox-test/dynamic-mutations")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "mv relative-source relative-renamed", cwd="/var/lib/agent-sandbox-test/dynamic-mutations")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "rm relative-renamed", cwd="/var/lib/agent-sandbox-test/dynamic-mutations")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/relative-source && test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/relative-renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "ln /var/lib/agent-sandbox-test/dynamic-mutations/renamed /var/lib/agent-sandbox-test/dynamic-mutations/hardlink")
    dynamic.succeed("test -f /var/lib/agent-sandbox-test/dynamic-mutations/hardlink")
    # Package installers publish O_TMPFILE contents through a tracee fd link.
    # The source fd belongs to Python, not either mediation daemon.
    tmpfile_link = """
    import ctypes, os, sys
    root, destination = sys.argv[1:]
    fd = os.open(root, os.O_TMPFILE | os.O_RDWR, 0o600)
    os.write(fd, b"anonymous-install")
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.linkat(-100, f"/proc/self/fd/{fd}".encode(), -100, destination.encode(), 0x400)
    if result != 0:
        raise OSError(ctypes.get_errno(), "linkat")
    """
    mutation_root = "/var/lib/agent-sandbox-test/dynamic-mutations"
    sandbox_shell(dynamic, "sandbox-dynamic-bash", command("python3", "-c", tmpfile_link, mutation_root, mutation_root + "/anonymous-installed"))
    dynamic.succeed("test \"$(cat " + mutation_root + "/anonymous-installed)\" = anonymous-install")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", command("python3", "-c", tmpfile_link, mutation_root, mutation_root + "/denied/anonymous-installed"), expect_success=False)
    dynamic.fail("test -e " + mutation_root + "/denied/anonymous-installed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "ln -s renamed /var/lib/agent-sandbox-test/dynamic-mutations/symlink")
    dynamic.succeed("test -L /var/lib/agent-sandbox-test/dynamic-mutations/symlink && test \"$(readlink /var/lib/agent-sandbox-test/dynamic-mutations/symlink)\" = renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "truncate -s 0 /var/lib/agent-sandbox-test/dynamic-mutations/renamed")
    dynamic.succeed("test ! -s /var/lib/agent-sandbox-test/dynamic-mutations/renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf ftruncate > /var/lib/agent-sandbox-test/dynamic-mutations/renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "python3 -c 'import os; fd = os.open(\"renamed\", os.O_WRONLY); os.ftruncate(fd, 0); os.close(fd)'", cwd="/var/lib/agent-sandbox-test/dynamic-mutations")
    dynamic.succeed("test ! -s /var/lib/agent-sandbox-test/dynamic-mutations/renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "rm /var/lib/agent-sandbox-test/dynamic-mutations/hardlink")
    dynamic.succeed("test -f /var/lib/agent-sandbox-test/dynamic-mutations/renamed")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "mkdir /var/lib/agent-sandbox-test/dynamic-mutations/directory")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "rmdir /var/lib/agent-sandbox-test/dynamic-mutations/directory")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/directory")
    # A double-forked daemon stays in the broker's process tree (the broker is
    # its subreaper), so its mutations are still brokered, and it dies with its
    # sandbox instance instead of outliving the seccomp listener.
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "( bash -c 'sleep 0.5; mkdir /var/lib/agent-sandbox-test/dynamic-mutations/daemon-directory' & ); for _ in $(seq 50); do test -d /var/lib/agent-sandbox-test/dynamic-mutations/daemon-directory && exit 0; sleep 0.1; done; exit 1")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "( setsid sleep 300 & )")
    dynamic.fail("pgrep -u sandbox -x sleep")
    # Existing-path mkdir attempts return EEXIST without consulting policy.
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "mkdir -p /var/lib/agent-sandbox-test/dynamic-mutations/denied")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf blocked > /var/lib/agent-sandbox-test/dynamic-mutations/rename-denied-source")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "mv /var/lib/agent-sandbox-test/dynamic-mutations/rename-denied-source /var/lib/agent-sandbox-test/dynamic-mutations/denied/renamed", expect_success=False)
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "ln /var/lib/agent-sandbox-test/dynamic-mutations/renamed /var/lib/agent-sandbox-test/dynamic-mutations/denied/hardlink", expect_success=False)
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "ln -s denied/secret /var/lib/agent-sandbox-test/dynamic-mutations/symlink-to-denied", expect_success=False)
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "mv /var/lib/agent-sandbox-test/dynamic-mutations/denied/secret /var/lib/agent-sandbox-test/dynamic-mutations/moved-from-denied", expect_success=False)
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "rm /var/lib/agent-sandbox-test/dynamic-mutations/denied/secret", expect_success=False)
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "truncate -s 0 /var/lib/agent-sandbox-test/dynamic-mutations/denied/secret", expect_success=False)
    # A deny nested inside an allowed tree also blocks plain reads: fsmon
    # answers the allowed tree locally, so it must honour the deny as well.
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "! cat /var/lib/agent-sandbox-test/dynamic-mutations/denied/secret >/dev/null")
    dynamic.succeed("test -f /var/lib/agent-sandbox-test/dynamic-mutations/rename-denied-source")
    dynamic.succeed("test -f /var/lib/agent-sandbox-test/dynamic-mutations/denied/secret")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/denied/renamed")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/denied/hardlink")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/symlink-to-denied")
    dynamic.succeed("test ! -e /var/lib/agent-sandbox-test/dynamic-mutations/moved-from-denied")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "test -c /etc/agent-sandbox-test/hidden-file")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "! cat /var/lib/agent-sandbox-test/dynamic-unlisted >/dev/null")
    # Another package's wrapper launched inside a sandbox runs its program in
    # that sandbox, under the same filesystem gate.
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "sandbox-dynamic-curl --version >/dev/null && ! sandbox-dynamic-curl -sf file:///var/lib/agent-sandbox-test/dynamic-unlisted >/dev/null")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "test -c /var/lib/agent-sandbox-test/hidden-file && ! grep -q 'hidden-file-marker' /var/lib/agent-sandbox-test/hidden-file")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "test -d ~/sandbox-hidden-dir && test ! -e ~/sandbox-hidden-dir/marker")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "printf dynamic >/tmp/dynamic-marker")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "test -d ~/.snapshots && test ! -e ~/.snapshots/marker")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "test -d /home/.snapshots && test ! -e /home/.snapshots/marker")
    dynamic.succeed("${lib.getExe pkgs.jq} -e . /var/lib/agent-sandbox/exported-policy.json >/dev/null")
    dynamic.succeed("nix-instantiate --eval --strict /var/lib/agent-sandbox/exported-policy.nix >/dev/null")
    # The merged exports carry every layer's rules, so they stay unreadable.
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "! cat /var/lib/agent-sandbox/exported-policy.json >/dev/null")
    sandbox_shell(dynamic, "sandbox-dynamic-bash", "! cat /var/lib/agent-sandbox/exported-policy.nix >/dev/null")
    # A sandboxed process cannot hand its own session static allows: it sends
    # the monitor start with a rule for "/" over the sandbox socket, policyd
    # refuses a second monitor for the session, and a path the policy does not
    # allow stays denied inside the same sandbox.
    forge_script = """
    import json, os, socket
    forged = {
        "op": "start_filesystem_monitor",
        "ctx": {"sandbox_session_id": os.environ["AGENT_SANDBOX_SESSION_ID"]},
        "static_allow": [{"path": "/", "access": "all"}],
    }
    sock = socket.socket(socket.AF_UNIX)
    sock.connect("/run/agent-sandbox/shared/sandbox-policy.sock")
    sock.sendall((json.dumps(forged) + chr(10)).encode())
    reply = json.loads(sock.makefile().readline())
    print(reply)
    assert reply["active"] is False, reply
    """
    sandbox_shell(
        dynamic,
        "sandbox-dynamic-bash",
        command("python3", "-c", forge_script) + " && ! cat /var/lib/agent-sandbox-test/dynamic-unlisted >/dev/null",
    )
    sandbox_exec(dynamic, "sandbox-dynamic-curl", "--version")
    sandbox_shell(
        dynamic,
        "sandbox-dynamic-bash",
        "test \"$OPENAI_API_KEY\" = secret",
        env=("env", "OPENAI_API_KEY=secret"),
    )
    # A nested user namespace would carry a mount tree with no fanotify marks,
    # so the gate would never see what it reads and writes.
    userns_probe = """
    import ctypes, errno
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x10000000) == 0:
        raise SystemExit('sandbox created a user namespace')
    print('userns refused', errno.errorcode[ctypes.get_errno()])
    """
    sandbox_shell(dynamic, "sandbox-dynamic-bash", command("python3", "-c", userns_probe))
    dynamic.wait_for_unit("agent-sandbox-vm-ro-frozen.service")
    policy_path = "/home/user/.config/agent-sandbox/policy.json"
    policy = json.loads(dynamic.succeed(command("cat", policy_path)))
    frozen = "/var/lib/agent-sandbox-test/ro-frozen/marker"
    mutable = "/var/lib/agent-sandbox-test/dynamic-mutations/warmed"
    alias = "/var/lib/agent-sandbox-test/dynamic-mutations/alias"
    denied_dir = "/var/lib/agent-sandbox-test/dynamic-mutations/denied"
    dynamic.succeed(command("ln", denied_dir + "/secret", alias))
    dynamic.succeed("printf warmed > " + mutable + "; chmod 0666 " + mutable)
    policy["filesystem"]["allow"].append({"path": frozen, "access": "read"})

    def save_policy():
        dynamic.succeed(
            command("printf", "%s", json.dumps(policy)) + " > " + policy_path + ".next && "
            + command("chown", "sandbox:users", policy_path + ".next") + " && "
            + command("mv", policy_path + ".next", policy_path)
        )

    save_policy()
    dynamic.succeed("mkfifo -m 0666 /tmp/fsmon-input")
    script = (
        "while read -r token operation path; do "
        "if [ \"$operation\" = read ]; then cat \"$path\" >/dev/null; "
        "else printf changed >> \"$path\"; fi; "
        "status=$?; printf '%s %s\\n' \"$token\" \"$status\"; done"
    )
    launch = command("runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c", script)
    dynamic.succeed(command(
        "systemd-run", "--unit=fsmon-live", "--service-type=exec",
        "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin",
        "sh", "-c", "exec " + launch + " < /tmp/fsmon-input > /tmp/fsmon-output 2>/tmp/fsmon-errors",
    ))
    # Keep the pipe open across probes so the same sandbox and monitor survive.
    dynamic.succeed("sh -c 'exec 3>/tmp/fsmon-input; sleep 300' >/dev/null 2>&1 &")
    probe_tokens = iter(range(100))

    def probe(path, operation, allowed):
        token = str(next(probe_tokens))
        dynamic.succeed(command("printf", "%s\\n", token + " " + operation + " " + path) + " > /tmp/fsmon-input")
        try:
            dynamic.wait_until_succeeds(command("grep", "-q", "^" + token + " ", "/tmp/fsmon-output"), timeout=15)
        except Exception:
            print(dynamic.succeed("cat /tmp/fsmon-errors"))
            raise
        result = dynamic.succeed(command("grep", "^" + token + " ", "/tmp/fsmon-output")).split()[1]
        assert (result == "0") == allowed, f"{operation} {path}: exit {result}"

    probe(alias, "read", False)
    probe(alias, "write", False)
    probe(mutable, "read", True)
    probe(mutable, "read", True)
    dynamic.succeed(command("ln", mutable, denied_dir + "/warmed"))
    probe(mutable, "read", False)
    probe(mutable, "write", False)
    probe(frozen, "read", True)
    probe(frozen, "read", True)
    policy["filesystem"]["allow"] = [rule for rule in policy["filesystem"]["allow"] if rule["path"] != frozen]
    save_policy()
    dynamic.sleep(3)
    probe(frozen, "read", False)
    policy["filesystem"]["allow"].append({"path": frozen, "access": "read"})
    save_policy()
    dynamic.sleep(3)
    probe(frozen, "read", True)
    policy["filesystem"]["deny"].append({"path": frozen, "access": "read"})
    save_policy()
    dynamic.sleep(3)
    probe(frozen, "read", False)

    dynamic.succeed("pgrep -f '^/nix/store/[^ ]*/bin/agent-sandbox-fsmon' | xargs -r kill -TERM")
    dynamic.wait_until_succeeds(
        "! pgrep -f '^/nix/store/[^ ]*/bin/agent-sandbox-fsmon'", timeout=60
    )
    counters = dynamic.succeed(
        "journalctl -u agent-sandbox-policy.service --no-pager | grep 'fsmon decisions' | grep 'reason=\"shutdown\"'"
    )
    print(counters)
    added = sum(counter("marks_added", line) for line in counters.splitlines())
    flushed = sum(counter("marks_flushed", line) for line in counters.splitlines())
    assert added > 0, f"no ignore marks were installed: {counters}"
    assert flushed == added, f"flush did not release every mark: {counters}"

    # Sandbox lifetime: policyd kills a sandbox's scope when its launcher
    # exits, fsmon stops the launcher when the agent ends, and fsmon exits
    # with the sandbox. A setsid grandchild leaves the agent's process group
    # but stays in the scope.
    lifetime_dir = "/var/lib/agent-sandbox-test/dynamic-mutations"

    def fsmon_pids():
        return set(dynamic.succeed("pgrep -f '^/nix/store/[^ ]*/bin/agent-sandbox-fsmon' || true").split())

    def start_lifetime_sandbox(tag, duration, script):
        before = fsmon_pids()
        launch = command("runuser", "-u", "sandbox", "--", *session_wrapper, "sandbox-dynamic-bash", "-c", script)
        dynamic.succeed(command(
            "systemd-run", "--unit=lifetime-" + tag, "--service-type=exec",
            "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin",
            "sh", "-c", "exec " + launch + " </dev/null >/dev/null 2>/tmp/lifetime-" + tag + "-errors",
        ))
        match = "'^sleep " + str(duration) + "$'"
        try:
            dynamic.wait_until_succeeds("pgrep -u sandbox -f " + match, timeout=60)
        except Exception:
            print(dynamic.succeed("cat /tmp/lifetime-" + tag + "-errors"))
            raise
        grandchild = dynamic.succeed("pgrep -u sandbox -f " + match).split()[0]
        cgroup = dynamic.succeed("sed -n 's/^0:://p' /proc/" + grandchild + "/cgroup").strip()
        scope = re.fullmatch(r".*/agent-sandbox-(\d+)_\d+\.scope", cgroup)
        assert scope, f"sandbox is not in its own scope: {cgroup}"
        started = fsmon_pids() - before
        assert len(started) == 1, f"expected one new fsmon, got {started}"
        return {
            "grandchild": grandchild,
            "cgroup": cgroup,
            "launcher": scope.group(1),
            "fsmon": started.pop(),
        }

    def assert_sandbox_gone(sandbox):
        # Reaping fsmon is policyd's job, so a zombie fsmon fails this too.
        dynamic.wait_until_fails("test -e /proc/" + sandbox["grandchild"], timeout=5)
        dynamic.wait_until_fails("test -e /proc/" + sandbox["fsmon"], timeout=5)
        dynamic.wait_until_fails("test -e /sys/fs/cgroup" + sandbox["cgroup"], timeout=10)

    # The launcher is killed: the broker dies with bwrap and the agent would
    # keep a seccomp filter without a listener.
    killed = start_lifetime_sandbox("kill", 7001, "setsid sleep 7001 & exec sleep 7000")
    dynamic.succeed("kill -KILL " + killed["launcher"])
    assert_sandbox_gone(killed)
    dynamic.fail("pgrep -u sandbox -f '^sleep 700[01]$'")

    # The agent exits normally while a detached grandchild still runs.
    go_file = lifetime_dir + "/lifetime-go"
    dynamic.succeed("rm -f " + go_file)
    exited = start_lifetime_sandbox(
        "exit", 7002,
        "setsid sleep 7002 & while [ ! -e " + go_file + " ]; do sleep 0.2; done",
    )
    dynamic.succeed("touch " + go_file)
    assert_sandbox_gone(exited)
    dynamic.succeed("rm -f " + go_file)

    # FUSE mounts: the fusermount3 shim has policyd mount inside the sandbox's
    # mount namespace. A watcher proves the host's own mount table never shows a
    # FUSE mount, at any point of the scenario.
    fuse_dir = "/var/lib/agent-sandbox-test/dynamic-mutations"
    fuse_host_table = "grep -E ' - fuse[. ]' /proc/self/mountinfo"
    fuse_unit_path = "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin"
    dynamic.succeed(command("install", "-d", "-m", "0755", "-o", "root", "-g", "root", fuse_dir + "/root-owned"))
    dynamic.succeed(command("install", "-d", "-m", "0755", "-o", "sandbox", "-g", "users", "/var/lib/agent-sandbox-test/fuse-unlisted"))
    dynamic.succeed("rm -f /run/fuse-host-saw")
    dynamic.succeed(command(
        "systemd-run", "--unit=fuse-host-watch", "--service-type=exec", fuse_unit_path,
        "sh", "-c", "while :; do if " + fuse_host_table + " >/dev/null; then touch /run/fuse-host-saw; fi; sleep 0.05; done",
    ))

    # The shim hands the descriptor back like go-fuse expects, and refuses
    # allow_other, symlinked and foreign mountpoints, the shared policy
    # directory and paths outside the filesystem policy.
    print(sandbox_shell(dynamic, "sandbox-dynamic-bash", "python3 ${./fuse-probe.py}"))

    # go-fuse (gocryptfs) mounts through PATH with the option set ovnfs sends,
    # and survives the ovnfs crash sequence: SIGKILL the server, clear the dead
    # mount with fusermount3 -u -z, mount again on the same directory.
    fuse_go_script = """
    set -eu
    D=/var/lib/agent-sandbox-test/dynamic-mutations
    C=$D/fuse-cipher
    M=$D/fuse-go
    mkdir -p "$C" "$M"
    gocryptfs -init -q -scryptn 10 -extpass 'echo test-password' "$C" >/dev/null
    mount_go() {
      gocryptfs -q -fg -extpass 'echo test-password' -ko default_permissions,nodev,nosuid,noatime "$C" "$M" &
      GO_PID=$!
      for _ in $(seq 100); do
        if grep -q " $M .* - fuse.gocryptfs " /proc/self/mountinfo; then return 0; fi
        sleep 0.1
      done
      echo "gocryptfs did not mount" >&2
      return 1
    }
    mount_go
    grep " $M " /proc/self/mountinfo | grep -q "nosuid,nodev,noatime"
    printf hello > "$M/file"
    test "$(cat "$M/file")" = hello
    test -n "$(ls "$C" | grep -v gocryptfs.)"
    fusermount3 -u "$M"
    wait "$GO_PID" || true
    if grep -q " $M " /proc/self/mountinfo; then echo "mount survived -u" >&2; exit 1; fi
    mount_go
    kill -KILL "$GO_PID"
    wait "$GO_PID" || true
    if stat "$M" >/dev/null 2>&1; then echo "dead mount still answers" >&2; exit 1; fi
    grep -q " $M " /proc/self/mountinfo
    fusermount3 -u -z "$M"
    if grep -q " $M " /proc/self/mountinfo; then echo "dead mount survived -u -z" >&2; exit 1; fi
    stat "$M" >/dev/null
    mount_go
    test "$(cat "$M/file")" = hello
    fusermount3 -u "$M"
    wait "$GO_PID" || true
    """
    sandbox_shell(dynamic, "sandbox-dynamic-bash", fuse_go_script)

    # libfuse (bindfs, without its default allow_other) mounts through /run/wrappers/bin and stays mounted while
    # the host inspects its own namespace and the sandbox's.
    fuse_hold_script = """
    set -eu
    D=/var/lib/agent-sandbox-test/dynamic-mutations
    mkdir -p "$D/fuse-src" "$D/fuse-bind"
    printf from-source > "$D/fuse-src/source-file"
    bindfs --no-allow-other -f "$D/fuse-src" "$D/fuse-bind" &
    BIND_PID=$!
    for _ in $(seq 100); do
      if grep -q " $D/fuse-bind .* - fuse[. ]" /proc/self/mountinfo; then break; fi
      sleep 0.1
    done
    test "$(cat "$D/fuse-bind/source-file")" = from-source
    printf written > "$D/fuse-bind/new-file"
    test "$(cat "$D/fuse-src/new-file")" = written
    touch "$D/fuse-held"
    while [ ! -e "$D/fuse-release" ]; do sleep 0.2; done
    fusermount3 -u "$D/fuse-bind"
    wait "$BIND_PID" || true
    if grep -q " $D/fuse-bind " /proc/self/mountinfo; then echo "mount survived -u" >&2; exit 1; fi
    """
    dynamic.succeed("rm -f " + fuse_dir + "/fuse-held " + fuse_dir + "/fuse-release")
    dynamic.succeed(command(
        "systemd-run", "--unit=fuse-hold", "--service-type=exec", fuse_unit_path,
        "runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c", fuse_hold_script,
    ))
    try:
        dynamic.wait_until_succeeds("test -e " + fuse_dir + "/fuse-held", timeout=60)
    except Exception:
        print(dynamic.succeed("journalctl -u fuse-hold.service --no-pager"))
        raise
    dynamic.fail(fuse_host_table)
    dynamic.succeed("test -z \"$(ls " + fuse_dir + "/fuse-bind)\"")
    bindfs_pid = dynamic.succeed("pgrep -u sandbox -x bindfs").split()[0]
    dynamic.succeed("grep -qE 'fuse-bind .* - fuse[. ]' /proc/" + bindfs_pid + "/mountinfo")
    dynamic.succeed("touch " + fuse_dir + "/fuse-release")
    dynamic.wait_until_fails("systemctl is-active --quiet fuse-hold.service", timeout=60)
    if dynamic.execute("systemctl is-failed --quiet fuse-hold.service")[0] == 0:
        print(dynamic.succeed("journalctl -u fuse-hold.service --no-pager"))
        raise Exception("the libfuse scenario failed inside the sandbox")
    dynamic.succeed("systemctl stop fuse-host-watch.service")
    dynamic.fail("test -e /run/fuse-host-saw")
    dynamic.fail(fuse_host_table)

    # No cgroup control file of another sandbox's scope, of the probe's own
    # scope or of the user's app.slice above both may be written. Writing 0
    # (thaw) keeps a regression from freezing anything while it is detected.
    cgroup_probe = """
    import errno, sys
    victim = sys.argv[1]
    own = '/sys/fs/cgroup' + [
        line.split('::', 1)[1].strip() for line in open('/proc/self/cgroup') if line.startswith('0::')
    ][0]
    for path in (f'{victim}/cgroup.freeze', f'{victim}/../cgroup.freeze', f'{own}/cgroup.freeze'):
        try:
            with open(path, 'w') as handle:
                handle.write('0')
        except OSError as error:
            assert error.errno in (errno.EROFS, errno.EPERM, errno.EACCES, errno.ENOENT), (path, error)
            print('refused', path, errno.errorcode[error.errno])
        else:
            raise SystemExit(f'sandbox wrote {path}')
    """
    dynamic.succeed(command(
        "systemd-run", "--unit=cgroup-victim", "--service-type=exec",
        "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin",
        "runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c", "exec sleep 3001",
    ))
    dynamic.wait_until_succeeds("pgrep -u sandbox -f '^sleep 3001$'", timeout=60)
    victim_pid = dynamic.succeed("pgrep -u sandbox -f '^sleep 3001$'").split()[0]
    victim_scope = "/sys/fs/cgroup" + dynamic.succeed("sed -n 's/^0:://p' /proc/" + victim_pid + "/cgroup").strip()
    probe_out = sandbox_shell(dynamic, "sandbox-dynamic-bash", command("python3", "-c", cgroup_probe, victim_scope))
    assert probe_out.count("refused") == 3, probe_out
    assert "EROFS" in probe_out, probe_out
    dynamic.succeed("test \"$(cat " + victim_scope + "/cgroup.freeze)\" = 0")
    dynamic.succeed("systemctl stop cgroup-victim.service")
  '';
})
