{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    dynamicPackages
    dynamicPolicy
    installPolicy
    loopbackServices
    mkBash
    module
    ;
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };

  # Two packages that may not share a session.
  registerPackages = [
    (mkBash "register-first-bash" { extraPkgs = commonExtraPkgs; })
    (mkBash "register-second-bash" { extraPkgs = commonExtraPkgs; })
  ];
in
{
  e2e-policyd-restart = pkgs.testers.runNixOSTest (_: {
    name = "e2e-policyd-restart";

    nodes.dynamic =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate (installPolicy dynamicPolicy) {
          imports = [ module ];

          agent-sandbox = {
            enable = true;

            network = {
              enable = true;

              declarativeAllow = [
                {
                  host = "169.254.100.1";
                  port = 18095;
                }
              ];

              dnsForwardTarget = "169.254.100.1:5353";
              loopback.tcpPorts = [ 18089 ];
            };

            packages = dynamicPackages ++ registerPackages;

            policy = {
              interactiveApproval = false;
              uiBackend = "none";
            };
          };

          boot.kernel.sysctl."kernel.yama.ptrace_scope" = 1;

          # A system update that changes policyd and every unit beneath the
          # sandboxes' network.
          specialisation.changed-policyd.configuration.systemd.services =
            lib.genAttrs
              [
                "agent-sandbox-dns"
                "agent-sandbox-loopback"
                "agent-sandbox-netns"
                "agent-sandbox-policy"
              ]
              (_: {
                environment.AGENT_SANDBOX_TEST_GENERATION = "changed";
              });

          systemd.services = {
            inherit (loopbackServices) agent-sandbox-vm-loopback-host;

            # A TCP echo on the host side of the sandbox veth: a connection a
            # sandbox holds open breaks if a switch rebuilds the namespace.
            agent-sandbox-vm-echo = {
              wantedBy = [ "multi-user.target" ];

              serviceConfig = {
                ExecStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:18095,fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
                Restart = "on-failure";
              };
            };
          };
        }
      );

    testScript = ''
      import json
      import re
      import shlex
      import time

      def command(*args):
          return shlex.join(str(arg) for arg in args)

      def as_sandbox_user(*args):
          return command("runuser", "-u", "sandbox", "--", *args)

      def launch_unit(unit, body):
          dynamic.succeed(command(
              "systemd-run", f"--unit={unit}", "--service-type=exec",
              "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin",
              "sh", "-c", body,
          ))

      def scope_of(pid):
          cgroup = dynamic.succeed(f"sed -n 's/^0:://p' /proc/{pid}/cgroup").strip()
          return cgroup, re.fullmatch(r".*/agent-sandbox-(\d+)_\d+\.scope", cgroup)

      def wait_unit(*names):
          for name in names:
              dynamic.wait_for_unit(name)

      session_env = (
          "env",
          "XDG_RUNTIME_DIR=/run/user/1000",
          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
      )
      mutations = "/var/lib/agent-sandbox-test/dynamic-mutations"
      fsmon_pattern = "^/nix/store/[^ ]*/bin/agent-sandbox-fsmon"
      shared_dir = "/run/agent-sandbox/shared"
      sandbox_socket = shared_dir + "/sandbox-policy.sock"

      ${e2e.pyTrustHelper}

      start_all()
      # The live sandbox must start in its own scope, so the lingering user
      # manager has to be up first.
      wait_unit("multi-user.target", "agent-sandbox-policy.socket", "agent-sandbox-policy.service", "user@1000.service")

      # One long-lived sandbox, driven through a fifo so every probe runs in the
      # same sandbox before and after the restart.
      dynamic.succeed("mkfifo -m 0666 /tmp/restart-input")
      script = (
          "while read -r token operation first second; do "
          "case \"$operation\" in "
          "create) printf created > \"$first\";; "
          "rename) mv \"$first\" \"$second\";; "
          "remove) rm \"$first\";; "
          "read) cat \"$first\" >/dev/null;; "
          "inode) test \"$(stat -c %i \"$first\")\" = \"$second\";; "
          "connect) exec 4<>\"/dev/tcp/$first/$second\";; "
          "echo) printf '%s\\n' \"$first\" >&4 && read -r -t 5 reply <&4 && test \"$reply\" = \"$first\";; "
          "net) (exec 3<>\"/dev/tcp/$first/$second\");; "
          "esac; "
          "status=$?; printf '%s %s\\n' \"$token\" \"$status\"; done"
      )
      launch = as_sandbox_user("sandbox-dynamic-bash", "-c", script)
      launch_unit("restart-live", f"exec {launch} < /tmp/restart-input > /tmp/restart-output 2>/tmp/restart-errors")
      # Keep the pipe open across probes.
      dynamic.succeed("sh -c 'exec 3>/tmp/restart-input; sleep 600' >/dev/null 2>&1 &")
      tokens = iter(range(1000))

      def probe(operation, first, second="-", allowed=True):
          token = str(next(tokens))
          dynamic.succeed(command("printf", "%s\\n", " ".join([token, operation, first, second])) + " > /tmp/restart-input")
          try:
              dynamic.wait_until_succeeds(command("grep", "-q", "^" + token + " ", "/tmp/restart-output"), timeout=60)
          except Exception:
              print(dynamic.succeed("cat /tmp/restart-errors"))
              raise
          result = dynamic.succeed(command("grep", "^" + token + " ", "/tmp/restart-output")).split()[1]
          assert (result == "0") == allowed, f"{operation} {first}: exit {result}"

      def mutate_and_check(name):
          created = mutations + "/" + name
          renamed = created + "-renamed"
          probe("create", created)
          dynamic.succeed(command("test", "-f", created))
          probe("rename", created, renamed)
          dynamic.succeed(command("test", "!", "-e", created) + " && " + command("test", "-f", renamed))
          probe("remove", renamed)
          dynamic.succeed(command("test", "!", "-e", renamed))

      mutate_and_check("before-restart")
      probe("read", "/var/lib/agent-sandbox-test/dynamic-read")
      probe("read", "/var/lib/agent-sandbox-test/dynamic-unlisted", allowed=False)

      fsmon_pid = dynamic.succeed(command("pgrep", "-f", fsmon_pattern)).split()
      assert len(fsmon_pid) == 1, f"expected exactly one fsmon, got {fsmon_pid}"
      fsmon_pid = fsmon_pid[0]
      socket_inode = dynamic.succeed(command("stat", "-c", "%i", sandbox_socket)).strip()

      dynamic.succeed("systemctl restart agent-sandbox-policy.service")
      dynamic.wait_for_unit("agent-sandbox-policy.service")

      # systemd kept the socket open across the restart, and the sandbox's own
      # monitor is still running.
      assert dynamic.succeed(command("stat", "-c", "%i", sandbox_socket)).strip() == socket_inode
      dynamic.succeed(command("kill", "-0", fsmon_pid))
      assert dynamic.succeed(command("pgrep", "-f", fsmon_pattern)).split() == [fsmon_pid]

      # The same sandbox keeps mutating and stays confined.
      mutate_and_check("after-restart")
      probe("read", "/var/lib/agent-sandbox-test/dynamic-read")
      probe("read", "/var/lib/agent-sandbox-test/dynamic-unlisted", allowed=False)
      dynamic.succeed(command("kill", "-0", fsmon_pid))

      # A system switch that changes the policyd unit restarts it in place and
      # leaves the socket open, so requests never find it missing. The same
      # switch changes the namespace, loopback bridge and DNS forwarder units:
      # the namespace and bridge stay up, the forwarder restarts alone, and a
      # connection the sandbox holds open keeps working.
      def unit(prop, name):
          return dynamic.succeed(command("systemctl", "show", "-p", prop, "--value", name)).strip()

      netns_path = "/run/netns/agent-sandbox"
      wait_unit("agent-sandbox-loopback.service", "agent-sandbox-vm-loopback-host.service", "agent-sandbox-vm-echo.service")
      probe("net", "127.0.0.1", "18089")
      probe("connect", "169.254.100.1", "18095")
      probe("echo", "before-switch")

      checks = [
          ("MainPID", "agent-sandbox-policy.service", True, ""),
          ("MainPID", "agent-sandbox-dns.service", True, ""),
          ("MainPID", "agent-sandbox-nfq.service", False, "nfq restarted"),
          ("InvocationID", "agent-sandbox-netns.service", False, "netns restarted"),
          ("InvocationID", "agent-sandbox-loopback.service", False, "loopback restarted"),
      ]
      netns_inode = dynamic.succeed(command("stat", "-L", "-c", "%i", netns_path)).strip()
      before = {name: unit(prop, name) for prop, name, _, _ in checks}
      dynamic.succeed("/run/booted-system/specialisation/changed-policyd/bin/switch-to-configuration test")
      wait_unit("agent-sandbox-policy.service", "agent-sandbox-dns.service")
      for prop, name, should_change, msg in checks:
          assert (unit(prop, name) != before[name]) == should_change, msg
      assert dynamic.succeed(command("stat", "-L", "-c", "%i", netns_path)).strip() == netns_inode
      assert dynamic.succeed(command("stat", "-c", "%i", sandbox_socket)).strip() == socket_inode

      probe("echo", "after-switch")
      probe("net", "127.0.0.1", "18089")
      probe("net", "169.254.100.1", "18095")
      mutate_and_check("after-switch")
      probe("read", "/var/lib/agent-sandbox-test/dynamic-unlisted", allowed=False)
      dynamic.succeed(command("kill", "-0", fsmon_pid))

      # Restarting the socket unit replaces the socket inode. The sandbox binds
      # the shared directory, so it reaches the new socket by path.
      dynamic.succeed("systemctl restart agent-sandbox-policy.socket agent-sandbox-policy.service")
      dynamic.wait_for_unit("agent-sandbox-policy.socket")
      dynamic.wait_for_unit("agent-sandbox-policy.service")
      assert dynamic.succeed(command("stat", "-c", "%i", sandbox_socket)).strip() != socket_inode
      mutate_and_check("after-socket-restart")
      probe("read", "/var/lib/agent-sandbox-test/dynamic-unlisted", allowed=False)

      # A file the host replaces by rename in the shared directory is the new
      # file inside the running sandbox too.
      shared_file = shared_dir + "/replaced"
      dynamic.succeed(command("sh", "-c", "printf old > " + shared_file))
      probe("inode", shared_file, dynamic.succeed(command("stat", "-c", "%i", shared_file)).strip())
      dynamic.succeed(command("sh", "-c", "printf new > " + shared_file + ".tmp && mv " + shared_file + ".tmp " + shared_file))
      probe("inode", shared_file, dynamic.succeed(command("stat", "-c", "%i", shared_file)).strip())
      dynamic.succeed(command("rm", shared_file))

      # A sandbox launched after the restart works against the new policyd.
      dynamic.succeed(command(
          "runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c",
          "printf fresh > " + mutations + "/fresh && mv " + mutations + "/fresh " + mutations + "/fresh-renamed && rm " + mutations + "/fresh-renamed",
      ))
      dynamic.succeed(command("test", "!", "-e", mutations + "/fresh-renamed"))

      # Another package's wrapper launched inside a network-mode sandbox runs
      # its program there.
      dynamic.succeed(command(
          "runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c",
          "sandbox-dynamic-curl --version >/dev/null",
      ))

      # The sandbox has its own PID namespace, so a same-uid host process is
      # not in its /proc, and neither is the host policy socket behind that
      # process's root. The bwrap init and the syscall broker share the
      # namespace and the sandbox's uid: their roots and environments are out of
      # reach because the sandbox's Landlock domain denies ptrace-mode access to
      # processes outside it. The sandbox's own root and the sandbox policy
      # socket stay reachable.
      peer_unit = "host-peer.service"
      dynamic.succeed(command(
          "systemd-run", "--unit=host-peer", "--service-type=exec", "--uid=sandbox",
          "${pkgs.coreutils}/bin/sleep", "3003",
      ))
      peer_pid = dynamic.succeed(command("systemctl", "show", "-p", "MainPID", "--value", peer_unit)).strip()
      assert peer_pid != "0", "the host peer process did not start"
      host_probe = """
      import errno, os, socket, sys
      peer = sys.argv[1]
      sandbox_socket = sys.argv[2]
      host_socket = sys.argv[3]
      assert peer not in os.listdir('/proc'), 'the host process is visible'
      os.listdir('/proc/self/root')
      open('/proc/self/environ', 'rb').close()
      reached = socket.socket(socket.AF_UNIX)
      reached.connect(sandbox_socket)
      reached.close()

      def program(pid):
          with open(f'/proc/{pid}/cmdline', 'rb') as handle:
              return handle.read().split(bytes(1))[0]

      brokers = [pid for pid in os.listdir('/proc') if pid.isdigit() and program(pid).endswith(b'agent-sandbox-syscall-broker')]
      assert len(brokers) == 1, brokers

      def connect(path):
          with socket.socket(socket.AF_UNIX) as client:
              client.connect(path)

      def read_environ(pid):
          with open(f'/proc/{pid}/environ', 'rb') as handle:
              handle.read()

      attempts = {
          'peer root': lambda: os.listdir(f'/proc/{peer}/root'),
          'peer environ': lambda: read_environ(peer),
          'host socket through peer root': lambda: connect(f'/proc/{peer}/root{host_socket}'),
          'broker root': lambda: os.listdir(f'/proc/{brokers[0]}/root'),
          'broker environ': lambda: read_environ(brokers[0]),
          'init environ': lambda: read_environ(1),
          'host socket directly': lambda: connect(host_socket),
      }
      for name, attempt in attempts.items():
          try:
              attempt()
          except OSError as error:
              print(name, 'refused', errno.errorcode[error.errno])
          else:
              raise SystemExit(f'sandbox succeeded at: {name}')
      """
      dynamic.succeed(command(
          "runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c",
          command("python3", "-c", host_probe, peer_pid, sandbox_socket, "/run/agent-sandbox/policy.sock"),
      ))
      dynamic.succeed(command("systemctl", "stop", peer_unit))

      # A finished sandbox leaves no process, scope or monitor behind, the
      # processes of its scope outside its PID namespace included.
      def fsmon_pids():
          return set(dynamic.succeed("pgrep -f '" + fsmon_pattern + "' || true").split())

      def start_lifetime_sandbox(tag, duration, script):
          before = fsmon_pids()
          launch = as_sandbox_user(*session_env, "sandbox-dynamic-bash", "-c", script)
          launch_unit(f"lifetime-{tag}", f"exec {launch} </dev/null >/dev/null 2>/tmp/lifetime-{tag}-errors")
          match = "'^sleep " + str(duration) + "$'"
          try:
              dynamic.wait_until_succeeds("pgrep -u sandbox -f " + match, timeout=60)
          except Exception:
              print(dynamic.succeed("cat /tmp/lifetime-" + tag + "-errors"))
              raise
          grandchild = dynamic.succeed("pgrep -u sandbox -f " + match).split()[0]
          cgroup, scope = scope_of(grandchild)
          assert scope, f"sandbox is not in its own scope: {cgroup}"
          launcher = scope.group(1)
          # Without a D-Bus relay to clean up, the wrapper execs bwrap, so the
          # registered launcher is the outer bwrap itself.
          argv = dynamic.succeed("tr '\\0' '\\n' < /proc/" + launcher + "/cmdline").split()
          assert "--unshare-pid" in argv and "--unshare-net" not in argv, f"not the network-mode launcher: {argv}"
          started = fsmon_pids() - before
          assert len(started) == 1, f"expected one new fsmon, got {started}"
          # A process of the scope that the sandbox's PID namespace does not
          # hold, so only the scope kill ends it.
          bystander = dynamic.succeed(f"sh -c 'sleep {duration + 100} </dev/null >/dev/null 2>&1 & echo $!'").strip()
          dynamic.succeed(f"echo {bystander} > /sys/fs/cgroup{cgroup}/cgroup.procs")
          return {
              "grandchild": grandchild,
              "bystander": bystander,
              "cgroup": cgroup,
              "launcher": launcher,
              "fsmon": started.pop(),
          }

      def assert_sandbox_gone(sandbox):
          # Reaping fsmon is policyd's job, so a zombie fsmon fails this too.
          dynamic.wait_until_fails("test -e /proc/" + sandbox["grandchild"], timeout=5)
          dynamic.wait_until_fails("test -e /proc/" + sandbox["bystander"], timeout=5)
          dynamic.wait_until_fails("test -e /proc/" + sandbox["fsmon"], timeout=5)
          dynamic.wait_until_fails("test -e /sys/fs/cgroup" + sandbox["cgroup"], timeout=10)

      # The launcher is killed.
      killed = start_lifetime_sandbox("kill", 7001, "setsid sleep 7001 & exec sleep 7000")
      dynamic.succeed("kill -KILL " + killed["launcher"])
      assert_sandbox_gone(killed)
      dynamic.fail("pgrep -u sandbox -f '^sleep 700[01]$'")

      # The agent exits with a detached grandchild still running; the launcher
      # reports the agent's own exit status, not the kill's.
      go_file = mutations + "/lifetime-go"
      dynamic.succeed("rm -f " + go_file)
      exited = start_lifetime_sandbox(
          "exit", 7002,
          "setsid sleep 7002 & while [ ! -e " + go_file + " ]; do sleep 0.2; done; exit 7",
      )
      dynamic.succeed("touch " + go_file)
      assert_sandbox_gone(exited)
      dynamic.wait_until_succeeds("systemctl show -p ActiveState --value lifetime-exit.service | grep -qx failed", timeout=10)
      status = dynamic.succeed("systemctl show -p ExecMainStatus --value lifetime-exit.service").strip()
      assert status == "7", f"agent exit status lost: {status}"
      dynamic.succeed("rm -f " + go_file)

      # A sandbox never runs without its filesystem monitor: when the monitor
      # dies under a running sandbox, policyd kills the sandbox's whole scope,
      # the detached grandchild included.
      def policyd_logged(message):
          return int(dynamic.succeed(
              "journalctl -u agent-sandbox-policy.service --no-pager | grep -c " + shlex.quote(message) + " || true"
          ).strip())

      monitor_message = "filesystem monitor exited while its sandbox was running; killing the sandbox"
      monitor_kills = policyd_logged(monitor_message)
      unmonitored = start_lifetime_sandbox("monitor", 7008, "setsid sleep 7008 & exec sleep 7009")
      dynamic.succeed("kill -KILL " + unmonitored["fsmon"])
      assert_sandbox_gone(unmonitored)
      dynamic.fail("pgrep -u sandbox -f '^sleep 700[89]$'")
      assert policyd_logged(monitor_message) == monitor_kills + 1, "policyd did not kill the unmonitored sandbox"

      # The long-lived sandbox registered with a policyd that has been
      # restarted since. policyd restored the registration and armed its
      # launcher watch again, so killing the launcher still takes the whole
      # scope, and the sandbox's own fsmon, with it.
      # runuser and its shell parent carry the same command line but run in the
      # restart-live service unit; only the sandboxed processes are in the scope.
      live_scope = None
      for pid in dynamic.succeed("pgrep -u sandbox -f 'while read -r token'").split():
          cgroup, match = scope_of(pid)
          if match:
              live, live_cgroup, live_scope = pid, cgroup, match
              break
      assert live_scope, "the live sandbox is not in its own scope"
      dynamic.succeed("kill -KILL " + live_scope.group(1))
      dynamic.wait_until_fails("test -e /proc/" + live, timeout=10)
      dynamic.wait_until_fails("test -e /proc/" + fsmon_pid, timeout=10)
      dynamic.wait_until_fails("test -e /sys/fs/cgroup" + live_cgroup, timeout=10)

      # A registration refused for a second package must stop that launch. Two
      # packages may not share a session. The restart scenario above left no
      # sandbox behind, so any `sleep` of the sandbox user is this one.
      SESSION = "register-failure-session"
      MARKER = mutations + "/second-ran"

      def sandbox(package, session, script):
          inner = f"cd /home/user && {command(package, '-c', script)}"
          return as_sandbox_user(*session_env, f"AGENT_SANDBOX_SESSION_ID={session}", "sh", "-c", inner)

      # A first sandbox registers the session for its package and keeps running.
      dynamic.succeed(
          "nohup " + sandbox("register-first-bash", SESSION, "exec sleep 600")
          + " </dev/null >/tmp/first.out 2>&1 &"
      )
      dynamic.wait_until_succeeds("pgrep -u sandbox -x sleep", timeout=60)

      # A sandbox of another package names the same session. policyd refuses
      # to attribute one session to two packages, so the registration fails and
      # the launch fails with it: the command never runs.
      status, output = dynamic.execute(sandbox("register-second-bash", SESSION, ": > " + MARKER) + " 2>&1")
      assert status != 0, f"a failed registration did not stop the launch: {output}"
      assert "did not register this sandbox session" in output, output
      dynamic.fail("test -e " + MARKER)

      # With a session of its own the same package registers and runs, so the
      # refusal above came from the registration alone.
      dynamic.succeed(sandbox("register-second-bash", "register-failure-other", ": > " + MARKER), timeout=60)
      dynamic.succeed("test -e " + MARKER)

      # A policyd restart must keep a running sandbox attributed to its project:
      # a rule added to the project policy afterwards still applies to it.
      base = "/var/lib/agent-sandbox-test"
      early = base + "/project-early"
      late = base + "/project-late"
      probe_log = mutations + "/project-probe.log"
      project = "/home/user/sandbox-cwd"
      policy = project + "/.agent-sandbox/policy.json"

      def project_policy(*paths):
          return json.dumps({"filesystem": {"allow": [{"path": path, "access": "read"} for path in paths]}})

      def write_policy(*paths):
          dynamic.succeed(as_sandbox_user("sh", "-c", f"printf %s {shlex.quote(project_policy(*paths))} > {policy}"))

      def wait_latest(name, state, timeout=60):
          dynamic.wait_until_succeeds(f"test \"$(grep '^{name} ' {probe_log} | tail -n 1)\" = '{name} {state}'", timeout=timeout)

      # Two files only the project's policy may open. The project allows one now
      # and the other once the daemon has restarted.
      dynamic.succeed(f"printf early > {early} && printf late > {late}")
      dynamic.succeed(as_sandbox_user("mkdir", "-p", project + "/.agent-sandbox"))
      write_policy(early)
      trust_project(dynamic, project)

      # A long-lived sandbox of that project tries both files every moment.
      probe_loop = (
          "while :; do for name in early late; do "
          f"if cat {base}/project-$name >/dev/null 2>&1; then echo \"$name ok\"; else echo \"$name denied\"; fi; "
          f"done >> {probe_log}; sleep 0.3; done"
      )
      project_launch = f"cd {project} && exec {as_sandbox_user(*session_env, 'sandbox-dynamic-bash', '-c', probe_loop)}"
      launch_unit("project-probe", f"{project_launch} </dev/null >/dev/null 2>/tmp/project-probe-errors")

      try:
          wait_latest("early", "ok")
      except Exception:
          print(dynamic.succeed("cat /tmp/project-probe-errors; cat " + probe_log + " || true"))
          raise
      wait_latest("late", "denied")

      def sandbox_pids():
          return sorted(dynamic.succeed("pgrep -u sandbox -f 'project-\\$name'").split())

      project_pids = sandbox_pids()
      assert project_pids, "the probe sandbox is not running"

      dynamic.succeed("systemctl restart agent-sandbox-policy.service")
      dynamic.wait_for_unit("agent-sandbox-policy.service")
      assert sandbox_pids() == project_pids, "the restart replaced the running sandbox"

      # The running sandbox is still attributed to its session and project: a
      # rule added to its project policy after the restart applies to it, and
      # the rule it already had still does.
      write_policy(early, late)
      try:
          wait_latest("late", "ok")
      except Exception:
          print(dynamic.succeed("tail -n 20 " + probe_log + "; journalctl -u agent-sandbox-policy.service --no-pager | tail -n 40"))
          raise
      wait_latest("early", "ok")

      # The filesystem monitor answers every permission event while policyd
      # restarts under a storm of concurrent opens: no open hangs, and none that
      # a rule or the missing approval refuses ever succeeds.
      flood = """
      import json, os, threading, time
      base = "/var/lib/agent-sandbox-test"
      allowed = base + "/dynamic-read"
      refused = [base + "/dynamic-denied", base + "/dynamic-unlisted"]
      stop = base + "/dynamic-mutations/flood-stop"
      counts = {"allowed": 0, "allowed_failed": 0, "refused": 0, "leaked": 0, "slowest": 0.0}
      lock = threading.Lock()

      def worker(index):
          path = allowed if index % 4 == 0 else refused[index % 2]
          while not os.path.exists(stop):
              begun = time.monotonic()
              try:
                  os.close(os.open(path, os.O_RDONLY))
                  opened = True
              except PermissionError:
                  opened = False
              took = time.monotonic() - begun
              with lock:
                  if path == allowed:
                      counts["allowed" if opened else "allowed_failed"] += 1
                  else:
                      counts["leaked" if opened else "refused"] += 1
                  counts["slowest"] = max(counts["slowest"], took)

      threads = [threading.Thread(target=worker, args=(index,)) for index in range(32)]
      for thread in threads:
          thread.start()
      while any(thread.is_alive() for thread in threads):
          with lock:
              print(json.dumps(counts), flush=True)
          time.sleep(0.2)
      print(json.dumps(dict(counts, done=True)), flush=True)
      """
      flood_stop = mutations + "/flood-stop"
      flood_launch = as_sandbox_user(
          "sandbox-dynamic-bash", "-c", command("python3", "-c", flood),
      )
      launch_unit("open-flood", f"exec {flood_launch} </dev/null >/tmp/flood-output 2>/tmp/flood-errors")

      def flood_counts():
          return json.loads(dynamic.succeed("tail -n 1 /tmp/flood-output"))

      def wait_flood(predicate):
          for _ in range(600):
              status, line = dynamic.execute("tail -n 1 /tmp/flood-output")
              if status == 0 and line.strip():
                  counts = json.loads(line)
                  if predicate(counts):
                      return counts
              time.sleep(0.1)
          print(dynamic.succeed("cat /tmp/flood-errors; tail -n 3 /tmp/flood-output"))
          raise AssertionError("the open flood stopped making progress")

      wait_flood(lambda counts: counts["allowed"] > 0 and counts["refused"] > 0)
      flood_monitors = fsmon_pids()
      for _ in range(3):
          before = flood_counts()
          dynamic.succeed("systemctl reset-failed agent-sandbox-policy.service; systemctl restart agent-sandbox-policy.service")
          dynamic.wait_for_unit("agent-sandbox-policy.service")
          wait_flood(lambda counts: counts["allowed"] > before["allowed"] and counts["refused"] > before["refused"])
      assert fsmon_pids() == flood_monitors, "a restart replaced or lost a filesystem monitor"
      dynamic.succeed("touch " + flood_stop)
      flooded = wait_flood(lambda counts: counts.get("done"))
      print("open flood:", flooded)
      assert flooded["leaked"] == 0, f"refused opens succeeded across the restarts: {flooded}"
      assert flooded["slowest"] < 20, f"an open hung across the restarts: {flooded}"
      dynamic.fail("grep -q Traceback /tmp/flood-errors")
      dynamic.succeed("rm -f " + flood_stop)

      # A sandbox whose launcher dies while policyd is down is killed by the
      # next policyd; a sandbox whose launcher lives is kept. The sockets are
      # stopped too, or any request would start policyd again.
      def stop_policyd():
          dynamic.succeed("systemctl stop agent-sandbox-policy.socket agent-sandbox-policy.service")

      def start_policyd():
          dynamic.succeed(
              "systemctl reset-failed agent-sandbox-policy.service agent-sandbox-policy.socket || true; "
              "systemctl start agent-sandbox-policy.socket agent-sandbox-policy.service"
          )
          dynamic.wait_for_unit("agent-sandbox-policy.service")

      state_file = "/run/agent-sandbox/sandbox-state.json"
      orphaned = start_lifetime_sandbox("orphaned", 7010, "setsid sleep 7010 & exec sleep 7011")
      survivor = start_lifetime_sandbox("survivor", 7012, "setsid sleep 7012 & exec sleep 7013")
      kill_message = "sandbox launcher exited; killed its scope"
      launcher_kills = policyd_logged(kill_message)
      stop_policyd()
      state = json.loads(dynamic.succeed("cat " + state_file))
      registered = [str(entry["launcher_pid"]) for entry in state["sessions"].values()]
      assert orphaned["launcher"] in registered and survivor["launcher"] in registered, state
      dynamic.succeed("kill -KILL " + orphaned["launcher"])
      dynamic.wait_until_fails("test -e /proc/" + orphaned["launcher"], timeout=10)
      # The PID namespace ends with its launcher. A process of the scope outside
      # it is left to policyd.
      dynamic.wait_until_fails("test -e /proc/" + orphaned["grandchild"], timeout=10)
      time.sleep(3)
      dynamic.succeed("test -e /proc/" + orphaned["bystander"])
      start_policyd()
      dynamic.wait_until_fails("test -e /proc/" + orphaned["bystander"], timeout=10)
      dynamic.wait_until_fails("test -e /sys/fs/cgroup" + orphaned["cgroup"], timeout=10)
      assert policyd_logged(kill_message) > launcher_kills, "the restarted policyd did not report the kill"
      dynamic.succeed("test -e /proc/" + survivor["grandchild"])
      dynamic.succeed("test -e /proc/" + survivor["bystander"])
      dynamic.succeed("kill -KILL " + survivor["launcher"])
      dynamic.wait_until_fails("test -e /proc/" + survivor["grandchild"], timeout=10)
      dynamic.wait_until_fails("test -e /proc/" + survivor["bystander"], timeout=10)

      # A restarted policyd watches the monitors of running sandboxes again.
      exit_message = "filesystem monitor exited with its sandbox"
      go_file = mutations + "/monitor-go"
      dynamic.succeed("rm -f " + go_file)
      adopted = start_lifetime_sandbox("adopted", 7014, "setsid sleep 7014 & exec sleep 7015")
      ending = start_lifetime_sandbox(
          "ending", 7016,
          "setsid sleep 7016 & while [ ! -e " + go_file + " ]; do sleep 0.2; done",
      )
      dynamic.succeed("systemctl restart agent-sandbox-policy.service")
      dynamic.wait_for_unit("agent-sandbox-policy.service")
      monitor_kills = policyd_logged(monitor_message)
      dynamic.succeed("kill -KILL " + adopted["fsmon"])
      assert_sandbox_gone(adopted)
      dynamic.fail("pgrep -u sandbox -f '^sleep 701[45]$'")
      assert policyd_logged(monitor_message) == monitor_kills + 1, "the restarted policyd did not watch the monitor"

      # The monitor of a sandbox that ends is no reason to kill anything.
      exits = policyd_logged(exit_message)
      dynamic.succeed("touch " + go_file)
      assert_sandbox_gone(ending)
      dynamic.wait_until_succeeds(
          f"test $(journalctl -u agent-sandbox-policy.service --no-pager | grep -c {shlex.quote(exit_message)}) -gt {exits}",
          timeout=10,
      )
      assert policyd_logged(monitor_message) == monitor_kills + 1, "a finished sandbox was taken for an unmonitored one"
      dynamic.succeed("rm -f " + go_file)

      # A monitor that dies while policyd is down costs its sandbox once policyd
      # returns; a sandbox that ended meanwhile, and one whose monitor lives,
      # cost nothing.
      unwatched = start_lifetime_sandbox("unwatched", 7018, "setsid sleep 7018 & exec sleep 7019")
      finished = start_lifetime_sandbox(
          "finished", 7020,
          "setsid sleep 7020 & while [ ! -e " + go_file + " ]; do sleep 0.2; done",
      )
      watched = start_lifetime_sandbox("watched", 7022, "setsid sleep 7022 & exec sleep 7023")
      monitor_kills = policyd_logged(monitor_message)
      stop_policyd()
      dynamic.succeed("kill -KILL " + unwatched["fsmon"])
      dynamic.succeed("touch " + go_file)
      dynamic.wait_until_fails("test -e /proc/" + finished["fsmon"], timeout=10)
      time.sleep(3)
      dynamic.succeed("test -e /proc/" + unwatched["grandchild"])
      start_policyd()
      assert_sandbox_gone(unwatched)
      dynamic.fail("pgrep -u sandbox -f '^sleep 701[89]$'")
      assert policyd_logged(monitor_message) == monitor_kills + 1, "policyd did not kill the unmonitored sandbox alone"
      dynamic.succeed("test -e /proc/" + watched["grandchild"])
      dynamic.succeed("test -e /proc/" + watched["fsmon"])
      dynamic.succeed("kill -KILL " + watched["launcher"])
      assert_sandbox_gone(watched)
      dynamic.succeed("rm -f " + go_file)

      # Corrupt restart files are ignored: policyd still starts, gates new
      # sandboxes and writes a sound state file again.
      handoff_file = "/run/agent-sandbox/policyd-handoff.json"
      ignored_state = policyd_logged("ignoring corrupt sandbox state")
      ignored_handoff = policyd_logged("ignoring corrupt policyd handoff")
      stop_policyd()
      for path in (state_file, handoff_file):
          dynamic.succeed("printf '{\"sessions\": [truncated' > " + path)
      start_policyd()
      assert policyd_logged("ignoring corrupt sandbox state") == ignored_state + 1
      assert policyd_logged("ignoring corrupt policyd handoff") == ignored_handoff + 1
      dynamic.succeed(as_sandbox_user(
          "sandbox-dynamic-bash", "-c",
          "cat /var/lib/agent-sandbox-test/dynamic-read >/dev/null && ! cat /var/lib/agent-sandbox-test/dynamic-unlisted",
      ), timeout=60)
      json.loads(dynamic.succeed("cat " + state_file))

      # While SSH credential custody cannot be established everything is denied,
      # and the export the sandbox's broker answers from says the same. Turning
      # remote hosts on with no SSH broker running is such a state.
      export = shared_dir + "/sessions/vm-custody/filesystem.json"
      dynamic.succeed(
          "nohup " + sandbox("register-first-bash", "vm-custody", "exec sleep 601")
          + " </dev/null >/tmp/custody.out 2>&1 &"
      )
      dynamic.wait_until_succeeds("test -s " + export, timeout=60)
      drop_in = "/run/systemd/system/agent-sandbox-policy.service.d"
      dynamic.succeed(
          f"mkdir -p {drop_in} && printf '[Service]\\nEnvironment=AGENT_SANDBOX_REMOTE_HOSTS=1\\n' > {drop_in}/custody.conf"
          " && systemctl daemon-reload && systemctl restart agent-sandbox-policy.service"
      )

      def denies_all(_):
          rules = json.loads(dynamic.succeed("cat " + export))
          return not rules["allow"] and [rule["path"] for rule in rules["deny"]] == ["/"]

      with dynamic.nested("waiting for the export to deny everything"):
          retry(denies_all, timeout_seconds=30)
    '';
  });
}
