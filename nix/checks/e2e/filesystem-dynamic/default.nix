{
  lib,
  pkgs,
  self,
}:
let
  e2e = import ../_common.nix { inherit lib pkgs self; };
in
{
  e2e-filesystem-dynamic = pkgs.testers.runNixOSTest (_: {
    name = "e2e-filesystem-dynamic";

    nodes.dynamic =
      _:
      lib.recursiveUpdate e2e.baseNode (
        lib.recursiveUpdate (e2e.installPolicy e2e.dynamicPolicy) {
          imports = [
            e2e.module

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
            packages = e2e.dynamicPackages;

            policy = {
              filesystem.declarativeAllow = [
                {
                  access = "read";
                  path = "/var/lib/agent-sandbox-test/dynamic-unwritable";
                }
              ];

              interactiveApproval = false;
              uiBackend = "none";
            };

            projectDirs = [
              "~/.local/state/ovnfs"
              "~/checkouts"
            ];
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
      import json, re, shlex

      ${e2e.pySandboxHelpers}

      def counter(field, line):
          match = re.search(field + r"=(\d+)", line)
          assert match, f"{field} missing from {line}"
          return int(match.group(1))

      def run_unit(unit, *argv):
          dynamic.succeed(command("systemd-run", f"--unit={unit}", "--service-type=exec", "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin", *argv))

      def wait_or_dump(cond, dump, timeout=60):
          try:
              dynamic.wait_until_succeeds(cond, timeout=timeout)
          except Exception:
              print(dynamic.succeed(dump))
              raise

      start_all()
      ${e2e.pySessionWrapper}
      dynamic.wait_for_unit("multi-user.target")

      # Dynamic filesystem approval: static store access remains available,
      # unlisted host files are denied, and configured masks hide contents.
      dynamic.wait_for_unit("agent-sandbox-policy.service")
      M = "/var/lib/agent-sandbox-test/dynamic-mutations"
      def sh(cmd, **kw):
          return sandbox_shell(dynamic, "sandbox-dynamic-bash", cmd, **kw)
      sh("test -r /nix/store")
      sh("test \"$AGENT_SANDBOX_EXTRA_BWRAP\" = covered")
      # /dev is the host's, so process substitution, ptys and POSIX shared
      # memory work without the resource gate.
      sh("test \"$(cat <(echo substituted))\" = substituted && test -c /dev/ptmx && test -d /dev/shm")
      sh("grep -q dynamic-read-marker /var/lib/agent-sandbox-test/dynamic-read")
      sh("printf changed >/var/lib/agent-sandbox-test/dynamic-read", expect_success=False)
      sh("printf changed > /var/lib/agent-sandbox-test/dynamic-write")
      sh("grep -q changed /var/lib/agent-sandbox-test/dynamic-write")
      sh("! cat /var/lib/agent-sandbox-test/dynamic-denied >/dev/null")
      # Approved mutations are broker-emulated from the captured syscall
      # arguments; denied mutations fail closed and leave every artifact intact.
      sh(f"printf mutation > {M}/rename-source && mv {M}/rename-source {M}/renamed")
      dynamic.succeed(f"test ! -e {M}/rename-source && test -f {M}/renamed")
      sh("printf dirfd > dirfd-source", cwd=M)
      sh("python3 -c 'import os; d = os.open(\".\", os.O_RDONLY | os.O_DIRECTORY); os.rename(\"dirfd-source\", \"dirfd-renamed\", src_dir_fd=d, dst_dir_fd=d); os.close(d)'", cwd=M)
      dynamic.succeed(f"test ! -e {M}/dirfd-source && test -f {M}/dirfd-renamed")
      sh("printf relative > relative-source && mv relative-source relative-renamed && rm relative-renamed", cwd=M)
      dynamic.succeed(f"test ! -e {M}/relative-source && test ! -e {M}/relative-renamed")
      sh(f"ln {M}/renamed {M}/hardlink")
      dynamic.succeed(f"test -f {M}/hardlink")
      # Package installers publish O_TMPFILE contents through a tracee fd link.
      # The source fd belongs to Python, not either mediation daemon.
      tmpfile_link = (
          "import ctypes, os, sys; root, dst = sys.argv[1:]; "
          "fd = os.open(root, os.O_TMPFILE | os.O_RDWR, 0o600); os.write(fd, b'anonymous-install'); "
          "rc = ctypes.CDLL(None, use_errno=True).linkat(-100, f'/proc/self/fd/{fd}'.encode(), -100, dst.encode(), 0x400); "
          "rc == 0 or (_ for _ in ()).throw(OSError(ctypes.get_errno(), 'linkat'))"
      )
      sh(command("python3", "-c", tmpfile_link, M, M + "/anonymous-installed"))
      dynamic.succeed(f"test \"$(cat {M}/anonymous-installed)\" = anonymous-install")
      sh(command("python3", "-c", tmpfile_link, M, M + "/denied/anonymous-installed"), expect_success=False)
      dynamic.fail(f"test -e {M}/denied/anonymous-installed")
      sh(f"ln -s renamed {M}/symlink")
      dynamic.succeed(f"test -L {M}/symlink && test \"$(readlink {M}/symlink)\" = renamed")
      sh(f"truncate -s 0 {M}/renamed")
      dynamic.succeed(f"test ! -s {M}/renamed")
      sh(f"printf ftruncate > {M}/renamed")
      sh("python3 -c 'import os; fd = os.open(\"renamed\", os.O_WRONLY); os.ftruncate(fd, 0); os.close(fd)'", cwd=M)
      dynamic.succeed(f"test ! -s {M}/renamed")
      sh(f"rm {M}/hardlink && mkdir {M}/directory && rmdir {M}/directory")
      dynamic.succeed(f"test -f {M}/renamed && test ! -e {M}/directory")
      # A double-forked daemon stays in the broker's process tree (the broker is
      # its subreaper), so its mutations are still brokered, and it dies with its
      # sandbox instance instead of outliving the seccomp listener.
      sh(f"( bash -c 'sleep 0.5; mkdir {M}/daemon-directory' & ); for _ in $(seq 50); do test -d {M}/daemon-directory && exit 0; sleep 0.1; done; exit 1")
      sh("( setsid sleep 300 & )")
      dynamic.fail("pgrep -u sandbox -x sleep")
      # Existing-path mkdir attempts return EEXIST without consulting policy.
      sh(f"mkdir -p {M}/denied && printf blocked > {M}/rename-denied-source")
      for denied_cmd in [
          f"mv {M}/rename-denied-source {M}/denied/renamed",
          f"ln {M}/renamed {M}/denied/hardlink",
          f"ln -s denied/secret {M}/symlink-to-denied",
          f"mv {M}/denied/secret {M}/moved-from-denied",
          f"rm {M}/denied/secret",
          f"truncate -s 0 {M}/denied/secret",
      ]:
          sh(denied_cmd, expect_success=False)
      # A deny nested inside an allowed tree also blocks plain reads: fsmon
      # answers the allowed tree locally, so it must honour the deny as well.
      sh(f"! cat {M}/denied/secret >/dev/null")
      dynamic.succeed(f"test -f {M}/rename-denied-source && test -f {M}/denied/secret")
      for absent in ["denied/renamed", "denied/hardlink", "symlink-to-denied", "moved-from-denied"]:
          dynamic.succeed(f"test ! -e {M}/{absent}")
      sh("test -c /etc/agent-sandbox-test/hidden-file")
      sh("! cat /var/lib/agent-sandbox-test/dynamic-unlisted >/dev/null")
      # Another package's wrapper launched inside a sandbox runs its program in
      # that sandbox, under the same filesystem gate.
      sh("sandbox-dynamic-curl --version >/dev/null && ! sandbox-dynamic-curl -sf file:///var/lib/agent-sandbox-test/dynamic-unlisted >/dev/null")
      sh("test -c /var/lib/agent-sandbox-test/hidden-file && ! grep -q 'hidden-file-marker' /var/lib/agent-sandbox-test/hidden-file")
      sh("test -d ~/sandbox-hidden-dir && test ! -e ~/sandbox-hidden-dir/marker")
      # A trailing slash hides a directory that does not exist yet.
      dynamic.succeed("rm -rf /home/user/sandbox-hidden-missing")
      sh("test -d ~/sandbox-hidden-missing/new && grep -q ' /home/user/sandbox-hidden-missing/new .* - tmpfs ' /proc/self/mountinfo")
      sh("printf dynamic >/tmp/dynamic-marker")
      sh("test -d ~/.snapshots && test ! -e ~/.snapshots/marker && test -d /home/.snapshots && test ! -e /home/.snapshots/marker")
      dynamic.succeed("${lib.getExe pkgs.jq} -e . /var/lib/agent-sandbox/exported-policy.json >/dev/null")
      # The merged exports carry every layer's rules, so they stay unreadable.
      sh("! cat /var/lib/agent-sandbox/exported-policy.json >/dev/null")
      # A sandboxed process cannot hand its own session static allows: it sends
      # the monitor start with a rule for "/" over the sandbox socket, policyd
      # refuses a second monitor for the session, and a path the policy does not
      # allow stays denied inside the same sandbox.
      forge_script = (
          "import json, os, socket; "
          "forged = {'op': 'start_filesystem_monitor', 'ctx': {'sandbox_session_id': os.environ['AGENT_SANDBOX_SESSION_ID']}, 'static_allow': [{'path': '/', 'access': 'all'}]}; "
          "s = socket.socket(socket.AF_UNIX); s.connect('/run/agent-sandbox/shared/sandbox-policy.sock'); "
          "s.sendall((json.dumps(forged) + chr(10)).encode()); "
          "reply = json.loads(s.makefile().readline()); print(reply); assert reply['active'] is False, reply"
      )
      sh(command("python3", "-c", forge_script) + " && ! cat /var/lib/agent-sandbox-test/dynamic-unlisted >/dev/null")
      sandbox_exec(dynamic, "sandbox-dynamic-curl", "--version")
      sh("test \"$OPENAI_API_KEY\" = secret", env=("env", "OPENAI_API_KEY=secret"))
      # A nested user namespace would carry a mount tree with no fanotify marks,
      # so the gate would never see what it reads and writes.
      userns_probe = (
          "import ctypes, errno; libc = ctypes.CDLL(None, use_errno=True); "
          "libc.unshare(0x10000000) == 0 and (_ for _ in ()).throw(SystemExit('sandbox created a user namespace')); "
          "print('userns refused', errno.errorcode[ctypes.get_errno()])"
      )
      sh(command("python3", "-c", userns_probe))
      dynamic.wait_for_unit("agent-sandbox-vm-ro-frozen.service")
      policy_path = "/home/user/.config/agent-sandbox/policy.json"
      policy = json.loads(dynamic.succeed(command("cat", policy_path)))
      frozen = "/var/lib/agent-sandbox-test/ro-frozen/marker"
      mutable = f"{M}/warmed"
      alias = f"{M}/alias"
      denied_dir = f"{M}/denied"
      dynamic.succeed(command("ln", f"{denied_dir}/secret", alias))
      dynamic.succeed(f"printf warmed > {mutable}; chmod 0666 {mutable}")
      policy["filesystem"]["allow"].append({"path": frozen, "access": "read"})

      def save_policy():
          dynamic.succeed(
              command("printf", "%s", json.dumps(policy)) + f" > {policy_path}.next && "
              + command("chown", "sandbox:users", f"{policy_path}.next") + f" && mv {policy_path}.next {policy_path}"
          )

      def reload_frozen(allowed, *, deny=False):
          policy["filesystem"]["allow"] = [r for r in policy["filesystem"]["allow"] if r["path"] != frozen]
          if allowed:
              policy["filesystem"]["allow"].append({"path": frozen, "access": "read"})
          if deny:
              policy["filesystem"]["deny"].append({"path": frozen, "access": "read"})
          save_policy()
          dynamic.sleep(3)

      save_policy()
      dynamic.succeed("mkfifo -m 0666 /tmp/fsmon-input")
      script = (
          "while read -r token operation path; do "
          "if [ \"$operation\" = read ]; then cat \"$path\" >/dev/null; "
          "else printf changed >> \"$path\"; fi; "
          "status=$?; printf '%s %s\\n' \"$token\" \"$status\"; done"
      )
      launch = command("runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c", script)
      run_unit("fsmon-live", "sh", "-c", f"exec {launch} < /tmp/fsmon-input > /tmp/fsmon-output 2>/tmp/fsmon-errors")
      # Keep the pipe open across probes so the same sandbox and monitor survive.
      dynamic.succeed("sh -c 'exec 3>/tmp/fsmon-input; sleep 300' >/dev/null 2>&1 &")
      probe_tokens = iter(range(100))

      def probe(path, operation, allowed):
          token = str(next(probe_tokens))
          dynamic.succeed(command("printf", "%s\\n", f"{token} {operation} {path}") + " > /tmp/fsmon-input")
          wait_or_dump(command("grep", "-q", f"^{token} ", "/tmp/fsmon-output"), "cat /tmp/fsmon-errors", timeout=15)
          result = dynamic.succeed(command("grep", f"^{token} ", "/tmp/fsmon-output")).split()[1]
          assert (result == "0") == allowed, f"{operation} {path}: exit {result}"

      probe(alias, "read", False)
      probe(alias, "write", False)
      probe(mutable, "read", True)
      probe(mutable, "read", True)
      dynamic.succeed(command("ln", mutable, f"{denied_dir}/warmed"))
      probe(mutable, "read", False)
      probe(mutable, "write", False)
      probe(frozen, "read", True)
      probe(frozen, "read", True)
      reload_frozen(False)
      probe(frozen, "read", False)
      reload_frozen(True)
      probe(frozen, "read", True)
      reload_frozen(True, deny=True)
      probe(frozen, "read", False)

      dynamic.succeed("pgrep -f '^/nix/store/[^ ]*/bin/agent-sandbox-fsmon' | xargs -r kill -TERM")
      dynamic.wait_until_succeeds("! pgrep -f '^/nix/store/[^ ]*/bin/agent-sandbox-fsmon'", timeout=60)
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
      def fsmon_pids():
          return set(dynamic.succeed("pgrep -f '^/nix/store/[^ ]*/bin/agent-sandbox-fsmon' || true").split())

      def start_lifetime_sandbox(tag, duration, script):
          before = fsmon_pids()
          launch = command("runuser", "-u", "sandbox", "--", *session_wrapper, "sandbox-dynamic-bash", "-c", script)
          run_unit(f"lifetime-{tag}", "sh", "-c", f"exec {launch} </dev/null >/dev/null 2>/tmp/lifetime-{tag}-errors")
          match = f"'^sleep {duration}$'"
          wait_or_dump(f"pgrep -u sandbox -f {match}", f"cat /tmp/lifetime-{tag}-errors")
          grandchild = dynamic.succeed(f"pgrep -u sandbox -f {match}").split()[0]
          cgroup = dynamic.succeed(f"sed -n 's/^0:://p' /proc/{grandchild}/cgroup").strip()
          scope = re.fullmatch(r".*/agent-sandbox-(\d+)_\d+\.scope", cgroup)
          assert scope, f"sandbox is not in its own scope: {cgroup}"
          started = fsmon_pids() - before
          assert len(started) == 1, f"expected one new fsmon, got {started}"
          return {"grandchild": grandchild, "cgroup": cgroup, "launcher": scope.group(1), "fsmon": started.pop()}

      def assert_sandbox_gone(sandbox):
          # Reaping fsmon is policyd's job, so a zombie fsmon fails this too.
          dynamic.wait_until_fails(f"test -e /proc/{sandbox['grandchild']}", timeout=5)
          dynamic.wait_until_fails(f"test -e /proc/{sandbox['fsmon']}", timeout=5)
          dynamic.wait_until_fails(f"test -e /sys/fs/cgroup{sandbox['cgroup']}", timeout=10)

      # The launcher is killed: the broker dies with bwrap and the agent would
      # keep a seccomp filter without a listener.
      killed = start_lifetime_sandbox("kill", 7001, "setsid sleep 7001 & exec sleep 7000")
      dynamic.succeed(f"kill -KILL {killed['launcher']}")
      assert_sandbox_gone(killed)
      dynamic.fail("pgrep -u sandbox -f '^sleep 700[01]$'")

      # The agent exits normally while a detached grandchild still runs.
      go_file = f"{M}/lifetime-go"
      dynamic.succeed(f"rm -f {go_file}")
      exited = start_lifetime_sandbox("exit", 7002, f"setsid sleep 7002 & while [ ! -e {go_file} ]; do sleep 0.2; done")
      dynamic.succeed(f"touch {go_file}")
      assert_sandbox_gone(exited)
      dynamic.succeed(f"rm -f {go_file}")

      # FUSE mounts: the fusermount3 shim has policyd mount inside the sandbox's
      # mount namespace. A watcher proves the host's own mount table never shows a
      # FUSE mount, at any point of the scenario.
      fuse_host_table = "grep -E ' - fuse[. ]' /proc/self/mountinfo"
      dynamic.succeed(command("install", "-d", "-m", "0755", "-o", "root", "-g", "root", f"{M}/root-owned"))
      dynamic.succeed(command("install", "-d", "-m", "0755", "-o", "sandbox", "-g", "users", "/var/lib/agent-sandbox-test/fuse-unlisted"))
      dynamic.succeed("rm -f /run/fuse-host-saw")
      run_unit("fuse-host-watch", "sh", "-c", f"while :; do if {fuse_host_table} >/dev/null; then touch /run/fuse-host-saw; fi; sleep 0.05; done")

      # The shim hands the descriptor back like go-fuse expects, and refuses
      # allow_other, symlinked and foreign mountpoints, the shared policy
      # directory and paths outside the filesystem policy.
      print(sh("python3 ${./fuse-probe.py}"))

      # go-fuse (gocryptfs) mounts through PATH with the option set ovnfs sends,
      # and survives the ovnfs crash sequence: SIGKILL the server, clear the dead
      # mount with fusermount3 -u -z, mount again on the same directory.
      fuse_go_script = """
      set -eu
      C=__D__/fuse-cipher; M=__D__/fuse-go
      mkdir -p "$C" "$M"
      gocryptfs -init -q -scryptn 10 -extpass 'echo test-password' "$C" >/dev/null
      mount_go() {
        gocryptfs -q -fg -extpass 'echo test-password' -ko default_permissions,nodev,nosuid,noatime "$C" "$M" &
        GO_PID=$!
        for _ in $(seq 100); do
          if grep -q " $M .* - fuse.gocryptfs " /proc/self/mountinfo; then return 0; fi
          sleep 0.1
        done
        echo "gocryptfs did not mount" >&2; return 1
      }
      mount_go
      grep " $M " /proc/self/mountinfo | grep -q "nosuid,nodev,noatime"
      printf hello > "$M/file"
      test "$(cat "$M/file")" = hello && test -n "$(ls "$C" | grep -v gocryptfs.)"
      fusermount3 -u "$M"; wait "$GO_PID" || true
      if grep -q " $M " /proc/self/mountinfo; then echo "mount survived -u" >&2; exit 1; fi
      mount_go
      kill -KILL "$GO_PID"; wait "$GO_PID" || true
      if stat "$M" >/dev/null 2>&1; then echo "dead mount still answers" >&2; exit 1; fi
      grep -q " $M " /proc/self/mountinfo
      fusermount3 -u -z "$M"
      if grep -q " $M " /proc/self/mountinfo; then echo "dead mount survived -u -z" >&2; exit 1; fi
      stat "$M" >/dev/null
      mount_go
      test "$(cat "$M/file")" = hello
      fusermount3 -u "$M"; wait "$GO_PID" || true
      """
      sh(fuse_go_script.replace("__D__", M))

      # libfuse (bindfs, without its default allow_other) mounts through /run/wrappers/bin and stays mounted while
      # the host inspects its own namespace and the sandbox's.
      fuse_hold_script = """
      set -eu
      D=__D__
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
      # Concurrent opens and mutations through the mount: the server's own calls
      # pass the same gates, which must not all be waiting on the server.
      timeout -k 5 60 python3 -I ${./fuse-parallel.py} "$D/fuse-bind"
      # The server cannot serve a file the policy denies.
      mkdir -p "$D/fuse-outer"
      bindfs --no-allow-other -f "$D" "$D/fuse-outer" &
      OUTER_PID=$!
      for _ in $(seq 100); do
        if grep -q " $D/fuse-outer .* - fuse[. ]" /proc/self/mountinfo; then break; fi
        sleep 0.1
      done
      test "$(cat "$D/fuse-outer/fuse-src/source-file")" = from-source
      test -e "$D/fuse-outer/denied/secret"
      if cat "$D/fuse-outer/denied/secret"; then echo "denied file read through FUSE" >&2; exit 1; fi
      fusermount3 -u "$D/fuse-outer"; wait "$OUTER_PID" || true
      touch "$D/fuse-held"
      while [ ! -e "$D/fuse-release" ]; do sleep 0.2; done
      fusermount3 -u "$D/fuse-bind"; wait "$BIND_PID" || true
      if grep -q " $D/fuse-bind " /proc/self/mountinfo; then echo "mount survived -u" >&2; exit 1; fi
      """
      dynamic.succeed(f"rm -f {M}/fuse-held {M}/fuse-release")
      run_unit("fuse-hold", "runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c", fuse_hold_script.replace("__D__", M))
      wait_or_dump(f"test -e {M}/fuse-held", "journalctl -u fuse-hold.service --no-pager")
      dynamic.fail(fuse_host_table)
      dynamic.succeed(f"test -z \"$(ls {M}/fuse-bind)\"")
      bindfs_pid = dynamic.succeed("pgrep -u sandbox -x bindfs").split()[0]
      dynamic.succeed(f"grep -qE 'fuse-bind .* - fuse[. ]' /proc/{bindfs_pid}/mountinfo")
      dynamic.succeed(f"touch {M}/fuse-release")
      dynamic.wait_until_fails("systemctl is-active --quiet fuse-hold.service", timeout=60)
      if dynamic.execute("systemctl is-failed --quiet fuse-hold.service")[0] == 0:
          print(dynamic.succeed("journalctl -u fuse-hold.service --no-pager"))
          raise Exception("the libfuse scenario failed inside the sandbox")
      dynamic.succeed("systemctl stop fuse-host-watch.service")
      dynamic.fail("test -e /run/fuse-host-saw")
      dynamic.fail(fuse_host_table)

      # Each project has its own copy of a `projectDirs` directory, which outlives
      # its sandboxes. The policy grants the directory and the store of copies, so
      # only the mounts keep the projects and the host apart.
      state = "/home/user/.local/state/ovnfs"
      store = "/home/user/.local/state/agent-sandbox"
      projects = "/var/lib/agent-sandbox-test/projects"
      policy["filesystem"]["allow"] += [{"path": path, "access": "all"} for path in (state, store)]
      save_policy()
      dynamic.sleep(3)
      dynamic.succeed(command("runuser", "-u", "sandbox", "--", "sh", "-c", f"mkdir -p {state} && printf from-host > {state}/host-file"))
      dynamic.succeed(command("install", "-d", "-o", "sandbox", "-g", "users", projects, f"{projects}/a", f"{projects}/b"))
      def in_project(name, script):
          return sh(script, cwd=f"{projects}/{name}", env=("env", "HOME=/home/user"))
      in_project("a", f"test ! -e {state}/host-file && printf from-a > {state}/file")
      in_project("b", f"test -d {state} && test -z \"$(ls -A {state})\" && test -z \"$(ls -A {store})\"")
      in_project("a", f"test \"$(cat {state}/file)\" = from-a")
      dynamic.succeed(f"test ! -e {state}/file && test \"$(cat {store}/a-*/.local/state/ovnfs/file)\" = from-a")

      # No cgroup control file of another sandbox's scope, of the probe's own
      # scope or of the user's app.slice above both may be written. Writing 0
      # (thaw) keeps a regression from freezing anything while it is detected.
      cgroup_probe = (
          "import errno, sys; victim = sys.argv[1]; "
          "own = '/sys/fs/cgroup' + [l.split('::', 1)[1].strip() for l in open('/proc/self/cgroup') if l.startswith('0::')][0]\n"
          "for path in (f'{victim}/cgroup.freeze', f'{victim}/../cgroup.freeze', f'{own}/cgroup.freeze'):\n"
          "    try:\n"
          "        open(path, 'w').write('0')\n"
          "    except OSError as e:\n"
          "        assert e.errno in (errno.EROFS, errno.EPERM, errno.EACCES, errno.ENOENT), (path, e)\n"
          "        print('refused', path, errno.errorcode[e.errno])\n"
          "    else:\n"
          "        raise SystemExit(f'sandbox wrote {path}')\n"
      )
      run_unit("cgroup-victim", "runuser", "-u", "sandbox", "--", "sandbox-dynamic-bash", "-c", "exec sleep 3001")
      dynamic.wait_until_succeeds("pgrep -u sandbox -f '^sleep 3001$'", timeout=60)
      victim_pid = dynamic.succeed("pgrep -u sandbox -f '^sleep 3001$'").split()[0]
      victim_scope = "/sys/fs/cgroup" + dynamic.succeed(f"sed -n 's/^0:://p' /proc/{victim_pid}/cgroup").strip()
      probe_out = sh(command("python3", "-c", cgroup_probe, victim_scope))
      assert probe_out.count("refused") == 3 and "EROFS" in probe_out, probe_out
      dynamic.succeed(f"test \"$(cat {victim_scope}/cgroup.freeze)\" = 0")
      dynamic.succeed("systemctl stop cgroup-victim.service")
    '';
  });
}
