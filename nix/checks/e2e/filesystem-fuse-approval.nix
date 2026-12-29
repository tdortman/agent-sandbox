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
    ;
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };
  # Mounts through the fusermount3 shim the way go-fuse does. The mountpoint
  # has no filesystem rule, so policyd holds the mount on an approval prompt
  # that freezes the whole sandbox, the waiting shim included.
  probe = pkgs.writeText "fuse-approval-probe.py" ''
    import os
    import socket
    import subprocess
    import sys

    mountpoint = sys.argv[1]
    local, remote = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.run(
        ["fusermount3", mountpoint, "-o", "default_permissions,nodev,nosuid,noatime,fsname=prompt,subtype=prompt"],
        env=dict(os.environ, _FUSE_COMMFD=str(remote.fileno())),
        pass_fds=[remote.fileno()],
        capture_output=True,
        text=True,
    )
    remote.close()
    assert proc.returncode == 0, f"mount failed: {proc.returncode} {proc.stderr!r}"
    fds = socket.recv_fds(local, 4, 4)[1]
    assert len(fds) == 1, fds
    with open("/proc/self/mountinfo") as mountinfo:
        assert any(f" {mountpoint} " in line and " - fuse.prompt " in line for line in mountinfo), "no mount"
    os.close(fds[0])
    subprocess.run(["fusermount3", "-u", mountpoint], check=True)
  '';
in
{
  e2e-filesystem-fuse-approval = pkgs.testers.runNixOSTest (_: {
    name = "e2e-filesystem-fuse-approval";

    nodes.fuse =
      _:
      lib.recursiveUpdate baseNode {
        imports = [ module ];

        agent-sandbox = {
          enable = true;

          packages = [
            (mkBash "sandbox-fuse-bash" {
              extraPkgs = commonExtraPkgs ++ [ pkgs.python3 ];
            })
          ];

          # Pending requests are recorded but no UI is spawned; the scenario
          # resolves them with agent-sandbox-approve.
          policy.uiBackend = "none";
        };

        boot.kernelModules = [ "fuse" ];
        # The session scenario counts the checks that reach policyd from the
        # monitor's debug line for each of them.
        systemd.services.agent-sandbox-policy.environment.RUST_LOG = "info,agent_sandbox_fsmon=debug";
      };

    testScript = ''
      import shlex
      import time
      import json

      approve = "runuser -u sandbox -- agent-sandbox-approve"
      mountpoint = "/var/lib/agent-sandbox-test/fuse-prompt"

      def prompt_for(path, on_missing=None):
          for _ in range(120):
              for line in fuse.succeed(f"{approve} pending").splitlines():
                  fields = line.split("\t")
                  if len(fields) < 5 or fields[1] != "filesystem":
                      continue
                  if fields[4] == path:
                      return fields[0]
                  fuse.succeed(f"{approve} approve {fields[0]} once")
              time.sleep(0.5)
          if on_missing is not None:
              raise AssertionError(on_missing())
          raise Exception(f"no filesystem prompt for {path}")

      start_all()
      fuse.wait_for_unit("multi-user.target")
      fuse.wait_for_unit("agent-sandbox-policy.service")
      fuse.succeed(f"install -d -m 0755 -o sandbox -g users {mountpoint}")
      fuse.succeed(
          "systemd-run --unit=fuse-prompt --service-type=exec "
          + "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin "
          + "runuser -u sandbox -- sandbox-fuse-bash -c "
          + shlex.quote(f"python3 -I ${probe} {mountpoint}")
      )

      # The mount waits on a filesystem prompt for its mountpoint, which froze
      # the sandbox while the shim waits for policyd's reply. Reads outside the
      # policy before it, such as /etc/passwd, prompt too and are approved once.
      prompt = prompt_for(mountpoint, lambda: fuse.succeed("journalctl -u fuse-prompt.service --no-pager"))
      fuse.succeed(
          "pid=$(pgrep -u sandbox -f '^[^ ]*python3 -I [^ ]*fuse-approval-probe\\.py' | head -1); "
          + "scope=$(awk -F: '$1 == 0 {print $3}' /proc/$pid/cgroup); "
          + "test \"$(cat /sys/fs/cgroup$scope/cgroup.freeze)\" = 1"
      )
      fuse.succeed(f"{approve} approve {prompt} once")

      # The thaw interrupts the shim's wait; it keeps waiting and hands the
      # client the /dev/fuse descriptor. The probe exits non-zero on any failure.
      fuse.wait_until_fails("systemctl is-active --quiet fuse-prompt.service", timeout=60)
      if fuse.execute("systemctl is-failed --quiet fuse-prompt.service")[0] == 0:
          print(fuse.succeed("journalctl -u fuse-prompt.service --no-pager"))
          raise Exception("the FUSE mount failed after its approval")

      # A path approved at session scope in one sandbox is answered from the
      # monitor's own copy of the policy afterwards, and a second sandbox on the
      # same project is still asked. Each check that reaches policyd from the
      # monitor logs one debug line with its path, which the scenario counts.
      marker = "/var/lib/agent-sandbox-test/dynamic-unlisted"
      project = "/home/user/fs-session"
      fuse.succeed(f"install -d -m 0755 -o sandbox -g users {project}")

      def command(*args):
          return shlex.join(str(arg) for arg in args)

      def start_observer(session):
          out = f"/tmp/ui-{session}.log"
          fuse.succeed(command("sh", "-c",
              f"nohup runuser -u sandbox -- ${pkgs.python3}/bin/python3 ${observerScript} {session} {out} "
              f"</dev/null >/tmp/ui-{session}.err 2>&1 &"))
          fuse.wait_until_succeeds(f"grep -q '^registered ' {out}", timeout=30)
          return fuse.succeed(f"sed -n 's/^registered //p' {out}").strip()

      def start_sandbox(name, session, script):
          # The sandbox reads its steps from a pipe the scenario keeps open, so
          # it takes no path of its own and stays up between steps.
          fifo, out = f"/tmp/{name}.in", f"/tmp/{name}.out"
          launch = command(
              "runuser", "-u", "sandbox", "--",
              "env", f"AGENT_SANDBOX_SESSION_ID={session}", "sandbox-fuse-bash", "-c", script,
          )
          fuse.succeed(f"mkfifo -m 0666 {fifo}")
          fuse.succeed(command(
              "systemd-run", f"--unit={name}", "--service-type=exec", f"--working-directory={project}",
              "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin",
              "sh", "-c", f"exec {launch} <{fifo} >{out} 2>/tmp/{name}.err",
          ))
          fuse.succeed(f"sh -c 'exec 3>{fifo}; sleep 300' >/dev/null 2>&1 &")
          return fifo, out

      def step(fifo):
          fuse.succeed(f"printf 'step\\n' > {fifo}")

      def policyd_checks(path):
          line = f"journalctl -u agent-sandbox-policy.service --no-pager | grep -c 'filesystem check path={path} ' || true"
          return int(fuse.succeed(line).strip())

      reopen = f": < {marker}"
      ui_a = start_observer("vm-fs-session-a")
      fifo_a, out_a = start_sandbox(
          "fs-session-a", "vm-fs-session-a",
          f"{reopen}; echo asked; read -r _; "
          f"i=0; while [ $i -lt 200 ]; do {reopen} || exit 1; i=$((i+1)); done; echo reopened; read -r _",
      )
      fuse.succeed(f"{approve} approve {prompt_for(marker)} session --session-id {ui_a}")
      fuse.wait_until_succeeds(f"grep -q '^asked' {out_a}", timeout=30)

      # The monitor refetches its policy every second. Counting starts once it
      # has the approval, with the one check that prompted already in.
      time.sleep(3)
      asked = policyd_checks(marker)
      assert asked >= 1, "the monitor's check lines are not in the journal"
      step(fifo_a)
      fuse.wait_until_succeeds(f"grep -q '^reopened' {out_a}", timeout=60)
      reopened = policyd_checks(marker)
      assert reopened == asked, f"200 reopens made {reopened - asked} checks reach policyd"

      # A second sandbox on the same project holds no approval of the first.
      fifo_b, out_b = start_sandbox("fs-session-b", "vm-fs-session-b", f"{reopen}; echo asked; read -r _")
      fuse.succeed(f"{approve} approve {prompt_for(marker)} once")
      fuse.wait_until_succeeds(f"grep -q '^asked' {out_b}", timeout=30)
      assert policyd_checks(marker) > reopened, "the second sandbox was not asked"

      for fifo in (fifo_a, fifo_b):
          step(fifo)

      # A session deny holds in the sandbox's own answers once a static rule
      # would allow the path. It is for a read-write open, so it covers both the
      # later read and the truncate.
      tree = "/var/lib/agent-sandbox-test/session-deny"
      target, sibling = f"{tree}/target", f"{tree}/sibling"
      fuse.succeed(f"install -d -m 0755 -o sandbox -g users {tree}")
      for path in (target, sibling):
          fuse.succeed(f"printf kept >{path} && chown sandbox:users {path}")
      ui_c = start_observer("vm-fs-session-deny")
      fifo_c, out_c = start_sandbox(
          "fs-session-deny", "vm-fs-session-deny",
          f": <>{target} || echo first-refused; read -r _; "
          f"for f in {sibling} {target}; do "
          "if cat $f >/dev/null; then echo read $f; else echo refused $f; fi; "
          "if truncate -s 0 $f; then echo cut $f; else echo uncut $f; fi; "
          "done; echo finished; read -r _",
      )
      fuse.succeed(f"{approve} deny {prompt_for(target)} session --session-id {ui_c}")
      fuse.wait_until_succeeds(f"grep -q '^first-refused' {out_c}", timeout=30)

      config = "/home/user/.config/agent-sandbox"
      allow_tree = json.dumps({"filesystem": {"allow": [{"path": tree, "access": "all"}], "deny": []}})
      fuse.fail(f"test -e {config}/policy.json")
      fuse.succeed(command("runuser", "-u", "sandbox", "--", "mkdir", "-p", config))
      fuse.succeed(command("runuser", "-u", "sandbox", "--", "sh", "-c", command("printf", "%s", allow_tree) + f" >{config}/policy.json"))
      # The monitor refetches its policy every second.
      time.sleep(3)
      step(fifo_c)
      fuse.wait_until_succeeds(f"grep -q '^finished' {out_c}", timeout=60)
      outcome = fuse.succeed(f"cat {out_c}")
      for line in [f"read {sibling}", f"cut {sibling}", f"refused {target}", f"uncut {target}"]:
          assert line in outcome.splitlines(), (line, outcome)
      assert fuse.succeed(f"cat {target}") == "kept"
      # The sibling was answered without policyd, so the rule had reached the
      # sandbox's own copy, which therefore also held the deny.
      assert policyd_checks(sibling) == 0, "the static rule was not answered locally"
      fuse.succeed(f"rm {config}/policy.json")
      step(fifo_c)
    '';
  });
}
