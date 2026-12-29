{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    installPolicy
    module
    sudoApprovePackages
    sudoDenyPackages
    sudoPolicy
    ;
  e2e = import ./_common.nix { inherit lib pkgs self; };
  # The sandbox side of the fuse scenario. Each phase holds its mount open
  # until the host has looked for it.
  fuseScript = ''
    set -eu
    D=$HOME/sandbox-readwrite
    hold() {
      touch "$D/fuse-$1-held"
      while [ ! -e "$D/fuse-$1-release" ]; do sleep 0.1; done
    }
    wait_mounted() {
      for _ in $(seq 100); do
        if grep -q " $1 .* - fuse[. ]" /proc/self/mountinfo; then return 0; fi
        sleep 0.1
      done
      echo "$1 did not mount" >&2
      return 1
    }
    finish_mount() {
      hold "$1"
      fusermount3 -u "$D/fuse-$1"
      wait "$2" || true
      if grep -q " $D/fuse-$1 " /proc/self/mountinfo; then echo "$1 mount survived -u" >&2; exit 1; fi
    }
    mkdir -p "$D/fuse-go" "$D/fuse-go-cipher" "$D/fuse-bind" "$D/fuse-bind-src"
    gocryptfs -init -q -scryptn 10 -extpass 'echo test-password' "$D/fuse-go-cipher" >/dev/null
    gocryptfs -q -fg -extpass 'echo test-password' -ko default_permissions,nodev,nosuid,noatime       "$D/fuse-go-cipher" "$D/fuse-go" &
    pid=$!
    wait_mounted "$D/fuse-go"
    printf go-data > "$D/fuse-go/file"
    test "$(cat "$D/fuse-go/file")" = go-data
    finish_mount go "$pid"
    printf from-source > "$D/fuse-bind-src/file"
    bindfs --no-allow-other -f "$D/fuse-bind-src" "$D/fuse-bind" &
    pid=$!
    wait_mounted "$D/fuse-bind"
    test "$(cat "$D/fuse-bind/file")" = from-source
    printf written > "$D/fuse-bind/new"
    test "$(cat "$D/fuse-bind-src/new")" = written
    finish_mount bind "$pid"
  '';
  # Boots one VM for the group's parts, which must share a node, and runs
  # their scripts in order.
  mkCheck =
    name: parts:
    let
      node = scenarios.${builtins.head parts}.node;
      sameNode = builtins.all (part: scenarios.${part}.node == node) parts;
    in
    assert lib.assertMsg sameNode "approval-sudo group ${name} mixes nodes";
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-approval-sudo-${name}";
      nodes.${node} = nodes.${node};

      testScript = ''
        import shlex

        def sandbox_shell(node, package, script, *, expect_success=True):
            # sudo refuses the driver's /tmp, which a sandbox has its own of.
            line = f"cd /home/user/sandbox-cwd && runuser -u sandbox -- {package} -c {shlex.quote(script)}"
            check = node.succeed if expect_success else node.fail
            return check(line, timeout=60)

        def run_unit(node, unit, cmd):
            node.succeed(
                f"systemd-run --unit={unit} --service-type=exec --working-directory=/home/user/sandbox-cwd "
                f"--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin runuser -u sandbox -- {cmd}"
            )

        start_all()
        ${lib.concatMapStringsSep "\n" (part: scenarios.${part}.script) parts}
      '';
    });
  nodes = {
    sudo-approve =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate (installPolicy sudoPolicy) {
          imports = [ module ];

          agent-sandbox = {
            enable = true;
            packages = sudoApprovePackages;

            policy = {
              approvalTimeout = 20.0;
              filesystem.declarativeAllow = e2e.allFiles;
              interactiveApproval = false;
              uiBackend = "none";
            };

            sudoPolicy = "approve";
          };

          boot.kernelModules = [ "fuse" ];
        }
      );

    sudo-deny =
      _:
      baseNode
      // {
        imports = [ module ];

        agent-sandbox = {
          enable = true;
          packages = sudoDenyPackages;
          policy.filesystem.declarativeAllow = e2e.allFiles;
          sudoPolicy = "deny";
        };
      };
  };
  scenarios = {
    # Approve mode executes the declaratively allowed command with arguments
    # but rejects sudo options.
    approve = {
      node = "sudo-approve";

      script = ''
        sudo_approve.wait_for_unit("multi-user.target")
        sudo_approve.wait_for_unit("agent-sandbox-vm-policy.service")
        sandbox_shell(sudo_approve, "sandbox-sudo-approve-bash", 'sudo id | grep -q "uid=0(root)"')
        sandbox_shell(sudo_approve, "sandbox-sudo-approve-bash", "test \"$(sudo id -u)\" = 0")
        sandbox_shell(sudo_approve, "sandbox-sudo-approve-bash", "sudo -u nobody id", expect_success=False)
        # One sandbox launch: the first helper to reach policyd, a sudo from a
        # subshell, exits before a sibling subshell runs its own sudo. Both
        # reach the same session's approval path.
        sandbox_shell(
            sudo_approve,
            "sandbox-sudo-approve-bash",
            '(sudo id | grep -q "uid=0(root)") && (sudo id | grep -q "uid=0(root)")',
        )
      '';
    };

    # An elevated command runs in the directory the caller is in, which is the
    # one its prompt shows, whatever AGENT_SANDBOX_CWD claims and whatever
    # takes over that name while the prompt is open. A directory the host does
    # not share is refused before any prompt.
    approve-cwd = {
      node = "sudo-approve";

      script = ''
        import json
        sudo_approve.wait_for_unit("multi-user.target")
        sudo_approve.wait_for_unit("agent-sandbox-vm-policy.service")
        sudo_approve.wait_for_unit("user@1000.service")
        base = "/home/user/sandbox-cwd"

        def in_launch_dir(script):
            line = f"cd {base} && runuser -u sandbox -- sandbox-sudo-approve-bash -c {shlex.quote(script)}"
            return sudo_approve.succeed(line, timeout=60).strip()

        shown = in_launch_dir("mkdir -p sub && cd sub && AGENT_SANDBOX_CWD=/etc sudo pwd -P")
        assert shown == f"{base}/sub", shown

        # The host has a directory of the same name, which is not the caller's.
        sudo_approve.succeed("mkdir -p /tmp/private-cwd")
        refused = in_launch_dir("mkdir -p /tmp/private-cwd && cd /tmp/private-cwd && ! sudo pwd -P 2>&1")
        assert "exists only inside the sandbox" in refused, refused
        gone = in_launch_dir("mkdir gone && cd gone && rmdir ../gone && ! sudo pwd -P 2>&1")
        assert "has been deleted" in gone, gone

        sudo_approve.succeed(
            "nohup runuser -u sandbox -- ${pkgs.python3}/bin/python3 ${e2e.observerScript} sudo-cwd /tmp/ui-sudo-cwd.log "
            "</dev/null >/tmp/ui-sudo-cwd.err 2>&1 &"
        )
        sudo_approve.wait_until_succeeds("grep -q '^registered ' /tmp/ui-sudo-cwd.log", timeout=30)
        sudo_approve.succeed(f"runuser -u sandbox -- mkdir -p {base}/swap")
        run_unit(
            sudo_approve, "sudo-cwd",
            "env XDG_RUNTIME_DIR=/run/user/1000 AGENT_SANDBOX_SESSION_ID=sudo-cwd "
            + "sandbox-sudo-approve-bash -c " + shlex.quote("cd swap && sudo touch ran-here"),
        )
        sudo_approve.wait_until_succeeds("grep -q elevation_request /tmp/ui-sudo-cwd.log", timeout=30)
        push = json.loads(sudo_approve.succeed("grep -m1 elevation_request /tmp/ui-sudo-cwd.log").removeprefix("push "))
        assert push["cwd"] == f"{base}/swap", push
        sudo_approve.succeed(f"mv {base}/swap {base}/moved-away && runuser -u sandbox -- mkdir {base}/swap")
        sudo_approve.succeed(f"runuser -u sandbox -- agent-sandbox-approve approve {push['id']} once")
        sudo_approve.wait_until_succeeds(f"test -e {base}/moved-away/ran-here", timeout=30)
        sudo_approve.succeed(f"test ! -e {base}/swap/ran-here")
        sudo_approve.succeed("pkill -f 'agent-sandbox-vm-ui-observer.py sudo-cwd'")
      '';
    };

    # A pending sudo approval freezes the requesting sandbox like every other
    # prompt. Approving it thaws the sandbox before the command runs, so the
    # command reads the scope's cgroup.freeze as 0.
    approve-freeze = {
      node = "sudo-approve";

      script = ''
        sudo_approve.wait_for_unit("multi-user.target")
        sudo_approve.wait_for_unit("agent-sandbox-vm-policy.service")
        sudo_approve.wait_for_unit("user@1000.service")
        approve_cli = "runuser -u sandbox -- agent-sandbox-approve"
        run_unit(
            sudo_approve, "sudo-freeze",
            "env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
            + "sandbox-sudo-approve-bash -c " + shlex.quote('test "$(sudo cat /run/sudo-freeze)" = 0'),
        )
        sudo_approve.wait_until_succeeds(
            f"{approve_cli} pending | grep -F -q 'cat /run/sudo-freeze'", timeout=30
        )
        freeze_scope = sudo_approve.succeed(
            "pid=$(pgrep -f 'agent-sandbox-elevate.* cat /run/sudo-freeze$' | head -1); "
            + "awk -F: '$1 == 0 {print $3}' /proc/$pid/cgroup"
        ).strip()
        sudo_approve.succeed(f"test \"$(cat /sys/fs/cgroup{freeze_scope}/cgroup.freeze)\" = 1")
        sudo_approve.succeed(f"ln -s /sys/fs/cgroup{freeze_scope}/cgroup.freeze /run/sudo-freeze")
        freeze_prompt = sudo_approve.succeed(
            f"{approve_cli} pending | awk -F'\\t' '$2 == \"elevation\" && $5 ~ /sudo-freeze/ && !seen++ {{print $1}}'"
        ).strip()
        sudo_approve.succeed(f"{approve_cli} approve {freeze_prompt} once")
        sudo_approve.wait_until_fails("systemctl is-active --quiet sudo-freeze.service", timeout=30)
        sudo_approve.fail("systemctl is-failed --quiet sudo-freeze.service")
      '';
    };

    # The approval window covers the decision, not the command: one that runs
    # longer than the window still returns its own result.
    approve-long = {
      node = "sudo-approve";

      script = ''
        sudo_approve.wait_for_unit("multi-user.target")
        sudo_approve.wait_for_unit("agent-sandbox-vm-policy.service")
        approve_cli = "runuser -u sandbox -- agent-sandbox-approve"
        run_unit(sudo_approve, "sudo-long", "sandbox-sudo-approve-bash -c " + shlex.quote("sudo sleep 30"))
        sudo_approve.wait_until_succeeds(f"{approve_cli} pending | grep -q 'sleep 30$'", timeout=30)

        # A reader that closed the pipe ends the output without an error.
        sudo_approve.succeed(
            f"(sleep 1; {approve_cli} pending 2>/tmp/closed.err; echo $? >/tmp/closed.status) | true; "
            "test \"$(cat /tmp/closed.status)\" = 0 && ! test -s /tmp/closed.err"
        )

        long_prompt = sudo_approve.succeed(f"{approve_cli} pending | awk -F'\\t' '/sleep 30$/ {{print $1}}'").strip()
        sudo_approve.succeed(f"{approve_cli} approve {long_prompt} once")
        sudo_approve.wait_until_fails("systemctl is-active --quiet sudo-long.service", timeout=60)
        sudo_approve.fail("systemctl is-failed --quiet sudo-long.service")

        sandbox_shell(
            sudo_approve,
            "sandbox-sudo-approve-bash",
            'sudo id 2>id.err | true; status=''${PIPESTATUS[0]}; cat id.err; test "$status" = 0 && ! test -s id.err',
        )
      '';
    };

    # A command outside the declarative allow-list is queued for approval with
    # no UI to answer; the request must run into its ~60 s timeout and fail.
    approve-unlisted = {
      node = "sudo-approve";

      script = ''
        sudo_approve.wait_for_unit("multi-user.target")
        sudo_approve.wait_for_unit("agent-sandbox-vm-policy.service")
        sandbox_shell(sudo_approve, "sandbox-sudo-approve-bash", "sudo sh -c id", expect_success=False)
      '';
    };

    # Sudo deny is an immediate guard failure.
    deny = {
      node = "sudo-deny";

      script = ''
        sudo_deny.wait_for_unit("multi-user.target")
        sandbox_shell(sudo_deny, "sandbox-sudo-deny-bash", 'sudo id 2>&1 | grep -q "sudo is disabled"')
      '';
    };

    # FUSE mounts: the fusermount3 shim, on PATH for go-fuse (gocryptfs) and at
    # /run/wrappers/bin for libfuse (bindfs), has policyd mount in the
    # sandbox's mount namespace. Reads and writes go through each mount, the
    # host never sees it, and unmounting works.
    fuse = {
      node = "sudo-approve";

      script = ''
        sudo_approve.wait_for_unit("multi-user.target")
        sudo_approve.wait_for_unit("agent-sandbox-vm-policy.service")
        sudo_approve.succeed("rm -f /home/user/sandbox-readwrite/fuse-*")
        run_unit(sudo_approve, "fuse-mounts", "sandbox-sudo-approve-fuse-bash -c " + shlex.quote(r"""${fuseScript}"""))

        def fuse_phase(name):
            try:
                sudo_approve.wait_until_succeeds(f"test -e /home/user/sandbox-readwrite/fuse-{name}-held", timeout=60)
            except Exception:
                print(sudo_approve.succeed("journalctl -u fuse-mounts.service --no-pager"))
                raise
            sudo_approve.fail("grep -E ' - fuse[. ]' /proc/self/mountinfo")
            sudo_approve.succeed(f"test -z \"$(ls /home/user/sandbox-readwrite/fuse-{name})\"")
            sudo_approve.succeed(f"touch /home/user/sandbox-readwrite/fuse-{name}-release")

        fuse_phase("go")
        fuse_phase("bind")
        sudo_approve.wait_until_fails("systemctl is-active --quiet fuse-mounts.service", timeout=60)
        sudo_approve.fail("systemctl is-failed --quiet fuse-mounts.service")
        sudo_approve.fail("grep -E ' - fuse[. ]' /proc/self/mountinfo")
      '';
    };
  };

in
{
  e2e-approval-sudo-approve = mkCheck "approve" [
    "approve"
    "approve-unlisted"
    "approve-freeze"
    "approve-cwd"
    "approve-long"
    "fuse"
  ];

  e2e-approval-sudo-deny = mkCheck "deny" [ "deny" ];
}
