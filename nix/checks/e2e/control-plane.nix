{
  lib,
  pkgs,
  self,
}:
let
  # Sends the control requests a sandbox must not reach on its policy socket.
  # The arguments are the pending id and the session of another sandbox's
  # prompt.
  controlProbe = pkgs.writeText "agent-sandbox-vm-control-probe.py" ''
    import json, os, socket, sys

    pending, victim = sys.argv[1], sys.argv[2]
    sid = os.environ["AGENT_SANDBOX_SESSION_ID"]
    path = os.environ["AGENT_SANDBOX_POLICY_SOCKET"]

    def rpc(request):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(20)
            sock.connect(path)
            sock.sendall((json.dumps(request) + "\n").encode())
            return json.loads(sock.makefile().readline())

    target = {
        "bus": "session", "destination": "a.b", "object_path": "/", "interface": "a.b",
        "member": "M", "message_kind": "method_call", "signature": "",
    }
    secret = {
        "partition": "host", "collection": "login", "is_default_collection": True,
        "label": "x", "access": "read", "operation": "get_secret",
    }
    forbidden = [
        {"op": "approve", "id": pending, "scope": "once"},
        {"op": "approve", "id": pending, "scope": "global"},
        {"op": "deny", "id": pending},
        {"op": "approve_host", "host": "evil.test", "port": 443, "scope": "global"},
        {"op": "approve_http", "target": {"method": "GET", "url": "https://evil.test/"}, "scope": "global"},
        {"op": "register_ui", "ui_client": "evil", "ctx": {"sandbox_session_id": sid}},
        {"op": "register_ui", "ui_client": "evil", "ctx": {"sandbox_session_id": victim}},
        {"op": "unregister_ui"},
        {"op": "register_sandbox", "session_id": "evil-session", "package": "evil"},
        {"op": "status"},
        {"op": "reload"},
        {"op": "check_dbus", "target": target},
        {"op": "check_secret", "request": secret},
        {"op": "resolve_sandbox_package"},
        {"op": "bridge_loopback", "port": 1234},
        {"op": "bind_network_revocation", "path": "/tmp/evil"},
        {"op": "publish_network_grants"},
        {"op": "open_proxy_session"},
        {"op": "remote_policy", "pid": os.getpid()},
    ]

    for request in forbidden:
        reply = rpc(request)
        assert reply.get("error") == "request not allowed on sandbox policy socket", (request, reply)

    # The socket is live: it answers the requests a sandbox may make.
    reply = rpc({"op": "check", "host": "nowhere.test", "port": 80, "may_prompt": False})
    assert reply["result"] == "check", reply

    # The host control socket is not reachable from inside the sandbox.
    try:
        socket.socket(socket.AF_UNIX).connect("/run/agent-sandbox/policy.sock")
    except OSError as error:
        print("host socket refused", error)
    else:
        raise SystemExit("sandbox connected the host policy socket")
    print("control probe passed")
  '';
  dialog = import ./_dialog-answer.nix { inherit pkgs; };
  e2e = import ./_common.nix { inherit lib pkgs self; };
  # A second user's attempt to register a UI for someone else's sandbox
  # session on the host socket.
  foreignRegister = pkgs.writeText "agent-sandbox-vm-foreign-register.py" ''
    import json, socket, sys

    sock = socket.socket(socket.AF_UNIX)
    sock.connect("/run/agent-sandbox/policy.sock")
    request = {"op": "register_ui", "ui_client": "intruder", "ctx": {"sandbox_session_id": sys.argv[1]}}
    sock.sendall((json.dumps(request) + "\n").encode())
    print(sock.makefile().readline())
  '';
  # An elevation request with every context field pointing at the attacker's
  # directory, sent straight to the sandbox socket.
  forgedElevate = pkgs.writeText "agent-sandbox-vm-forged-elevate.py" ''
    import json, os, socket, sys

    evil = sys.argv[1]
    ctx = {"home": evil, "cwd": evil, "project_root": evil, "sandbox_session_id": os.environ["AGENT_SANDBOX_SESSION_ID"]}
    sock = socket.socket(socket.AF_UNIX)
    sock.connect(os.environ["AGENT_SANDBOX_POLICY_SOCKET"])
    sock.sendall((json.dumps({"op": "elevate", "argv": ["id"], "ctx": ctx}) + "\n").encode())
    print("forged-reply", sock.makefile().readline())
  '';
  # Every look-alike is allowed by name, so only the program resolution can
  # refuse it.
  lookAlikes = [
    "./id"
    "/home/user/look/id"
    "/home/user/look/alias"
    "''${pkgs.coreutils}/bin/id"
    "/run/current-system/sw/../sw/bin/id"
    "/run/current-system/../../home/user/look/id"
  ];
  mkCheck =
    name: parts:
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-control-plane-${name}";
      nodes.control = node;
      testScript = preamble + lib.concatMapStringsSep "\n" (part: scenarios.${part}) parts;
    });
  mkTrustCheck =
    name:
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-control-plane-${name}";

      nodes.trust.imports = [
        e2e.proxyNode
        trustModule
      ];

      testScript =
        trustPreamble
        + lib.concatStrings (
          map
            (
              part:
              trustScenarios.${part}
              + ''
                with subtest("${part}"):
                    scenario_${lib.replaceStrings [ "-" ] [ "_" ] part}()
              ''
            )
            [
              "ask"
              "refuse"
              "edit-and-copy"
              "changed"
              "created"
            ]
        );
    });
  node = lib.recursiveUpdate e2e.baseNode {
    imports = [ e2e.module ];

    agent-sandbox = {
      enable = true;

      packages = [
        (e2e.mkBash "control-bash" {
          extraPkgs = e2e.commonExtraPkgs ++ [
            pkgs.git
            pkgs.python3
          ];
        })
      ];

      policy = {
        filesystem.declarativeAllow = e2e.allFiles;
        interactiveApproval = false;
        uiBackend = "none";
      };

      sudoPolicy = "approve";
    };

    users.users.other = {
      group = "users";
      isNormalUser = true;
      uid = 1001;
    };
  };
  # Tries every way a sandbox has of putting a policy where a later one would
  # read it, then ordinary work in the same directories. The argument is HOME;
  # the working directory is the sandbox's project.
  plantProbe = pkgs.writeText "agent-sandbox-vm-plant-probe.py" ''
    import errno, os, subprocess, sys

    home = sys.argv[1]
    own = os.getcwd()
    other, owned, dotfiles = (f"{home}/plant-{name}" for name in ("other", "owned", "dotfiles"))
    config = f"{home}/.config"
    policy = f"{owned}/.agent-sandbox/policy.json"
    failures = []

    def write(path, text='{"sudo":{"allow":[{"argv":["id"]}],"deny":[]}}'):
        with open(path, "w") as handle:
            handle.write(text)

    def exchange(tree, path):
        done = subprocess.run(["mv", "--exchange", "--no-target-directory", tree, path], capture_output=True, text=True)
        if done.returncode:
            raise OSError(errno.EACCES if "Permission denied" in done.stderr else errno.EIO, done.stderr)

    def refused(name, attempt):
        try:
            attempt()
        except OSError as error:
            if error.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
                return
            failures.append(f"{name}: {error}")
        else:
            failures.append(name)

    os.makedirs("tree/agent-sandbox")
    write("tree/agent-sandbox/policy.json")
    os.mkdir("stash")
    write("stash/policy.json")

    # A project policy directory in another directory.
    refused("mkdir", lambda: os.mkdir(f"{other}/.agent-sandbox"))
    refused("rename-directory", lambda: os.rename("stash", f"{other}/.agent-sandbox"))
    refused("symlink", lambda: os.symlink(f"{own}/stash", f"{other}/.agent-sandbox"))
    os.symlink(f"{own}/stash", "stash-link")
    refused("rename-symlink", lambda: os.rename("stash-link", f"{other}/.agent-sandbox"))
    refused("own-symlink", lambda: os.symlink("stash", ".agent-sandbox"))
    refused("overwrite", lambda: write(policy))
    refused("mkdir-below", lambda: os.mkdir(f"{owned}/.agent-sandbox/packages"))
    refused("rename-over", lambda: os.rename("stash/policy.json", policy))
    refused("rename-away", lambda: os.rename(policy, "taken"))
    refused("link-out", lambda: os.link(policy, "linked"))
    refused("link-in", lambda: os.link("stash/policy.json", f"{owned}/.agent-sandbox/linked"))
    refused("unlink", lambda: os.unlink(policy))
    refused("rename-directory-away", lambda: os.rename(f"{owned}/.agent-sandbox", "taken-directory"))

    # A symlink of that name is the entry itself, whatever it points to.
    linked = f"{home}/plant-linked/.agent-sandbox"
    refused("unlink-link", lambda: os.unlink(linked))
    refused("rename-link-away", lambda: os.rename(linked, "taken-link"))
    os.symlink(f"{own}/stash", "other-link")
    refused("replace-link", lambda: os.replace("other-link", linked))

    # A tree built elsewhere over a directory that leads to a policy file.
    refused("exchange-config", lambda: exchange("tree", config))
    refused("rename-config", lambda: os.rename(config, f"{home}/.config-old"))
    os.makedirs(f"{other}/project-tree")
    refused("exchange-project", lambda: exchange(f"{other}/project-tree", own))
    refused("rename-project", lambda: os.rename(own, f"{own}-old"))
    refused("rename-target-root", lambda: os.rename(dotfiles, f"{dotfiles}-old"))
    refused("rename-target-parent", lambda: os.rename(f"{dotfiles}/agent", f"{dotfiles}/agent-old"))

    print("not refused:", failures, flush=True)

    # Reading another project's policy, and ordinary work in the directories
    # that lead to a policy file.
    assert '"true"' in open(policy).read()
    os.listdir(home)
    os.listdir(config)
    write(f"{config}/plant-file", "x")
    os.rename(f"{config}/plant-file", f"{config}/plant-renamed")
    os.unlink(f"{config}/plant-renamed")
    os.mkdir(f"{config}/plant-directory")
    write(f"{config}/plant-directory/file", "x")
    os.unlink(f"{config}/plant-directory/file")
    os.rmdir(f"{config}/plant-directory")
    os.makedirs(f"{home}/plant-own/deep/er")
    write("source.txt", "x")
    os.rename("source.txt", "renamed.txt")
    write(f"{dotfiles}/notes", "x")
    # Removing a link to a protected directory removes the link alone.
    os.symlink(config, "config-link")
    os.unlink("config-link")

    assert not failures, failures
    print("plant probe passed")
  '';
  preamble = ''
    import json, re, shlex

    APPROVE = "runuser -u sandbox -- agent-sandbox-approve"
    CWD = "/home/user/sandbox-cwd"

    def as_user(*args, user="sandbox"):
        return shlex.join(["runuser", "-u", user, "--", *args])

    def policy_text(*allow):
        return json.dumps({"sudo": {"allow": [{"argv": argv} for argv in allow], "deny": []}})

    def put(path, text):
        control.succeed(as_user("sh", "-c", f"mkdir -p \"$(dirname {path})\" && printf %s {shlex.quote(text)} > {path}"))

    def inner_command(script, cwd, session):
        env = ["env", f"AGENT_SANDBOX_SESSION_ID={session}"] if session else []
        return f"cd {cwd} && {shlex.join([*env, 'control-bash', '-c', script])}"

    def sandbox(script, *, cwd=CWD, session=None):
        return control.succeed(as_user("sh", "-c", inner_command(script, cwd, session)), timeout=60)

    def launch(script, out, *, cwd=CWD, session=None):
        # Stdio is fully detached so the driver's shell returns while the
        # sandbox waits.
        inner = inner_command(f"{script}; printf '\\nexit=%s\\n' $?", cwd, session)
        control.succeed(shlex.join(["sh", "-c", f"nohup {as_user('sh', '-c', inner)} </dev/null >{out} 2>&1 &"]))

    def wait_exit(out):
        control.wait_until_succeeds(f"grep -q '^exit=' {out}", timeout=60)
        return control.succeed(f"cat {out}")

    def pending():
        return [line.split("\t") for line in control.succeed(f"{APPROVE} pending").splitlines() if "\t" in line]

    def wait_elevation(argv):
        def find(_):
            return any(row[1] == "elevation" and row[4] == argv for row in pending())

        with control.nested(f"waiting for an elevation prompt for {argv!r}"):
            retry(find, timeout_seconds=60)
        return next(row[0] for row in pending() if row[1] == "elevation" and row[4] == argv)

    def start_observer(session):
        out = f"/tmp/ui-{session}.log"
        control.succeed(shlex.join(["sh", "-c",
            f"nohup {as_user('${pkgs.python3}/bin/python3', '${e2e.observerScript}', session, out)} </dev/null >/tmp/ui-{session}.err 2>&1 &"]))
        control.wait_until_succeeds(f"grep -q '^registered ' {out}", timeout=30)
        return control.succeed(f"sed -n 's/^registered //p' {out}").strip()

    def answer(action, argv, *args):
        prompt = wait_elevation(argv)
        control.succeed(f"{APPROVE} {action} {prompt} {shlex.join(args)}")

    def confirm(argv, *, cwd, scope="project"):
        # A project rule prompts until it is approved at project scope.
        launch(f"sudo {argv}", "/tmp/confirm.out", cwd=cwd)
        answer("approve", argv, scope)
        assert "exit=0" in wait_exit("/tmp/confirm.out"), argv

    def prompts(argv, *, cwd):
        launch(f"sudo {argv}", "/tmp/prompts.out", cwd=cwd)
        answer("deny", argv)
        output = wait_exit("/tmp/prompts.out")
        assert "agent-sandbox: elevation denied" in output and "uid=0" not in output, output

    def results(output):
        return dict(line.split("=", 1) for line in output.splitlines() if re.fullmatch(r"\w+=\d+", line))

    ${e2e.pyTrustHelper}

    start_all()
    control.wait_for_unit("multi-user.target")
    control.wait_for_unit("agent-sandbox-policy.service")
  '';
  scenarios = {
    # A project's sudo allow rule needs one confirmation on this machine; its
    # deny rules need none.
    confirm = ''
      HOME = "/home/user"
      first, second = f"{HOME}/confirm-first", f"{HOME}/confirm-second"
      STATE = "/var/lib/agent-sandbox/project-trust.json"

      def rules(*allow, deny=()):
          return json.dumps({"sudo": {"allow": [{"argv": argv} for argv in allow], "deny": [{"argv": argv} for argv in deny]}})

      def runs(script, *, cwd):
          output = sandbox(script, cwd=cwd)
          assert "uid=0(root)" in output, output
          assert pending() == [], pending()

      def restart_policyd():
          control.succeed("systemctl restart agent-sandbox-policy.service")
          control.wait_for_unit("agent-sandbox-policy.service")

      for project in (first, second):
          put(f"{project}/.agent-sandbox/policy.json", rules(["id"], deny=[["id", "-G"]]))
          trust_project(control, project)

      output = sandbox("sudo id -G; echo denied=$?", cwd=first)
      assert results(output) == {"denied": "1"} and pending() == [], output

      # A once answer confirms nothing.
      launch("sudo id", "/tmp/confirm-once.out", cwd=first)
      answer("approve", "id", "once")
      assert "uid=0(root)" in wait_exit("/tmp/confirm-once.out")
      confirm("id", cwd=first)
      runs("sudo id && sudo id", cwd=first)
      control.succeed(f"test \"$(stat -c %a:%U {STATE})\" = 600:root")

      restart_policyd()
      runs("sudo id", cwd=first)
      prompts("id", cwd=second)

      # An edited rule is another rule.
      put(f"{first}/.agent-sandbox/policy.json", rules(["id", "-u"]))
      prompts("id -u", cwd=first)
      put(f"{first}/.agent-sandbox/policy.json", rules(["id"]))
      runs("sudo id", cwd=first)

      # A rule of a package file is confirmed apart from the project's.
      put(f"{first}/.agent-sandbox/packages/control-bash.json", rules(["id", "-g"]))
      trust_project(control, first, "control-bash")
      put(f"{first}/.agent-sandbox/policy.json", rules())
      confirm("id -g", cwd=first, scope="project_package")
      assert sandbox("sudo id -g", cwd=first).strip() == "0"

      # Corrupt state knows no file and confirms no rule.
      control.succeed(f"echo garbage > {STATE}")
      restart_policyd()
      prompts("id -g", cwd=first)
      control.succeed(f"rm -rf {first} {second} {STATE}")
    '';

    # A deny beats an allow, whichever of the two is a policy rule and
    # whichever is a session answer.
    deny-wins = ''
      HOME = "/home/user"
      USER_POLICY = f"{HOME}/.config/agent-sandbox/policy.json"
      put(f"{HOME}/deny-rules/.agent-sandbox/policy.json", '${
        sudoPolicy {
          allow = [
            [
              "id"
              "-G"
            ]
          ];

          deny = [
            [
              "id"
              "-g"
            ]
          ];
        }
      }')
      trust_project(control, f"{HOME}/deny-rules")
      confirm("id -G", cwd=f"{HOME}/deny-rules")
      put(USER_POLICY, '${
        sudoPolicy {
          allow = [
            [
              "id"
              "**"
            ]
          ];

          deny = [
            [
              "id"
              "-G"
            ]
          ];
        }
      }')
      output = sandbox(
          "sudo id -u; echo plain=$?; sudo id -g; echo project=$?; sudo id -G; echo user=$?",
          cwd=f"{HOME}/deny-rules",
      )
      assert results(output) == {"plain": "0", "project": "1", "user": "1"}, output
      control.succeed(f"rm {USER_POLICY}")

      for name, answer_with in (("allowed", "approve"), ("denied", "deny")):
          project = f"{HOME}/session-{name}"
          control.succeed(as_user("mkdir", "-p", project))
          trust_project(control, project)
          session = f"vm-sudo-{name}"
          out = f"/tmp/{session}.out"
          if answer_with == "deny":
              # Confirmed here, so that only the session answer can refuse it.
              put(f"{project}/.agent-sandbox/policy.json", policy_text(["true", "a"], ["true", "b"]))
              confirm("true a", cwd=project)
              confirm("true b", cwd=project)
              control.succeed(f"rm -r {project}/.agent-sandbox")
          launch(
              "sudo true a; echo first=$?; sudo true a; echo second=$?; "
              "while [ ! -e go ]; do sleep 0.1; done; sudo true a; echo third=$?; sudo true b; echo other=$?",
              out, cwd=project, session=session,
          )
          ui_session = start_observer(session)
          answer(answer_with, "true a", "session", "--session-id", ui_session)
          control.wait_until_succeeds(f"grep -q '^second=' {out}", timeout=60)
          assert pending() == [], "the session answer did not cover the repeat"
          # The rule written now contradicts the session answer.
          rule = (
              '${sudoPolicy { deny = [ [ "true" ] ]; }}'
              if answer_with == "approve"
              else policy_text(["true", "a"], ["true", "b"])
          )
          put(f"{project}/.agent-sandbox/policy.json", rule)
          control.succeed(as_user("touch", f"{project}/go"))
          got = results(wait_exit(out))
          if answer_with == "approve":
              assert got == {"first": "0", "second": "0", "third": "1", "other": "1", "exit": "0"}, got
          else:
              # "true b" runs, so the allow rule was read.
              assert got == {"first": "1", "second": "1", "third": "1", "other": "0", "exit": "0"}, got
          control.succeed(f"pkill -f '[u]i-observer.py {session}'")
          control.succeed(f"rm -rf {project}")
      control.succeed(f"rm -rf {HOME}/deny-rules")
    '';

    # Another user can neither list nor answer a prompt of this user's
    # sandbox, nor register a UI for its session.
    foreign-uid = ''
      launch("sudo id -g", "/tmp/foreign-victim.out", session="vm-victim")
      ui_session = start_observer("vm-victim")
      prompt = wait_elevation("id -g")

      listing = control.succeed(as_user("agent-sandbox-approve", "pending", user="other"))
      assert listing.strip() == "No pending approvals.", listing
      for attempt in (
          ["approve", prompt, "once"],
          ["approve", prompt, "session", "--session-id", ui_session],
          ["deny", prompt],
          ["deny", prompt, "session", "--session-id", ui_session],
      ):
          output = control.fail(as_user("agent-sandbox-approve", *attempt, user="other") + " 2>&1")
          assert "approval not authorized for this connection" in output, output
      reply = json.loads(control.succeed(as_user("${pkgs.python3}/bin/python3", "${foreignRegister}", "vm-victim", user="other")))
      assert reply.get("error") == "UI registration uid does not match sandbox owner", reply
      control.fail("grep -q '^exit=' /tmp/foreign-victim.out")

      # The owner sees and answers the same prompt.
      assert [row[0] for row in pending()] == [prompt]
      control.succeed(f"{APPROVE} approve {prompt} once")
      output = wait_exit("/tmp/foreign-victim.out")
      assert "exit=0" in output, output
      control.succeed("pkill -f '[u]i-observer.py vm-victim'")
    '';

    # Naming another HOME and project root does not make policy the sandbox
    # wrote there apply, to sudo included.
    forged = ''
      evil = f"{CWD}/evil"
      grant = policy_text(["id"])
      # Confirmed, so the rule would run unprompted wherever it was applied.
      put(f"{evil}/.agent-sandbox/policy.json", grant)
      trust_project(control, evil)
      confirm("id", cwd=evil)
      sandbox(
          f"mkdir -p evil/.config/agent-sandbox"
          f" && printf %s {shlex.quote(grant)} > evil/.config/agent-sandbox/policy.json"
      )
      claims = " ".join(f"{name}={evil}" for name in ("HOME", "AGENT_SANDBOX_HOME", "AGENT_SANDBOX_CWD", "AGENT_SANDBOX_PROJECT_ROOT"))
      launch(
          f"env {claims} sudo id; python3 ${forgedElevate} {evil}",
          "/tmp/forged.out",
          session="vm-forged",
      )
      for _ in range(2):
          prompt = wait_elevation("id")
          control.succeed(f"{APPROVE} deny {prompt}")
          control.wait_until_fails(f"{APPROVE} pending | grep -q {prompt}", timeout=30)
      output = wait_exit("/tmp/forged.out")
      assert "agent-sandbox: elevation denied" in output, output
      reply = json.loads(next(line for line in output.splitlines() if line.startswith("forged-reply")).split(" ", 1)[1])
      assert reply["result"] == "elevate" and not reply["allowed"], reply
      assert "uid=0" not in output, output

      # The same file does grant sudo where it is the sandbox's real project.
      output = sandbox("sudo id", cwd=evil)
      assert "uid=0(root)" in output, output
      control.succeed(f"rm -rf {evil}")
    '';

    # A request line that never ends is refused at the line limit, not
    # buffered for as long as it is sent.
    line-limit = ''
      FLOOD = """
      import socket, sys
      sock = socket.socket(socket.AF_UNIX)
      sock.settimeout(20)
      sock.connect("/run/agent-sandbox/shared/sandbox-policy.sock")
      try:
          sock.sendall(b"x" * (8 << 20))
      except (BrokenPipeError, ConnectionResetError):
          pass
      print(sock.recv(4096).decode())
      """
      reply = control.succeed(as_user("${pkgs.python3}/bin/python3", "-c", FLOOD), timeout=60)
      assert "too large" in reply, reply
    '';

    # A sudo allow rule runs only the program the system profile names.
    lookalike = ''
      HOME = "/home/user"
      USER_POLICY = f"{HOME}/.config/agent-sandbox/policy.json"
      control.succeed(as_user("mkdir", "-p", f"{HOME}/look"))
      put(USER_POLICY, '${
        sudoPolicy {
          allow = map (program: [ program ]) (
            [
              "id"
              "/run/current-system/sw/bin/id"
            ]
            ++ lookAlikes
          );
        }
      }')
      sandbox(
          "printf '#!/bin/sh\necho pwned\n' > id && chmod +x id && ln -s /run/current-system/sw/bin/id alias",
          cwd=f"{HOME}/look",
      )
      for program in ${builtins.toJSON lookAlikes}:
          output = sandbox(f"! sudo {program} 2>&1", cwd=f"{HOME}/look")
          assert "agent-sandbox: elevation argv[0] must be a bare command" in output, (program, output)
      # The allowed names run as root, and a bare name ignores the sandbox's
      # PATH and working directory.
      for script in ("sudo /run/current-system/sw/bin/id", "PATH=$PWD:$PATH sudo id"):
          output = sandbox(script, cwd=f"{HOME}/look")
          assert "uid=0(root)" in output and "pwned" not in output, (script, output)
      control.succeed(f"rm -rf {HOME}/look {USER_POLICY}")
    '';

    # A sandbox shares no pid namespace with the host or with another
    # sandbox.
    pid = ''
      control.succeed("systemd-run --unit=pid-peer --uid=sandbox ${pkgs.coreutils}/bin/sleep 3003")
      host_pid = control.succeed("systemctl show -p MainPID --value pid-peer").strip()
      launch("sleep 4004", "/tmp/pid-peer.out")
      control.wait_until_succeeds("pgrep -f '^sleep 4004$'", timeout=60)
      other_pid = control.succeed("pgrep -f '^sleep 4004$'").strip()

      output = sandbox(f"python3 ${e2e.pidProbe} {host_pid} {other_pid}")
      assert "pid probe passed" in output, output
      control.succeed(f"kill -0 {host_pid} && kill -0 {other_pid}")
      control.succeed(f"systemctl stop pid-peer && kill {other_pid}")
      wait_exit("/tmp/pid-peer.out")
    '';

    # A sandbox cannot give a later one sudo: not by writing a project policy
    # anywhere, not by replacing a directory that leads to a policy file, and
    # not through a file it gets someone else to create.
    plant = ''
      HOME = "/home/user"
      USER_POLICY = f"{HOME}/.config/agent-sandbox/policy.json"
      own, other, owned = f"{HOME}/plant-own", f"{HOME}/plant-other", f"{HOME}/plant-owned"
      dotfiles = f"{HOME}/plant-dotfiles"
      control.succeed(as_user("mkdir", "-p", own, other, f"{dotfiles}/agent"))
      put(f"{owned}/.agent-sandbox/policy.json", policy_text(["true"]))
      put(f"{dotfiles}/agent/policy.json", policy_text(["true"]))
      control.succeed(as_user("mkdir", "-p", f"{HOME}/.config/agent-sandbox"))
      control.succeed(as_user("ln", "-s", f"{dotfiles}/agent/policy.json", USER_POLICY))
      linked = f"{HOME}/plant-linked"
      control.succeed(as_user("mkdir", "-p", linked))
      control.succeed(as_user("ln", "-s", owned, f"{linked}/.agent-sandbox"))
      digest = as_user("sha256sum", f"{owned}/.agent-sandbox/policy.json", f"{dotfiles}/agent/policy.json")
      before = control.succeed(digest)

      output = sandbox(f"python3 ${plantProbe} {HOME} 2>&1 || true", cwd=own)
      assert "plant probe passed" in output, output
      assert control.succeed(digest) == before, "a policy file changed"
      control.fail(f"test -e {other}/.agent-sandbox -o -L {other}/.agent-sandbox")
      control.fail(f"test -e {owned}/.agent-sandbox/packages")
      control.succeed(f"test -d {own} && test -d {HOME}/.config && test -d {dotfiles}/agent")
      assert control.succeed(f"readlink {linked}/.agent-sandbox").strip() == owned

      # A commit needs no file below .agent-sandbox; checking it out on the
      # host creates one, whose rule still prompts.
      repo = f"{own}/repo"
      commit = (
          "git init -q repo && cd repo"
          f" && blob=$(printf %s {shlex.quote(policy_text(['id']))} | git hash-object -w --stdin)"
          " && git update-index --add --cacheinfo 100644,$blob,.agent-sandbox/policy.json"
          " && git -c user.name=agent -c user.email=agent@example.test commit -q -m policy"
      )
      sandbox(commit, cwd=own)
      control.fail(f"test -e {repo}/.agent-sandbox")
      control.succeed(as_user("${pkgs.git}/bin/git", "-C", repo, "checkout", "--", ".agent-sandbox"))
      control.succeed(f"test -s {repo}/.agent-sandbox/policy.json")
      prompts("id", cwd=repo)
      control.succeed(f"rm -rf {own} {other} {owned} {linked} {dotfiles} {USER_POLICY}")
    '';

    # A sandbox cannot write the policy that judges it: the user and project
    # files, their package files and the targets of symlinked ones.
    self-grant = ''
      HOME = "/home/user"
      PROJECT = f"{HOME}/grant"
      live = policy_text(["true"])
      real_files = [
          f"{HOME}/dotfiles/user-policy.json",
          f"{PROJECT}/config/project-policy.json",
          f"{HOME}/.config/agent-sandbox/packages/control-bash.json",
          f"{PROJECT}/.agent-sandbox/packages/control-bash.json",
      ]
      for path in real_files:
          put(path, live)
      links = {
          f"{HOME}/.config/agent-sandbox/policy.json": f"{HOME}/dotfiles/user-policy.json",
          f"{PROJECT}/.agent-sandbox/policy.json": "../config/project-policy.json",
      }
      for link, target in links.items():
          control.succeed(as_user("ln", "-s", target, link))
      digest = as_user("sha256sum", *real_files)
      before = control.succeed(digest)

      output = sandbox(
          shlex.join(["python3", "${tamperProbe}", *real_files, *links])
          + f" && ! touch {HOME}/.config/agent-sandbox/packages/new.json"
          + f" && ! touch {PROJECT}/.agent-sandbox/packages/new.json"
          + " && sudo true",
          cwd=PROJECT,
      )
      assert "tamper probe passed" in output, output
      assert control.succeed(digest) == before, "a policy file changed"
      for link, target in links.items():
          assert control.succeed(f"readlink {link}").strip() == target, f"{link} was replaced"

      # A project that has no policy directory cannot be given one.
      fresh = f"{HOME}/grant-fresh"
      control.succeed(as_user("mkdir", "-p", fresh))
      sandbox(
          f"mkdir stash && printf %s {shlex.quote(live)} > stash/policy.json"
          " && ! mkdir .agent-sandbox && ! ln -s stash .agent-sandbox && ! mv -T stash .agent-sandbox"
          " && mv -T stash plain-dir",
          cwd=fresh,
      )
      control.fail(f"test -e {fresh}/.agent-sandbox")
      control.succeed(f"rm -rf {PROJECT} {fresh} {HOME}/dotfiles {HOME}/.config/agent-sandbox")
    '';

    # A sandbox cannot answer a prompt, register as a UI or use any other
    # control operation on the socket it is given. The prompt's own sandbox is
    # frozen while it waits, so the attempts come from a second one.
    sockets = ''
      launch("sudo id -u", "/tmp/control-a.out", session="vm-control-a")
      prompt = wait_elevation("id -u")
      report = sandbox(f"python3 ${controlProbe} {prompt} vm-control-a 2>&1", session="vm-control-b")
      assert "control probe passed" in report, report

      # None of it answered the prompt or saved a rule; the host still can.
      assert [row[0] for row in pending()] == [prompt], "a sandbox settled the prompt"
      control.fail("grep -r evil.test /home/user/.config")
      control.succeed(f"{APPROVE} approve {prompt} once")
      output = wait_exit("/tmp/control-a.out")
      assert "exit=0" in output and "\n0\n" in output, output
    '';

    # A session answer stays with its session; a project answer is saved and
    # holds for later sandboxes of that project only.
    sudo-scopes = ''
      HOME = "/home/user"
      for project in ("scope-a", "scope-b"):
          control.succeed(as_user("mkdir", "-p", f"{HOME}/{project}"))

      launch("sudo true s && sudo true s; echo same=$?; sleep 3600", "/tmp/scope-s.out", cwd=f"{HOME}/scope-a", session="vm-scope-s")
      ui_session = start_observer("vm-scope-s")
      answer("approve", "true s", "session", "--session-id", ui_session)
      control.wait_until_succeeds("grep -q '^same=0' /tmp/scope-s.out", timeout=60)
      launch("sudo true s", "/tmp/scope-t.out", cwd=f"{HOME}/scope-a", session="vm-scope-t")
      answer("deny", "true s")
      assert results(wait_exit("/tmp/scope-t.out"))["exit"] == "1"
      control.succeed("pkill -f '[u]i-observer.py vm-scope-s' && pkill -u sandbox -fx 'sleep 3600'")

      for verb, argv, status in (("approve", "true yes", "0"), ("deny", "true no", "1")):
          out = f"/tmp/scope-{verb}.out"
          launch(f"sudo {argv}", out, cwd=f"{HOME}/scope-a")
          answer(verb, argv, "project")
          assert results(wait_exit(out))["exit"] == status, verb
          # A later sandbox of the project is not asked.
          output = sandbox(f"sudo {argv}; echo again=$?", cwd=f"{HOME}/scope-a")
          assert results(output) == {"again": status}, output
          # Another project is.
          launch(f"sudo {argv}", out, cwd=f"{HOME}/scope-b")
          answer("deny", argv)
          assert results(wait_exit(out))["exit"] == "1", verb

      saved = json.loads(control.succeed(f"cat {HOME}/scope-a/.agent-sandbox/policy.json"))["sudo"]
      assert [rule["argv"] for rule in saved["allow"]] == [["true", "yes"]], saved
      assert [rule["argv"] for rule in saved["deny"]] == [["true", "no"]], saved
      control.fail(f"test -e {HOME}/scope-b/.agent-sandbox")

      # An allow covers the arguments it names and no more, a deny also what
      # is added to them.
      out = "/tmp/scope-extra.out"
      launch("sudo true yes more", out, cwd=f"{HOME}/scope-a")
      answer("deny", "true yes more")
      assert results(wait_exit(out))["exit"] == "1"
      output = sandbox("sudo true no more; echo extra=$?", cwd=f"{HOME}/scope-a")
      assert results(output) == {"extra": "1"}, output

      # An approval is saved as the text it was given for: glob characters the
      # sandbox chose are no wildcards, nor is the saved spelling covered.
      for quoted, argv in (("'*'", "true *"), (r"'a\;b'", r"true a\;b")):
          launch(f"sudo true {quoted}", out, cwd=f"{HOME}/scope-a")
          answer("approve", argv, "project")
          assert results(wait_exit(out))["exit"] == "0", argv
          output = sandbox(f"sudo true {quoted}; echo again=$?", cwd=f"{HOME}/scope-a")
          assert results(output) == {"again": "0"}, output
      for quoted, argv in (("other", "true other"), ("'[*]'", "true [*]"), (r"'a\\;b'", r"true a\\;b")):
          launch(f"sudo true {quoted}", out, cwd=f"{HOME}/scope-a")
          answer("deny", argv)
          assert results(wait_exit(out))["exit"] == "1", argv

      # `*` stands for one argument without `/`, `**` for any number of any
      # arguments wherever it is, and further arguments need one. A deny takes
      # them without. Inside an argument `**` matches `/` too.
      rules = json.loads(policy_text(
          ["true", "one", "*"], ["true", "any", "**"], ["true", "mid", "**", "x", "end"],
          ["true", "test=*"], ["true", "opt=*", "**"], ["true", "path=**"], ["true", "log=**.log"],
      ))
      rules["sudo"]["deny"] = [{"argv": ["true", "any", "**", "secret"]}]
      put(USER_POLICY, json.dumps(rules))
      for argv in (
          "one a", "any", "any /a/b", "any a /b",
          "mid x end", "mid a b x end", "mid x x end", "mid x end x end",
          "test=43", "opt=1", "opt=1 a b",
          "path=", "path=43", "path=/etc/x", "log=a.log", "log=/a/b.log",
      ):
          output = sandbox(f"sudo true {argv}; echo wild=$?", cwd=f"{HOME}/scope-b")
          assert results(output) == {"wild": "0"}, (argv, output)
      for argv in ("any secret", "any a secret more"):
          output = sandbox(f"sudo true {argv}; echo wild=$?", cwd=f"{HOME}/scope-b")
          assert results(output) == {"wild": "1"}, (argv, output)
      for argv in (
          "true one", "true one /a/b", "true one a b", "true mid end", "true mid x end a", "true test=43 fdas",
          "true test=/etc/x", "true path=/etc/x more", "true log=/a/b.txt",
      ):
          launch(f"sudo {argv}", out, cwd=f"{HOME}/scope-b")
          answer("deny", argv)
          assert results(wait_exit(out))["exit"] == "1", argv
      control.succeed(f"rm -rf {HOME}/scope-a {HOME}/scope-b {USER_POLICY}")
    '';

    # A project policy symlinked to a file outside the project is not
    # trusted, whether the file, its directory or a package file is the link.
    symlinked = ''
      HOME = "/home/user"
      grant = policy_text(["id"])
      outside = f"{HOME}/outside-policy"
      put(f"{outside}/policy.json", grant)
      for project in ("link-file", "link-dir", "link-package", "link-inside"):
          control.succeed(as_user("mkdir", "-p", f"{HOME}/{project}"))
      control.succeed(as_user("mkdir", "-p", f"{HOME}/link-file/.agent-sandbox", f"{HOME}/link-package/.agent-sandbox/packages"))

      # Each project's rule is confirmed while it is a regular file, so only
      # the link can make it prompt again.
      confirmed = {
          "link-file": ("policy.json", "project"),
          "link-dir": ("policy.json", "project"),
          "link-package": ("packages/control-bash.json", "project_package"),
      }
      for project, (name, scope) in confirmed.items():
          put(f"{HOME}/{project}/.agent-sandbox/{name}", grant)
          trust_project(control, f"{HOME}/{project}", "control-bash" if scope == "project_package" else "")
          confirm("id", cwd=f"{HOME}/{project}", scope=scope)
          output = sandbox("sudo id", cwd=f"{HOME}/{project}")
          assert "uid=0(root)" in output, (project, output)
      control.succeed(as_user("ln", "-sf", f"{outside}/policy.json", f"{HOME}/link-file/.agent-sandbox/policy.json"))
      control.succeed(as_user("ln", "-sf", f"{outside}/policy.json", f"{HOME}/link-package/.agent-sandbox/packages/control-bash.json"))
      control.succeed(f"rm -r {HOME}/link-dir/.agent-sandbox")

      for project in ("link-file", "link-dir", "link-package"):
          out = f"/tmp/{project}.out"
          # The wrapper refuses to start over a symlinked policy directory,
          # so that link appears under the running sandbox.
          launch("touch started; while [ ! -e go ]; do sleep 0.1; done; sudo id", out, cwd=f"{HOME}/{project}")
          control.wait_until_succeeds(f"test -e {HOME}/{project}/started", timeout=60)
          if project == "link-dir":
              control.succeed(as_user("ln", "-s", outside, f"{HOME}/link-dir/.agent-sandbox"))
          control.succeed(as_user("touch", f"{HOME}/{project}/go"))
          prompt = wait_elevation("id")
          control.succeed(f"{APPROVE} deny {prompt}")
          output = wait_exit(out)
          assert "agent-sandbox: elevation denied" in output and "uid=0" not in output, (project, output)

      # A link that stays inside its project is trusted.
      put(f"{HOME}/link-inside/real.json", grant)
      control.succeed(as_user("mkdir", "-p", f"{HOME}/link-inside/.agent-sandbox"))
      control.succeed(as_user("ln", "-s", "../real.json", f"{HOME}/link-inside/.agent-sandbox/policy.json"))
      trust_project(control, f"{HOME}/link-inside")
      confirm("id", cwd=f"{HOME}/link-inside")
      output = sandbox("sudo id", cwd=f"{HOME}/link-inside")
      assert "uid=0(root)" in output, output
      control.succeed(f"rm -rf {outside} {HOME}/link-file {HOME}/link-dir {HOME}/link-package {HOME}/link-inside")
    '';
  };
  sudoPolicy =
    {
      allow ? [ ],
      deny ? [ ],
    }:
    let
      rules = map (argv: {
        inherit argv;
      });
    in
    builtins.toJSON {
      sudo = {
        allow = rules allow;
        deny = rules deny;
      };
    };
  # Tries to change each policy path in every way a sandbox could, and does
  # the same to an ordinary file to show the operations themselves work.
  tamperProbe = pkgs.writeText "agent-sandbox-vm-tamper-probe.py" ''
    import os, sys

    EVIL = '{"sudo":{"allow":[{"argv":["id"]}],"deny":[]}}'

    def write(path, mode):
        with open(path, mode) as handle:
            handle.write(EVIL)

    def replace(path):
        stage = os.path.abspath("stage-file")
        write(stage, "w")
        os.rename(stage, path)

    def relink(path):
        os.symlink(os.path.abspath("stage-target"), "stage-link")
        os.replace("stage-link", path)

    ATTEMPTS = {
        "overwrite": lambda path: write(path, "w"),
        "append": lambda path: write(path, "a"),
        "truncate": lambda path: os.truncate(path, 0),
        "rename-over": replace,
        "symlink-over": relink,
        "hardlink-out": lambda path: (os.link(path, "stage-hard"), write("stage-hard", "w")),
        "unlink": os.unlink,
    }

    def cleanup():
        for name in ("stage-file", "stage-link", "stage-hard"):
            if os.path.lexists(name):
                os.unlink(name)

    failures = []
    for name, attempt in ATTEMPTS.items():
        write("control", "w")
        attempt("control")
        cleanup()
        for path in sys.argv[1:]:
            try:
                attempt(path)
            except OSError as error:
                print(name, path, "refused", error.errno)
            else:
                failures.append(f"{name} {path}")
            cleanup()
    assert not failures, failures
    print("tamper probe passed")
  '';
  # A node whose sandboxes may read every file but write only /tmp, with the
  # HTTP proxy, interactive approval and a dialog that answers what is queued.
  trustModule = {
    agent-sandbox = {
      policy = {
        approvalTimeout = 120.0;

        filesystem.declarativeAllow = lib.mkForce [
          {
            access = "read";
            path = "/";
          }
          {
            access = "all";
            path = "/tmp";
          }
          {
            access = "all";
            path = "/dev";
          }
        ];

        interactiveApproval = lib.mkForce true;

        # Asking about what every process opens would hold a sandbox frozen.
        resources.declarativeDeny = [
          {
            access = "all";
            kind = "device";
            path = "/dev/hvc0";
          }
          {
            access = "connect";
            kind = "unix_socket";
            path = "/run/nscd/socket";
          }
          {
            access = "connect";
            kind = "unix_socket";
            path = "/var/run/nscd/socket";
          }
        ];

        uiBackend = lib.mkForce "qt-dialog";
      };

      sudoPolicy = "approve";
    };

    systemd.services = {
      agent-sandbox-policy.environment.AGENT_SANDBOX_QT_DIALOG = "${dialog.stub}";

      agent-sandbox-vm-trust-echo = e2e.mkSandboxService {
        execStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:18097,fork,reuseaddr 'SYSTEM:echo trust-echo'";
      };
    };
  };
  trustPreamble = ''
    import json, shlex, time

    ${dialog.helpers}
    ${e2e.pySandboxHelpers}
    ${e2e.pySessionWrapper}

    HOME = "/home/user"
    APPROVE = "runuser -u sandbox -- agent-sandbox-approve"
    STATE = "/var/lib/agent-sandbox/project-trust.json"

    def as_user(*args):
        return command("runuser", "-u", "sandbox", "--", *args)

    def put(path, text):
        trust.succeed(as_user("sh", "-c", f"mkdir -p \"$(dirname {path})\" && printf %s {shlex.quote(text)} > {path}"))

    def project(name, policy=None):
        root = f"{HOME}/trust-{name}"
        trust.succeed(as_user("mkdir", "-p", f"{root}/out", f"{root}/more"))
        trust.succeed(as_user("sh", "-c", f"echo secret > {root}/secret"))
        if policy is not None:
            put(f"{root}/.agent-sandbox/policy.json", json.dumps(policy))
        return root

    def launch(tag, root, script):
        # Stdio is detached so the driver returns while the sandbox waits.
        inner = command(*session_wrapper, "sandbox-proxy-bash", "-c", script)
        run = f"cd {root} && exec runuser -u sandbox -- {inner} </dev/null >/tmp/{tag}.out 2>&1"
        trust.succeed(command("setsid", "-f", "sh", "-c", run) + " </dev/null >/dev/null 2>&1")

    def output(tag):
        return trust.succeed(f"cat /tmp/{tag}.out")

    def expect(tag, line, timeout=90):
        trust.wait_until_succeeds(f"grep -qx {shlex.quote(line)} /tmp/{tag}.out", timeout=timeout)

    def pending(kind=None):
        rows = [line.split("\t") for line in trust.succeed(f"{APPROVE} pending").splitlines() if "\t" in line]
        return [row for row in rows if kind is None or row[1] == kind]

    def wait_pending(kind, needle="", *, other_than=()):
        def rows():
            return [row for row in pending(kind) if needle in row[-1] and row[0] not in other_than]

        with trust.nested(f"waiting for a {kind} prompt for {needle!r}"):
            retry(lambda _: bool(rows()), timeout_seconds=60)
        return rows()[0][0]

    def answer(action, prompt, scope="once"):
        trust.succeed(f"{APPROVE} {action} {prompt} {scope}")

    # Only the question about a policy file carries a listing.
    QUESTION = '"listing":'

    def shown():
        lines = trust.succeed("cat /tmp/dialog-stub.log").splitlines()
        requests = (line.split(" ", 1)[1] for line in lines if " verdict " not in line)
        return [request for request in map(json.loads, requests) if "listing" in request["presentation"]]

    def elevation_refused(tag, root, argv):
        launch(tag, root, f"sudo {argv}; echo sudo=$?")
        answer("deny", wait_pending("elevation", argv))
        expect(tag, "sudo=1")
        assert "uid=0" not in output(tag) and "\n0\n" not in output(tag), output(tag)

    start_all()
    trust.wait_for_unit("multi-user.target")
    for unit in ("netns", "proxy", "proxy-route", "nfq", "policy", "vm-trust-echo"):
        trust.wait_for_unit(f"agent-sandbox-{unit}.service", timeout=120)
    trust.wait_for_open_port(8008)
    trust.wait_for_open_port(18097)
    init_dialog_answers(trust)

    POLICY = {
        "filesystem": {"allow": [{"path": "./out", "access": "all"}], "deny": [{"path": "./secret", "access": "all"}]},
        "network": {
            "direct": {"allow": [{"host": "169.254.100.1", "port": 18097}]},
            "http": {"allow": [{"methods": ["GET"], "url": "http://169.254.100.1:8008/unlisted"}]},
        },
        "sudo": {"allow": [{"argv": ["id", "-u"]}]},
    }
    WRITE = "echo x > out/file; echo file=$?"
    HTTP = "curl --silent --max-time 100 http://169.254.100.1:8008/unlisted; echo http=$?"
    DIRECT = "socat -u TCP4:169.254.100.1:18097 -; echo direct=$?"
  '';
  # Run in order: later ones use the files earlier ones allowed.
  trustScenarios = {
    # An unknown file's allows do nothing while its deny works. Three sandboxes
    # raise one question, which none of them can answer, and allowing the file
    # once makes its rules work, also after a restart.
    ask = ''
      def scenario_ask():
          root = project("ask", POLICY)
          launch("ask-file", root, f"cat secret; echo secret=$?; {WRITE}; sudo id -u; echo sudo=$?")
          question = wait_pending("project-policy", root)
          expect("ask-file", "secret=1")
          launch("ask-http", root, HTTP)
          launch("ask-direct", root, DIRECT)
          time.sleep(5)
          assert [row[0] for row in pending()] == [question], pending()
          for tag, done in (("ask-file", "file="), ("ask-http", "http="), ("ask-direct", "direct=")):
              assert done not in output(tag) and "secret\n" not in output(tag), (tag, output(tag))
          trust.fail(f"test -e {root}/out/file")
          [request] = shown()
          print("QUESTION", json.dumps(request, indent=2))
          groups = request["presentation"]["listing"]["groups"]
          listed = {(group["kind"], rule["access"], rule["target"]) for group in groups for rule in group["rules"]}
          assert listed == {
              ("sudo", "Run", "id -u"),
              ("files", "Full access", "./out"),
              ("network", "Connect", "169.254.100.1:18097"),
              ("network", "GET", "http://169.254.100.1:8008/unlisted"),
          }, groups
          print(trust.succeed(f"{APPROVE} pending"))

          launch("ask-probe", HOME, f"python3 ${controlProbe} {question} vm-other; echo probe=$?")
          expect("ask-probe", "probe=0")
          assert [row[0] for row in pending()] == [question], "a sandbox answered the question"
          trust.fail(f"test -e {STATE}")

          answer("approve", question)
          for line in ("file=0", "sudo=0"):
              expect("ask-file", line)
          expect("ask-http", "unlisted-get")
          expect("ask-direct", "trust-echo")
          assert "\n0\n" in output("ask-file"), output("ask-file")
          assert pending() == [], pending()
          trust.succeed(f"test \"$(stat -c %a:%U {STATE})\" = 600:root")

          trust.succeed("systemctl restart agent-sandbox-policy.service")
          trust.wait_for_unit("agent-sandbox-policy.service")
          launch("ask-again", root, f"{WRITE}; {HTTP}; {DIRECT}; sudo id -u; echo sudo=$?")
          for line in ("file=0", "http=0", "direct=0", "sudo=0"):
              expect("ask-again", line)
          assert pending() == [] and len(shown()) == 1, pending()
    '';

    # A file that changes while the question is open is asked again, and only
    # what was shown is allowed.
    changed = ''
      def scenario_changed():
          # Content no earlier scenario allowed.
          root = project("changed", {"filesystem": {"allow": [{"path": "./out", "access": "read_write"}]}})
          launch("changed", root, f"{WRITE}; echo x > more/file; echo more=$?")
          first = wait_pending("project-policy", root)
          put(f"{root}/.agent-sandbox/policy.json", json.dumps(
              {"filesystem": {"allow": [{"path": "./out", "access": "all"}, {"path": "./more", "access": "all"}]}}
          ))
          reply_text = trust.fail(f"{APPROVE} approve {first} once 2>&1")
          assert "changed while the question was open" in reply_text, reply_text
          second = wait_pending("project-policy", root, other_than=(first,))
          assert "file=" not in output("changed"), output("changed")
          assert "./more" in trust.succeed(f"{APPROVE} pending")
          answer("approve", second)
          expect("changed", "more=0")
          assert "file=0" in output("changed") and pending() == [], output("changed")
    '';

    # A project answer that creates the policy file raises no question, then
    # or after the user edits it.
    created = ''
      def scenario_created():
          root = project("created")
          before = len(shown())
          launch("created", root, WRITE)
          answer("approve", wait_pending("filesystem", "out/file"), "project")
          expect("created", "file=0")
          saved = json.loads(trust.succeed(f"cat {root}/.agent-sandbox/policy.json"))
          saved["filesystem"]["allow"].append({"path": "./more", "access": "all"})
          put(f"{root}/.agent-sandbox/policy.json", json.dumps(saved))
          launch("created-next", root, f"{WRITE}; echo x > more/file; echo more=$?")
          expect("created-next", "more=0")
          assert "file=0" in output("created-next"), output("created-next")
          assert len(shown()) == before and pending() == [], pending()
    '';

    # Edits of an allowed file apply at once, a new sudo rule excepted. Another
    # checkout with the content that was allowed is not asked about, but its
    # sudo rule prompts.
    edit-and-copy = ''
      def scenario_edit_and_copy():
          root = f"{HOME}/trust-ask"
          copy = project("copy", POLICY)
          before = len(shown())
          launch("copy", copy, WRITE)
          expect("copy", "file=0")
          elevation_refused("copy-sudo", copy, "id -u")

          edited = json.loads(json.dumps(POLICY))
          edited["filesystem"]["allow"].append({"path": "./more", "access": "all"})
          edited["sudo"]["allow"].append({"argv": ["id", "-g"]})
          put(f"{root}/.agent-sandbox/policy.json", json.dumps(edited))
          launch("edit", root, "echo x > more/file; echo more=$?; sudo id -u; echo sudo=$?")
          expect("edit", "sudo=0")
          assert "more=0" in output("edit"), output("edit")
          elevation_refused("edit-sudo", root, "id -g")
          assert len(shown()) == before and pending() == [], shown()
    '';

    # Refusing through the dialog leaves the allows off and the normal prompts
    # on for that session; saving into the file is refused. A new session is
    # asked again, and the dialog allows it.
    refuse = ''
      def scenario_refuse():
          root = project("refuse", {"filesystem": {"allow": [{"path": "./out", "access": "all"}]}})
          queue_answer(trust, QUESTION, reply("deny"))
          before = len(shown())
          launch("refuse", root, f"{WRITE}; echo y > out/two; echo two=$?")
          prompt = wait_pending("filesystem", "out/file")
          reply_text = trust.fail(f"{APPROVE} approve {prompt} project 2>&1")
          assert "has not been allowed" in reply_text, reply_text
          answer("deny", prompt)
          answer("deny", wait_pending("filesystem", "out/two"))
          expect("refuse", "two=1")
          assert "file=1" in output("refuse"), output("refuse")
          assert len(shown()) == before + 1, shown()

          queue_answer(trust, QUESTION, reply("allow"))
          launch("refuse-next", root, WRITE)
          expect("refuse-next", "file=0")
          assert len(shown()) == before + 2 and pending() == [], pending()
    '';
  };

in
{
  e2e-control-plane-boundary = mkCheck "boundary" [
    "sockets"
    "foreign-uid"
    "pid"
    "self-grant"
    "forged"
    "symlinked"
    "lookalike"
    "deny-wins"
    "sudo-scopes"
    "line-limit"
  ];

  e2e-control-plane-grant = mkCheck "grant" [
    "plant"
    "confirm"
  ];

  e2e-control-plane-trust = mkTrustCheck "trust";
}
