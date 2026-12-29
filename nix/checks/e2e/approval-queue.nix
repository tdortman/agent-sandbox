{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    dialogStub
    dnsService
    installPolicy
    mkBash
    module
    resourceApprovalPolicy
    tlsFixture
    ;
  # A window no scenario waits out: a request that ends was answered.
  answeringConfig = {
    agent-sandbox = {
      policy = {
        approvalTimeout = 120.0;
        uiBackend = "qt-dialog";
      };

      sudoPolicy = "approve";
    };

    systemd.services.agent-sandbox-policy.environment.AGENT_SANDBOX_QT_DIALOG = "${dialog.stub}";
  };
  answersScript = ''
    # What the dialog answers is what happens. A dialog that is cancelled,
    # dies or replies with nothing usable denies that request once.
    def a47_connect(name, run):
        unix_client(answers, name, f"{name}-ok", f"/tmp/{name}-{run}.out")
        return f"/tmp/{name}-{run}.out"

    def a47_run(name, run, allowed, *replies):
        if replies:
            queue_answer(answers, f"{SOCKET_DIR}/{name}.sock", *replies)
        out = a47_connect(name, run)
        if allowed:
            client_ok(answers, out, f"{name}-ok")
        else:
            client_failed(answers, out)
            answers.fail(f"grep -q {name}-ok {out}")
        assert pending_count(answers, f"{SOCKET_DIR}/{name}.sock") == 0

    def a47_dialogs(name):
        return dialog_count(answers, f"{SOCKET_DIR}/{name}.sock")

    # once: allowed, then asked again.
    a47_run("a47once", 1, True, reply("allow"))
    time.sleep(3)
    a47_run("a47once", 2, False, reply("deny"))
    assert a47_dialogs("a47once") == 2

    # A target that does not cover the request is refused and asked again. The
    # edited pattern is saved and covers the sockets it names.
    a47_run(
        "a47wa", 1, True,
        reply("allow", "project_package", target=f"{SOCKET_DIR}/a47other.sock"),
        reply("allow", "project_package", target=f"{SOCKET_DIR}/a47w?.sock"),
    )
    verdicts = [json.loads(line.split(" verdict ")[1]) for line in answers.succeed("grep ' verdict ' /tmp/dialog-stub.log").splitlines()]
    assert [verdict["valid"] for verdict in verdicts[-2:]] == [False, True], verdicts
    assert "does not match" in verdicts[-2]["error"], verdicts
    a47_run("a47wb", 1, True)
    assert a47_dialogs("a47wb") == 0
    a47_run("a47other", 1, False, reply("cancel"))
    assert a47_dialogs("a47other") == 1
    answers.succeed(f"grep -r -F -q '{SOCKET_DIR}/a47w?.sock' /home/user/.agent-sandbox")

    # Every way of not answering denies once: nothing is saved, and the same
    # request is asked again.
    failures = {
        "a47deny": reply("deny"),
        "a47cancel": reply("cancel", "project_package"),
        "a47crash": {"exit": 1},
        "a47empty": {"exit": 0},
        "a47garbage": {"raw": "not a result"},
        "a47bogus": reply("allow", "forever"),
        "a47after": {**reply("allow", "project_package"), "then_exit": 1},
    }
    for name, failure in failures.items():
        a47_run(name, 1, False, failure)
        assert a47_dialogs(name) == 1, name
    for name in failures:
        answers.fail(f"grep -r -F -q {SOCKET_DIR}/{name}.sock /home/user/.agent-sandbox /home/user/.config/agent-sandbox")
    time.sleep(3)
    for name in failures:
        a47_run(name, 2, True, reply("allow"))
        assert a47_dialogs(name) == 2, name
  '';
  # Short window: the derived client policy timeout is
  # approvalTimeout + min(approvalTimeout, 60) + 5 = 45 s.
  approvalTimeout = 20.0;
  dialog = import ./_dialog-answer.nix { inherit pkgs; };
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };
  exactScript = ''
    # A path is saved exactly as offered or typed, spaces included: a typed
    # "dir/ " is not the whole directory.
    spaced = f"{SOCKET_DIR}/a49path.sock "
    answers.succeed(command("mv", spaced.rstrip(), spaced))
    queue_answer(
        answers, spaced,
        reply("allow", "project", target=f"{SOCKET_DIR}/ "),
        reply("allow", "project"),
    )
    socat_client(answers, "sandbox-queue-bash", shlex.quote(f"UNIX-CONNECT:{spaced}"), "a49-ok", "/tmp/a49.out")
    client_ok(answers, "/tmp/a49.out", "a49-ok")
    verdicts = [json.loads(line.split(" verdict ")[1])["valid"] for line in answers.succeed("grep ' verdict ' /tmp/dialog-stub.log | tail -n 2").splitlines()]
    assert verdicts == [False, True], verdicts
    saved = json.loads(answers.succeed("cat /home/user/.agent-sandbox/policy.json"))
    assert spaced in [rule["path"] for rule in saved["resources"]["allow"]], saved

    # An approved command runs however long it is.
    queue_answer(answers, "0" * 100, reply("allow"))
    client_bg(answers, "sandbox-queue-bash", "sudo true $(printf %012000d 0); echo exit=$?", "/tmp/a50.out")
    client_ok(answers, "/tmp/a50.out", "exit=0")

    # One too long to be shown is refused before anyone is asked.
    shown = dialog_count(answers, "0" * 100)
    client_bg(answers, "sandbox-queue-bash", "sudo true $(printf %030000d 0); echo exit=$?", "/tmp/a51.out")
    client_failed(answers, "/tmp/a51.out")
    answers.succeed("grep -q 'too long to review' /tmp/a51.out")
    assert dialog_count(answers, "0" * 100) == shown

    # Saving a rule keeps an empty argument: it covers neither the program with
    # another argument nor the program alone.
    def a52_run(tag, command_line, *replies):
        if replies:
            queue_answer(answers, "sudo true", *replies)
        client_bg(answers, "sandbox-queue-bash", f"{command_line}; echo exit=$?", f"/tmp/a52-{tag}.out")
        return f"/tmp/a52-{tag}.out"

    client_ok(answers, a52_run("save", 'sudo true ""', reply("allow", "project")), "exit=0")
    saved = json.loads(answers.succeed("cat /home/user/.agent-sandbox/policy.json"))
    assert [rule["argv"] for rule in saved["sudo"]["allow"]] == [["true", ""]], saved["sudo"]
    shown = dialog_count(answers, "sudo true")
    client_ok(answers, a52_run("again", 'sudo true ""'), "exit=0")
    assert dialog_count(answers, "sudo true") == shown
    for tag, command_line in [("other", "sudo true other"), ("bare", "sudo true")]:
        client_failed(answers, a52_run(tag, command_line, reply("deny")))
    assert dialog_count(answers, "sudo true") == shown + 2

    # Glob characters in the command are literal in the prefilled target, and
    # wildcards once the user types them.
    client_ok(answers, a52_run("once", "sudo true 'once*'", reply("allow")), "exit=0")
    client_ok(answers, a52_run("literal", "sudo true 'lit*'", reply("allow", "project")), "exit=0")
    client_ok(answers, a52_run("edited", "sudo true 'edit*'", reply("allow", "project", target="true edit*")), "exit=0")
    saved = json.loads(answers.succeed("cat /home/user/.agent-sandbox/policy.json"))
    argvs = [rule["argv"] for rule in saved["sudo"]["allow"]]
    assert sorted(argvs) == [["true", ""], ["true", "edit*"], ["true", "lit[*]"]], argvs
    shown = dialog_count(answers, "sudo true")
    client_ok(answers, a52_run("literal-again", "sudo true 'lit*'"), "exit=0")
    client_ok(answers, a52_run("edited-more", "sudo true editor"), "exit=0")
    assert dialog_count(answers, "sudo true") == shown
    client_failed(answers, a52_run("literal-more", "sudo true litter", reply("deny")))
    assert dialog_count(answers, "sudo true") == shown + 1
  '';
  # Network prompts through the HTTP proxy: the policy client's silence
  # timeout against policyd heartbeats.
  heartbeatNode =
    _:
    lib.recursiveUpdate baseNode (
      lib.recursiveUpdate uiConfig {
        imports = [ module ];

        agent-sandbox = {
          enable = true;

          network = {
            enable = true;
            dnsForwardTarget = "169.254.100.1:5353";

            httpProxy = {
              enable = true;
              caCertificateFile = "${tlsFixture}/ca-cert.pem";
              caPrivateKeyFile = "${tlsFixture}/ca-key.pem";
              upstreamAllowCidrs = [ "169.254.100.1/32" ];
            };

            # Below the derived minimum, so the derived value applies.
            policyTimeout = 5.0;
          };

          packages = [
            (mkBash "sandbox-queue-net-bash" {
              extraPkgs = commonExtraPkgs;
            })
          ];

          policy.filesystem.declarativeAllow = e2e.allFiles;
        };

        networking.firewall.interfaces.asbx-test-host.allowedTCPPorts = tcpPorts;

        systemd.services = {
          agent-sandbox-vm-dns = dnsService;
        }
        // lib.listToAttrs (
          map (
            port:
            lib.nameValuePair "agent-sandbox-vm-tcp-${toString port}" {
              wantedBy = [ "multi-user.target" ];

              serviceConfig = {
                ExecStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:${toString port},fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
                Restart = "on-failure";
                User = "sandbox";
              };
            }
          ) tcpPorts
        );
      }
    );
  mkCheck =
    name: partNames:
    let
      node = parts.${builtins.head partNames}.node;
      sameNode = builtins.all (part: parts.${part}.node == node) partNames;
    in
    assert lib.assertMsg sameNode "approval-queue group ${name} mixes nodes";
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-approval-queue-${name}";
      nodes.${node} = nodeConfigs.${node};

      testScript =
        prelude + setups.${node} + lib.concatMapStringsSep "\n" (part: parts.${part}.body) partNames;
    });
  nodeConfigs = {
    answers = resourceNode answeringConfig;
    heartbeat = heartbeatNode;
    queued = resourceNode uiConfig;
  };
  parts = {
    answers = {
      body = answersScript;
      node = "answers";
    };

    coalesce = {
      body = ''
        # 1. Two processes of one sandbox ask for the same socket at the same
        # moment. They are one requester: one prompt, one dialog, and one
        # answer releases both.
        PAIR = """
        import socket, threading

        barrier = threading.Barrier(2)
        echoed = {}

        def ask(tag):
            sock = socket.socket(socket.AF_UNIX)
            barrier.wait()
            sock.connect("/run/agent-sandbox-test/q2same.sock")
            sock.sendall(tag.encode())
            sock.shutdown(socket.SHUT_WR)
            echoed[tag] = sock.makefile().read()

        threads = [threading.Thread(target=ask, args=(tag,)) for tag in ("one-ok", "two-ok")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        print(sorted(echoed.values()))
        print("exit=0")
        """
        client_bg(queued, "sandbox-queue-bash", f"python3 -c {shlex.quote(PAIR)}", "/tmp/q2same.out")
        wait_pending(queued, f"{SOCKET_DIR}/q2same.sock")
        time.sleep(3)
        assert pending_count(queued, f"{SOCKET_DIR}/q2same.sock") == 1
        queued.fail("grep -q '^exit=' /tmp/q2same.out")
        dialog_pid(queued, f"{SOCKET_DIR}/q2same.sock")
        answer(queued, "approve", f"{SOCKET_DIR}/q2same.sock", "once")
        client_ok(queued, "/tmp/q2same.out", "one-ok")
        queued.succeed("grep -q two-ok /tmp/q2same.out")
        assert queued.succeed(f"grep -F -c {SOCKET_DIR}/q2same.sock {DIALOG_LOG} || true").strip() == "1"

        # 2. A waiter that leaves does not take the others' prompts with it.
        # A second sandbox names the first one's session half a window later.
        # It is not part of that session, so it is asked on its own, not
        # joined to the first sandbox's prompt and not answered by it. The
        # first one's wait ends; the second one's prompt stays.
        session = "7f1d9a52-3c64-4d0b-9a7e-2b1c5e8f4a10"
        unix_client(queued, "q2shared", "first-ok", "/tmp/q2first.out", session)
        wait_pending(queued, f"{SOCKET_DIR}/q2shared.sock")
        time.sleep(10)
        unix_client(queued, "q2shared", "second-ok", "/tmp/q2second.out", session)
        time.sleep(3)
        assert pending_count(queued, f"{SOCKET_DIR}/q2shared.sock") == 2

        client_failed(queued, "/tmp/q2first.out")
        assert pending_count(queued, f"{SOCKET_DIR}/q2shared.sock") == 1
        queued.fail("grep -q '^exit=' /tmp/q2second.out")
        queued.succeed("! grep -q first-ok /tmp/q2first.out")
        dialog_pid(queued, f"{SOCKET_DIR}/q2shared.sock")
      '';

      node = "queued";
    };

    dialog = {
      body = ''
        # 4. An open dialog closes when its request is settled elsewhere, and
        # the next queued prompt takes its place.
        unix_client(queued, "q4first", "first-ok", "/tmp/q4first.out")
        wait_pending(queued, f"{SOCKET_DIR}/q4first.sock")
        first_dialog = dialog_pid(queued, f"{SOCKET_DIR}/q4first.sock")
        unix_client(queued, "q4second", "second-ok", "/tmp/q4second.out")
        wait_pending(queued, f"{SOCKET_DIR}/q4second.sock")
        queued.fail(f"grep -F -q {SOCKET_DIR}/q4second.sock {DIALOG_LOG}")

        answer(queued, "approve", f"{SOCKET_DIR}/q4first.sock", "project_package")
        queued.wait_until_fails(f"kill -0 {first_dialog}", timeout=15)
        client_ok(queued, "/tmp/q4first.out", "first-ok")

        second_dialog = dialog_pid(queued, f"{SOCKET_DIR}/q4second.sock")
        queued.succeed(f"kill -0 {second_dialog}")
        answer(queued, "deny", f"{SOCKET_DIR}/q4second.sock")
        queued.wait_until_fails(f"kill -0 {second_dialog}", timeout=15)
        client_failed(queued, "/tmp/q4second.out")
      '';

      node = "queued";
    };

    exact = {
      body = exactScript;
      node = "answers";
    };

    heartbeat = {
      body = ''
        # 3. Heartbeats keep a waiting client past its silence timeout. A, B and C
        # queue in one owner's line; C's own window opens only after A and B
        # expired. By then C's request is older than the 45 s the proxy tolerates
        # without hearing from policyd. It still pends exactly once, and its
        # client gets the answer.
        for unit in ("proxy", "proxy-route", "nfq"):
            heartbeat.wait_for_unit(f"agent-sandbox-{unit}.service", timeout=120)
        heartbeat.wait_for_unit("agent-sandbox-policy.service")
        for port in [18085, 18086, 18087]:
            heartbeat.wait_for_unit(f"agent-sandbox-vm-tcp-{port}.service")

        for name, port in [("a", 18085), ("b", 18086), ("c", 18087)]:
            socat_client(heartbeat, "sandbox-queue-net-bash", f"TCP4:169.254.100.1:{port}", f"{name}-ok", f"/tmp/{name}.out")
            wait_pending(heartbeat, f"169.254.100.1:{port}")
        c_queued = time.monotonic()

        wait_settled(heartbeat, "169.254.100.1:18086", timeout=90)
        client_blocked(heartbeat, "/tmp/a.out", "a-ok")
        client_blocked(heartbeat, "/tmp/b.out", "b-ok")
        assert pending_count(heartbeat, "169.254.100.1:18087") == 1

        time.sleep(max(0, c_queued + 48 - time.monotonic()))
        assert pending_count(heartbeat, "169.254.100.1:18087") == 1
        heartbeat.fail("grep -q '^exit=' /tmp/c.out")
        answer(heartbeat, "approve", "169.254.100.1:18087", "once")
        client_ok(heartbeat, "/tmp/c.out", "c-ok")
        assert pending_count(heartbeat, "169.254.100.1:18087") == 0
      '';

      node = "heartbeat";
    };

    ui-death = {
      body = uiDeathScript;
      node = "answers";
    };

    window = {
      body = ''
        # 1. A queued prompt keeps its full window. B queues behind the
        # unanswered A. B's own approval window opens when A is gone, so B is
        # still pending long after a window counted from its creation would have
        # run out, and its client then succeeds.
        unix_client(queued, "q1a", "a-ok", "/tmp/q1a.out")
        wait_pending(queued, f"{SOCKET_DIR}/q1a.sock")
        a_dialog = dialog_pid(queued, f"{SOCKET_DIR}/q1a.sock")
        queued.succeed(f"kill -0 {a_dialog}")

        unix_client(queued, "q1b", "b-ok", "/tmp/q1b.out")
        wait_pending(queued, f"{SOCKET_DIR}/q1b.sock")
        queued.fail(f"grep -F -q {SOCKET_DIR}/q1b.sock {DIALOG_LOG}")

        wait_settled(queued, f"{SOCKET_DIR}/q1a.sock", timeout=60)
        a_expired = time.monotonic()
        client_failed(queued, "/tmp/q1a.out")
        queued.wait_until_fails(f"kill -0 {a_dialog}", timeout=15)

        # B was queued a few seconds after A, so a window counted from its
        # creation ends about 4 s after A's. Waiting 9 s passes that point and
        # stays well inside the window that starts when A expires.
        time.sleep(max(0, a_expired + 9 - time.monotonic()))
        assert pending_count(queued, f"{SOCKET_DIR}/q1b.sock") == 1
        queued.fail("grep -q '^exit=' /tmp/q1b.out")
        dialog_pid(queued, f"{SOCKET_DIR}/q1b.sock")
        answer(queued, "approve", f"{SOCKET_DIR}/q1b.sock", "project_package")
        client_ok(queued, "/tmp/q1b.out", "b-ok")
      '';

      node = "queued";
    };
  };
  prelude = ''
    import shlex
    import time

    def command(*args):
        return shlex.join(str(arg) for arg in args)

    PENDING = "runuser -u sandbox -- agent-sandbox-approve pending"
    SOCKET_DIR = "/run/agent-sandbox-test"
    DIALOG_LOG = "/tmp/dialog-stub.log"

    def client_bg(node, package, script, out, session=None):
        # The wrapper records $PWD as the project root, so the client runs
        # from the sandbox user's home. Stdio is fully detached so the
        # driver's shell returns while the sandbox waits.
        env = ["XDG_RUNTIME_DIR=/run/user/1000"]
        if session is not None:
            env.append(f"AGENT_SANDBOX_SESSION_ID={session}")
        inner = f"cd /home/user && {shlex.join([package, '-c', script])}"
        detached = (
            f"nohup runuser -u sandbox -- env {shlex.join(env)} sh -c {shlex.quote(inner)} "
            f"</dev/null >{out} 2>&1 &"
        )
        node.succeed(command("sh", "-c", detached))

    def socat_client(node, package, target, payload, out, session=None):
        client_bg(node, package, f"printf {payload} | socat -T 120 - {target}; rc=$?; echo; echo exit=$rc", out, session)

    def unix_client(node, name, payload, out, session=None):
        socat_client(node, "sandbox-queue-bash", f"UNIX-CONNECT:{SOCKET_DIR}/{name}.sock", payload, out, session)

    def pending_count(node, needle):
        return int(node.succeed(f"{PENDING} | grep -F -c {shlex.quote(needle)} || true").strip())

    def wait_pending(node, needle, timeout=60):
        node.wait_until_succeeds(f"{PENDING} | grep -F -q {shlex.quote(needle)}", timeout=timeout)

    def wait_settled(node, needle, timeout):
        node.wait_until_succeeds(f"! {PENDING} | grep -F -q {shlex.quote(needle)}", timeout=timeout)

    def pending_id(node, needle):
        return node.succeed(f"{PENDING} | grep -F {shlex.quote(needle)} | head -1").split("\t")[0]

    def answer(node, verb, needle, *scope):
        node.succeed(
            command("runuser", "-u", "sandbox", "--", "agent-sandbox-approve", verb, pending_id(node, needle), *scope)
        )

    def dialog_pid(node, needle):
        node.wait_until_succeeds(f"grep -F -q {shlex.quote(needle)} {DIALOG_LOG}", timeout=30)
        line = node.succeed(f"grep -F {shlex.quote(needle)} {DIALOG_LOG} | head -1")
        return int(line.split()[0])

    def client_failed(node, out):
        node.wait_until_succeeds(f"grep -q '^exit=' {out}", timeout=30)
        node.fail(f"grep -q '^exit=0' {out}")

    def client_blocked(node, out, payload):
        # The proxy closes a blocked connection cleanly, so the client exits
        # 0 without the echo.
        node.wait_until_succeeds(f"grep -q '^exit=' {out}", timeout=30)
        node.fail(f"grep -q {payload} {out}")

    def client_ok(node, out, payload):
        try:
            node.wait_until_succeeds(f"grep -q '^exit=0' {out}", timeout=30)
        except Exception:
            print(node.execute(f"echo OUT; cat {out}; echo PENDING; {PENDING}")[1])
            raise
        node.succeed(f"grep -q {payload} {out}")
  '';
  # Resource prompts: queueing, coalesced waiters, dialog lifecycle and
  # answers.
  resourceNode =
    ui: _:
    lib.recursiveUpdate baseNode (
      lib.recursiveUpdate ui (
        lib.recursiveUpdate (installPolicy resourceApprovalPolicy) {
          imports = [ module ];

          agent-sandbox = {
            enable = true;
            gates.resources.enable = true;

            packages = [
              (mkBash "sandbox-queue-bash" {
                extraPkgs = commonExtraPkgs ++ [ pkgs.python3 ];
              })
            ];

            policy.dbus.enable = false;
          };

          services.dbus.enable = true;

          systemd.services.agent-sandbox-vm-queue-sockets = {
            wantedBy = [ "multi-user.target" ];

            serviceConfig = {
              ExecStart = "${unixSocketServers}";
              Restart = "on-failure";
              RuntimeDirectory = "agent-sandbox-test";
              User = "sandbox";
            };
          };
        }
      )
    );
  # Boot-and-wait shared by every part on a node.
  resourceSetup = node: ''
    start_all()
    ${node}.wait_for_unit("multi-user.target")
    ${node}.wait_for_unit("agent-sandbox-policy.service")
    ${node}.wait_for_unit("agent-sandbox-vm-queue-sockets.service")
    for socket_name in ${builtins.toJSON unixSockets}:
        ${node}.wait_until_succeeds(f"test -S {SOCKET_DIR}/{socket_name}.sock")
  '';
  setups = {
    answers =
      resourceSetup "answers"
      + ''
        import json
      ''
      + dialog.helpers
      + ''
        init_dialog_answers(answers)
      '';

    heartbeat = ''
      start_all()
      heartbeat.wait_for_unit("multi-user.target")
    '';

    queued = resourceSetup "queued";
  };
  tcpPorts = [
    18085
    18086
    18087
  ];
  # policyd auto-spawns the real agent-sandbox-ui for each sandbox session;
  # only its dialog helper is replaced.
  uiConfig = {
    agent-sandbox.policy = {
      inherit approvalTimeout;
      uiBackend = "qt-dialog";
    };

    systemd.services.agent-sandbox-policy.environment.AGENT_SANDBOX_QT_DIALOG = "${dialogStub}";
  };
  uiDeathScript = ''
    # A UI that dies takes no prompt with it: what is pending, shown or
    # queued, is asked by a new UI, and so is the next request.
    A48 = """
    import signal, socket, threading

    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1])

    def ask(name):
        try:
            sock = socket.socket(socket.AF_UNIX)
            sock.connect("/run/agent-sandbox-test/" + name + ".sock")
            sock.sendall((name + "-ok").encode())
            sock.shutdown(socket.SHUT_WR)
            print(name, sock.makefile().read(), flush=True)
        except OSError as error:
            print(name, "refused", error, flush=True)

    threads = [threading.Thread(target=ask, args=(name,)) for name in ("a48a", "a48b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    print("first-done", flush=True)
    signal.sigwait([signal.SIGUSR1])
    ask("a48c")
    """
    UI_PIDS = "pgrep -u sandbox -f 'bin/agent-sandbox-ui( |$)'"

    def a48_ui():
        answers.wait_until_succeeds(UI_PIDS, timeout=30)
        pids = answers.succeed(UI_PIDS).split()
        assert len(pids) == 1, pids
        return pids[0]

    # Earlier sandboxes' UIs outlive them.
    answers.execute("pkill -u sandbox -f 'bin/agent-sandbox-ui( |$)'")
    answers.wait_until_fails(UI_PIDS, timeout=30)

    client_bg(answers, "sandbox-queue-bash", f"exec python3 -c {shlex.quote(A48)}", "/tmp/a48.out")
    wait_pending(answers, f"{SOCKET_DIR}/a48a.sock")
    wait_pending(answers, f"{SOCKET_DIR}/a48b.sock")
    answers.wait_until_succeeds("grep -E -q '/a48[ab][.]sock' /tmp/dialog-stub.log", timeout=30)
    # One dialog is up and the other prompt is queued behind it.
    assert dialog_count(answers, f"{SOCKET_DIR}/a48a.sock") + dialog_count(answers, f"{SOCKET_DIR}/a48b.sock") == 1
    first_ui = a48_ui()
    for name in ("a48a", "a48b"):
        queue_answer(answers, f"{SOCKET_DIR}/{name}.sock", reply("allow"))
    # policyd launches at most one UI per sandbox session every ten seconds.
    time.sleep(11)
    answers.succeed(f"kill -KILL {first_ui}")
    answers.wait_until_succeeds("grep -q '^first-done' /tmp/a48.out", timeout=45)
    answers.succeed("grep -q '^a48a a48a-ok' /tmp/a48.out", "grep -q '^a48b a48b-ok' /tmp/a48.out")
    second_ui = a48_ui()
    assert second_ui != first_ui

    time.sleep(11)
    answers.succeed(f"kill -TERM {second_ui}")
    answers.wait_until_fails(UI_PIDS, timeout=30)
    queue_answer(answers, f"{SOCKET_DIR}/a48c.sock", reply("allow"))
    answers.succeed("for pid in $(pgrep -u sandbox -f a48c); do case $(cat /proc/$pid/comm) in *python*) kill -USR1 $pid;; esac; done")
    answers.wait_until_succeeds("grep -q '^a48c a48c-ok' /tmp/a48.out", timeout=45)
    assert a48_ui() not in (first_ui, second_ui)
    answers.execute("pkill -f agent-sandbox-vm-dialog-answer")
  '';
  unixSocketServers = pkgs.writeShellScript "agent-sandbox-vm-queue-sockets" ''
    for name in ${lib.concatStringsSep " " unixSockets}; do
      ${pkgs.socat}/bin/socat UNIX-LISTEN:/run/agent-sandbox-test/$name.sock,fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat &
    done
    wait
  '';
  unixSockets = [
    "a47after"
    "a47bogus"
    "a47cancel"
    "a47crash"
    "a47deny"
    "a47empty"
    "a47garbage"
    "a47once"
    "a47other"
    "a47wa"
    "a47wb"
    "a48a"
    "a48b"
    "a48c"
    "a49path"
    "q1a"
    "q1b"
    "q2shared"
    "q2same"
    "q4first"
    "q4second"
  ];
in
{
  e2e-approval-queue-answers = mkCheck "answers" [
    "answers"
    "exact"
    "ui-death"
  ];

  e2e-approval-queue-heartbeat = mkCheck "heartbeat" [ "heartbeat" ];

  # coalesce runs last: it leaves the second sandbox's prompt pending, and the
  # CLI cannot settle another sandbox's prompt.
  e2e-approval-queue-queued = mkCheck "queued" [
    "window"
    "dialog"
    "coalesce"
  ];
}
