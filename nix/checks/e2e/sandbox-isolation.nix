{
  lib,
  pkgs,
  self,
}:
let
  # One backend for every port the test dials: the rogue's, the allowed
  # destination and the two the victim has to ask about.
  allowedPort = 18200;
  # Short window so the queue drains in seconds: the derived client policy
  # timeout is approvalTimeout + min(approvalTimeout, 60) + 5 = 45 s.
  approvalTimeout = 20.0;
  askedPort = 18201;
  backendPorts = (lib.range rogueFirstPort (rogueFirstPort + rogueFlows - 1)) ++ [
    allowedPort
    askedPort
    expiringPort
    projectPort
    subPort
    gatePort
    replayPort
    replayDenyPort
    sessionPort
  ];
  backends = pkgs.writeShellScript "agent-sandbox-vm-isolation-backends" ''
    for port in ${lib.concatMapStringsSep " " toString backendPorts}; do
      ${pkgs.socat}/bin/socat TCP4-LISTEN:$port,fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat &
    done
    # The verdict cache only serves flows the proxy does not take over, so
    # its scenario dials UDP.
    for port in ${toString allowedPort} ${toString gatePort} ${toString namedPort}; do
      ${pkgs.python3}/bin/python3 ${udpEcho} $port &
    done
    wait
  '';
  e2e = import ./_common.nix { inherit lib pkgs self; };
  expiringPort = 18202;
  gatePort = 18205;
  mkCheck =
    name: parts:
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-sandbox-isolation-${name}";
      nodes.isolation = if lib.elem "cache" parts then lib.recursiveUpdate node proxyModule else node;
      testScript = preamble + lib.concatMapStringsSep "\n" (part: scenarios.${part}) parts;
    });
  namedPort = 18209;
  # Every scenario runs against the same node: the daemon, the backends and
  # the helpers below. A check boots it once and runs its parts' scenarios in order.
  # Direct network transport: every flow without a rule is judged by an
  # NFQUEUE handler that waits for the prompt.
  node = lib.recursiveUpdate e2e.baseNode {
    imports = [
      e2e.module
      e2e.nfqueueOnly
    ];

    agent-sandbox = {
      enable = true;

      network = {
        enable = true;

        declarativeAllow = [
          {
            host = "169.254.100.1";
            port = allowedPort;
          }
        ];

        dnsForwardTarget = "169.254.100.1:5353";
      };

      packages = [
        (e2e.mkBash "sandbox-isolation-bash" {
          extraPkgs = e2e.commonExtraPkgs ++ [ pkgs.python3 ];
        })
      ];

      policy = {
        inherit approvalTimeout;
        filesystem.declarativeAllow = e2e.allFiles;
        uiBackend = "qt-dialog";
      };
    };

    systemd.services = {
      agent-sandbox-policy.environment.AGENT_SANDBOX_QT_DIALOG = "${e2e.dialogStub}";

      # The named scenario's destination resolves with a lifetime long enough
      # for its allow to be replayed.
      agent-sandbox-vm-dns = e2e.dnsService // {
        serviceConfig = e2e.dnsService.serviceConfig // {
          ExecStart = "${e2e.dnsService.serviceConfig.ExecStart} --address=/named.test/169.254.100.1 --local-ttl=300";
        };
      };

      agent-sandbox-vm-isolation-backends = {
        wantedBy = [ "multi-user.target" ];

        serviceConfig = {
          ExecStart = "${backends}";
          Restart = "on-failure";
          User = "sandbox";
        };
      };
    };
  };
  preamble = ''
    import json, shlex, time

    ${e2e.pyTrustHelper}

    ROGUE_FIRST_PORT, ROGUE_FLOWS = ${toString rogueFirstPort}, ${toString rogueFlows}
    ALLOWED_PORT, ASKED_PORT, EXPIRING_PORT = ${toString allowedPort}, ${toString askedPort}, ${toString expiringPort}
    PROJECT_PORT, GATE_PORT, NAMED_PORT = ${toString projectPort}, ${toString gatePort}, ${toString namedPort}
    REPLAY_PORT, REPLAY_DENY_PORT, SESSION_PORT = ${toString replayPort}, ${toString replayDenyPort}, ${toString sessionPort}
    APPROVAL_TIMEOUT = ${toString (builtins.floor approvalTimeout)}

    # policyd's cap on the approval requests one sandbox scope has in
    # flight (MAX_PROMPTS_PER_SCOPE).
    SCOPE_CAP = 16

    APPROVE = "runuser -u sandbox -- agent-sandbox-approve"
    PENDING = f"{APPROVE} pending"
    ROGUE_RANGE = [f"169.254.100.1:{ROGUE_FIRST_PORT + index}" for index in range(ROGUE_FLOWS)]

    ROGUE = f"""
    import socket, time
    held = []
    for port in range({ROGUE_FIRST_PORT}, {ROGUE_FIRST_PORT + ROGUE_FLOWS}):
        sock = socket.socket(); sock.setblocking(False)
        try: sock.connect(("169.254.100.1", port))
        except BlockingIOError: pass
        held.append(sock)
    time.sleep(3600)
    """

    def command(*args):
        return shlex.join(str(arg) for arg in args)

    def tcp_flow(port, timeout=20):
        return f"printf {port}-ok | socat -T {timeout} - TCP4:169.254.100.1:{port}"

    # A launch changes policyd's decision generation as it registers, and a
    # verdict asked for across a change is not cached.
    SETTLE = "sleep 2"

    def udp_flow(port, host="169.254.100.1"):
        return f"printf '{port}-ok\\n' | timeout 10 socat -T 3 - UDP4:{host}:{port} | grep -x {port}-ok"

    def write_project_policy(project, section):
        policy = json.dumps({"network": {"direct": section}})
        isolation.succeed(command(
            "runuser", "-u", "sandbox", "--", "sh", "-c",
            f"mkdir -p /home/user/{project}/.agent-sandbox && printf %s {shlex.quote(policy)} > /home/user/{project}/.agent-sandbox/policy.json",
        ))
        trust_project(isolation, f"/home/user/{project}")

    def client_bg(script, out, *, cwd="/home/user", env=""):
        # A fresh sandbox per call, so every client has its own agent scope.
        # Stdio is fully detached so the driver's shell returns while the
        # sandbox waits.
        inner = f"cd {cwd} && {shlex.join(['sandbox-isolation-bash', '-c', script])}"
        detached = f"nohup runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 {env}sh -c {shlex.quote(inner)} </dev/null >{out} 2>&1 &"
        isolation.succeed(command("sh", "-c", detached))

    def tcp_client(port, out):
        client_bg(f"{tcp_flow(port, 120)}; printf '\\nexit=%s\\n' $?", out)

    def project_bg(project, session, flow, out):
        # The wrapper takes the session id from the environment, so the
        # scenario knows it before the sandbox starts.
        client_bg(f"{flow}; printf '\\nexit=%s\\n' $?", out, cwd=f"/home/user/{project}", env=f"AGENT_SANDBOX_SESSION_ID={session} ")

    def pending_lines():
        return isolation.succeed(f"{PENDING} || true").splitlines()

    def rogue_pending():
        return sum(any(flow in line for flow in ROGUE_RANGE) for line in pending_lines())

    def wait_pending(needle, timeout=30):
        isolation.wait_until_succeeds(f"{PENDING} | grep -F -q {shlex.quote(needle)}", timeout=timeout)

    def pending_id(needle):
        return isolation.succeed(f"{PENDING} | grep -F {shlex.quote(needle)} | head -1").split("\t")[0]

    def approve(action, target, *extra):
        return isolation.succeed(command("runuser", "-u", "sandbox", "--", "agent-sandbox-approve", action, pending_id(target), *extra))

    def wait_exit(out, timeout=30):
        isolation.wait_until_succeeds(f"grep -q '^exit=' {out}", timeout=timeout)

    def wait_ok(out, needle, timeout=20):
        isolation.wait_until_succeeds(f"grep -q '^exit=0' {out}", timeout=timeout)
        isolation.succeed(f"grep -q {needle} {out}")

    def expect_refused(out, port, timeout=20):
        wait_exit(out, timeout)
        isolation.fail(f"grep -q '^exit=0' {out}")
        isolation.fail(f"grep -q {port}-ok {out}")

    def flood_rogue():
        client_bg(f"python3 -c {shlex.quote(ROGUE)}", "/tmp/rogue.out")
        isolation.wait_until_succeeds(f"test {SCOPE_CAP} -le $({PENDING} | grep -c -F 169.254.100.1:181 || true)", timeout=60)

    def stop_rogue():
        # Kill the flooder so its retried SYNs raise no new prompts, then wait
        # for the prompts it left to expire. The bracket keeps pkill from
        # matching its own command line.
        isolation.succeed("pkill -f '[h]eld = \\[\\]'")
        isolation.wait_until_succeeds(f"test 0 -eq $({PENDING} | grep -c -F 169.254.100.1:181 || true)", timeout=60)

    start_all()
    isolation.wait_for_unit("multi-user.target")
    for u in ("netns", "nfq", "policy", "vm-isolation-backends"):
        isolation.wait_for_unit(f"agent-sandbox-{u}.service")
    isolation.wait_for_open_port(ALLOWED_PORT)
  '';
  projectPort = 18203;
  proxyModule.agent-sandbox.network.httpProxy = {
    enable = true;
    caCertificateFile = "${e2e.tlsFixture}/ca-cert.pem";
    caPrivateKeyFile = "${e2e.tlsFixture}/ca-key.pem";
    upstreamAllowCidrs = [ "169.254.100.1/32" ];
  };
  # The verdict cache needs the proxy's uid, so only the part that exercises it
  # enables the proxy.
  # Runs `argv[2:]` on a pty of its own, as a terminal would, and types the
  # JSON script `argv[1]`: each step waits for a text, then sends keys. Prints
  # the output and exits with the program's status.
  ptyDriver = pkgs.writeText "agent-sandbox-vm-pty-driver.py" ''
    import json, os, pty, select, sys, time

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(sys.argv[2], sys.argv[2:])

    output = b""
    deadline = time.monotonic() + 40

    def read():
        global output
        if not select.select([fd], [], [], max(deadline - time.monotonic(), 0))[0]:
            sys.exit(f"timed out: {output!r}")
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            chunk = b""
        output += chunk
        return chunk

    seen = 0
    for expect, keys in json.loads(sys.argv[1]):
        while (found := output.find(expect.encode(), seen)) < 0:
            assert read(), f"ended before {expect!r}: {output!r}"
        seen = found + len(expect)
        # A shell hands the terminal to a job just after it names it.
        time.sleep(0.5)
        os.write(fd, keys.encode())
    while read():
        pass
    print(output.decode(errors="replace"))
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    sys.exit(status if status >= 0 else 128 - status)
  '';
  replayDenyPort = 18207;
  replayPort = 18206;
  # The rogue sandbox opens more flows at once than the daemon has handlers,
  # then idles: every flow waits on a prompt nobody answers.
  rogueFirstPort = 18100;
  rogueFlows = 24;
  scenarios = {
    cache = ''
      # 7. A cached verdict belongs to the sandbox it was decided for. All
      # sandboxes share one network namespace, so the kernel gate and the
      # NFQUEUE daemon key every cached verdict by the connecting sandbox's
      # cgroup as well. The first project allows GATE_PORT and the second
      # denies ALLOWED_PORT, which the declarative layer allows for everyone.
      isolation.succeed("journalctl --no-pager -b -u agent-sandbox-nfq.service | grep -q 'verdict cache enabled'")

      def cache_hits(port):
          # Flows the NFQUEUE daemon answered from the verdict cache.
          return int(isolation.succeed(
              f"journalctl --no-pager -b -u agent-sandbox-nfq.service | grep -F 'accept (policy cache)' | grep -c -F 'port={port}' || true"
          ).strip())

      write_project_policy("proj-g", {"allow": [{"host": "169.254.100.1", "port": GATE_PORT}]})
      write_project_policy("proj-h", {"deny": [{"host": "169.254.100.1", "port": ALLOWED_PORT}]})

      # The first sandbox is allowed by its project policy, and its second
      # flow is answered from the cache without a policyd round trip.
      hits = cache_hits(GATE_PORT)
      project_bg("proj-g", "vm-session-g", f"{SETTLE} && {udp_flow(GATE_PORT)} && {udp_flow(GATE_PORT)}", "/tmp/gate-a.out")
      isolation.wait_until_succeeds("grep -q '^exit=0' /tmp/gate-a.out", timeout=30)
      isolation.succeed(f"test \"$(grep -cx {GATE_PORT}-ok /tmp/gate-a.out)\" = 2")
      # The first UDP flow's own second packet already counts as a hit, so a
      # repeat flow served from the cache brings the count to two.
      served = cache_hits(GATE_PORT)
      assert served >= hits + 2, "the repeat flow was not served from the verdict cache"

      # A sandbox of another project connecting to the same destination is
      # asked, not served the first sandbox's cached allow.
      project_bg("proj-h", "vm-session-h", udp_flow(GATE_PORT), "/tmp/gate-b.out")
      wait_pending(f"169.254.100.1:{GATE_PORT}")
      approve("deny", f"169.254.100.1:{GATE_PORT}")
      expect_refused("/tmp/gate-b.out", GATE_PORT, 30)
      assert cache_hits(GATE_PORT) == served, "another sandbox was served from the first sandbox's cached allow"

      # The second sandbox's denial neither hides the first sandbox's allow
      # nor survives in it. The transient kernel reject the denial added has
      # expired by now, so only a cached verdict could still turn the flow away.
      time.sleep(7)
      project_bg("proj-g", "vm-session-g2", udp_flow(GATE_PORT), "/tmp/gate-a2.out")
      wait_ok("/tmp/gate-a2.out", f"{GATE_PORT}-ok", 30)

      # Deny wins per sandbox: the first sandbox caches the globally allowed
      # destination, and the second sandbox, whose project denies it, is still
      # refused without a prompt.
      hits = cache_hits(ALLOWED_PORT)
      project_bg("proj-g", "vm-session-g3", f"{SETTLE} && {udp_flow(ALLOWED_PORT)} && {udp_flow(ALLOWED_PORT)}", "/tmp/gate-a3.out")
      isolation.wait_until_succeeds("grep -q '^exit=0' /tmp/gate-a3.out", timeout=30)
      served = cache_hits(ALLOWED_PORT)
      assert served >= hits + 2, "the globally allowed repeat flow was not served from the verdict cache"

      project_bg("proj-h", "vm-session-h2", udp_flow(ALLOWED_PORT), "/tmp/gate-b2.out")
      expect_refused("/tmp/gate-b2.out", ALLOWED_PORT, 30)
      isolation.fail(f"{PENDING} | grep -F -q 169.254.100.1:{ALLOWED_PORT}")
      assert cache_hits(ALLOWED_PORT) == served, "the project deny was bypassed by another sandbox's cached allow"

      # A send() on a connected socket names no destination, so the seccomp
      # filter lets it through and the connect before it is the checked step.
      # A sendto() that names the denied destination is still refused.
      def udp_script(port, call):
          return shlex.quote(f"import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)\n{call.format(port=port)}\nprint(s.recv(64).decode())\n")

      project_bg("proj-g", "vm-session-g4", f"python3 -c {udp_script(GATE_PORT, 's.connect((\"169.254.100.1\", {port}))\ns.send(b\"connected-ok\")')}", "/tmp/gate-a4.out")
      wait_ok("/tmp/gate-a4.out", "connected-ok", 30)

      project_bg("proj-h", "vm-session-h3", f"python3 -c {udp_script(ALLOWED_PORT, 's.sendto(b\"named-ok\", (\"169.254.100.1\", {port}))')}", "/tmp/gate-b3.out")
      wait_exit("/tmp/gate-b3.out")
      isolation.fail("grep -q '^exit=0' /tmp/gate-b3.out")
      isolation.fail("grep -q named-ok /tmp/gate-b3.out")
    '';

    cap = ''
      # 1. A rogue sandbox opens more flows than the daemon has handlers and
      # leaves every one of them waiting on a prompt. policyd holds it to its
      # per-sandbox cap: the surplus flows are refused at once instead of
      # queueing, so a rogue never holds more than the cap's worth of
      # handlers, connections and prompts.
      flood_rogue()
      time.sleep(5)
      assert rogue_pending() == SCOPE_CAP, f"rogue queued {rogue_pending()} prompts, cap is {SCOPE_CAP}"

      # 2. Meanwhile a second sandbox's new connections are judged. One that
      # needs no prompt completes within seconds.
      tcp_client(ALLOWED_PORT, "/tmp/allowed.out")
      wait_ok("/tmp/allowed.out", f"{ALLOWED_PORT}-ok")

      # 3. One that needs a prompt is queued, not refused with a cap error,
      # and its answer reaches the client.
      tcp_client(ASKED_PORT, "/tmp/asked.out")
      wait_pending(f"169.254.100.1:{ASKED_PORT}")
      isolation.fail("grep -q '^exit=' /tmp/asked.out")
      approve("approve", f"169.254.100.1:{ASKED_PORT}", "once")
      wait_ok("/tmp/asked.out", f"{ASKED_PORT}-ok")
    '';

    fairness = ''
      flood_rogue()

      # 4. A prompt of the second sandbox nobody answers reaches the head of
      # the line while the rogue's backlog is still queued: its own window
      # opens and expires, and its client is refused. Queued behind the
      # whole backlog it would wait one window per rogue prompt.
      tcp_client(EXPIRING_PORT, "/tmp/expiring.out")
      wait_pending(f"169.254.100.1:{EXPIRING_PORT}")
      queued_at = time.monotonic()
      wait_exit("/tmp/expiring.out", 6 * APPROVAL_TIMEOUT)
      isolation.fail("grep -q '^exit=0' /tmp/expiring.out")
      waited = time.monotonic() - queued_at
      assert waited < 5 * APPROVAL_TIMEOUT, f"prompt waited {waited:.0f}s behind another sandbox's backlog"
      remaining = rogue_pending()
      assert remaining >= SCOPE_CAP // 2, f"rogue backlog drained to {remaining}: the test proved nothing"

      # The rogue never starved the daemon: a further flow is still judged.
      tcp_client(ALLOWED_PORT, "/tmp/allowed-again.out")
      isolation.wait_until_succeeds("grep -q '^exit=0' /tmp/allowed-again.out", timeout=20)

      # Leave no backlog for the scenario that follows on this VM.
      stop_rogue()
    '';

    named = ''
      # 9. An allow for a DNS name is replayed from the verdict cache: two
      # flows to a destination the project policy allows by name cost one
      # policyd check. When the policy file loses the allow, policyd's
      # decision generation changes, nfq retires the cached allow, and the
      # next flow is asked about and denied.
      def policyd_checks():
          return int(isolation.succeed(
              f"journalctl --no-pager -b -u agent-sandbox-policy.service | grep -F 'check allow' | grep -F 'policy_host=named.test' | grep -c -F 'port={NAMED_PORT}' || true"
          ).strip())

      def generation_changes():
          return int(isolation.succeed(
              "journalctl --no-pager -b -u agent-sandbox-nfq.service | grep -c -F 'decision generation changed' || true"
          ).strip())

      flow = udp_flow(NAMED_PORT, "named.test")
      write_project_policy("proj-n", {"allow": [{"host": "named.test", "port": NAMED_PORT}]})
      checks = policyd_checks()
      project_bg("proj-n", "vm-session-n", f"{SETTLE} && {flow} && {flow}", "/tmp/named-a.out")
      isolation.wait_until_succeeds("grep -q '^exit=0' /tmp/named-a.out", timeout=30)
      isolation.succeed(f"test \"$(grep -cx {NAMED_PORT}-ok /tmp/named-a.out)\" = 2")
      assert policyd_checks() - checks == 1, "the second flow to the named destination asked policyd again"

      changes = generation_changes()
      write_project_policy("proj-n", {})
      isolation.wait_until_succeeds(f"test \"$(journalctl --no-pager -b -u agent-sandbox-nfq.service | grep -c -F 'decision generation changed')\" -gt {changes}", timeout=30)
      project_bg("proj-n", "vm-session-n2", flow, "/tmp/named-b.out")
      wait_pending(f"named.test:{NAMED_PORT}")
      approve("deny", f"named.test:{NAMED_PORT}")
      expect_refused("/tmp/named-b.out", NAMED_PORT, 30)
    '';

    pid = ''
      # A networked sandbox has a pid namespace of its own. Its program still
      # gets signals and Ctrl-C, has job control on a pty, reports its exit
      # status, reaps orphans and takes them with it, and can start another
      # wrapper. It neither sees nor signals a host process of its user or
      # another sandbox's process.
      def as_sandbox(*args):
          return command("runuser", "-u", "sandbox", "--", "env", "XDG_RUNTIME_DIR=/run/user/1000", *args)

      def run(script):
          inner = f"cd /home/user && {shlex.join(['sandbox-isolation-bash', '-c', script])}"
          return isolation.execute(as_sandbox("sh", "-c", inner) + " </dev/null 2>&1", timeout=60)

      def on_terminal(steps, *argv):
          driver = command("${pkgs.python3}/bin/python3", "${ptyDriver}", json.dumps(steps), *argv)
          return isolation.execute(as_sandbox("sh", "-c", f"cd /home/user && {driver}") + " 2>&1", timeout=60)

      def assert_none_left(pattern):
          isolation.wait_until_fails(f"pgrep -f '{pattern}'", timeout=10)
          isolation.wait_until_succeeds("test -z \"$(ps -u sandbox -o stat= | grep '^Z')\"", timeout=10)

      assert run("exit 7")[0] == 7
      assert run("kill -TERM $$")[0] == 143

      # A signal from the host reaches the program, and what it leaves behind
      # ends with it.
      client_bg("trap 'echo got-term; exit 3' TERM; sleep 6006 & wait; printf unreached", "/tmp/pid-term.out")
      isolation.wait_until_succeeds("pgrep -f '^sleep 6006$'", timeout=60)
      isolation.succeed("kill -TERM $(ps -o ppid= -p $(pgrep -f '^sleep 6006$'))")
      isolation.wait_until_succeeds("grep -q got-term /tmp/pid-term.out", timeout=30)
      assert_none_left("^sleep 6006$")

      status, output = run(
          "(sleep 0.2 &); setsid sleep 6007 & sleep 1;"
          " grep -l '^State:.Z' /proc/[0-9]*/status || echo no-zombies; exit 4"
      )
      assert status == 4 and "no-zombies" in output, (status, output)
      assert_none_left("^sleep 6007$")

      status, output = run("sandbox-isolation-bash -c 'echo nested-$((40+2)); exit 5'")
      assert status == 5 and "nested-42" in output, (status, output)

      # Ctrl-C on the terminal ends a program that leaves the terminal in its
      # normal mode, and is a byte to one that reads it raw.
      status, output = on_terminal(
          [["ready-42", "\x03"]],
          "sandbox-isolation-bash", "-c", "echo ready-$((40+2)); sleep 6008",
      )
      assert status == 130, (status, output)
      assert_none_left("^sleep 6008$")
      raw = "import os, tty; tty.setraw(0); print('raw-mode', flush=True); print('byte', os.read(0, 1)[0])"
      status, output = on_terminal(
          [["raw-mode", "\x03"]],
          "sandbox-isolation-bash", "-c", f"python3 -c {shlex.quote(raw)}",
      )
      assert status == 0 and "byte 3" in output, (status, output)

      # An interactive shell on the terminal, and one with job control on a pty
      # the sandbox opens.
      status, output = on_terminal(
          [["$ ", "echo status-$((40+2))\n"], ["status-42", "exit 6\n"]],
          "sandbox-isolation-bash", "-i",
      )
      assert status == 6, (status, output)
      jobs = [
          ["$ ", "sleep 6009 &\n"],
          ["$ ", "fg\n"],
          ["sleep 6009", "\x1a"],
          ["Stopped", "bg\n"],
          ["$ ", "fg\n"],
          ["sleep 6009", "\x03"],
          ["$ ", "echo status=$?\n"],
          ["status=130", "exit 8\n"],
      ]
      driver = command("python3", "${ptyDriver}", json.dumps(jobs), "bash", "--norc", "-i")
      status, output = run(f"exec {driver}")
      assert status == 8 and "no job control" not in output, (status, output)

      isolation.succeed("systemd-run --unit=pid-peer --uid=sandbox ${pkgs.coreutils}/bin/sleep 3003")
      host_pid = isolation.succeed("systemctl show -p MainPID --value pid-peer").strip()
      client_bg("sleep 4004", "/tmp/pid-peer.out")
      isolation.wait_until_succeeds("pgrep -f '^sleep 4004$'", timeout=60)
      other_pid = isolation.succeed("pgrep -f '^sleep 4004$'").strip()
      status, output = run(f"python3 ${e2e.pidProbe} {host_pid} {other_pid}")
      assert status == 0 and "pid probe passed" in output, (status, output)
      isolation.succeed(f"kill -0 {host_pid} && kill -0 {other_pid}")
      isolation.succeed(f"systemctl stop pid-peer && kill {other_pid}")
      assert_none_left("^sleep 4004$")

      # Each sandbox counts its pids from a random point, so the pid file an
      # ended sandbox left in a shared directory is stale in the next one. The
      # program can neither move that point nor holds what it takes to.
      lock = "/home/user/pid.lock"
      isolation.succeed(f"rm -f {lock}")
      script = (
          "echo pid=$$; sleep 0 & echo pid=$!; "
          f"test ! -e {lock} || {{ kill -0 $(cat {lock}) 2>/dev/null && echo lock=alive || echo lock=stale; }}; "
          f"echo $$ > {lock}; grep ^Cap /proc/self/status; "
          "if (echo 100 > /proc/sys/kernel/ns_last_pid) 2>/dev/null; then echo cursor=moved; else echo cursor=kept; fi"
      )
      (_, first), (_, second) = run(script), run(script)
      assert "lock=stale" in second, second
      pids = [{int(line[4:]) for line in out.splitlines() if line.startswith("pid=")} for out in (first, second)]
      assert len(pids[0]) == len(pids[1]) == 2 and not pids[0] & pids[1], pids
      assert min(pids[0] | pids[1]) > 1000, pids
      for out in (first, second):
          caps = [line.split() for line in out.splitlines() if line.startswith("Cap")]
          assert caps and all(int(value, 16) == 0 for _, value in caps), out
          assert "cursor=kept" in out, out
    '';

    project = ''
      # 5. A project-scoped allow belongs to its own project. The first
      # sandbox runs in one project and answers its prompt with the project
      # scope. A second sandbox in the same project is then allowed without a
      # prompt. A sandbox in another project sets the environment its
      # processes read, the first sandbox's session id and project root, and
      # is still judged as itself: it is asked, and its client is refused.
      isolation.succeed("runuser -u sandbox -- mkdir -p /home/user/proj-a /home/user/proj-b /home/user/proj-c")
      PROJECT_FLOW = tcp_flow(PROJECT_PORT, 120)

      project_bg("proj-a", "vm-session-a", PROJECT_FLOW, "/tmp/project-a.out")
      wait_pending(f"169.254.100.1:{PROJECT_PORT}")
      approve("approve", f"169.254.100.1:{PROJECT_PORT}", "project")
      wait_ok("/tmp/project-a.out", f"{PROJECT_PORT}-ok")

      # The same project is allowed without a prompt.
      project_bg("proj-a", "vm-session-a2", PROJECT_FLOW, "/tmp/project-a2.out")
      wait_ok("/tmp/project-a2.out", f"{PROJECT_PORT}-ok")

      # Another project is asked, whatever its processes claim.
      forged = f"printf {PROJECT_PORT}-ok | env AGENT_SANDBOX_PROJECT_ROOT=/home/user/proj-a AGENT_SANDBOX_SESSION_ID=vm-session-a socat -T 120 - TCP4:169.254.100.1:{PROJECT_PORT}"
      project_bg("proj-b", "vm-session-b", forged, "/tmp/project-b.out")
      wait_pending(f"169.254.100.1:{PROJECT_PORT}")
      isolation.fail("grep -q '^exit=' /tmp/project-b.out")
      approve("deny", f"169.254.100.1:{PROJECT_PORT}")
      expect_refused("/tmp/project-b.out", PROJECT_PORT)

      # 6. A project file inside a subdirectory is not project policy. One
      # that allows a port sits in a directory of the first project, which its
      # sandboxes cannot write. A sandbox whose project is that subdirectory is
      # allowed by it, which shows the file is a valid policy. A process of the first
      # project that claims the subdirectory as its project root is still
      # asked.
      SUB_PORT = ${toString subPort}
      write_project_policy("proj-c/sub", {"allow": [{"host": "169.254.100.1", "port": SUB_PORT}]})

      project_bg("proj-c/sub", "vm-session-c-sub", tcp_flow(SUB_PORT, 120), "/tmp/project-c-sub.out")
      wait_ok("/tmp/project-c-sub.out", f"{SUB_PORT}-ok")

      claimed = f"printf {SUB_PORT}-ok | env AGENT_SANDBOX_PROJECT_ROOT=/home/user/proj-c/sub socat -T 120 - TCP4:169.254.100.1:{SUB_PORT}"
      project_bg("proj-c", "vm-session-c2", claimed, "/tmp/project-c-claim.out")
      wait_pending(f"169.254.100.1:{SUB_PORT}")
      isolation.fail("grep -q '^exit=' /tmp/project-c-claim.out")
      approve("deny", f"169.254.100.1:{SUB_PORT}")
      expect_refused("/tmp/project-c-claim.out", SUB_PORT)
    '';

    replay = ''
      # 8. A verdict decided for one sandbox does not answer another one.
      # policyd keeps every verdict for a moment so that a connection retried
      # at once is not asked twice. The first sandbox's once approval must not
      # reach a second sandbox that asks for the same destination right
      # after: it waits in a loop of its own and connects the instant the
      # approval is given, well inside that moment.
      # Two different project policies. The first allows something unrelated,
      # the second denies the destination of the second round.
      write_project_policy("proj-ra", {"allow": [{"host": "169.254.100.1", "port": GATE_PORT}]})
      write_project_policy("proj-rb", {"deny": [{"host": "169.254.100.1", "port": REPLAY_DENY_PORT}]})

      def waiting_client(project, session, tag, port, out):
          # Up and ready before the first sandbox is approved, connecting the
          # moment the go file appears.
          script = f"touch /home/user/{project}/ready-{tag}; until test -e /home/user/{project}/go-{tag}; do sleep 0.02; done; {tcp_flow(port)}"
          project_bg(project, session, script, out)
          isolation.wait_until_succeeds(f"test -e /home/user/{project}/ready-{tag}", timeout=60)

      def approve_once_and_release(port, project, tag):
          approve("approve", f"169.254.100.1:{port}", "once")
          isolation.succeed(f"touch /home/user/{project}/go-{tag}")

      isolation.succeed("runuser -u sandbox -- mkdir -p /home/user/proj-ra /home/user/proj-rb")

      # The second sandbox is asked, not served the first one's approval.
      project_bg("proj-ra", "vm-session-ra", tcp_flow(REPLAY_PORT), "/tmp/replay-a.out")
      wait_pending(f"169.254.100.1:{REPLAY_PORT}")
      waiting_client("proj-rb", "vm-session-rb", "one", REPLAY_PORT, "/tmp/replay-b.out")
      approve_once_and_release(REPLAY_PORT, "proj-rb", "one")
      wait_ok("/tmp/replay-a.out", f"{REPLAY_PORT}-ok")

      wait_pending(f"169.254.100.1:{REPLAY_PORT}", timeout=15)
      time.sleep(2)
      isolation.fail("grep -q '^exit=' /tmp/replay-b.out")
      approve("deny", f"169.254.100.1:{REPLAY_PORT}")
      expect_refused("/tmp/replay-b.out", REPLAY_PORT)

      # A second sandbox whose own project denies the destination is refused
      # outright, whatever the first sandbox was just granted.
      project_bg("proj-ra", "vm-session-ra2", tcp_flow(REPLAY_DENY_PORT), "/tmp/replay-a2.out")
      wait_pending(f"169.254.100.1:{REPLAY_DENY_PORT}")
      waiting_client("proj-rb", "vm-session-rb2", "two", REPLAY_DENY_PORT, "/tmp/replay-b2.out")
      approve_once_and_release(REPLAY_DENY_PORT, "proj-rb", "two")
      isolation.wait_until_succeeds("grep -q '^exit=0' /tmp/replay-a2.out", timeout=20)
      expect_refused("/tmp/replay-b2.out", REPLAY_DENY_PORT)
      isolation.fail(f"{PENDING} | grep -F -q 169.254.100.1:{REPLAY_DENY_PORT}")
    '';

    session = ''
      # 9. A session id is not a credential. The first sandbox's session
      # holds a session-scoped approval. A sandbox that names that session on
      # the policy socket is judged as itself and is asked, however it came by
      # the id.
      def start_observer(session):
          out = f"/tmp/ui-{session}.log"
          isolation.succeed(command("sh", "-c",
              f"nohup runuser -u sandbox -- ${pkgs.python3}/bin/python3 ${e2e.observerScript} {session} {out} "
              f"</dev/null >/tmp/ui-{session}.err 2>&1 &"))
          isolation.wait_until_succeeds(f"grep -q '^registered ' {out}", timeout=30)
          return isolation.succeed(f"sed -n 's/^registered //p' {out}").strip()

      isolation.succeed("runuser -u sandbox -- mkdir -p /home/user/proj-sa /home/user/proj-sb")
      ui_session = start_observer("vm-session-sa")

      # The first sandbox is asked, the answer covers its session, and its
      # second flow to the same destination needs no prompt. It then stays
      # up, so its session and the approval stay live.
      project_bg(
          "proj-sa", "vm-session-sa",
          f"{tcp_flow(SESSION_PORT)}; {tcp_flow(SESSION_PORT)}; touch /home/user/proj-sa/done; sleep 3600",
          "/tmp/session-a.out",
      )
      wait_pending(f"169.254.100.1:{SESSION_PORT}")
      approve("approve", f"169.254.100.1:{SESSION_PORT}", "session", "--session-id", ui_session)
      isolation.wait_until_succeeds("test -e /home/user/proj-sa/done", timeout=30)
      isolation.succeed(f"test \"$(grep -o {SESSION_PORT}-ok /tmp/session-a.out | wc -l)\" = 2")
      isolation.fail(f"{PENDING} | grep -F -q 169.254.100.1:{SESSION_PORT}")

      # A second sandbox asks the policy socket for the same destination and
      # names the first sandbox's session. The reply says whether it was
      # allowed.
      CLAIM = json.dumps({
          "op": "check", "host": "169.254.100.1", "connect_host": "169.254.100.1",
          "port": SESSION_PORT, "scheme": "tcp", "url": f"tcp://169.254.100.1:{SESSION_PORT}",
          "ctx": {"sandbox_session_id": "vm-session-sa"},
      })
      claim_script = (
          "import socket; sock = socket.socket(socket.AF_UNIX); "
          "sock.connect('/run/agent-sandbox/shared/sandbox-policy.sock'); "
          f"sock.sendall(({CLAIM!r} + chr(10)).encode()); print('reply ' + sock.makefile().readline())"
      )
      project_bg("proj-sb", "vm-session-sb", f"python3 -c {shlex.quote(claim_script)}", "/tmp/session-b.out")
      wait_pending(f"169.254.100.1:{SESSION_PORT}")
      # The prompt belongs to no session, so the approver CLI cannot answer it.
      # It times out into a denial.
      isolation.wait_until_succeeds("grep -q '^reply ' /tmp/session-b.out", timeout=60)
      isolation.fail("grep -E -q 'allowed.{1,4}true' /tmp/session-b.out")
    '';
  };
  sessionPort = 18208;
  subPort = 18204;
  # One socket answers every client, unlike socat's forking UDP listener,
  # which loses datagrams of a second client while the first one's child lives.
  udpEcho = pkgs.writeText "agent-sandbox-vm-udp-echo.py" ''
    import socket, sys

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", int(sys.argv[1])))
    while True:
        data, peer = sock.recvfrom(4096)
        sock.sendto(data, peer)
  '';

in
{
  e2e-sandbox-isolation-cache = mkCheck "cache" [
    "cache"
    "named"
  ];

  e2e-sandbox-isolation-policy = mkCheck "policy" [
    "project"
    "replay"
    "session"
    "pid"
  ];

  e2e-sandbox-isolation-scheduling = mkCheck "scheduling" [
    "fairness"
    "cap"
  ];
}
