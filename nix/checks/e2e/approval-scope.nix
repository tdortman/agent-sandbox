{
  lib,
  pkgs,
  self,
}:
let
  # Every listener reads the client's line and answers `reached`.
  backends = pkgs.writeShellScript "agent-sandbox-vm-scope-backends" ''
    for port in ${toString tcpPorts}; do
      ${pkgs.socat}/bin/socat "TCP4-LISTEN:$port,fork,reuseaddr" "SYSTEM:read line; echo reached" &
    done
    for name in ${toString socketNames}; do
      ${pkgs.socat}/bin/socat "UNIX-LISTEN:${socketDir}/$name.sock,fork,unlink-early" "SYSTEM:read line; echo reached" &
    done
    wait
  '';
  client =
    name:
    e2e.mkBash name {
      extraPkgs = e2e.commonExtraPkgs ++ [ pkgs.curl ];
    };
  device = "/dev/agent-sandbox-vm-scope-device";
  e2e = import ./_common.nix { inherit lib pkgs self; };
  fileNames = [
    "glob-a"
    "glob-b"
    "kept"
    "lone"
    "pkg"
    "sibling"
  ];
  files = "/var/lib/agent-sandbox-test/scopes";
  mkCheck =
    name: parts:
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-approval-scope-${name}";
      nodes.approval = node;
      testScript = preamble + lib.concatMapStringsSep "\n" (part: scenarios.${part}) parts;
    });
  node = lib.recursiveUpdate e2e.baseNode {
    imports = [
      e2e.module
      {
        systemd.tmpfiles.rules = [
          "d ${files} 0755 sandbox users -"
        ]
        ++ map (name: "f ${files}/${name} 0644 sandbox users - marker-${name}") fileNames
        ++ [ "c ${device} 0666 root root - 1:5" ];
      }
    ];

    agent-sandbox = {
      enable = true;
      gates.resources.enable = true;

      network = {
        enable = true;
        dnsForwardTarget = "169.254.100.1:5353";

        httpProxy = {
          enable = true;
          caCertificateFile = "${e2e.tlsFixture}/ca-cert.pem";
          caPrivateKeyFile = "${e2e.tlsFixture}/ca-key.pem";
          upstreamAllowCidrs = [ "169.254.100.1/32" ];
        };
      };

      packages = map client [
        "sandbox-scope-bash"
        "sandbox-scope-other-bash"
      ];

      # Pending requests are recorded but no UI is spawned; the scenarios
      # answer them themselves. Only the scenario files under `files` are left
      # out of the filesystem allow.
      policy = {
        filesystem.declarativeAllow =
          map
            (path: {
              inherit path;
              access = "all";
            })
            [
              "/dev"
              "/etc"
              "/home"
              "/proc"
              "/run"
              "/sys"
              "/tmp"
              "/var/run"
            ];

        # User lookups fall back to /etc/passwd instead of prompting.
        resources.declarativeDeny = [
          {
            access = "connect";
            kind = "unix_socket";
            path = "/var/run/nscd/socket";
          }
        ];

        uiBackend = "none";
      };
    };

    systemd.services = {
      agent-sandbox-vm-dns = e2e.dnsService;

      agent-sandbox-vm-scope-backends = {
        wantedBy = [ "multi-user.target" ];

        serviceConfig = {
          ExecStart = "${backends}";
          Restart = "on-failure";
          RuntimeDirectory = "agent-sandbox-scopes";
          User = "sandbox";
        };
      };

      agent-sandbox-vm-scope-http = {
        wantedBy = [ "multi-user.target" ];

        serviceConfig = {
          ExecStart = "${pkgs.python3}/bin/python ${upstream}";
          Restart = "on-failure";
          User = "sandbox";
        };
      };
    };
  };
  preamble = ''
    import json
    import shlex
    import time

    ${e2e.pySandboxHelpers}
    ${e2e.pyTrustHelper}

    APPROVE = "runuser -u sandbox -- agent-sandbox-approve"
    HOME = "/home/user"
    CONFIG = f"{HOME}/.config/agent-sandbox"
    USER_POLICY = f"{CONFIG}/policy.json"
    PACKAGE = "sandbox-scope-bash"
    OTHER = "sandbox-scope-other-bash"
    BASE = "http://169.254.100.1:8008"
    FILES = "${files}"
    SOCKETS = "${socketDir}"
    BLOCKED = "blocked by agent-sandbox"

    def http(path):
        return f"curl -sS --max-time 90 '{BASE}{path}'"

    def tcp(port):
        return f"echo ping | socat -t 60 - TCP4:169.254.100.1:{port}"

    def sock(name):
        return f"echo ping | socat -t 60 - UNIX-CONNECT:{SOCKETS}/{name}.sock"

    def launch(tag, script, *, project, package=PACKAGE, session=None):
        out = f"/tmp/{tag}.out"
        env = [f"AGENT_SANDBOX_SESSION_ID={session}"] if session else []
        argv = command("env", *env, package, "-c", f"{script}; echo exit=$?")
        inner = f"mkdir -p {HOME}/{project} && cd {HOME}/{project} && exec {argv}"
        approval.succeed(
            "nohup runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 "
            f"sh -c {shlex.quote(inner)} </dev/null >{out} 2>&1 &"
        )
        return out

    def pending():
        lines = approval.succeed(f"{APPROVE} pending").splitlines()
        return [line.split("\t") for line in lines if "\t" in line]

    def wait_prompt(kind, subject):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            for row in pending():
                if row[1] == kind and row[-1] == subject:
                    return row[0]
            time.sleep(0.2)
        raise Exception(f"no {kind} prompt for {subject}: {pending()}")

    def finish(out):
        try:
            approval.wait_until_succeeds(f"grep -q 'exit=' {out}", timeout=40)
        except Exception:
            print(approval.succeed(f"cat {out}; {APPROVE} pending"))
            raise
        return approval.succeed(f"cat {out}")

    def expect(out, wanted, unwanted=None):
        text = finish(out)
        assert wanted in text, (wanted, text)
        assert unwanted is None or unwanted not in text, (unwanted, text)

    def answer(verb, kind, subject, scope="once", *extra):
        prompt = wait_prompt(kind, subject)
        approval.succeed(command(*shlex.split(APPROVE), verb, prompt, scope, *extra))
        return prompt

    # A decision as a policy UI sends it, with the session or edited target
    # the approve CLI cannot express.
    def decide(prompt, scope, **fields):
        body = json.dumps({"op": "approve", "id": prompt, "scope": scope, **fields})
        return approval.succeed(
            f"printf '%s\\n' {shlex.quote(body)} | runuser -u sandbox -- "
            "${pkgs.socat}/bin/socat -t 10 - UNIX-CONNECT:/run/agent-sandbox/policy.sock"
        )

    def observe(session):
        out = f"/tmp/ui-{session}.log"
        approval.succeed(
            f"nohup runuser -u sandbox -- ${pkgs.python3}/bin/python3 ${e2e.observerScript} {session} {out} "
            f"</dev/null >/tmp/ui-{session}.err 2>&1 &"
        )
        approval.wait_until_succeeds(f"grep -q '^registered ' {out}", timeout=30)
        return approval.succeed(f"sed -n 's/^registered //p' {out}").strip()

    def as_user(script):
        return approval.succeed(command("runuser", "-u", "sandbox", "--", "sh", "-c", script))

    def write_text(path, text):
        as_user(f"mkdir -p $(dirname {path}) && printf %s {shlex.quote(text)} > {path}")

    def write_policy(path, policy):
        write_text(path, json.dumps(policy))

    def read_policy(path):
        return json.loads(approval.succeed(f"cat {path}"))

    def http_rule(path):
        return {"methods": ["GET"], "url": f"http://169.254.100.1{path}", "port": 8008}

    def urls(rules):
        return [rule["url"].removeprefix("http://169.254.100.1") for rule in rules]

    def direct_rule(port):
        return {"host": "169.254.100.1", "port": port}

    def socket_rule(name):
        return {"kind": "unix_socket", "path": f"{SOCKETS}/{name}.sock", "access": "connect"}

    def restart_policyd():
        approval.succeed("systemctl restart agent-sandbox-policy.service")
        approval.wait_for_unit("agent-sandbox-policy.service")

    start_all()
    approval.wait_for_unit("multi-user.target")
    for unit in ("proxy", "proxy-route", "nfq"):
        approval.wait_for_unit(f"agent-sandbox-{unit}.service", timeout=120)
    approval.wait_for_unit("agent-sandbox-policy.service")
    approval.wait_for_unit("agent-sandbox-vm-scope-backends.service")
    approval.wait_for_open_port(8008)
    for name in ("${lib.concatStringsSep "\", \"" socketNames}"):
        approval.wait_until_succeeds(f"test -S {SOCKETS}/{name}.sock")
  '';
  scenarios = {
    # A policy file with entries that do not load keeps every other rule, and
    # an answer to be saved into it is refused with the file left as it is.
    broken = ''
      original = json.dumps({
          "network": {
              "http": {"deny": [http_rule("/broken/deny")]},
              "direct": {"deny": [direct_rule(18310), {"host": "169.254.100.1", "port": "no"}]},
          },
          "filesystem": {"deny": [{"path": "/broken", "access": "reed"}]},
          "ssh_keys": {"allow": [{"fingerprint": "md5:00"}]},
      })
      write_text(USER_POLICY, original)
      expect(launch("broken-http", http("/broken/deny"), project="scope-broken"), BLOCKED, "upstream:")
      expect(launch("broken-tcp", tcp(18310), project="scope-broken"), "exit=", "reached")

      out = launch("broken-save", http("/broken/new"), project="scope-broken")
      prompt = wait_prompt("http", f"{BASE}/broken/new")
      status, reply = approval.execute(f"{APPROVE} approve {prompt} global 2>&1")
      assert status != 0 and "did not load cleanly" in reply, (status, reply)
      assert approval.succeed(f"cat {USER_POLICY}") == original
      answer("deny", "http", f"{BASE}/broken/new")
      expect(out, BLOCKED, "upstream:")

      # A deny that cannot be read takes the allows of its section with it:
      # what the broad allow covers is asked about, not let through.
      write_text(USER_POLICY, json.dumps({
          "network": {"direct": {
              "allow": [direct_rule(18311)],
              "deny": [{"host": "169.254.100.1", "port": "18311"}],
          }},
          "resources": {"allow": [socket_rule("s-ok")]},
      }))
      out = launch("broken-allow", tcp(18311), project="scope-broken-allow")
      answer("deny", "network", "169.254.100.1:18311")
      expect(out, "exit=", "reached")
      # The file's other sections still apply.
      expect(launch("broken-other", sock("s-ok"), project="scope-broken-allow"), "reached")
      approval.succeed(f"rm {USER_POLICY}")
    '';

    # Every prompt names the directory the asking program is in, not the one
    # its sandbox was launched in, whatever AGENT_SANDBOX_CWD claims.
    cwd = ''
      observe("cwd-probe")
      moved = f"{HOME}/scope-cwd/moved"
      threaded = (
          "import os, threading; "
          f"t = threading.Thread(target=os.mkdir, args=('{FILES}/by-thread',)); t.start(); t.join()"
      )
      nested = f"mkdir -p inner && cd inner && {sock('lone')}"
      asks = [
          ("resource", f"{SOCKETS}/once.sock", sock("once")),
          ("resource", "${device}", "head -c1 ${device}"),
          ("filesystem", f"{FILES}/by-process", f"mkdir {FILES}/by-process"),
          ("filesystem", f"{FILES}/by-thread", f"${pkgs.python3}/bin/python3 -c {shlex.quote(threaded)}"),
          ("filesystem", f"{FILES}/lone", f"cat {FILES}/lone"),
          ("network", "169.254.100.1:18310", tcp(18310)),
          ("http", f"{BASE}/cwd", http("/cwd")),
          # A wrapper started inside the sandbox runs its program in it.
          ("resource", f"{SOCKETS}/lone.sock", f"{OTHER} -c {shlex.quote(nested)}"),
      ]
      expected = {subject: moved for _, subject, _ in asks}
      expected[f"{SOCKETS}/lone.sock"] = f"{moved}/inner"
      script = f"mkdir -p moved && cd moved && export AGENT_SANDBOX_CWD={HOME} && " + "; ".join(ask[2] for ask in asks)
      out = launch("cwd", script, project="scope-cwd", session="cwd-probe")
      shown = {}
      for kind, subject, _ in asks:
          prompt = answer("deny", kind, subject)
          approval.wait_until_succeeds(f"grep -q -F {prompt} /tmp/ui-cwd-probe.log", timeout=30)
          line = approval.succeed(f"grep -m1 -F {prompt} /tmp/ui-cwd-probe.log")
          shown[subject] = json.loads(line.removeprefix("push "))["cwd"]
      finish(out)
      assert shown == expected, shown
      approval.succeed("pkill -f 'agent-sandbox-vm-ui-observer.py cwd-probe'")
    '';

    # Persisted denies refuse without a prompt, survive a policyd restart, and
    # reach exactly as far as their scope.
    denies = ''
      scopes = ["project", "global", "project_package", "global_package"]
      for scope in scopes:
          out = launch(f"deny-{scope}", http(f"/deny/{scope}"), project="scope-da")
          answer("deny", "http", f"{BASE}/deny/{scope}", scope)
          expect(out, BLOCKED, "upstream:")

      restart_policyd()

      def refused(scope, project, package=PACKAGE):
          tag = f"denied-{scope}-{project}-{package}"
          expect(launch(tag, http(f"/deny/{scope}"), project=project, package=package), BLOCKED, "upstream:")

      def asked(scope, project, package=PACKAGE):
          out = launch(f"asked-{scope}-{project}-{package}", http(f"/deny/{scope}"), project=project, package=package)
          answer("approve", "http", f"{BASE}/deny/{scope}")
          expect(out, f"upstream:/deny/{scope}")

      for scope in scopes:
          refused(scope, "scope-da")
      refused("project", "scope-da", OTHER)
      asked("project", "scope-db")
      refused("global", "scope-db", OTHER)
      asked("project_package", "scope-da", OTHER)
      asked("project_package", "scope-db")
      refused("global_package", "scope-db")
      asked("global_package", "scope-db", OTHER)

      approval.succeed(f"rm {USER_POLICY} {CONFIG}/packages/{PACKAGE}.json")
    '';

    # An edited target must cover the pending request; the edited wildcard is
    # what is saved and applied.
    edited = ''
      project = "scope-edit"
      saved_path = f"{HOME}/{project}/.agent-sandbox/policy.json"

      def refused(prompt, scope, target):
          reply = decide(prompt, scope, target=target)
          assert "invalid approval target" in reply, reply
          assert any(row[0] == prompt for row in pending()), (prompt, pending())

      def accepted(prompt, target):
          reply = decide(prompt, "project", target=target)
          assert '"ok":true' in reply, reply

      def http_target(path):
          return {"kind": "http", "target": {"method": "GET", "url": f"{BASE}{path}"}}

      out = launch("edit-http", http("/wild/a"), project=project)
      prompt = wait_prompt("http", f"{BASE}/wild/a")
      refused(prompt, "project", http_target("/other/*"))
      refused(prompt, "once", http_target("/wild/*"))
      accepted(prompt, http_target("/wild/*"))
      expect(out, "upstream:/wild/a")
      assert urls(read_policy(saved_path)["network"]["http"]["allow"]) == ["/wild/*"]
      expect(launch("edit-http-more", http("/wild/b"), project=project), "upstream:/wild/b")
      out = launch("edit-http-outside", http("/outside"), project=project)
      answer("deny", "http", f"{BASE}/outside")
      expect(out, BLOCKED)

      def socket_target(pattern):
          return {"kind": "resource_path", "resource_kind": "unix_socket", "path": f"{SOCKETS}/{pattern}"}

      out = launch("edit-sock", sock("glob-a"), project=project)
      prompt = wait_prompt("resource", f"{SOCKETS}/glob-a.sock")
      refused(prompt, "project", socket_target("other-*.sock"))
      refused(prompt, "once", socket_target("glob-*.sock"))
      accepted(prompt, socket_target("glob-*.sock"))
      expect(out, "reached")
      saved = read_policy(saved_path)["resources"]["allow"]
      assert [rule["path"] for rule in saved] == [f"{SOCKETS}/glob-*.sock"], saved
      expect(launch("edit-sock-more", sock("glob-b"), project=project), "reached")
      out = launch("edit-sock-outside", sock("lone"), project=project)
      answer("deny", "resource", f"{SOCKETS}/lone.sock")
      expect(out, "Permission denied", "reached")

      def file_target(pattern):
          return {"kind": "filesystem_path", "path": f"{FILES}/{pattern}"}

      out = launch("edit-file", f"cat {FILES}/glob-a", project=project)
      prompt = wait_prompt("filesystem", f"{FILES}/glob-a")
      refused(prompt, "project", file_target("other-*"))
      accepted(prompt, file_target("glob-*"))
      expect(out, "marker-glob-a")
      saved = read_policy(saved_path)["filesystem"]["allow"]
      assert [rule["path"] for rule in saved] == [f"{FILES}/glob-*"], saved
      expect(launch("edit-file-more", f"cat {FILES}/glob-b", project=project), "marker-glob-b")

      out = launch("edit-tcp", tcp(18311), project=project)
      prompt = wait_prompt("network", "169.254.100.1:18311")
      refused(prompt, "project", {"kind": "network_host", "host": "169.254.100.2"})
      answer("approve", "network", "169.254.100.1:18311")
      expect(out, "reached")
    '';

    # A filesystem approval persists for exactly the path, access and package
    # it names.
    files = ''
      project = f"{HOME}/scope-fs"
      kept, sibling, packaged = f"{FILES}/kept", f"{FILES}/sibling", f"{FILES}/pkg"

      out = launch("fs-first", f"cat {kept}", project="scope-fs")
      answer("approve", "filesystem", kept, "project")
      expect(out, "marker-kept")
      saved = read_policy(f"{project}/.agent-sandbox/policy.json")["filesystem"]
      assert [(rule["path"], rule["access"]) for rule in saved["allow"]] == [(kept, "read")], saved

      out = launch("fs-pkg-first", f"cat {packaged}", project="scope-fs")
      answer("approve", "filesystem", packaged, "project_package")
      expect(out, "marker-pkg")

      restart_policyd()

      expect(launch("fs-again", f"cat {kept}", project="scope-fs", package=OTHER), "marker-kept")
      expect(launch("fs-pkg-again", f"cat {packaged}", project="scope-fs"), "marker-pkg")

      def refused(tag, script, path, package=PACKAGE):
          out = launch(tag, script, project="scope-fs", package=package)
          answer("deny", "filesystem", path)
          expect(out, "not permitted", "marker-")

      refused("fs-pkg-other", f"cat {packaged}", packaged, OTHER)
      refused("fs-sibling", f"cat {sibling}", sibling)
      refused("fs-write", f"echo changed >> {kept}", kept)
      approval.succeed(f"test \"$(cat {kept})\" = marker-kept")
    '';

    # `global` and `global_package` answers land in the user policy and apply
    # to other projects, the latter for its own package only.
    global = ''
      out = launch("global-a", http("/global"), project="scope-ga")
      answer("approve", "http", f"{BASE}/global", "global")
      expect(out, "upstream:/global")
      assert urls(read_policy(USER_POLICY)["network"]["http"]["allow"]) == ["/global"]
      approval.succeed(f"test \"$(stat -c %U:%G {USER_POLICY})\" = sandbox:users")
      expect(launch("global-b", http("/global"), project="scope-gb", package=OTHER), "upstream:/global")

      out = launch("gpkg-a", http("/global-package"), project="scope-ga")
      answer("approve", "http", f"{BASE}/global-package", "global_package")
      expect(out, "upstream:/global-package")
      package_policy = f"{CONFIG}/packages/{PACKAGE}.json"
      assert urls(read_policy(package_policy)["network"]["http"]["allow"]) == ["/global-package"]
      approval.fail(f"grep -q global-package {USER_POLICY}")
      expect(launch("gpkg-b", http("/global-package"), project="scope-gb"), "upstream:/global-package")
      out = launch("gpkg-c", http("/global-package"), project="scope-gb", package=OTHER)
      answer("deny", "http", f"{BASE}/global-package")
      expect(out, BLOCKED, "upstream:")

      approval.succeed(f"rm {USER_POLICY} {package_policy}")
    '';

    # Saving an answer into a symlinked user policy keeps the link, the mode,
    # the owner and every rule already there, narrow denies under broad allows
    # and broad denies over narrow allows included.
    keep = ''
      real = f"{HOME}/scope-dotfiles/policy.json"
      dbus_target = {
          "bus": "session", "destination": "org.example.Kept", "object_path": "/kept",
          "interface": "org.example.Kept", "member": "Get", "message_kind": "method_call",
          "signature": "", "fd_metadata": [],
      }
      original = {
          "network": {
              "direct": {"allow": [direct_rule(18314)], "deny": [direct_rule(18313)]},
              "http": {
                  "allow": [http_rule("/keep/old")],
                  "deny": [http_rule("/keep/area/secret"), http_rule("/keep/closed/*")],
              },
          },
          "filesystem": {
              "allow": [{"path": "~/scope-kept", "access": "read", "comment": "hand written"}],
              "deny": [{"path": "/var/lib/agent-sandbox-test/kept-deny", "access": "all"}],
          },
          "resources": {"allow": [socket_rule("s-ok")], "deny": [socket_rule("s-deny")]},
          "sudo": {"allow": [{"argv": ["true"]}], "deny": [{"argv": ["false"]}]},
          "dbus": {"allow": [{"target": dbus_target}], "deny": []},
          "secrets": {
              "allow": [],
              "deny": [{"partition": "host", "collection": "default", "access": "read", "attributes": {"service": "kept"}}],
          },
          "ssh_keys": {"allow": [{"fingerprint": "SHA256:a2VwdA", "namespace": "git"}], "deny": []},
      }
      write_text(real, json.dumps(original, indent=4))
      as_user(f"chmod 0640 {real} && mkdir -p {CONFIG} && ln -s {real} {USER_POLICY}")
      # A save replaces the file, so a reader of the old one never sees it
      # half written.
      as_user(f"ln {real} {real}.before")

      out = launch("keep-new", http("/keep/new"), project="scope-keep")
      answer("approve", "http", f"{BASE}/keep/new", "global")
      expect(out, "upstream:/keep/new")
      for path in ("/keep/area/*", "/keep/closed/one"):
          approval.succeed(f"{APPROVE} approve-http '{BASE}{path}' global --method GET")

      approval.succeed(f"test \"$(readlink {USER_POLICY})\" = {real}")
      approval.succeed(f"test \"$(stat -c %a:%U {real})\" = 640:sandbox")

      def covers(new, old):
          if isinstance(old, dict):
              return all(key in new and covers(new[key], value) for key, value in old.items())
          return new == old

      saved = read_policy(real)
      sections = [(original[name], saved[name]) for name in ("filesystem", "resources", "sudo", "dbus", "secrets", "ssh_keys")]
      sections += [(original["network"][name], saved["network"][name]) for name in ("direct", "http")]
      for old, new in sections:
          for side in ("allow", "deny"):
              for rule in old[side]:
                  assert any(covers(candidate, rule) for candidate in new[side]), (side, rule, new)
      added = set(urls(saved["network"]["http"]["allow"])) - {"/keep/old"}
      assert added == {"/keep/new", "/keep/area/*", "/keep/closed/one"}, saved["network"]["http"]

      expect(launch("keep-area-open", http("/keep/area/open"), project="scope-keep2"), "upstream:/keep/area/open")
      expect(launch("keep-area-secret", http("/keep/area/secret"), project="scope-keep2"), BLOCKED, "upstream:")
      expect(launch("keep-closed", http("/keep/closed/one"), project="scope-keep2"), BLOCKED, "upstream:")

      assert read_policy(f"{real}.before") == original
      approval.succeed(f"rm {USER_POLICY} {real} {real}.before")
    '';

    # A deny in one policy layer beats an allow in another, for HTTP, direct
    # network and resources. Each refused request has an allowed twin.
    layers = ''
      write_policy(f"{HOME}/scope-lp/.agent-sandbox/policy.json", {
          "network": {
              "http": {"allow": [http_rule("/lp/deny"), http_rule("/lp/ok")], "deny": [http_rule("/g/deny")]},
              "direct": {"allow": [direct_rule(18310), direct_rule(18311)], "deny": [direct_rule(18312)]},
          },
          "resources": {"allow": [socket_rule("lp-deny"), socket_rule("lp-ok")], "deny": [socket_rule("g-deny")]},
      })
      trust_project(approval, f"{HOME}/scope-lp")
      write_policy(USER_POLICY, {
          "network": {
              "http": {"deny": [http_rule("/lp/deny")], "allow": [http_rule("/g/deny")]},
              "direct": {"deny": [direct_rule(18310)], "allow": [direct_rule(18312)]},
          },
          "resources": {"deny": [socket_rule("lp-deny")], "allow": [socket_rule("g-deny")]},
      })

      # Global deny over project allow.
      expect(launch("lp-http-deny", http("/lp/deny"), project="scope-lp"), BLOCKED, "upstream:")
      expect(launch("lp-http-ok", http("/lp/ok"), project="scope-lp"), "upstream:/lp/ok")
      expect(launch("lp-tcp-deny", tcp(18310), project="scope-lp"), "exit=", "reached")
      expect(launch("lp-tcp-ok", tcp(18311), project="scope-lp"), "reached")
      expect(launch("lp-sock-deny", sock("lp-deny"), project="scope-lp"), "Permission denied", "reached")
      expect(launch("lp-sock-ok", sock("lp-ok"), project="scope-lp"), "reached")

      # Project deny over global allow; another project gets the allow.
      expect(launch("g-http-deny", http("/g/deny"), project="scope-lp"), BLOCKED, "upstream:")
      expect(launch("g-http-ok", http("/g/deny"), project="scope-lq"), "upstream:/g/deny")
      expect(launch("g-tcp-deny", tcp(18312), project="scope-lp"), "exit=", "reached")
      expect(launch("g-tcp-ok", tcp(18312), project="scope-lq"), "reached")
      expect(launch("g-sock-deny", sock("g-deny"), project="scope-lp"), "Permission denied", "reached")
      expect(launch("g-sock-ok", sock("g-deny"), project="scope-lq"), "reached")

      approval.succeed(f"rm {USER_POLICY}")
    '';

    # Loading a user policy with HTTP rules that embed their port adds the
    # `port` member and leaves every other byte, the link and the mode. A file
    # with a rule that does not parse is left as it is.
    migrate = ''
      real = f"{HOME}/scope-dotfiles/legacy.json"
      allow = '{ "methods" : ["GET"], "url" : "http://169.254.100.1:8008/legacy/ok" }'
      deny = '{"url":"http://169.254.100.1:8008/legacy/no"}'
      template = '{\n\t"network": {"http": {"allow": [ %s ],\n\t\t"deny": [%s]}},\n  "sudo":{"allow":[{"argv":["true"]}]}   }\n'
      before = template % (allow, deny)
      after = template % (
          allow.replace('/ok"', '/ok", "port" : 8008'),
          deny.replace('/no"', '/no","port":8008'),
      )
      write_text(real, before)
      as_user(f"chmod 0600 {real} && mkdir -p {CONFIG} && ln -s {real} {USER_POLICY}")

      expect(launch("legacy-ok", http("/legacy/ok"), project="scope-legacy"), "upstream:/legacy/ok")
      expect(launch("legacy-no", http("/legacy/no"), project="scope-legacy"), BLOCKED, "upstream:")
      migrated = approval.succeed(f"cat {real}")
      assert migrated == after, (migrated, after)
      approval.succeed(f"test \"$(readlink {USER_POLICY})\" = {real}")
      approval.succeed(f"test \"$(stat -c %a:%U:%G {real})\" = 600:sandbox:users")

      approval.succeed(f"rm {USER_POLICY} {real}")
      rule = '{"methods":["GET"],"url":"http://169.254.100.1:8008/legacy/half"}'
      broken = '{"network":{"http":{"allow":[%s,{"methods":["not a method"],"url":"http://169.254.100.1:8008/x"}]}}}\n' % rule
      write_text(USER_POLICY, broken)
      expect(launch("legacy-half", http("/legacy/half"), project="scope-legacy"), "upstream:/legacy/half")
      untouched = approval.succeed(f"cat {USER_POLICY}")
      assert untouched == broken, untouched

      approval.succeed(f"rm {USER_POLICY}")
    '';

    # An answer for `once` is spent by the request it answers: the same
    # sandbox repeating the request is asked again, and nothing is saved.
    once = ''
      url = f"{BASE}/once"
      out = launch("once-http", f"{http('/once')}; {http('/once')}", project="scope-once")
      first = answer("approve", "http", url)
      second = answer("deny", "http", url)
      assert first != second, (first, second)
      text = finish(out)
      assert text.count("upstream:/once") == 1 and BLOCKED in text, text

      # The sleep outlives the short replay of a settled resource verdict.
      path = f"{SOCKETS}/once.sock"
      out = launch("once-sock", f"{sock('once')}; sleep 3; {sock('once')}", project="scope-once")
      answer("approve", "resource", path)
      answer("deny", "resource", path)
      text = finish(out)
      assert text.count("reached") == 1 and "Permission denied" in text, text

      path = f"{FILES}/lone"
      out = launch("once-file", f"cat {path}; cat {path}", project="scope-once")
      answer("approve", "filesystem", path)
      answer("deny", "filesystem", path)
      text = finish(out)
      assert text.count("marker-lone") == 1 and "not permitted" in text, text

      approval.fail(f"grep -r -q -e /once -e lone {CONFIG} {HOME}/scope-once/.agent-sandbox")
    '';

    # A `session` answer covers later requests of its own sandbox session and
    # nobody else's, and is not written anywhere.
    session = ''
      ui = observe("scope-sess-a")
      path = f"{SOCKETS}/sess.sock"

      # The HTTP answer is edited to a wildcard, so the later URL is one that
      # no settled verdict can replay.
      out = launch(
          "sess-a", f"{http('/sess/a')}; {sock('sess')}; sleep 3; {http('/sess/b')}; {sock('sess')}",
          project="scope-sess", session="scope-sess-a",
      )
      reply = decide(wait_prompt("http", f"{BASE}/sess/a"), "session", session_id=ui,
          target={"kind": "http", "target": {"method": "GET", "url": f"{BASE}/sess/*"}})
      assert '"ok":true' in reply, reply
      answer("approve", "resource", path, "session", "--session-id", ui)
      text = finish(out)
      assert "upstream:/sess/a" in text and "upstream:/sess/b" in text and text.count("reached") == 2, text

      out = launch(
          "sess-b", f"{http('/sess/b')}; {sock('sess')}",
          project="scope-sess", session="scope-sess-b",
      )
      answer("deny", "http", f"{BASE}/sess/b")
      answer("deny", "resource", path)
      expect(out, BLOCKED, "reached")

      approval.fail(f"grep -r -q -e /sess -e sess.sock {CONFIG} {HOME}/scope-sess/.agent-sandbox")
      approval.succeed("pkill -f 'agent-sandbox-vm-ui-observer.py scope-sess-a'")
    '';

    # A global deny added later beats the session allows a running sandbox
    # already holds.
    session-deny = ''
      ui = observe("scope-layer")
      clients = {
          "http-deny": http("/s/deny"), "http-ok": http("/s/ok"),
          "tcp-deny": tcp(18313), "tcp-ok": tcp(18314),
          "sock-deny": sock("s-deny"), "sock-ok": sock("s-ok"),
      }
      rounds = [
          "; ".join(f"{client} > {name}.{turn} 2>&1" for name, client in clients.items())
          for turn in (1, 2)
      ]
      # The sleep outlives the short replay of a settled verdict.
      script = f"{rounds[0]}; until [ -e go ]; do sleep 0.1; done; sleep 3; {rounds[1]}"
      out = launch("session-deny", script, project="scope-ls", session="scope-layer")
      for kind, subject in [
          ("http", f"{BASE}/s/deny"), ("http", f"{BASE}/s/ok"),
          ("network", "169.254.100.1:18313"), ("network", "169.254.100.1:18314"),
          ("resource", f"{SOCKETS}/s-deny.sock"), ("resource", f"{SOCKETS}/s-ok.sock"),
      ]:
          answer("approve", kind, subject, "session", "--session-id", ui)
      write_policy(USER_POLICY, {
          "network": {"http": {"deny": [http_rule("/s/deny")]}, "direct": {"deny": [direct_rule(18313)]}},
          "resources": {"deny": [socket_rule("s-deny")]},
      })
      as_user(f"touch {HOME}/scope-ls/go")
      finish(out)

      def output(name, turn):
          return approval.succeed(f"cat {HOME}/scope-ls/{name}.{turn}")

      for name, marker in [("http", "upstream:"), ("tcp", "reached"), ("sock", "reached")]:
          for side in ("deny", "ok"):
              assert marker in output(f"{name}-{side}", 1), (name, side, output(f"{name}-{side}", 1))
          assert marker in output(f"{name}-ok", 2), (name, output(f"{name}-ok", 2))
          assert marker not in output(f"{name}-deny", 2), (name, output(f"{name}-deny", 2))
      assert BLOCKED in output("http-deny", 2), output("http-deny", 2)

      approval.succeed(f"rm {USER_POLICY}")
      approval.succeed("pkill -f 'agent-sandbox-vm-ui-observer.py scope-layer'")
    '';
  };
  socketDir = "/run/agent-sandbox-scopes";
  socketNames = [
    "g-deny"
    "glob-a"
    "glob-b"
    "lone"
    "lp-deny"
    "lp-ok"
    "once"
    "s-deny"
    "s-ok"
    "sess"
  ];
  tcpPorts = lib.range 18310 18314;
  # Answers any GET with the path it received, so a reply in the client's
  # output shows the request reached upstream.
  upstream = pkgs.writeText "agent-sandbox-vm-scope-http.py" ''
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = f"upstream:{self.path}\n".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    ThreadingHTTPServer(("0.0.0.0", 8008), Handler).serve_forever()
  '';

in
{
  e2e-approval-scope-rules = mkCheck "rules" [
    "once"
    "session"
    "global"
    "denies"
    "broken"
    "layers"
    "session-deny"
    "files"
    "edited"
    "keep"
    "migrate"
    "cwd"
  ];
}
