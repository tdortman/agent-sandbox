{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    dbusPolicy
    installPolicy
    mkBash
    mkPolicy
    module
    ;
  # Interactive approval answered in the policy dialog. Secret Service calls
  # of both packages have no rule, so each one is asked.
  askNode =
    _:
    lib.recursiveUpdate baseNode (
      lib.recursiveUpdate (installPolicy rememberedPolicy) {
        imports = [
          module
          secretsPeerModule
        ];

        agent-sandbox = {
          enable = true;
          gates.resources.enable = true;

          packages = [
            (mkSecretPkg "sandbox-ask-alpha" [ ])
            (mkSecretPkg "sandbox-ask-beta" [ ])
          ];

          policy = {
            approvalTimeout = 20.0;

            dbus = {
              enable = true;
              socketDirectory = "/var/lib/agent-sandbox-test/dbus-runtime";
              upstreamAddress = "unix:path=/run/user/1000/bus";
            };

            uiBackend = "qt-dialog";
          };
        };

        services.dbus.enable = true;
        systemd.services.agent-sandbox-policy.environment.AGENT_SANDBOX_QT_DIALOG = "${dialog.stub}";
      }
    );
  # Makes each call to the bus driver from a connection of its own, as a call
  # that succeeds can turn its connection into a monitor, and prints the
  # member with the error name of its reply.
  busProbe = pkgs.writeScript "agent-sandbox-vm-bus-probe" ''
    #!${pythonDbus}/bin/python
    import asyncio, json, sys
    from dbus_fast import BusType, Message
    from dbus_fast.aio import MessageBus

    async def main():
        for path, interface, member, signature, body in json.loads(sys.argv[1]):
            bus = await MessageBus(bus_type=BusType.SESSION).connect()
            reply = await bus.call(Message(destination="org.freedesktop.DBus", path=path, interface=interface, member=member, signature=signature, body=body))
            print(member, reply.error_name or "ok", flush=True)
            bus.disconnect()

    asyncio.run(main())
  '';
  dbus = rec {
    askHelpers = ''
      ask.wait_for_unit("agent-sandbox-policy.service")
      init_dialog_answers(ask)

      def ask_run(package, project, script):
          directory = f"/home/user/{project}"
          ask.succeed(command("runuser", "-u", "sandbox", "--", "mkdir", "-p", directory))
          # No stdio on the VM console: opening it would prompt as a device.
          inner = f"cd {directory} && exec {shlex.join([package, '-c', f'{script}; true'])}"
          return ask.succeed(command("runuser", "-u", "sandbox", "--", *session_wrapper, "sh", "-c", inner) + " </dev/null 2>&1", timeout=60)
    '';

    busControlScript = ''
      # RequestName is refused by the relay even though a wildcard rule allows
      # the member. The same rule lets another member through.
      def p42_call(args, expect):
          sandbox_shell(dbus, "sandbox-dbus-bash", f"dbus-send --session --print-reply --dest=org.freedesktop.DBus {args} 2>&1 | grep -q -e {shlex.quote(expect)}", wrapper=session_wrapper)

      dbus.wait_for_unit("agent-sandbox-policy.service")
      p42_call("/org/freedesktop/DBus org.freedesktop.DBus.ListQueuedOwners string:org.freedesktop.DBus", "array")
      p42_call("/org/freedesktop/DBus org.freedesktop.DBus.RequestName string:com.example.P42 uint32:4", "blocked by agent-sandbox policy")
      dbus.succeed(command("runuser", "-u", "sandbox", "--", *session_wrapper, "dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner", "string:com.example.P42") + " | grep -q 'boolean false'")

      # The bus dispatches by destination and member, so the refusal holds on
      # any object path, without an interface and on the Monitoring interface,
      # under a rule that allows each of these members with any of them. The
      # relay answers a repeated Hello itself.
      p42_driver, p42_other = "/org/freedesktop/DBus", "/org/example/P42"
      p42_bus, p42_monitoring = "org.freedesktop.DBus", "org.freedesktop.DBus.Monitoring"
      p42_denied = [
          (p42_other, p42_bus, "RequestName", "su", ["com.example.P42Path", 4]),
          (p42_driver, None, "RequestName", "su", ["com.example.P42Bare", 4]),
          (p42_driver, p42_monitoring, "BecomeMonitor", "asu", [[], 0]),
          (p42_driver, None, "BecomeMonitor", "asu", [[], 0]),
          (p42_driver, p42_bus, "UpdateActivationEnvironment", "a{ss}", [{"P42_PROBE": "1"}]),
          (p42_driver, None, "UpdateActivationEnvironment", "a{ss}", [{"P42_PROBE": "1"}]),
          (p42_other, p42_bus, "AddMatch", "s", ["type='signal'"]),
          (p42_driver, None, "AddMatch", "s", ["type='signal'"]),
          # dbus-daemon reads no more than sixteen keys of a rule, so a later
          # one does not turn eavesdropping off again.
          (p42_driver, p42_bus, "AddMatch", "s", [",".join(["type=signal", "interface=org.example.P42", "eavesdrop=true", *(f"arg{i}=x" for i in range(13)), "eavesdrop=false"])]),
      ]
      p42_probe = command("${busProbe}", json.dumps(p42_denied + [(p42_other, None, "Hello", "", [])]))
      p42_got = sandbox_shell(dbus, "sandbox-dbus-bash", p42_probe, wrapper=session_wrapper).split("\n")
      p42_want = [f"{call[2]} org.freedesktop.DBus.Error.AccessDenied" for call in p42_denied] + ["Hello ok"]
      assert [line for line in p42_got if line] == p42_want, p42_got
    '';

    dbusNode =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate (installPolicy dbusPolicy) {
          imports = [
            module
            secretsPeerModule
          ];

          agent-sandbox = {
            enable = true;
            gates.resources.enable = true;

            packages = [
              (mkBash "sandbox-dbus-bash" { extraPkgs = commonExtraPkgs; })
              (mkSecretPkg "sandbox-secrets-alpha" [
                {
                  access = "all";
                  collection = "default";
                  comment = "alpha own partition";
                  partition = "own_package";
                }
                {
                  access = "read";
                  attributes.service = "shared-gh";
                  collection = "default";
                  comment = "alpha durable host read";
                  partition = "host";
                }
              ])
              (mkSecretPkg "sandbox-secrets-beta" [
                {
                  access = "all";
                  collection = "default";
                  comment = "beta own partition";
                  partition = "own_package";
                }
              ])
            ];

            policy = {
              dbus = {
                enable = true;

                declarativeAllow =
                  map (bus: mkDbusRule "VM module serialization allow" "ListNames" "" { inherit bus; }) [
                    "session"
                    "system"
                  ]
                  ++ [
                    (mkDbusRule "VM argument allow" "NameHasOwner" "s" {
                      arguments = [ "org.freedesktop.DBus" ];
                    })
                    # Wildcard over members the relay refuses or answers on its
                    # own and one it forwards.
                    (mkDbusRule "VM bus control allow"
                      "{RequestName,BecomeMonitor,UpdateActivationEnvironment,AddMatch,Hello,ListQueuedOwners}"
                      "*"
                      {
                        interface = "*";
                        objectPath = "**";
                      }
                    )
                    (mkDbusRule "VM secrets alias allow" "SearchItems" "a{ss}" {
                      destination = "org.kde.secretservicecompat";
                      interface = "org.freedesktop.Secret.Service";
                      objectPath = "/org/freedesktop/secrets";
                    })
                    (mkDbusRule "VM signature allow" "Echo" "*" {
                      anyFdMetadata = true;
                      destination = "org.example.Echo";
                      interface = "org.example.Echo";
                      objectPath = "/org/example/Echo";
                    })
                    {
                      comment = "VM signal allow";

                      target = {
                        destination = "*";
                        interface = "org.example.P44";
                        member = "Allowed";
                        messageKind = "signal";
                        objectPath = "/org/example/P44";
                        signature = "s";
                      };
                    }
                  ];

                declarativeDeny = map (bus: mkDbusRule "VM module serialization deny" "GetId" "" { inherit bus; }) [
                  "session"
                  "system"
                ];

                socketDirectory = "/var/lib/agent-sandbox-test/dbus-runtime";
                upstreamAddress = "unix:path=/run/user/1000/bus";
              };

              interactiveApproval = false;
              uiBackend = "none";
            };
          };

          services.dbus.enable = true;
        }
      );

    mkCheck =
      name: partNames:
      let
        inherit (builtins.head selected) node;
        selected = map (part: parts.${part}) partNames;
      in
      assert lib.all (part: part.node == node) selected;
      pkgs.testers.runNixOSTest (_: {
        name = "e2e-transport-dbus-${name}";
        nodes.${node} = nodeDefs.${node}.config;

        testScript = ''
          start_all()
          ${node}.wait_for_unit("multi-user.target")
        ''
        + preamble
        + nodeDefs.${node}.setup
        + lib.concatMapStrings (part: part.script) selected;
      });

    nodeDefs = {
      ask = {
        config = askNode;
        setup = secretsHelpers "ask" + dialog.helpers + askHelpers;
      };

      dbus = {
        config = dbusNode;
        setup = secretsHelpers "dbus";
      };

      remembered = {
        config = rememberedNode;
        setup = "";
      };
    };

    # Each part runs on the node it names; one check boots that node once and
    # runs its parts in order. `setup` runs once per boot, before the parts.
    parts = {
      bus-control = {
        node = "dbus";
        script = busControlScript;
      };

      relay = {
        node = "dbus";
        script = relayScript;
      };

      remembered = {
        node = "remembered";
        script = rememberedScript + relayAttributionScript;
      };

      remembered-scope = {
        node = "remembered";
        script = rememberedScopeScript;
      };

      secret-prompts = {
        node = "ask";
        script = secretPromptsScript;
      };

      secrets-batch = {
        node = "dbus";
        script = secretsBatchScript;
      };

      secrets-durable = {
        node = "dbus";
        script = secretsDurableScript;
      };

      secrets-isolation = {
        node = "dbus";
        script = secretsIsolationScript;
      };

      session-answers = {
        node = "ask";
        script = sessionAnswersScript;
      };

      signals = {
        node = "dbus";
        script = signalsScript;
      };

      signatures = {
        node = "dbus";
        script = signaturesScript;
      };
    };

    preamble = ''
      import shlex

      ${e2e.pySandboxHelpers}
      ${e2e.pySessionWrapper}
      ${e2e.pyTrustHelper}
    '';

    # A relay gives its session's standing only to its own sandbox. The
    # session's remembered rule answers the sandbox's call; a host process of
    # the same user whose executable is another binary named like the relay is
    # refused.
    relayAttributionScript = ''
      relay_pending = "runuser -u sandbox -- agent-sandbox-approve pending"
      relay_call = "dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId >/dev/null"
      relay_out = "/tmp/relay-attribution.out"
      relay_script = f": marker-relay-attribution; {relay_call} && echo first-done && sleep 3 && {relay_call} && echo second-done; exec sleep 3600"
      relay_inner = f"cd /home/user && {shlex.join(['sandbox-dbus-remembered-bash', '-c', relay_script])}"
      remembered.succeed(command("sh", "-c", f"nohup runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sh -c {shlex.quote(relay_inner)} </dev/null >{relay_out} 2>&1 &"))

      # Positive control: the sandbox's first call prompts and is approved for
      # its project and package; the repeat, past the verdict cache window, is
      # answered by that rule without a prompt.
      remembered.wait_until_succeeds(f"{relay_pending} | grep -F -q GetId", timeout=60)
      relay_id = remembered.succeed(f"{relay_pending} | grep -F GetId | head -1 | cut -f1").strip()
      remembered.succeed(command("runuser", "-u", "sandbox", "--", "agent-sandbox-approve", "approve", relay_id, "project_package"))
      remembered.wait_until_succeeds(f"grep -q second-done {relay_out}", timeout=60)
      remembered.fail(f"{relay_pending} | grep -F -q GetId")

      # Locate the session relay from its command line.
      relay_pid = remembered.succeed(command("pgrep", "-n", "-u", "sandbox", "-f", "agent-sandbox-dbus-proxy --listen .* --bus session")).strip()
      relay_socket = remembered.succeed(f"xargs -0 -n1 < /proc/{relay_pid}/cmdline | grep -x -A1 -- --listen | tail -n 1").strip()
      remembered.succeed(f"test -S {shlex.quote(relay_socket)}")
      relay_call_args = [f"--bus=unix:path={relay_socket}", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.GetId"]

      # The impostor is a copy of dbus-send at a path whose file name is the
      # relay's. It is not the relay, so the session's rule does not answer it.
      remembered.succeed("install -d -o sandbox -m 0755 /tmp/relay-attack && install -o sandbox -m 0755 ${pkgs.dbus}/bin/dbus-send /tmp/relay-attack/agent-sandbox-dbus-proxy")
      impostor_status, impostor_output = remembered.execute(command("runuser", "-u", "sandbox", "--", "${pkgs.coreutils}/bin/timeout", "30", "/tmp/relay-attack/agent-sandbox-dbus-proxy", *relay_call_args) + " 2>&1")
      assert impostor_status != 0, f"impostor was served: {impostor_output!r}"
      assert "blocked by agent-sandbox policy" in impostor_output, impostor_output
      assert "string" not in impostor_output, impostor_output
      remembered.execute("pkill -f '^sleep 3600$'")
    '';

    # Rules as a project policy file spells them.
    relayProjectPolicy =
      let
        rule = member: signature: {
          target = {
            inherit member signature;
            bus = "session";
            destination = "org.freedesktop.DBus";
            fd_metadata = [ ];
            interface = "org.freedesktop.DBus";
            message_kind = "method_call";
            object_path = "/org/freedesktop/DBus";
          };
        };
      in
      pkgs.writeText "vm-relay-project-policy.json" (
        builtins.toJSON {
          dbus = {
            allow = [
              (rule "GetId" "")
              (rule "GetNameOwner" "s")
            ];

            deny = [ (rule "ListNames" "") ];
          };
        }
      );

    relayScript = ''
      # D-Bus relay: the configured upstream overrides a bad caller address,
      # both buses enforce capability policy, and raw host socket access is denied.
      dbus.wait_for_unit("agent-sandbox-policy.service")
      bad_bus = ("env", "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/missing-bus")
      real_bus = ("env", "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus")
      def ds(cmd, wrapper=session_wrapper, expect_success=True):
          sandbox_shell(dbus, "sandbox-dbus-bash", cmd, wrapper=wrapper, expect_success=expect_success)

      send_s = "dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus."
      send_sys = "dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus."
      ds(f"{send_s}ListNames | grep -q array", wrapper=bad_bus)
      ds(f"{send_s}Introspectable.Introspect | grep -q org.freedesktop.DBus")
      # A rule that names arguments allows the call with those arguments alone.
      ds(f"{send_s}NameHasOwner string:org.freedesktop.DBus | grep -q 'boolean true'")
      ds(f"{send_s}NameHasOwner string:org.freedesktop.systemd1 2>&1 | grep -q org.freedesktop.DBus.Error.AccessDenied")
      ds(f"! {send_s}GetId", wrapper=real_bus)
      ds(f"{send_s}RequestName string:com.example.Sandbox uint32:0", expect_success=False)
      ds(f"{send_s}AddMatch \"string:type='signal',sender='org.freedesktop.portal.Desktop',interface='org.freedesktop.portal.Request',member='Response'\"")
      for rule in ["type='signal'", "type='signal',interface='org.example.Interface',eavesdrop='true'"]:
          ds(f"{send_s}AddMatch {shlex.quote('string:' + rule)} 2>&1 | grep -q org.freedesktop.DBus.Error.AccessDenied")
      ds("! timeout 2 socat - UNIX-CONNECT:/run/dbus/system_bus_socket", wrapper=real_bus)
      ds(f"{send_sys}ListNames | grep -q array")
      ds(f"{send_sys}GetId 2>&1 | grep -q org.freedesktop.DBus.Error.AccessDenied")

      # A deny in either layer beats an allow in the other. GetNameOwner is
      # allowed by the project policy alone, so it shows that the layer is read.
      project = "/home/user/dbus-layers"
      owner_of_bus = f"{send_s}GetNameOwner string:org.freedesktop.DBus"
      ds(f"{owner_of_bus} 2>&1 | grep -q org.freedesktop.DBus.Error.AccessDenied")
      dbus.succeed(command("runuser", "-u", "sandbox", "--", "install", "-D", "-m", "600", "${relayProjectPolicy}", f"{project}/.agent-sandbox/policy.json"))
      trust_project(dbus, project)

      def in_project(cmd):
          sandbox_shell(dbus, "sandbox-dbus-bash", cmd, wrapper=session_wrapper, cwd=project)

      in_project(f"{owner_of_bus} | grep -q org.freedesktop.DBus")
      in_project(f"{send_s}GetId 2>&1 | grep -q org.freedesktop.DBus.Error.AccessDenied")
      in_project(f"{send_s}ListNames 2>&1 | grep -q org.freedesktop.DBus.Error.AccessDenied")
      dbus.succeed(f"rm -r {project}")
    '';

    # Interactive approval with no D-Bus rules: every call prompts until a
    # verdict is cached or a rule is remembered.
    rememberedNode =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate (installPolicy rememberedPolicy) {
          imports = [ module ];

          agent-sandbox = {
            enable = true;
            gates.resources.enable = true;

            packages = [
              (mkBash "sandbox-dbus-other-bash" { extraPkgs = commonExtraPkgs; })
              (mkBash "sandbox-dbus-remembered-bash" { extraPkgs = commonExtraPkgs; })
            ];

            policy = {
              dbus = {
                enable = true;
                socketDirectory = "/var/lib/agent-sandbox-test/dbus-runtime";
                upstreamAddress = "unix:path=/run/user/1000/bus";
              };

              uiBackend = "none";
            };
          };

          services.dbus.enable = true;
        }
      );

    rememberedScopeScript = ''
      # A remembered approval covers the arguments, object and package it was
      # given for, and nothing else.
      remembered.wait_for_unit("agent-sandbox-policy.service")
      remembered.wait_until_succeeds("test -S /run/user/1000/bus")
      P43_PENDING = "runuser -u sandbox -- agent-sandbox-approve pending"
      P43_DRIVER = "/org/freedesktop/DBus org.freedesktop.DBus"

      def p43_start(tag, package, call):
          out = f"/tmp/p43-{tag}.out"
          script = f"dbus-send --session --print-reply --dest=org.freedesktop.DBus {call} 2>&1; echo rc=$?"
          inner = f"mkdir -p /home/user/p43 && cd /home/user/p43 && {shlex.join([package, '-c', script])}"
          remembered.succeed(command("sh", "-c", f"nohup runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sh -c {shlex.quote(inner)} </dev/null >{out} 2>&1 &"))
          return out

      def p43_answer(tag, needle, verb, scope, package, call):
          out = p43_start(tag, package, call)
          remembered.wait_until_succeeds(f"{P43_PENDING} | grep -F -q -e {shlex.quote(needle)}", timeout=60)
          pending_id = remembered.succeed(f"{P43_PENDING} | grep -F -e {shlex.quote(needle)} | head -1 | cut -f1").strip()
          remembered.succeed(command("runuser", "-u", "sandbox", "--", "agent-sandbox-approve", verb, pending_id, scope))
          remembered.wait_until_succeeds(f"grep -q '^rc=' {out}", timeout=60)
          return out

      def p43_silent(tag, package, call):
          out = p43_start(tag, package, call)
          # A prompt would hold the call far past this wait.
          remembered.wait_until_succeeds(f"grep -q '^rc=0' {out}", timeout=30)

      def p43_asked(tag, needle, package, call):
          out = p43_answer(tag, needle, "deny", "once", package, call)
          remembered.succeed(f"grep -q 'blocked by agent-sandbox policy' {out}")

      one = f"{P43_DRIVER}.NameHasOwner string:org.example.P43One"
      out = p43_answer("first", "org.example.P43One", "approve", "project_package", "sandbox-dbus-remembered-bash", one)
      remembered.succeed(f"grep -q '^rc=0' {out}")
      time_of_approval = int(remembered.succeed("date +%s"))
      # Past the verdict cache, so the repeat is answered by the saved rule.
      remembered.wait_until_succeeds(f"test $(date +%s) -ge {time_of_approval + 3}")
      p43_silent("repeat", "sandbox-dbus-remembered-bash", one)
      p43_asked("argument", "org.example.P43Two", "sandbox-dbus-remembered-bash", f"{P43_DRIVER}.NameHasOwner string:org.example.P43Two")
      p43_asked("package", "org.example.P43One", "sandbox-dbus-other-bash", one)

      introspect = "org.freedesktop.DBus.Introspectable.Introspect"
      out = p43_answer("object", "Introspect", "approve", "project_package", "sandbox-dbus-remembered-bash", f"/org/freedesktop/DBus {introspect}")
      remembered.succeed(f"grep -q '^rc=0' {out}")
      p43_silent("object-repeat", "sandbox-dbus-remembered-bash", f"/org/freedesktop/DBus {introspect}")
      p43_asked("object-other", "/org/example/P43", "sandbox-dbus-remembered-bash", f"/org/example/P43 {introspect}")
    '';

    rememberedScript = ''
      # A call answered from the cached verdict or from a remembered rule
      # leaves the sandbox running. The approved first call freezes the scope
      # while it pends; the repeat must not add to the scope's frozen time.
      remembered.wait_for_unit("agent-sandbox-policy.service")
      remembered.wait_until_succeeds("test -S /run/user/1000/bus")
      pending_cmd = "runuser -u sandbox -- agent-sandbox-approve pending"

      def frozen_usec(scope_path):
          return int(remembered.succeed(f"awk '$1 == \"frozen_usec\" {{print $2}}' /sys/fs/cgroup{scope_path}/cgroup.stat.local").strip())

      def repeated_call(tag, member, pause, scope, args="", shown=""):
          call = f"dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.{member} {args} >/dev/null"
          script = f": marker-{tag}; {call} && echo first-done && sleep {pause} && {call} && echo second-done; exec sleep 3600"
          out = f"/tmp/{tag}.out"
          inner = f"cd /home/user && {shlex.join(['sandbox-dbus-remembered-bash', '-c', script])}"
          detached = f"nohup runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sh -c {shlex.quote(inner)} </dev/null >{out} 2>&1 &"
          remembered.succeed(command("sh", "-c", detached))
          try:
              # The pending line names the arguments the call acts on.
              remembered.wait_until_succeeds(f"{pending_cmd} | grep -F {member} | grep -F -q -e {shlex.quote(shown)}", timeout=60)
          except Exception:
              print(remembered.execute(f"{pending_cmd}; echo ---; cat {out}; echo ---; ps aux | grep -E 'dbus-send|marker'")[1])
              raise
          pending_id = remembered.succeed(f"{pending_cmd} | grep -F {member} | head -1 | cut -f1").strip()
          remembered.succeed(command("runuser", "-u", "sandbox", "--", "agent-sandbox-approve", "approve", pending_id, scope))
          # The scope's frozen time right after the approved call returns; the
          # sandbox waits `pause` before repeating the call.
          scope_path = remembered.succeed(
              f"until grep -q first-done {out}; do sleep 0.02; done; "
              f"for pid in $(pgrep -f marker-{tag}); do awk -F: '$1 == 0 {{print $3}}' /proc/$pid/cgroup; done 2>/dev/null | grep agent-sandbox | head -1",
              timeout=60,
          ).strip()
          assert scope_path, "sandbox scope not found"
          before = frozen_usec(scope_path)
          assert before > 0, f"approved call never froze {scope_path}"
          remembered.wait_until_succeeds(f"grep -q second-done {out}", timeout=60)
          after = frozen_usec(scope_path)
          assert after == before, f"repeat froze {scope_path}: {before} -> {after}"
          remembered.succeed("pkill -f '^sleep 3600$'")

      # Approved once: the repeat inside the verdict cache's two-second window
      # is answered from the cache.
      repeated_call("cache-once", "NameHasOwner", "0.5", "once", args="string:org.example.Shown", shown="org.example.Shown")
      # Approved at project_package scope: the repeat, after the cache window,
      # is answered by the remembered rule.
      repeated_call("rule-remembered", "ListActivatableNames", "3", "project_package")
    '';

    secretPromptsScript = ''
      # Secret prompts answered in the dialog, approve and deny at every scope.
      ALPHA, BETA = "sandbox-ask-alpha", "sandbox-ask-beta"

      def p46_item(name):
          return host_secret_client("create", "/org/freedesktop/secrets/aliases/default", name, f"value-{name}", "false", f"service={name}")

      def p46_get(package, project, item):
          return ask_run(package, project, f"secret-client get-secret {item} 2>&1")

      def p46_outcome(output, name, allowed):
          if allowed:
              assert f"value-{name}" in output.split(), output
          else:
              assert "org.freedesktop.DBus.Error.AccessDenied" in output and f"value-{name}" not in output, output

      def p46_asked(name, package, project, item):
          before = dialog_count(ask, f"service={name}")
          queue_answer(ask, f"service={name}", reply("cancel"))
          p46_outcome(p46_get(package, project, item), name, False)
          assert dialog_count(ask, f"service={name}") == before + 1, (name, package, project)

      def p46_silent(name, package, project, item, allowed):
          before = dialog_count(ask, f"service={name}")
          p46_outcome(p46_get(package, project, item), name, allowed)
          assert dialog_count(ask, f"service={name}") == before, (name, package, project)

      # The prompt names the directory the caller is in, not the launch one.
      item = p46_item("p46-cwd")
      queue_answer(ask, "service=p46-cwd", reply("cancel"))
      ask.succeed(command("runuser", "-u", "sandbox", "--", "mkdir", "-p", "/home/user/p46-cwd/moved"))
      ask_run(ALPHA, "p46-cwd", f"cd moved && secret-client get-secret {item} 2>&1")
      request = ask.succeed("grep -F service=p46-cwd /tmp/dialog-stub.log | grep -F -v ' verdict '")
      assert "/home/user/p46-cwd/moved" in request, request

      # once: the answer is spent by the request it was given for.
      for action in ("allow", "deny"):
          name = f"p46-once-{action}"
          item = p46_item(name)
          queue_answer(ask, f"service={name}", reply(action, "once"))
          p46_outcome(p46_get(ALPHA, name, item), name, action == "allow")
          assert dialog_count(ask, f"service={name}") == 1
          p46_asked(name, ALPHA, name, item)

      # session: covers the sandbox it was given in and no other.
      for action in ("allow", "deny"):
          name = f"p46-session-{action}"
          item = p46_item(name)
          queue_answer(ask, f"service={name}", reply(action, "session"))
          output = ask_run(ALPHA, name, f"secret-client get-secret {item} 2>&1; echo ---; sleep 3; secret-client get-secret {item} 2>&1")
          for part in output.split("---\n"):
              p46_outcome(part, name, action == "allow")
          assert dialog_count(ask, f"service={name}") == 1
          p46_asked(name, ALPHA, name, item)

      # Persisted scopes: who the saved rule reaches, and who is still asked.
      # P is the project the answer was given in.
      reach = {
          "project_package": ([(ALPHA, "P")], [(BETA, "P"), (ALPHA, "Q")]),
          "project": ([(BETA, "P")], [(ALPHA, "Q")]),
          "global_package": ([(ALPHA, "Q")], [(BETA, "Q")]),
          "global": ([(BETA, "Q")], []),
      }
      for scope, (silent, asked) in reach.items():
          for action in ("allow", "deny"):
              name = f"p46-{scope}-{action}"
              item = p46_item(name)
              projects = {"P": f"{name}-p", "Q": f"{name}-q"}
              queue_answer(ask, f"service={name}", reply(action, scope))
              p46_outcome(p46_get(ALPHA, projects["P"], item), name, action == "allow")
              assert dialog_count(ask, f"service={name}") == 1
              for package, project in silent:
                  p46_silent(name, package, projects[project], item, action == "allow")
              for package, project in asked:
                  p46_asked(name, package, projects[project], item)

      # An edited target is checked against the request: one that misses it,
      # and a host rule that names nothing, are refused. A covering pattern is
      # saved and applies to what it matches.
      edit_a, edit_b, other = p46_item("p46-edit-a"), p46_item("p46-edit-b"), p46_item("p46-other")
      queue_answer(
          ask,
          "service=p46-edit-a",
          reply("allow", "project_package", mode="custom", attributes="service=p46-nomatch"),
          reply("allow", "project_package", mode="custom", attributes="<any>"),
          reply("allow", "project_package", mode="custom", attributes="service=p46-edit-*"),
      )
      verdicts_before = int(ask.succeed("grep -c ' verdict ' /tmp/dialog-stub.log"))
      p46_outcome(p46_get(ALPHA, "p46-edit", edit_a), "p46-edit-a", True)
      verdicts = [json.loads(line.split(" verdict ")[1]) for line in ask.succeed("grep ' verdict ' /tmp/dialog-stub.log").splitlines()[verdicts_before:]]
      assert [verdict["valid"] for verdict in verdicts] == [False, False, True], verdicts
      assert all("does not match" in verdict["error"] for verdict in verdicts[:2]), verdicts
      p46_silent("p46-edit-b", ALPHA, "p46-edit", edit_b, True)
      p46_asked("p46-other", ALPHA, "p46-edit", other)

      # An unanswered prompt denies, and saves nothing.
      silent_item = p46_item("p46-unanswered")
      p46_outcome(p46_get(ALPHA, "p46-unanswered", silent_item), "p46-unanswered", False)
      assert dialog_count(ask, "service=p46-unanswered") == 1
      p46_asked("p46-unanswered", ALPHA, "p46-unanswered", silent_item)
    '';

    secretsBatchScript = ''
      # A GetSecrets batch is all or nothing, and Properties.Set can neither
      # forge nor drop the package tag.
      p45_own = pkg_secret_client("sandbox-secrets-alpha", "create", "/org/freedesktop/secrets/aliases/default", "P45 Alpha", "p45-alpha-secret", "false", "service=p45-alpha")
      p45_beta = pkg_secret_client("sandbox-secrets-beta", "create", "/org/freedesktop/secrets/aliases/default", "P45 Beta", "p45-beta-secret", "false", "service=p45-beta")
      p45_shared = search("sandbox-secrets-alpha", "service=shared-gh")[0]
      p45_private = search("sandbox-secrets-alpha", "service=private-vault")[0]

      p45_batch = json.loads(pkg_secret_client("sandbox-secrets-alpha", "get-secrets", p45_own, p45_shared))
      assert p45_batch == {p45_own: "p45-alpha-secret", p45_shared: "host-shared-gh-token"}, p45_batch
      for forbidden in (p45_private, p45_beta):
          expect_denied("sandbox-secrets-alpha", "get-secrets", p45_own, forbidden)

      def p45_attrs(item):
          return json.loads(host_secret_client("get-attrs", item))

      p45_tag = p45_attrs(p45_own)["agent-sandbox:package"]
      p45_forged = "agent-sandbox:package=sandbox-secrets-beta"
      expect_denied("sandbox-secrets-alpha", "set-attrs", p45_own, "service=p45-alpha", p45_forged)
      expect_denied("sandbox-secrets-alpha", "create", "/org/freedesktop/secrets/aliases/default", "P45 Forged", "p45-forged", "false", "service=p45-forged", p45_forged)
      assert p45_attrs(p45_own) == {"service": "p45-alpha", "agent-sandbox:package": p45_tag}
      assert json.loads(host_secret_client("search", "service=p45-forged")) == []

      # An update without the tag is applied and the tag stays.
      pkg_secret_client("sandbox-secrets-alpha", "set-attrs", p45_own, "service=p45-renamed")
      assert p45_attrs(p45_own) == {"service": "p45-renamed", "agent-sandbox:package": p45_tag}
      assert search("sandbox-secrets-beta", "service=p45-renamed") == []
      expect_denied("sandbox-secrets-beta", "get-secret", p45_own)

      # A read-only host item cannot be retagged into a partition.
      p45_host_attrs = p45_attrs(p45_shared)
      expect_denied("sandbox-secrets-alpha", "set-attrs", p45_shared, "service=p45-taken")
      assert p45_attrs(p45_shared) == p45_host_attrs
    '';

    secretsDurableScript = ''
      # Durable secrets use their own attribute so the isolation scenario's
      # alpha item on the same VM never matches these searches.
      alpha_item = pkg_secret_client("sandbox-secrets-alpha", "create", "/org/freedesktop/secrets/aliases/default", "Alpha API Token", "alpha-only-secret", "false", "service=alpha-durable")

      # 3. Durable host secret access across deletions and service restarts that
      #    renumber sequential integer item object paths.
      shared_v1 = search("sandbox-secrets-alpha", "service=shared-gh")
      assert len(shared_v1) == 1, shared_v1
      assert get_secret("sandbox-secrets-alpha", shared_v1[0]) == "host-shared-gh-token"

      # Unapproved host secret is denied for alpha, and shared-gh is denied for beta.
      private_v1 = search("sandbox-secrets-alpha", "service=private-vault")
      assert len(private_v1) == 1, private_v1
      expect_denied("sandbox-secrets-alpha", "get-secret", private_v1[0])
      expect_denied("sandbox-secrets-beta", "get-secret", shared_v1[0])

      # Delete a host item on the host bus and restart the Secret Service peer so
      # every surviving item receives a new sequential numeric object path and the
      # daemon acquires a new unique bus name.
      disposable = json.loads(host_secret_client("search", "service=disposable"))
      assert len(disposable) == 1, disposable
      host_secret_client("delete", disposable[0])

      dbus.succeed("systemctl restart agent-sandbox-vm-secrets-peer.service")
      dbus.wait_for_unit("agent-sandbox-vm-secrets-peer.service")
      wait_for_secrets_owner()

      shared_v2 = search("sandbox-secrets-alpha", "service=shared-gh")
      assert len(shared_v2) == 1, shared_v2
      assert shared_v2[0] != shared_v1[0], f"expected numeric item path to renumber across restart: {shared_v1[0]} == {shared_v2[0]}"
      assert get_secret("sandbox-secrets-alpha", shared_v2[0]) == "host-shared-gh-token"

      # Unapproved host secret remains denied after renumbering.
      private_v2 = search("sandbox-secrets-alpha", "service=private-vault")
      assert len(private_v2) == 1 and private_v2[0] != private_v1[0], (private_v1, private_v2)
      expect_denied("sandbox-secrets-alpha", "get-secret", private_v2[0])

      # Alpha's own package secret survives renumbering and remains hidden from beta.
      alpha_v2 = search("sandbox-secrets-alpha", "service=alpha-durable")
      assert len(alpha_v2) == 1 and alpha_v2[0] != alpha_item, (alpha_item, alpha_v2)
      assert get_secret("sandbox-secrets-alpha", alpha_v2[0]) == "alpha-only-secret"
      assert search("sandbox-secrets-beta", "service=alpha-durable") == []
      expect_denied("sandbox-secrets-beta", "get-secret", alpha_v2[0])
    '';

    secretsHelpers = node: ''
      import json

      def wait_for_secrets_owner():
          ${node}.wait_until_succeeds(
              command("runuser", "-u", "sandbox", "--", *session_wrapper, "dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.GetNameOwner", "string:org.freedesktop.secrets"),
              timeout=30,
          )

      def host_secret_client(*args):
          return sandbox_command(${node}, ["${secretClient}/bin/secret-client", *args], wrapper=session_wrapper).strip()

      def pkg_secret_client(package, *args):
          return sandbox_shell(${node}, package, command("secret-client", *args), wrapper=session_wrapper).strip()

      def search(pkg, q):
          return json.loads(pkg_secret_client(pkg, "search", q))

      def get_secret(pkg, p):
          return pkg_secret_client(pkg, "get-secret", p)

      def expect_denied(pkg, *args):
          pkg_secret_client(pkg, "expect-error", "org.freedesktop.DBus.Error.AccessDenied", *args)

      ${node}.wait_for_unit("agent-sandbox-vm-secrets-peer.service")
      wait_for_secrets_owner()
    '';

    secretsIsolationScript = ''
      # 1. Own-package store/retrieve and strict cross-package isolation.
      alpha_item = pkg_secret_client("sandbox-secrets-alpha", "create", "/org/freedesktop/secrets/aliases/default", "Alpha API Token", "alpha-only-secret", "false", "service=alpha-api")
      assert alpha_item.startswith("/org/freedesktop/secrets/collection/kdewallet/"), alpha_item
      alpha_search = search("sandbox-secrets-alpha", "service=alpha-api")
      assert alpha_search == [alpha_item], f"expected alpha to find own item, got {alpha_search}"
      assert get_secret("sandbox-secrets-alpha", alpha_item) == "alpha-only-secret"

      # Second package cannot discover alpha's item via SearchItems or Collection.Items.
      beta_search = search("sandbox-secrets-beta", "service=alpha-api")
      assert beta_search == [], f"beta must not discover alpha's secret: {beta_search}"
      beta_coll_items = json.loads(pkg_secret_client("sandbox-secrets-beta", "collection-items", "/org/freedesktop/secrets/collection/kdewallet"))
      assert alpha_item not in beta_coll_items, f"alpha item leaked into beta Collection.Items: {beta_coll_items}"

      # Neither a serial the client reuses nor the daemon's other bus name, which
      # a D-Bus rule allows, gets beta an unfiltered search.
      reused = json.loads(pkg_secret_client("sandbox-secrets-beta", "reused-serial-search", "service=alpha-api"))
      assert reused == [], f"a reused serial revealed alpha's secret to beta: {reused}"
      expect_denied("sandbox-secrets-beta", "alias-search", "service=alpha-api")

      # Second package cannot directly read, modify, relabel, or delete alpha's item.
      for args in (
          ("get-secret", alpha_item),
          ("set-secret", alpha_item, "beta-hijack"),
          ("set-label", alpha_item, "Hijacked Label"),
          ("delete", alpha_item),
      ):
          expect_denied("sandbox-secrets-beta", *args)
      assert get_secret("sandbox-secrets-alpha", alpha_item) == "alpha-only-secret"
      assert json.loads(pkg_secret_client("sandbox-secrets-alpha", "unlock", alpha_item)) == [alpha_item]

      # 2. Package-first shadowing: CreateItem(..., replace=true) with identical
      #    client attributes to an existing host secret leaves the host secret
      #    untouched and SearchItems orders the package secret ahead of the host secret.
      host_shadow_paths = json.loads(host_secret_client("search", "service=shadow-me"))
      assert len(host_shadow_paths) == 1, host_shadow_paths
      host_shadow_path = host_shadow_paths[0]
      assert host_secret_client("get-secret", host_shadow_path) == "host-shadow-original"

      alpha_shadow_path = pkg_secret_client("sandbox-secrets-alpha", "create", "/org/freedesktop/secrets/aliases/default", "Alpha Shadow Secret", "alpha-shadow-value", "true", "service=shadow-me")
      assert alpha_shadow_path != host_shadow_path, "CreateItem(replace=true) must not overwrite host item"
      assert host_secret_client("get-secret", host_shadow_path) == "host-shadow-original"
      host_shadow_attrs = json.loads(host_secret_client("get-attrs", host_shadow_path))
      assert "agent-sandbox:package" not in host_shadow_attrs, host_shadow_attrs

      alpha_shadow_search = search("sandbox-secrets-alpha", "service=shadow-me")
      assert alpha_shadow_search == [alpha_shadow_path, host_shadow_path], f"expected package secret ahead of host secret, got {alpha_shadow_search}"
      assert get_secret("sandbox-secrets-alpha", alpha_shadow_search[0]) == "alpha-shadow-value"
    '';

    sessionAnswersScript = ''
      # A session answer to a D-Bus prompt holds for that sandbox alone.
      def p24_calls(member):
          call = f"dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.{member} 2>&1"
          return f"{call}; echo ---; sleep 3; {call}"

      def p24_call(package, member):
          return ask_run(package, "p24", f"dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.{member} 2>&1")

      queue_answer(ask, "member: GetId", reply("allow", "session"))
      output = ask_run("sandbox-ask-alpha", "p24", p24_calls("GetId"))
      assert output.count("method return") == 2, output
      assert dialog_count(ask, "member: GetId") == 1
      for count, package in enumerate(("sandbox-ask-alpha", "sandbox-ask-beta"), start=2):
          queue_answer(ask, "member: GetId", reply("cancel"))
          output = p24_call(package, "GetId")
          assert "blocked by agent-sandbox policy" in output, output
          assert dialog_count(ask, "member: GetId") == count

      queue_answer(ask, "member: ListActivatableNames", reply("deny", "session"))
      output = ask_run("sandbox-ask-alpha", "p24", p24_calls("ListActivatableNames"))
      assert output.count("blocked by agent-sandbox policy") == 2, output
      assert dialog_count(ask, "member: ListActivatableNames") == 1
      queue_answer(ask, "member: ListActivatableNames", reply("allow", "once"))
      output = p24_call("sandbox-ask-alpha", "ListActivatableNames")
      assert "method return" in output, output
      assert dialog_count(ask, "member: ListActivatableNames") == 2
    '';

    signalsScript = ''
      # A subscribed sandbox gets the signals a rule allows and no others,
      # broadcast or addressed to its connection.
      dbus.wait_for_unit("agent-sandbox-policy.service")
      p44_script = "exec ${signalSubscriber}"
      p44_inner = f"cd /home/user && {shlex.join(['sandbox-dbus-bash', '-c', p44_script])}"
      dbus.succeed(command("sh", "-c", f"nohup runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sh -c {shlex.quote(p44_inner)} </dev/null >/tmp/p44.out 2>&1 &"))
      dbus.wait_until_succeeds("grep -q '^subscribed ' /tmp/p44.out", timeout=60)
      p44_name = dbus.succeed("sed -n 's/^subscribed //p' /tmp/p44.out").strip()
      dbus.succeed(command(
          "runuser", "-u", "sandbox", "--", *session_wrapper, "${signalEmitter}",
          ",Forbidden,broadcast", ",Allowed,broadcast",
          f"{p44_name},Forbidden,unicast", f"{p44_name},Allowed,unicast",
          ",Allowed,end",
      ))
      dbus.wait_until_succeeds("grep -q '^exit=0' /tmp/p44.out", timeout=60)
      p44_got = dbus.succeed("grep '^got ' /tmp/p44.out").split("\n")
      assert [line for line in p44_got if line] == ["got Allowed broadcast", "got Allowed unicast", "got Allowed end"], p44_got
    '';

    signaturesScript = ''
      # The relay forwards a body with the signature its sender gave it, both
      # ways: to a host service, and to the Secret Service, whose calls it
      # readdresses to the name's owner.
      dbus.wait_for_unit("agent-sandbox-policy.service")
      dbus.succeed(command("systemd-run", "--unit=p47-echo", "--uid=sandbox", "--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "${echoService}"))
      dbus.wait_until_succeeds(command("runuser", "-u", "sandbox", "--", *session_wrapper, "dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.GetNameOwner", "string:org.example.Echo"), timeout=30)
      p47_got = sandbox_shell(dbus, "sandbox-dbus-bash", "${echoClient}", wrapper=session_wrapper).splitlines()

      # A secret's new value is a lone struct.
      p47_item = pkg_secret_client("sandbox-secrets-alpha", "create", "/org/freedesktop/secrets/aliases/default", "P47 Alpha", "p47-old", "false", "service=p47-alpha")
      pkg_secret_client("sandbox-secrets-alpha", "set-secret", p47_item, "p47-new")
      assert get_secret("sandbox-secrets-alpha", p47_item) == "p47-new"
      assert p47_got == [f"{signature}: echoed" for signature in ("(ss)", "((ss))", "v", "ss", "(h)s", "(h)", "empty")], p47_got
      dbus.succeed("systemctl stop p47-echo.service")
    '';
  };
  dialog = import ./_dialog-answer.nix { inherit pkgs; };
  e2e = import ./_common.nix { inherit lib pkgs self; };
  # Calls the echo service with each shape of body and says which came back
  # as sent.
  echoClient = pkgs.writeScript "agent-sandbox-vm-echo-client" ''
    #!${pythonDbus}/bin/python
    import asyncio, os
    from dbus_fast import BusType, Message, Variant
    from dbus_fast.aio import MessageBus

    async def main():
        bus = await MessageBus(bus_type=BusType.SESSION, negotiate_unix_fd=True).connect()
        _, pipe = os.pipe()
        calls = [
            ("(ss)", [("a", "b")], []),
            ("((ss))", [(("a", "b"),)], []),
            ("v", [Variant("(ss)", ("a", "b"))], []),
            ("ss", ["a", "b"], []),
            ("(h)s", [(0,), "a"], [pipe]),
            ("(h)", [(0,)], [pipe]),
            ("", [], []),
        ]
        for signature, body, fds in calls:
            reply = await bus.call(Message(destination="org.example.Echo", path="/org/example/Echo", interface="org.example.Echo", member="Echo", signature=signature, body=body, unix_fds=fds))
            same = (
                (reply.error_name, reply.signature, reply.body) == (None, signature, body)
                and len(reply.unix_fds) == len(fds)
                and all(map(os.path.sameopenfile, reply.unix_fds, fds))
            )
            print(f"{signature or 'empty'}:", "echoed" if same else f"{reply.error_name} {reply.signature!r} {reply.body}", flush=True)

    asyncio.run(main())
  '';
  # Owns org.example.Echo on the host bus and answers each call with the
  # signature, body and descriptors it got.
  echoService = pkgs.writeScript "agent-sandbox-vm-echo-service" ''
    #!${pythonDbus}/bin/python
    import asyncio
    from dbus_fast import BusType, Message, MessageType
    from dbus_fast.aio import MessageBus

    async def main():
        bus = await MessageBus(bus_type=BusType.SESSION, negotiate_unix_fd=True).connect()

        def echo(message):
            if message.message_type == MessageType.METHOD_CALL and message.interface == "org.example.Echo":
                return Message.new_method_return(message, message.signature, message.body, message.unix_fds)
            return None

        bus.add_message_handler(echo)
        await bus.request_name("org.example.Echo")
        await bus.wait_for_disconnect()

    asyncio.run(main())
  '';
  mkDbusRule = comment: member: signature: extra: {
    inherit comment;

    target = {
      inherit member signature;
      destination = "org.freedesktop.DBus";
      interface = "org.freedesktop.DBus";
      messageKind = "method_call";
      objectPath = "/org/freedesktop/DBus";
    }
    // extra;
  };
  mkFs = path: {
    inherit path;
    access = "read";
  };
  mkSecretPkg =
    name: allow:
    mkBash name {
      extraPkgs = commonExtraPkgs ++ [ secretClient ];
      policy.secrets.allow = allow;
    };
  mkSock = path: access: {
    inherit access path;
    kind = "unix_socket";
  };
  pythonDbus = pkgs.python3.withPackages (ps: [ ps.dbus-fast ]);
  # Keeps the relay socket directory reachable and nscd lookups denied, so
  # the D-Bus call under test is the only prompt.
  rememberedPolicy = mkPolicy "dbus-remembered" {
    dbus = builtins.toJSON {
      allow = [
        {
          comment = "global";

          target = {
            bus = "session";
            destination = ":*";
            fd_metadata = [ ];
            interface = "org.freedesktop.DBus";
            member = "NameAcquired";
            message_kind = "signal";
            object_path = "/org/freedesktop/DBus";
            signature = "s";
          };
        }
      ];

      deny = [ ];
    };

    filesystem = builtins.toJSON {
      allow = map mkFs [
        "/etc/passwd"
        "/etc/group"
      ];

      deny = [ ];
    };

    resources = builtins.toJSON {
      allow = [
        (mkSock "/var/lib/agent-sandbox-test/dbus-runtime" "connect")
        (mkSock "/var/lib/agent-sandbox-test/dbus-runtime" "send")
      ];

      deny = [ (mkSock "/var/run/nscd/socket" "connect") ];
    };
  };
  secretClient = pkgs.writeScriptBin "secret-client" ''
    #!${pythonDbus}/bin/python
    import asyncio, json, sys
    from dbus_fast import BusType, Message, MessageType, Variant
    from dbus_fast.aio import MessageBus

    DEST, SVC = "org.freedesktop.secrets", "/org/freedesktop/secrets"
    # A second name the secrets daemon owns.
    ALIAS = "org.kde.secretservicecompat"
    IF_SVC = "org.freedesktop.Secret.Service"
    IF_ITEM = "org.freedesktop.Secret.Item"
    IF_PROPS = "org.freedesktop.DBus.Properties"

    class DbusCallError(Exception):
        def __init__(self, error_name, body):
            super().__init__(f"{error_name}: {body}")
            self.error_name, self.body = error_name, body

    def parse_attrs(pairs):
        return dict(p.split("=", 1) for p in pairs)

    async def call(bus, path, iface, member, sig="", body=None):
        msg = Message(destination=DEST, path=path, interface=iface, member=member, signature=sig, body=[] if body is None else body)
        reply = await bus.call(msg)
        if reply.message_type == MessageType.ERROR:
            raise DbusCallError(reply.error_name, reply.body)
        return reply

    async def with_session(bus, fn):
        session = (await call(bus, SVC, IF_SVC, "OpenSession", "sv", ["plain", Variant("s", "")])).body[1]
        try:
            return await fn(session)
        finally:
            await call(bus, session, "org.freedesktop.Secret.Session", "Close")

    async def run_command(bus, args):
        cmd = args[0]
        if cmd == "create":
            coll, label, text, replace, attrs = args[1], args[2], args[3], args[4].lower() == "true", parse_attrs(args[5:])
            props = {f"{IF_ITEM}.Label": Variant("s", label), f"{IF_ITEM}.Attributes": Variant("a{ss}", attrs)}
            return (
                await with_session(
                    bus,
                    lambda s: call(
                        bus,
                        coll,
                        "org.freedesktop.Secret.Collection",
                        "CreateItem",
                        "a{sv}(oayays)b",
                        [props, [s, b"", text.encode("utf-8"), "text/plain"], replace],
                    ),
                )
            ).body[0]
        if cmd == "search":
            return json.dumps((await call(bus, SVC, IF_SVC, "SearchItems", "a{ss}", [parse_attrs(args[1:])])).body[0])
        if cmd == "alias-search":
            reply = await bus.call(Message(destination=ALIAS, path=SVC, interface=IF_SVC, member="SearchItems", signature="a{ss}", body=[parse_attrs(args[1:])]))
            if reply.message_type == MessageType.ERROR:
                raise DbusCallError(reply.error_name, reply.body)
            return json.dumps(reply.body[0])
        if cmd == "reused-serial-search":
            # Two calls under one serial, the first one the bus answers itself.
            replies, both = [], asyncio.get_running_loop().create_future()

            def collect(message):
                if message.reply_serial == 4242:
                    replies.append(message)
                    if len(replies) == 2:
                        both.set_result(None)

            bus.add_message_handler(collect)
            await bus.send(Message(destination="org.freedesktop.DBus", path="/org/freedesktop/DBus", interface="org.freedesktop.DBus", member="RemoveMatch", signature="s", body=["type='signal'"], serial=4242))
            await bus.send(Message(destination=DEST, path=SVC, interface=IF_SVC, member="SearchItems", signature="a{ss}", body=[parse_attrs(args[1:])], serial=4242))
            await asyncio.wait_for(both, 30)
            found = [reply for reply in replies if reply.signature == "aoao"]
            assert len(found) == 1, [(reply.error_name, reply.signature) for reply in replies]
            return json.dumps(found[0].body[0])
        if cmd == "collection-items":
            return json.dumps((await call(bus, args[1], IF_PROPS, "Get", "ss", ["org.freedesktop.Secret.Collection", "Items"])).body[0].value)
        if cmd == "get-secret":
            reply = await with_session(bus, lambda s: call(bus, args[1], IF_ITEM, "GetSecret", "o", [s]))
            return bytes(reply.body[0][2]).decode("utf-8")
        if cmd == "set-secret":
            await with_session(bus, lambda s: call(bus, args[1], IF_ITEM, "SetSecret", "(oayays)", [[s, b"", args[2].encode("utf-8"), "text/plain"]]))
            return "ok"
        if cmd == "unlock":
            return json.dumps((await call(bus, SVC, IF_SVC, "Unlock", "ao", [args[1:]])).body[0])
        if cmd == "set-label":
            await call(bus, args[1], IF_PROPS, "Set", "ssv", [IF_ITEM, "Label", Variant("s", args[2])])
            return "ok"
        if cmd == "get-secrets":
            reply = await with_session(bus, lambda s: call(bus, SVC, IF_SVC, "GetSecrets", "aoo", [args[1:], s]))
            return json.dumps({path: bytes(secret[2]).decode("utf-8") for path, secret in reply.body[0].items()})
        if cmd == "set-attrs":
            await call(bus, args[1], IF_PROPS, "Set", "ssv", [IF_ITEM, "Attributes", Variant("a{ss}", parse_attrs(args[2:]))])
            return "ok"
        if cmd == "delete":
            await call(bus, args[1], IF_ITEM, "Delete")
            return "ok"
        if cmd == "get-attrs":
            return json.dumps((await call(bus, args[1], IF_PROPS, "Get", "ss", [IF_ITEM, "Attributes"])).body[0].value, sort_keys=True)
        raise RuntimeError(f"unknown subcommand: {cmd}")

    async def main():
        args = sys.argv[1:]
        bus = await MessageBus(bus_type=BusType.SESSION).connect()
        try:
            if args[0] == "expect-error":
                expected = args[1]
                try:
                    result = await run_command(bus, args[2:])
                except DbusCallError as exc:
                    if exc.error_name != expected:
                        print(f"expected D-Bus error {expected}, got {exc.error_name}: {exc.body}", file=sys.stderr)
                        sys.exit(1)
                    print(exc.error_name)
                    return
                print(f"expected D-Bus error {expected}, but call succeeded with: {result}", file=sys.stderr)
                sys.exit(1)
            print(await run_command(bus, args))
        finally:
            bus.disconnect()

    asyncio.run(main())
  '';
  secretServicePeer = pkgs.writeText "agent-sandbox-vm-secrets-peer.py" ''
    import asyncio, json, os, pathlib, signal, sys
    from dbus_fast import BusType, DBusError, PropertyAccess, Variant
    from dbus_fast.aio import MessageBus
    from dbus_fast.service import ServiceInterface, dbus_property, method

    SECRETS_NAME = "org.freedesktop.secrets"
    SERVICE_PATH = "/org/freedesktop/secrets"
    SESSION_PATH = "/org/freedesktop/secrets/session/s1"
    COLL_NAME = "kdewallet"
    COLL_PATH = f"/org/freedesktop/secrets/collection/{COLL_NAME}"
    DEFAULT_ALIAS_PATH = "/org/freedesktop/secrets/aliases/default"
    STATE_PATH = pathlib.Path(sys.argv[1])
    SEED_ITEMS = (
        ("Host GitHub Token", {"service": "shared-gh", "Uuid": "host-uuid-shared"}, "host-shared-gh-token"),
        ("Host Private Vault", {"service": "private-vault"}, "host-private-vault-token"),
        ("Host Shadow Original", {"service": "shadow-me"}, "host-shadow-original"),
        ("Host Disposable", {"service": "disposable"}, "host-disposable"),
    )

    class SecretStore:
        def __init__(self, bus, state_path):
            self.bus, self.state_path = bus, state_path
            self.next_id, self.items, self.item_order, self.exported = 1, {}, [], {}
            if self.state_path.exists():
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                # Simulate KWallet / oo7-daemon sequential integer renumbering on
                # every daemon restart so object paths never stay constant.
                self.next_id = max(int(data.get("next_id", 1)), 10) + 100
                for e in data.get("items", []):
                    self._add(e["label"], dict(e["attributes"]), e["value"], e.get("content_type", "text/plain"))
            else:
                for label, attrs, value in SEED_ITEMS:
                    self._add(label, dict(attrs), value, "text/plain")
            self._save()

        def _save(self):
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"next_id": self.next_id, "items": [self.items[p] for p in self.item_order if p in self.items]}), encoding="utf-8")
            tmp.replace(self.state_path)

        def _add(self, label, attributes, value, content_type):
            path = f"{COLL_PATH}/{self.next_id}"
            self.next_id += 1
            self.items[path] = {"label": label, "attributes": attributes, "value": value, "content_type": content_type}
            self.item_order.append(path)
            self.exported[path] = ItemInterface(self, path)
            self.bus.export(path, self.exported[path])
            return path

        def ordered_paths(self):
            # Deliberately return untagged host items BEFORE package-tagged
            # items so dbus-proxy must reorder package secrets first.
            live = [p for p in self.item_order if p in self.items]
            return [p for p in live if "agent-sandbox:package" not in self.items[p]["attributes"]] + [
                p for p in live if "agent-sandbox:package" in self.items[p]["attributes"]
            ]

        def search(self, query):
            return [p for p in self.ordered_paths() if all(self.items[p]["attributes"].get(k) == v for k, v in query.items())]

        def create_item(self, properties, secret, replace):
            lv = properties.get("org.freedesktop.Secret.Item.Label")
            av = properties.get("org.freedesktop.Secret.Item.Attributes")
            label = str(lv.value) if lv is not None else ""
            attrs = dict(av.value) if av is not None else {}
            value, content_type = bytes(secret[2]).decode("utf-8"), str(secret[3])
            if replace and attrs:
                # KWallet / gnome-keyring subset matching: an existing item
                # matches iff every incoming attribute exists with equal value.
                matched = next((p for p in self.ordered_paths() if all(self.items[p]["attributes"].get(k) == v for k, v in attrs.items())), None)
                if matched is not None:
                    self.items[matched] = {"label": label, "attributes": attrs, "value": value, "content_type": content_type}
                    self._save()
                    return matched
            path = self._add(label, attrs, value, content_type)
            self._save()
            return path

        def delete_item(self, path):
            if path not in self.items:
                raise DBusError("org.freedesktop.Secret.Error.NoSuchObject", f"no item {path}")
            del self.items[path]
            self.item_order = [p for p in self.item_order if p != path]
            iface = self.exported.pop(path, None)
            if iface is not None:
                self.bus.unexport(path, iface)
            self._save()

    class SessionInterface(ServiceInterface):
        def __init__(self):
            super().__init__("org.freedesktop.Secret.Session")

        @method()
        def Close(self):
            return

    class ServiceInterfaceImpl(ServiceInterface):
        def __init__(self, store):
            super().__init__("org.freedesktop.Secret.Service")
            self.store = store

        @method()
        def OpenSession(self, algorithm: "s", input_val: "v") -> "vo":
            return [Variant("s", ""), SESSION_PATH]

        @method()
        def ReadAlias(self, name: "s") -> "o":
            return COLL_PATH if name == "default" else "/"

        @method()
        def SearchItems(self, attributes: "a{ss}") -> "aoao":
            return [self.store.search(attributes), []]

        @method()
        def GetSecrets(self, items: "ao", session: "o") -> "a{o(oayays)}":
            return {p: [session, b"", self.store.items[p]["value"].encode("utf-8"), self.store.items[p]["content_type"]] for p in items if p in self.store.items}

        @method()
        def Unlock(self, objects: "ao") -> "aoo":
            return [objects, "/"]

        @dbus_property(access=PropertyAccess.READ)
        def Collections(self) -> "ao":
            return [COLL_PATH]

    class CollectionInterface(ServiceInterface):
        def __init__(self, store):
            super().__init__("org.freedesktop.Secret.Collection")
            self.store = store

        @method()
        def SearchItems(self, attributes: "a{ss}") -> "ao":
            return self.store.search(attributes)

        @method()
        def CreateItem(self, properties: "a{sv}", secret: "(oayays)", replace: "b") -> "oo":
            return [self.store.create_item(properties, secret, replace), "/"]

        @dbus_property(access=PropertyAccess.READ)
        def Items(self) -> "ao":
            return self.store.ordered_paths()

        @dbus_property(access=PropertyAccess.READWRITE)
        def Label(self) -> "s":
            return COLL_NAME

        @Label.setter
        def Label(self, value: "s"):
            return

        @dbus_property(access=PropertyAccess.READ)
        def Locked(self) -> "b":
            return False

    class ItemInterface(ServiceInterface):
        def __init__(self, store, path):
            super().__init__("org.freedesktop.Secret.Item")
            self.store, self.path = store, path

        def _entry(self):
            if self.path not in self.store.items:
                raise DBusError("org.freedesktop.Secret.Error.NoSuchObject", f"no item {self.path}")
            return self.store.items[self.path]

        @method()
        def GetSecret(self, session: "o") -> "(oayays)":
            e = self._entry()
            return [session, b"", e["value"].encode("utf-8"), e["content_type"]]

        @method()
        def SetSecret(self, secret: "(oayays)"):
            e = self._entry()
            e["value"], e["content_type"] = bytes(secret[2]).decode("utf-8"), str(secret[3])
            self.store._save()

        @method()
        def Delete(self) -> "o":
            self.store.delete_item(self.path)
            return "/"

        @dbus_property(access=PropertyAccess.READWRITE)
        def Attributes(self) -> "a{ss}":
            return dict(self._entry()["attributes"])

        @Attributes.setter
        def Attributes(self, value: "a{ss}"):
            self._entry()["attributes"] = dict(value)
            self.store._save()

        @dbus_property(access=PropertyAccess.READWRITE)
        def Label(self) -> "s":
            return self._entry()["label"]

        @Label.setter
        def Label(self, value: "s"):
            self._entry()["label"] = str(value)
            self.store._save()

        @dbus_property(access=PropertyAccess.READ)
        def Locked(self) -> "b":
            return False

    async def main():
        for _ in range(100):
            if os.path.exists("/run/user/1000/bus"):
                break
            await asyncio.sleep(0.1)
        bus = await MessageBus(bus_type=BusType.SESSION).connect()
        store = SecretStore(bus, STATE_PATH)
        for path, iface in (
            (SERVICE_PATH, ServiceInterfaceImpl(store)),
            (SESSION_PATH, SessionInterface()),
            (COLL_PATH, CollectionInterface(store)),
            (DEFAULT_ALIAS_PATH, CollectionInterface(store)),
        ):
            bus.export(path, iface)
        await bus.request_name(SECRETS_NAME)
        await bus.request_name("org.kde.secretservicecompat")
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        await stop.wait()
        bus.disconnect()

    asyncio.run(main())
  '';
  secretsPeerModule = {
    systemd.services.agent-sandbox-vm-secrets-peer = {
      description = "Mock freedesktop Secret Service peer for VM e2e test";

      after = [
        "dbus.service"
        "user@1000.service"
      ];

      wants = [ "user@1000.service" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        ExecStart = lib.escapeShellArgs [
          "${pythonDbus}/bin/python"
          secretServicePeer
          "/var/lib/agent-sandbox-secrets-peer/state.json"
        ];

        Group = "users";
        Restart = "on-failure";
        StateDirectory = "agent-sandbox-secrets-peer";
        User = "sandbox";
      };

      environment = {
        DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/user/1000/bus";
        XDG_RUNTIME_DIR = "/run/user/1000";
      };
    };
  };
  # Emits each `member=argument` as a signal from one connection, so the bus
  # sees them in this order. A leading destination makes it unicast.
  signalEmitter = pkgs.writeScript "agent-sandbox-vm-signal-emitter" ''
    #!${pythonDbus}/bin/python
    import asyncio, sys
    from dbus_fast import BusType, Message, MessageType
    from dbus_fast.aio import MessageBus

    async def main():
        bus = await MessageBus(bus_type=BusType.SESSION).connect()
        for spec in sys.argv[1:]:
            destination, member, argument = spec.split(",")
            await bus.send(Message(message_type=MessageType.SIGNAL, destination=destination or None, path="/org/example/P44", interface="org.example.P44", member=member, signature="s", body=[argument]))
        await bus.call(Message(destination="org.freedesktop.DBus", path="/org/freedesktop/DBus", interface="org.freedesktop.DBus", member="GetId"))
        bus.disconnect()

    asyncio.run(main())
  '';
  signalSubscriber = pkgs.writeScript "agent-sandbox-vm-signal-subscriber" ''
    #!${pythonDbus}/bin/python
    import asyncio
    from dbus_fast import BusType, Message, MessageType
    from dbus_fast.aio import MessageBus

    async def main():
        bus = await MessageBus(bus_type=BusType.SESSION).connect()
        done = asyncio.get_running_loop().create_future()

        def on_message(message):
            if message.message_type == MessageType.SIGNAL and message.interface == "org.example.P44":
                print("got", message.member, message.body[0], flush=True)
                if message.body[0] == "end":
                    done.set_result(None)

        bus.add_message_handler(on_message)
        await bus.call(Message(destination="org.freedesktop.DBus", path="/org/freedesktop/DBus", interface="org.freedesktop.DBus", member="AddMatch", signature="s", body=["type='signal',interface='org.example.P44'"]))
        print("subscribed", bus.unique_name, flush=True)
        await asyncio.wait_for(done, 60)
        print("exit=0", flush=True)

    asyncio.run(main())
  '';
in
{
  e2e-transport-dbus-bus = dbus.mkCheck "bus" [
    "relay"
    "secrets-isolation"
    "secrets-durable"
    "secrets-batch"
    "bus-control"
    "signals"
  ];

  e2e-transport-dbus-prompts = dbus.mkCheck "prompts" [
    "session-answers"
    "secret-prompts"
  ];

  e2e-transport-dbus-remembered = dbus.mkCheck "remembered" [
    "remembered"
    "remembered-scope"
  ];

  e2e-transport-dbus-signatures = dbus.mkCheck "signatures" [ "signatures" ];
}
