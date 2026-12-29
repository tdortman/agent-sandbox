{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    httpServers
    mkBash
    module
    tlsFixture
    ;
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };
in
{
  e2e-approval-http = pkgs.testers.runNixOSTest (_: {
    name = "e2e-approval-http";

    nodes.approval =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate (httpServers [ { port = 8008; } ]) {
          imports = [ module ];

          agent-sandbox = {
            enable = true;

            network = {
              enable = true;

              # Raw TCP echo for the passthrough happy path: the proxy
              # sniffs non-HTTP bytes and splices after this rule allows.
              declarativeAllow = [
                {
                  host = "169.254.100.1";
                  port = 18084;
                }
              ];

              dnsForwardTarget = "169.254.100.1:5353";

              httpProxy = {
                enable = true;
                caCertificateFile = "${tlsFixture}/ca-cert.pem";
                caPrivateKeyFile = "${tlsFixture}/ca-key.pem";
                upstreamAllowCidrs = [ "169.254.100.1/32" ];
              };
            };

            packages = [
              (mkBash "sandbox-approve-bash" {
                extraPkgs = commonExtraPkgs ++ [ pkgs.curl ];
              })
              (mkBash "sandbox-approve-other-bash" {
                extraPkgs = commonExtraPkgs ++ [ pkgs.curl ];
              })
            ];

            # Pending requests are recorded but no UI is spawned; the
            # scenario resolves them with agent-sandbox-approve.
            policy = {
              filesystem.declarativeAllow = e2e.allFiles;
              uiBackend = "none";
            };
          };

          networking.firewall.interfaces.asbx-test-host.allowedTCPPorts = [
            8008
            18084
            18085
          ];

          systemd.services = {
            agent-sandbox-vm-dns = {
              after = [ "agent-sandbox-netns.service" ];
              requires = [ "agent-sandbox-netns.service" ];
              wantedBy = [ "multi-user.target" ];

              serviceConfig = {
                ExecStart = lib.escapeShellArgs [
                  "${pkgs.dnsmasq}/bin/dnsmasq"
                  "--keep-in-foreground"
                  "--no-resolv"
                  "--no-hosts"
                  "--bind-interfaces"
                  "--listen-address=169.254.100.1"
                  "--port=5353"
                  "--user=sandbox"
                ];

                Restart = "on-failure";
              };
            };
          }
          // lib.listToAttrs (
            map
              (
                port:
                lib.nameValuePair "agent-sandbox-vm-tcp-${toString port}" {
                  wantedBy = [ "multi-user.target" ];

                  serviceConfig = {
                    ExecStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:${toString port},fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
                    Restart = "on-failure";
                    User = "sandbox";
                  };
                }
              )
              [
                18084
                18085
              ]
          );
        }
      );

    testScript = ''
      import json
      import shlex

      ${e2e.pySandboxHelpers}

      start_all()

      for node in [approval]:
          node.wait_for_unit("multi-user.target")

      # Runtime approval flow: an unapproved URL pends, the per-package
      # approval persists a package-scoped rule, other packages stay
      # isolated, and a once-scoped deny resolves only its own request.
      for unit in ("proxy", "proxy-route", "nfq"):
          approval.wait_for_unit(f"agent-sandbox-{unit}.service", timeout=120)
      approval.wait_for_unit("agent-sandbox-policy.service")
      approval.wait_for_open_port(8008)
      approve = "runuser -u sandbox -- agent-sandbox-approve"
      approval.succeed(f"test \"$({approve} pending)\" = 'No pending approvals.'")

      approve_env = ["env", "XDG_RUNTIME_DIR=/run/user/1000", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"]
      pending_http_id = f"{approve} pending | awk -F'\\t' '$2 == \"http\" && !seen++ {{print $1}}'"
      url = "http://169.254.100.1:8008/allowed"
      pkg_policy = "/home/user/.agent-sandbox/packages/sandbox-approve-bash.json"

      def package_cmd(package, script, *, background=False):
          # The wrapper records $PWD as the project root, so the sandboxed
          # command runs from the sandbox user's home for the package rule
          # to land in a predictable project file.
          inner = f"cd /home/user && {shlex.join([package, '-c', script])}"
          if background:
              # Fully detach stdio so the test driver's shell prompt returns
              # immediately instead of waiting on the sandbox's inherited fds.
              detached = (
                  f"nohup runuser -u sandbox -- {shlex.join(approve_env)} "
                  f"sh -c {shlex.quote(inner)} </dev/null >/tmp/approve-bg.out 2>&1 &"
              )
              return command("sh", "-c", detached)
          return command("runuser", "-u", "sandbox", "--", *approve_env, "sh", "-c", inner)

      def request_pending(package):
          approval.succeed(package_cmd(package, f"curl --silent --show-error --max-time 30 {url}", background=True))
          approval.wait_until_succeeds(f"{approve} pending | grep -F -q '{url}'")

      # The first request from the package pends; approving it at
      # project_package scope lets the held connection complete.
      request_pending("sandbox-approve-bash")
      allowed_id = approval.succeed(pending_http_id).strip()
      assert "http:" in allowed_id, allowed_id
      approval.succeed(f"{approve} approve {allowed_id} project_package")
      approval.wait_until_succeeds("grep -q allowed-get /tmp/approve-bg.out")

      # The rule persists to the package-specific project file and applies
      # to later requests from the same package without a prompt.
      approval.succeed(f"test -f {pkg_policy}")
      for needle in ('"url": "http://169.254.100.1/allowed"', '"port": 8008'):
          approval.succeed(f"grep -F -q '{needle}' {pkg_policy}")
      approval.succeed(
          package_cmd("sandbox-approve-bash", f"curl --fail --silent --show-error --max-time 15 {url} | grep -q allowed-get")
      )
      approval.succeed(f"{approve} pending | grep -v -F '{url}'")

      # Another package is not covered by the rule: its request to the same
      # approved URL pends separately, and a once-scoped deny blocks only
      # that request without persisting.
      request_pending("sandbox-approve-other-bash")
      other_id = approval.succeed(pending_http_id).strip()

      # A decision naming a target of another kind is refused and leaves the
      # request pending. The policy UI sends targets; the approve CLI cannot.
      refused = json.dumps({
          "op": "deny",
          "id": other_id,
          "scope": "once",
          "target": {"kind": "network_host", "host": "169.254.100.1"},
      })
      reply = approval.succeed(
          f"printf '%s\\n' {shlex.quote(refused)} | runuser -u sandbox -- "
          "${pkgs.socat}/bin/socat -t 10 - UNIX-CONNECT:/run/agent-sandbox/policy.sock"
      )
      assert "invalid approval target" in reply, reply
      approval.succeed(f"{approve} pending | grep -F -q '{other_id}'")

      approval.succeed(f"{approve} deny {other_id} once")
      approval.wait_until_succeeds("grep -F -q 'blocked by agent-sandbox policy' /tmp/approve-bg.out")

      # The once deny did not persist: the same request pends again.
      request_pending("sandbox-approve-other-bash")
    '';
  });
}
