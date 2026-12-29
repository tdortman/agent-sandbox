{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    installPolicy
    mkBash
    module
    resourceApprovalPolicy
    ;
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };
in
{
  e2e-approval-resource = pkgs.testers.runNixOSTest (_: {
    name = "e2e-approval-resource";

    nodes.resource-approval =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate (installPolicy resourceApprovalPolicy) {
          imports = [ module ];

          agent-sandbox = {
            enable = true;
            gates.resources.enable = true;

            packages = [
              (mkBash "sandbox-resource-approve-bash" {
                extraPkgs = commonExtraPkgs;
              })
            ];

            policy = {
              dbus.enable = false;
              uiBackend = "none";
            };
          };

          services.dbus.enable = true;

          systemd.services.agent-sandbox-vm-resource-pending-server = {
            after = [ "agent-sandbox-vm-policy.service" ];
            wantedBy = [ "multi-user.target" ];

            serviceConfig = {
              ExecStart = "${pkgs.socat}/bin/socat UNIX-LISTEN:/run/agent-sandbox-test/pending.sock,fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
              Restart = "on-failure";
              RuntimeDirectory = "agent-sandbox-test";
              User = "sandbox";
            };
          };
        }
      );

    testScript = ''
      import shlex

      ${e2e.pySandboxHelpers}

      start_all()

      for node in [resource_approval]:
          node.wait_for_unit("multi-user.target")

      # Resource pending attribution: an unlisted socket connect pends with
      # the package attributed, and a project_package approval persists the
      # rule to the package-specific project file.
      resource_approval.wait_for_unit("agent-sandbox-vm-resource-pending-server.service")
      resource_approval.succeed("test -S /run/agent-sandbox-test/pending.sock")

      def resource_bg(script):
          inner = f"cd /home/user && {shlex.join(['sandbox-resource-approve-bash', '-c', script])}"
          detached = (
              "nohup runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 "
              f"sh -c {shlex.quote(inner)} </dev/null >/tmp/resource-pending.out 2>&1 &"
          )
          return command("sh", "-c", detached)

      resource_approval.succeed(
          resource_bg("printf pending-ok | socat -T 30 - UNIX-CONNECT:/run/agent-sandbox-test/pending.sock")
      )
      approve = "runuser -u sandbox -- agent-sandbox-approve"
      resource_approval.wait_until_succeeds(f"{approve} pending | grep -F -q '/run/agent-sandbox-test/pending.sock'")
      # The pending carries the package attribution.
      resource_approval.succeed(
          f"{approve} pending | awk -F'\\t' '$2 == \"resource\" {{print $5}}' | grep -q 'sandbox-resource-approve-bash'"
      )
      pending_res_id = resource_approval.succeed(
          f"{approve} pending | awk -F'\\t' '$2 == \"resource\" && !seen++ {{print $1}}'"
      ).strip()
      resource_approval.succeed(f"{approve} approve {pending_res_id} project_package")
      resource_approval.wait_until_succeeds("grep -q pending-ok /tmp/resource-pending.out")
      resource_approval.succeed(
          "test -f /home/user/.agent-sandbox/packages/sandbox-resource-approve-bash.json"
      )
    '';
  });
}
