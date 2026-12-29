{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    installHomePolicy
    installPolicy
    mkBash
    module
    packageExtension
    packagePolicy
    ;
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };
in
{
  e2e-filesystem-package = pkgs.testers.runNixOSTest (_: {
    name = "e2e-filesystem-package";

    nodes.package =
      _:
      lib.recursiveUpdate baseNode (
        lib.recursiveUpdate (installPolicy packagePolicy) (
          lib.recursiveUpdate
            (installHomePolicy "pkg-extension" {
              content = packageExtension;
              path = "/home/user/agent-sandbox-pkg-link-target/extension.json";
              symlink = "/home/user/.config/agent-sandbox/packages/sandbox-pkg-allowed-bash.json";
            })
            {
              imports = [ module ];

              agent-sandbox = {
                enable = true;

                packages = [
                  (mkBash "sandbox-pkg-allowed-bash" {
                    extraPkgs = commonExtraPkgs;

                    policy.filesystem = {
                      allow = [
                        {
                          access = "read";
                          path = "/var/lib/agent-sandbox-test/pkg-allowed-marker";
                        }
                      ];

                      deny = [
                        {
                          access = "all";
                          path = "/var/lib/agent-sandbox-test/pkg-denied-marker";
                        }
                      ];
                    };
                  })

                  (mkBash "sandbox-pkg-other-bash" {
                    extraPkgs = commonExtraPkgs;

                    policy.filesystem.deny = [
                      {
                        access = "all";
                        path = "/var/lib/agent-sandbox-test/pkg-global-marker";
                      }
                    ];
                  })
                ];

                policy = {
                  interactiveApproval = false;
                  uiBackend = "none";
                };
              };
            }
        )
      );

    testScript = ''
      import shlex

      ${e2e.pySandboxHelpers}

      start_all()

      for node in [package]:
          node.wait_for_unit("multi-user.target")

      # Per-package policy: declarative base files, the user-writable home
      # extension (symlinked), deny-wins, cross-package isolation, and
      # in-sandbox read/write protection of the policy files.
      package.wait_for_unit("agent-sandbox-policy.service")
      package.succeed(
          "test -f /etc/agent-sandbox/packages/sandbox-pkg-allowed-bash.json && test -f /etc/agent-sandbox/packages/sandbox-pkg-other-bash.json"
      )
      # Declared base allow and deny apply without a prompt.
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "grep -q pkg-allowed-marker /var/lib/agent-sandbox-test/pkg-allowed-marker")
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "cat /var/lib/agent-sandbox-test/pkg-denied-marker >/dev/null", expect_success=False)
      # Cross-package isolation: the other package has no rule for the marker.
      sandbox_shell(package, "sandbox-pkg-other-bash", "cat /var/lib/agent-sandbox-test/pkg-allowed-marker >/dev/null", expect_success=False)
      # Deny-wins: the user policy allows the marker, the package deny shadows it.
      sandbox_shell(package, "sandbox-pkg-other-bash", "cat /var/lib/agent-sandbox-test/pkg-global-marker >/dev/null", expect_success=False)
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "grep -q pkg-global-marker /var/lib/agent-sandbox-test/pkg-global-marker")
      # The symlinked home extension is loaded and its allow applies.
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "grep -q pkg-ext-marker /var/lib/agent-sandbox-test/pkg-ext-marker")
      # The declarative base and the home extension are unreadable in-sandbox.
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "cat /etc/agent-sandbox/packages/sandbox-pkg-allowed-bash.json >/dev/null", expect_success=False)
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "cat ~/.config/agent-sandbox/packages/sandbox-pkg-allowed-bash.json >/dev/null", expect_success=False)
      # Reading through the resolved symlink target must also be denied. The
      # monitor sees the real path after the kernel resolves the link, so the
      # deny must follow the symlink to its target inode.
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "cat /home/user/agent-sandbox-pkg-link-target/extension.json >/dev/null", expect_success=False)
      # A write through the symlinked extension is blocked (ro-bound target).
      sandbox_shell(package, "sandbox-pkg-allowed-bash", "printf changed >> ~/.config/agent-sandbox/packages/sandbox-pkg-allowed-bash.json", expect_success=False)
    '';
  });
}
