{
  lib,
  pkgs,
  ...
}:
let
  alternate = wrap {
    package = mkJoin "alternate-probe" "alternate";
    binaries = [ { name = "alternate"; } ];
  };
  argsOnly = wrap { launchHook.sandboxed = ""; };
  # Exercise the launch path without involving the filesystem broker.
  arm = pkgs.symlinkJoin {
    name = "launch-stubs";

    paths = [
      (pkgs.writeShellScriptBin "agent-sandbox-fs-arm" ''
        test "$1" = -- || exit 1
        shift
        exec "$@"
      '')
      (pkgs.writeShellScriptBin "agent-sandbox-pid-start" ''exec "$@"'')
    ];
  };
  customPrefix = wrap { unsafeAliasPrefix = "host-"; };
  default = wrap { };
  mkJoin =
    name: extra:
    pkgs.symlinkJoin {
      inherit name;
      paths = [ probe ];
      postBuild = "ln -s $out/bin/env-probe $out/bin/${extra}";
      meta.mainProgram = "env-probe";
    };
  multi = wrap {
    package = mkJoin "multi-probe" "second";

    binaries = [
      { name = "env-probe"; }
      {
        launchArgs.sandboxed = [ ];
        name = "second";
      }
    ];
  };
  nonReplacing = wrap { replaceOriginalBinary = false; };
  probe = pkgs.writeShellScriptBin "env-probe" ''
    printf '%s\n' "''${XDG_DATA_HOME-unset}" "''${OMP_TEST_OTHER-unset}" "''${GH_TOKEN-unset}" "''${LD_LIBRARY_PATH-unset}" "''${OMP_TEST_HOOK-unset}"
    if cat /proc/[0-9]*/environ 2>/dev/null | tr '\0' '\n' | grep -q '^OSC7577_TOKEN='; then
      echo token
    else
      echo no-token
    fi
    if [ "''${OMP_TEST_HOOK-unset}" != unset ]; then
      test -r "''${LD_LIBRARY_PATH%%:*}/libstdc++.so.6" || exit 24
    fi
    printf '<%s>\n' "$@"
    exit 23
  '';
  sandbox = import ../../modules/nixos/agent-sandbox/lib.nix {
    inherit lib;
  };
  # Tells the path that a makeWrapper script passes on.
  scripted = wrap {
    package =
      pkgs.runCommand "scripted-probe"
        {
          nativeBuildInputs = [ pkgs.makeWrapper ];
          passAsFile = [ "script" ];

          script = ''
            printf '%s\n' "$(tr '\0' '\n' < /proc/$$/cmdline | head -n 1)" "''${OMP_TEST_OTHER-unset}" "''${OMP_TEST_HOOK-unset}"
            printf '<%s>\n' "$@"
          '';

          meta.mainProgram = "scripted-probe";
        }
        ''
          install -D "$scriptPath" $out/share/probe
          makeWrapper ${lib.getExe pkgs.bash} $out/bin/scripted-probe --inherit-argv0 --add-flags "$out/share/probe --own"
        '';
  };
  unchanged = wrap {
    launchArgs = {
      sandboxed = [ ];
      unsandboxed = [ ];
    };

    launchHook = {
      sandboxed = "";
      unsandboxed = "";
    };
  };
  unsafeOnly = wrap {
    launchArgs.sandboxed = [ ];
    launchHook.sandboxed = "";
  };
  wrap =
    extra:
    let
      defaults = {
        package = probe;

        commonPkgs = [
          pkgs.coreutils
          pkgs.gnugrep
        ];

        fsArmPkg = arm;

        launchArgs = {
          sandboxed = [
            "--fixed"
            "two fixed words"
            ""
            "*"
            "it's $OMP_TEST_OTHER; $(exit 99)"
          ];

          unsandboxed = [ "--host-only" ];
        };

        launchHook = {
          sandboxed = ''
            unset XDG_DATA_HOME
            export LD_LIBRARY_PATH="${
              lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ]
            }''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            export OMP_TEST_HOOK="$(printf '%s' "it's $OMP_TEST_OTHER")"
          '';

          unsandboxed = "export OMP_TEST_OTHER=host-only";
        };
      };
    in
    sandbox.mkWrapPackage pkgs (
      defaults
      // extra
      // {
        launchArgs = defaults.launchArgs // (extra.launchArgs or { });
        launchHook = defaults.launchHook // (extra.launchHook or { });
      }
    );
in
pkgs.testers.runNixOSTest {
  name = "package-environment";

  nodes.machine = {
    users.users.tester = {
      isNormalUser = true;
      uid = 1000;
    };

    virtualisation.memorySize = 1024;
  };

  testScript = ''
    import shlex

    start_all()
    machine.wait_for_unit("multi-user.target")

    def check(binary, xdg, token, *, inherited=True, hooked=True, fixed=True, unsafe=False, sandboxed=None):
        sandboxed = not unsafe if sandboxed is None else sandboxed
        env = ["env", "OMP_TEST_OTHER=preserved", "GH_TOKEN=test-credential", "OSC7577_TOKEN=terminal-token"]
        if inherited:
            env += ["XDG_DATA_HOME=/home/tester/data with spaces", "LD_LIBRARY_PATH=/custom/library path"]
        command = shlex.join(["runuser", "-u", "tester", "--", *env, binary, "two words", "", "*"])
        status, output = machine.execute(command)
        assert status == 23, (binary, status, output)
        library_path = "${lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ]}" if hooked else ""
        if inherited:
            library_path += (":" if library_path else "") + "/custom/library path"
        args = ["<--fixed>", "<two fixed words>", "<>", "<*>", "<it's $OMP_TEST_OTHER; $(exit 99)>"] if fixed else []
        if unsafe:
            args = ["<--host-only>"]
        assert output.splitlines() == [xdg, "host-only" if unsafe else "preserved", token, library_path or "unset", "it's preserved" if hooked else "unset", "no-token" if sandboxed else "token", *args, "<two words>", "<>", "<*>"], (binary, output)

    check("${default}/bin/env-probe", "unset", "test-credential")
    check("${default}/bin/sandboxed-env-probe", "unset", "test-credential")
    check("${default}/bin/unsafe-env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, unsafe=True)
    check("${default}/bin/env-probe", "unset", "test-credential", inherited=False)

    check("${argsOnly}/bin/env-probe", "/home/tester/data with spaces", "test-credential", hooked=False)
    check("${argsOnly}/bin/unsafe-env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, unsafe=True)
    check("${unchanged}/bin/env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, fixed=False)
    check("${unchanged}/bin/unsafe-env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, fixed=False, sandboxed=False)
    check("${unsafeOnly}/bin/env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, fixed=False)
    check("${unsafeOnly}/bin/unsafe-env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, unsafe=True)
    check("${nonReplacing}/bin/env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, unsafe=True)
    check("${nonReplacing}/bin/sandboxed-env-probe", "unset", "test-credential")
    check("${alternate}/bin/alternate", "unset", "test-credential")
    check("${alternate}/bin/unsafe-alternate", "/home/tester/data with spaces", "test-credential", hooked=False, unsafe=True)
    check("${customPrefix}/bin/env-probe", "unset", "test-credential")
    check("${customPrefix}/bin/host-env-probe", "/home/tester/data with spaces", "test-credential", hooked=False, unsafe=True)
    check("${multi}/bin/env-probe", "unset", "test-credential")
    def scripted(binary, *expected):
        output = machine.succeed(shlex.join(["runuser", "-u", "tester", "--", "env", "OMP_TEST_OTHER=preserved", binary, "two words", ""]))
        assert output.splitlines() == [*expected, "<two words>", "<>"], (binary, output)

    machine.succeed("ln -s ${scripted}/bin/unsafe-scripted-probe /run/alias")
    scripted("/run/alias", "/run/alias", "host-only", "unset", "<--own>", "<--host-only>")
    fixed = ["<--fixed>", "<two fixed words>", "<>", "<*>", "<it's $OMP_TEST_OTHER; $(exit 99)>"]
    path = machine.succeed("runuser -u tester -- env OMP_TEST_OTHER=preserved ${scripted}/bin/scripted-probe").splitlines()[0]
    assert path.endswith("/bin/scripted-probe"), path
    scripted("${scripted}/bin/scripted-probe", path, "preserved", "it's preserved", "<--own>", *fixed)

    check("${multi}/bin/second", "unset", "test-credential", fixed=False)
  '';
}
