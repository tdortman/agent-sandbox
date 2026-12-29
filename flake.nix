{
  description = "Policy stack and NixOS module for sandboxing programs";

  outputs =
    {
      nixpkgs,
      pedantix,
      rust-overlay,
      self,
      treefmt-nix,
    }:
    let
      inherit (nixpkgs) lib;
      forAllSystems = lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      homeModule = ./nix/home.nix;
      mkChecks =
        pkgs:
        let
          checkArgs = {
            inherit lib pkgs self;
          };
          e2eChecks = lib.concatMapAttrs (
            name: type:
            let
              sub = ./nix/checks/e2e + "/${name}";
            in
            if lib.hasPrefix "_" name then
              { }
            else if
              (type == "regular" && lib.hasSuffix ".nix" name)
              || (type == "directory" && builtins.pathExists (sub + "/default.nix"))
            then
              import sub checkArgs
            else
              { }
          ) (builtins.readDir ./nix/checks/e2e);
          unitChecks = lib.concatMapAttrs (
            name: type:
            let
              sub = ./nix/checks + "/${name}";
            in
            if lib.hasPrefix "_" name then
              { }
            else if type == "regular" && lib.hasSuffix ".nix" name then
              { ${lib.removeSuffix ".nix" name} = import sub checkArgs; }
            else if type == "directory" && builtins.pathExists (sub + "/default.nix") then
              { ${name} = import sub checkArgs; }
            else
              { }
          ) (builtins.readDir ./nix/checks);
        in
        unitChecks
        // e2eChecks
        // {
          formatting = (mkTreefmt pkgs).config.build.check self;
        };
      mkPackages =
        pkgs:
        let
          agent-sandbox = pkgs.callPackage ./nix/packages/agent-sandbox { inherit self; };
          agent-sandbox-timens = pkgs.callPackage ./nix/packages/agent-sandbox-timens { };
        in
        {
          inherit agent-sandbox agent-sandbox-timens;
          default = agent-sandbox;
        };
      mkTreefmt =
        pkgs:
        treefmt-nix.lib.evalModule pkgs {
          imports = [ pedantix.treefmtModules.default ];

          programs = {
            pedantix = {
              enable = true;

              settings = {
                attrs = {
                  blank-lines = 1;
                  blank-lines-mode = "multiline";
                  flatten = true;
                  merge = true;
                  name-style = "identifier";
                };

                formatter = "nixfmt";
                inherit-placement = "front";
                inherits.name-style = "identifier";
                lets.name-style = "identifier";
                lists.sort = false;
              };
            };

            # rustfmt.toml uses unstable options, so format with the nightly toolchain the build uses.
            rustfmt = {
              enable = true;
              package = (import ./nix/lib/rust-toolchain.nix { inherit pkgs; }).toolchain;
            };
          };

          projectRootFile = "flake.nix";
        };
      nixosModule = {
        imports = [
          ./nix/nixos
          (
            { pkgs, ... }:
            {
              _module.args.agentSandboxPkg =
                lib.mkDefault
                  self.packages.${pkgs.stdenv.hostPlatform.system}.agent-sandbox;
            }
          )
        ];

        key = "agent-sandbox";
      };
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
    in
    {
      checks = forAllSystems (system: mkChecks (pkgsFor system));

      devShells = forAllSystems (system: {
        default = import ./nix/shell.nix {
          inherit lib;
          pkgs = pkgsFor system;
        };
      });

      formatter = forAllSystems (system: (mkTreefmt (pkgsFor system)).config.build.wrapper);

      homeModules = {
        agent-sandbox = homeModule;
        default = homeModule;
      };

      nixosModules = {
        agent-sandbox = nixosModule;
        default = nixosModule;
      };

      overlays.default = final: _: {
        inherit (self.packages.${final.stdenv.hostPlatform.system}) agent-sandbox agent-sandbox-timens;
      };

      packages = forAllSystems (system: mkPackages (pkgsFor system));
    };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    pedantix = {
      inputs = {
        nixpkgs.follows = "nixpkgs";
        treefmt-nix.follows = "treefmt-nix";
      };

      url = "github:swarsel/pedantix";
    };

    rust-overlay = {
      inputs.nixpkgs.follows = "nixpkgs";
      url = "github:oxalica/rust-overlay";
    };

    treefmt-nix = {
      inputs.nixpkgs.follows = "nixpkgs";
      url = "github:numtide/treefmt-nix";
    };
  };

  nixConfig = {
    extra-substituters = [ "https://agent-sandbox.cachix.org" ];

    extra-trusted-public-keys = [
      "agent-sandbox.cachix.org-1:0JF7V81BKgnzH+l5kDOMKq+/BM+fdB0SugQeMZv4xEc="
    ];
  };
}
