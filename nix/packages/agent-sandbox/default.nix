{
  lib,
  cmake,
  inputs,
  makeWrapper,
  pkgs,
  ...
}:
let
  buildInputPaths = [
    ".cargo"
    "Cargo.lock"
    "Cargo.toml"
    "crates"
    "patches"
    "scripts"
  ];
  cargoLock = {
    lockFile = "${src}/Cargo.lock";

    outputHashes = {
      "h3-quinn-0.0.10" = "sha256-Dmz2HcEkIdypr3HVG4SlSwTu+e00psQVB9SUoCsXZ7Q=";
      "seccompiler-0.5.0" = "sha256-k1TNr0GA8GeJYo1RvB/cfuvVg+tN4G7yypkVkhSq+h8=";
    };
  };
  # Checkout of the h3 repository at the revision pinned in Cargo.toml, used by
  # scripts/materialize-vendor.sh for the h3 crates.
  h3Source = pkgs.fetchgit {
    url = "https://github.com/hyperium/h3.git";
    rev = "43745ad87e95b0c035ac9c547aad467303213425";
    hash = "sha256-Dmz2HcEkIdypr3HVG4SlSwTu+e00psQVB9SUoCsXZ7Q=";
  };
  # Pristine archives of the crates patched by scripts/materialize-vendor.sh.
  # The lockfile records them as path dependencies, so cargoLock never fetches
  # them and the generated vendor directories have to be built here.
  patchedCrateArchives = [
    (pkgs.fetchurl {
      url = "https://static.crates.io/crates/rama-http-core/rama-http-core-0.4.0.crate";
      hash = "sha256-vYMlYwApeXVOYZU3oNWGGx8cjftQW3HDFMzXgbJpcyQ=";
    })
    (pkgs.fetchurl {
      url = "https://static.crates.io/crates/quinn/quinn-0.11.12.crate";
      hash = "sha256-QFHiPpGFwlWn4z71nNvKh6ItNZBS7s0i/GuQH7N9nRE=";
    })
    (pkgs.fetchurl {
      url = "https://static.crates.io/crates/quinn-proto/quinn-proto-0.11.19.crate";
      hash = "sha256-DnUMylX+TwQ5oV0LtSnallHnmZPo5yxhqJmjbUYr774=";
    })
    (pkgs.fetchurl {
      url = "https://static.crates.io/crates/rustls/rustls-0.23.46.crate";
      hash = "sha256-SOE72MDpNlxDz6XJ6PmtSdPIREkmyarIGeDk3FA8j98=";
    })
  ];
  postPatch = ''
    bash scripts/materialize-vendor.sh \
      ${lib.escapeShellArgs patchedCrateArchives} ${h3Source}
  '';
  qtDialog = pkgs.stdenv.mkDerivation {
    src = ./qt-helper;

    nativeBuildInputs = [
      cmake
      pkgs.qt6.wrapQtAppsHook
    ];

    buildInputs = [
      pkgs.kdePackages.breeze
      pkgs.kdePackages.plasma-integration
      pkgs.qt6.qtbase
    ];

    postFixup = ''
      grep -aqF '${pkgs.kdePackages.breeze}/lib/qt-6/plugins' "$out/bin/agent-sandbox-qt-dialog"
      grep -aqF '${pkgs.kdePackages.plasma-integration}/lib/qt-6/plugins' "$out/bin/agent-sandbox-qt-dialog"
    '';

    name = "agent-sandbox-qt-dialog";
  };
  rust = (import "${inputs.self}/nix/lib/rust-toolchain.nix") { inherit pkgs; };
  rustPkg = rust.rustPlatform.buildRustPackage {
    inherit (workspacePackage) version;
    inherit cargoLock postPatch src;
    pname = "agent-sandbox-rust";

    nativeBuildInputs = [
      cmake
      pkgs.gitMinimal
      pkgs.pkg-config
      rust.rustPlatform.bindgenHook
    ];

    buildInputs = [
      pkgs.aws-lc
    ];

    doCheck = true;

    nativeCheckInputs = [
      pkgs.dbus
    ];

    useNextest = true;
  };
  # Only what the build reads, so edits to checks, docs or the NixOS module
  # do not rebuild the package.
  src = builtins.path {
    filter =
      path: _type:
      builtins.elem (builtins.head (lib.splitString "/" (lib.removePrefix "${toString inputs.self}/" (toString path)))) buildInputPaths;

    name = "agent-sandbox-source";
    path = inputs.self;
  };
  supervisor =
    arch: cross:
    let
      cc = target.stdenv.cc;
      envTriple = lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] triple);
      target = if pkgs.stdenv.hostPlatform.parsed.cpu.name == arch then pkgs.pkgsStatic else cross;
      triple = "${arch}-unknown-linux-musl";
    in
    supervisorRustPlatform.buildRustPackage (
      {
        inherit (workspacePackage) version;
        inherit cargoLock postPatch src;
        pname = "agent-sandbox-remote-${arch}";

        nativeBuildInputs = [
          pkgs.gitMinimal
        ];

        buildPhase = ''
          runHook preBuild
          cargo build --release --offline -j "$NIX_BUILD_CORES" \
            -p agent-sandbox-remote-supervisor --target ${triple}
          runHook postBuild
        '';

        doCheck = false;

        installPhase = ''
          runHook preInstall
          install -Dm755 target/${triple}/release/agent-sandbox-remote-supervisor \
            $out/bin/agent-sandbox-remote-supervisor
          runHook postInstall
        '';

        CARGO_PROFILE_RELEASE_LTO = "thin";
        CARGO_PROFILE_RELEASE_OPT_LEVEL = "z";
        CARGO_PROFILE_RELEASE_PANIC = "abort";
        CARGO_PROFILE_RELEASE_STRIP = "symbols";
        RUSTFLAGS = "-C target-feature=+crt-static";
      }
      // {
        "CARGO_TARGET_${envTriple}_LINKER" = "${cc}/bin/${cc.targetPrefix}cc";
      }
    );
  supervisorRustPlatform = pkgs.makeRustPlatform {
    cargo = supervisorRustToolchain;
    rustc = supervisorRustToolchain;
  };
  supervisorRustToolchain = pkgs.rust-bin.selectLatestNightlyWith (
    toolchain:
    toolchain.default.override {
      targets = [
        "x86_64-unknown-linux-musl"
        "aarch64-unknown-linux-musl"
      ];
    }
  );
  workspacePackage = (fromTOML (builtins.readFile "${src}/Cargo.toml")).workspace.package;

in
pkgs.symlinkJoin {
  inherit (workspacePackage) version;
  pname = "agent-sandbox";
  nativeBuildInputs = [ makeWrapper ];

  postBuild = ''
    mkdir -p $out/libexec/agent-sandbox
    ln -s ${supervisor "x86_64" pkgs.pkgsCross.musl64}/bin/agent-sandbox-remote-supervisor $out/libexec/agent-sandbox/remote-x86_64
    ln -s ${supervisor "aarch64" pkgs.pkgsCross.aarch64-multiplatform-musl}/bin/agent-sandbox-remote-supervisor $out/libexec/agent-sandbox/remote-aarch64
    ln -s ../libexec/agent-sandbox/remote-${pkgs.stdenv.hostPlatform.parsed.cpu.name} $out/bin/agent-sandbox-remote

    # Replace symlink with a wrapped agent-sandbox-ui exposing the Qt6 helper.
    rm -f $out/bin/agent-sandbox-ui
    makeWrapper ${rustPkg}/bin/agent-sandbox-ui $out/bin/agent-sandbox-ui \
      --prefix PATH : $out/bin \
      --set-default AGENT_SANDBOX_QT_DIALOG $out/bin/agent-sandbox-qt-dialog

    # Install zsh completion.
    install -Dm644 ${./_agent-sandbox-approve} $out/share/zsh/site-functions/_agent-sandbox-approve
  '';

  name = "agent-sandbox-${workspacePackage.version}";

  paths = [
    rustPkg
    qtDialog
  ];

  meta = with lib; {
    description = "Policy daemon, NFQUEUE enforcer, DNS cache, CLIs, remote SSH broker/supervisor, netns enter helper, and Qt-wrapped UI";
    license = licenses.mit;
  };
}
