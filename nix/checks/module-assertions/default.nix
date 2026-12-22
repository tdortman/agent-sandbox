{
  pkgs,
  inputs,
  ...
}:
let
  asbx = p: v: { agent-sandbox = setP p v; };
  asbx2 = p1: v1: p2: v2: { agent-sandbox = at (setP p1 v1) p2 v2; };
  assertionMessages = lib.attrValues msgs;
  at =
    r: p: v:
    lib.recursiveUpdate r (setP p v);
  bCfg = {
    binaries = [
      "hello"
      (binSpec "hello-helper" [ "--helper" ])
    ];

    readonlyDirs = [ "~/shared" ];
  };
  binSpec = name: args: { inherit name; } // { launchArgs.sandboxed = args; };
  caPair = caCertificateFile: caPrivateKeyFile: { inherit caCertificateFile caPrivateKeyFile; };
  clkK = asbx2 "network.enable" true "policy.pauseClockWhileFrozen" true // {
    boot.kernelPackages = pkgs.linuxPackages_6_12;
  };
  contract =
    let
      bins = (builtins.head (pkgList (pa bCfg))).binaries;
      by = n: lib.findFirst (b: b.name == n) null bins;
      dA = [
        (fs "all" "/nix/store")
        (fs "read" "~/.config/agent-sandbox")
        (fs "read_write" "/etc/agent-sandbox")
      ];
      dD = [
        (fs "all" "~/.config/agent-sandbox")
        (fs "all" "./.agent-sandbox")
        (fs "all" "~/.ssh")
      ];
      fuseJ = fuse: jCfg (asbx "policy.fuse.enable" fuse) "agent-sandbox/policy.json";
      gW = mkSys (
        dCfg "policy.dbus.declarativeAllow" [
          (dbt "org.freedesktop.secrets" "/org/freedesktop/secrets" "org.freedesktop.Secret.Service"
            "OpenSession"
            "sv"
          )
        ]
      );
      hello = x: (mkSys (pa x)).config.environment.etc ? "agent-sandbox/packages/hello.json";
      hpPkg = jCfg (ppSys "http-ports" {
        network.http.allow = [ (hp 8443 "https://api.example.com/v1") ];
      }) "agent-sandbox/packages/http-ports.json";
      hpUrls = [
        (ha "https://api.example.com/v1")
        (ha "https://api.example.com:8080/v1")
        (hp 8443 "https://api.example.com/v1")
        (hp 8443 "https://api.example.com:8443/v1")
      ];
      lPkg = pkg (
        {
          launchArgs = sPair [ "--greeting=hello world" ] [ "--greeting=host" ];
        }
        // {
          launchHook = sPair "unset XDG_DATA_HOME" "export HOST_ONLY=1";
        }
      );
      la = builtins.head ps;
      lb = builtins.elemAt ps 1;
      o = j validSystem "agent-sandbox/packages/omp.json";
      p = j validSystem "agent-sandbox/policy.json";
      pW = mkSys (dPkg "codex" { dbus.deny = [ (dbtAny "org.freedesktop.secrets") ]; });
      pauseS = mkSys (asbx2 "network.enable" true "policy.pauseClockWhileFrozen" true);
      ps = pkgList (
        asbx "packages" [
          lPkg
          (pkg { })
        ]
      );
      rA = [
        fuseRule
        (res "connect" "unix_socket" "~/.local/state/omp/run")
        (res "open_read_write" "device" "/dev/kvm")
      ];
      secS = mkSys (dPkg "secrets-only" { secrets.allow = [ (secL "My API Key") ]; });
      wW = mkSys (dCfg "policy.dbus.declarativeAllow" [ (dbtAny "org.freedesktop.*") ]);
    in
    lib.all (c: failed (mkSys c.cfg) == [ c.msg ]) failureCases
    && lib.all (
      c: !(builtins.tryEval (builtins.deepSeq (c.sel (mkSys c.cfg).config) true)).success
    ) evalFailureCases
    && la.launchHook.sandboxed == "unset XDG_DATA_HOME"
    && lb.launchHook.sandboxed == ""
    && la.launchArgs.sandboxed == [ "--greeting=hello world" ]
    && lb.launchArgs.sandboxed == [ ]
    && la.launchArgs.unsandboxed == [ "--greeting=host" ]
    && la.launchHook.unsandboxed == "export HOST_ONLY=1"
    && lb.launchArgs.unsandboxed == [ ]
    && lb.launchHook.unsandboxed == ""
    && (builtins.head la.binaries).launchArgs.sandboxed == [ "--greeting=hello world" ]
    && (by "hello").launchArgs.sandboxed == [ ]
    && (by "hello-helper").launchArgs.sandboxed == [ "--helper" ]
    && (by "hello-helper").readonlyDirs == [ "~/shared" ]
    &&
      (jCfg (proxyCfg { declarativeAllow = hpUrls; }) "agent-sandbox/policy.json").network.http.allow
      == map httpOut [
        443
        8080
        8443
        8443
      ]
    && hpPkg.network.http.allow == [ (httpOut 8443) ]
    && o.network == emptyNet
    && o.sudo == pair [ (sudo "systemctl restart") ] [ ]
    && o.filesystem == pair [ (fs "read" "~/.agents") ] [ ]
    && !(o ? resources)
    && !(o ? dbus)
    && o.secrets == pair [ (secDC "all" "own_package" "omp own partition") ] [ (secD "delete" "host") ]
    && !(hello { })
    && hello { policy.network.direct.allow = [ ({ host = "example.com"; } // { port = 443; }) ]; }
    && lib.hasInfix "omp=/etc/agent-sandbox/packages/omp.json" (execStart validSystem)
    && !validSystem.config.agent-sandbox.network.httpProxy.http3.enable
    && validSystem.config.agent-sandbox.network.httpProxy.http3.upstreamHandshakeTimeoutMs == 2000
    &&
      builtins.stringLength validSystem.config.systemd.services.agent-sandbox-proxy.serviceConfig.ExecStart
      > 0
    && failed validSystem == [ ]
    && p.network == emptyNet
    && p.sudo == pair [ (sudo "systemctl restart") ] [ (sudo "rm -rf") ]
    && p.filesystem == pair dA dD
    && p.resources == pair rA [ (res "send" "unix_socket" "~/.cache/agent-sandbox") ]
    && p.secrets == pair [ (secGh "default") ] [ (secStar "delete") ]
    && (fuseJ true).resources == pair [ fuseRule ] [ ]
    && !((fuseJ false) ? resources)
    && failed pauseS == [ ]
    && !pauseS.config.agent-sandbox.remoteHosts.pauseClockWhileFrozen
    && hasTimens pauseS
    && hasPause pauseS
    && !(hasPause validSystem)
    && !(hasTimens validSystem)
    && hasWarn "org.freedesktop.secrets" gW
    && hasWarn "packages.codex.policy.dbus" pW
    && !(hasWarn "org.freedesktop.secrets" wW)
    && failed secS == [ ]
    &&
      (j secS "agent-sandbox/packages/secrets-only.json").secrets
      == pair [ (secDL "read" "host" "My API Key") ] [ ];
  dCfg = p: v: { agent-sandbox = at dbusGates p v; };
  dPkg = n: pol: {
    agent-sandbox = dbusGates // {
      packages = [ (pp n pol) ];
    };
  };
  dbt = destination: objectPath: interface: member: signature: {
    target = {
      inherit
        destination
        interface
        member
        objectPath
        signature
        ;
    };
  };
  dbtAny = d: dbt d "*" "*" "*" "*";
  dbusGates = {
    gates.resources.enable = true;
    policy.dbus.enable = true;
  };
  decl = declarativeAllow: declarativeDeny: { inherit declarativeAllow declarativeDeny; };
  ef = sel: cfg: { inherit cfg sel; };
  efAt = p: v: ef (lib.getAttrFromPath ([ "agent-sandbox" ] ++ lib.splitString "." p)) (asbx p v);
  efHttp =
    o:
    ef (c: c.agent-sandbox.network.httpProxy.http10UpstreamOrigins) (proxyCfg {
      http10UpstreamOrigins = o;
    });
  efPkg =
    policy:
    ef (c: map (p: p.policy) c.agent-sandbox.packages) (pa {
      inherit policy;
    });
  efRem = p: v: ef (c: c.agent-sandbox.policy.remoteHosts) (remCfg p v);
  empty = pair [ ] [ ];
  emptyNet = {
    direct = empty;
    http = empty;
  };
  evalFailureCases = [
    (efAt "network.httpProxy.h2cUpstreamOrigins" [ "https://example.test" ])
    (efRem "policy.remoteHosts.worker.resources.allow" [
      (res "connect" "unix_socket" "/run/user/1000/bus")
    ])
    (efRem "policy.remoteHosts.worker.group_deny" [ "~/*.json" ])
    (efHttp [ "http://example.com/path" ])
    (efHttp [ "http://*.example.com" ])
    (ef (c: c.environment.etc."agent-sandbox/policy.json".text) (proxyCfg {
      declarativeAllow = [ (hp 9443 "https://api.example.com:8443/v1") ];
    }))
    (efAt "network.httpProxy.http3.upstreamHandshakeTimeoutMs" 0)
    (efAt "policy.filesystem.declarativeAllow" [ { path = "relative/path"; } ])
    (efAt "policy.filesystem.declarativeDeny" [ (fs "banana" "/etc/agent-sandbox") ])
    (efAt "policy.resources.declarativeAllow" [ (res "open_read" "chardev" "/dev/kvm") ])
    (efAt "policy.resources.declarativeDeny" [ (res "banana" "device" "/dev/kvm") ])
    (efAt "policy.sudo.declarativeAllow" [ { argv = [ ]; } ])
    (efPkg { filesystem.allow = [ { path = "relative/path"; } ]; })
    (efPkg { filesystem.allow = [ (fs "banana" "/etc/agent-sandbox") ]; })
    (efPkg { sudo.allow = [ { argv = [ ]; } ]; })
  ];
  execStart = s: s.config.systemd.services.agent-sandbox-policy.serviceConfig.ExecStart;
  f = msg: cfg: { inherit cfg msg; };
  fA =
    msg: p: v:
    f msg (asbx p v);
  fD =
    msg: p: v:
    f msg (dCfg p v);
  fDP =
    msg: n: pol:
    f msg (dPkg n pol);
  fN = msg: httpProxy: f msg (asbx "network" ({ inherit httpProxy; } // { enable = true; }));
  fP = msg: x: f msg (pa x);
  failed =
    s:
    builtins.filter (x: builtins.elem x assertionMessages) (
      map (e: e.message) (builtins.filter (e: !e.assertion) s.config.assertions)
    );
  failureCases =
    let
      m = msgs;
      relCa = caPair "relative/proxy-ca.crt" "relative/proxy-ca.key";
      remCfgF = {
        agent-sandbox = at remFs.agent-sandbox "policy.remoteHosts.worker.filesystem.allow" [
          (fs "read" "/data")
        ];
      };
      remFs = asbx2 "gates" dbusGates.gates "network.enable" true;
      shBin = {
        binaries = [
          "hello"
          "hello-helper"
        ];
      }
      // {
        launchHook.sandboxed = "unset XDG_DATA_HOME";
      };
      sock = asbx "policy.socketPath" "/run/agent-sandbox/shared/policy.sock";
    in
    [
      (fP m.sharedLaunchOptions shBin)
      (f m.socketPath sock)
      (fA m.dbusGate "policy.dbus.enable" true)
      (fA m.proxyNetwork "network.httpProxy.enable" true)
      (fN m.proxyAltPorts { http3.altUdpPorts = [ 4444 ]; })
      (f m.remoteHostsEnable remCfgF)
      (fN m.proxyRules { declarativeAllow = [ (ha "https://api.example.com/v1") ]; })
      (fA m.proxyCredentials "network.httpProxy.caCertificateFile" "/run/credentials/proxy-ca.crt")
      (fA m.proxyCredentials "network.httpProxy" relCa)
      (fA m.proxyClientIdentities "network.httpProxy.upstreamClientIdentitiesFile"
        "relative/identities.json"
      )
      (fA m.upstreamCidr "network.httpProxy.upstreamAllowCidrs" [ "192.0.2.0" ])
      (fA m.proxyGid "network.httpProxy.gid" 0)
      (fP m.invalidPkgName { name = "foo/bar"; })
      (fP m.invalidPkgDotDot { name = ".."; })
      (fA m.duplicatePkgName "packages" [
        (pp "dup" { sudo.allow = [ (sudo "systemctl restart") ]; })
        (pp "dup" { sudo.deny = [ (sudo "rm") ]; })
      ])
      (fA m.secretsRequireDbus "policy.secrets.declarativeAllow" [ (sec "all" "own_package") ])
      (fA m.secretsRequireDbus "packages" [
        (pp "codex" { secrets.allow = [ (sec "all" "own_package") ]; })
      ])
      (fD m.secretsHostSelector "policy.secrets.declarativeAllow" [ (sec "read" "host") ])
      (fDP m.secretsHostSelector "codex" { secrets.allow = [ (sec "read" "host") ]; })
      (fD m.secretsReservedAttr "policy.secrets.declarativeAllow" [
        (secAttr "agent-sandbox:package" "codex")
      ])
      (fDP m.secretsReservedAttr "codex" { secrets.deny = [ (secAttr "agent-sandbox:custom" "x") ]; })
      (fA m.clockPauseNetwork "policy.pauseClockWhileFrozen" true)
      (f m.clockPauseKernel clkK)
    ];
  fs = access: path: { inherit access path; };
  fuseRule = res "open_read_write" "device" "/dev/fuse";
  ha = url: { inherit url; } // { allMethods = true; };
  hasPause = s: lib.hasInfix "--pause-clock-while-frozen" (execStart s);
  hasTimens = s: builtins.elem "agent_sandbox_timens" s.config.boot.kernelModules;
  hasWarn = needle: s: lib.any (lib.hasInfix needle) s.config.warnings;
  hp = port: url: { inherit port url; } // { allMethods = true; };
  httpOut = port: { inherit port; } // { methods = [ ]; } // { url = "https://api.example.com/v1"; };
  j = s: p: builtins.fromJSON s.config.environment.etc.${p}.text;
  jCfg = cfg: p: j (mkSys cfg) p;
  lib = inputs.nixpkgs.lib;
  mkSys =
    extraModule:
    lib.nixosSystem {
      modules = [
        ../../modules/nixos/agent-sandbox
        {
          agent-sandbox.enable = true;
          nixpkgs.pkgs = pkgs;
          system.stateVersion = "26.11";
        }
        extraModule
      ];

      specialArgs = { inherit inputs; };
      system = pkgs.stdenv.hostPlatform.system;
    };
  msgs = {
    clockPauseKernel = "agent-sandbox.policy.pauseClockWhileFrozen requires Linux 6.18 or newer (boot.kernelPackages)";
    clockPauseNetwork = "agent-sandbox.policy.pauseClockWhileFrozen requires network.enable (agent-sandbox-enter creates the time namespace)";
    dbusGate = "agent-sandbox.policy.dbus.enable requires gates.resources.enable";
    duplicatePkgName = "agent-sandbox packages declaring policy must have unique effective names (each emits /etc/agent-sandbox/packages/<name>.json); duplicates: dup";
    invalidPkgDotDot = "agent-sandbox package names must be non-empty and contain neither '/' nor '..', got: ..";
    invalidPkgName = "agent-sandbox package names must be non-empty and contain neither '/' nor '..', got: foo/bar";
    proxyAltPorts = "agent-sandbox.network.httpProxy.http3.altUdpPorts requires http3.enable";
    proxyClientIdentities = "agent-sandbox HTTP proxy upstreamClientIdentitiesFile must use an absolute path";
    proxyCredentials = "agent-sandbox HTTP proxy CA certificate and key must be supplied together and use absolute paths";
    proxyGid = "agent-sandbox.network.httpProxy.gid must be nonzero when explicitly configured";
    proxyNetwork = "agent-sandbox.network.httpProxy.enable requires network.enable";
    proxyRules = "agent-sandbox.network.httpProxy.declarativeAllow/declarativeDeny require httpProxy.enable (configured URLs: https://api.example.com/v1)";
    remoteHostsEnable = "agent-sandbox.policy.remoteHosts and package policy.remoteHosts rules require agent-sandbox.remoteHosts.enable = true";
    secretsHostSelector = "agent-sandbox host secret allow rules must specify at least one attribute or a label";
    secretsRequireDbus = "agent-sandbox.policy.secrets rules require agent-sandbox.policy.dbus.enable = true";
    secretsReservedAttr = "agent-sandbox secret rule attributes must not use reserved `agent-sandbox:` prefix";
    sharedLaunchOptions = "agent-sandbox packages that list several binaries must set launchArgs and launchHook in each binaries entry, not on the package: hello";
    socketPath = "agent-sandbox.policy.socketPath must not be inside /run/agent-sandbox/shared";
    upstreamCidr = "agent-sandbox.network.httpProxy.upstreamAllowCidrs entries must be non-empty CIDR strings";
  };
  pa = x: asbx "packages" [ (pkg x) ];
  pair = allow: deny: { inherit allow deny; };
  pkg = x: { package = pkgs.hello; } // x;
  pkgList = cfg: (mkSys cfg).config.agent-sandbox.packages;
  pp = name: policy: pkg { inherit name policy; };
  ppSys = n: pol: asbx "packages" [ (pp n pol) ];
  proxyCfg =
    x:
    asbx "network" {
      enable = true;

      httpProxy = x // {
        enable = true;
      };
    };
  remCfg = p: v: { agent-sandbox = at remoteGates p v; };
  remoteGates = dbusGates // { network.enable = true; } // { remoteHosts.enable = true; };
  res = access: kind: path: { inherit access kind path; };
  sPair = sandboxed: unsandboxed: { inherit sandboxed unsandboxed; };
  sec = access: partition: { inherit access partition; };
  secAttr = k: v: sec "read" "host" // { attributes.${k} = v; };
  secD = a: p: sec a p // { collection = "default"; };
  secDC =
    a: p: c:
    secD a p // { comment = c; };
  secDL =
    a: p: l:
    secD a p // { label = l; };
  secGh = collection: secGhBase // { inherit collection; };
  secGhBase = sec "read" "host" // {
    attributes.service = "gh:github.com";
    comment = "shared GitHub CLI token";
  };
  secL = label: sec "read" "host" // { inherit label; };
  secO = comment: sec "all" "own_package" // { inherit comment; };
  secStar = a: sec a "host" // { collection = "*"; };
  setP = p: v: lib.setAttrByPath (lib.splitString "." p) v;
  sudo = cmd: { argv = lib.splitString " " cmd; };
  vOmp = pp "omp" {
    filesystem.allow = [ (fs "read" "~/.agents") ];
    secrets = pair [ (secO "omp own partition") ] [ (sec "delete" "host") ];
    sudo.allow = [ (sudo "systemctl restart") ];
  };
  vPol = {
    dbus.enable = true;

    filesystem =
      decl
        [ (fs "read" "~/.config/agent-sandbox") (fs "read_write" "/etc/agent-sandbox") ]
        [ (fs "all" "~/.ssh") ];

    resources =
      decl
        [
          (res "connect" "unix_socket" "~/.local/state/omp/run")
          (res "open_read_write" "device" "/dev/kvm")
        ]
        [ (res "send" "unix_socket" "~/.cache/agent-sandbox") ];

    secrets = decl [ secGhBase ] [ (secStar "delete") ];
    sudo = decl [ (sudo "systemctl restart") ] [ (sudo "rm -rf") ];
  };
  vProxy = caPair "/run/credentials/proxy-ca.crt" "/run/credentials/proxy-ca.key" // {
    enable = true;
    gid = 1;
    upstreamAllowCidrs = [ "192.0.2.0/24" ];
    upstreamClientIdentitiesFile = "/run/secrets/proxy-identities.json";
  };
  validSystem = mkSys {
    agent-sandbox = {
      inherit (dbusGates) gates;

      network = {
        enable = true;
        httpProxy = vProxy;
      };

      packages = [ vOmp ];
      policy = vPol;
    };
  };
in
assert contract;
pkgs.runCommand "module-assertions" { } ''
  touch $out
''
