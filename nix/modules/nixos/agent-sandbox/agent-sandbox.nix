{
  config,
  lib,
  pkgs,
  inputs,
  ...
}:
let
  inherit (agentSandboxLib) httpRuleJson packageHasPolicy;
  inherit (lib) mkEnableOption mkOption types;
  agentSandboxLib = import ./lib.nix { inherit lib; };
  allSecretAllowRules =
    cfg.policy.secrets.declarativeAllow ++ lib.concatMap (p: p.policy.secrets.allow) cfg.packages;
  allSecretRules =
    allSecretAllowRules
    ++ cfg.policy.secrets.declarativeDeny
    ++ lib.concatMap (p: p.policy.secrets.deny) cfg.packages;
  allowDeny = mkAD "allow" "deny";
  allowDenyList = type: {
    allow = ruleList type;
    deny = ruleList type;
  };
  # A binary takes every per-binary package option, defaulting to the value set on its package.
  binaryOptions =
    packageConfig:
    lib.mapAttrsRecursiveCond (v: !lib.isOption v)
      (
        path: opt:
        opt
        // {
          default = lib.getAttrFromPath path packageConfig;
          defaultText = lib.literalMD "the package's value";
        }
      )
      (
        removeAttrs packageOptions [
          "name"
          "package"
          "policy"
        ]
      )
    // {
      name = reqOpt types.str "Executable name in the package's ``bin``.";
    };
  boolOpt = opt types.bool;
  cfg = config.agent-sandbox;
  chk =
    type: pred: msg:
    types.addCheck type (v: lib.assertMsg (pred v) (msg v));
  cidrValid = value: builtins.match "^.+/.+$" value != null;
  credentialPathValid =
    path:
    path == null || (lib.hasPrefix "/" path && !(lib.hasInfix "\n" path) && !(lib.hasInfix "\r" path));
  dbusRuleType = sub {
    comment = plainOpt (types.nullOr types.str) null;

    target = reqSub {
      anyFdMetadata = boolOpt false "Match any file-descriptor metadata, ignoring `fdMetadata`.";

      arguments =
        listOpt types.str [ ]
          "Globs for the arguments that name what the call acts on, one per argument. Empty matches any arguments.";

      bus = plainOpt (enum "session system") "session";
      destination = reqPlain types.str;

      fdMetadata = subList {
        kind = plainOpt types.str "unknown";
        readOnly = plainOpt types.bool false;
      };

      interface = reqPlain types.str;
      member = reqPlain types.str;
      messageKind = plainOpt (enum "method_call method_return error signal") "method_call";
      objectPath = reqPlain types.str;
      signature = reqPlain types.str;
    };
  };
  declAllowDeny = mkAD "declarativeAllow" "declarativeDeny";
  declRule =
    type: what:
    declAllowDeny type "${what} allowed without interactive approval."
      "${what} denied even when another policy allows them.";
  duplicatePolicyNames = lib.unique (
    builtins.filter (
      n: lib.length (builtins.filter (m: m == n) policyPackageNames) > 1
    ) policyPackageNames
  );
  en = mkEnableOption;
  enum = words: types.enum (lib.splitString " " words);
  enumOpt = words: opt (enum words);
  exOpt =
    type: default: example: description:
    mkOption {
      inherit
        default
        description
        example
        type
        ;
    };
  filesystemAccessType = enum "read write read_write execute all";
  filesystemRuleType = sub {
    access = opt filesystemAccessType "all" "Access mode covered by this rule.";
    path = reqOpt policyPathType "Filesystem path matched by this rule. ${policyPathDescription}";
  };
  flake = import ../../../lib/consumer.nix { inherit inputs pkgs; };
  floatOpt = opt types.float;
  hiddenPathDescription = ''
    Paths masked inside sandboxes:
    directories become empty tmpfs mounts, files become ``/dev/null``.
    Use ``~/...`` under ``$HOME``, or ``/...`` for absolute host paths.
    A path that does not exist when the sandbox starts is not masked, unless
    it ends in ``/``: that names a directory, which is then created.
  '';
  http10OriginType =
    chk httpUrlType
      (
        origin:
        let
          match = builtins.match "^https?://([[][0-9A-Fa-f:.]+[]]|[^/:@#[:space:]]+)(:[0-9]{1,5})?(/[^#[:space:]]*)?$" origin;
          path = if match == null then null else builtins.elemAt match 2;
        in
        builtins.match ".*[*?].*" origin == null && (path == null || path == "/")
      )
      (
        origin:
        "agent-sandbox HTTP/1.0 upstream origins must be exact HTTP(S) origins without globs or paths, got: ${origin}"
      );
  httpMethodType = strChk (
    m: builtins.stringLength m <= 64 && builtins.match "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$" m != null
  ) (m: "agent-sandbox HTTP rule methods must contain valid HTTP method tokens, got: ${m}");
  httpRuleList = mkOption {
    type = types.listOf httpRuleType;
    default = [ ];
    apply = map httpRuleJson;
  };
  httpRuleType = sub {
    allMethods = boolOpt false "Match every HTTP method at this URL.";
    comment = nullStrOpt "Optional operator comment for this rule.";
    methods = nullOpt (types.listOf httpMethodType) "HTTP method token list to match; empty means all methods only with allMethods = true.";
    port = nullOpt (types.ints.between 1 65535) "Explicit TCP port for this rule (1-65535). When null, derives from URL authority or scheme default.";
    url = reqOpt httpUrlType "Absolute HTTP(S) URL to match.";
  };
  httpUrlType = strChk (u: agentSandboxLib.parseHttpUrl u != null) (
    u:
    "agent-sandbox HTTP rule url must be an absolute HTTP(S) URL with valid glob syntax and no fragment, got: ${u}"
  );
  intOpt = opt types.int;
  # Precomputed values shared between assertions and their error messages.
  invalidPackageNames = lib.filter (v: !(packageNameValid (packageEffectiveName v))) cfg.packages;
  isValidMountPath = path: path == "~" || lib.hasPrefix "~/" path || lib.hasPrefix "/" path;
  listOpt = type: opt (types.listOf type);
  mergePackageMounts =
    pkgCfg:
    let
      u = a: b: lib.unique (a ++ b);
    in
    pkgCfg
    // {
      hiddenPaths = u cfg.hiddenPaths pkgCfg.hiddenPaths;
      readonlyDirs = u (cfg.readonlyDirs ++ sharedRuntimeReadonly) pkgCfg.readonlyDirs;
      readonlyFiles = u cfg.readonlyFiles pkgCfg.readonlyFiles;
      readwriteDirs = u cfg.readwriteDirs pkgCfg.readwriteDirs;
      readwriteFiles = u cfg.readwriteFiles pkgCfg.readwriteFiles;
    };
  mkAD = allowName: denyName: type: allowDesc: denyDesc: {
    ${allowName} = listOpt type [ ] allowDesc;
    ${denyName} = listOpt type [ ] denyDesc;
  };
  mountOptions = {
    readonlyDirs = listOpt mountPathType [ ] "Directories mounted read-only. ${mountPathDescription}";
    readonlyFiles = listOpt mountPathType [ ] "Files mounted read-only. ${mountPathDescription}";
    readwriteDirs = listOpt mountPathType [ ] "Directories mounted read-write. ${mountPathDescription}";
    readwriteFiles = listOpt mountPathType [ ] "Files mounted read-write. ${mountPathDescription}";
  };
  mountPathDescription = ''
    Each entry must be an absolute path: `~/...` under the invoking user's `$HOME`
    (for example `"~/.agents"`), or `/...` on the host (for example `"/run/user/1000"`).
  '';
  mountPathType = strChk isValidMountPath (path: ''
    agent-sandbox mount path must start with ~/ or / (for example "~/.agents" or "/run/user/1000"), got: ${path}
  '');
  nonEmptySection = s: if s.allow != [ ] || s.deny != [ ] then s else null;
  nullOpt = type: opt (types.nullOr type) null;
  nullStrOpt = nullOpt types.str;
  opt =
    type: default: description:
    mkOption { inherit default description type; };
  packageEffectiveName =
    value:
    if value.name != null then value.name else value.package.pname or (lib.getName value.package);
  packageNameValid = name: name != "" && !(lib.hasInfix "/" name) && !(lib.hasInfix ".." name);
  packageOptions = mountOptions // {
    package = reqOpt types.package "The package to wrap.";

    devicePaths =
      listOpt types.str agentSandboxLib.defaultDevicePaths
        "Extra device nodes to bind into the jail (rw). Standard NVIDIA devices are bound automatically.";

    extraBwrapArgs = plainOpt (types.listOf types.str) [ ];
    extraPkgs = plainOpt (types.listOf types.package) [ ];

    hiddenPaths =
      listOpt mountPathType [ ]
        "${hiddenPathDescription} Merged with ``agent-sandbox.hiddenPaths`` for this package only.";

    launchArgs = {
      sandboxed =
        exOpt (types.listOf types.str) [ ] [ "--dangerously-skip-permissions" ]
          "Arguments prepended literally to this package's sandboxed executable arguments.";

      unsandboxed = listOpt types.str [ ] "Arguments prepended literally only to unsandboxed launches.";
    };

    launchHook = {
      sandboxed =
        exOpt types.lines "" "unset XDG_DATA_HOME"
          "Bash code run immediately before this package's sandboxed executable, inside the sandbox.";

      unsandboxed =
        opt types.lines ""
          "Bash code run immediately before unsandboxed launches, on the host.";
    };

    name = nullStrOpt "Package name used for sandbox session attribution and per-package policy files; when null, uses the wrapped binary name.";

    policy =
      subOpt
        {
          dbus = pkgRule dbusRuleType "D-Bus capabilities";
          filesystem = pkgRule filesystemRuleType "Filesystem rules";

          network = {
            direct = pkgRule ruleType "Hosts";
            http = pkgRule httpRuleType "HTTP(S) URL rules";
          };

          remoteHosts = remoteHostsOption;
          resources = pkgRule resourceRuleType "Resource rules";
          secrets = pkgRule secretRuleType "Secret Service rules";
          sudo = pkgRule sudoRuleType "Sudo command rules";
        }
        { }
        "Per-package declarative policy; declaring a rule removes the approval prompt for this package only.";

    replaceOriginalBinary = boolOpt true "Install the sandbox launcher as the original program name.";
    unsafeAliasPrefix = strOpt "unsafe-" "Prefix for the unsandboxed executable when replaceOriginalBinary is true.";
  };
  packagePolicyJson =
    policy:
    agentSandboxLib.policyToJson {
      inherit (policy) remoteHosts sudo;
      inherit (policy.network) direct http;
      dbus = nonEmptySection policy.dbus;
      filesystem = nonEmptySection policy.filesystem;
      resources = nonEmptySection policy.resources;
      secrets = nonEmptySection policy.secrets;
    };
  packagesSharingLaunchOptions = lib.filter (
    value:
    lib.length value.binaries > 1
    && (
      value.launchArgs.sandboxed != [ ]
      || value.launchArgs.unsandboxed != [ ]
      || value.launchHook.sandboxed != ""
      || value.launchHook.unsandboxed != ""
    )
  ) cfg.packages;
  pkgRule =
    type: what:
    allowDeny type "${what} allowed without interactive approval for this package."
      "${what} denied for this package even when another policy allows them.";
  plainOpt = type: default: mkOption { inherit default type; };
  policyPackageNames = map packageEffectiveName (lib.filter packageHasPolicy cfg.packages);
  policyPathDescription = ''
    Each path must start with ~/ under the invoking user's $HOME (for example
    "~/.agents"), /... on the host (for example "/run/user/1000"), or ./ for
    project-relative paths.
  '';
  policyPathType = strChk (p: isValidMountPath p || lib.hasPrefix "./" p) (path: ''
    agent-sandbox policy rule path must start with ~/ or / (for example "~/.agents" or "/run/user/1000"), or ./ for project-relative paths, got: ${path}
  '');
  policyPkg = flake.package "agent-sandbox";
  proxyRuleUrls = map (r: r.url) (
    cfg.network.httpProxy.declarativeAllow ++ cfg.network.httpProxy.declarativeDeny
  );
  remoteDeviceRuleType = sub {
    access = reqEnum "open_read open_write open_read_write all" "Device access mode covered by this remote rule.";
    kind = reqEnum "device" "Remote resource rules only support device nodes.";

    path = reqOpt (strChk (lib.hasPrefix "/dev/") (
      p: "Remote device rules must target a path under /dev/, got: ${p}"
    )) "Path of the remote device node under /dev/.";
  };
  remoteFilesystemRuleType = sub {
    access = opt filesystemAccessType "all" "Access mode covered by this remote rule.";

    path = reqOpt (chk policyPathType (p: !lib.hasPrefix "./" p) (
      _: "Remote ./ paths require a workspace in the project's .agent-sandbox policy."
    )) "Remote filesystem path matched by this rule (absolute or ~/...).";
  };
  remoteGroupDenyPathType =
    strChk
      (
        p:
        (lib.hasPrefix "~/" p || lib.hasPrefix "/" p)
        && !(lib.any (ch: lib.hasInfix ch p) (lib.splitString " " "* ? [ ] { }"))
      )
      (p: "Remote group_deny paths must be literal absolute or ~/ paths without glob syntax, got: ${p}");
  remoteHostsOption =
    opt
      (types.attrsOf (sub {
        deny = ruleList (enum "exec sftp");
        filesystem = allowDenyList remoteFilesystemRuleType;
        group_deny = ruleList remoteGroupDenyPathType;

        network = {
          direct = allowDenyList ruleType;

          http = {
            allow = httpRuleList;
            deny = httpRuleList;
          };
        };

        resources = allowDenyList remoteDeviceRuleType;
      }))
      { }
      "SSH destinations or space-separated groups with remote file and egress rules. Glob keys share rules across declared destinations.";
  remoteSocket = name: {
    socketConfig = {
      DirectoryMode = "0700";
      FileDescriptorName = name;
      ListenStream = "%t/agent-sandbox-ssh/${name}.sock";
      PassCredentials = true;
      Service = "agent-sandbox-remote.service";
      SocketMode = "0600";
    };

    wantedBy = [ "sockets.target" ];
  };
  reqEnum = words: reqOpt (enum words);
  reqOpt = type: description: mkOption { inherit description type; };
  reqPlain = type: mkOption { inherit type; };
  reqSub = options: reqPlain (sub options);
  resourceRuleType = sub {
    access = reqEnum "connect send all open_read open_write open_read_write" "Access mode covered by this rule.";
    kind = reqEnum "unix_socket device" "Kind of capability-granting resource matched by this rule.";
    path = reqOpt policyPathType "Path of the socket or device node matched by this rule. ${policyPathDescription}";
  };
  ruleList = type: plainOpt (types.listOf type) [ ];
  ruleType = sub {
    host = reqPlain types.str;
    port = reqPlain types.port;
  };
  runtime = agentSandboxLib.mkRuntime {
    netnsEnter = "${config.security.wrapperDir}/agent-sandbox-enter";
    rootCfg = cfg;
  };
  secretRuleHasReservedAttr =
    rule: lib.any (lib.hasPrefix "agent-sandbox:") (lib.attrNames rule.attributes);
  secretRuleType = sub {
    access = reqEnum "read write read_write delete all" "Secret access level granted or denied by this rule.";

    attributes =
      opt (types.attrsOf types.str) { }
        "Subset attribute patterns (`key = glob-or-literal`).";

    collection = strOpt "default" "Collection selector (`default`, a concrete collection name, or a glob such as `*`).";
    comment = nullStrOpt "Optional operator comment for this rule.";
    label = nullStrOpt "Optional item label pattern (required on `host` allow rules when `attributes` is empty).";
    partition = reqEnum "own_package host" "Secret partition matched by this rule (`own_package` or `host`).";
  };
  sharedRuntimeReadonly = lib.optional cfg.network.enable "/run/netns";
  strChk = chk types.str;
  strOpt = opt types.str;
  sub = options: types.submodule { inherit options; };
  subList = options: plainOpt (types.listOf (sub options)) [ ];
  subOpt = options: opt (sub options);
  sudoGuardPkg = import ./sudo-guard.nix {
    inherit pkgs policyPkg;
    policy = cfg.sudoPolicy;
  };
  sudoRuleType = sub {
    argv =
      reqOpt
        (chk (types.listOf types.str) (argv: builtins.length argv > 0) (argv: ''
          agent-sandbox sudo rule argv must be a non-empty command list (for example ["systemctl" "restart" "nginx"]), got: ${builtins.toJSON argv}
        ''))
        "Command and arguments matched by this rule, each a glob. ``*`` stops at ``/``. ``**`` alone matches any number of arguments, and inside an argument it also matches ``/``. An allow rule covers only the arguments it names; a deny rule also covers further arguments.";
  };
  wrapOne =
    value:
    agentSandboxLib.mkWrapPackage pkgs (
      {
        inherit (value) package;
        inherit (cfg) projectDirs;
        inherit policyPkg runtime;
        inherit (runtime) dbus network policySocket;
        binaries = map mergePackageMounts value.binaries;
        dbusProxyPkg = policyPkg;
        fsArmPkg = policyPkg;
        packageName = packageEffectiveName value;
        policyContext = true;
        resourceGate = cfg.gates.resources.enable;
        sudoGuard = sudoGuardPkg;
        syscallArmPkg = if cfg.gates.syscalls.enable then policyPkg else null;
      }
      // lib.optionalAttrs cfg.policy.fuse.enable {
        # Plain copies, not symlinks: bubblewrap binds the shim over the hidden
        # /run/wrappers/bin entries, and a copy keeps the store closure reachable.
        fuseGuard = pkgs.runCommand "agent-sandbox-fusermount" { } ''
          install -Dm755 ${policyPkg}/bin/agent-sandbox-fusermount $out/bin/fusermount3
          install -Dm755 ${policyPkg}/bin/agent-sandbox-fusermount $out/bin/fusermount
        '';
      }
    );
in
{
  options.agent-sandbox = {
    enable = en "bubblewrap sandbox with fanotify file access approval + optional network policy for wrapped packages";

    gates = {
      filesystem.ignoreStaticAllows = boolOpt true "Let fsmon install inode ignore marks for statically allowed read-only regular files.";
      resources.enable = en "seccomp + Landlock resource gates for AF_UNIX sockets and /dev devices";

      syscalls.enable = mkOption {
        type = types.bool;
        default = true;
        internal = true;
        description = "Checks turn the syscall broker off to reach the NFQUEUE layer behind it. Without the broker, file renames, deletions and other mutations are not gated.";
      };
    };

    hiddenPaths = listOpt mountPathType [
      "~/.snapshots"
      "/home/.snapshots"
    ] "${hiddenPathDescription} Defaults to ``~/.snapshots`` and ``/home/.snapshots``.";

    network = {
      enable = en "deny-by-default network via netns + NFQUEUE policy enforcement";
      dnsForwardTarget = strOpt "127.0.0.53:53" "Upstream DNS server used by agent-sandbox-dns-forwarder.";

      egressInterfaces = exOpt (types.attrsOf (types.listOf types.str)) { } {
        jgu0 = [
          "0.0.0.0/0"
          "::/0"
        ];
      } "Host interfaces carrying sandbox traffic, mapped to IPv4/IPv6 destination prefixes.";

      hostIp = plainOpt types.str "169.254.100.1";
      hostIp6 = strOpt "fd00:dead:beef::1" "IPv6 host-side veth address (stable ULA).";

      httpProxy = {
        enable = en "transparent HTTP interception through the trusted proxy RPC";
        caCertificateFile = nullStrOpt "Absolute path to a supplied interception CA certificate or chain.";
        caPrivateKeyFile = nullStrOpt "Absolute path to a supplied unencrypted interception CA private key.";
        gid = nullOpt types.int "Optional explicit group ID allowed to connect to the trusted proxy socket.";

        h2cUpstreamOrigins = listOpt (types.addCheck http10OriginType (
          lib.hasPrefix "http://"
        )) [ ] "Exact HTTP origins requiring HTTP/2 prior knowledge.";

        http10UpstreamOrigins =
          listOpt http10OriginType [ ]
            "Exact HTTP(S) origins that may use HTTP/1.0 upstream framing.";

        http3 = {
          enable = en "transparent HTTP/3 interception through UDP port 443";

          altUdpPorts =
            listOpt types.port [ ]
              "Additional UDP ports whose intercepted QUIC traffic terminates at the proxy.";

          udpPort = opt types.port 443 "UDP port whose intercepted QUIC traffic terminates at the proxy.";

          upstreamHandshakeTimeoutMs =
            opt types.ints.positive 2000
              "Maximum time in milliseconds for an upstream QUIC TLS handshake.";
        };

        socketPath = strOpt "/run/agent-sandbox/proxy-policy.sock" "Unix socket exposed to the trusted transparent HTTP proxy.";

        upstreamAllowCidrs =
          listOpt types.str [ ]
            "Additional CIDRs the dedicated proxy UID may reach directly.";

        upstreamClientIdentitiesFile = nullStrOpt "Absolute path to a JSON array of upstream mTLS identities.";

        websocketHttp11Urls =
          listOpt httpUrlType [ ]
            "Absolute HTTP(S) URL glob patterns whose WebSocket upstreams must use HTTP/1.1.";
      }
      // declRule httpRuleType "HTTP(S) URL rules";

      loopback = {
        tcpPorts =
          listOpt types.port [ ]
            "TCP localhost ports shared between host and sandbox without prompts.";

        udpPorts =
          listOpt types.port [ ]
            "UDP localhost ports shared between host and sandbox without prompts.";
      };

      netnsIp = plainOpt types.str "169.254.100.2";
      netnsIp6 = strOpt "fd00:dead:beef::2" "IPv6 netns-side veth address (stable ULA).";
      netnsIp6Prefix = intOpt 64 "IPv6 prefix length for the veth link.";
      netnsName = plainOpt types.str "agent-sandbox";
      policyTimeout = floatOpt 365.0 "Seconds policy clients wait without hearing from policyd before giving up.";
      queueNumber = intOpt 0 "NFQUEUE number used by nftables and agent-sandbox-nfq.";
      verdictGate.enable = boolOpt true "Fail denied destinations in the kernel at connect time from the published verdict map.";
      vethHost = plainOpt types.str "asbx-host";
      vethNetns = plainOpt types.str "asbx-ns";
    }
    //
      declAllowDeny ruleType
        "Hosts allowed without interactive approval (merged under user/project policy)."
        "Hosts denied even when another policy allows them.";

    packages = listOpt (types.submodule (
      { config, ... }:
      {
        options = packageOptions // {
          binaries = mkOption {
            type = types.listOf (
              types.coercedTo types.str (name: { inherit name; }) (sub (binaryOptions config))
            );

            example = lib.literalExpression ''
              [
                { name = "vibe"; launchHook.sandboxed = "unset XDG_DATA_HOME"; }
                "vibe-acp"
              ]
            '';

            default = [ (lib.baseNameOf (lib.getExe config.package)) ];
            defaultText = lib.literalExpression "[ (lib.baseNameOf (lib.getExe package)) ]";
            description = "Executables in the package's ``bin`` to sandbox.";
          };
        };
      }
    )) [ ] "Packages wrapped for sandboxed execution.";

    policy = {
      approvalTimeout = floatOpt 300.0 "Seconds a user has to answer an approval prompt.";
      autoSpawnPolicyUi = boolOpt true "Auto-spawn ``agent-sandbox-ui`` as the requesting user when no UI is connected.";

      dbus = {
        enable = en "filtered session and system D-Bus access for sandboxes (requires gates.resources.enable)";
        socketDirectory = strOpt "/run/user" "Host directory used for per-sandbox D-Bus relay sockets.";
        upstreamAddress = nullStrOpt "Optional session D-Bus upstream address; defaults to DBUS_SESSION_BUS_ADDRESS.";
      }
      // declRule dbusRuleType "D-Bus capabilities";

      exportedJson = plainOpt types.str "/var/lib/agent-sandbox/exported-policy.json";
      filesystem = declRule filesystemRuleType "Filesystem rules";
      fuse.enable = boolOpt true "Let sandboxed processes mount FUSE filesystems through policyd's mount-namespace shim.";
      interactiveApproval = boolOpt true "Block unknown requests in policyd until approved or denied.";
      pauseClockWhileFrozen = boolOpt false "Pause sandbox CLOCK_MONOTONIC/CLOCK_BOOTTIME while frozen for an approval prompt (requires Linux 6.18+ and network.enable).";
      remoteHosts = remoteHostsOption;
      resources = declRule resourceRuleType "Resource rules";
      secrets = declRule secretRuleType "Secret Service rules";
      socketPath = plainOpt types.str "/run/agent-sandbox/policy.sock";

      sudo =
        declAllowDeny sudoRuleType
          "Sudo command rules allowed without interactive approval. sudoPolicy remains the master switch for elevation."
          "Sudo command rules denied even when another policy allows them. sudoPolicy remains the master switch for elevation.";

      uiBackend = enumOpt "qt-dialog none" "qt-dialog" ''
        Dialog backend for approval prompts: ``qt-dialog`` (packaged Qt6 helper) or ``none`` (manual ``agent-sandbox-approve``).
      '';
    };

    projectDirs =
      listOpt
        (strChk (lib.hasPrefix "~/") (
          path: "agent-sandbox.projectDirs entries must start with ~/, got: ${path}"
        ))
        [ ]
        ''
          Directories under ``$HOME`` that every project has its own copy of. A
          sandbox sees its project's copy at the usual path, and neither the host's
          directory nor another project's copy. The copies persist in
          ``~/.local/state/agent-sandbox/<project>-<hash>``.
        '';

    remoteHosts = {
      enable = en "brokered SSH with remote filesystem and network decisions";
      pauseClockWhileFrozen = boolOpt false "Exclude approval waits from remote command clock reads and absolute monotonic sleeps.";
    };

    sudoPolicy =
      enumOpt "deny approve" "deny"
        "How sandboxed programs may invoke sudo (``deny`` blocks elevation; ``approve`` routes through policyd).";
  }
  // mountOptions;

  config = lib.mkIf cfg.enable {
    assertions =
      let
        a = assertion: message: { inherit assertion message; };
        cAlt = hp.http3.enable || hp.http3.altUdpPorts == [ ];
        cCa = (ca == null) == (ck == null) && credentialPathValid ca && credentialPathValid ck;
        cCidr = lib.all cidrValid hp.upstreamAllowCidrs;
        cClkNet = !p.pauseClockWhileFrozen || n.enable;
        cClkVer =
          !p.pauseClockWhileFrozen || lib.versionAtLeast config.boot.kernelPackages.kernel.version "6.18";
        cDbus = !p.dbus.enable || g.resources.enable;
        cGid = hp.gid == null || hp.gid > 0;
        cH3 = !hp.http3.enable || hp.enable;
        cId = credentialPathValid hp.upstreamClientIdentitiesFile;
        cProxy = !hp.enable || n.enable;
        cProxyRules = hp.enable || proxyRuleUrls == [ ];
        cRem = rh.enable -> n.enable && g.resources.enable;
        cRemPol = (p.remoteHosts == { } && !pkgRem) || rh.enable;
        cSec = allSecretRules == [ ] || p.dbus.enable;
        cSecHost = lib.all (
          r: !(r.partition == "host" && r.attributes == { } && r.label == null)
        ) allSecretAllowRules;
        cSecRes = lib.all (r: !(secretRuleHasReservedAttr r)) allSecretRules;
        cSock = !lib.hasPrefix "${shared}/" p.socketPath;
        ca = hp.caCertificateFile;
        ck = hp.caPrivateKeyFile;
        dupNames = lib.concatStringsSep ", " duplicatePolicyNames;
        g = cfg.gates;
        hp = n.httpProxy;
        invNames = lib.concatMapStringsSep ", " packageEffectiveName invalidPackageNames;
        n = cfg.network;
        p = cfg.policy;
        pkgRem = lib.any (x: (x.policy.remoteHosts or { }) != { }) cfg.packages;
        proxyUrls = lib.optionalString (
          proxyRuleUrls != [ ]
        ) " (configured URLs: ${lib.concatStringsSep ", " proxyRuleUrls})";
        rh = cfg.remoteHosts;
        shareNames = lib.concatMapStringsSep ", " packageEffectiveName packagesSharingLaunchOptions;
        shared = agentSandboxLib.sandboxSharedDir;
      in
      [
        (a cRem "agent-sandbox.remoteHosts.enable requires network.enable and gates.resources.enable")
        (a cRemPol "agent-sandbox.policy.remoteHosts and package policy.remoteHosts rules require agent-sandbox.remoteHosts.enable = true")
        # Sandboxes bind the shared directory, so the host control socket must live outside it.
        (a cSock "agent-sandbox.policy.socketPath must not be inside ${shared}")
        (a cDbus "agent-sandbox.policy.dbus.enable requires gates.resources.enable")
        (a cProxy "agent-sandbox.network.httpProxy.enable requires network.enable")
        (a cProxyRules "agent-sandbox.network.httpProxy.declarativeAllow/declarativeDeny require httpProxy.enable${proxyUrls}")
        (a cCa "agent-sandbox HTTP proxy CA certificate and key must be supplied together and use absolute paths")
        (a cCidr "agent-sandbox.network.httpProxy.upstreamAllowCidrs entries must be non-empty CIDR strings")
        (a cId "agent-sandbox HTTP proxy upstreamClientIdentitiesFile must use an absolute path")
        (a cGid "agent-sandbox.network.httpProxy.gid must be nonzero when explicitly configured")
        (a cH3 "agent-sandbox.network.httpProxy.http3.enable requires httpProxy.enable")
        (a cAlt "agent-sandbox.network.httpProxy.http3.altUdpPorts requires http3.enable")
        (a (invalidPackageNames == [ ])
          "agent-sandbox package names must be non-empty and contain neither '/' nor '..', got: ${invNames}"
        )
        (a (duplicatePolicyNames == [ ])
          "agent-sandbox packages declaring policy must have unique effective names (each emits /etc/agent-sandbox/packages/<name>.json); duplicates: ${dupNames}"
        )
        (a (packagesSharingLaunchOptions == [ ])
          "agent-sandbox packages that list several binaries must set launchArgs and launchHook in each binaries entry, not on the package: ${shareNames}"
        )
        (a cSec "agent-sandbox.policy.secrets rules require agent-sandbox.policy.dbus.enable = true")
        (a cSecHost "agent-sandbox host secret allow rules must specify at least one attribute or a label")
        (a cSecRes "agent-sandbox secret rule attributes must not use reserved `agent-sandbox:` prefix")
        (a cClkNet "agent-sandbox.policy.pauseClockWhileFrozen requires network.enable (agent-sandbox-enter creates the time namespace)")
        (a cClkVer "agent-sandbox.policy.pauseClockWhileFrozen requires Linux 6.18 or newer (boot.kernelPackages)")
      ];

    boot = lib.mkIf cfg.policy.pauseClockWhileFrozen {
      extraModulePackages = [
        (config.boot.kernelPackages.callPackage ../../../packages/agent-sandbox-timens { })
      ];

      kernelModules = [ "agent_sandbox_timens" ];
    };

    environment = {
      etc = lib.listToAttrs (
        map (value: {
          name = "agent-sandbox/packages/${packageEffectiveName value}.json";
          value.text = builtins.toJSON (packagePolicyJson value.policy);
        }) (lib.filter packageHasPolicy cfg.packages)
      );

      sessionVariables.AGENT_SANDBOX_UI_BACKEND = cfg.policy.uiBackend;
      systemPackages = (map wrapOne cfg.packages) ++ [ policyPkg ];
    };

    nixpkgs.overlays = lib.mkAfter [
      (final: _: {
        agentSandbox = {
          inherit (agentSandboxLib)
            defaultCommonPkgs
            defaultDevicePaths
            mkWrapPackage
            ;

          inherit policyPkg;
          wrapPackage = agentSandboxLib.mkWrapPackage final;
        };
      })
    ];

    systemd = {
      services.agent-sandbox-policy.environment = {
        AGENT_SANDBOX_FS_IGNORE_STATIC_ALLOWS =
          if cfg.gates.filesystem.ignoreStaticAllows then "true" else "false";

        AGENT_SANDBOX_REMOTE_HOSTS = lib.mkIf cfg.remoteHosts.enable "1";
      };

      user = lib.mkIf cfg.remoteHosts.enable {
        services.agent-sandbox-remote =
          let
            sockets = [
              "agent-sandbox-remote.socket"
              "agent-sandbox-ssh-agent.socket"
            ];
          in
          {
            after = sockets;
            requires = sockets;

            serviceConfig = {
              ExecStart = "${policyPkg}/bin/agent-sandbox-remote-broker";
              KillMode = "process";
              LimitNOFILE = 8192;
              LockPersonality = true;
              NoNewPrivileges = true;

              RestrictAddressFamilies = [
                "AF_UNIX"
                "AF_INET"
                "AF_INET6"
              ];

              RestrictRealtime = true;
              RestrictSUIDSGID = true;
              TasksMax = 512;
              UMask = "0077";
            };

            environment = {
              AGENT_SANDBOX_POLICY_SOCKET = cfg.policy.socketPath;
              AGENT_SANDBOX_REMOTE_LIBEXEC = "${policyPkg}/libexec/agent-sandbox";
              AGENT_SANDBOX_REMOTE_PAUSE_CLOCK = lib.mkIf cfg.remoteHosts.pauseClockWhileFrozen "1";
              SSL_CERT_FILE = lib.mkDefault "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
            };

            path = [
              pkgs.openssh
              pkgs.coreutils
            ];

            restartIfChanged = false;
          };

        sockets = {
          agent-sandbox-remote = remoteSocket "remote";
          agent-sandbox-ssh-agent = remoteSocket "agent";
        };
      };
    };

    warnings =
      let
        hasLegacy = rules: lib.any (r: r.target.destination == "org.freedesktop.secrets") rules;
        legacyPkgs = map packageEffectiveName (
          lib.filter (pkg: hasLegacy (pkg.policy.dbus.allow ++ pkg.policy.dbus.deny)) cfg.packages
        );
        msg =
          p:
          "agent-sandbox.${p}policy.dbus contains literal `org.freedesktop.secrets` rules; Secret Service traffic is governed exclusively by `agent-sandbox.policy.secrets`.";
      in
      lib.optional (hasLegacy (cfg.policy.dbus.declarativeAllow ++ cfg.policy.dbus.declarativeDeny)) (
        msg ""
      )
      ++ map (n: msg "packages.${n}.") legacyPkgs;
  };
}
