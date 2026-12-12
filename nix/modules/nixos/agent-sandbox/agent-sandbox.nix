{
  config,
  lib,
  pkgs,
  inputs,
  ...
}:
let
  inherit (agentSandboxLib)
    dbusRuleJson
    httpRuleJson
    packageHasPolicy
    secretRuleJson
    ;
  agentSandboxLib = import ./lib.nix {
    inherit lib;
    inherit (flake) jail-nix;
  };
  # A binary takes every per-binary package option, defaulting to the value
  # set on its package.
  binaryOptions =
    packageConfig:
    lib.mapAttrsRecursiveCond (value: !lib.isOption value)
      (
        path: option:
        option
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
      name = lib.mkOption {
        type = lib.types.str;
        description = "Executable name in the package's ``bin``.";
      };
    };
  cfg = config.agent-sandbox;
  cidrValid = value: builtins.match "^.+/.+$" value != null;
  credentialPathValid =
    path:
    path == null || (lib.hasPrefix "/" path && !(lib.hasInfix "\n" path) && !(lib.hasInfix "\r" path));
  dbusFdMetadataType = lib.types.submodule {
    options = {
      kind = lib.mkOption {
        type = lib.types.str;
        default = "unknown";
      };

      readOnly = lib.mkOption {
        type = lib.types.bool;
        default = false;
      };
    };
  };
  dbusRuleType = lib.types.submodule {
    options = {
      comment = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
      };

      target = lib.mkOption { type = dbusTargetType; };
    };
  };
  dbusTargetType = lib.types.submodule {
    options = {
      anyFdMetadata = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Match any file-descriptor metadata, ignoring `fdMetadata`.";
      };

      arguments = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Globs for the arguments that name what the call acts on, one per argument. Empty matches any arguments.";
      };

      bus = lib.mkOption {
        type = lib.types.enum [
          "session"
          "system"
        ];

        default = "session";
      };

      destination = lib.mkOption { type = lib.types.str; };

      fdMetadata = lib.mkOption {
        type = lib.types.listOf dbusFdMetadataType;
        default = [ ];
      };

      interface = lib.mkOption { type = lib.types.str; };
      member = lib.mkOption { type = lib.types.str; };

      messageKind = lib.mkOption {
        type = lib.types.enum [
          "method_call"
          "method_return"
          "error"
          "signal"
        ];

        default = "method_call";
      };

      objectPath = lib.mkOption { type = lib.types.str; };
      signature = lib.mkOption { type = lib.types.str; };
    };
  };
  filesystemAccessType = lib.types.enum [
    "read"
    "write"
    "read_write"
    "execute"
    "all"
  ];
  filesystemRuleType = lib.types.submodule {
    options = {
      access = lib.mkOption {
        type = filesystemAccessType;
        default = "all";
        description = "Access mode covered by this rule.";
      };

      path = lib.mkOption {
        type = policyPathType;
        description = "Filesystem path matched by this rule. ${policyPathDescription}";
      };
    };
  };
  flake = import ../../../lib/consumer.nix { inherit inputs pkgs; };
  # The Rust workspace package installs agent-sandbox-fs-arm and agent-sandbox-fsmon.
  fsArmPkg = policyPkg;
  hiddenPathDescription = ''
    Paths masked inside dynamic-FS sandboxes (``gates.filesystem.enable``).
    The wrapper bind-mounts the host root, then overlays these entries so
    the sandbox cannot see their contents: directories become empty tmpfs
    mounts, files become ``/dev/null``. Use ``~/...`` for paths under the
    invoking user's ``$HOME``, or ``/...`` for absolute host paths.
  '';
  hiddenPathType = mountPathType;
  http10OriginType = lib.types.addCheck httpUrlType (
    origin:
    let
      match = builtins.match "^https?://([[][0-9A-Fa-f:.]+[]]|[^/:@#[:space:]]+)(:[0-9]{1,5})?(/[^#[:space:]]*)?$" origin;
      path = if match == null then null else builtins.elemAt match 2;
    in
    lib.assertMsg (builtins.match ".*[*?].*" origin == null && (path == null || path == "/"))
      "agent-sandbox HTTP/1.0 upstream origins must be exact HTTP(S) origins without globs or paths, got: ${origin}"
  );
  httpMethodType = lib.types.addCheck lib.types.str (
    method:
    lib.assertMsg (
      builtins.stringLength method <= 64 && builtins.match "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$" method != null
    ) "agent-sandbox HTTP rule methods must contain valid HTTP method tokens, got: ${method}"
  );
  httpRuleType = lib.types.submodule {
    options = {
      allMethods = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Match every HTTP method at this URL.";
      };

      comment = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional operator comment for this rule.";
      };

      methods = lib.mkOption {
        type = lib.types.nullOr (lib.types.listOf httpMethodType);
        default = null;
        description = "HTTP method token list to match; empty means all methods only with allMethods = true.";
      };

      port = lib.mkOption {
        type = lib.types.nullOr (lib.types.ints.between 1 65535);
        default = null;
        description = "Explicit TCP port for this rule (1-65535). When null, the port derives from the URL authority, else the scheme default (80 for HTTP, 443 for HTTPS). A URL-embedded port and an explicit port must agree; generated policy always emits a numeric port with a port-less URL.";
      };

      url = lib.mkOption {
        type = httpUrlType;
        description = "Absolute HTTP(S) URL to match.";
      };
    };
  };
  httpRules = {
    type = lib.types.listOf httpRuleType;
    default = [ ];
  };
  httpUrlType = lib.types.addCheck lib.types.str (
    url:
    let
      match = builtins.match "^https?://([[][0-9A-Fa-f:.]+[]]|[^/:@#[:space:]]+)(:[0-9]{1,5})?(/[^#[:space:]]*)?$" url;
      normalizedPort =
        if portDigits == null then
          null
        else
          let
            normalized = builtins.match "0*([1-9][0-9]*|0)" portDigits;
          in
          if normalized == null then null else builtins.elemAt normalized 0;
      port = if match == null then null else builtins.elemAt match 1;
      portDigits =
        if port == null then null else builtins.substring 1 (builtins.stringLength port - 1) port;
      portValue =
        if normalizedPort == null then null else builtins.tryEval (builtins.fromJSON normalizedPort);
    in
    lib.assertMsg
      (
        match != null
        && (port == null || (portValue.success && portValue.value >= 1 && portValue.value <= 65535))
      )
      "agent-sandbox HTTP rule url must be an absolute HTTP(S) URL with valid glob syntax and no fragment, got: ${url}"
  );
  isValidMountPath = path: path == "~" || lib.hasPrefix "~/" path || lib.hasPrefix "/" path;
  mergePackageMounts =
    pkgCfg:
    pkgCfg
    // {
      hiddenPaths = lib.unique (cfg.hiddenPaths ++ pkgCfg.hiddenPaths);
      readonlyDirs = lib.unique (cfg.readonlyDirs ++ sharedRuntimeReadonly ++ pkgCfg.readonlyDirs);
      readonlyFiles = lib.unique (cfg.readonlyFiles ++ pkgCfg.readonlyFiles);
      readwriteDirs = lib.unique (cfg.readwriteDirs ++ pkgCfg.readwriteDirs);
      readwriteFiles = lib.unique (cfg.readwriteFiles ++ pkgCfg.readwriteFiles);
    };
  mountOptions = {
    readonlyDirs = lib.mkOption {
      type = lib.types.listOf mountPathType;
      default = [ ];
      description = "Directories mounted read-only. ${mountPathDescription}";
    };

    readonlyFiles = lib.mkOption {
      type = lib.types.listOf mountPathType;
      default = [ ];
      description = "Files mounted read-only. ${mountPathDescription}";
    };

    readwriteDirs = lib.mkOption {
      type = lib.types.listOf mountPathType;
      default = [ ];
      description = "Directories mounted read-write. ${mountPathDescription}";
    };

    readwriteFiles = lib.mkOption {
      type = lib.types.listOf mountPathType;
      default = [ ];
      description = "Files mounted read-write. ${mountPathDescription}";
    };
  };
  mountPathDescription = ''
    Each entry must be an absolute path: `~/...` under the invoking user's `$HOME`
    (for example `"~/.agents"`), or `/...` on the host (for example `"/run/user/1000"`).
  '';
  mountPathType = lib.types.addCheck lib.types.str (
    path:
    lib.assertMsg (isValidMountPath path) ''
      agent-sandbox mount path must start with ~/ or / (for example "~/.agents" or "/run/user/1000"), got: ${path}
    ''
  );
  packageEffectiveName =
    value:
    if value.name != null then value.name else value.package.pname or (lib.getName value.package);
  packageNameValid = name: name != "" && !(lib.hasInfix "/" name) && !(lib.hasInfix ".." name);
  packageOptions = mountOptions // {
    package = lib.mkOption {
      type = lib.types.package;
      description = "The package to wrap.";
    };

    devicePaths = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = agentSandboxLib.defaultDevicePaths;

      description = ''
        Extra device nodes to bind into the jail (rw). Standard NVIDIA devices
        (including nvidia-fs when enabled) are bound automatically.
      '';
    };

    exposeWorkingDirectory = lib.mkOption {
      type = lib.types.bool;
      default = true;
    };

    extraBwrapArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
    };

    extraPkgs = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
    };

    hiddenPaths = lib.mkOption {
      type = lib.types.listOf hiddenPathType;
      default = [ ];

      description = ''
        ${hiddenPathDescription}
        Merged with ``agent-sandbox.hiddenPaths`` for this package only.
      '';
    };

    launchArgs = {
      sandboxed = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        example = [ "--dangerously-skip-permissions" ];
        default = [ ];

        description = ''
          Arguments prepended to this package's sandboxed executable arguments.
          Each entry is passed literally, without shell expansion.
          Caller-supplied arguments follow these arguments.
        '';
      };

      unsandboxed = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];

        description = ''
          Arguments prepended only to unsandboxed launches, through the unsafe alias
          or the original binary when ``replaceOriginalBinary`` is false.
          Each entry is passed literally, without shell expansion.
          Caller-supplied arguments follow these arguments.
        '';
      };
    };

    launchHook = {
      sandboxed = lib.mkOption {
        type = lib.types.lines;
        example = "unset XDG_DATA_HOME";
        default = "";

        description = ''
          Bash code run immediately before this package's sandboxed executable,
          inside the sandbox. Use it to unset or export environment variables or
          perform package-specific initialization. The default is empty.
        '';
      };

      unsandboxed = lib.mkOption {
        type = lib.types.lines;
        example = "unset XDG_DATA_HOME";
        default = "";

        description = ''
          Bash code run immediately before unsandboxed launches, through the unsafe
          alias or the original binary when ``replaceOriginalBinary`` is false.
          This hook runs on the host, without credential filtering.
        '';
      };
    };

    name = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Package name used for sandbox session attribution and per-package policy files; when null, uses the wrapped binary name.";
    };

    policy = lib.mkOption {
      type = lib.types.submodule {
        options = {
          dbus = {
            allow = lib.mkOption {
              type = lib.types.listOf dbusRuleType;
              default = [ ];
              description = "D-Bus capabilities allowed without interactive approval for this package.";
            };

            deny = lib.mkOption {
              type = lib.types.listOf dbusRuleType;
              default = [ ];
              description = "D-Bus capabilities denied for this package even when another policy allows them.";
            };
          };

          filesystem = {
            allow = lib.mkOption {
              type = lib.types.listOf filesystemRuleType;
              default = [ ];
              description = "Filesystem rules allowed without interactive approval for this package.";
            };

            deny = lib.mkOption {
              type = lib.types.listOf filesystemRuleType;
              default = [ ];
              description = "Filesystem rules denied for this package even when another policy allows them.";
            };
          };

          network = {
            direct = {
              allow = lib.mkOption {
                type = lib.types.listOf ruleType;
                default = [ ];
                description = "Hosts allowed without interactive approval for this package.";
              };

              deny = lib.mkOption {
                type = lib.types.listOf ruleType;
                default = [ ];
                description = "Hosts denied for this package even when another policy allows them.";
              };
            };

            http = {
              allow = lib.mkOption {
                inherit (httpRules) type;
                default = [ ];
                description = "HTTP(S) URL rules allowed without interactive approval for this package.";
              };

              deny = lib.mkOption {
                inherit (httpRules) type;
                default = [ ];
                description = "HTTP(S) URL rules denied for this package even when another policy allows them.";
              };
            };
          };

          remoteHosts = remoteHostsOption;

          resources = {
            allow = lib.mkOption {
              type = lib.types.listOf resourceRuleType;
              default = [ ];
              description = "Resource rules allowed without interactive approval for this package.";
            };

            deny = lib.mkOption {
              type = lib.types.listOf resourceRuleType;
              default = [ ];
              description = "Resource rules denied for this package even when another policy allows them.";
            };
          };

          secrets = {
            allow = lib.mkOption {
              type = lib.types.listOf secretRuleType;
              default = [ ];
              description = "Secret Service rules allowed without interactive approval for this package.";
            };

            deny = lib.mkOption {
              type = lib.types.listOf secretRuleType;
              default = [ ];
              description = "Secret Service rules denied for this package even when another policy allows them.";
            };
          };

          sudo = {
            allow = lib.mkOption {
              type = lib.types.listOf sudoRuleType;
              default = [ ];
              description = "Sudo command rules allowed without interactive approval for this package.";
            };

            deny = lib.mkOption {
              type = lib.types.listOf sudoRuleType;
              default = [ ];
              description = "Sudo command rules denied for this package even when another policy allows them.";
            };
          };
        };
      };

      default = { };
      description = "Per-package declarative policy; declaring a rule removes the approval prompt for this package only.";
    };

    replaceOriginalBinary = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Install the sandbox launcher as the original program name.";
    };

    runtimeReadonlyDirs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = agentSandboxLib.defaultRuntimeReadonlyDirs;
    };

    unsafeAliasPrefix = lib.mkOption {
      type = lib.types.str;
      default = "unsafe-";
      description = "Prefix for the unsandboxed executable when replaceOriginalBinary is true.";
    };
  };
  packagePolicyJson =
    policy:
    {
      network = {
        direct = {
          allow = map (r: { inherit (r) host port; }) policy.network.direct.allow;
          deny = map (r: { inherit (r) host port; }) policy.network.direct.deny;
        };

        http = {
          allow = map httpRuleJson policy.network.http.allow;
          deny = map httpRuleJson policy.network.http.deny;
        };
      };

      sudo = {
        allow = map (r: { inherit (r) argv; }) policy.sudo.allow;
        deny = map (r: { inherit (r) argv; }) policy.sudo.deny;
      };
    }
    // lib.optionalAttrs (policy.remoteHosts != { }) { remote_hosts = policy.remoteHosts; }
    // lib.optionalAttrs (policy.filesystem.allow != [ ] || policy.filesystem.deny != [ ]) {
      filesystem = {
        allow = map (r: { inherit (r) access path; }) policy.filesystem.allow;
        deny = map (r: { inherit (r) access path; }) policy.filesystem.deny;
      };
    }
    // lib.optionalAttrs (policy.resources.allow != [ ] || policy.resources.deny != [ ]) {
      resources = {
        allow = map (r: { inherit (r) access kind path; }) policy.resources.allow;
        deny = map (r: { inherit (r) access kind path; }) policy.resources.deny;
      };
    }
    // lib.optionalAttrs (policy.dbus.allow != [ ] || policy.dbus.deny != [ ]) {
      dbus = {
        allow = map dbusRuleJson policy.dbus.allow;
        deny = map dbusRuleJson policy.dbus.deny;
      };
    }
    // lib.optionalAttrs (policy.secrets.allow != [ ] || policy.secrets.deny != [ ]) {
      secrets = {
        allow = map secretRuleJson policy.secrets.allow;
        deny = map secretRuleJson policy.secrets.deny;
      };
    };
  # Launch arguments and hooks are one program's command line and environment.
  # Set on the package they are shorthand for its only binary.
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
  policyContextEnabled =
    cfg.network.enable
    || cfg.gates.filesystem.enable
    || cfg.sudoPolicy == "approve"
    || lib.any packageHasPolicy cfg.packages;
  policyPathDescription = ''
    Each path must start with ~/ under the invoking user's $HOME (for example
    "~/.agents"), /... on the host (for example "/run/user/1000"), or ./ for
    project-relative paths.
  '';
  policyPathType = lib.types.addCheck lib.types.str (
    path:
    lib.assertMsg (isValidMountPath path || lib.hasPrefix "./" path) ''
      agent-sandbox policy rule path must start with ~/ or / (for example "~/.agents" or "/run/user/1000"), or ./ for project-relative paths, got: ${path}
    ''
  );
  policyPkg = flake.package "agent-sandbox";
  remoteFilesystemRuleType = lib.types.addCheck filesystemRuleType (
    rule:
    lib.assertMsg (
      !lib.hasPrefix "./" rule.path
    ) "Remote ./ paths require a workspace in the project's .agent-sandbox policy."
  );
  remoteHostsOption = lib.mkOption {
    type = lib.types.attrsOf (
      lib.types.submodule {
        options = {
          deny = ruleList (
            lib.types.enum [
              "exec"
              "sftp"
            ]
          );

          filesystem = {
            allow = ruleList remoteFilesystemRuleType;
            deny = ruleList remoteFilesystemRuleType;
          };

          group_deny = ruleList lib.types.str;

          network = {
            direct = {
              allow = ruleList ruleType;
              deny = ruleList ruleType;
            };

            http = {
              allow = lib.mkOption (httpRules // { apply = map httpRuleJson; });
              deny = lib.mkOption (httpRules // { apply = map httpRuleJson; });
            };
          };

          resources = {
            allow = ruleList resourceRuleType;
            deny = ruleList resourceRuleType;
          };
        };
      }
    );

    default = { };
    description = "SSH destinations or space-separated groups with remote file and egress rules. Glob keys share rules across declared destinations.";
  };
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
  resourceAccessType = lib.types.enum [
    "connect"
    "send"
    "all"
    "open_read"
    "open_write"
    "open_read_write"
  ];
  resourceRuleType = lib.types.submodule {
    options = {
      access = lib.mkOption {
        type = resourceAccessType;
        description = "Access mode covered by this rule.";
      };

      kind = lib.mkOption {
        type = lib.types.enum [
          "unix_socket"
          "device"
        ];

        description = "Kind of capability-granting resource matched by this rule.";
      };

      path = lib.mkOption {
        type = policyPathType;
        description = "Path of the socket or device node matched by this rule. ${policyPathDescription}";
      };
    };
  };
  ruleList =
    type:
    lib.mkOption {
      type = lib.types.listOf type;
      default = [ ];
    };
  ruleType = lib.types.submodule {
    options = {
      host = lib.mkOption { type = lib.types.str; };
      port = lib.mkOption { type = lib.types.port; };
    };
  };
  runtime = agentSandboxLib.mkRuntime {
    netnsEnter = "${config.security.wrapperDir}/agent-sandbox-enter";
    rootCfg = cfg;
  };
  secretRuleHasReservedAttr =
    rule: lib.any (lib.hasPrefix "agent-sandbox:") (lib.attrNames rule.attributes);
  secretRuleType = lib.types.submodule {
    options = {
      access = lib.mkOption {
        type = lib.types.enum [
          "read"
          "write"
          "read_write"
          "delete"
          "all"
        ];

        description = "Secret access level granted or denied by this rule.";
      };

      attributes = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        description = "Subset attribute patterns (`key = glob-or-literal`).";
      };

      collection = lib.mkOption {
        type = lib.types.str;
        default = "default";
        description = "Collection selector (`default`, a concrete collection name, or a glob such as `*`).";
      };

      comment = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional operator comment for this rule.";
      };

      label = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional item label pattern (required on `host` allow rules when `attributes` is empty).";
      };

      partition = lib.mkOption {
        type = lib.types.enum [
          "own_package"
          "host"
        ];

        description = "Secret partition matched by this rule (`own_package` or `host`).";
      };
    };
  };
  sharedRuntimeReadonly = lib.optional cfg.network.enable "/run/netns";
  sudoGuardPkg = import ./sudo-guard.nix {
    inherit pkgs policyPkg;
    policy = cfg.sudoPolicy;
  };
  sudoRuleType = lib.types.submodule {
    options.argv = lib.mkOption {
      type = lib.types.addCheck (lib.types.listOf lib.types.str) (
        argv:
        lib.assertMsg (builtins.length argv > 0) ''
          agent-sandbox sudo rule argv must be a non-empty command list (for example ["systemctl" "restart"]), got: ${builtins.toJSON argv}
        ''
      );

      description = ''
        Command prefix (argv[0] and arguments) matched by this rule. A rule
        matches any command line that starts with these elements, so
        trailing arguments are allowed: an allow rule for
        `["nixos-rebuild" "switch"]` also allows
        `nixos-rebuild switch -I nixos-config=/tmp/other.nix`. Elements may
        use glob patterns. A command approved at runtime and remembered is
        matched the same way, so approving `sudo systemctl restart nginx`
        remembers every command line that starts with it.
      '';
    };
  };
  # The Rust workspace package also installs agent-sandbox-syscall-arm and
  # agent-sandbox-syscall-broker. We expose both as `syscallArmPkg` so the
  # sandbox entry chain can prepend the arm helper that installs the seccomp
  # user-notification filter; the broker is spawned by policyd (see the
  # `agent-sandbox-nfq` / `agent-sandbox-policyd` systemd units).
  syscallArmPkg = policyPkg;
  wrapOne =
    value:
    agentSandboxLib.mkWrapPackage pkgs (
      {
        inherit (value) package;
        binaries = map mergePackageMounts value.binaries;
      }
      // {
        inherit runtime;

        inherit (runtime)
          dbus
          network
          policySocket
          ;

        inherit policyPkg;
        dbusProxyPkg = policyPkg;
        filesystemGate = cfg.gates.filesystem.enable;
        packageName = packageEffectiveName value;
        # Register the sandbox session when this package declares policy, even
        # when no global policy gate is enabled, so its package layer applies.
        policyContext = runtime.policyContext || packageHasPolicy value;
        sudoGuard = sudoGuardPkg;
      }
      // lib.optionalAttrs cfg.policy.fuse.enable {
        # Plain copies, not symlinks: bubblewrap binds the shim over the hidden
        # /run/wrappers/bin entries, and a copy keeps the store closure reachable.
        fuseGuard = pkgs.runCommand "agent-sandbox-fusermount" { } ''
          install -Dm755 ${policyPkg}/bin/agent-sandbox-fusermount $out/bin/fusermount3
          install -Dm755 ${policyPkg}/bin/agent-sandbox-fusermount $out/bin/fusermount
        '';
      }
      // lib.optionalAttrs cfg.gates.filesystem.enable {
        inherit fsArmPkg;
      }
      //
        lib.optionalAttrs
          (
            cfg.gates.filesystem.enable
            || (cfg.gates.syscalls.enable && cfg.network.enable)
            || cfg.gates.resources.enable
          )
          {
            inherit syscallArmPkg;
          }
      // lib.optionalAttrs cfg.gates.resources.enable {
        resourceGate = true;
      }
    );

in
{
  options.agent-sandbox = {
    enable = lib.mkEnableOption "jail.nix bubblewrap sandbox + optional network policy for wrapped packages";

    gates = {
      filesystem = {
        enable = lib.mkEnableOption ''
          kernel-mediated dynamic filesystem access approval via fanotify.
          Controls filesystem access at runtime using path-based allow/deny rules.
          The first process inside each sandbox becomes agent-sandbox-fs-arm,
          Dynamic filesystem mode traps unsupported directory/device/metadata,
          timestamp, and fallocate mutations before tracee-pointer classification.
          Approved rename, link, symlink, unlink, truncate, and directory
          mutations are emulated by the broker using captured syscall arguments;
          the original syscall is not continued after approval. Denied mutations
          fail closed. Use static bubblewrap mounts and predeclared writable
          directories for workloads such as package installs. Static bubblewrap
          mounts remain the structural read-only/read-write boundary.
          Disabled by default. When disabled, no fs-arm helper or fsmon process
          is used and there is no kernel-level filesystem mediation.
        '';

        ignoreStaticAllows = lib.mkOption {
          type = lib.types.bool;
          default = true;

          description = ''
            Let the filesystem monitor skip repeat open and execute events for
            statically allowed regular files the sandbox cannot write: files on
            read-only filesystems, and root-owned files without group or other
            write permission, such as the Nix store. Read-only bind mounts do
            not qualify. Hard links to a denied file go to policyd.

            The monitor requests current merged filesystem rules every second
            and flushes ignore marks before replacing its local snapshot. A
            failed refresh disables local grants and flushes marks. Marks also
            flush on shutdown. If flushing fails, the monitor stops its sandbox
            rather than leaving stale grants active. Marks require a launcher
            registered with policyd in its own agent scope: the monitor stops
            the sandbox by killing the launcher, and policyd then kills the
            scope.

            Disable to receive a permission event on every open, including
            opens the monitor can allow from its current policy snapshot.
          '';
        };
      };

      resources.enable = lib.mkEnableOption ''
        seccomp-backed resource gates for all AF_UNIX sockets and
        broker-opened host device nodes under /dev in dynamic filesystem mode.
        Requires gates.filesystem.enable. Whenever the syscall-arm helper is
        wired, the sandbox also runs under a Landlock domain that blocks device
        nodes and UNIX sockets the broker has not opened for it; this needs a
        kernel with Landlock ABI 9 (Linux 7.1), and the sandbox refuses to start without it.
      '';

      syscalls.enable = lib.mkEnableOption ''
        kernel-mediated seccomp user-notification gate for packet-emitting syscalls.
        The arm helper installs a seccomp filter inside the sandbox, then execs its
        argv tail. The host-side broker (``agent-sandbox-syscall-broker``) consults policyd
        before allowing or denying the syscall. The user-visible benefit is that a
        short-timeout UDP client such as ``dig @1.1.1.1 +time=2`` blocks inside the
        kernel until the approval prompt is answered, instead of returning before
        the prompt renders. NFQUEUE remains in place as a backstop. Disabled by
        default. When disabled, no syscall-arm helper or broker is wired.
      '';
    };

    hiddenPaths = lib.mkOption {
      type = lib.types.listOf hiddenPathType;

      default = [
        "~/.snapshots"
        "/home/.snapshots"
      ];

      description = ''
        ${hiddenPathDescription}

        Defaults to ``~/.snapshots`` and ``/home/.snapshots`` so btrfs snapshot trees are invisible inside
        sandboxes and never hit filesystem policy checks. Set to ``[]`` to
        disable masking entirely, or extend the list with additional paths.
      '';
    };

    network = {
      enable = lib.mkEnableOption "deny-by-default network via netns + NFQUEUE policy enforcement";

      declarativeAllow = lib.mkOption {
        type = lib.types.listOf ruleType;
        default = [ ];
        description = "Hosts allowed without interactive approval (merged under user/project policy).";
      };

      declarativeDeny = lib.mkOption {
        type = lib.types.listOf ruleType;
        default = [ ];
      };

      dnsForwardTarget = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.53:53";

        description = ''
          Upstream DNS server used by agent-sandbox-dns-forwarder for raw DNS
          forwarding. Defaults to the systemd-resolved stub on the host.
        '';
      };

      egressInterfaces = lib.mkOption {
        type = lib.types.attrsOf (lib.types.listOf lib.types.str);

        example.jgu0 = [
          "0.0.0.0/0"
          "::/0"
        ];

        default = { };

        description = ''
          Host interfaces that carry sandbox traffic, mapped to the IPv4 and
          IPv6 destination prefixes routed through each one. Routes are
          installed without a gateway, so this suits point-to-point devices
          such as WireGuard, tun, or XFRM VPN interfaces that are not the
          host's default route. Sandbox egress to other destinations keeps
          the host's main routing table, and network policy still applies to
          every destination. The interface must exist when
          agent-sandbox-netns.service starts.
        '';
      };

      hostIp = lib.mkOption {
        type = lib.types.str;
        default = "169.254.100.1";
      };

      hostIp6 = lib.mkOption {
        type = lib.types.str;
        default = "fd00:dead:beef::1";
        description = "IPv6 host-side veth address (stable ULA).";
      };

      httpProxy = {
        enable = lib.mkEnableOption "transparent HTTP interception through the trusted proxy RPC";

        caCertificateFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Absolute path to a supplied interception CA certificate or chain.";
        };

        caPrivateKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Absolute path to a supplied unencrypted interception CA private key.";
        };

        declarativeAllow = lib.mkOption {
          inherit (httpRules) type;
          default = [ ];

          description = ''
            HTTP(S) URL rules allowed without interactive approval. Each rule
            must set either a non-empty ``methods`` list or ``allMethods = true``.
          '';
        };

        declarativeDeny = lib.mkOption {
          inherit (httpRules) type;
          default = [ ];
          description = "HTTP(S) URL rules denied even when another policy allows them.";
        };

        gid = lib.mkOption {
          type = lib.types.nullOr lib.types.int;
          default = null;
          description = "Optional explicit group ID allowed to connect to the trusted proxy socket; null uses the dedicated proxy group.";
        };

        h2cUpstreamOrigins = lib.mkOption {
          type = lib.types.listOf (lib.types.addCheck http10OriginType (lib.hasPrefix "http://"));
          default = [ ];
          description = "Exact HTTP origins requiring HTTP/2 prior knowledge. Validated at proxy startup; no HTTP/1 fallback.";
        };

        http10UpstreamOrigins = lib.mkOption {
          type = lib.types.listOf http10OriginType;
          default = [ ];

          description = ''
            Exact HTTP(S) origins that may use HTTP/1.0 upstream framing.
            The proxy validates each origin before startup.
          '';
        };

        http3 = {
          enable = lib.mkEnableOption "transparent HTTP/3 interception through UDP port 443";

          altUdpPorts = lib.mkOption {
            type = lib.types.listOf lib.types.port;
            default = [ ];

            description = ''
              Additional UDP ports whose intercepted QUIC traffic terminates at
              the proxy, for validated `Alt-Svc` alternative endpoints.
            '';
          };

          udpPort = lib.mkOption {
            type = lib.types.port;
            default = 443;
            description = "UDP port whose intercepted QUIC traffic terminates at the proxy.";
          };

          upstreamHandshakeTimeoutMs = lib.mkOption {
            type = lib.types.ints.positive;
            default = 2000;
            description = "Maximum time in milliseconds for an upstream QUIC TLS handshake.";
          };
        };

        socketPath = lib.mkOption {
          type = lib.types.str;
          default = "/run/agent-sandbox/proxy-policy.sock";
          description = "Unix socket exposed to the trusted transparent HTTP proxy.";

        };

        upstreamAllowCidrs = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Additional CIDRs the dedicated proxy UID may reach directly.";
        };

        upstreamClientIdentitiesFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;

          description = ''
            Absolute path to a JSON array of upstream mTLS identities. Each entry
            has an exact HTTPS origin, a certificate PEM path, and a private_key
            PEM path. Relative PEM paths resolve against the JSON file directory.
            Set the JSON and PEM files to owner agent-sandbox-proxy:agent-sandbox-proxy
            with mode 0600, and allow that user to traverse their parent directories.
            Credentials are loaded at startup and do not grant policy access to the origin.
          '';
        };

        websocketHttp11Urls = lib.mkOption {
          type = lib.types.listOf httpUrlType;
          default = [ ];
          description = "Absolute HTTP(S) URL glob patterns whose WebSocket upstreams must use HTTP/1.1.";
        };
      };

      loopback = {
        tcpPorts = lib.mkOption {
          type = lib.types.listOf lib.types.port;
          default = [ ];

          description = ''
            TCP localhost ports the host may reach in the sandbox, and IPv6
            [::1] ports shared in both directions. Listed ports skip the
            network policy prompt. Connections use a listener in the
            caller's network namespace when one exists, then fall through to
            the other namespace.
          '';
        };

        udpPorts = lib.mkOption {
          type = lib.types.listOf lib.types.port;
          default = [ ];

          description = ''
            UDP localhost ports the host may reach in the sandbox, and IPv6
            [::1] ports shared in both directions. Listed ports skip the
            network policy prompt. Datagrams use a listener in the caller's
            network namespace when one exists, then fall through to the other
            namespace.
          '';
        };
      };

      netnsIp = lib.mkOption {
        type = lib.types.str;
        default = "169.254.100.2";
      };

      netnsIp6 = lib.mkOption {
        type = lib.types.str;
        default = "fd00:dead:beef::2";
        description = "IPv6 netns-side veth address (stable ULA).";
      };

      netnsIp6Prefix = lib.mkOption {
        type = lib.types.int;
        default = 64;
        description = "IPv6 prefix length for the veth link (ULA /64 for SLAAC compatibility).";
      };

      netnsName = lib.mkOption {
        type = lib.types.str;
        default = "agent-sandbox";
      };

      policyTimeout = lib.mkOption {
        type = lib.types.float;
        default = 365.0;

        description = ''
          Seconds the policy clients (NFQUEUE daemon and HTTP proxy) wait
          without hearing from policyd before giving up on a connection
          check. policyd sends a heartbeat every 10 s while a request is
          pending, so a prompt that waits for the user, or queues behind
          another open dialog, is not withdrawn by this timeout. The
          effective value is at least ``agent-sandbox.policy.approvalTimeout``
          plus the UI registration wait (``min(approvalTimeout, 60)``) plus a
          5 s margin, which keeps clients that predate heartbeats (a sandbox
          started before an upgrade) waiting longer than a prompt shown right
          away.
        '';
      };

      queueNumber = lib.mkOption {
        type = lib.types.int;
        default = 0;
        description = "NFQUEUE number used by nftables and agent-sandbox-nfq.";
      };

      verdictGate.enable = lib.mkOption {
        type = lib.types.bool;
        default = true;

        description = ''
          Fail denied destinations in the kernel at connect time from the published
          verdict map, before any packet exists. Enforcement is only as fresh as the
          last published entry: a stale entry is ignored by generation, so the
          fallback is the ordinary userspace policy path.
        '';
      };

      vethHost = lib.mkOption {
        type = lib.types.str;
        default = "asbx-host";
      };

      vethNetns = lib.mkOption {
        type = lib.types.str;
        default = "asbx-ns";
      };
    };

    packages = lib.mkOption {
      type = lib.types.listOf (
        lib.types.submodule (
          { config, ... }:
          {
            options = packageOptions // {
              binaries = lib.mkOption {
                type = lib.types.listOf (
                  lib.types.coercedTo lib.types.str (name: { inherit name; }) (
                    lib.types.submodule { options = binaryOptions config; }
                  )
                );

                example = lib.literalExpression ''
                  [
                    {
                      name = "vibe";
                      launchHook.sandboxed = "unset XDG_DATA_HOME";
                    }
                    "vibe-acp"
                  ]
                '';

                default = [ (lib.baseNameOf (lib.getExe config.package)) ];
                defaultText = lib.literalExpression "[ (lib.baseNameOf (lib.getExe package)) ]";

                description = ''
                  Executables in the package's ``bin`` to sandbox. An entry is an
                  executable name, or an attribute set with ``name`` plus any of
                  the package's sandbox and launch options to set for that
                  executable; an option left unset takes the package's value.
                  A package that lists several executables sets ``launchArgs``
                  and ``launchHook`` in the entries, not on the package.
                  Executables not listed stay on PATH unsandboxed.
                '';
              };
            };
          }
        )
      );

      default = [ ];
      description = "Packages wrapped for sandboxed execution.";
    };

    policy = {
      approvalTimeout = lib.mkOption {
        type = lib.types.float;
        default = 300.0;

        description = ''
          Seconds a user has to answer an approval prompt. The clock starts
          once no older prompt of the same user is still open. Policy clients
          keep waiting for as long as policyd heartbeats, so
          ``agent-sandbox.network.policyTimeout`` does not cap this wait.
        '';
      };

      autoSpawnPolicyUi = lib.mkOption {
        type = lib.types.bool;
        default = true;

        description = ''
          When no policy UI is connected, policyd spawns ``agent-sandbox-ui`` as the
          requesting user (via runuser) so non-OMP agents still get prompts.
          Set ``uiBackend = "none"`` instead for a cleaner headless setup.
        '';
      };

      dbus = {
        enable = lib.mkEnableOption "filtered session and system D-Bus access for sandboxes (requires gates.resources.enable)";

        declarativeAllow = lib.mkOption {
          type = lib.types.listOf dbusRuleType;
          default = [ ];
          description = "D-Bus capabilities allowed without interactive approval.";
        };

        declarativeDeny = lib.mkOption {
          type = lib.types.listOf dbusRuleType;
          default = [ ];
          description = "D-Bus capabilities denied even when another policy allows them.";
        };

        socketDirectory = lib.mkOption {
          type = lib.types.str;
          default = "/run/user";
          description = "Host directory used for per-sandbox D-Bus relay sockets.";
        };

        upstreamAddress = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional session D-Bus upstream address; defaults to DBUS_SESSION_BUS_ADDRESS. The system relay uses DBUS_SYSTEM_BUS_ADDRESS or unix:path=/run/dbus/system_bus_socket.";
        };
      };

      exportedJson = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/agent-sandbox/exported-policy.json";
      };

      exportedNix = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Optional path to export merged policy as a .nix file beside your config repo.";
      };

      filesystem = {
        declarativeAllow = lib.mkOption {
          type = lib.types.listOf filesystemRuleType;
          default = [ ];
          description = "Filesystem rules allowed without interactive approval.";
        };

        declarativeDeny = lib.mkOption {
          type = lib.types.listOf filesystemRuleType;
          default = [ ];
          description = "Filesystem rules denied even when another policy allows them.";
        };
      };

      fuse.enable = lib.mkOption {
        type = lib.types.bool;
        default = true;

        description = ''
          Let sandboxed processes mount FUSE filesystems. A ``fusermount3``
          (and ``fusermount``) shim on the sandbox PATH, and at
          ``/run/wrappers/bin`` where libfuse looks for it, asks policyd to
          mount: a root helper joins the sandbox's mount namespace and mounts
          there, so the mount is invisible to the host and to other sandboxes.
          The sandbox user owns the mountpoint and the mount (``nosuid``,
          ``nodev``, ``user_id`` fixed); ``allow_other`` needs
          ``user_allow_other`` in ``/etc/fuse.conf``. Mountpoints under
          ``/proc``, ``/sys``, ``/dev``, ``/nix/store``, ``/run/wrappers`` and
          the shared policy directory are refused, and with the filesystem
          gate enabled the mountpoint needs write access under the filesystem
          policy. The built-in resource policy allows opening ``/dev/fuse``, which
          libfuse clients (sshfs, bindfs) do before they fall back to the shim.
          Requires a sandbox with a policy context. When false the shim is not
          installed, policyd refuses FUSE requests and ``/dev/fuse`` is not
          allowed.
        '';
      };

      interactiveApproval = lib.mkOption {
        type = lib.types.bool;
        default = true;

        description = ''
          When true, unknown hosts block in policyd until the UI allows or denies
          (same flow as elevation). Host-side OMP extension, ``agent-sandbox-ui``,
          or ``agent-sandbox-approve`` may approve from the host policy socket.
        '';
      };

      pauseClockWhileFrozen = lib.mkOption {
        type = lib.types.bool;
        default = false;

        description = ''
          Pause the sandbox's ``CLOCK_MONOTONIC`` and ``CLOCK_BOOTTIME`` while
          policyd has it frozen for an approval prompt. A frozen sandbox does not
          run, but those clocks keep counting, so its timeouts (DevTools waits,
          QUIC idle timers, RPC deadlines) fire as soon as it thaws. With this
          option every sandbox runs in its own time namespace, and just before
          the thaw policyd rewinds that namespace's clocks by the frozen time
          through the ``agent_sandbox_timens`` kernel module. The module is built
          out of tree for ``boot.kernelPackages`` and loaded at boot; no kernel
          rebuild is needed. Requires Linux 6.18 or newer with ``CONFIG_TIME_NS``
          and ``network.enable`` (``agent-sandbox-enter`` creates the namespace).
          NixOS loads kernel modules from the booted system, so after you enable
          the option on a running system the module first loads at the next
          boot. Until then policyd logs an error and sandboxes see the frozen
          time. If the switch kept the running kernel, this loads it now:
          ``modprobe -d /run/current-system/kernel-modules agent_sandbox_timens``.

          The rewound time runs, to the nanosecond, from the moment policyd sees
          the sandbox's scope frozen to just before the thaw, so the sandbox
          clock stays within a few milliseconds of paused and never runs
          backwards. When the kernel never reports the scope frozen (a task is
          waiting on a seccomp notification), the count starts one second after
          the freeze request. The module refuses to rewind a namespace unless
          every one of its processes is in the frozen scope.
          Limits: wall-clock time (``CLOCK_REALTIME``) still advances. Kernel
          timers armed before the freeze (sleeps, timerfd, POSIX timers, timed
          futex waits) keep their host-time deadlines, so measured on the
          sandbox clock they fire up to the frozen time early; one already due
          fires at the thaw. Code that re-reads the clock after waking (event
          loops, async runtimes) carries on as if no time had passed.
        '';
      };

      remoteHosts = remoteHostsOption;

      resources = {
        declarativeAllow = lib.mkOption {
          type = lib.types.listOf resourceRuleType;
          default = [ ];
          description = "Resource rules allowed without interactive approval.";
        };

        declarativeDeny = lib.mkOption {
          type = lib.types.listOf resourceRuleType;
          default = [ ];
          description = "Resource rules denied even when another policy allows them.";
        };
      };

      secrets = {
        declarativeAllow = lib.mkOption {
          type = lib.types.listOf secretRuleType;
          default = [ ];
          description = "Secret Service rules allowed without interactive approval.";
        };

        declarativeDeny = lib.mkOption {
          type = lib.types.listOf secretRuleType;
          default = [ ];
          description = "Secret Service rules denied even when another policy allows them.";
        };
      };

      socketPath = lib.mkOption {
        type = lib.types.str;
        default = "/run/agent-sandbox/policy.sock";
      };

      sudo = {
        declarativeAllow = lib.mkOption {
          type = lib.types.listOf sudoRuleType;
          default = [ ];
          description = "Sudo command rules allowed without interactive approval. sudoPolicy remains the master switch for elevation.";
        };

        declarativeDeny = lib.mkOption {
          type = lib.types.listOf sudoRuleType;
          default = [ ];
          description = "Sudo command rules denied even when another policy allows them. sudoPolicy remains the master switch for elevation.";
        };
      };

      uiBackend = lib.mkOption {
        type = lib.types.enum [
          "qt-dialog"
          "zenity"
          "none"
        ];

        default = "qt-dialog";

        description = ''
          Which dialog backend to use for approval prompts.
          ``qt-dialog`` uses the packaged Qt6 helper (default).
          ``zenity`` uses the GTK dialog tool.
          ``none`` disables auto-spawned prompts entirely; approve and deny
          manually with ``agent-sandbox-approve`` from a terminal.
        '';
      };
    };

    remoteHosts = {
      enable = lib.mkEnableOption "brokered SSH with remote filesystem and network decisions";

      pauseClockWhileFrozen = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Exclude approval waits from remote command clock reads and absolute monotonic sleeps. This adds a supervisor round trip per clock read.";
      };
    };

    sudoPolicy = lib.mkOption {
      type = lib.types.enum [
        "deny"
        "approve"
      ];

      default = "deny";

      description = ''
        How sandboxed programs may invoke sudo. ``deny`` blocks elevation.
        ``approve`` prepends an agent-sandbox guard to the sandbox PATH so
        that plain ``sudo`` inside the sandbox routes through policyd, and the
        approved command runs as root on the host (not inside bubblewrap).
        Host-side ``agent-sandbox-ui`` may approve. v1: ``sudo <cmd> [args...]``
        only. ``-u`` / ``-E`` and similar flags are not supported; ``-n`` is
        accepted and ignored, and the command still needs approval or a
        matching allow rule. The host's ``/run/wrappers`` tree is hidden
        inside the sandbox.
      '';
    };

  }
  // mountOptions;

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.remoteHosts.enable -> cfg.network.enable && cfg.gates.resources.enable;
        message = "agent-sandbox.remoteHosts.enable requires network.enable and gates.resources.enable";
      }
      {
        # Sandboxes bind the shared directory, so the host control socket must
        # live outside it.
        assertion =
          policyContextEnabled -> !lib.hasPrefix "${agentSandboxLib.sandboxSharedDir}/" cfg.policy.socketPath;

        message = "agent-sandbox.policy.socketPath must not be inside ${agentSandboxLib.sandboxSharedDir}";
      }
      {
        assertion = !(cfg.gates.resources.enable && !cfg.gates.filesystem.enable);
        message = "agent-sandbox.gates.resources.enable requires gates.filesystem.enable";
      }
      {
        assertion = !cfg.policy.dbus.enable || cfg.gates.resources.enable;
        message = "agent-sandbox.policy.dbus.enable requires gates.resources.enable";
      }
      {
        assertion = !cfg.network.httpProxy.enable || cfg.network.enable;
        message = "agent-sandbox.network.httpProxy.enable requires network.enable";
      }
      {
        assertion =
          let
            proxy = cfg.network.httpProxy;
            rules = proxy.declarativeAllow ++ proxy.declarativeDeny;
          in
          proxy.enable || rules == [ ];

        message =
          let
            proxy = cfg.network.httpProxy;
            suffix = lib.optionalString (urls != [ ]) " (configured URLs: ${lib.concatStringsSep ", " urls})";
            urls = map (rule: rule.url) (proxy.declarativeAllow ++ proxy.declarativeDeny);
          in
          "agent-sandbox.network.httpProxy.declarativeAllow/declarativeDeny require httpProxy.enable${suffix}";
      }

      {
        assertion =
          let
            proxy = cfg.network.httpProxy;
          in
          (proxy.caCertificateFile == null) == (proxy.caPrivateKeyFile == null)
          && credentialPathValid proxy.caCertificateFile
          && credentialPathValid proxy.caPrivateKeyFile;

        message = "agent-sandbox HTTP proxy CA certificate and key must be supplied together and use absolute paths";
      }
      {
        assertion =
          let
            proxy = cfg.network.httpProxy;
          in
          lib.all cidrValid proxy.upstreamAllowCidrs;

        message = "agent-sandbox.network.httpProxy.upstreamAllowCidrs entries must be non-empty CIDR strings";
      }
      {
        assertion = credentialPathValid cfg.network.httpProxy.upstreamClientIdentitiesFile;
        message = "agent-sandbox HTTP proxy upstreamClientIdentitiesFile must use an absolute path";
      }
      {
        assertion = cfg.network.httpProxy.gid == null || cfg.network.httpProxy.gid > 0;
        message = "agent-sandbox.network.httpProxy.gid must be nonzero when explicitly configured";
      }
      {
        assertion = !cfg.network.httpProxy.http3.enable || cfg.network.httpProxy.enable;
        message = "agent-sandbox.network.httpProxy.http3.enable requires httpProxy.enable";
      }
      {
        assertion = cfg.network.httpProxy.http3.enable || cfg.network.httpProxy.http3.altUdpPorts == [ ];
        message = "agent-sandbox.network.httpProxy.http3.altUdpPorts requires http3.enable";
      }
      {
        assertion =
          let
            invalid = lib.filter (value: !(packageNameValid (packageEffectiveName value))) cfg.packages;
          in
          invalid == [ ];

        message =
          let
            invalid = lib.filter (value: !(packageNameValid (packageEffectiveName value))) cfg.packages;
          in
          "agent-sandbox package names must be non-empty and contain neither '/' nor '..', got: ${
            lib.concatMapStringsSep ", " packageEffectiveName invalid
          }";
      }
      {
        assertion =
          let
            names = map packageEffectiveName (lib.filter packageHasPolicy cfg.packages);
          in
          lib.all (name: lib.length (builtins.filter (n: n == name) names) == 1) names;

        message =
          let
            duplicates = lib.unique (
              builtins.filter (name: lib.length (builtins.filter (n: n == name) names) > 1) names
            );
            names = map packageEffectiveName (lib.filter packageHasPolicy cfg.packages);
          in
          "agent-sandbox packages declaring policy must have unique effective names (each emits /etc/agent-sandbox/packages/<name>.json); duplicates: ${lib.concatStringsSep ", " duplicates}";
      }
      {
        assertion = packagesSharingLaunchOptions == [ ];

        message = "agent-sandbox packages that list several binaries must set launchArgs and launchHook in each binaries entry, not on the package: ${
          lib.concatMapStringsSep ", " packageEffectiveName packagesSharingLaunchOptions
        }";
      }
      {
        assertion =
          let
            hasSecretsRules =
              cfg.policy.secrets.declarativeAllow != [ ]
              || cfg.policy.secrets.declarativeDeny != [ ]
              || lib.any (pkg: pkg.policy.secrets.allow != [ ] || pkg.policy.secrets.deny != [ ]) cfg.packages;
          in
          !hasSecretsRules || cfg.policy.dbus.enable;

        message = "agent-sandbox.policy.secrets rules require agent-sandbox.policy.dbus.enable = true";
      }
      {
        assertion =
          let
            allAllowRules =
              cfg.policy.secrets.declarativeAllow ++ lib.concatMap (pkg: pkg.policy.secrets.allow) cfg.packages;
          in
          lib.all (
            rule: !(rule.partition == "host" && rule.attributes == { } && rule.label == null)
          ) allAllowRules;

        message = "agent-sandbox host secret allow rules must specify at least one attribute or a label";
      }
      {
        assertion =
          let
            allSecretRules =
              cfg.policy.secrets.declarativeAllow
              ++ cfg.policy.secrets.declarativeDeny
              ++ lib.concatMap (pkg: pkg.policy.secrets.allow ++ pkg.policy.secrets.deny) cfg.packages;
          in
          lib.all (rule: !(secretRuleHasReservedAttr rule)) allSecretRules;

        message = "agent-sandbox secret rule attributes must not use reserved `agent-sandbox:` prefix";
      }
      {
        assertion = !cfg.policy.pauseClockWhileFrozen || cfg.network.enable;
        message = "agent-sandbox.policy.pauseClockWhileFrozen requires network.enable (agent-sandbox-enter creates the time namespace)";
      }
      {
        assertion =
          !cfg.policy.pauseClockWhileFrozen
          || lib.versionAtLeast config.boot.kernelPackages.kernel.version "6.18";

        message = "agent-sandbox.policy.pauseClockWhileFrozen requires Linux 6.18 or newer (boot.kernelPackages)";
      }
    ];

    boot = lib.mkIf cfg.policy.pauseClockWhileFrozen {
      extraModulePackages = [
        (config.boot.kernelPackages.callPackage ../../../packages/agent-sandbox-timens { })
      ];

      kernelModules = [ "agent_sandbox_timens" ];
    };

    environment = {
      # One root-owned declarative policy file per package that declares
      # policy; policyd loads these via --package-declarative NAME=PATH for
      # sessions attributed to the package.
      etc = lib.listToAttrs (
        map (value: {
          name = "agent-sandbox/packages/${packageEffectiveName value}.json";
          value.text = builtins.toJSON (packagePolicyJson value.policy);
        }) (lib.filter packageHasPolicy cfg.packages)
      );

      # Propagate UI backend choice to session so manually run agent-sandbox-ui
      # picks up the configured backend without needing the service environment.
      sessionVariables.AGENT_SANDBOX_UI_BACKEND = cfg.policy.uiBackend;

      systemPackages = (map wrapOne cfg.packages) ++ [
        policyPkg
      ];
    };

    nixpkgs.overlays = lib.mkAfter [
      (final: _: {
        agentSandbox = {
          inherit (agentSandboxLib)
            defaultCommonPkgs
            defaultDevicePaths
            defaultRuntimeReadonlyDirs
            mkWrapPackage
            ;

          inherit policyPkg;
          wrapPackage = agentSandboxLib.mkWrapPackage final;
        };
      })
    ];

    systemd = {
      services.agent-sandbox-policy.environment = lib.mkIf cfg.gates.filesystem.enable {
        # policyd reads this for its --fs-ignore-static-allows flag and
        # forwards it on the fsmon command line.
        AGENT_SANDBOX_FS_IGNORE_STATIC_ALLOWS =
          if cfg.gates.filesystem.ignoreStaticAllows then "true" else "false";

        AGENT_SANDBOX_REMOTE_HOSTS = lib.mkIf cfg.remoteHosts.enable "1";
      };

      user = lib.mkIf cfg.remoteHosts.enable {
        services.agent-sandbox-remote = {
          after = [
            "agent-sandbox-remote.socket"
            "agent-sandbox-ssh-agent.socket"
          ];

          requires = [
            "agent-sandbox-remote.socket"
            "agent-sandbox-ssh-agent.socket"
          ];

          serviceConfig = {
            ExecStart = "${
              pkgs.python3.withPackages (ps: [
                ps.cryptography
              ])
            }/bin/python3 -I ${policyPkg}/libexec/agent-sandbox/broker.py";

            NoNewPrivileges = true;
            UMask = "0077";
          };

          environment = {
            AGENT_SANDBOX_POLICY_SOCKET = cfg.policy.socketPath;
            AGENT_SANDBOX_REMOTE_PAUSE_CLOCK = lib.mkIf cfg.remoteHosts.pauseClockWhileFrozen "1";
            AGENT_SANDBOX_REMOTE_PROXY = "${policyPkg}/bin/agent-sandbox-proxy";
            SSL_CERT_FILE = lib.mkDefault "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
          };

          path = [
            pkgs.openssh
            pkgs.coreutils
          ];
        };

        sockets = {
          agent-sandbox-remote = remoteSocket "remote";
          agent-sandbox-ssh-agent = remoteSocket "agent";
        };
      };
    };

    warnings =
      let
        globalDbusRules = cfg.policy.dbus.declarativeAllow ++ cfg.policy.dbus.declarativeDeny;
        hasLegacySecrets =
          rules: lib.any (rule: rule.target.destination == "org.freedesktop.secrets") rules;
        legacyPackages = map packageEffectiveName (
          lib.filter (pkg: hasLegacySecrets (pkg.policy.dbus.allow ++ pkg.policy.dbus.deny)) cfg.packages
        );
      in
      lib.optional (hasLegacySecrets globalDbusRules) "agent-sandbox.policy.dbus contains literal `org.freedesktop.secrets` rules; Secret Service traffic is governed exclusively by `agent-sandbox.policy.secrets`."
      ++ map (
        name:
        "agent-sandbox.packages.${name}.policy.dbus contains literal `org.freedesktop.secrets` rules; Secret Service traffic is governed exclusively by `agent-sandbox.packages.${name}.policy.secrets`."
      ) legacyPackages;
  };
}
