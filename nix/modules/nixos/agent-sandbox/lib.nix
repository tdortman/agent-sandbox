{
  lib,
  jail-nix,
}:
let
  buildPermissions =
    c:
    {
      commonPkgs ? defaultCommonPkgs,
      devicePaths ? defaultDevicePaths,
      dynamicFs ? false,
      exposeWorkingDirectory ? true,
      extraBwrapArgs ? [ ],
      extraPkgs ? [ ],
      fuseShim ? [ ],
      packageName ? null,
      policyContext ? false,
      policyPkg ? null,
      policySocket ? null,
      readonlyDirs ? [ ],
      readonlyFiles ? [ ],
      readwriteDirs ? [ ],
      readwriteFiles ? [ ],
      registerCommand ? "",
      runtime ? null,
      runtimeReadonlyDirs ? defaultRuntimeReadonlyDirs,
      sudoGuard ? null,
      ...
    }@cfg:
    let
      absReadonly = readonlyDirs'.abs ++ readonlyFiles'.abs;
      absReadwrite = readwriteDirs'.abs ++ readwriteFiles'.abs;
      homeReadonly = readonlyDirs'.home ++ readonlyFiles'.home;
      homeReadwrite = readwriteDirs'.home ++ readwriteFiles'.home;
      # In dynamic-FS mode the full host filesystem is visible via --bind / /.
      # All bind-mount combinators are redundant and broken (bwrap cannot mkdir
      # through symlinks on a root-bound tree), so we skip them entirely.
      inheritShell = if dynamicFs then c.inherit-shell-env-dynamic else c.inherit-shell-env;
      readonlyDirs' = splitMountPaths readonlyDirs;
      readonlyFiles' = splitMountPaths readonlyFiles;
      readwriteDirs' = splitMountPaths readwriteDirs;
      readwriteFiles' = splitMountPaths readwriteFiles;
      # sudoGuard must be in sandboxPkgs (add-pkg-deps), not only add-runtime PATH:
      # policyd-built shells build PATH from package deps, not the jail launcher exports.
      sandboxPkgs = lib.unique (
        [ cfg.package ]
        ++ commonPkgs
        ++ extraPkgs
        ++ lib.optionals (sudoGuard != null) [ sudoGuard ]
        ++ fuseShim
      );
    in
    with c;
    [
      inheritShell
      (add-pkg-deps sandboxPkgs)
    ]
    ++ lib.optionals (!dynamicFs && exposeWorkingDirectory) [ mount-cwd ]
    ++ lib.optionals (!dynamicFs) (map try-readonly (lib.unique (runtimeReadonlyDirs ++ absReadonly)))
    ++ lib.optionals (!dynamicFs) (map try-readwrite absReadwrite)
    ++ lib.optionals (!dynamicFs) [
      (home-readonly-mounts homeReadonly)
      (home-readwrite-mounts homeReadwrite)
    ]
    ++ lib.optionals (runtime != null && runtime.policyContext) [
      agent-sandbox-context-env
    ]
    ++ lib.optionals (policyContext && policyPkg != null && policySocket != null) [
      (agent-sandbox-register-sandbox {
        inherit packageName policySocket registerCommand;
      })
    ]
    ++ lib.optionals (runtime != null && runtime.network != null) [
      (if dynamicFs then c.agent-sandbox-restricted-net-dynamic else agent-sandbox-restricted-net)
    ]
    ++ lib.optionals (sudoGuard != null) [
      (agent-sandbox-prepend-path sudoGuard)
    ]
    ++ map agent-sandbox-prepend-path fuseShim
    ++ map (arg: unsafe-add-raw-args (lib.escapeShellArg arg)) extraBwrapArgs
    ++ lib.optionals (!dynamicFs && exposeWorkingDirectory) [ c.rebind-cwd ]
    ++ [
      agent-sandbox-nvidia-gpu
    ]
    # libfuse opens /dev/fuse itself before it falls back to the shim.
    ++ map try-dev-bind (lib.unique (devicePaths ++ lib.optional (fuseShim != [ ]) "/dev/fuse"))
    ++ [
      (unsafe-add-raw-args "--dir /run")
      (unsafe-add-raw-args "--tmpfs /run/wrappers")
    ]
    ++ lib.concatMap (
      pkg:
      map (
        name: unsafe-add-raw-args "--ro-bind ${pkg}/bin/${name} /run/wrappers/bin/${name}"
      ) fuseBinaries
    ) fuseShim;
  dbusRuleJson =
    rule:
    {
      target = {
        inherit (rule.target)
          arguments
          bus
          destination
          interface
          member
          signature
          ;

        any_fd_metadata = rule.target.anyFdMetadata;

        fd_metadata = map (fd: {
          inherit (fd) kind;
          read_only = fd.readOnly;
        }) rule.target.fdMetadata;

        message_kind = rule.target.messageKind;
        object_path = rule.target.objectPath;
      };
    }
    // lib.optionalAttrs (rule.comment != null) {
      inherit (rule) comment;
    };
  defaultCommonPkgs =
    pkgs: with pkgs; [
      bashInteractive
      curl
      wget
      jq
      git
      which
      ripgrep
      gnugrep
      gawkInteractive
      ps
      findutils
      gzip
      unzip
      gnutar
      diffutils
      gnused
    ];
  # Extra device nodes (agent-sandbox-nvidia-gpu binds the standard NVIDIA set).
  defaultDevicePaths = [ ];
  defaultRuntimeReadonlyDirs = [
    "/run/current-system"
    "/run/opengl-driver"
    "/run/opengl-driver-32"
  ];
  # The names clients look up: PATH for go-fuse, /run/wrappers/bin for libfuse.
  fuseBinaries = [
    "fusermount3"
    "fusermount"
  ];
  homeMountRel = path: if path == "~" then "" else lib.removePrefix "~/" path;
  httpRuleJson =
    rule:
    assert lib.assertMsg
      (
        (rule.methods != null && builtins.length rule.methods > 0 && !rule.allMethods)
        || (rule.allMethods && (rule.methods == null || builtins.length rule.methods == 0))
      )
      "agent-sandbox HTTP rule at ${rule.url} must set exactly one of a non-empty methods list or allMethods = true (allMethods cannot be combined with methods)";
    let
      asteriskSuffix = " *";
      bareUrl = if hasAsterisk then lib.removeSuffix asteriskSuffix rule.url else rule.url;
      defaultPort = if scheme == "https" then 443 else 80;
      effectivePort =
        if explicitPort != null && urlPort != null && explicitPort != urlPort then
          throw "agent-sandbox HTTP rule at ${rule.url} has conflicting ports: URL port ${toString urlPort} differs from explicit port ${toString explicitPort}"
        else if explicitPort != null then
          explicitPort
        else if urlPort != null then
          urlPort
        else
          defaultPort;
      explicitPort = rule.port or null;
      hasAsterisk = lib.hasSuffix asteriskSuffix rule.url;
      host =
        if urlMatch == null then
          throw "agent-sandbox HTTP rule url must be an absolute HTTP(S) URL with valid glob syntax and no fragment, got: ${rule.url}"
        else
          builtins.elemAt urlMatch 0;
      normalizedPortDigits =
        if portDigits == null then
          null
        else
          let
            normalized = builtins.match "0*([1-9][0-9]*|0)" portDigits;
          in
          if normalized == null then
            throw "agent-sandbox HTTP rule url must use a port between 1 and 65535, got: ${rule.url}"
          else
            builtins.elemAt normalized 0;
      path = builtins.elemAt urlMatch 2;
      portDigits =
        if portWithColon == null then
          null
        else
          builtins.substring 1 (builtins.stringLength portWithColon - 1) portWithColon;
      portWithColon = builtins.elemAt urlMatch 1;
      scheme = if lib.hasPrefix "https://" rule.url then "https" else "http";
      strippedBare = "${scheme}://${host}${if path == null then "" else path}";
      strippedUrl = if hasAsterisk then "${strippedBare} *" else strippedBare;
      urlMatch = builtins.match "^https?://([[][0-9A-Fa-f:.]+[]]|[^/:@#[:space:]]+)(:[0-9]{1,5})?(/[^#[:space:]]*)?$" bareUrl;
      urlPort = if normalizedPortDigits == null then null else builtins.fromJSON normalizedPortDigits;
    in
    assert lib.assertMsg (explicitPort == null || (explicitPort >= 1 && explicitPort <= 65535))
      "agent-sandbox HTTP rule at ${rule.url} must set port between 1 and 65535 when explicitly configured, got: ${toString explicitPort}";
    assert lib.assertMsg (
      urlPort == null || (urlPort >= 1 && urlPort <= 65535)
    ) "agent-sandbox HTTP rule url must use a port between 1 and 65535, got: ${rule.url}";
    {
      methods = if rule.allMethods then [ ] else rule.methods;
      port = effectivePort;
      url = strippedUrl;
    }
    // lib.optionalAttrs (rule.comment != null) {
      inherit (rule) comment;
    };
  isHomeMountPath = path: path == "~" || lib.hasPrefix "~/" path;
  isHostMountPath = path: lib.hasPrefix "/" path;
  mkRuntime =
    {
      rootCfg,
      netnsEnter ? null,
    }:
    let
      inherit (rootCfg) network policy;
      policyContext =
        network.enable
        || policy.dbus.enable
        || rootCfg.gates.filesystem.enable
        || rootCfg.sudoPolicy == "approve";
    in
    {
      inherit policyContext;

      inherit (policy)
        approvalTimeout
        autoSpawnPolicyUi
        exportedJson
        exportedNix
        interactiveApproval
        pauseClockWhileFrozen
        uiBackend
        ;

      inherit (network) hostIp hostIp6 queueNumber;
      inherit (network) dnsForwardTarget;
      inherit (policy) dbus;
      httpProxy = network.httpProxy or { enable = false; };

      network =
        if network.enable then
          {
            inherit (network)
              netnsIp
              netnsIp6
              netnsIp6Prefix
              netnsName
              vethHost
              vethNetns
              ;

            inherit netnsEnter;
          }
        else
          null;

      policySocket = policy.socketPath;

      # Policyd waits up to min(approvalTimeout, 60) s for a UI to register and
      # then approvalTimeout for the verdict. Clients that heartbeat bound only
      # policyd's silence; clients that predate heartbeats must outlast both.
      policyTimeout = lib.max network.policyTimeout (
        policy.approvalTimeout + lib.min policy.approvalTimeout 60.0 + 5.0
      );

      remoteHosts = rootCfg.remoteHosts.enable or false;
    };
  nvidiaSetupScript = bindDevices: ''
    ${lib.optionalString bindDevices ''
      for _gpu in /dev/nvidia*; do
        [[ -e "$_gpu" ]] || continue
        RUNTIME_ARGS+=(--dev-bind "$_gpu" "$_gpu")
      done
      if [[ -d /dev/nvidia-caps ]]; then
        for _cap in /dev/nvidia-caps/*; do
          [[ -e "$_cap" ]] || continue
          RUNTIME_ARGS+=(--dev-bind "$_cap" "$_cap")
        done
      fi
    ''}
    if [[ -d /run/opengl-driver/lib ]]; then
      _asbx_ld="/run/opengl-driver/lib"
      if [[ -n "''${LD_LIBRARY_PATH:-}" ]]; then
        case ":$LD_LIBRARY_PATH:" in
          *":$_asbx_ld:"*) ;;
          *) _asbx_ld="$_asbx_ld:$LD_LIBRARY_PATH" ;;
        esac
      fi
      RUNTIME_ARGS+=(--setenv LD_LIBRARY_PATH "$_asbx_ld")
    fi
  '';
  packageHasPolicy =
    value:
    (value.policy.remoteHosts or { }) != { }
    || value.policy.network.direct.allow != [ ]
    || value.policy.network.direct.deny != [ ]
    || value.policy.network.http.allow != [ ]
    || value.policy.network.http.deny != [ ]
    || value.policy.filesystem.allow != [ ]
    || value.policy.filesystem.deny != [ ]
    || value.policy.resources.allow != [ ]
    || value.policy.resources.deny != [ ]
    || value.policy.dbus.allow != [ ]
    || value.policy.dbus.deny != [ ]
    || value.policy.secrets.allow != [ ]
    || value.policy.secrets.deny != [ ]
    || value.policy.sudo.allow != [ ]
    || value.policy.sudo.deny != [ ];
  policyContextScript = ''
    # Reuse outer context if already set.
    if [[ -n "''${AGENT_SANDBOX_SESSION_ID:-}" ]]; then
      _agent_sandbox_session_id="$AGENT_SANDBOX_SESSION_ID"
    else
      IFS= read -r _agent_sandbox_session_id < /proc/sys/kernel/random/uuid
    fi
    if [[ -n "''${AGENT_SANDBOX_HOME:-}" ]]; then
      _agent_sandbox_home="$AGENT_SANDBOX_HOME"
    else
      _agent_sandbox_home=$(readlink -f "$HOME")
    fi
    if [[ -n "''${AGENT_SANDBOX_CWD:-}" ]]; then
      _agent_sandbox_cwd="$AGENT_SANDBOX_CWD"
    else
      _agent_sandbox_cwd="$PWD"
    fi
    if [[ -n "''${AGENT_SANDBOX_PROJECT_ROOT:-}" ]]; then
      _agent_sandbox_project_root="$AGENT_SANDBOX_PROJECT_ROOT"
    else
      _agent_sandbox_project_root="$PWD"
      if command -v git >/dev/null 2>&1; then
        _git_root="$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null)" || true
        [[ -n "$_git_root" ]] && _agent_sandbox_project_root="$_git_root"
      fi
    fi
    RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_CWD "$_agent_sandbox_cwd")
    RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_HOME "$_agent_sandbox_home")
    RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_PROJECT_ROOT "$_agent_sandbox_project_root")
    RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_SESSION_ID "$_agent_sandbox_session_id")
  '';
  sandboxPolicySocket = "${sandboxSharedDir}/sandbox-policy.sock";
  # Host files sandboxes read, bound as one directory: a socket or file
  # replaced on the host stays reachable by path in running sandboxes.
  # Holds only the sandbox socket and policyd's
  # per-session `sessions/` exports; the Rust defaults for those paths name
  # this directory too.
  sandboxSharedDir = "/run/agent-sandbox/shared";
  secretRuleJson =
    rule:
    {
      inherit (rule)
        access
        collection
        partition
        ;
    }
    // lib.optionalAttrs (rule.attributes != { }) {
      inherit (rule) attributes;
    }
    // lib.optionalAttrs (rule.label != null) {
      inherit (rule) label;
    }
    // lib.optionalAttrs (rule.comment != null) {
      inherit (rule) comment;
    };
  splitMountPaths =
    paths:
    let
      invalid = lib.filter (p: !isHomeMountPath p && !isHostMountPath p) paths;
    in
    if invalid != [ ] then
      throw ''
        agent-sandbox: mount paths must start with ~/ or / (for example "~/.agents" or "/run/user/1000").
        Invalid: ${lib.concatStringsSep ", " (map (p: ''"${p}"'') invalid)}
      ''
    else
      {
        abs = lib.filter isHostMountPath paths;
        home = map homeMountRel (lib.filter isHomeMountPath paths);
      };
  # Skips a loop iteration unless `_asbx_name` is set and exported, and so in
  # the environment of a child.
  unlessExported = ''[[ -v "$_asbx_name" && "''${!_asbx_name@a}" == *x* ]] || continue'';
  # Every shell variable name, by first character. The launch scripts run in
  # a bash built without `compgen`, so prefix expansion lists the names.
  variableNames = lib.concatMapStringsSep " " (first: "\"\${!${first}@}\"") (
    lib.stringToCharacters "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_"
  );
  wrapBinary =
    pkgs:
    {
      binName,
      package,
      packageName,
      commonPkgs ? defaultCommonPkgs pkgs,
      dbus ? null,
      dbusProxyPkg ? null,
      devicePaths ? defaultDevicePaths,
      exposeWorkingDirectory ? true,
      extraBwrapArgs ? [ ],
      extraPkgs ? [ ],
      filesystemGate ? false,
      fsArmPkg ? null,
      fuseGuard ? null,
      hiddenPaths ? [ ],
      launchArgs ? { },
      launchHook ? { },
      network ? null,
      policyContext ? false,
      policyPkg ? null,
      policySocket ? null,
      readonlyDirs ? [ ],
      readonlyFiles ? [ ],
      readwriteDirs ? [ ],
      readwriteFiles ? [ ],
      replaceOriginalBinary ? true,
      resourceGate ? false,
      runtime ? null,
      runtimeReadonlyDirs ? defaultRuntimeReadonlyDirs,
      sudoGuard ? null,
      syscallArmPkg ? null,
      unsafeAliasPrefix ? "unsafe-",
    }:
    let
      agentCombinators = import ./combinators.nix {
        inherit
          lib
          pkgs
          policyContextScript
          sandboxPolicySocket
          ;

        nvidiaSetupScript = nvidiaSetupScript true;
      } builtinCombinators;
      applicationExe = lib.getExe' applicationPackage binName;
      applicationPackage = mkApplicationPackage (launchArgs.sandboxed or [ ]) (
        launchHook.sandboxed or ""
      );
      builtinCombinators = (jail-nix.lib.init pkgs).combinators;
      dbusCleanupScript = lib.optionalString dbusMode ''
        for _asbx_dbus_pid in "''${_asbx_dbus_pids[@]}"; do
          kill "$_asbx_dbus_pid" 2>/dev/null || true
          wait "$_asbx_dbus_pid" 2>/dev/null || true
        done
        rm -rf "$_asbx_dbus_dir"
      '';
      dbusMode = dbus != null && dbus.enable && dbusProxyPkg != null;
      dbusScript = lib.optionalString dbusMode ''
        _asbx_dbus_root=${lib.escapeShellArg dbusSocketDirectory}/"''${UID}"
        mkdir -p "$_asbx_dbus_root"
        _asbx_dbus_dir="$(mktemp -d "$_asbx_dbus_root/agent-sandbox-dbus.XXXXXX")"
        _asbx_dbus_upstream=${
          if dbusUpstreamAddress != null then
            lib.escapeShellArg dbusUpstreamAddress
          else
            ''"''${DBUS_SESSION_BUS_ADDRESS:-}"''
        }
        [[ -n "$_asbx_dbus_upstream" ]] || {
          echo "agent-sandbox D-Bus: DBUS_SESSION_BUS_ADDRESS is unset" >&2
          rm -rf "$_asbx_dbus_dir"
          exit 1
        }
        _asbx_dbus_pids=()
        _asbx_dbus_fds=()
        trap '${dbusCleanupScript}' EXIT
        trap 'exit 143' INT TERM
        for _asbx_dbus_bus in session system; do
          _asbx_dbus_socket="$_asbx_dbus_dir/$_asbx_dbus_bus.sock"
          if [[ "$_asbx_dbus_bus" == system ]]; then
            _asbx_dbus_upstream="''${DBUS_SYSTEM_BUS_ADDRESS:-unix:path=/run/dbus/system_bus_socket}"
          fi
          # SIGKILL skips the EXIT trap; the relays must still go, or they keep
          # the caller's stdio and inherited fds open, hanging `$(…)` readers.
          # The relay writes a line to fd 3, the read end of which this shell
          # holds, once its socket accepts connections.
          exec {_asbx_dbus_fd}< <(
            AGENT_SANDBOX_CWD="$_agent_sandbox_cwd" \
              AGENT_SANDBOX_PROJECT_ROOT="$_agent_sandbox_project_root" \
              exec ${pkgs.util-linux}/bin/setpriv --pdeathsig TERM \
              ${dbusProxyPkg}/bin/agent-sandbox-dbus-proxy \
              --listen "$_asbx_dbus_socket" \
              --upstream-address "$_asbx_dbus_upstream" \
              --policy-socket ${lib.escapeShellArg policySocket} \
              --bus "$_asbx_dbus_bus" \
              --cwd "$_agent_sandbox_cwd" \
              --home "$_agent_sandbox_home" \
              --project-root "$_agent_sandbox_project_root" \
              --uid "$UID" \
              --sandbox-session-id "$_agent_sandbox_session_id" \
              --ready-fd 3 3>&1 >/dev/null
          )
          _asbx_dbus_pid=$!
          _asbx_dbus_pids+=("$_asbx_dbus_pid")
          _asbx_dbus_fds+=("$_asbx_dbus_fd")
        done
        _asbx_dbus_buses=(session system)
        for _asbx_dbus_i in "''${!_asbx_dbus_fds[@]}"; do
          _asbx_dbus_fd="''${_asbx_dbus_fds[_asbx_dbus_i]}"
          # EOF without the line means the relay exited before it listened.
          if ! IFS= read -r -u "$_asbx_dbus_fd"; then
            echo "agent-sandbox D-Bus: ''${_asbx_dbus_buses[_asbx_dbus_i]} relay failed to start" >&2
            exit 1
          fi
          exec {_asbx_dbus_fd}<&-
        done
        RUNTIME_ARGS+=(--ro-bind "$_asbx_dbus_dir" "$_asbx_dbus_dir")
        RUNTIME_ARGS+=(--setenv DBUS_SESSION_BUS_ADDRESS "unix:path=$_asbx_dbus_dir/session.sock")
        RUNTIME_ARGS+=(--setenv DBUS_SYSTEM_BUS_ADDRESS "unix:path=$_asbx_dbus_dir/system.sock")
        # Open URLs in the host browser through the desktop portal, the one
        # path the relay sees, so OAuth redirects get bridged for any agent.
        RUNTIME_ARGS+=(--setenv NIXOS_XDG_OPEN_USE_PORTAL 1)
        RUNTIME_ARGS+=(--setenv BROWSER xdg-open)
      '';
      dbusSocketDirectory = if dbus != null then dbus.socketDirectory else "/run/user";
      dbusUpstreamAddress = if dbus != null then dbus.upstreamAddress else null;
      deviceBindScript = lib.concatMapStringsSep "\n" (path: ''
        if [[ -e ${lib.escapeShellArg path} ]]; then
          RUNTIME_ARGS+=(--dev-bind ${lib.escapeShellArg path} ${lib.escapeShellArg path})
        fi
      '') devicePaths;
      dnsEndpoint = if runtime != null && runtime.network != null then "${runtime.hostIp}:53" else null;
      dnsScript = lib.optionalString hasNetwork ''
        if [[ -f /etc/agent-sandbox/nsswitch.conf ]]; then
          _real_ns=$(readlink -f /etc/nsswitch.conf 2>/dev/null) || _real_ns=""
          if [[ -n "$_real_ns" ]]; then
            RUNTIME_ARGS+=(--ro-bind /etc/agent-sandbox/nsswitch.conf "$_real_ns")
          fi
        fi
        if [[ -f /etc/agent-sandbox/resolv.conf ]]; then
          # The resolved symlink target may be inside /run (tmpfs in bwrap):
          # bind-mount over the resolved path, creating the parent directory
          # first so the mount point exists.
          _real_resolv=$(readlink -f /etc/resolv.conf 2>/dev/null) || _real_resolv=""
          if [[ -n "$_real_resolv" ]]; then
            mkdir -p "$(dirname "$_real_resolv")"
            RUNTIME_ARGS+=(--ro-bind /etc/agent-sandbox/resolv.conf "$_real_resolv")
          fi
        fi
        if [[ -d /run/nscd ]]; then
          RUNTIME_ARGS+=(--tmpfs /run/nscd)
        fi
      '';
      dynamicFs = fsArmPkg != null;
      dynamicInner = pkgs.writeShellApplication {
        name = sandboxedName;

        runtimeInputs = [
          pkgs.bubblewrap
          pkgs.coreutils
        ];

        text = ''
          # A wrapper started inside a sandbox cannot build another one:
          # bubblewrap there cannot create a user namespace. The sandbox it
          # runs in already confines the process and decides its policy, so
          # the program starts in it. Only a sandbox maps a single uid; the
          # host maps all of them.
          read -r _ _ _asbx_uid_count < /proc/self/uid_map
          if [[ "$_asbx_uid_count" != 4294967295 && -S ${lib.escapeShellArg sandboxPolicySocket} ]]; then
            exec ${applicationExe} "$@"
          fi

          RUNTIME_ARGS=()

          if [ ! -e ~/.local/share/jail.nix/passwd ] || [ ! -e ~/.local/share/jail.nix/group ]; then
            NOLOGIN=${pkgs.shadow}/bin/nologin
            mkdir -p ~/.local/share/jail.nix
            echo "root:x:0:0:System administrator:/root:$NOLOGIN" > ~/.local/share/jail.nix/passwd
            echo "$(id -un):x:$(id -u):$(id -g)::$HOME:$NOLOGIN" >> ~/.local/share/jail.nix/passwd
            echo "root:x:0:" > ~/.local/share/jail.nix/group
            echo "$(id -gn):x:$(id -g):" >> ~/.local/share/jail.nix/group
          fi

          for _asbx_name in ${variableNames}; do
            ${unlessExported}
            case "$_asbx_name" in
              TMPDIR|TEMP|TMP|PATH) continue ;;
              ${lib.optionalString remoteEnabled "SSH_AUTH_SOCK|SSH_AGENT_PID|KRB5CCNAME) continue ;;"}
            esac
            _asbx_val="''${!_asbx_name}"
            # The shell level an exec'd child sees is one below this shell's.
            if [[ "$_asbx_name" == SHLVL ]]; then _asbx_val=$((_asbx_val - 1)); fi
            RUNTIME_ARGS+=(--setenv "$_asbx_name" "$_asbx_val")
          done

          ${policyScript}
          ${lib.optionalString remoteEnabled ''
            _asbx_ssh=/run/user/$UID/agent-sandbox-ssh
            if [[ ! -S "$_asbx_ssh/remote.sock" || ! -S "$_asbx_ssh/agent.sock" || ! -S ${lib.escapeShellArg policySocket} ]]; then
              echo "agent-sandbox: SSH broker or policy socket missing" >&2
              exit 1
            fi
            RUNTIME_ARGS+=(--setenv SSH_AUTH_SOCK "$_asbx_ssh/agent.sock")
          ''}
          ${registerSandboxScript}
          ${dbusScript}
          ${dnsScript}

          ${nvidiaSetupScript (!resourceGate)}
          ${lib.optionalString (!resourceGate) deviceBindScript}

          ${networkModeScript}
          ${hidePathsScript}
          ${proxyTrustScript}


          # The user owns its manager's cgroup subtree, which holds every
          # sandbox scope; a writable cgroupfs would let one sandbox freeze,
          # thaw or kill another, or the whole user session.
          # --disable-userns is load-bearing for the filesystem gate: fanotify
          # marks are per mount, so a nested mount namespace carries none and
          # would read and write host files without a policy decision.
          ${scopeLaunchPrefix}${pkgs.bubblewrap}/bin/bwrap \
            --bind / / \
            --ro-bind /sys/fs/cgroup /sys/fs/cgroup \
            --tmpfs /tmp \
            --proc /proc \
            --dev-bind /dev /dev \
            --clearenv \
            --ro-bind ~/.local/share/jail.nix/passwd /etc/passwd \
            --ro-bind ~/.local/share/jail.nix/group /etc/group \
            --disable-userns \
            ${namespaceFlags} \
            --new-session --die-with-parent \
            ${extraBwrapStr} \
            --setenv TERM "''${TERM:-xterm}" \
            --setenv PATH "${sandboxPathStr}:$PATH" \
            --setenv LANG "''${LANG:-C.UTF-8}" \
            --setenv HOME "$HOME" \
            "''${RUNTIME_ARGS[@]}" \
            -- ${entryCmd} "$@"
          _asbx_status=$?
          exit "$_asbx_status"
        '';
      };
      dynamicLauncher =
        if hasNetwork then
          pkgs.writeShellApplication {
            name = sandboxedName;

            runtimeInputs = [
              pkgs.coreutils
              pkgs.gawk
            ];

            text = ''
              ${netnsEnterPrefix (lib.getExe dynamicInner)}
            '';
          }
        else
          dynamicInner;
      entryBase =
        if fsArmPkg != null then
          "${fsArmPkg}/bin/agent-sandbox-fs-arm -- ${applicationExe}"
        else
          applicationExe;
      entryCmd = "${syscallArmPrefix} ${entryBase}";
      entryPackage =
        if syscallGate || fsArmPkg != null || binName != lib.baseNameOf (lib.getExe package) then
          pkgs.writeShellScriptBin binName ''
            exec ${syscallArmPrefix} ${entryBase} "$@"
          ''
        else
          applicationPackage;
      extraBwrapStr = lib.escapeShellArgs extraBwrapArgs;
      extraPkgs' =
        extraPkgs
        ++ lib.optionals (fsArmPkg != null) [ fsArmPkg ]
        ++ lib.optionals (syscallArmPkg != null) [ syscallArmPkg ]
        ++ lib.optionals dbusMode [ pkgs.xdg-utils ];
      finalLauncher = scopedLauncher;
      # The fusermount shim needs the policy socket, which only a policy
      # context binds into the sandbox.
      fuseShim = lib.optional (fuseGuard != null && policyContext && policySocket != null) fuseGuard;
      # ---- Dynamic-FS direct wrapper (bypasses jail-nix entirely) ----
      # When dynamic FS approval is active, --bind / / exposes the full host
      # filesystem.  Sandbox-private /proc and /tmp overlay that bind.  Every
      # jail-nix bind-mount combinator is both redundant and broken (bwrap
      # cannot mkdir through symlinks on a root-bound tree).  Generate the
      # wrapper directly to guarantee zero unexpected bind mounts.
      hasNetwork = network != null;
      # Mask paths so the sandbox cannot see their contents even though the
      # dynamic-FS wrapper binds the whole host root. Resolve existing symlinks
      # before adding mounts because bubblewrap destinations cannot traverse a
      # symlink; this also masks the object reached through aliases such as
      # NixOS-managed files under /etc. Directories are shadowed with an empty
      # tmpfs, files with /dev/null. Appended after all other mounts so nothing
      # re-exposes them. Entries may start with `~/` to refer to the invoking
      # user's home (expanded at wrapper generation time so the runtime script
      # never contains bare `~`, which shellcheck rejects).
      hidePathAssignment =
        path:
        if path == "~" then
          ''_asbx_hide="$HOME"''
        else if lib.hasPrefix "~/" path then
          ''_asbx_hide="$HOME"/${lib.escapeShellArg (lib.removePrefix "~/" path)}''
        else
          "_asbx_hide=${lib.escapeShellArg path}";
      hidePathsScript = ''
        RUNTIME_ARGS+=(--tmpfs /run/wrappers)
      ''
      + lib.concatMapStrings (
        pkg:
        lib.concatMapStrings (name: ''
          RUNTIME_ARGS+=(--ro-bind ${pkg}/bin/${name} /run/wrappers/bin/${name})
        '') fuseBinaries
      ) fuseShim
      +
        lib.concatMapStringsSep "\n"
          (path: ''
              ${hidePathAssignment path}
            _asbx_hide_target=""
            if [[ -e "$_asbx_hide" ]]; then
              _asbx_hide_target="$(readlink -f -- "$_asbx_hide" 2>/dev/null)" || _asbx_hide_target=""
            fi
            if [[ -d "$_asbx_hide_target" ]]; then
              RUNTIME_ARGS+=(--tmpfs "$_asbx_hide_target")
            elif [[ -e "$_asbx_hide_target" ]]; then
              RUNTIME_ARGS+=(--ro-bind /dev/null "$_asbx_hide_target")
            fi
          '')
          (
            [
              # The declarative policy inputs under /etc/agent-sandbox are
              # NixOS-managed symlinks into /nix/store, which the static allow
              # list serves without a policy check. Mask the whole directory so
              # the sandbox cannot read the declared policy files at any path.
              "/etc/agent-sandbox"
            ]
            ++ hiddenPaths
          );
      http3UdpProxyPorts =
        if runtime == null then
          "443"
        else
          let
            http3 =
              runtime.httpProxy.http3 or {
                altUdpPorts = [ ];
                udpPort = 443;
              };
          in
          lib.concatStringsSep " " ([ (toString http3.udpPort) ] ++ map toString http3.altUdpPorts);
      jailFn = jail-nix.lib.extend {
        inherit pkgs;
        additionalCombinators = _: agentCombinators;

        basePermissions =
          c:
          with c;
          [
            (if dynamicFs then agent-sandbox-dynamic-base else agent-sandbox-base)
          ]
          ++ lib.optionals (!dynamicFs) [
            bind-nix-store-runtime-closure
          ]
          ++ [
            fake-passwd
          ];
      };
      jailedDrv = jailFn sandboxedName entryPackage permissions;
      launcher =
        if dynamicFs then
          dynamicLauncher
        else if network != null then
          pkgs.writeShellApplication {
            name = sandboxedName;

            runtimeInputs = [
              pkgs.coreutils
              pkgs.gawk
            ];

            text = ''
              ${netnsEnterPrefix (lib.getExe jailedDrv)}
            '';
          }
        else
          jailedDrv;
      mkApplicationPackage =
        launchArgs: launchHook:
        if launchHook == "" && launchArgs == [ ] then
          package
        else
          pkgs.symlinkJoin {
            inherit (package) meta name;
            nativeBuildInputs = [ pkgs.makeWrapper ];
            paths = [ package ];

            postBuild = ''
              wrapProgram $out/bin/${lib.escapeShellArg binName} \
                --run ${lib.escapeShellArg launchHook} \
                --add-flags ${lib.escapeShellArg (lib.escapeShellArgs launchArgs)}
            '';
          };
      namespaceFlags =
        if hasNetwork then
          "--unshare-user --unshare-ipc --unshare-uts --unshare-cgroup"
        else
          "--unshare-user --unshare-ipc --unshare-pid --unshare-net --unshare-uts --unshare-cgroup";
      # Skip the netns-enter capability wrapper when the caller is already
      # inside the target network namespace. The NixOS wrapper backing
      # netnsEnter uses file capabilities, which the kernel refuses to grant
      # under NoNewPrivileges: a nested launch (a sandboxed agent spawning
      # another one) already runs inside the sandbox netns, so its setns is a
      # no-op yet the wrapper still aborts with "failed to inherit
      # capabilities" before the Rust body runs. Compare namespace identity
      # via the /proc/self/ns/net link and the /run/netns/<name> bind-mount
      # inode (both are the nsfs inode) and exec the inner directly when they
      # match; otherwise keep the privileged enter path.
      netnsEnterPrefix = inner: ''
        set -euo pipefail

        _asbx_netns=${lib.escapeShellArg "/run/netns/${network.netnsName}"}
        _asbx_netns_exists=false
        _asbx_in_netns=false
        if [[ -e "$_asbx_netns" ]]; then
          _asbx_netns_exists=true
          if [[ "$_asbx_netns" -ef /proc/self/ns/net ]]; then
            _asbx_in_netns=true
          fi
        fi

        # Bypass the enter wrapper only when the caller is already inside the
        # target namespace AND holds no effective/ambient capabilities. The
        # nested case (a sandboxed agent, whose NoNewPrivileges suppresses
        # file capabilities) has both: setns is a no-op, so enter's remaining
        # work is its capability drop, and with nothing in the sets there is
        # nothing to drop. A privileged caller already in the namespace must
        # NOT bypass: enter clears its elevated ambient+effective caps so
        # bubblewrap runs unprivileged.
        _asbx_eff=""
        _asbx_amb=""
        _asbx_nnp=""
        while read -r _asbx_key _asbx_val _; do
          case "$_asbx_key" in
            CapEff:) _asbx_eff="$_asbx_val" ;;
            CapAmb:) _asbx_amb="$_asbx_val" ;;
            NoNewPrivs:) _asbx_nnp="$_asbx_val" ;;
          esac
        done 2>/dev/null < /proc/self/status || true

        if [[ "$_asbx_in_netns" == true && "$_asbx_eff" == "0000000000000000" && "$_asbx_amb" == "0000000000000000" ]]; then
          exec ${inner} "$@"
        fi

        # Joining the namespace from elsewhere needs CAP_SYS_ADMIN for setns.
        # NoNewPrivileges (inherited from an external launcher such as a
        # terminal or agent host) one-way suppresses the wrapper's file
        # capabilities, so a direct join aborts with the opaque NixOS wrapper
        # error "failed to inherit capabilities". Escape NNP through a systemd
        # user transient service: it runs as a child of the systemd user
        # manager, which does not inherit the caller's NNP, so the wrapper's
        # file capabilities apply again and the host-to-sandbox setns works.
        # A service does not inherit the caller's environment or working
        # directory, so forward them explicitly.
        if [[ "$_asbx_nnp" == "1" && "$_asbx_netns_exists" == true && "$_asbx_in_netns" == false ]]; then
          echo "agent-sandbox: NoNewPrivileges detected; joining namespace via systemd user service" >&2
          _asbx_sd_args=(--user --quiet --collect --pipe --wait --service-type=exec --expand-environment=no)
          for _asbx_name in ${variableNames}; do
            ${unlessExported}
            case "$_asbx_name" in
              TMPDIR|TEMP|TMP) continue ;;
            esac
            _asbx_val="''${!_asbx_name}"
            # The shell level an exec'd child sees is one below this shell's.
            if [[ "$_asbx_name" == SHLVL ]]; then _asbx_val=$((_asbx_val - 1)); fi
            _asbx_sd_args+=(--setenv "$_asbx_name=$_asbx_val")
          done
          _asbx_sd_args+=(--setenv "PATH=$PATH")
          _asbx_sd_args+=(--working-directory "$PWD")
          _asbx_sd_status=0
          if ${pkgs.systemd}/bin/systemd-run "''${_asbx_sd_args[@]}" -- ${lib.escapeShellArg network.netnsEnter} ${timeNamespaceFlag}${lib.escapeShellArg network.netnsName} ${inner} "$@"; then
            : # status already 0; the if guards systemd-run's exit against `set -e`
          else
            _asbx_sd_status=$?
          fi
          if [[ "$_asbx_sd_status" -ne 0 ]]; then
            echo "agent-sandbox: cannot join network namespace ${lib.escapeShellArg network.netnsName}: the launching process set NoNewPrivileges and the systemd user service fallback failed. Launch the sandbox without NoNewPrivileges, or ensure a systemd user session is running." >&2
          fi
          exit "$_asbx_sd_status"
        fi

        exec ${lib.escapeShellArg network.netnsEnter} ${timeNamespaceFlag}${lib.escapeShellArg network.netnsName} ${inner} "$@"
      '';
      networkMode = if proxyMode then "proxy" else "direct";
      networkModeScript = lib.optionalString syscallGate ''
        RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_NETWORK_MODE ${lib.escapeShellArg networkMode})
        RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_UDP_PROXY_PORTS ${lib.escapeShellArg http3UdpProxyPorts})
        ${lib.optionalString (dnsEndpoint != null) ''
          RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_DNS_ENDPOINT ${lib.escapeShellArg dnsEndpoint})
        ''}
      '';
      permissions =
        buildPermissions (builtinCombinators // agentCombinators) {
          inherit
            commonPkgs
            devicePaths
            dynamicFs
            exposeWorkingDirectory
            extraBwrapArgs
            extraPkgs
            fsArmPkg
            fuseShim
            packageName
            policyContext
            policyPkg
            policySocket
            readonlyDirs
            readonlyFiles
            readwriteDirs
            readwriteFiles
            registerCommand
            runtime
            sudoGuard
            syscallArmPkg
            ;

          package = applicationPackage;
          runtimeReadonlyDirs = runtimeReadonlyDirs';
        }
        ++ lib.optionals syscallGate [
          (builtinCombinators.compose [
            (builtinCombinators.set-env "AGENT_SANDBOX_NETWORK_MODE" networkMode)
            (builtinCombinators.set-env "AGENT_SANDBOX_UDP_PROXY_PORTS" http3UdpProxyPorts)
            (builtinCombinators.add-runtime ''
              RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_NETWORK_MODE ${lib.escapeShellArg networkMode})
              RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_UDP_PROXY_PORTS ${lib.escapeShellArg http3UdpProxyPorts})
            '')
          ])
        ]
        ++ lib.optionals (syscallGate && dnsEndpoint != null) [
          (builtinCombinators.compose [
            (builtinCombinators.set-env "AGENT_SANDBOX_DNS_ENDPOINT" dnsEndpoint)
            (builtinCombinators.add-runtime ''
              RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_DNS_ENDPOINT ${lib.escapeShellArg dnsEndpoint})
            '')
          ])
        ]
        ++ lib.optionals proxyMode [
          (builtinCombinators.compose [
            (builtinCombinators.set-env "SSL_CERT_FILE" proxyTrustBundle)
            (builtinCombinators.set-env "REQUESTS_CA_BUNDLE" proxyTrustBundle)
            (builtinCombinators.set-env "CURL_CA_BUNDLE" proxyTrustBundle)
            (builtinCombinators.set-env "NODE_EXTRA_CA_CERTS" proxyTrustBundle)
          ])
          (builtinCombinators.add-runtime proxySystemTrustScript)
        ];
      policyScript = lib.optionalString (policyContext && policySocket != null) ''
        ${policyContextScript}
        RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_POLICY_SOCKET ${lib.escapeShellArg sandboxPolicySocket})
        # Mask /run so unrelated host IPC sockets are invisible. With
        # resource gate, only /run/agent-sandbox is tmpfs'd; AF_UNIX
        # sockets remain visible from the host /run tree and are gated
        # by the broker. Otherwise, the entire /run is masked and safe
        # runtime directories are selectively rebound.
        ${runMaskScript}

        # The dynamic path bind-mounts the host root with --bind / /, so
        # the user's $HOME (including ~/.config/agent-sandbox) is fully
        # writable inside the sandbox by default. That breaks the trust
        # model: a compromised agent could rewrite trusted policy files to
        # add allow rules for itself. Rebind the logical config directory
        # read-only, and also rebind resolved policy symlink targets (or
        # their existing parents) read-only. A read-only bind on only the
        # symlink directory is not enough: writes through the symlink land
        # on the target path under the broad writable host-root bind.
        _asbx_user_config="$_agent_sandbox_home/.config/agent-sandbox"
        _asbx_policy_ro_binds=()
        _asbx_policy_candidates=()

        _asbx_ro_bind_once() {
          local _asbx_path="$1"
          local _asbx_bound
          [[ -n "$_asbx_path" && -e "$_asbx_path" ]] || return 0
          for _asbx_bound in "''${_asbx_policy_ro_binds[@]}"; do
            [[ "$_asbx_bound" == "$_asbx_path" ]] && return 0
          done
          _asbx_policy_ro_binds+=("$_asbx_path")
          RUNTIME_ARGS+=(--ro-bind "$_asbx_path" "$_asbx_path")
        }

        _asbx_existing_parent() {
          local _asbx_path="$1"
          while [[ "$_asbx_path" != "/" && ! -e "$_asbx_path" ]]; do
            _asbx_path="$(dirname "$_asbx_path")"
          done
          if [[ -e "$_asbx_path" ]]; then
            readlink -f "$_asbx_path" 2>/dev/null || true
          fi
        }

        _asbx_policy_target_parent() {
          local _asbx_policy_path="$1"
          local _asbx_policy_dir
          local _asbx_link_target
          local _asbx_target
          _asbx_policy_dir="$(dirname "$_asbx_policy_path")"
          if [[ -L "$_asbx_policy_path" ]]; then
            _asbx_link_target="$(readlink "$_asbx_policy_path")" || return 0
            case "$_asbx_link_target" in
              /*) _asbx_target="$_asbx_link_target" ;;
              *) _asbx_target="$_asbx_policy_dir/$_asbx_link_target" ;;
            esac
          else
            _asbx_target="$_asbx_policy_path"
          fi
          _asbx_existing_parent "$(dirname "$_asbx_target")"
        }

        if [[ -d "$_asbx_user_config" ]]; then
          _asbx_ro_bind_once "$_asbx_user_config"
        fi
        if [[ -e "$_asbx_user_config/policy.json" || -L "$_asbx_user_config/policy.json" ]]; then
          _asbx_policy_candidates+=("$_asbx_user_config/policy.json")
        fi
        # Package-specific policy files (home extension and package
        # project file) live under the config directories ro-bound
        # above, so the write-through risk is the symlink target path:
        # protect them exactly like the per-scope policy files above.
        _asbx_package_policy_home="$_asbx_user_config/packages/${lib.escapeShellArg packageName}.json"
        if [[ -e "$_asbx_package_policy_home" || -L "$_asbx_package_policy_home" ]]; then
          _asbx_policy_candidates+=("$_asbx_package_policy_home")
        fi
        _asbx_package_policy_project="$_agent_sandbox_project_root/.agent-sandbox/packages/${lib.escapeShellArg packageName}.json"
        if [[ -e "$_asbx_package_policy_project" || -L "$_asbx_package_policy_project" ]]; then
          _asbx_policy_candidates+=("$_asbx_package_policy_project")
        fi
        for _asbx_policy_candidate in "''${_asbx_policy_candidates[@]}"; do
          _asbx_policy_parent="$(_asbx_policy_target_parent "$_asbx_policy_candidate")"
          _asbx_ro_bind_once "$_asbx_policy_parent"
          if [[ -e "$_asbx_policy_candidate" ]]; then
            _asbx_policy_real="$(readlink -f "$_asbx_policy_candidate" 2>/dev/null)" || _asbx_policy_real=""
            _asbx_ro_bind_once "$_asbx_policy_real"
          fi
        done
        _asbx_project_agent_sandbox="$_agent_sandbox_project_root/.agent-sandbox"
        if [[ -d "$_asbx_project_agent_sandbox" ]]; then
          _asbx_ro_bind_once "$_asbx_project_agent_sandbox"
        fi
        _asbx_project_policy="$_asbx_project_agent_sandbox/policy.json"
        if [[ -e "$_asbx_project_policy" || -L "$_asbx_project_policy" ]]; then
          _asbx_policy_parent="$(_asbx_policy_target_parent "$_asbx_project_policy")"
          _asbx_ro_bind_once "$_asbx_policy_parent"
          _asbx_policy_real="$(readlink -f "$_asbx_project_policy" 2>/dev/null)" || _asbx_policy_real=""
          _asbx_ro_bind_once "$_asbx_policy_real"
        fi
        ${runReadonlyBindScript}
        ${runReadwriteBindScript}

        # Expose only the sandbox-facing files. The host control socket
        # stays hidden by tmpfs.
        RUNTIME_ARGS+=(--ro-bind-try ${sandboxSharedDir} ${sandboxSharedDir})
      '';
      proxyMode = runtime != null && runtime.httpProxy.enable;
      proxySystemTrustScript = lib.optionalString proxyMode ''
        # Tools that ignore the *_CA_BUNDLE variables (git, Go, rustls) read
        # the system trust store directly, and an inherited host environment
        # can override those variables, so point the system store at the same
        # bundle too. Resolve each path first: bwrap cannot mount onto a
        # symlink destination.
        _asbx_system_ca_targets=()
        for _asbx_system_ca in /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-bundle.crt; do
          _asbx_system_ca_target="$(readlink -f -- "$_asbx_system_ca" 2>/dev/null)" || continue
          [[ -f "$_asbx_system_ca_target" ]] || continue
          if [[ " ''${_asbx_system_ca_targets[*]} " == *" $_asbx_system_ca_target "* ]]; then
            continue
          fi
          _asbx_system_ca_targets+=("$_asbx_system_ca_target")
          RUNTIME_ARGS+=(--ro-bind ${proxyTrustBundle} "$_asbx_system_ca_target")
        done
      '';
      proxyTrustBundle = "${sandboxSharedDir}/proxy-ca-bundle.pem";
      proxyTrustScript = lib.optionalString proxyMode ''
        [[ -f ${proxyTrustBundle} ]] || {
          echo "agent-sandbox proxy trust bundle is unavailable" >&2
          exit 1
        }
        RUNTIME_ARGS+=(--tmpfs /var/lib/agent-sandbox/proxy)
        ${proxySystemTrustScript}
        RUNTIME_ARGS+=(--setenv SSL_CERT_FILE ${proxyTrustBundle})
        RUNTIME_ARGS+=(--setenv REQUESTS_CA_BUNDLE ${proxyTrustBundle})
        RUNTIME_ARGS+=(--setenv CURL_CA_BUNDLE ${proxyTrustBundle})
        RUNTIME_ARGS+=(--setenv NODE_EXTRA_CA_CERTS ${proxyTrustBundle})
      '';
      registerCommand = if policyPkg != null then "${policyPkg}/bin/agent-sandbox-approve" else "";
      registerSandboxScript =
        lib.optionalString (policyContext && policySocket != null && policyPkg != null)
          ''
            if [[ -n "''${_agent_sandbox_session_id:-}" && -S ${lib.escapeShellArg policySocket} ]]; then
              if ! ${registerCommand} --socket ${lib.escapeShellArg policySocket} register-sandbox "$_agent_sandbox_session_id" --package ${lib.escapeShellArg packageName} --launcher-pid "$$" --project-root "''${_agent_sandbox_project_root:-}" ${lib.optionalString dynamicFs "--static-allow ${staticAllowJsonArg}"} >/dev/null; then
                echo "agent-sandbox: policyd did not register this sandbox session; refusing to start it without package and project attribution" >&2
                exit 1
              fi
            fi
          '';
      remoteEnabled = runtime != null && (runtime.remoteHosts or false);
      # Rebind explicit narrow /run/* mounts configured by the package
      # definition. Skip the broad /run path so the host's runtime sockets
      # stay hidden by the surrounding tmpfs.
      runBindScript =
        bindFlag: paths:
        lib.concatMapStringsSep "\n" (
          path:
          if path == "/run" then
            ""
          else
            ''
              if [[ -e ${lib.escapeShellArg path} ]]; then
                RUNTIME_ARGS+=(${bindFlag} ${lib.escapeShellArg path} ${lib.escapeShellArg path})
              fi
            ''
        ) (lib.filter (p: lib.hasPrefix "/run/" p) (lib.unique paths));
      runMaskScript =
        if resourceGate then
          ''
            RUNTIME_ARGS+=(--tmpfs /run/agent-sandbox)
          ''
        else
          ''
            RUNTIME_ARGS+=(--tmpfs /run)
            for _asbx_safe_runtime in /run/current-system /run/opengl-driver /run/opengl-driver-32 /run/netns; do
              if [[ -e "$_asbx_safe_runtime" ]]; then
                RUNTIME_ARGS+=(--ro-bind "$_asbx_safe_runtime" "$_asbx_safe_runtime")
              fi
            done
            RUNTIME_ARGS+=(--tmpfs /run/agent-sandbox)
          '';
      runReadonlyBindScript = runBindScript "--ro-bind" (readonlyDirs ++ readonlyFiles);
      runReadwriteBindScript = runBindScript "--bind" (readwriteDirs ++ readwriteFiles);
      runtimeReadonlyDirs' =
        runtimeReadonlyDirs
        ++ lib.optional (runtime != null && (proxyMode || runtime.policyContext)) sandboxSharedDir;
      sandboxPathStr = lib.makeBinPath sandboxPkgsList;
      sandboxPkgsList = lib.unique (
        lib.optional remoteEnabled sshFront
        ++ [ applicationPackage ]
        ++ fuseShim
        ++ commonPkgs
        ++ extraPkgs'
        ++ lib.optionals (sudoGuard != null) [ sudoGuard ]
      );
      sandboxedName = "sandboxed-${binName}";
      # The calling shell passes its own pid: it is the launcher it registered
      # with policyd, whether it execs the runner or waits for it.
      scopeLaunchPrefix = "${scopeRunner} \"$$\" ";
      # Every sandbox runs in its own systemd scope: policyd freezes it while
      # an approval pends and kills it when the registered launcher exits. The
      # unit name carries the launcher pid given as the first argument.
      # runuser, sudo -u, and cron leave XDG_RUNTIME_DIR unset, so default it
      # to reach a lingering user manager. Without a user manager the sandbox
      # runs unscoped: policyd blocks the requests it cannot freeze for and
      # cannot kill the sandbox when its launcher exits.
      scopeRunner = pkgs.writeShellScript "agent-sandbox-scope" ''
        launcher="$1"
        shift
        runtime="''${XDG_RUNTIME_DIR:-/run/user/$UID}"
        if [ -S "$runtime/systemd/private" ]; then
          exec ${pkgs.coreutils}/bin/env XDG_RUNTIME_DIR="$runtime" \
            ${pkgs.systemd}/bin/systemd-run --user --scope --quiet --collect \
            --expand-environment=no --unit="agent-sandbox-''${launcher}_$RANDOM.scope" -- "$@"
        fi
        exec "$@"
      '';
      # The dynamic filesystem launcher enters the scope itself, at its bwrap.
      scopedLauncher =
        if dynamicFs then
          launcher
        else
          pkgs.writeShellApplication {
            name = sandboxedName;

            text = ''
              set -euo pipefail
              exec ${scopeLaunchPrefix}${lib.getExe launcher} "$@"
            '';
          };
      sshFront = pkgs.runCommand "agent-sandbox-ssh-front" { } ''
        mkdir -p "$out/bin"
        for tool in ssh scp sftp; do
          cat >"$out/bin/$tool" <<EOF
        #!${pkgs.runtimeShell}
        exec ${pkgs.python3}/bin/python3 -I ${policyPkg}/libexec/agent-sandbox/front.py $tool ${pkgs.openssh}/bin $out/bin/ssh "\$@"
        EOF
          chmod +x "$out/bin/$tool"
        done
      '';
      staticAllowJsonArg = lib.escapeShellArg (builtins.toJSON staticAllowRules);
      staticAllowRules = [
        {
          access = "all";
          path = "/nix/store";
        }
        {
          access = "all";
          path = "/tmp";
        }
      ]
      ++ (lib.lists.forEach (readonlyDirs ++ readonlyFiles) (path: {
        inherit path;
        access = "read";
      }))
      ++ (lib.lists.forEach (readwriteDirs ++ readwriteFiles) (path: {
        inherit path;
        access = "read_write";
      }));
      syscallArmPrefix =
        if syscallGate then
          lib.concatStringsSep " " (
            [
              "${syscallArmPkg}/bin/agent-sandbox-syscall-arm"
            ]
            ++ lib.optional filesystemGate "--filesystem"
            ++ [ "--" ]
          )
        else
          "";
      # Syscall gate: when wired, prepend `agent-sandbox-syscall-arm --` to
      # the entry chain. The arm helper installs a seccomp filter inside the
      # sandbox, then execs its argv tail. The chain is composable with the
      # fs-arm helper so dynamic-FS and syscall-gate can both be active.
      syscallGate = syscallArmPkg != null;
      # The agent runs in its own time namespace when policyd pauses clocks
      # while it is frozen; enter creates it after joining the netns.
      timeNamespaceFlag = lib.optionalString (
        runtime != null && runtime.pauseClockWhileFrozen
      ) "--new-time-namespace ";
      unsafeApplicationPackage = mkApplicationPackage (launchArgs.unsandboxed or [ ]) (
        launchHook.unsandboxed or ""
      );

    in
    pkgs.symlinkJoin {
      name = "${lib.getName package}-agent-sandbox";

      # The bin entries this wrapper owns, read when a package wraps several binaries.
      passthru.binEntries = [
        binName
        sandboxedName
      ]
      ++ lib.optional replaceOriginalBinary "${unsafeAliasPrefix}${binName}";

      paths = [ unsafeApplicationPackage ];

      postBuild = ''
        if [ "${if replaceOriginalBinary then "1" else "0"}" = "1" ]; then
          mv $out/bin/${binName} $out/bin/${unsafeAliasPrefix}${binName}
          ln -s ${finalLauncher}/bin/${sandboxedName} $out/bin/${binName}
        fi
        ln -s ${finalLauncher}/bin/${sandboxedName} $out/bin/${sandboxedName}
      '';
    };

in
{
  inherit
    dbusRuleJson
    defaultCommonPkgs
    defaultDevicePaths
    defaultRuntimeReadonlyDirs
    httpRuleJson
    mkRuntime
    packageHasPolicy
    sandboxPolicySocket
    sandboxSharedDir
    secretRuleJson
    ;

  # Arguments apply to every binary; an entry in `binaries` overrides them for
  # that executable. All binaries share one package name for attribution.
  mkWrapPackage =
    pkgs:
    {
      package,
      binaries ? [ { name = lib.baseNameOf (lib.getExe package); } ],
      ...
    }@args:
    let
      first = lib.head wrapped;
      packageName = args.packageName or (lib.head binaries).name;
      wrapped = map (
        binary:
        wrapBinary pkgs (
          removeAttrs args [ "binaries" ]
          // removeAttrs binary [ "name" ]
          // {
            inherit packageName;
            binName = binary.name;
          }
        )
      ) binaries;
    in
    assert lib.assertMsg (
      binaries != [ ]
    ) "agent-sandbox: ${lib.getName package} needs at least one entry in binaries";
    if lib.length wrapped == 1 then
      first
    else
      pkgs.symlinkJoin {
        inherit (first) name;
        paths = [ first ];

        postBuild = lib.concatMapStrings (
          drv:
          lib.concatMapStrings (entry: ''
            ln -sfn "$(readlink ${drv}/bin/${entry})" $out/bin/${entry}
          '') drv.binEntries
        ) (lib.tail wrapped);
      };
}
