{
  config,
  lib,
  pkgs,
  utils,
  inputs,
  ...
}:
let
  inherit (agentSandboxLib) packageHasPolicy policyToJson;
  agentSandboxLib = import ./lib.nix { inherit lib; };
  bin = name: "${sandboxPkg}/bin/agent-sandbox-${name}";
  cPortMatch =
    ports:
    if ports == [ ] then
      "0"
    else
      lib.concatMapStringsSep " || " (port: "port == ${toString port}") ports;
  cfg = config.agent-sandbox.network;
  compileBpf =
    name: src: extraFlags:
    pkgs.runCommand name { } ''
      ${pkgs.llvmPackages.clang-unwrapped}/bin/clang -O2 -g -target bpf ${extraFlags} \
        -I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include -c ${src} -o "$out"
    '';
  declRules = s: pair s.declarativeAllow s.declarativeDeny;
  dnsSvc = "agent-sandbox-dns.service";
  egressDeviceUnits = map (
    interface: "sys-subsystem-net-devices-${utils.escapeSystemdPath interface}.device"
  ) (lib.attrNames cfg.egressInterfaces);
  # One table for all egress interfaces: a destination without a route here
  # falls through to the main table.
  egressRouteTable = "2600";
  egressRoutes = lib.optionalString (cfg.egressInterfaces != { }) ''
    ${lib.concatStrings (
      lib.mapAttrsToList (
        interface: destinations:
        lib.concatMapStrings (
          destination:
          "ip ${lib.optionalString (lib.hasInfix ":" destination) "-6 "}route replace ${lib.escapeShellArg destination} dev ${lib.escapeShellArg interface} table ${egressRouteTable}\n"
        ) destinations
      ) cfg.egressInterfaces
    )}
    ip rule add priority ${egressRouteTable} from "$NETNS_IP" lookup ${egressRouteTable}
    ip -6 rule add priority ${egressRouteTable} from ${net.netnsIp6} lookup ${egressRouteTable}
  '';
  esc = lib.escapeShellArgs;
  flake = import ../../../lib/consumer.nix { inherit inputs pkgs; };
  fsRule = path: {
    inherit path;
    access = "all";
  };
  fwSvc = "agent-sandbox-proxy-firewall.service";
  hasRules = s: s.declarativeAllow != [ ] || s.declarativeDeny != [ ];
  hostNatPkg = mkNetnsLauncher "agent-sandbox-host-nat" [
    pkgs.iproute2
    pkgs.nftables
    pkgs.procps # sysctl
  ] hostNatScript;
  hostNatScript = pkgs.replaceVars ./netns/host-nat.sh {
    inherit loopbackHandoffIp6;
    inherit (net) vethHost;
    # Host services then see a loopback peer and reply over loopback, so a
    # wildcard-bound UDP server's reply source matches the conntrack entry.
    hostLoopbackInputRule = lib.escapeShellArg ''iifname "${net.vethHost}" ip saddr ${net.netnsIp} ip daddr 127.0.0.1 ct status dnat snat to 127.0.0.1'';
    hostLoopbackOutputRule = mkLoopbackNat "ip daddr 127.0.0.2" "dnat" net.netnsIp;
    hostLoopbackOutputRule6 = mkLoopbackNat "ip6 daddr ${loopbackHandoffIp6}" "dnat" net.netnsIp6;

    hostLoopbackPostroutingRule =
      mkLoopbackNat "ip saddr 127.0.0.0/8 ip daddr ${net.netnsIp}" "snat"
        runtime.hostIp;

    hostLoopbackPostroutingRule6 = mkLoopbackNat "ip6 daddr ${net.netnsIp6}" "snat" runtime.hostIp6;
    # Every sandbox handoff port except the veth DNS forwarder lands on host
    # localhost; network policy gates each destination inside the sandbox.
    hostLoopbackPreroutingRule = lib.escapeShellArg ''iifname "${net.vethHost}" ip saddr ${net.netnsIp} ip daddr ${runtime.hostIp} meta l4proto { tcp, udp } th dport != 53 dnat to 127.0.0.1'';
    hostLoopbackPreroutingRule6 = lib.escapeShellArg "";
  };
  http3UdpPorts = map toString ([ rtProxy.http3.udpPort ] ++ rtProxy.http3.altUdpPorts);
  http3UdpPortsComma = lib.concatStringsSep "," http3UdpPorts;
  http3UdpPortsSpace = lib.concatStringsSep " " http3UdpPorts;
  initSvc = "agent-sandbox-proxy-init.service";
  loopbackBpfObject =
    compileBpf "agent-sandbox-loopback-bpf.o" ./loopback/redirect.bpf.c
      "-DTCP_PORT_MATCH='(${cPortMatch loopbackTcpPorts})' -DUDP_PORT_MATCH='(${cPortMatch loopbackUdpPorts})'";
  loopbackBpfPkg = mkNetnsLauncher "agent-sandbox-loopback-bpf" [
    pkgs.bpftools
    pkgs.coreutils
    pkgs.iproute2
  ] loopbackBpfScript;
  loopbackBpfScript = pkgs.replaceVars ./loopback/bpf.sh {
    inherit (runtime) hostIp6;
    inherit (net) netnsIp6 netnsName;
    bpfObject = loopbackBpfObject;
    helperBin = "${loopbackHelperPkg}/bin/agent-sandbox-netns-helper";
  };
  loopbackHandoffIp6 = "::2";
  loopbackHelperPkg = pkgs.stdenv.mkDerivation {
    pname = "agent-sandbox-netns-helper";
    version = "1";
    src = ./loopback/netns-helper.c;

    buildPhase = ''
      runHook preBuild
      $CC -O2 "$src" -o agent-sandbox-netns-helper
      runHook postBuild
    '';

    dontUnpack = true;

    installPhase = ''
      runHook preInstall
      install -Dm755 agent-sandbox-netns-helper "$out/bin/agent-sandbox-netns-helper"
      runHook postInstall
    '';
  };
  loopbackNat =
    prefix: action: target:
    loopbackProtocolRules (p: ps: "${prefix} ${p} dport { ${portSet ps} } ${action} to ${target}");
  loopbackPolicyRules = lib.concatMap (
    port:
    map (host: { inherit host port; }) [
      "127.0.0.1"
      "::1"
      net.netnsIp6
    ]
  ) loopbackPorts;
  loopbackPorts = lib.unique (loopbackTcpPorts ++ loopbackUdpPorts);
  loopbackProtocolRules =
    rule:
    lib.concatStringsSep "\n" (
      optL (loopbackTcpPorts != [ ]) (rule "tcp" loopbackTcpPorts)
      ++ optL (loopbackUdpPorts != [ ]) (rule "udp" loopbackUdpPorts)
    );
  loopbackTcpPorts = lib.unique cfg.loopback.tcpPorts;
  loopbackUdpPorts = lib.unique cfg.loopback.udpPorts;
  mkDaemon =
    { serviceConfig, ... }@args:
    {
      wantedBy = [ "multi-user.target" ];
    }
    // removeAttrs args [ "serviceConfig" ]
    // {
      serviceConfig = networkDaemonHardening // { Type = "simple"; } // serviceConfig;
    };
  mkFlags =
    flag:
    lib.concatMap (v: [
      flag
      (toString v)
    ]);
  mkLoopbackNat =
    prefix: action: target:
    lib.escapeShellArg (loopbackNat prefix action target);
  mkNetnsLauncher =
    name: runtimeInputs: script:
    mkScriptApp name runtimeInputs ''exec ${pkgs.bash}/bin/bash ${script} "$@"'';
  mkOneshot =
    { serviceConfig, ... }@args:
    {
      wantedBy = [ "multi-user.target" ];
    }
    // removeAttrs args [ "serviceConfig" ]
    // {
      serviceConfig = {
        RemainAfterExit = true;
        Type = "oneshot";
      }
      // serviceConfig;
    };
  mkReadiness = path: "${readinessMarkerPkg}/bin/agent-sandbox-readiness-marker ${path}";
  mkScriptApp =
    name: runtimeInputs: text:
    pkgs.writeShellApplication { inherit name runtimeInputs text; };
  mkSocket = description: fdName: listenStream: extra: {
    inherit description;

    socketConfig = {
      FileDescriptorName = fdName;
      ListenStream = listenStream;
    }
    // extra;

    wantedBy = [ "sockets.target" ];
  };
  net = runtime.network;
  netnsDownPkg = mkNetnsLauncher "agent-sandbox-netns-down" [ pkgs.iproute2 ] netnsDownScript;
  netnsDownScript = pkgs.replaceVars ./netns/down.sh {
    inherit egressRouteTable loopbackHandoffIp6;

    inherit (net)
      netnsIp
      netnsIp6
      netnsName
      vethHost
      ;
  };
  netnsPath = "/run/netns/${net.netnsName}";
  netnsSvc = "agent-sandbox-netns.service";
  netnsUpPkg = mkNetnsLauncher "agent-sandbox-netns-up" [
    hostNatPkg
    pkgs.coreutils
    pkgs.iproute2
    pkgs.nftables
    pkgs.procps # sysctl
    pkgs.util-linux # unshare
  ] netnsUpScript;
  netnsUpScript = pkgs.replaceVars ./netns/up.sh {
    inherit (runtime) hostIp hostIp6;

    inherit
      egressRouteTable
      egressRoutes
      loopbackHandoffIp6
      nftRules
      ;

    inherit (net)
      netnsIp
      netnsIp6
      netnsName
      vethHost
      vethNetns
      ;

    hostIp6Cidr = "${runtime.hostIp6}/${toString net.netnsIp6Prefix}";
    hostIpCidr = "${runtime.hostIp}/30";
    hostNatBin = "${hostNatPkg}/bin/agent-sandbox-host-nat";
    netnsIp6Cidr = "${net.netnsIp6}/${toString net.netnsIp6Prefix}";

    proxyUidElement = lib.optionalString proxyCfg.enable ''
      ip netns exec "$NETNS" nft add element inet agent_sandbox proxy_uid { $(id -u "${proxyUser}") }
    '';
  };
  # These daemons do not execute approved host commands, so they can be
  # confined without changing the policy daemon's executor namespace.
  networkDaemonHardening = networkHardening // {
    NoNewPrivileges = true;
    ReadWritePaths = [ "/run/agent-sandbox" ];
  };
  networkHardening = {
    LockPersonality = true;
    PrivateTmp = true;
    ProtectControlGroups = true;
    ProtectHome = true;
    ProtectSystem = "strict";

    RestrictAddressFamilies = [
      "AF_UNIX"
      "AF_NETLINK"
      "AF_INET"
      "AF_INET6"
    ];

    RestrictSUIDSGID = true;
  };
  # The namespace creator must publish its /run/netns bind mount to PID 1.
  # Mount/filesystem isolation here would leave only an empty path behind when
  # the oneshot exits, so keep only restrictions that do not create a private
  # mount namespace.
  networkNamespaceSetupHardening = {
    inherit (networkHardening) LockPersonality RestrictAddressFamilies RestrictSUIDSGID;
  };
  # Setup units retain their existing root capabilities for netlink/nftables
  # operations, but do not need host home directories or a shared /tmp.
  networkSetupHardening = networkHardening // {
    ReadWritePaths = [
      "/run/agent-sandbox"
      "/run/netns"
      "/var/lib/agent-sandbox"
    ];
  };
  nfqLauncher = pkgs.writeShellScript "agent-sandbox-nfq-with-owner" ''
    set -eu
    proxy_args=()
    ${lib.optionalString verdictGateEnabled ''
      if proxy_uid=$(${pkgs.coreutils}/bin/id -u ${lib.escapeShellArg proxyUser} 2>/dev/null); then
        proxy_args=(--proxy-uid "$proxy_uid")
      else
        echo "agent-sandbox verdict gate: cannot resolve proxy uid; verdict cache stays off" >&2
      fi
    ''}
    pins=/run/agent-sandbox/owner-hints
    ${pkgs.coreutils}/bin/mkdir -p "$pins"
    # The service's private mount namespace owns these fresh pins. The query
    # process owns every observer link, so all detach together when it exits.
    if ${pkgs.util-linux}/bin/mount -t bpf bpf "$pins"; then
      ${pkgs.coreutils}/bin/mkdir -p "$pins/maps"
      if ${pkgs.bpftools}/bin/bpftool prog loadall ${ownerHintBpfObject} "$pins" pinmaps "$pins/maps"; then
        exec ${bin "nfq"} --owner-hints "$pins" "$@" ''${proxy_args[@]}
      fi
    fi
    echo "kernel ownership hints unavailable; continuing with iterator" >&2
    exec ${bin "nfq"} "$@" ''${proxy_args[@]}
  '';
  nfqReadyPath = "/run/agent-sandbox/nfq-ready";
  nfqSvc = "agent-sandbox-nfq.service";
  # The DNS forwarder runs on the host and listens on the veth gateway. It
  # forwards raw DNS queries to the upstream resolver (configured via
  # `agent-sandbox.network.dnsForwardTarget`) and writes IP->hostname mappings
  # to a shared cache file before responding.
  #
  # DNS responses must NOT be queued to NFQUEUE. NFQUEUE is single-threaded
  # and blocks during policy checks (up to approval_timeout). If DNS
  # responses were queued on the output hook, they would stall behind any
  # pending policy check, breaking name resolution for every new hostname.
  #
  # There is no allow fast-path for NFQUEUE-owned traffic. In proxy mode,
  # TCP leaves the namespace only through the proxy interception table and
  # new UDP flows are queued. A denied packet is repeated with a reject
  # mark and rejected by the first rules of the chain, so client calls fail
  # quickly instead of retrying until TCP timeout. Established/related
  # conntrack entries and DNS traffic to the forwarder bypass NFQUEUE.
  nftRules = ''
    table inet agent_sandbox {
      # The transparent proxy runs inside the netns. Its own sockets are
      # exempt from the UDP queue below; the netns up script populates this
      # set with the proxy uid at runtime.
      set proxy_uid {
        type uid;
        size 1;
      }

      # Host localhost flows leave through the loopback handoff address. Judge
      # them here, before the handoff DNAT rewrites them to the veth gateway:
      # nft nat chains all run at the kernel's fixed NAT hook priority (-100),
      # whatever their own priority.
      chain handoff {
        type filter hook output priority -110; policy accept;
        ct state established,related accept
        ${rejectRules}
        ip daddr 127.0.0.2 tcp flags & (syn | ack) == syn queue num ${toString runtime.queueNumber}
        ip daddr 127.0.0.2 meta l4proto udp queue num ${toString runtime.queueNumber}
        ip6 daddr ${loopbackHandoffIp6} tcp flags & (syn | ack) == syn queue num ${toString runtime.queueNumber}
        ip6 daddr ${loopbackHandoffIp6} meta l4proto udp queue num ${toString runtime.queueNumber}
        # A TCP packet to the handoff address that is neither a SYN nor part of
        # a tracked flow was never judged, and the output chain accepts every
        # DNATed handoff packet. Established flows were accepted above.
        ip daddr 127.0.0.2 meta l4proto tcp drop
        ip6 daddr ${loopbackHandoffIp6} meta l4proto tcp drop
      }

      chain output {
        type filter hook output priority 0; policy drop;
        ct state established,related accept
        # Handoff flows were judged by the handoff chain before their DNAT.
        ct status dnat ip daddr ${runtime.hostIp} accept
        ct status dnat ip6 daddr ${runtime.hostIp6} accept
        # policyd's OAuth redirect bridge dials sandbox loopback listeners as
        # root; sandboxed processes never run as root here.
        ip daddr 127.0.0.1 meta skuid 0 accept
        ip6 daddr ::1 meta skuid 0 accept
        # DNS traffic to the forwarder bypasses NFQUEUE
        ip daddr ${runtime.hostIp} udp dport 53 accept
        ip daddr ${runtime.hostIp} tcp dport 53 accept
        ip6 daddr ${runtime.hostIp6} udp dport 53 accept
        ip6 daddr ${runtime.hostIp6} tcp dport 53 accept
        # NDP only: neighbor and router discovery for the veth gateway.
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept
        # A packet nfq denied returns here carrying the reject mark and
        # fails fast: reset for TCP, port unreachable for UDP. The mark
        # belongs to that packet alone, so other flows to the same
        # destination, including another sandbox's, are not affected.
        ${rejectRules}
        # Encrypted DNS transports have no policy-controlled resolver path.
        tcp dport 853 reject with tcp reset
        ${lib.optionalString (proxyCfg.enable && proxyCfg.http3.enable) "udp dport 853 reject\n"}
        ${lib.optionalString (!proxyCfg.http3.enable) "udp dport { 443, 853 } reject\n"}
        ${lib.optionalString (!proxyCfg.enable) ''
          ip protocol tcp tcp flags & (syn | ack) == syn queue num ${toString runtime.queueNumber}
          ip protocol udp queue num ${toString runtime.queueNumber}
          meta nfproto ipv6 meta l4proto tcp tcp flags & (syn | ack) == syn queue num ${toString runtime.queueNumber}
          meta nfproto ipv6 meta l4proto udp queue num ${toString runtime.queueNumber}
        ''}
        ${lib.optionalString proxyCfg.enable ''
          # The proxy's own upstream sockets must not be queued back for
          # policy; without this its HTTP/3 backend flows would be
          # registered as intercepted proxy flows.
          meta skuid @proxy_uid accept
          # TCP leaves the namespace only through the proxy. nfq marks the
          # SYN of a flow it registered, which routes it to loopback; with
          # the interception table absent, or only its fail-closed variant
          # installed, external TCP carries no mark and meets the drop policy.
          # New UDP flows are queued for a transport check (one deduped
          # prompt per host:port), then established flows pass via the
          # conntrack rule above.
          fib daddr type local meta l4proto tcp accept
          meta mark ${proxyMark} meta l4proto tcp accept
          # A QUIC flow nfq already registered carries the proxy mark after
          # the interception table's queue; it is not queued a second time.
          meta mark ${proxyMark} meta l4proto udp accept
          ip protocol udp ct state new,untracked queue num ${toString runtime.queueNumber}
          meta nfproto ipv6 meta l4proto udp ct state new,untracked queue num ${toString runtime.queueNumber}
        ''}
      }
      ${lib.optionalString proxyCfg.enable ''
        # An intercepted flow, TCP or QUIC, only ever leaves through loopback.
        # While the interception table or its route is missing, the ordinary
        # route would take it past the proxy: its established packets carry the
        # conntrack mark, and a QUIC datagram nfq has just registered carries
        # the packet mark alone.
        chain proxied {
          type filter hook postrouting priority 0; policy accept;
          oifname != "lo" ct mark ${proxyMark} counter drop
          oifname != "lo" meta mark ${proxyMark} counter drop
        }
      ''}
    }
    # Handoff DNAT only: the packet filter judges these flows in the
    # agent_sandbox handoff chain first.
    table ip agent_sandbox_loopback {
      chain output {
        type nat hook output priority dstnat; policy accept;
        ip daddr 127.0.0.2 meta l4proto { tcp, udp } dnat to ${runtime.hostIp}
      }
      chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 127.0.0.0/8 ip daddr ${runtime.hostIp} meta l4proto { tcp, udp } snat to ${net.netnsIp}
      }
      chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ${loopbackNat ''iifname "${net.vethNetns}" ip saddr ${runtime.hostIp} ip daddr ${net.netnsIp}''
          "dnat"
          "127.0.0.1"
        }
      }
    }
    table ip6 agent_sandbox_loopback {
      chain output {
        type nat hook output priority dstnat; policy accept;
        ${loopbackNat "ip6 daddr ${loopbackHandoffIp6}" "dnat" runtime.hostIp6}
      }
      chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ${loopbackNat "ip6 daddr ${runtime.hostIp6}" "snat" net.netnsIp6}
      }
    }
  '';
  # Inside the jail we cannot use nss-resolve (no /run/systemd/resolve). Plain DNS only.
  nsswitchConfText = ''
    hosts: files dns
    networks: files
  '';
  optFlag =
    cond: flag: val:
    optsL cond [
      flag
      val
    ];
  optL = lib.optional;
  optsL = lib.optionals;
  ownerBpfObject = compileBpf "agent-sandbox-owner-bpf.o" "${./owner}/resolve.bpf.c" "";
  ownerHintBpfObject = compileBpf "agent-sandbox-owner-hint-bpf.o" "${./owner}/hint.bpf.c" "-mcpu=v4";
  packageEffectiveName =
    value: if value.name != null then value.name else lib.baseNameOf (lib.getExe value.package);
  pair = allow: deny: { inherit allow deny; };
  polSvc = "agent-sandbox-policy.service";
  portSet = ports: lib.concatStringsSep ", " (map toString ports);
  proxyBundlePath = "${agentSandboxLib.sandboxSharedDir}/proxy-ca-bundle.pem";
  proxyCaCertificate = proxyCfg.caCertificateFile;
  proxyCaPrivateKey = proxyCfg.caPrivateKeyFile;
  proxyCaps = [ "CAP_NET_ADMIN" ] ++ optL proxyCfg.http3.enable "CAP_NET_BIND_SERVICE";
  proxyCfg = cfg.httpProxy;
  proxyCidrsPath = "/etc/agent-sandbox/proxy-upstream-cidrs.json";
  proxyFirewallArgs = [
    "${proxyFirewallPkg}/bin/agent-sandbox-proxy-firewall"
    proxyUser
    proxyGroup
    runtime.hostIp
    proxyCidrsPath
    "agent_sandbox_proxy"
    (if rtProxy.http3.enable then http3UdpPortsComma else "0")
  ];
  proxyFirewallPkg = mkScriptApp "agent-sandbox-proxy-firewall" [
    pkgs.coreutils
    pkgs.jq
    pkgs.nftables
  ] (builtins.readFile ./proxy-firewall.sh);
  proxyGroup = "agent-sandbox-proxy";
  proxyGroupLookupPkg = mkScriptApp "agent-sandbox-proxy-group-gid" [
    pkgs.coreutils
    pkgs.getent
    pkgs.glibc.bin
  ] (builtins.readFile ./proxy-group-gid.sh);
  proxyInitPkg = mkScriptApp "agent-sandbox-proxy-init" [
    pkgs.coreutils
    pkgs.gnugrep
    pkgs.openssl
  ] (builtins.readFile ./proxy-init.sh);
  proxyLaunchPkg = mkScriptApp "agent-sandbox-proxy-launch" [ pkgs.coreutils ] ''
    set -euo pipefail
    exec ${
      esc (
        [
          (bin "proxy")
          "--policy-socket"
          rtProxy.socketPath
          "--ca-certificate"
          "${proxyStateDir}/proxy-ca-cert.pem"
          "--ca-private-key"
          "${proxyStateDir}/proxy-ca.key"
          "--ech-state-dir"
          proxyStateDir
          "--listen-port"
          "18080"
          "--policy-timeout-ms"
          (toString (builtins.floor (runtime.policyTimeout * 1000)))
        ]
        ++ mkFlags "--websocket-http11-url" rtProxy.websocketHttp11Urls
        ++ mkFlags "--http10-upstream-origin" rtProxy.http10UpstreamOrigins
        ++ mkFlags "--h2c-upstream-origin" rtProxy.h2cUpstreamOrigins
        ++ optFlag (
          rtProxy.upstreamClientIdentitiesFile != null
        ) "--upstream-client-identities" rtProxy.upstreamClientIdentitiesFile
        ++ optsL rtProxy.http3.enable [
          "--enable-http3-backend"
          "--http3-upstream-handshake-timeout-ms"
          (toString rtProxy.http3.upstreamHandshakeTimeoutMs)
          "--http3-listen-port"
          (toString rtProxy.http3.udpPort)
        ]
        ++ mkFlags "--http3-alt-port" rtProxy.http3.altUdpPorts
      )
    }
  '';
  # Mark the proxy interception table gives intercepted TCP. Must equal
  # `PROXY_MARK` in crates/nfq/src/flow.rs.
  proxyMark = "51820";
  proxyPolicyLauncher = mkScriptApp "agent-sandbox-policy-launch" [ proxyGroupLookupPkg ] ''
    set -euo pipefail
    proxy_gid="''${AGENT_SANDBOX_PROXY_GID_OVERRIDE:-}"
    if [[ -z "$proxy_gid" ]]; then
      proxy_gid="$(${proxyGroupLookupPkg}/bin/agent-sandbox-proxy-group-gid ${lib.escapeShellArg proxyGroup})"
    fi
    [[ "$proxy_gid" =~ ^[1-9][0-9]*$ ]] || {
      echo "agent-sandbox policy: proxy group ID is invalid" >&2
      exit 1
    }
    exec ${bin "policyd"} "$@" --proxy-gid "$proxy_gid"
  '';
  proxyReadyPath = "${proxyStateDir}/proxy-ready";
  proxyStateDir = "/var/lib/agent-sandbox/proxy";
  proxySvc = "agent-sandbox-proxy.service";
  proxyTproxyRouteBaseArgs = [
    "${proxyTproxyRoutePkg}/bin/agent-sandbox-proxy-tproxy-route"
    "18080"
    "51820"
    proxyMark
    "agent_sandbox_proxy_tproxy"
    (toString runtime.queueNumber)
    proxyUser
    proxySvc
    nfqSvc
    proxyReadyPath
    nfqReadyPath
  ];
  proxyTproxyRoutePkg = mkScriptApp "agent-sandbox-proxy-tproxy-route" [
    pkgs.coreutils
    pkgs.iproute2
    pkgs.nftables
    pkgs.systemd
  ] ("reject_mark=${rejectMark}\n" + builtins.readFile ./proxy-tproxy-route.sh);
  proxyUser = "agent-sandbox-proxy";
  readinessMarkerPkg = mkScriptApp "agent-sandbox-readiness-marker" [ pkgs.coreutils ] (
    builtins.readFile ./readiness-marker.sh
  );
  # Packet mark nfq sets on a rejected packet. The repeat verdict re-runs the
  # queueing chain, whose first rules reject marked packets, so the denial
  # applies to that one packet. The sandbox table's chains and the TPROXY
  # route script's output chain (which receives it as `reject_mark`) both
  # carry those rules. Must equal `REJECT_MARK` in crates/nfq/src/policy.rs.
  rejectMark = "51821";
  rejectRules = ''
    meta mark ${rejectMark} meta l4proto tcp reject with tcp reset
    meta mark ${rejectMark} meta nfproto ipv4 meta l4proto udp reject
    meta mark ${rejectMark} meta nfproto ipv6 meta l4proto udp reject with icmpv6 type port-unreachable
  '';
  # forwards raw DNS queries to the configured upstream resolver and writes
  # IP->hostname mappings to a shared cache for NFQUEUE prompts.
  resolvConfText = ''
    nameserver ${runtime.hostIp}
    options edns0 trust-ad
  '';
  rootCfg = config.agent-sandbox;
  routeSvc = "agent-sandbox-proxy-route.service";
  rtProxy = runtime.httpProxy;
  runDir = {
    RuntimeDirectory = "agent-sandbox";
    RuntimeDirectoryPreserve = "yes";
  };
  runtime = agentSandboxLib.mkRuntime { inherit rootCfg; };
  sandboxPkg = flake.package "agent-sandbox";
  verdictBpfObject = compileBpf "agent-sandbox-verdict-gate-bpf.o" ./policy/gate.bpf.c "";
  verdictBpfScript = pkgs.replaceVars ./policy/bpf.sh {
    inherit verdictMapDir;
    bpfObject = verdictBpfObject;
  };
  verdictGateBpfPkg = mkNetnsLauncher "agent-sandbox-verdict-gate-bpf" [
    pkgs.bpftools
    pkgs.coreutils
  ] verdictBpfScript;
  verdictGateEnabled = cfg.verdictGate.enable;
  verdictMapDir = "/sys/fs/bpf/agent-sandbox-verdict";
in
{
  config = lib.mkIf rootCfg.enable (
    lib.mkMerge [
      {
        environment.etc."agent-sandbox/policy.json".text = builtins.toJSON (policyToJson {
          inherit (rootCfg.policy) remoteHosts;
          dbus = if rootCfg.policy.dbus.enable then declRules rootCfg.policy.dbus else null;
          direct = pair (cfg.declarativeAllow ++ loopbackPolicyRules) cfg.declarativeDeny;

          filesystem = pair ([ (fsRule "/nix/store") ] ++ rootCfg.policy.filesystem.declarativeAllow) (
            [
              (fsRule "~/.config/agent-sandbox")
              (fsRule "./.agent-sandbox")
            ]
            ++ rootCfg.policy.filesystem.declarativeDeny
          );

          http = declRules proxyCfg;

          resources =
            if rootCfg.policy.fuse.enable || hasRules rootCfg.policy.resources then
              pair (
                # libfuse opens /dev/fuse before it falls back to the
                # fusermount3 shim and gives up when the open fails. A
                # descriptor with no mount behind it is inert: the sandbox
                # can mount only through the shim.
                optL rootCfg.policy.fuse.enable {
                  access = "open_read_write";
                  kind = "device";
                  path = "/dev/fuse";
                }
                ++ rootCfg.policy.resources.declarativeAllow
              ) rootCfg.policy.resources.declarativeDeny
            else
              null;

          secrets = if hasRules rootCfg.policy.secrets then declRules rootCfg.policy.secrets else null;
          sudo = declRules rootCfg.policy.sudo;
        });

        networking.dhcpcd.denyInterfaces = optL cfg.enable net.vethHost;

        systemd = {
          services.agent-sandbox-policy = {
            description = "Policy daemon for agent-sandbox";
            before = optL cfg.enable nfqSvc;

            after =
              optsL cfg.enable [
                dnsSvc
                netnsSvc
              ]
              ++ [
                "agent-sandbox-policy.socket"
                "network.target"
              ]
              ++ optL rtProxy.enable "agent-sandbox-policy-proxy.socket";

            wants = optL cfg.enable dnsSvc;

            # Hard dependencies propagate restarts. policyd outlives a DNS
            # forwarder restart, so the forwarder is only wanted.
            requires = [
              "agent-sandbox-policy.socket"
            ]
            ++ optL cfg.enable netnsSvc
            ++ optL rtProxy.enable "agent-sandbox-policy-proxy.socket";

            wantedBy = [ "multi-user.target" ];

            serviceConfig = runDir // {
              Type = "simple";

              ExecStart = esc (
                [
                  (if rtProxy.enable then "${proxyPolicyLauncher}/bin/agent-sandbox-policy-launch" else bin "policyd")
                  "--socket"
                  runtime.policySocket
                  "--sandbox-socket"
                  agentSandboxLib.sandboxPolicySocket
                  "--declarative"
                  "/etc/agent-sandbox/policy.json"
                  "--export-json"
                  runtime.exportedJson
                  "--approval-timeout"
                  (toString runtime.approvalTimeout)
                  "--fs-monitor-cmd"
                  (bin "fsmon")
                  "--syscall-broker-cmd"
                  (bin "syscall-broker")
                ]
                ++ lib.concatMap (
                  v:
                  let
                    n = packageEffectiveName v;
                  in
                  [
                    "--package-declarative"
                    "${n}=/etc/agent-sandbox/packages/${n}.json"
                  ]
                ) (lib.filter packageHasPolicy rootCfg.packages)
                ++ optL (!runtime.interactiveApproval) "--no-interactive-approval"
                ++ optFlag (runtime.autoSpawnPolicyUi && runtime.uiBackend != "none") "--ui-spawn-cmd" (bin "ui")
                ++ optFlag rtProxy.enable "--proxy-socket" rtProxy.socketPath
                ++ optL runtime.pauseClockWhileFrozen "--pause-clock-while-frozen"
                ++ optFlag rootCfg.policy.fuse.enable "--fuse-mount-cmd" (bin "fuse-mount")
              );

              ExecStopPost = "+${bin "policyd"} --cleanup-cgroup-freeze";
              # Per-sandbox fsmon children outlive a stop or restart of policyd and keep gating their
              # sandboxes; killing them with the unit would leave those sandboxes unchecked. The next
              # policyd finds them in its state file and watches them.
              KillMode = "process";
              Restart = "on-failure";
              StateDirectory = "agent-sandbox";
            };

            environment = {
              AGENT_SANDBOX_DNS_CACHE = "/run/agent-sandbox/dns-cache.json";
              AGENT_SANDBOX_LOGINCTL = "${pkgs.systemd}/bin/loginctl";
              AGENT_SANDBOX_NOTIFY_SEND = "${pkgs.libnotify}/bin/notify-send";
              AGENT_SANDBOX_RUNUSER = "${pkgs.util-linux}/bin/runuser";
              AGENT_SANDBOX_UI_BACKEND = runtime.uiBackend;
            }
            // lib.optionalAttrs (rtProxy.enable && rtProxy.gid != null) {
              AGENT_SANDBOX_PROXY_GID_OVERRIDE = toString rtProxy.gid;
            };

            # Restart in place on a config switch. A stop-and-start makes
            # switch-to-configuration also restart the policy sockets, and
            # requests fail while a socket is gone. The stopping daemon hands
            # the proxy session and UI session approvals to its successor.
            stopIfChanged = false;
          };

          # systemd owns the sandbox socket so connections queue across policyd
          # restarts. Sandboxes bind its directory, which also creates it here,
          # so a re-created socket stays reachable from running sandboxes.
          sockets = {
            agent-sandbox-policy =
              mkSocket "Sandbox-facing policy socket for agent-sandbox" "sandbox"
                agentSandboxLib.sandboxPolicySocket
                { SocketMode = "0666"; };
          }
          // lib.optionalAttrs rtProxy.enable {
            # The transparent proxy's requests queue across policyd restarts
            # too, so it can resume its session instead of failing closed.
            agent-sandbox-policy-proxy =
              mkSocket "Proxy-facing policy socket for agent-sandbox" "proxy" rtProxy.socketPath
                {
                  Service = polSvc;
                  SocketGroup = if rtProxy.gid != null then toString rtProxy.gid else proxyGroup;
                  SocketMode = "0660";
                };
          };
        };
      }

      (lib.mkIf cfg.enable {
        boot = {
          kernel.sysctl = {
            "net.ipv4.conf.all.rp_filter" = 0;
            "net.ipv4.ip_forward" = 1;
            "net.ipv6.conf.all.forwarding" = 1;
          };

          kernelModules = optsL proxyCfg.enable [
            "nf_tproxy_ipv4"
            "nf_tproxy_ipv6"
          ];
        };

        environment.etc = {
          "agent-sandbox/nsswitch.conf".text = nsswitchConfText;
          "agent-sandbox/resolv.conf".text = resolvConfText;
        }
        // lib.optionalAttrs proxyCfg.enable {
          "agent-sandbox/proxy-upstream-cidrs.json" = {
            mode = "0644";
            text = builtins.toJSON proxyCfg.upstreamAllowCidrs;
          };
        };

        # Runtime nft INPUT accepts are not enough when the host firewall has its own
        # later input chains. Open bridge ports declaratively on the veth interface.
        networking.firewall = {
          extraCommands = lib.mkIf (!config.networking.nftables.enable) ''
            iptables -A nixos-fw -i ${net.vethHost} -d 127.0.0.1 -m conntrack --ctstate DNAT -j nixos-fw-accept
          '';

          # Sandbox flows DNATed to host localhost may use any port.
          extraInputRules = lib.mkIf config.networking.nftables.enable ''
            iifname "${net.vethHost}" ip daddr 127.0.0.1 ct status dnat accept
          '';

          interfaces.${net.vethHost} = {
            allowedTCPPorts = lib.mkAfter ([ 53 ] ++ loopbackTcpPorts);
            allowedUDPPorts = lib.mkAfter ([ 53 ] ++ loopbackUdpPorts);
          };
        };

        security.wrappers.agent-sandbox-enter = {
          # setns(CLONE_NEWNET) needs CAP_SYS_ADMIN; CAP_NET_ADMIN alone is insufficient.
          capabilities = "cap_sys_admin,cap_net_admin+ep";
          group = "root";
          owner = "root";
          setgid = false;
          setuid = false;
          source = bin "enter";
        };

        systemd.services = {
          agent-sandbox-dns = mkDaemon {
            description = "DNS forwarder for agent-sandbox (forwards raw DNS and records IP→hostname cache)";

            before = [
              nfqSvc
              polSvc
            ];

            after = [
              netnsSvc
              "network.target"
              "systemd-resolved.service"
            ]
            ++ optL proxyCfg.enable initSvc;

            # Ordered after the CA init for its ECH config, but a re-run of
            # the init must not restart the forwarder.
            wants = optL proxyCfg.enable initSvc;
            requires = [ netnsSvc ];

            serviceConfig = runDir // {
              ExecStart = esc (
                [
                  (bin "dns-forwarder")
                  "--listen-host"
                  runtime.hostIp
                  "--listen-port"
                  "53"
                  "--forward-target"
                  runtime.dnsForwardTarget
                  "--cache-path"
                  "/run/agent-sandbox/dns-cache.json"
                  "--push-socket"
                  "/run/agent-sandbox/dns-push.sock"
                ]
                ++ optsL proxyCfg.enable [
                  "--cache-client-ip"
                  net.netnsIp
                  "--ech-config-path"
                  "${proxyStateDir}/ech-config-list"
                  "--suppress-https-svcb"
                ]
              );

              KillMode = "control-group";
              LimitNOFILE = 2048;
              MemoryMax = "256M";
              Restart = "on-failure";
              TasksMax = 512;
            };

            bindsTo = [ netnsSvc ];
          };

          agent-sandbox-loopback = mkOneshot {
            description = "Share localhost with the agent-sandbox network namespace";
            before = [ "multi-user.target" ];
            after = [ netnsSvc ];
            requires = [ netnsSvc ];

            serviceConfig = {
              ExecStart = "${loopbackBpfPkg}/bin/agent-sandbox-loopback-bpf";
              ExecStop = "${loopbackBpfPkg}/bin/agent-sandbox-loopback-bpf cleanup";
            };

            # A restart detaches the bridge before reattaching it, cutting
            # sandbox access to host localhost services, so a switch keeps it.
            restartIfChanged = false;
          };

          agent-sandbox-netns = mkOneshot {
            before = [
              dnsSvc
              nfqSvc
              polSvc
            ];

            after = [ "network-pre.target" ] ++ egressDeviceUnits;
            wants = egressDeviceUnits;

            serviceConfig = networkNamespaceSetupHardening // {
              ExecStart = "${netnsUpPkg}/bin/agent-sandbox-netns-up";
              ExecStop = "${netnsDownPkg}/bin/agent-sandbox-netns-down";
            };

            # Every sandbox network stack lives in this namespace; netns-down
            # deletes it. A switch must never tear it down under running
            # sandboxes, so changes apply at the next boot.
            restartIfChanged = false;
          };

          agent-sandbox-nfq = mkDaemon {
            description = "Transport-layer policy enforcer inside agent-sandbox netns";

            after = [
              dnsSvc
              netnsSvc
              polSvc
            ];

            # nfq reaches policyd and the forwarder through sockets that
            # outlive their restarts, so neither restart may restart nfq.
            wants = [
              dnsSvc
              polSvc
            ];

            requires = [ netnsSvc ];

            serviceConfig = runDir // {
              ExecStart = esc (
                [
                  (toString nfqLauncher)
                  "--owner-iterator"
                  (toString ownerBpfObject)
                  "--queue"
                  (toString runtime.queueNumber)
                  "--policy-socket"
                  agentSandboxLib.sandboxPolicySocket
                  "--policy-timeout"
                  (toString runtime.policyTimeout)
                  "--dns-server-ip"
                  runtime.hostIp
                  "--push-socket"
                  "/run/agent-sandbox/dns-push.sock"
                ]
                ++ optFlag verdictGateEnabled "--verdict-map" verdictMapDir
                ++ optsL proxyCfg.enable [
                  "--proxy-mode"
                  "--ready-file"
                  nfqReadyPath
                ]
                ++ optFlag (proxyCfg.enable && proxyCfg.http3.enable) "--udp-proxy-ports" http3UdpPortsComma
              );

              ExecStartPre = optL proxyCfg.enable (mkReadiness nfqReadyPath);
              ExecStopPost = optL proxyCfg.enable (mkReadiness nfqReadyPath);
              NetworkNamespacePath = netnsPath;
            };

            environment.AGENT_SANDBOX_DNS_CACHE = "/run/agent-sandbox/dns-cache.json";
          };
        }
        // lib.optionalAttrs verdictGateEnabled {
          agent-sandbox-verdict-gate = mkOneshot {
            description = "Fail denied sandbox destinations in the kernel from the published verdict map";

            before = [
              "multi-user.target"
              nfqSvc
            ];

            after = [ netnsSvc ];
            requires = [ netnsSvc ];

            serviceConfig = {
              ExecStart = "${verdictGateBpfPkg}/bin/agent-sandbox-verdict-gate-bpf";
              ExecStop = "${verdictGateBpfPkg}/bin/agent-sandbox-verdict-gate-bpf cleanup";
            };
          };
        }
        // lib.optionalAttrs proxyCfg.enable {
          agent-sandbox-proxy = mkDaemon {
            description = "Fail-closed transparent HTTP interceptor";
            before = [ routeSvc ];

            after = [
              dnsSvc
              fwSvc
              initSvc
              netnsSvc
              polSvc
            ];

            wants = [
              dnsSvc
              initSvc
              polSvc
              routeSvc
            ];

            # Only a lost namespace or egress firewall must stop the proxy.
            # It resumes its policy session across policyd restarts, and the
            # forwarder and CA init may re-run beneath it.
            requires = [
              fwSvc
              netnsSvc
            ];

            serviceConfig = {
              AmbientCapabilities = proxyCaps;

              # Every lookup the proxy makes goes through the resolver the
              # sandbox itself uses: the same nsswitch (files, then DNS) and the
              # same resolv.conf, which names the DNS forwarder. Without this
              # the host's nscd answers first, from the host's resolver, and
              # the proxy dials names the sandbox's DNS never returned.
              BindReadOnlyPaths = [
                "/etc/agent-sandbox/nsswitch.conf:/etc/nsswitch.conf"
                "/etc/agent-sandbox/resolv.conf:/etc/resolv.conf"
              ];

              CapabilityBoundingSet = proxyCaps;
              ExecStart = "${proxyLaunchPkg}/bin/agent-sandbox-proxy-launch";
              ExecStartPre = [ "+${mkReadiness proxyReadyPath}" ];
              ExecStopPost = [ "+${mkReadiness proxyReadyPath}" ];
              Group = proxyGroup;
              InaccessiblePaths = [ "-/run/nscd" ];
              NetworkNamespacePath = netnsPath;

              # Read-only and not a RuntimeDirectory: systemd chowns a runtime
              # directory recursively to its unit's user, which would hand the
              # root-owned sockets and state under it to the proxy user and
              # strip the policy socket's group on every policyd restart.
              ReadOnlyPaths = [
                proxyBundlePath
                "/run/agent-sandbox"
              ];

              ReadWritePaths = [ proxyStateDir ];
              Restart = "always";
              RestartSec = 1;
              User = proxyUser;
            };

            environment = {
              AGENT_SANDBOX_PROXY_SESSION_READY = proxyReadyPath;
              AGENT_SANDBOX_PROXY_SOCKET = rtProxy.socketPath;
              CURL_CA_BUNDLE = proxyBundlePath;
              REQUESTS_CA_BUNDLE = proxyBundlePath;
              SSL_CERT_FILE = proxyBundlePath;
            };

            # A restart drops every intercepted connection, so a switch keeps
            # the running proxy; a new proxy takes over at the next boot or
            # an explicit restart.
            restartIfChanged = false;
          };

          agent-sandbox-proxy-firewall = mkOneshot {
            description = "Restrictive egress firewall for agent-sandbox transparent proxy";
            before = [ proxySvc ];

            after = [
              initSvc
              netnsSvc
              "network.target"
            ];

            wants = [ initSvc ];
            requires = [ netnsSvc ];
            partOf = [ proxySvc ];

            serviceConfig = networkSetupHardening // {
              ExecReload = esc proxyFirewallArgs;
              ExecStart = esc proxyFirewallArgs;
              ExecStopPost = esc (proxyFirewallArgs ++ [ "cleanup" ]);
              NetworkNamespacePath = netnsPath;
            };

            # A restart would run the cleanup and open a window without the
            # egress table, and would restart the proxy. The rules script
            # replaces the table in one transaction, so a switch reloads it.
            reloadIfChanged = true;
          };

          agent-sandbox-proxy-init = mkOneshot {
            description = "Initialize agent-sandbox interception CA";

            before = [
              fwSvc
              proxySvc
            ];

            after = [
              netnsSvc
              "network-pre.target"
            ];

            requires = [ netnsSvc ];

            serviceConfig =
              networkSetupHardening
              // runDir
              // {
                ExecStart = esc [
                  "${proxyInitPkg}/bin/agent-sandbox-proxy-init"
                  proxyStateDir
                  proxyBundlePath
                  "/etc/ssl/certs/ca-bundle.crt"
                  (bin "proxy")
                ];

                ExecStartPost = "${pkgs.coreutils}/bin/chown -R ${proxyUser}:${proxyGroup} ${proxyStateDir}";

                LoadCredential =
                  optL (proxyCaCertificate != null) "proxy-ca-cert:${proxyCaCertificate}"
                  ++ optL (proxyCaPrivateKey != null) "proxy-ca-key:${proxyCaPrivateKey}";

                StateDirectory = "agent-sandbox/proxy";
                StateDirectoryMode = "0700";
              };
          };

          agent-sandbox-proxy-route = mkOneshot {
            description = "Install fail-closed TPROXY routes for the proxy generation";

            after = [
              fwSvc
              proxySvc
            ];

            requires = [
              fwSvc
              proxySvc
            ];

            partOf = [ proxySvc ];

            serviceConfig = networkSetupHardening // {
              ExecStart = esc (proxyTproxyRouteBaseArgs ++ optL rtProxy.http3.enable http3UdpPortsSpace);

              ExecStopPost = esc (
                proxyTproxyRouteBaseArgs
                ++ [
                  (lib.optionalString rtProxy.http3.enable http3UdpPortsSpace)
                  "cleanup"
                ]
              );

              NetworkNamespacePath = netnsPath;
              Restart = "on-failure";
              RestartSec = 1;
              SuccessExitStatus = [ "143" ];
            };

            bindsTo = [ proxySvc ];
            # A re-run fails closed first, resetting every intercepted
            # connection, so a switch keeps the installed routes.
            restartIfChanged = false;
          };
        };

        users = lib.mkIf proxyCfg.enable {
          groups.${proxyGroup} = { };

          users.${proxyUser} = {
            createHome = false;
            description = "agent-sandbox transparent HTTP proxy";
            group = proxyGroup;
            home = "/var/empty";
            isSystemUser = true;
          };
        };
      })
    ]
  );
}
