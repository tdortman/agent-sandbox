# Build-time regression guard for syscall broker network mode wiring.
#
# The broker fails closed when neither --network-mode nor
# AGENT_SANDBOX_NETWORK_MODE is present. Verify that wrappers receive the
# derived mode for proxy-disabled and proxy-enabled runtimes.
{
  lib,
  pkgs,
  inputs,
  ...
}:
let
  agentSandboxLib = import ../../modules/nixos/agent-sandbox/lib.nix { inherit lib; };
  allUrl = url: {
    inherit url;
    allMethods = true;
  };
  allUrlPort = port: url: {
    inherit port url;
    allMethods = true;
  };
  asteriskRuleJson = agentSandboxLib.httpRuleJson {
    allMethods = false;
    comment = null;
    methods = [ "OPTIONS" ];
    port = null;
    url = "https://example.com *";
  };
  declarativeHttpContract =
    assert
      validPolicyJson.network.direct == {
        allow = [ ];
        deny = [ ];
      };
    assert
      validPolicyJson.network.http.allow == [
        (httpOut 443 "https://api.example.com/v1" // { comment = "API access"; })
      ];
    assert
      validPolicyJson.network.http.deny == [
        {
          methods = [ "POST" ];
          port = 443;
          url = "https://api.example.com/v1/private";
        }
      ];
    assert
      !(lib.all (a: a.assertion)
        (mkNixosSystem {
          agent-sandbox.network.httpProxy.declarativeAllow = [ (allUrl "https://api.example.com/v1") ];
        }).config.assertions
      );
    assert lib.all
      (
        rule:
        !(builtins.tryEval (httpPolicyText {
          declarativeAllow = [ rule ];
        })).success
      )
      (
        [
          {
            methods = [ ];
            url = "https://api.example.com/v1";
          }
          {
            methods = [ (lib.concatStrings (builtins.genList (_: "A") 65)) ];
            url = "https://api.example.com/v1";
          }
          (allUrlPort 9443 "https://api.example.com:8443/v1")
          (allUrlPort 0 "https://api.example.com/v1")
        ]
        ++ map allUrl [
          "https://api.example.com/v1#private"
          "https://api.example.com:99999/v1"
          "https://api.example.com:0/v1"
        ]
      );
    assert
      (httpPolicyJson {
        declarativeAllow =
          map allUrl [
            "https://api.example.com:65535/v1"
            "https://api.example.com:080/v1"
            "https://[ab].example.com/{one,two}/file?.txt"
            "https://[::1]:8443/v1"
            "https://[::1]/v1"
          ]
          ++ [ (allUrlPort 8443 "https://api.example.com/v1") ];

        declarativeDeny = [ (allUrlPort 8443 "https://api.example.com:8443/v1/private") ];
      }).network.http == {
        allow = [
          (httpOut 65535 "https://api.example.com/v1")
          (httpOut 80 "https://api.example.com/v1")
          (httpOut 443 "https://[ab].example.com/{one,two}/file?.txt")
          (httpOut 8443 "https://[::1]/v1")
          (httpOut 443 "https://[::1]/v1")
          (httpOut 8443 "https://api.example.com/v1")
        ];

        deny = [ (httpOut 8443 "https://api.example.com/v1/private") ];
      };
    assert
      asteriskRuleJson == {
        methods = [ "OPTIONS" ];
        port = 443;
        url = "https://example.com *";
      };
    true;
  dynamicDirect = mkWrapper false;
  dynamicProxy = mkWrapper true;
  echStateOrdering =
    let
      dnsService = validPolicySystem.config.systemd.services."agent-sandbox-dns";
      initService = validPolicySystem.config.systemd.services."agent-sandbox-proxy-init";
    in
    assert lib.elem "agent-sandbox-proxy-init.service" dnsService.after;
    assert lib.elem "agent-sandbox-proxy-init.service" dnsService.wants;
    assert lib.hasInfix "--init-ech-state-only" proxyInitSource;
    assert lib.hasInfix "agent-sandbox-proxy" (toString initService.serviceConfig.ExecStart);
    true;
  hp = host: port: { inherit host port; };
  httpOut = port: url: {
    inherit port url;
    methods = [ ];
  };
  httpPolicyJson = httpProxy: builtins.fromJSON (httpPolicyText httpProxy);
  httpPolicySystem =
    httpProxy:
    mkNixosSystem {
      agent-sandbox.network.httpProxy = {
        enable = true;
      }
      // httpProxy;
    };
  httpPolicyText =
    httpProxy: (httpPolicySystem httpProxy).config.environment.etc."agent-sandbox/policy.json".text;
  loopbackContract =
    let
      firewall = loopbackSystem.config.networking.firewall;
      policy = builtins.fromJSON loopbackSystem.config.environment.etc."agent-sandbox/policy.json".text;
    in
    assert
      policy.network.direct.allow == lib.concatMap
        (
          port:
          map (host: hp host port) [
            "127.0.0.1"
            "::1"
            "fd00:dead:beef::2"
          ]
        )
        [
          24680
          24682
        ];
    assert lib.elem 24680 firewall.interfaces.asbx-host.allowedTCPPorts;
    assert lib.elem 24682 firewall.interfaces.asbx-host.allowedUDPPorts;
    assert lib.hasInfix "-i asbx-host -d 127.0.0.1 -m conntrack --ctstate DNAT -j nixos-fw-accept"
      firewall.extraCommands;
    true;
  loopbackSystem = mkNixosSystem {
    agent-sandbox.network.loopback = {
      tcpPorts = [ 24680 ];
      udpPorts = [ 24682 ];
    };
  };
  mkNixosSystem =
    extraModule:
    inputs.nixpkgs.lib.nixosSystem {
      modules = [
        ../../modules/nixos/agent-sandbox
        {
          agent-sandbox = {
            enable = true;
            network.enable = true;
          };

          nixpkgs.pkgs = pkgs;
          system.stateVersion = "26.11";
        }
        extraModule
      ];

      specialArgs = { inherit inputs; };
      system = pkgs.stdenv.hostPlatform.system;
    };
  mkWrapper =
    proxy:
    agentSandboxLib.mkWrapPackage pkgs {
      package = pkgs.hello;
      fsArmPkg = pkgs.hello;
      runtime = runtime proxy;
      syscallArmPkg = pkgs.hello;
    };
  networkModuleSource = toSrc "agent-sandbox-network.nix" ../../modules/nixos/agent-sandbox/network.nix;
  networkWrapper = agentSandboxLib.mkWrapPackage pkgs {
    package = pkgs.hello;
    fsArmPkg = pkgs.hello;

    network = {
      netnsEnter = "/run/test/netns-enter";
      netnsName = "agent-sandbox";
    };

    syscallArmPkg = pkgs.hello;
  };
  policyBase = {
    package = pkgs.hello;
    packageName = "hello";
    policyContext = true;
    policyPkg = pkgs.hello;
    policySocket = "/run/test/policy.sock";
  };
  policyWrapper = agentSandboxLib.mkWrapPackage pkgs (
    policyBase
    // {
      fsArmPkg = pkgs.hello;

      network = {
        netnsEnter = "/run/test/netns-enter";
        netnsName = "agent-sandbox";
      };
    }
  );
  proxyFirewallSource = toSrc "agent-sandbox-proxy-firewall.sh" ../../modules/nixos/agent-sandbox/proxy-firewall.sh;
  proxyGroupLookupCheck = pkgs.writeShellApplication {
    name = "proxy-group-lookup-regression";

    runtimeInputs = [
      pkgs.coreutils
      pkgs.getent
      pkgs.glibc.bin
    ];

    text = builtins.readFile ../../modules/nixos/agent-sandbox/proxy-group-gid.sh;
  };
  proxyInitSource = builtins.readFile ../../modules/nixos/agent-sandbox/proxy-init.sh;
  proxyTproxyRouteSource = toSrc "agent-sandbox-proxy-tproxy-route.sh" ../../modules/nixos/agent-sandbox/proxy-tproxy-route.sh;
  runtime = proxy: {
    hostIp = "169.254.100.1";
    httpProxy.enable = proxy;
    network = { };
  };
  script = wrapper: ''
    $(
      _script=$(readlink -f ${wrapper}/bin/hello)
      while
        _next=$(
          sed -n \
            -e 's#^[[:space:]]*exec \(/nix/store/[^ ]*-agent-sandbox-scope "\$\$" \)\{0,1\}\(/nix/store/[^ ]*/bin/sandboxed-[^ ]*\) "\$@"#\2#p' \
            -e 's#.*-- \(/nix/store/[^ ]*/bin/sandboxed-[^ ]*\) .*#\1#p' \
            "$_script" | head -n 1
        ) && test -n "$_next"
      do
        _script=$(readlink -f "$_next")
      done
      printf '%s' "$_script"
    )
  '';
  toSrc = name: path: builtins.toFile name (builtins.readFile path);
  validPolicyJson =
    builtins.fromJSON
      validPolicySystem.config.environment.etc."agent-sandbox/policy.json".text;
  validPolicySystem = httpPolicySystem {
    declarativeAllow = [ (allUrl "https://api.example.com/v1" // { comment = "API access"; }) ];

    declarativeDeny = [
      {
        methods = [ "POST" ];
        url = "https://api.example.com/v1/private";
      }
    ];
  };
in
pkgs.runCommand "network-mode-wrapper-regression" { } ''
  fail() { echo "FAIL: $*" >&2; exit 1; }
  has() { grep -F -q -- "$1" "$2" || fail "$3"; }
  no() { if grep -F -q -- "$1" "$2"; then fail "$3"; fi; }
  has_re() { grep -E -q -- "$1" "$2" || fail "$3"; }
  no_re() { if grep -E -q -- "$1" "$2"; then fail "$3"; fi; }
  has_s() { grep -F -q -- "$1" <<<"$2" || fail "$3"; }
  no_s() { if grep -F -q -- "$1" <<<"$2"; then fail "$3"; fi; }
  extract_sh() { sed -n 's#.*exec /nix/store/[^ ]*/bin/bash \(/nix/store/[^ ]*\.sh\).*#\1#p' "$1"; }

  test "${if declarativeHttpContract then "ok" else "failed"}" = ok
  test "${if echStateOrdering then "ok" else "failed"}" = ok
  test "${if loopbackContract then "ok" else "failed"}" = ok

  dynamic_direct=${script dynamicDirect}
  dynamic_proxy=${script dynamicProxy}
  policy_wrapper=${script policyWrapper}

  no_re '"(ssl_insecure|upstream_cert)=[^"]*"' ${networkModuleSource} "proxy service must not override wrapper-owned TLS options"
  has 'tcp dport != 53 tcp flags & (syn | ack) == syn counter ct mark set $mark queue num $queue_number' ${proxyTproxyRouteSource} "TPROXY route must queue every TCP SYN for proxy registration"
  has 'tcp dport != 53 counter tproxy to :$listen_port meta mark set $mark' ${proxyTproxyRouteSource} "TPROXY route must redirect transparent TCP flows"
  has 'tcp dport != 53 ct state established,related ct mark $mark meta mark set $mark' ${proxyTproxyRouteSource} "TPROXY route must steer established TCP without userspace"
  has "quic_match='@th,64,8 & 0x80 == 0x80'" ${proxyTproxyRouteSource} "TPROXY route must sniff QUIC by payload instead of assuming UDP ports"
  has 'echo "udp dport $(udp_set) ct state established,related ct mark != 0 meta mark set ct mark"' ${proxyTproxyRouteSource} "TPROXY route must restore verdict marks for established UDP without userspace"
  has 'ip daddr 127.0.0.0/8 return' ${proxyTproxyRouteSource} "TPROXY route must leave loopback on the direct policy path"
  has 'udp_reject="udp dport { 853, $(udp_elements) } reject"' ${proxyTproxyRouteSource} "TPROXY fail-closed UDP reject must flatten configured proxy ports"
  has '++ [ "cleanup" ]' ${networkModuleSource} "proxy firewall service must remove its rules on stop"
  has 'meta skuid $proxy_uid return' ${proxyTproxyRouteSource} "TPROXY route must exclude proxy-owned output"
  has 'ct status dnat return' ${proxyTproxyRouteSource} "TPROXY route must preserve earlier loopback DNAT"
  has 'ip route replace local 0.0.0.0/0 dev lo table "$route_table"' ${proxyTproxyRouteSource} "TPROXY route must preserve the UDP local route table"
  no 'oifname "lo" accept' ${proxyFirewallSource} "proxy firewall must not allow unrestricted loopback egress"
  has 'fib daddr type local reject' ${proxyFirewallSource} "proxy firewall must reject host-local destinations"
  has 'ip daddr != {' ${proxyFirewallSource} "proxy firewall must allow public IPv4 upstream destinations"
  has 'ip6 daddr != {' ${proxyFirewallSource} "proxy firewall must allow public IPv6 upstream destinations"

  has 'RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_NETWORK_MODE direct)' "$dynamic_direct" "dynamic direct wrapper does not set direct network mode"
  has 'RUNTIME_ARGS+=(--setenv AGENT_SANDBOX_NETWORK_MODE proxy)' "$dynamic_proxy" "dynamic proxy wrapper does not set proxy network mode"
  has 'if [[ -n "''${_agent_sandbox_session_id:-}" && -S /run/test/policy.sock ]]; then' "$policy_wrapper" "wrapper must gate registration on the visible host policy socket"
  registration_block=$(awk '/if \[\[ -n .*_agent_sandbox_session_id/ { found = 1 } found { print; if ($1 == "if") depth++; if ($1 == "fi" && --depth == 0) exit }' "$policy_wrapper")
  registration_trace=$(AGENT_SANDBOX_SESSION_ID=outer-session bash -x -c "_agent_sandbox_session_id=outer-session; $registration_block" 2>&1)
  no_s 'agent-sandbox-approve' "$registration_trace" "nested wrapper attempted host-side sandbox registration"
  for env_pair in "AGENT_SANDBOX_UDP_PROXY_PORTS 443" "AGENT_SANDBOX_DNS_ENDPOINT 169.254.100.1:53"; do
    for w in "$dynamic_direct" "$dynamic_proxy"; do
      has "RUNTIME_ARGS+=(--setenv $env_pair)" "$w" "dynamic wrapper missing $env_pair"
    done
  done
  has 'RUNTIME_ARGS+=(--tmpfs /var/lib/agent-sandbox/proxy)' "$dynamic_proxy" "dynamic proxy wrapper does not mask proxy state"
  has 'for _asbx_system_ca in /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-bundle.crt; do' "$dynamic_proxy" "proxy wrapper does not resolve both system trust store paths"
  has 'RUNTIME_ARGS+=(--ro-bind /run/agent-sandbox/shared/proxy-ca-bundle.pem "$_asbx_system_ca_target")' "$dynamic_proxy" "proxy wrapper does not bind the proxy CA bundle over the system trust store"
  no '--ro-bind /run/agent-sandbox/shared/proxy-ca-bundle.pem /etc/ssl/certs/' "$dynamic_proxy" "proxy wrapper must bind the resolved system CA target, not the symlinked path"
  no '_asbx_system_ca_target' "$dynamic_direct" "direct wrapper must not rewrite the system trust store"
  for var in SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS; do
    has "RUNTIME_ARGS+=(--setenv $var /run/agent-sandbox/shared/proxy-ca-bundle.pem)" "$dynamic_proxy" "dynamic proxy wrapper does not set $var to the mounted CA bundle"
  done
  ${proxyGroupLookupCheck}/bin/proxy-group-lookup-regression nixbld || fail "single proxy-group lookup was rejected"

  netns_up=$(cat "$(extract_sh ${
    validPolicySystem.config.systemd.services."agent-sandbox-netns".serviceConfig.ExecStart
  })")
  for pat in 'set proxy_uid {' 'meta skuid @proxy_uid accept' 'ip protocol udp ct state new,untracked queue num' 'meta nfproto ipv6 meta l4proto udp ct state new,untracked queue num' 'nft add element inet agent_sandbox proxy_uid'; do
    has_s "$pat" "$netns_up" "netns up script missing: $pat"
  done

  loopback_up=$(cat "$(extract_sh ${
    loopbackSystem.config.systemd.services."agent-sandbox-netns".serviceConfig.ExecStart
  })")
  for pat in \
    'ip daddr 127.0.0.2 meta l4proto { tcp, udp } dnat to 169.254.100.1' \
    'type filter hook output priority -110; policy accept;' \
    'ct status dnat ip daddr 169.254.100.1 accept' \
    'ip saddr 169.254.100.1 ip daddr 169.254.100.2 tcp dport { 24680 } dnat to 127.0.0.1' \
    'ip saddr 169.254.100.1 ip daddr 169.254.100.2 udp dport { 24682 } dnat to 127.0.0.1' \
    'net.ipv4.conf.$NS_IF.route_localnet=1' \
    'ip6 daddr ::2 tcp dport { 24680 } dnat to fd00:dead:beef::1' \
    'ip6 daddr ::2 udp dport { 24682 } dnat to fd00:dead:beef::1' \
    'ip -6 route replace local ::2/128 dev lo'; do
    has_s "$pat" "$loopback_up" "loopback netns up missing: $pat"
  done
  has_s 'ip daddr 127.0.0.2 tcp flags & (syn | ack) == syn queue num' "$netns_up" "proxy mode must queue host localhost SYNs for a transport check"
  no_s 'ip6 daddr fd00:dead:beef::2 tcp dport { 24680 } dnat to ::1' "$loopback_up" "IPv6 handoff packets must keep their routable destination for socket lookup"

  host_nat_launcher=$(grep -o '/nix/store/[^" ]*/bin/agent-sandbox-host-nat' <<< "$loopback_up" | head -n1)
  host_nat=$(cat "$(extract_sh "$host_nat_launcher")")
  for pat in \
    'iifname "asbx-host" ip saddr 169.254.100.2 ip daddr 169.254.100.1 meta l4proto { tcp, udp } th dport != 53 dnat to 127.0.0.1' \
    'ip daddr 127.0.0.2 tcp dport { 24680 } dnat to 169.254.100.2' \
    'ip6 daddr ::2 tcp dport { 24680 } dnat to fd00:dead:beef::2' \
    'ip -6 route replace local "''${LOOPBACK_HANDOFF_IP6}/128" dev lo'; do
    has_s "$pat" "$host_nat" "host NAT script missing: $pat"
  done
  no_s 'ip6 daddr fd00:dead:beef::1 tcp dport { 24680 } dnat to ::1' "$host_nat" "IPv6 handoff packets must keep their routable destination for socket lookup"

  loopback_bpf=$(cat "$(extract_sh ${loopbackSystem.config.systemd.services.agent-sandbox-loopback.serviceConfig.ExecStart})")
  for pat in \
    'value hex "''${host_endpoint[@]}"' \
    'value hex "''${sandbox_endpoint[@]}"' \
    'bpftool cgroup attach "$cgroup" cgroup_inet4_connect' \
    'bpftool cgroup attach "$cgroup" cgroup_udp4_sendmsg' \
    'bpftool cgroup attach "$cgroup" cgroup_inet6_connect' \
    'bpftool cgroup attach "$cgroup" cgroup_udp6_sendmsg' \
    'bpftool cgroup attach "$cgroup" cgroup_inet6_bind' \
    'bpftool cgroup attach "$cgroup" cgroup_inet6_getsockname'; do
    has_s "$pat" "$loopback_bpf" "loopback BPF script missing: $pat"
  done

  # A nested launch (a sandboxed agent spawning another inside the sandbox
  # network namespace) must not re-enter netns via the capability wrapper:
  # NoNewPrivileges suppresses its file capabilities and it aborts with
  # "failed to inherit capabilities" before its Rust setns body runs. The
  # netns launcher compares the current namespace with the target and execs
  # the inner directly when they already match, keeping the privileged enter
  # path only for a genuinely different namespace.
  netns_launcher=$(readlink -f ${networkWrapper}/bin/hello)
  has '_asbx_netns=/run/netns/agent-sandbox' "$netns_launcher" "netns launcher must name the target netns"
  has '"$_asbx_netns" -ef /proc/self/ns/net' "$netns_launcher" "netns launcher must compare current and target namespace identity"
  has_re 'exec /nix/store/.*-sandboxed-hello/bin/sandboxed-hello "\$@"' "$netns_launcher" "netns launcher must bypass the wrapper and exec the inner directly when already in the namespace"
  has_re 'exec /run/test/netns-enter agent-sandbox /nix/store/.*-sandboxed-hello/bin/sandboxed-hello "\$@"' "$netns_launcher" "netns launcher must keep the privileged enter path for a different namespace plus NoNewPrivileges"
  has 'NoNewPrivileges detected; joining namespace via systemd user service' "$netns_launcher" "netns launcher must advertise the systemd user service escape when NoNewPrivileges is set from a different namespace"
  has 'systemd-run' "$netns_launcher" "netns launcher must escape NoNewPrivileges through a systemd user transient service"
  has '--user --quiet --collect --pipe --wait --service-type=exec --expand-environment=no' "$netns_launcher" "netns launcher must run the enter wrapper through a foreground, non-scope systemd service without expanding arguments"
  has '--setenv "PATH=$PATH"' "$netns_launcher" "netns launcher must forward PATH into the systemd service"
  has '--working-directory "$PWD"' "$netns_launcher" "netns launcher must forward the working directory into the systemd service"
  has '_asbx_sd_status=0' "$netns_launcher" "netns launcher must initialise the systemd service status before the guarded call"
  has_re '^[[:space:]]*if .*systemd-run' "$netns_launcher" "netns launcher must guard the systemd-run call against errexit before capturing its status"
  has '_asbx_sd_status=$?' "$netns_launcher" "netns launcher must capture the systemd service exit status on failure"
  has 'exit "$_asbx_sd_status"' "$netns_launcher" "netns launcher must propagate the systemd service exit status"
  has 'the launching process set NoNewPrivileges and the systemd user service fallback failed' "$netns_launcher" "netns launcher must surface an actionable diagnostic when the systemd user service escape is unavailable"
  echo "PASS: direct and proxy network modes are wired"
  touch "$out"
''
