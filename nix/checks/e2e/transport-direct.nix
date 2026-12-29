{
  lib,
  pkgs,
  self,
}:
let
  directRule = host: port: { inherit host port; };
  e2e = import ./_common.nix { inherit lib pkgs self; };
  udpEcho = port: {
    serviceConfig = {
      ExecStart = "${pkgs.socat}/bin/socat UDP4-RECVFROM:${toString port},fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
      Restart = "on-failure";
      User = "sandbox";
    };

    wantedBy = [ "multi-user.target" ];
  };
in
{
  e2e-transport-direct = pkgs.testers.runNixOSTest (_: {
    name = "e2e-transport-direct";

    nodes.direct =
      _:
      lib.recursiveUpdate e2e.baseNode (
        lib.recursiveUpdate
          (e2e.httpServers (
            map (port: { inherit port; }) [
              18080
              18081
              18086
              18087
              18088
            ]
            ++
              map
                (port: {
                  inherit port;
                  address = "::";
                  serviceName = "http6";
                })
                [
                  18084
                  18085
                ]
          ))
          {
            imports = [ e2e.module ];

            agent-sandbox = {
              enable = true;

              network = {
                enable = true;

                declarativeAllow = [
                  (directRule "169.254.100.1" 18080)
                  (directRule "169.254.100.1" 18082)
                  (directRule "fd00:dead:beef::1" 18084)
                  (directRule "allowed.test" 18086)
                  (directRule "10.78.0.1" 18094)
                ];

                declarativeDeny = [
                  (directRule "169.254.100.1" 18081)
                  (directRule "169.254.100.1" 18083)
                  (directRule "fd00:dead:beef::1" 18085)
                  (directRule "denied.test" 18087)
                ];

                dnsForwardTarget = "169.254.100.1:5353";
                egressInterfaces.egr0 = [ "10.78.0.0/24" ];
                loopback = e2e.loopbackPorts;
              };

              packages = e2e.directNetworkPackages;

              policy = {
                interactiveApproval = false;
                uiBackend = "none";
              };

              policy.filesystem.declarativeAllow = e2e.allFiles;
            };

            systemd.services = e2e.loopbackServices // {
              agent-sandbox-vm-dns = e2e.dnsService // {
                serviceConfig = e2e.dnsService.serviceConfig // {
                  ExecStart = "${e2e.dnsService.serviceConfig.ExecStart} --address=/allowed.test/169.254.100.1 --address=/denied.test/169.254.100.1";
                };
              };

              # A point-to-point peer in its own netns stands in for a VPN: the
              # VM has no route to 10.78.0.0/24 except through egr0.
              agent-sandbox-vm-egress-peer = {
                before = [ "agent-sandbox-netns.service" ];
                wantedBy = [ "multi-user.target" ];
                serviceConfig.Type = "forking";

                script = ''
                  ip netns add egress-peer
                  ip link add egr0 type veth peer name egr1
                  ip link set egr1 netns egress-peer
                  ip addr add 10.77.0.1/24 dev egr0
                  ip link set egr0 up
                  ip -n egress-peer addr add 10.77.0.2/24 dev egr1
                  ip -n egress-peer addr add 10.78.0.1/32 dev lo
                  ip -n egress-peer link set lo up
                  ip -n egress-peer link set egr1 up
                  for p in 18094:egress-ok 18095:egress-unlisted; do
                    ip netns exec egress-peer ${pkgs.socat}/bin/socat \
                      TCP4-LISTEN:''${p%:*},bind=10.78.0.1,fork,reuseaddr SYSTEM:"echo ''${p#*:}" &
                  done
                '';

                path = [ pkgs.iproute2 ];
              };

              agent-sandbox-vm-udp-18082 = udpEcho 18082;
              agent-sandbox-vm-udp-18083 = udpEcho 18083;
            };
          }
      );

    testScript = ''
      import re, shlex

      ${e2e.pySandboxHelpers}
      ${e2e.pyLoopbackBridgeHelper}

      def sh(cmd, ok=True):
          return sandbox_shell(direct, "sandbox-direct-bash", cmd, expect_success=ok)

      start_all()
      direct.wait_for_unit("multi-user.target")

      # Direct transport policy: declared TCP and UDP ports are reachable,
      # while denied ports with listening backends remain unreachable.
      for u in ("netns", "policy", "vm-dns"):
          direct.wait_for_unit(f"agent-sandbox-{u}.service")
      sh("grep -Eq '^Seccomp_filters:[[:space:]]*[1-9][0-9]*$' /proc/self/status")
      for p in (18080, 18081, 18086, 18087, 18088):
          direct.wait_for_open_port(p)
      for u in ("vm-udp-18082", "vm-udp-18083", "vm-http6-18084", "vm-http6-18085"):
          direct.wait_for_unit(f"agent-sandbox-{u}.service")
      for p in (18084, 18085):
          direct.succeed(f"curl --noproxy '*' --fail --silent 'http://[::1]:{p}/allowed' | grep -q allowed-get")
      check_loopback_bridge(direct, "sandbox-direct-bash")
      sandbox_exec(direct, "sandbox-direct-curl", "--silent", "--show-error", "--max-time", "5", "http://169.254.100.1:18081/readonly-file", expect_success=False)
      for cmd, ok in [
          ("curl --fail --silent --show-error --max-time 15 http://169.254.100.1:18080/readonly-file | grep -q readonly-file-marker", True),
          ("printf udp-ok | timeout 5 socat - UDP4:169.254.100.1:18082 | grep -q udp-ok", True),
          ("printf blocked | timeout 3 socat - UDP4:169.254.100.1:18083 | grep -q blocked", False),
          ("curl --noproxy '*' --fail --silent --show-error --max-time 15 'http://[fd00:dead:beef::1]:18084/allowed' | grep -q allowed-get", True),
          ("curl --noproxy '*' --fail --silent --show-error --max-time 5 'http://[fd00:dead:beef::1]:18085/allowed'", False),
          ("curl --noproxy '*' --fail --silent --show-error --max-time 15 http://allowed.test:18086/allowed | grep -q allowed-get", True),
          ("curl --noproxy '*' --silent --show-error --max-time 5 http://denied.test:18087/denied", False),
          ("curl --noproxy '*' --silent --show-error --max-time 5 http://169.254.100.1:18088/unlisted", False),
      ]:
          sh(cmd, ok)

      # egressInterfaces routes 10.78.0.0/24 through egr0; the host itself has
      # no such route, so a reply proves sandbox traffic took the extra device.
      direct.wait_for_unit("agent-sandbox-vm-egress-peer.service")
      direct.fail("ip route get 10.78.0.1 | grep -q egr0")
      sh("timeout 5 socat -t 2 - TCP4:10.78.0.1:18094 </dev/null | grep -q egress-ok")
      # Policy still applies on the extra device: an unlisted port with a live
      # listener behind egr0 stays unreachable.
      direct.succeed("ip netns exec egress-peer ss -ltn | grep -q 10.78.0.1:18095")
      sh("timeout 5 socat -t 2 - TCP4:10.78.0.1:18095 </dev/null | grep -q egress-unlisted", False)

      # Sandbox lifetime: the sandbox sits in its own agent scope and policyd
      # kills that scope when the registered launcher exits, taking a detached
      # (setsid) process with it.
      def scope_kills():
          return int(direct.succeed(
              "journalctl -u agent-sandbox-policy.service --no-pager | grep -c 'sandbox launcher exited; killed its scope' || true"
          ).strip())

      kills_before = scope_kills()
      direct.succeed(
          "nohup runuser -u sandbox -- sandbox-direct-bash -c 'setsid sleep 7001 & exec sleep 7000' "
          "</dev/null >/dev/null 2>/tmp/lifetime-errors &"
      )
      try:
          direct.wait_until_succeeds("pgrep -u sandbox -f '^sleep 7001$'", timeout=60)
      except Exception:
          print(direct.succeed("cat /tmp/lifetime-errors"))
          raise
      orphan = direct.succeed("pgrep -u sandbox -f '^sleep 7001$'").split()[0]
      orphan_cgroup = direct.succeed(f"sed -n 's/^0:://p' /proc/{orphan}/cgroup").strip()
      orphan_scope = re.fullmatch(r".*/agent-sandbox-(\d+)_\d+\.scope", orphan_cgroup)
      assert orphan_scope, f"sandbox is not in its own scope: {orphan_cgroup}"
      direct.succeed(f"kill -KILL {orphan_scope.group(1)}")
      for check in (f"test -e /proc/{orphan}", "pgrep -u sandbox -f '^sleep 700[01]$'", f"test -e /sys/fs/cgroup{orphan_cgroup}"):
          direct.wait_until_fails(check, timeout=10)
      assert scope_kills() > kills_before, "policyd did not kill the scope"
    '';
  });
}
