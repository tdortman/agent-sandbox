{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e) proxyNode;
  e2e = import ./_common.nix {
    inherit lib pkgs self;
  };
  # Sends each request on one HTTP/3 connection, whatever its headers claim,
  # and prints `H3 <name> <status or reset>`.
  h3Client = pkgs.writeText "agent-sandbox-vm-h3-client.py" ''
    import asyncio
    import sys
    import time

    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import ConnectionTerminated, StreamDataReceived, StreamReset

    SERVER = ("169.254.100.1", 443)

    class Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.h3 = H3Connection(self._quic, enable_webtransport=True)
            self.waiters = {}

        def settle(self, stream_id, result):
            waiter = self.waiters.get(stream_id)
            if waiter and not waiter.done():
                waiter.set_result(result)

        def quic_event_received(self, event):
            if isinstance(event, StreamReset):
                self.settle(event.stream_id, "reset")
            elif isinstance(event, ConnectionTerminated):
                for stream_id in self.waiters:
                    self.settle(stream_id, "closed")
            for h3_event in self.h3.handle_event(event):
                if isinstance(h3_event, HeadersReceived):
                    self.settle(h3_event.stream_id, dict(h3_event.headers)[b":status"].decode())
            # A stream that ends without response headers carries no answer.
            if isinstance(event, StreamDataReceived) and event.end_stream:
                self.settle(event.stream_id, "ended")

        async def request(self, headers):
            stream_id = self._quic.get_next_available_stream_id()
            waiter = self.waiters[stream_id] = asyncio.get_running_loop().create_future()
            self.h3.send_headers(
                stream_id,
                [(name.encode(), value.encode()) for name, value in headers.items()],
                end_stream=headers[":method"] != "CONNECT",
            )
            self.transmit()
            return await asyncio.wait_for(waiter, 20)

    def get(authority, **extra):
        return {":method": "GET", ":scheme": "https", ":authority": authority, ":path": "/allowed", **extra}

    def session(path):
        return {
            ":method": "CONNECT",
            ":scheme": "https",
            ":authority": "h3-allowed.test:443",
            ":path": path,
            ":protocol": "connect-udp",
            "capsule-protocol": "?1",
        }

    async def main():
        configuration = QuicConfiguration(
            alpn_protocols=H3_ALPN, server_name="h3-allowed.test", max_datagram_frame_size=65536
        )
        configuration.load_verify_locations("/run/agent-sandbox/shared/proxy-ca-bundle.pem")
        _, client = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: Client(QuicConnection(configuration=configuration)), remote_addr=SERVER
        )
        client.connect(SERVER)
        await client.wait_connected()
        if sys.argv[1:] == ["burst"]:
            started = time.monotonic()
            results = await asyncio.gather(*(client.request(get("h3-allowed.test:443")) for _ in range(8)))
            print("BURST", time.monotonic() - started, *results, flush=True)
            return
        for name, headers in [
            ("control", get("h3-allowed.test:443")),
            ("authority", get("h3-allowed-v6.test:443")),
            ("host", get("h3-allowed.test:443", host="h3-allowed-v6.test:443")),
            ("after", get("h3-allowed.test:443")),
            ("connect-udp", session("/webtransport")),
            ("connect-udp-denied", session("/masque-denied")),
            ("connect", {":method": "CONNECT", ":authority": "h3-allowed.test:443"}),
        ]:
            print("H3", name, await client.request(headers), flush=True)
        client.close()

    asyncio.run(main())
  '';
  h3Python = pkgs.python3.withPackages (ps: [ ps.aioquic ]);
in
{
  e2e-proxy-h3 = pkgs.testers.runNixOSTest (_: {
    name = "e2e-proxy-h3";
    nodes.proxy = proxyNode;

    testScript = ''
      import shlex

      ${e2e.pySandboxHelpers}

      start_all()
      ${e2e.pySessionWrapper}

      for node in [proxy]:
          node.wait_for_unit("multi-user.target")

      # Proxy mode gates UDP at the packet layer: new flows are queued for a
      # transport check (one prompt per host:port), then established flows
      # pass via conntrack. Run before h3-allowed.test resolves 169.254.100.1
      # into nfq's reverse-IP cache.
      proxy.wait_for_unit("agent-sandbox-vm-udp-18082.service")
      proxy.wait_for_unit("agent-sandbox-vm-udp-18083.service")
      sandbox_shell(proxy, "sandbox-proxy-bash", "printf udp-ok | timeout 5 socat - UDP4:169.254.100.1:18082 | grep -q udp-ok", wrapper=session_wrapper)
      sandbox_shell(proxy, "sandbox-proxy-bash", "printf blocked | timeout 3 socat - UDP4:169.254.100.1:18083 | grep -q blocked", wrapper=session_wrapper, expect_success=False)
      # HTTP/3 policy is enforced per decoded request over IPv4 and IPv6.
      proxy.wait_for_unit("agent-sandbox-vm-h3-http.service", timeout=120)
      sandbox_shell(
          proxy,
          "sandbox-proxy-bash",
          "python3 -c 'import socket; assert socket.getaddrinfo(\"h3-allowed.test\", 443); assert socket.getaddrinfo(\"h3-allowed-v6.test\", 443)'",
          wrapper=session_wrapper,
      )

      proxy.succeed("set +e; ip netns exec agent-sandbox ${lib.getExe pkgs.nftables} reset counters table inet agent_sandbox_proxy_tproxy; runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sandbox-proxy-bash -c 'curl --http3-only --cacert /run/agent-sandbox/shared/proxy-ca-bundle.pem --fail --silent --show-error --max-time 15 https://h3-allowed.test:443/allowed | grep -q allowed-get' >/tmp/h3-allowed.log 2>&1; status=$?; cat /tmp/h3-allowed.log; ip netns exec agent-sandbox ip route get 169.254.100.1 mark 51820; ip netns exec agent-sandbox cat /proc/net/udp /proc/net/udp6; ip netns exec agent-sandbox ${lib.getExe pkgs.nftables} -a list table inet agent_sandbox_proxy_tproxy; test $status -eq 0")
      sandbox_shell(
          proxy,
          "sandbox-proxy-bash",
          "curl --http3-only --cacert /run/agent-sandbox/shared/proxy-ca-bundle.pem --fail --silent --show-error --max-time 15 https://h3-allowed-v6.test:443/allowed | grep -q allowed-get",
          wrapper=session_wrapper,
      )
      # Raw or invalid UDP on intercepted HTTP/3 ports is rejected by the
      # proxy instead of egressing directly to the origin.
      proxy.succeed("before=$(grep -c '^datagram ' /var/log/h3-origin.log || true); set +e; runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sandbox-proxy-bash -c 'printf blocked | timeout 3 socat - UDP4:169.254.100.1:443 | grep -q blocked' >/tmp/h3-raw-udp.log 2>&1; status=$?; set -e; cat /tmp/h3-raw-udp.log; sleep 1; after=$(grep -c '^datagram ' /var/log/h3-origin.log || true); test $status -ne 0; test \"$before\" = \"$after\"")

      proxy.succeed("before=$(grep -c '^datagram ' /var/log/h3-origin.log || true); set +e; runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sandbox-proxy-bash -c 'printf blocked | timeout 3 socat - UDP4:169.254.100.1:4444 | grep -q blocked' >/tmp/h3-raw-alt-udp.log 2>&1; status=$?; set -e; cat /tmp/h3-raw-alt-udp.log; sleep 1; after=$(grep -c '^datagram ' /var/log/h3-origin.log || true); test $status -ne 0; test \"$before\" = \"$after\"")

      print(
          sandbox_shell(
              proxy,
              "sandbox-proxy-bash",
              "alt_svc=/tmp/h3-alt-svc-$$.cache; curl --http3-only --alt-svc \"$alt_svc\" --cacert /run/agent-sandbox/shared/proxy-ca-bundle.pem --fail --silent --show-error --max-time 15 https://h3-allowed.test:443/allowed | grep -q allowed-get && cat \"$alt_svc\" && test -s \"$alt_svc\" && curl --http3 --alt-svc \"$alt_svc\" --cacert /run/agent-sandbox/shared/proxy-ca-bundle.pem --fail --silent --show-error --max-time 15 https://h3-allowed.test:443/allowed | grep -q allowed-get",
              wrapper=session_wrapper,
          )
      )
      proxy.succeed("journalctl --no-pager -b -u agent-sandbox-proxy.service | grep -F -q 'attributed alternative QUIC endpoint'")

      # The denied HTTP/3 request must complete as a clean 403 response.
      # A stream reset after the deny body would make curl exit non-zero.
      proxy.succeed("before=$(grep -F -c 'request GET /denied' /var/log/h3-origin.log || true); set +e; runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sandbox-proxy-bash -c 'curl --http3-only --cacert /run/agent-sandbox/shared/proxy-ca-bundle.pem --silent --show-error --max-time 15 https://h3-denied.test:443/denied' >/tmp/h3-denied.log 2>&1; status=$?; set -e; cat /tmp/h3-denied.log; after=$(grep -F -c 'request GET /denied' /var/log/h3-origin.log || true); test $status -eq 0; grep -F -q 'blocked by agent-sandbox policy' /tmp/h3-denied.log; test \"$before\" = \"$after\"")

      # WebTransport runs through the same transparent HTTP/3 proxy: session,
      # bidirectional and unidirectional streams, and HTTP Datagrams. The
      # ordinary request first gives the session a CONNECT stream ID above 0 so
      # the Quarter Stream ID encoding is exercised.
      wt_client = "${e2e.sandboxPkg}/bin/wt-client"
      wt_args = "--ca-file /run/agent-sandbox/shared/proxy-ca-bundle.pem"

      print(
          sandbox_shell(
              proxy,
              "sandbox-proxy-bash",
              wt_client + " https://h3-allowed.test:443/webtransport " + wt_args + " --warmup-path /allowed",
              wrapper=session_wrapper,
          )
      )
      for line in [
          "request CONNECT /webtransport",
          "webtransport-session",
          "webtransport-bidi bidi-ping",
          "webtransport-uni uni-ping",
          "webtransport-datagram datagram-ping",
      ]:
          proxy.succeed(command("grep", "-F", "-x", line, "/var/log/h3-origin.log"))

      # A denied WebTransport session fails at session establishment and never
      # reaches the origin.
      proxy.succeed("before=$(grep -F -c 'request CONNECT /webtransport-denied' /var/log/h3-origin.log || true); set +e; runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus sandbox-proxy-bash -c '" + wt_client + " https://h3-denied.test:443/webtransport-denied " + wt_args + "' >/tmp/wt-denied.log 2>&1; status=$?; set -e; cat /tmp/wt-denied.log; after=$(grep -F -c 'request CONNECT /webtransport-denied' /var/log/h3-origin.log || true); test $status -ne 0; grep -F -q 'session establishment' /tmp/wt-denied.log; test \"$before\" = \"$after\"")
      # One connection with SNI h3-allowed.test. A request naming another origin
      # in :authority or Host is reset without reaching one, and extended CONNECT
      # (CONNECT-UDP included) is judged by URL like any request.
      def origin_requests(request):
          return int(proxy.succeed(f"grep -c -F -x 'request {request}' /var/log/h3-origin.log || true").strip())

      def proxy_errors(needle):
          return int(proxy.succeed(
              f"journalctl --no-pager -b -u agent-sandbox-proxy.service | grep -c -F {shlex.quote(needle)} || true"
          ).strip())

      before = origin_requests("GET /allowed")
      output = sandbox_shell(proxy, "sandbox-proxy-bash", "${h3Python}/bin/python3 ${h3Client} 2>&1", wrapper=session_wrapper)
      results = dict(line.split()[1:] for line in output.splitlines() if line.startswith("H3 "))
      assert results == {
          "control": "200",
          "authority": "reset",
          "host": "reset",
          "after": "200",
          "connect-udp": "200",
          "connect-udp-denied": "403",
          "connect": "reset",
      }, output
      assert origin_requests("GET /allowed") == before + 2, "a conflicting request reached the origin"
      assert origin_requests("CONNECT /masque-denied") == 0
      assert proxy_errors("HTTP/3 :authority does not match TLS SNI") == 1
      assert proxy_errors("uri and authority field are in contradiction") == 1

      # Requests waiting for one upstream dial share its failure: eight of them
      # to an origin whose UDP goes unanswered take one handshake timeout (2 s),
      # not one each.
      host_nft = "${lib.getExe pkgs.nftables}"
      proxy.succeed(
          f"{host_nft} add table inet blackhole && "
          f"{host_nft} 'add chain inet blackhole input {{ type filter hook input priority -10; }}' && "
          f"{host_nft} add rule inet blackhole input udp dport 443 drop"
      )
      output = sandbox_shell(proxy, "sandbox-proxy-bash", "${h3Python}/bin/python3 ${h3Client} burst 2>&1", wrapper=session_wrapper)
      proxy.succeed(f"{host_nft} delete table inet blackhole")
      burst = next(line.split() for line in output.splitlines() if line.startswith("BURST "))
      assert len(burst) == 10 and "200" not in burst[2:], output
      assert float(burst[1]) < 8, f"failing dials ran one after another: {output}"

      # With the proxy stopped and no interception table in the namespace, QUIC
      # must not reach the origin: nfq still registers the flow and marks its
      # Initial for a proxy route that is not there.
      netns_nft = "ip netns exec agent-sandbox ${lib.getExe pkgs.nftables}"
      proxy.succeed("systemctl stop agent-sandbox-proxy.service")
      proxy.succeed(f"{netns_nft} delete table inet agent_sandbox_proxy_tproxy || true")
      proxy.fail(f"{netns_nft} list table inet agent_sandbox_proxy_tproxy")
      before = origin_requests("GET /allowed")
      sandbox_shell(
          proxy,
          "sandbox-proxy-bash",
          "curl --http3-only --cacert /run/agent-sandbox/shared/proxy-ca-bundle.pem --fail --silent --show-error --max-time 5 https://h3-allowed.test:443/allowed",
          wrapper=session_wrapper,
          expect_success=False,
      )
      assert origin_requests("GET /allowed") == before, "QUIC left the namespace uninspected"
      proxy.succeed(f"{netns_nft} list chain inet agent_sandbox proxied | grep -Eq 'meta mark 0x0000ca6c counter packets [1-9]'")
    '';
  });
}
