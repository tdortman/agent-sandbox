#!/usr/bin/env bash
set -euo pipefail

listen_port="$1"
route_table="$2"
mark="$3"
nft_table="$4"
queue_number="$5"
proxy_uid="$(id -u "$6")"
proxy_unit="$7"
nfq_unit="$8"
proxy_ready="$9"
nfq_ready="${10}"
udp_ports="${11:-}"
action="${12:-up}"

# Ports do not identify protocols, so TCP needs no port list: every SYN is
# queued, NFQUEUE registers the flow for the proxy, and the proxy peeks at
# the stream to tell HTTP(S) apart from raw TCP. Established segments skip
# the queue via their SYN-only match and stay entirely in the kernel.
#
# The packet mark steers TCP to the proxy, never output NAT. Rewriting every
# destination to the listener would give two flows from one source port the
# same tuple, conntrack would renumber one of them, and the proxy would claim
# a flow under a port nobody registered.
#
# UDP still needs its intercept ports (one bound socket per port), but the
# first payload byte decides: only QUIC long headers steer to the HTTP/3
# backend. Anything else on those ports takes the ordinary route and the
# direct policy path.
quic_match='@th,64,8 & 0x80 == 0x80'

# Space- or comma-separated intercepted UDP ports; empty means HTTP/3 is off.
udp_ports="${udp_ports//,/ }"
read -r -a udp_port_array <<<"$udp_ports"

udp_elements() {
  [[ ${#udp_port_array[@]} -gt 0 ]] || return 1
  local IFS=,
  printf '%s' "${udp_port_array[*]}"
}
udp_set() { printf '{ %s }' "$(udp_elements)"; }
reject_rule() { [[ -n "$udp_ports" ]] && echo "udp dport 853 reject" || echo "udp dport { 443, 853 } reject"; }

udp_steer_restore_rule() {
  [[ -n "$udp_ports" ]] || return 0
  # Established flows keep their handshake mark via conntrack: post-handshake
  # 1-RTT datagrams use short headers that no payload match can see, so the
  # mark saved at handshake time is restored here, in the kernel, with no
  # userspace round trip.
  echo "udp dport $(udp_set) ct state established,related ct mark != 0 meta mark set ct mark"
}

udp_steer_connmark_rule() {
  [[ -n "$udp_ports" ]] || return 0
  # Remember QUIC flows on the conntrack entry. Unconditional on purpose:
  # NFQUEUE verdict marks only become visible to later hooks, so a save
  # that reads the packet mark here would always read zero. Dropped flows
  # never confirm their entry, and non-QUIC datagrams never match the
  # payload gate, so nothing else can gain the mark this way.
  echo "udp dport $(udp_set) $quic_match ct mark set $mark"
}

queue_rule() {
  [[ -n "$udp_ports" ]] || return 0

  # Queue only the first packet of each UDP flow. QUIC sends many datagrams
  # per flow (handshake, data, ACKs); checking every packet against policyd
  # serialises the NFQUEUE at tens of milliseconds per packet. After
  # registration, marked UDP datagrams use the local route table instead of
  # output NAT, preserving the original destination metadata for the proxy.
  # Non-QUIC datagrams skip the queue here (the sandbox table still queues
  # them once for the direct transport check).

  echo "udp dport $(udp_set) $quic_match ct state new,untracked counter queue num $queue_number"

}

udp_port_rules() {
  [[ -n "$udp_ports" ]] || return 0
  local fmt="$1" port
  for port in "${udp_port_array[@]}"; do
    # shellcheck disable=SC2059
    printf "$fmt\n" "$port" "$port"
  done
}

systemctl_ready() {
  local invocation
  invocation="$(systemctl show --property=InvocationID --value "$1" 2>/dev/null || true)"
  [[ "$invocation" =~ ^[0-9a-f]{32}$ && -f "$2" && ! -L "$2" && "$(cat -- "$2")" == "$invocation" ]]
}

remove_rules() {
  local fam
  for fam in "" -6; do
    while ip ${fam:+"$fam"} rule del priority 100 fwmark "$mark" table "$route_table" 2>/dev/null; do :; done
    ip ${fam:+"$fam"} route flush table "$route_table" 2>/dev/null || true
  done
  nft delete table inet "$nft_table" 2>/dev/null || true
}

fail_closed() {
  remove_rules

  local udp_reject="udp dport { 443, 853 } reject"
  if [[ -n "$udp_ports" ]]; then
    udp_reject="udp dport { 853, $(udp_elements) } reject"
  fi

  nft -f - <<EOF
 table inet $nft_table {
   chain output {
     type route hook output priority mangle; policy accept;
     meta skuid $proxy_uid return
     ct status dnat return
     ip daddr 127.0.0.0/8 return
     ip6 daddr ::1 return
     fib daddr type local return
     tcp dport != 53 reject with tcp reset
     $udp_reject
   }
   chain prerouting {
     type filter hook prerouting priority mangle; policy accept;
     iifname != "lo" return
     fib daddr type local return
     ip daddr 127.0.0.2 return
     ip6 daddr ::2 return
     tcp dport != 53 reject with tcp reset
     $udp_reject
   }
 }
EOF
}

if [[ "$action" == cleanup ]]; then
  fail_closed
  exit 0
fi

fail_closed
trap fail_closed EXIT HUP INT TERM

for _attempt in $(seq 1 60); do
  systemctl_ready "$proxy_unit" "$proxy_ready" && systemctl_ready "$nfq_unit" "$nfq_ready" && break
  [[ "$_attempt" -lt 60 ]] || { echo "agent-sandbox tproxy route: readiness markers are missing or stale" >&2; exit 1; }
  sleep 0.5
done

ip rule add priority 100 fwmark "$mark" table "$route_table"
ip -6 rule add priority 100 fwmark "$mark" table "$route_table"
ip route replace local 0.0.0.0/0 dev lo table "$route_table"
ip -6 route replace local ::/0 dev lo table "$route_table"

nft -f - <<EOF
 delete table inet $nft_table
 table inet $nft_table {
   chain output {
     type route hook output priority mangle; policy accept;
     meta skuid $proxy_uid return
     # A packet nfq rejected returns through this chain carrying the reject
     # mark. It must be rejected before the steering mark below overwrites
     # it and the queue rule takes the packet again.
     meta mark $reject_mark meta l4proto tcp reject with tcp reset
     meta mark $reject_mark meta nfproto ipv4 meta l4proto udp reject
     meta mark $reject_mark meta nfproto ipv6 meta l4proto udp reject with icmpv6 type port-unreachable
     ct status dnat return
     # Loopback never traverses the proxy; the packet filter checks it
     # direct. Plain DNS stays direct; DoT has no policy path.
     ip daddr 127.0.0.0/8 return
     ip6 daddr ::1 return
     # The loopback BPF bridge binds IPv6 listeners to the local veth address.
     fib daddr type local return
     tcp dport 53 return
    tcp dport 853 reject with tcp reset
    $(reject_rule)
    # Every TCP SYN is queued exactly once. NFQUEUE registers the flow for
    # the proxy; direct flows (loopback, DNS) never reach the queue.
    # NOTE: an NFQUEUE verdict continues traversal at the next hook, not
    # the next rule, so nothing below the queue rule may depend on the
    # verdict. Steering state therefore precedes the queue: the conntrack
    # mark steers the established segments, and the verdict's packet mark
    # reroutes the SYN itself. A packet mark set here would hide that change
    # from the reinjection, which reroutes only a packet whose mark changed.
    tcp dport != 53 tcp flags & (syn | ack) == syn counter ct mark set $mark queue num $queue_number
    tcp dport != 53 ct state established,related ct mark $mark meta mark set $mark
    $(udp_steer_restore_rule)
    $(udp_steer_connmark_rule)
    $(queue_rule)
   }
   chain prerouting {
     type filter hook prerouting priority mangle; policy accept;
    # Only locally routed flows belong to the proxy. Bridge ingress still
    # carries the veth destination here; its loopback DNAT runs later.
    iifname != "lo" return
    meta mark != $mark return
     ip daddr 127.0.0.2 return
     ip6 daddr ::2 return
     tcp dport 53 return
     tcp dport 853 reject with tcp reset
     $(reject_rule)
     tcp dport != 53 counter tproxy to :$listen_port meta mark set $mark
     $(udp_port_rules "udp dport %s $quic_match counter tproxy to :%s meta mark set $mark")
   }

  chain output_redirect {
    type nat hook output priority 5; policy accept;
    meta skuid $proxy_uid return
    ct status dnat return
    ip daddr 127.0.0.0/8 return
    ip6 daddr ::1 return
    fib daddr type local return
    # Marked datagrams were accepted by NFQUEUE and already use the local
    # route table; redirecting them would hide the original destination
    # from the proxy. Only unmarked QUIC falls back to the local redirect.
    $(udp_port_rules "udp dport %s $quic_match meta mark != $mark counter redirect to :%s")
  }
 }
EOF

trap - EXIT HUP INT TERM
