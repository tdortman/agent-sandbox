#!/usr/bin/env bash
set -euo pipefail

proxy_user="$1"
proxy_group="$2"
dns_server_ip="$3"
cidrs_file="$4"
table_name="$5"
udp_allow_ports="${6:-0}"
action="${7:-apply}"

proxy_uid="$(id -u "$proxy_user")"
proxy_gid="$(id -g "$proxy_group")"
[[ "$proxy_uid" =~ ^[1-9][0-9]*$ ]] || { echo "agent-sandbox proxy: invalid proxy UID" >&2; exit 1; }
[[ "$proxy_gid" =~ ^[1-9][0-9]*$ ]] || { echo "agent-sandbox proxy: invalid proxy GID" >&2; exit 1; }

table_exists() {
  nft list table inet "$table_name" >/dev/null 2>&1 && return 0
  nft list tables >/dev/null 2>&1 && return 1
  echo "agent-sandbox proxy firewall: cannot inspect nftables" >&2
  exit 1
}

if [[ "$action" == cleanup ]]; then
  table_exists && nft delete table inet "$table_name"
  exit 0
fi

rules_file="$(mktemp)"
apply_file="$rules_file"
trap 'rm -f "$rules_file" "$apply_file"' EXIT

udp_reject="udp dport { 443, 853 } reject"
if [[ "$udp_allow_ports" != 0 ]]; then udp_reject="udp dport 853 reject"; fi

{
  cat <<EOF
table inet $table_name {
 chain output { type filter hook output priority 10; policy accept; meta skuid $proxy_uid jump proxy_egress; }
 chain proxy_egress {
  ct state established,related accept
  ip daddr $dns_server_ip udp dport 53 accept
  ip daddr $dns_server_ip tcp dport 53 accept
  tcp dport 853 reject with tcp reset
  $udp_reject
EOF
  while IFS= read -r cidr; do
    [[ -n "$cidr" ]] || continue
    fam=ip
    if [[ "$cidr" == *:* ]]; then fam=ip6; fi
    printf '  %s daddr %s accept\n' "$fam" "$cidr"
  done < <(jq -r '.[]' "$cidrs_file")
  cat <<'EOF'
  fib daddr type local reject
  # Permit public upstream destinations, while keeping private and reserved
  # address ranges fail-closed unless explicitly listed above.
  ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 } accept
  ip6 daddr != { ::/128, ::1/128, ::ffff:0:0/96, 100::/64, 2001:2::/48, 2001:10::/28, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8 } accept
  reject
 }
}
EOF
} > "$rules_file"

# Validate before applying. If malformed or out-of-range CIDRs are supplied,
# fail closed without leaving a partially updated live table.
if table_exists; then
  apply_file="$(mktemp)"
  { printf 'delete table inet %s\n' "$table_name"; cat "$rules_file"; } > "$apply_file"
fi

nft -c -f "$apply_file"
nft -f "$apply_file"
