#!/usr/bin/env bash
set -euo pipefail

pin_root=/sys/fs/bpf/agent-sandbox-loopback
programs="$pin_root/programs"
maps="$pin_root/maps"
cgroup=/sys/fs/cgroup

hooks=(
    cgroup_inet4_connect:asbx_connect4
    cgroup_udp4_sendmsg:asbx_sendmsg4
    cgroup_inet4_getpeername:asbx_peername4
    cgroup_udp4_recvmsg:asbx_recvmsg4
    cgroup_inet6_bind:asbx_bind6
    cgroup_inet6_connect:asbx_connect6
    cgroup_udp6_sendmsg:asbx_sendmsg6
    cgroup_inet6_getpeername:asbx_peername6
    cgroup_udp6_recvmsg:asbx_recvmsg6
    cgroup_inet6_getsockname:asbx_sockname6
)

cleanup() {
    local entry prog
    for entry in "${hooks[@]}"; do
        prog="$programs/${entry#*:}"
        [[ -e "$prog" ]] && bpftool cgroup detach "$cgroup" "${entry%%:*}" pinned "$prog" 2>/dev/null || true
        rm -f "$prog"
    done
    rm -f "$maps/managed_netns"
    rmdir "$programs" "$maps" "$pin_root" 2>/dev/null || true
}

if [[ "${1:-up}" == cleanup ]]; then
    cleanup
    exit 0
fi

cleanup
mkdir -p "$programs" "$maps"
trap cleanup ERR

bpftool prog loadall @bpfObject@ "$programs" pinmaps "$maps"
read -r -a host_endpoint <<<"$(@helperBin@ endpoint @hostIp6@)"
read -r -a sandbox_endpoint <<<"$(ip netns exec @netnsName@ @helperBin@ endpoint @netnsIp6@)"
bpftool map update pinned "$maps/managed_netns" key hex 00 00 00 00 value hex "${host_endpoint[@]}"
bpftool map update pinned "$maps/managed_netns" key hex 01 00 00 00 value hex "${sandbox_endpoint[@]}"
bpftool cgroup attach "$cgroup" cgroup_inet4_connect pinned "$programs/asbx_connect4" multi
bpftool cgroup attach "$cgroup" cgroup_udp4_sendmsg pinned "$programs/asbx_sendmsg4" multi
bpftool cgroup attach "$cgroup" cgroup_inet4_getpeername pinned "$programs/asbx_peername4" multi
bpftool cgroup attach "$cgroup" cgroup_udp4_recvmsg pinned "$programs/asbx_recvmsg4" multi
bpftool cgroup attach "$cgroup" cgroup_inet6_bind pinned "$programs/asbx_bind6" multi
bpftool cgroup attach "$cgroup" cgroup_inet6_connect pinned "$programs/asbx_connect6" multi
bpftool cgroup attach "$cgroup" cgroup_udp6_sendmsg pinned "$programs/asbx_sendmsg6" multi
bpftool cgroup attach "$cgroup" cgroup_inet6_getpeername pinned "$programs/asbx_peername6" multi
bpftool cgroup attach "$cgroup" cgroup_udp6_recvmsg pinned "$programs/asbx_recvmsg6" multi
bpftool cgroup attach "$cgroup" cgroup_inet6_getsockname pinned "$programs/asbx_sockname6" multi

trap - ERR
