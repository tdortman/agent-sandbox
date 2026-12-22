#!/usr/bin/env bash
set -euo pipefail

# Pinned under the global bpffs, like loopback/bpf.sh: a private bpffs mount
# here would live on a distinct superblock that nfq cannot rely on seeing
# from its own service, so this script never mounts or unmounts anything.
pin_root=@verdictMapDir@
cgroup=/sys/fs/cgroup

cleanup() {
    local entry prog
    for entry in cgroup_inet4_connect:asbx_gate_connect4 cgroup_inet6_connect:asbx_gate_connect6; do
        prog="$pin_root/${entry#*:}"
        [[ -e "$prog" ]] && bpftool cgroup detach "$cgroup" "${entry%%:*}" pinned "$prog" 2>/dev/null || true
        rm -f "$prog"
    done
    rm -f "$pin_root/verdicts" "$pin_root/namespace_state"
    rmdir "$pin_root" 2>/dev/null || true
}

if [[ "${1:-up}" == cleanup ]]; then
    cleanup
    exit 0
fi

fail_soft() {
    # The <3> prefix is the journal's error priority; stderr is info otherwise.
    echo "<3>agent-sandbox verdict gate: $1; continuing without kernel-side denial" >&2
    cleanup
    exit 0
}

cleanup
mkdir -p "$pin_root" || fail_soft "cannot create pin directory $pin_root"
bpftool prog loadall @bpfObject@ "$pin_root" pinmaps "$pin_root" || fail_soft "bpftool prog loadall failed"
bpftool cgroup attach "$cgroup" cgroup_inet4_connect pinned "$pin_root/asbx_gate_connect4" multi || fail_soft "cgroup_inet4_connect attach failed"
bpftool cgroup attach "$cgroup" cgroup_inet6_connect pinned "$pin_root/asbx_gate_connect6" multi || fail_soft "cgroup_inet6_connect attach failed"
