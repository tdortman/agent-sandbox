# Shared parts of the `agent-sandbox.policy.pauseClockWhileFrozen` checks.
#
# An approval prompt freezes the sandbox's cgroup while its CLOCK_MONOTONIC
# and CLOCK_BOOTTIME keep running, so timeouts fire on thaw. With the option
# on, each sandbox runs in its own time namespace and policyd rewinds the
# namespace's offsets by the frozen time before thawing, through the
# `agent_sandbox_timens` kernel module. The checks:
#
# - `pause`: the module's device, its refusal rules and who may reach it,
#   then a 40 s prompt with an idle HTTP/3 connection leaves the sandbox's
#   clocks and the connection intact.
{
  lib,
  pkgs,
  inputs,
  ...
}:
let
  inherit (e2e) proxyNode sandboxPkg;
  e2e = import ./common.nix {
    inherit inputs lib pkgs;
  };
  ioctlScript = ''
    # Host-side ioctl probes of the module's refusal rules. Each exits
    # non-zero with a message on the first unexpected errno.
    #
    # ABI: struct { s32 ns_fd; s32 cgroup_fd; u32 flags; u32 reserved; u64
    # nanoseconds; }, 24 bytes, request _IOW(0xB7, 2, ...). EBADF: bad ns_fd
    # or a cgroup_fd that is no cgroup2 directory. EINVAL: flags or reserved
    # set, nanoseconds out of range, a namespace that is the host's or not
    # owned by the initial user namespace. EAGAIN: no freeze requested on the
    # cgroup. EXDEV: a task of the namespace lives outside the cgroup. EBUSY:
    # a task has no freeze requested yet. ENOTTY: another request code, such
    # as the one of the previous ABI.
    probe_prelude = """
    import errno, fcntl, os, struct, sys, time

    REWIND = 0x4018B702
    OLD_REWIND = 0x4018B701
    SECOND = 10**9
    dev = os.open('/dev/agent-sandbox-timens', os.O_RDWR)

    def rewind(ns_path, cgroup_path, flags=0, nanoseconds=SECOND, reserved=0, request=REWIND):
        ns_fd = os.open(ns_path, os.O_RDONLY)
        cgroup_fd = os.open(cgroup_path, os.O_RDONLY) if isinstance(cgroup_path, str) else cgroup_path
        try:
            fcntl.ioctl(dev, request, struct.pack('=iiIIQ', ns_fd, cgroup_fd, flags, reserved, nanoseconds))
            return 0
        except OSError as error:
            return error.errno
        finally:
            os.close(ns_fd)
            if isinstance(cgroup_path, str):
                os.close(cgroup_fd)

    def offsets(pid):
        with open(f'/proc/{pid}/timens_offsets') as handle:
            return handle.read()

    def expect(label, actual, wanted):
        assert actual == wanted, f'{label}: got {errno.errorcode.get(actual, actual)}, want {errno.errorcode[wanted]}'
    """

    # A running sandbox: no scope has a freeze requested.
    rewind_probe = probe_prelude + """
    pid = sys.argv[1]
    scope = '/sys/fs/cgroup' + [
        line.split('::', 1)[1].strip() for line in open(f'/proc/{pid}/cgroup') if line.startswith('0::')
    ][0]
    sandbox_ns = f'/proc/{pid}/ns/time'
    before = offsets(pid)
    expect('running sandbox', rewind(sandbox_ns, scope), errno.EAGAIN)
    expect('host root cgroup', rewind(sandbox_ns, '/sys/fs/cgroup'), errno.EAGAIN)
    expect('host namespace', rewind('/proc/self/ns/time', scope), errno.EINVAL)
    expect('nonzero flags', rewind(sandbox_ns, scope, flags=1), errno.EINVAL)
    expect('nonzero reserved', rewind(sandbox_ns, scope, reserved=1), errno.EINVAL)
    expect('zero nanoseconds', rewind(sandbox_ns, scope, nanoseconds=0), errno.EINVAL)
    expect('too many nanoseconds', rewind(sandbox_ns, scope, nanoseconds=(1 << 32) * SECOND + 1), errno.EINVAL)
    expect('previous request code', rewind(sandbox_ns, scope, request=OLD_REWIND), errno.ENOTTY)
    expect('device as cgroup', rewind(sandbox_ns, dev), errno.EBADF)
    expect('closed cgroup fd', rewind(sandbox_ns, 1000), errno.EBADF)
    expect('file as cgroup', rewind(sandbox_ns, '/proc/self/ns/time'), errno.EBADF)
    assert offsets(pid) == before, 'offsets changed by refused rewinds'
    print('rewind probe ok')
    """

    # Two staged cgroups on the host. A holds a member of a fresh time
    # namespace in a child cgroup A/sub (argv[1]); B is an unrelated frozen
    # scope. argv[2] is a time namespace owned by a user namespace.
    staged_probe = probe_prelude + """
    member, userns_member = sys.argv[1], sys.argv[2]
    root = '/sys/fs/cgroup'
    a, b = f'{root}/clockprobe-a', f'{root}/clockprobe-b'
    ns = f'/proc/{member}/ns/time'

    def freeze(path, on):
        with open(f'{path}/cgroup.freeze', 'w') as handle:
            handle.write('1' if on else '0')

    def wait_state(path, frozen):
        for _ in range(100):
            with open(f'{path}/cgroup.events') as handle:
                if f'frozen {int(frozen)}' in handle.read():
                    return
            time.sleep(0.1)
        raise SystemExit(f'{path} did not reach frozen={frozen}')

    before = offsets(member)
    expect('no freeze on the right cgroup', rewind(ns, a), errno.EAGAIN)

    for path in (a, b):
        freeze(path, True)
    for path in (a, f'{a}/sub', b):
        wait_state(path, True)

    # The namespace's tasks are all frozen, but not all in B.
    expect('frozen foreign scope', rewind(ns, b), errno.EXDEV)
    expect('host root cgroup', rewind(ns, root), errno.EAGAIN)
    expect('namespace owned by a user namespace', rewind(f'/proc/{userns_member}/ns/time', a), errno.EINVAL)

    # B thaws: no freeze requested there, whatever its members.
    freeze(b, False)
    wait_state(b, False)
    expect('thawed foreign scope', rewind(ns, b), errno.EAGAIN)
    assert offsets(member) == before, 'offsets changed by refused rewinds'

    # Every member is in A's subtree and frozen: the rewind goes through,
    # to the nanosecond, and both clocks move together.
    def clock_offsets():
        fields = {line.split()[0]: line.split()[1:] for line in offsets(member).splitlines()}
        return fields['monotonic'], fields['boottime']

    expect('frozen owning scope', rewind(ns, a), 0)
    assert clock_offsets() == (['-1', '0'], ['-1', '0']), offsets(member)
    expect('frozen owning scope, sub-second', rewind(ns, a, nanoseconds=1_500_000_000), 0)
    assert clock_offsets() == (['-3', '500000000'], ['-3', '500000000']), offsets(member)
    expect('one nanosecond', rewind(ns, a, nanoseconds=1), 0)
    assert clock_offsets() == (['-3', '499999999'], ['-3', '499999999']), offsets(member)

    freeze(a, False)
    print('staged probe ok')
    """

    # Run inside a sandbox or unprivileged on the host: the control device is
    # unreachable (and inside a sandbox, the enter wrapper is hidden too).
    def open_refused_probe(allowed_errnos, check_enter=False):
        enter_check = "assert not os.path.exists('/run/wrappers/bin/agent-sandbox-enter'), 'enter wrapper visible'\n" if check_enter else ""
        return (
            "import errno, os\n"
            + enter_check
            + "try:\n    os.open('/dev/agent-sandbox-timens', os.O_RDWR)\n"
            + f"except OSError as error:\n    assert error.errno in {allowed_errnos}, error\n"
            + "    print('open refused', error.errno)\n"
            + "else:\n    raise SystemExit('open succeeded')\n"
        )

    clock.succeed("test \"$(stat -c '%a %U:%G' /dev/agent-sandbox-timens)\" = '600 root:root'")
    clock.succeed(f"runuser -u sandbox -- ${python} -c {python_source(open_refused_probe('(errno.EACCES,)'))}")
    clock.succeed(as_sandbox(f"python3 -c {python_source(open_refused_probe('(errno.EACCES, errno.EPERM, errno.ENOENT)', check_enter=True))}"))

    # A time namespace owned by a user namespace cannot be rewound; a
    # sandbox can create one when user namespaces are available to it.
    clock.succeed(
        "nohup runuser -u sandbox -- ${unshare} --user --map-root-user "
        "--time --fork sleep 3003 </dev/null >/dev/null 2>&1 &"
    )
    userns_pid = wait_sleep_pid(3003)

    # A fresh time namespace, with its only task in a child of cgroup A.
    clock.succeed("mkdir -p /sys/fs/cgroup/clockprobe-a/sub /sys/fs/cgroup/clockprobe-b")
    clock.succeed(
        "nohup sh -c 'echo $$ > /sys/fs/cgroup/clockprobe-a/sub/cgroup.procs; "
        "exec ${unshare} --time --fork sleep 3002' </dev/null >/dev/null 2>&1 &"
    )
    member_pid = wait_sleep_pid(3002)
    clock.succeed(
        f"${python} -c {python_source(staged_probe)} {member_pid} {userns_pid}"
    )
    clock.succeed(f"kill {member_pid} {userns_pid}")
    clock.succeed(
        "for _ in $(seq 50); do rmdir /sys/fs/cgroup/clockprobe-a/sub 2>/dev/null && break; sleep 0.2; done; "
        "rmdir /sys/fs/cgroup/clockprobe-a /sys/fs/cgroup/clockprobe-b"
    )

    # A running (not frozen) sandbox's namespace refuses a rewind.
    sleeper_pid = start_sleeper(3001)
    clock.succeed(
        f"${python} -c {python_source(rewind_probe)} {sleeper_pid}"
    )
    clock.succeed(f"kill {sleeper_pid}")
  '';
  mkCheck =
    {
      name,
      testScript,
    }:
    pkgs.testers.runNixOSTest (_: {
      inherit name;
      node.specialArgs = { inherit inputs; };

      nodes.clock = lib.recursiveUpdate proxyNode {
        agent-sandbox.policy = {
          interactiveApproval = true;
          pauseClockWhileFrozen = true;
        };
      };

      testScript = ''
        import shlex
        import textwrap

        approve = "runuser -u sandbox -- agent-sandbox-approve"
        uptime = "cut -d' ' -f1 /proc/uptime"
        sandbox_env = (
            "XDG_RUNTIME_DIR=/run/user/1000 "
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
        )


        def as_sandbox(command):
            """A host command line that runs `command` in a sandbox as the sandbox user."""
            return (
                f"runuser -u sandbox -- env {sandbox_env} "
                "sandbox-proxy-bash -c " + shlex.quote(command)
            )


        def python_source(source):
            return shlex.quote(textwrap.dedent(source))


        def wait_sleep_pid(seconds):
            return clock.wait_until_succeeds(
                f"pid=$(pgrep -f '^[^ ]*sleep {seconds}$' | head -1); test -n \"$pid\" && echo $pid"
            ).strip()


        def start_sleeper(seconds):
            """Start `sleep <seconds>` in a sandbox and return its host pid."""
            clock.succeed(
                f"nohup {as_sandbox(f'exec sleep {seconds}')} </dev/null >/dev/null 2>&1 &"
            )
            return wait_sleep_pid(seconds)


        start_all()
        clock.wait_for_unit("multi-user.target")
        for unit in ("proxy", "proxy-route", "nfq", "vm-h3-http"):
            clock.wait_for_unit(f"agent-sandbox-{unit}.service", timeout=120)
        clock.wait_for_unit("agent-sandbox-policy.service")
        clock.wait_for_open_port(8008)
        clock.succeed("lsmod | grep -q '^agent_sandbox_timens '")

      ''
      + testScript;
    });
  pauseScript = ''
    client = "${sandboxPkg}/bin/h3-idle-client"
    prompt_seconds = 40
    # A run takes about 0.2 s here; the unrewound second or two of the
    # previous design would exceed this.
    SANDBOX_RUN_LIMIT = 1.0
    out = "/tmp/clock-pause.out"

    # One sandbox launch, so one freeze covers the client, the clock
    # readers and the prompting curl. The client's trigger file lives in the
    # sandbox's own scratch directory.
    scenario = f"""
    work=$(mktemp -d)
    mono() {{ python3 -c 'import time; print(time.monotonic())'; }}
    up() {{ {uptime}; }}
    echo "ns $(readlink /proc/self/ns/time)"
    echo "mono0 $(mono)"
    echo "up0 $(up)"
    {client} --ca-file /run/agent-sandbox/shared/proxy-ca-bundle.pem --trigger-file $work/go https://h3-allowed.test:443/allowed >$work/client.out 2>&1 &
    client=$!
    until grep -q 'request 1 ok' $work/client.out; do kill -0 $client || break; sleep 0.2; done
    echo "monopre $(mono)"
    echo "uppre $(up)"
    curl --silent --show-error --max-time 120 http://169.254.100.1:8008/unlisted
    echo "curl $?"
    echo "mono1 $(mono)"
    echo "up1 $(up)"
    sleep 4
    touch $work/go
    wait $client
    echo "client $?"
    cat $work/client.out
    echo "mono2 $(mono)"
    echo "up2 $(up)"
    echo done
    """

    host_ns = clock.succeed("readlink /proc/self/ns/time").strip()
    host_start = float(clock.succeed(uptime))

    # Name resolution in the sandbox before the scenario keeps DNS prompts
    # out of the timed window.
    clock.succeed(
        as_sandbox("python3 -c 'import socket; socket.getaddrinfo(\"h3-allowed.test\", 443)'")
    )

    # The wrapper records $PWD as the project root, so launch from the
    # sandbox user's home.
    launch = "cd /home/user && " + shlex.join(["sandbox-proxy-bash", "-c", scenario])
    clock.succeed(
        f"nohup runuser -u sandbox -- env {sandbox_env} "
        f"sh -c {shlex.quote(launch)} </dev/null >{out} 2>&1 &"
    )

    clock.wait_until_succeeds(
        f"{approve} pending | grep -F -q 'http://169.254.100.1:8008/unlisted'"
    )
    clock.wait_until_succeeds(
        "pid=$(pgrep -f '^[^ ]*curl .*8008/unlisted' | head -1); "
        "scope=$(awk -F: '$1 == 0 {print $3}' /proc/$pid/cgroup); "
        "test \"$(cat /sys/fs/cgroup$scope/cgroup.freeze)\" = 1"
    )
    client_pid = clock.succeed("pgrep -f '^[^ ]*h3-idle-client ' | head -1").strip()
    assert client_pid, "h3-idle-client is not running"

    # Longer than the client's 10 s idle timeout and the proxy's 30 s one.
    clock.succeed(f"sleep {prompt_seconds}")
    prompt_id = clock.succeed(
        f"{approve} pending | awk -F'\\t' '$2 == \"http\" && $5 ~ /unlisted/ && !seen++ {{print $1}}'"
    ).strip()
    assert prompt_id, "no pending approval for /unlisted"
    clock.succeed(f"{approve} approve {prompt_id} once")

    # The client lingers 4 s after the thaw, so its namespace is still
    # readable from the host here.
    offsets = clock.wait_until_succeeds(
        f"grep -q '^mono1 ' {out} && cat /proc/{client_pid}/timens_offsets"
    )
    clock.wait_until_succeeds(f"grep -q '^done$' {out}", timeout=120)
    host_elapsed = float(clock.succeed(uptime)) - host_start
    result = clock.succeed(f"cat {out}")
    print(result)
    print(offsets)

    values = {}
    for line in result.splitlines():
        key, _, value = line.partition(" ")
        values.setdefault(key, value)

    sandbox_ns = values["ns"]
    mono = [float(values[f"mono{i}"]) for i in range(3)]
    up = [float(values[f"up{i}"]) for i in range(3)]
    mono_pre = float(values["monopre"])
    up_pre = float(values["uppre"])
    offset = {
        line.split()[0]: int(line.split()[1]) + int(line.split()[2]) / 1e9
        for line in offsets.splitlines()
        if line.startswith(("monotonic", "boottime"))
    }
    sandbox_run = mono[1] - mono_pre
    sandbox_uptime_run = up[1] - up_pre
    print(f"sandbox clocks ran {sandbox_run:.3f} s and {sandbox_uptime_run:.3f} s across the prompt; offsets {offset}")

    assert sandbox_ns != host_ns, (sandbox_ns, host_ns)
    assert host_elapsed >= prompt_seconds, host_elapsed
    # Between the freeze and the thaw the sandbox's clocks advance only by the
    # time it really ran: the curl's start and finish. The freeze lasted at
    # least `prompt_seconds`, and none of it is left on the sandbox clocks.
    assert mono_pre <= mono[1] and up_pre <= up[1], (mono_pre, mono, up_pre, up)
    assert sandbox_run < SANDBOX_RUN_LIMIT, f"monotonic advanced {sandbox_run} s across the freeze"
    assert sandbox_uptime_run < SANDBOX_RUN_LIMIT, f"uptime advanced {sandbox_uptime_run} s across the freeze"
    assert mono[2] - mono[0] < 15 and up[2] - up[0] < 15, (mono, up)
    assert mono == sorted(mono) and up == sorted(up), f"clock went backwards: {mono} {up}"
    # The rewind is the freeze, nanoseconds included, on both clocks.
    assert -offset["monotonic"] >= prompt_seconds - 0.5, offsets
    assert abs(offset["monotonic"] - offset["boottime"]) < 1e-6, offsets
    assert -offset["monotonic"] <= host_elapsed, offsets
    assert values["client"] == "0", result
    assert "request 2 reused connection" in result, result
  '';
  python = "${pkgs.python3}/bin/python3";
  unshare = "${pkgs.util-linux}/bin/unshare";
  wtCloseScript = ''

    # A WebTransport association that ends in a connection error cancels the
    # requests beside its session, so the prompt for one does not outlive it.
    launch = "cd /home/user && " + shlex.join(
        ["sandbox-proxy-bash", "-c", "${wtPython}/bin/python3 ${wtCloser}; exec sleep 3005"]
    )
    clock.succeed(
        f"nohup runuser -u sandbox -- env {sandbox_env} "
        f"sh -c {shlex.quote(launch)} </dev/null >/tmp/wt-close.out 2>&1 &"
    )
    pending_delete = f"{approve} pending | grep -F 'h3-allowed.test' | grep -F '/pending'"
    clock.wait_until_succeeds(pending_delete, timeout=60)
    closer_pid = clock.wait_until_succeeds("pgrep -f '^[^ ]*python3[^ ]* [^ ]*wt-closer.py$'").strip()
    freezer = "/sys/fs/cgroup" + clock.succeed(f"awk -F: '$1 == 0 {{print $3}}' /proc/{closer_pid}/cgroup").strip() + "/cgroup.freeze"
    clock.wait_until_succeeds(f"test \"$(cat {freezer})\" = 1")
    # Thawed by hand so that the client can close while its prompt is open.
    clock.succeed(f"echo 0 > {freezer} && kill -USR1 {closer_pid}")
    wait_sleep_pid(3005)
    clock.succeed(f"echo 1 > {freezer}")
    clock.wait_until_fails(pending_delete, timeout=15)
    clock.succeed(f"echo 0 > {freezer}; pkill -f '^[^ ]*sleep 3005$' || true")
  '';
  # A WebTransport session with a plain request beside it, closed with an
  # error on SIGUSR1.
  wtCloser = pkgs.writeText "agent-sandbox-vm-wt-closer.py" ''
    import asyncio
    import signal

    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection

    SERVER = ("169.254.100.1", 443)

    class Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.h3 = H3Connection(self._quic, enable_webtransport=True)
            self.status = asyncio.get_running_loop().create_future()

        def quic_event_received(self, event):
            for h3_event in self.h3.handle_event(event):
                if isinstance(h3_event, HeadersReceived) and not self.status.done():
                    self.status.set_result(dict(h3_event.headers)[b":status"])

        def request(self, method, path, **extra):
            headers = {":method": method, ":scheme": "https", ":authority": "h3-allowed.test:443", ":path": path, **extra}
            self.h3.send_headers(
                self._quic.get_next_available_stream_id(),
                [(name.encode(), value.encode()) for name, value in headers.items()],
                end_stream=method != "CONNECT",
            )
            self.transmit()

    async def main():
        close = asyncio.Event()
        asyncio.get_running_loop().add_signal_handler(signal.SIGUSR1, close.set)
        configuration = QuicConfiguration(
            alpn_protocols=H3_ALPN, server_name="h3-allowed.test", max_datagram_frame_size=65536
        )
        configuration.load_verify_locations("/run/agent-sandbox/shared/proxy-ca-bundle.pem")
        _, client = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: Client(QuicConnection(configuration=configuration)), remote_addr=SERVER
        )
        client.connect(SERVER)
        await client.wait_connected()
        client.request("CONNECT", "/webtransport", **{":protocol": "webtransport"})
        assert await asyncio.wait_for(client.status, 20) == b"200"
        client.request("DELETE", "/pending")
        await close.wait()
        client._quic.close(error_code=0x102, reason_phrase="vm close")
        client.transmit()
        await asyncio.sleep(1)

    asyncio.run(main())
  '';
  wtPython = pkgs.python3.withPackages (ps: [ ps.aioquic ]);
in
{
  # The ioctl probes rewind only namespaces they create themselves, so the
  # sandbox in the pause scenario keeps a fresh, unrewound time namespace.
  pause = mkCheck {
    name = "e2e-approval-clock-pause";
    testScript = ioctlScript + pauseScript + wtCloseScript;
  };
}
