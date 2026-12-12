"""Socket-activated per-user SSH broker. No client environment or SSH options are inherited."""

import array
import base64
import contextlib
import functools
import hashlib
import io
import ipaddress
import json
import os
import queue
import re
import select
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

# The socket service runs in isolated mode, without the script directory.
sys.path.insert(0, str(Path(__file__).parent))
import remote_proxy

ROOT = Path(f"/run/user/{os.getuid()}/agent-sandbox-ssh")
HOME = Path.home()
CONFIG = HOME / ".ssh/config"
SSH = ["ssh", "-F", str(CONFIG if CONFIG.exists() else "/dev/null")]
LIMIT = 1 << 20
DEST = re.compile(r"(?:[\w.][\w.-]*@)?[\w.:][\w.:-]{0,254}", re.ASCII)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def peer(sock):
    return struct.unpack(
        "3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )


def rpc(pid, op, **args):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(os.environ["AGENT_SANDBOX_POLICY_SOCKET"])
        require(peer(sock)[1] == 0, "untrusted policy daemon")
        sock.sendall(json.dumps(dict(op=op, pid=pid, **args)).encode() + b"\n")
        reply = json.loads(sock.makefile("rb").readline(8 * LIMIT))
        require(
            reply.get("result") != "error", reply.get("error", "policy unavailable")
        )
        return reply


def decide(pid, aliases, op, access=None, freeze=None, deny_paths=None):
    request = {"destinations": aliases, "operation": op, "access": access}
    if deny_paths:
        request["deny_paths"] = deny_paths
    reply = rpc(pid, "remote_check", probe=freeze is not None, **request)
    if (
        freeze is not None
        and reply["result"] == "remote_decision"
        and reply["allowed"] is None
    ):
        freeze()
        reply = rpc(pid, "remote_check", **request)
    return reply.get("result") == "remote_decision" and reply.get("allowed") is True


def config(destination, port=None):
    require(DEST.fullmatch(destination), "invalid SSH destination")
    override = ["-p", str(port)] if port else []
    result = subprocess.run(
        [*SSH, "-G", "-v", *override, "--", destination],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=6,
        text=True,
        env={**os.environ, "LC_ALL": "C"},
    )
    values = {}
    identities = []
    for line in result.stdout.splitlines():
        key, _, value = line.partition(" ")
        if key == "identityfile":
            identities.append(value)
        else:
            values[key] = value
    values["keys"] = identities
    values["configs"] = re.findall(r"Reading configuration data (.+)", result.stderr)
    values["target"] = (
        values["hostname"].casefold().rstrip("."),
        int(values["port"]),
        values["user"],
    )
    return values


def path_for(value):
    value = value.replace("%d", str(HOME)).replace("%u", os.environ["USER"])
    require("%" not in value and "$" not in value, "unsupported SSH path token")
    path = Path(value).expanduser()
    require(path.is_absolute(), "absolute SSH path required")
    return path


class Inventory:
    def __init__(self, names):
        self.paths = {
            ROOT / "masters",
            HOME / ".krb5",
            Path(f"/run/user/{os.getuid()}/krb5cc"),
        }
        self.configs = {CONFIG}
        self.routes = set()
        self.keys = set()
        self.targets = {}
        self.seen = set()
        self.agent = os.environ.get("SSH_AUTH_SOCK")
        if self.agent:
            self.paths.add(path_for(self.agent))
        for group in names:
            for alias in group.split(" "):
                target = self.resolve(alias)
                self.targets.setdefault(target, set()).add(alias)
        cache = (
            os.environ.get("KRB5CCNAME", "").removeprefix("FILE:").removeprefix("DIR:")
        )
        if cache.startswith("/"):
            self.paths.add(Path(cache))

    def resolve(self, alias, port=None):
        cfg = config(alias, port)
        host, number, _ = cfg["target"]
        require(len(self.seen) < 256, "too many SSH routes")
        if (alias, port) in self.seen:
            return cfg["target"]
        self.seen.add((alias, port))
        require(
            cfg.get("identitiesonly") in ("yes", "true") and cfg["keys"],
            f"{alias}: require IdentitiesOnly yes and an explicit IdentityFile",
        )
        require(
            "proxycommand" not in cfg and "certificatefile" not in cfg,
            f"{alias}: unsupported ProxyCommand or certificate",
        )
        self.configs.update(map(path_for, cfg["configs"]))
        for value in cfg["keys"]:
            path = path_for(value)
            self.paths.add(path)
            self.paths.add(
                path.with_suffix("")
                if path.suffix == ".pub"
                else Path(str(path) + ".pub")
            )
            key = subprocess.check_output(
                ["ssh-keygen", "-E", "sha256", "-lf", str(path)],
                stdin=subprocess.DEVNULL,
                text=True,
                timeout=4,
            ).splitlines()
            require(
                len(key) == 1 and "SHA256:" in key[0],
                f"{alias}: cannot fingerprint IdentityFile",
            )
            self.keys.add(key[0].split()[1])
        agent = cfg.get("identityagent")
        if agent and agent not in ("none", "SSH_AUTH_SOCK", "$SSH_AUTH_SOCK"):
            self.agent = str(path_for(agent))
            self.paths.add(Path(self.agent))
        if "controlpath" in cfg and cfg["controlpath"] != "none":
            self.paths.add(path_for(cfg["controlpath"]))
        self.routes.add((host, number))
        self.routes.add((alias.split("@")[-1], number))
        for addr in socket.getaddrinfo(host, number, type=socket.SOCK_STREAM):
            self.routes.add((addr[4][0], number))
        for hop in cfg.get("proxyjump", "").split(","):
            if hop and hop != "none":
                name, sep, override = hop.partition(":")
                self.resolve(name, int(override) if sep else None)
        return cfg["target"]

    def custody(self):
        def paths(items):
            return sorted({str(p) for item in items for p in (item, item.resolve())})

        return {
            "paths": paths(self.paths),
            "configs": paths(self.configs),
            "routes": [{"host": h, "port": p} for h, p in sorted(self.routes)],
        }


def parse(args):
    require(
        isinstance(args, list)
        and all(isinstance(s, str) and "\x00" not in s for s in args),
        "invalid arguments",
    )
    options = iter(args)
    port = user = None
    subsystem = False
    for arg in options:
        if arg == "--":
            arg = next(options, "")
            break
        if not arg.startswith("-"):
            break
        if arg in ("-T", "-q", "-x", "-a", "-v", "-vv", "-vvv", "-C"):
            continue
        if arg == "-s":
            subsystem = True
            continue
        flag = arg[:2]
        value = arg[2:] or next(options, "")
        if flag == "-p":
            port = int(value)
            require(0 < port < 65536, "invalid port")
        elif flag == "-l":
            user = value
        elif (
            flag == "-F"
            and value in (str(CONFIG), "~/.ssh/config")
            or flag == "-o"
            and re.sub(r"[ =]+", "=", value.lower())
            in {
                "batchmode=yes",
                "forwardagent=no",
                "forwardx11=no",
                "forwardx11trusted=no",
                "permitlocalcommand=no",
                "clearallforwardings=yes",
                "requesttty=no",
                "remotecommand=none",
                "sendenv=git_protocol",
                "controlmaster=no",
                "controlpath=none",
                "serveraliveinterval=0",
            }
        ):
            pass
        else:
            raise ValueError(f"unsupported SSH option: {arg} {value}")
    else:
        raise ValueError("missing SSH destination")
    destination = f"{user}@{arg}" if user else arg
    require(DEST.fullmatch(destination), "invalid destination")
    command = " ".join(options)
    if subsystem:
        require(command == "sftp", "only SFTP is supported")
        command = ""
    else:
        require(command.strip(), "interactive SSH is not supported")
    return destination, port, command


def ssh(alias):
    masters = ROOT / "masters"
    masters.mkdir(mode=0o700, exist_ok=True)
    return [
        *SSH,
        "-T",
        "-x",
        "-a",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oUpdateHostKeys=no",
        "-oForwardAgent=no",
        "-oClearAllForwardings=yes",
        "-oPermitLocalCommand=no",
        "-oRemoteCommand=none",
        "-oPreferredAuthentications=publickey",
        "-oIdentitiesOnly=yes",
        "-oControlMaster=auto",
        "-oControlPersist=600",
        "-S",
        str(masters / "%C"),
        "--",
        alias,
    ]


def group_denies(pid, client, hosts, aliases, operation, home):
    files = []
    devices = []
    endpoints = set()
    for names, policy in hosts.items():
        if not set(names.split()).intersection(aliases):
            continue
        for path in policy.get("group_deny", []):
            if path.startswith("~/"):
                path = home + path[1:]
            command = "exec head -c 1048577 -- " + shlex.quote(path)
            raw = subprocess.check_output(
                [*client, command], stdin=subprocess.DEVNULL, timeout=12
            )
            require(len(raw) <= LIMIT, "group deny list too large")
            group = json.loads(raw)
            require(
                isinstance(group, dict)
                and group.keys() <= {"deny", "filesystem", "network", "resources"},
                "invalid group deny list",
            )
            kinds = group.get("deny", [])
            require(
                isinstance(kinds, list)
                and set(kinds) <= {"exec", "sftp"}
                and operation not in kinds,
                "operation denied by group policy",
            )
            net = group.get("network", {})
            require(
                isinstance(net, dict) and net.keys() <= {"direct"},
                "expected direct network rules",
            )
            for section in [
                group.get("filesystem", {}),
                net.get("direct", {}),
                group.get("resources", {}),
            ]:
                require(
                    isinstance(section, dict)
                    and section.keys() <= {"deny"}
                    and isinstance(section.get("deny", []), list),
                    "group policy must only deny",
                )
            for rule in group.get("resources", {}).get("deny", []):
                path = Path(rule["path"])
                require(
                    rule.keys() <= {"kind", "path", "access", "comment"}
                    and rule["kind"] == "device"
                    and path.is_relative_to("/dev")
                    and ".." not in path.parts
                    and "\0" not in str(path)
                    and rule["access"]
                    in ("open_read", "open_write", "open_read_write"),
                    "invalid group device rule",
                )
                devices.append((rule["path"], rule["access"].removeprefix("open_")))
            for rule in group.get("filesystem", {}).get("deny", []):
                require(
                    rule.keys() <= {"path", "access", "comment"}
                    and rule["access"]
                    in ("all", "read", "write", "read_write", "execute"),
                    "invalid group file rule",
                )
                target = Path(rule["path"])
                require(
                    (
                        target.is_absolute()
                        or target.parts[:1] == ("~",)
                        or rule["path"].startswith("./")
                    )
                    and ".." not in target.parts
                    and "\0" not in str(target),
                    "expected absolute, home-relative or workspace-relative group path",
                )
                files.append((rule["path"], rule["access"]))
            for rule in net.get("direct", {}).get("deny", []):
                require(
                    rule.keys() <= {"host", "port", "comment"}
                    and 0 < rule["port"] < 65536,
                    "invalid group endpoint",
                )
                host = rule["host"].lower().removesuffix(".")
                try:
                    host = str(ipaddress.ip_address(host))
                except ValueError:
                    require(
                        len(host) <= 253
                        and not host.split(".")[-1].isdigit()
                        and all(
                            re.fullmatch(r"(?!-)[a-z0-9_-]{1,63}(?<!-)", label)
                            for label in host.split(".")
                        ),
                        "invalid group hostname",
                    )
                endpoints.add((host, rule["port"]))
    if files or devices:
        require(
            decide(pid, aliases, operation, deny_paths=[p for p, _ in files + devices]),
            "invalid group paths or operation denied",
        )
    return files, devices, endpoints


def exact(stream, size):
    data = stream.read(size)
    while len(data) < size:
        rest = stream.read(size - len(data))
        require(rest, "truncated frame")
        data += rest
    return data


def framed(data):
    return struct.pack("!I", len(data)) + data


@functools.cache
def bootstrap():
    # Only package metadata goes into shell text. Command bytes follow the
    # verified helper's ready frame, never the upload or the login shell.
    cases = []
    helpers = {}
    for arch in ("x86_64", "aarch64"):
        binary = Path(__file__).with_name("remote-" + arch).read_bytes()
        helpers[arch[0].encode()] = binary
        cases.append(
            f"{arch}) digest={hashlib.sha256(binary).hexdigest()}; size={len(binary)};;"
        )
    script = r"""
set -eu
umask 077
arch=$(uname -m)
case "$arch" in
@cases@
*) echo "unsupported remote architecture: $arch" >&2; exit 125;;
esac
dir="$HOME/.agent-sandbox-remote"
test ! -L "$dir"
mkdir -p -- "$dir"
test "$(stat -c '%u:%a' -- "$dir")" = "$(id -u):700" || {
    echo "expected a private, user-owned helper directory: $dir" >&2
    exit 125
}
file="$dir/$arch-$digest"
verified() {
    test -f "$1" && test ! -L "$1" && test -x "$1" &&
        test "$(stat -c '%u:%a' -- "$1")" = "$(id -u):700" &&
        test "$(sha256sum < "$1")" = "$digest  -"
}
if ! verified "$file"; then
    tmp=$(mktemp "$dir/.upload.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    printf '%.1s' "$arch"
    head -c "$size" > "$tmp"
    chmod 700 "$tmp"
    verified "$tmp" || { echo "remote helper checksum mismatch" >&2; exit 125; }
    mv -fT -- "$tmp" "$file"
    trap - EXIT
fi
exec "$file" --v9
"""
    return "exec /bin/sh -c " + shlex.quote(
        script.replace("@cases@", "\n".join(cases))
    ), helpers


def start_helper(proc, helpers):
    marker = exact(proc.stdout, 1)
    if marker in helpers:
        write_all(proc.stdin, helpers[marker])
        marker = exact(proc.stdout, 1)
    require(marker == b"R", "invalid remote helper handshake")
    home = string(proc.stdout).decode()
    require(
        home.startswith("/") and "\0" not in home and ".." not in Path(home).parts,
        "invalid remote home",
    )
    return home


def write_all(stream, data):
    payload = memoryview(data)
    while payload:
        payload = payload[stream.write(payload) :]


def intercept_ports(hosts, aliases):
    ports = {80: b"H", 443: b"S"}
    for names, policy in hosts.items():
        if not set(names.split()).intersection(aliases):
            continue
        http = policy.get("network", {}).get("http", {})
        for rule in http.get("allow", []) + http.get("deny", []):
            if rule["url"].startswith("https://"):
                ports[rule["port"]] = b"S"
            else:
                ports.setdefault(rule["port"], b"H")
    return ports


def write_frames(proc, frames):
    # Drain SSH output independently: two full pipes must not deadlock a
    # simultaneous upload and download. Each stream has one frame of credit.
    try:
        while (item := frames.get()) is not None:
            write_all(proc.stdin, item)
    except OSError:
        proc.kill()


def run_remote(channel, pid, fds, aliases, command, hosts, target):
    operation = "exec" if command else "sftp"
    require(decide(pid, aliases, operation), "operation denied by remote host policy")
    client = ssh(aliases[0])
    dns = {}
    flows = {}
    streams = {}
    ports = intercept_ports(hosts, aliases)
    ca = remote_proxy.Authority()

    def refresh():
        nonlocal hosts, aliases, ports, files, devices, endpoints
        current = rpc(pid, "remote_policy")["remote_hosts"]
        if current == hosts:
            return
        if current.keys() != hosts.keys():
            aliases = sorted(Inventory(current).targets.get(target, ()))
            require(aliases, "SSH target removed from policy")
        hosts = current
        ports = intercept_ports(hosts, aliases)
        files, devices, endpoints = group_denies(
            pid, client, hosts, aliases, operation, home
        )

    def observe(packet):
        now = time.monotonic()
        for item in rpc(pid, "remote_dns", packet=list(packet))["mappings"]:
            ip = item["ip"]
            if ip not in dns and len(dns) >= 4096:
                dns.pop(next(iter(dns)))
            names = dns.setdefault(ip, {})
            names[item["hostname"]] = now + min(item["ttl"], 600)
            if len(names) > 8:
                names.pop(next(iter(names)))

    def observed(host):
        now = time.monotonic()
        return [name for name, expiry in dns.get(host, {}).items() if expiry > now]

    def check(kind, target):
        deny_paths = []
        if kind == b"q":
            flow = flows[int(target)]
            if any(
                (value, flow.port) in endpoints for value in [flow.host, *flow.names]
            ):
                return False
            access = flow.access
            if access["kind"] == "connect" and flow.port in ports:
                return False
        elif kind in (b"c", b"t", b"u"):
            host, port = target.split(" ")
            names = observed(host)
            if any((value, int(port)) in endpoints for value in [host, *names]):
                return False
            access = {
                "kind": "connect",
                "host": host,
                "port": int(port),
                "names": names,
            }
            if kind == b"c":
                # Refuse known denies at connect. Neither an allow nor a miss
                # authorizes upstream traffic before protocol classification.
                reply = rpc(
                    pid,
                    "remote_check",
                    destinations=aliases,
                    operation=operation,
                    access=access,
                    probe=True,
                )
                return (
                    reply["result"] == "remote_decision"
                    and reply["allowed"] is not False
                )
        else:
            # Existing explicit execution denies remain restrictive. An
            # execute-only allow must never grant a file read.
            if kind == b"l":
                deny_paths.extend(
                    rule["path"]
                    for names, policy in hosts.items()
                    if set(names.split()).intersection(aliases)
                    for rule in policy.get("filesystem", {}).get("deny", [])
                    if rule["access"] == "execute"
                )
            mode = {b"r": "read", b"w": "write", b"b": "read_write", b"l": "read"}[
                kind.lower()
            ]
            device = kind in (b"R", b"W", b"B")
            # Let policyd use the same matcher for group and local patterns.
            deny_paths.extend(
                base
                for base, rights in (files + devices if device else files)
                if (
                    rights in ("all", "read_write", mode)
                    or kind == b"l"
                    and rights == "execute"
                    or mode == "read_write"
                    and rights in ("read", "write")
                )
            )
            access = {
                "kind": "device" if device else "file",
                "path": target,
                "home": home,
                "access": "open_" + mode if device else mode,
            }

        def freeze():
            send(b"f")
            require(exact(proc.stdout, 1) == b"f", "remote freeze failed")
            details = string(proc.stdout)
            if access["kind"] == "connect":
                program, _, hint = details.partition(b"\0")
                access["review"] = {
                    "protocol": "udp" if kind == b"u" else "tcp",
                    "program": program.decode(errors="replace"),
                    "hosts_name": hint.decode(errors="replace")
                    .lower()
                    .removesuffix(".")
                    or None,
                }

        return decide(pid, aliases, operation, access, freeze, deny_paths)

    remote, helpers = bootstrap()
    with subprocess.Popen(
        [*client, remote],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=fds[2],
        bufsize=0,
    ) as proc:
        frames = queue.SimpleQueue()
        writer = threading.Thread(target=write_frames, args=(proc, frames), daemon=True)
        writer.start()

        def send(kind, data=b""):
            frames.put(kind + framed(data))

        credit = False
        try:
            home = start_helper(proc, helpers)
            files, devices, endpoints = group_denies(
                pid, client, hosts, aliases, operation, home
            )
            send(b"T", ca.pem)
            if command and os.environ.get("AGENT_SANDBOX_REMOTE_PAUSE_CLOCK") == "1":
                send(b"P")
            send(b"C" if command else b"S", command.encode())
            while True:
                reads = [channel, proc.stdout]
                if credit:
                    reads.append(fds[0])
                writes = []
                remote_proxy.poll(flows, streams, reads, writes)
                ready, writable, _ = select.select(reads, writes, [])
                remote_proxy.pump(flows, streams, ready, writable)
                if channel in ready:
                    sig = channel.recv(1)
                    require(sig, "front disconnected")
                    send(b"s", sig)
                if fds[0] in ready:
                    send(b"d", os.read(fds[0], 4096))
                    credit = False
                if proc.stdout in ready:
                    kind = proc.stdout.read(1)
                    if not kind:
                        return proc.wait()
                    length = int.from_bytes(exact(proc.stdout, 4), "big")
                    require(length <= 32768, "invalid supervisor frame")
                    data = exact(proc.stdout, length)
                    if kind == b"i":
                        credit = True
                    elif kind == b"D":
                        observe(data)
                    elif kind == b"v":
                        host, port = data[2:].decode().split()
                        names = observed(host)
                        if any(
                            (value, int(port)) in endpoints for value in [host, *names]
                        ):
                            send(b"z", data[:1])
                        elif data[1:2] == b"D":
                            flows[data[0]] = remote_proxy.Dns(send, observe, data[0])
                        else:
                            flows[data[0]] = remote_proxy.Flow(
                                send, streams, data, ca, names
                            )
                    elif kind == b"z":
                        del streams[data[0]]
                    elif kind in (b"x", b"a", b"j", b"e"):
                        flow = flows.get(data[0] & ~1)
                        if isinstance(flow, remote_proxy.Dns):
                            flow.receive(kind, data)
                            if flow.closed:
                                del flows[flow.id]
                        elif (stream := streams.get(data[0])) is not None:
                            if kind == b"e":
                                stream.close()
                            elif kind == b"x":
                                stream.pending = data[1:]
                            else:
                                stream.ready = True
                    elif kind == b"q":
                        refresh()
                        flow = flows.get(int(data))
                        allowed = flow is not None and check(kind, data.decode())
                        send(b"+" if allowed else b"-")
                        if flow is not None:
                            flow.advance(allowed)
                    elif kind == b"o":
                        while data:
                            data = data[os.write(fds[1], data) :]
                    else:
                        refresh()
                        if kind in (b"c", b"u"):
                            host, port = data.decode().split()
                            protocol = ports.get(int(port))
                            if kind == b"c":
                                if not check(kind, data.decode()):
                                    send(b"-")
                                    continue
                                protocol = b"P" if protocol else b"A"
                            if protocol:
                                send(protocol)
                                continue
                        send(b"+" if check(kind, data.decode()) else b"-")
        finally:
            for flow in flows.values():
                if isinstance(flow, remote_proxy.Flow):
                    flow.close()
            frames.put(None)
            if proc.poll() is None:
                proc.kill()
            writer.join()


def string(stream):
    size = int.from_bytes(exact(stream, 4), "big")
    require(size <= LIMIT, "oversize SSH agent string")
    return exact(stream, size)


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip(
        "="
    )


def signature(data, key):
    if data.startswith(b"SSHSIG"):
        fields = io.BytesIO(data[6:])
        namespace = string(fields).decode()
        require(namespace and not string(fields), "invalid SSHSIG namespace")
        alg = string(fields)
        require(
            alg in (b"sha256", b"sha512")
            and len(string(fields)) == int(alg[3:]) // 8
            and not fields.read(1),
            "invalid SSHSIG hash",
        )
        return namespace
    fields = io.BytesIO(data)
    require(
        len(string(fields)) in (20, 32, 48, 64)
        and fields.read(1) == b"2"
        and string(fields)
        and string(fields) == b"ssh-connection"
        and string(fields) == b"publickey"
        and fields.read(1) == b"\1"
        and string(fields)
        and string(fields) == key
        and not fields.read(1),
        "not an SSH authentication signature",
    )
    return None


def agent_request(agent, packet):
    with socket.socket(socket.AF_UNIX) as upstream:
        upstream.connect(agent)
        upstream.sendall(framed(packet))
        return string(upstream.makefile("rb"))


def visible_keys(inventory):
    if not inventory.agent:
        return {}
    fields = io.BytesIO(agent_request(inventory.agent, b"\x0b"))
    require(fields.read(1) == b"\x0c", "bad identity response")
    keys = {}
    for _ in range(int.from_bytes(exact(fields, 4), "big")):
        key, comment = string(fields), string(fields)
        algorithm = string(io.BytesIO(key))
        if b"-cert-" not in algorithm and fingerprint(key) not in inventory.keys:
            keys[key] = comment
    return keys


def filter_agent(channel, pid, first):

    source = channel.makefile("rb")
    while True:
        header = first + source.read(4 - len(first))
        first = b""
        if not header:
            return
        size = int.from_bytes(header, "big")
        require(len(header) == 4 and 0 < size <= LIMIT, "invalid agent packet")
        packet = exact(source, size)
        inventory = Inventory(rpc(pid, "remote_policy")["remote_hosts"])
        answer = b"\x05"
        if packet == b"\x0b":
            keys = visible_keys(inventory)
            answer = (
                b"\x0c"
                + struct.pack("!I", len(keys))
                + b"".join(
                    framed(key) + framed(comment) for key, comment in keys.items()
                )
            )
        elif packet[0] == 13:
            fields = io.BytesIO(packet[1:])
            key = string(fields)
            namespace = signature(string(fields), key)
            require(len(fields.read()) == 4, "invalid sign request")
            use = {"fingerprint": fingerprint(key), "namespace": namespace}
            if key in visible_keys(inventory) and decide(
                pid, [], None, {"kind": "key", "key": use}
            ):
                answer = agent_request(inventory.agent, packet)
        channel.sendall(framed(answer))


def handle(channel, role):
    with channel, contextlib.ExitStack() as stack:
        uid = None
        try:
            # connect(2) is emulated by the syscall broker. Attribute the writer
            # from the first message, not the process that connected the socket.
            marker, anc, flags, _ = channel.recvmsg(
                1, 2 * socket.CMSG_SPACE(12), socket.MSG_CMSG_CLOEXEC
            )
            fds = array.array("i")
            for level, kind, data in anc:
                if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS:
                    pid, uid, _ = struct.unpack("3i", data)
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds.frombytes(data)
            for fd in fds:
                stack.callback(os.close, fd)
            require(
                marker and uid is not None and not flags & socket.MSG_CTRUNC,
                "missing credentials",
            )
            if uid == 0 and role == "remote":
                names = json.loads(marker + channel.makefile("rb").readline(LIMIT))
                channel.sendall(json.dumps(Inventory(names).custody()).encode())
                return
            require(uid == os.getuid() and pid > 0, "wrong peer")
            pidfd = os.pidfd_open(pid)
            stack.callback(os.close, pidfd)
            if role == "agent":
                return filter_agent(channel, pid, marker)
            require(marker == b"F" and len(fds) == 3, "expected three descriptors")
            args = json.loads(channel.makefile("rb", buffering=0).readline(131072))
            hosts = rpc(pid, "remote_policy")["remote_hosts"]
            inventory = Inventory(hosts)
            destination, port, command = parse(args)
            target = config(destination, port)["target"]
            aliases = sorted(inventory.targets.get(target, ()))
            require(not select.select([pidfd], [], [], 0)[0], "front exited")
            result = (
                run_remote(channel, pid, fds, aliases, command, hosts, target)
                if aliases
                else "local"
            )
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            subprocess.SubprocessError,
        ) as error:
            print(f"SSH broker: {error}", file=sys.stderr)
            if role == "agent" or uid == 0:
                return
            result = str(error)
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            channel.sendall(json.dumps(result).encode() + b"\n")


def main():
    require(
        int(os.environ["LISTEN_PID"]) == os.getpid()
        and int(os.environ["LISTEN_FDS"]) == 2,
        "socket activation required",
    )
    sockets = {
        socket.socket(fileno=fd): name
        for fd, name in enumerate(os.environ["LISTEN_FDNAMES"].split(":"), 3)
    }
    require(set(sockets.values()) == {"remote", "agent"}, "unexpected socket names")
    while True:
        for server in select.select(list(sockets), [], [])[0]:
            channel, _ = server.accept()
            threading.Thread(
                target=handle, args=(channel, sockets[server]), daemon=True
            ).start()


if __name__ == "__main__":
    main()
