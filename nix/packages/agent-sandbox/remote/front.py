"""Unprivileged SSH front. The broker parses the original arguments independently."""

import array
import json
import os
import signal
import socket
import sys


def main():
    tool, openssh, front, *args = sys.argv[1:]
    client = os.path.join(openssh, tool)
    if tool in ("scp", "sftp"):
        os.execv(client, [client, "-S", front, *args])
    with socket.socket(socket.AF_UNIX) as channel:
        channel.connect(f"/run/user/{os.getuid()}/agent-sandbox-ssh/remote.sock")
        rights = array.array("i", [0, 1, 2])
        channel.sendmsg([b"F"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
        channel.sendall(json.dumps(args).encode() + b"\n")
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, lambda number, _: channel.sendall(bytes([number])))
        response = json.loads(channel.makefile("rb").readline(65536))
        if response == "local":
            os.execv(client, [client, *args])
        if isinstance(response, int):
            return response
        print(f"ssh: {response}", file=sys.stderr)
        return 255


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError) as exc:
        sys.exit(f"ssh: remote host broker: {exc}")
