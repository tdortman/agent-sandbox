"""Run with REMOTE_HELPER pointing at the built agent-sandbox-remote."""

import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import broker
import remote_proxy


class Proxy(unittest.TestCase):
    def test_fragmented_and_coalesced_tcp_dns_replies(self):
        seen = []
        frames = []
        flow = remote_proxy.Dns(lambda *args: frames.append(args), seen.append, 0)
        flow.receive(b"j", b"\x01")
        packet = bytes.fromhex(
            "01028180000100010000000001610000010001c00c000100010000003c000401020304"
        )
        wire = len(packet).to_bytes(2, "big") + packet
        for chunk in [wire[:1], wire[1:9], wire[9:] + wire]:
            flow.receive(b"x", b"\x01" + chunk)
            flow.receive(b"a", b"\x00")
        self.assertEqual(seen, [packet, packet])
        self.assertEqual(
            b"".join(data[1:] for kind, data in frames if kind == b"x"), wire * 2
        )


class Remote(unittest.TestCase):
    def run_command(self, command, decide, stdin=b"", pause=False):
        output = bytearray()
        helper = os.environ["REMOTE_HELPER"]
        proc = subprocess.Popen(
            [helper, "--v9"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env={"HOME": self.login_home, "PATH": os.environ["PATH"], "LC_ALL": "C"},
        )
        try:
            with proc.stdin, proc.stdout:
                self.assertEqual(broker.start_helper(proc, {}), str(self.root))
                if pause:
                    proc.stdin.write(b"P" + broker.framed(b""))
                proc.stdin.write(b"C" + broker.framed(command.encode()))
                proc.stdin.flush()
                while kind := proc.stdout.read(1):
                    data = broker.string(proc.stdout)
                    if kind == b"o":
                        output.extend(data)
                        continue
                    if kind == b"i":
                        answer = b"d" + broker.framed(stdin[:4096])
                        stdin = stdin[4096:]
                    else:
                        if kind in (b"c", b"u") or data.startswith(
                            os.fsencode(self.root)
                        ):
                            proc.stdin.write(b"f" + broker.framed(b""))
                            proc.stdin.flush()
                            self.assertEqual(proc.stdout.read(1), b"f")
                            details = broker.string(proc.stdout)
                            if kind in (b"c", b"u"):
                                self.assertEqual(
                                    details.split(b"\0")[0],
                                    os.fsencode(Path("/proc/self/exe").resolve().name),
                                )
                            else:
                                self.assertEqual(details, b"")
                        answer = (
                            b"+" if decide(kind, data.decode()) else b"-"
                        ) + broker.framed(b"")
                    proc.stdin.write(answer)
                    proc.stdin.flush()
            self.assertEqual(proc.wait(timeout=5), 0, command)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        return output

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.login_home = self.root / "login-home"
        self.login_home.symlink_to(self.root)

    def test_login_home_is_resolved_before_the_command_can_change_it(self):
        private = self.root / ".ssh"
        private.mkdir()
        (private / "config").write_text("private")
        command = f"HOME=/tmp; ! cat {self.login_home}/.ssh/config"
        self.assertEqual(self.run_command(command, lambda *_: True), b"")

    def test_open_create_rename_and_denied_truncation(self):
        source = self.root / "source"
        blocked = self.root / "private"
        alias = self.root / "link"
        created = self.root / "created"
        dest = self.root / "dest"
        source.write_text("before")
        blocked.write_text("secret")
        alias.symlink_to(blocked)
        seen = []

        def decide(kind, path):
            if Path(path).is_relative_to(self.root):
                seen.append((kind, path))
                if path == str(source):
                    # Swapping the pathname while the open waits cannot swap its inode.
                    source.rename(self.root / "old")
                    source.symlink_to(blocked)
                if path == str(blocked):
                    return False
            return True

        script = f"cat {source} && printf result > {created} && mv {created} {dest} && ! cat {alias} && ! echo lost > {blocked}"
        self.assertEqual(self.run_command(script, decide), b"before")
        self.assertEqual(blocked.read_text(), "secret")
        self.assertEqual(dest.read_text(), "result")
        self.assertIn((b"r", str(blocked)), seen)
        self.assertIn((b"w", str(blocked)), seen)
        self.assertIn((b"w", str(created)), seen)
        self.assertIn((b"w", str(dest)), seen)

    def test_workspace_execution_checks_the_file_and_follows_symlinks(self):
        work = self.root / "work"
        work.mkdir()
        blocked = self.root / "blocked"
        blocked.mkdir()
        for directory in (work, blocked):
            shutil.copy(shutil.which("echo"), directory / "echo")
        (work / "alias").mkdir()
        (work / "alias/echo").symlink_to(blocked / "echo")
        cmd = f"! {blocked}/echo bad && ! {work}/alias/echo bad && {work}/echo success"
        self.assertEqual(
            self.run_command(
                cmd, lambda _, path: not Path(path).is_relative_to(blocked)
            ),
            b"success\n",
        )

    def test_replacing_an_approved_executable_cannot_run_a_denied_image(self):
        image = self.root / "echo"
        private = self.root / "private"
        shutil.copy(shutil.which("true"), image)
        shutil.copy(shutil.which("echo"), private)

        def decide(kind, path):
            if kind == b"l" and path == str(image):
                image.unlink()
                image.symlink_to(private)
            return path != str(private)

        self.assertEqual(
            self.run_command(f"! {image} secret && echo refused", decide), b"refused\n"
        )

    def test_scripts_and_anonymous_executables(self):
        script = self.root / "script"
        script.write_text("#!/bin/sh\necho script\n")
        script.chmod(0o700)
        code = f"""
import os
fd = os.memfd_create('built')
with open({shutil.which("echo")!r}, 'rb') as binary:
    os.write(fd, binary.read())
os.execve(fd, ['echo', 'anonymous'], os.environ)
"""
        cmd = f"{script} && " + shlex.join([sys.executable, "-I", "-c", code])
        self.assertEqual(self.run_command(cmd, lambda *_: True), b"script\nanonymous\n")

    def test_build_output_metadata_and_symlinks_stay_under_policy(self):
        output = self.root / "lib.so.1"
        private = self.root / "private"
        output.write_bytes(b"abcdef")
        private.write_bytes(b"secret")
        script = f"""
import os
os.chdir({str(self.root)!r})
os.symlink('lib.so.1', 'temporary')
os.replace('temporary', 'lib.so')
os.truncate('lib.so', 3)
os.utime('lib.so', (123, 123))
os.chmod('lib.so', 0o400)
for operation in [lambda: os.symlink('private', 'leak'), lambda: os.utime('private', (1, 1)),
                  lambda: os.truncate('private', 0), lambda: os.chmod('lib.so', 0o666)]:
    try:
        operation()
    except PermissionError:
        continue
    raise AssertionError('forbidden output mutation')
"""
        self.run_command(
            shlex.join([sys.executable, "-I", "-c", script]),
            lambda _, path: path != str(private),
        )
        self.assertEqual((self.root / "lib.so").read_bytes(), b"abc")
        self.assertEqual(output.stat().st_mtime, 123)
        self.assertEqual(output.stat().st_mode & 0o777, 0o400)
        self.assertEqual(private.read_bytes(), b"secret")
        self.assertFalse((self.root / "leak").is_symlink())

    def test_approved_outputs_can_gain_execute_but_not_write_permissions(self):
        output = self.root / "echo"
        shutil.copyfile(shutil.which("echo"), output)
        output.chmod(0o600)
        cmd = f"! chmod 777 {output} && ! chmod 4700 {output} && chmod 700 {output} && {output} linked"
        self.assertEqual(self.run_command(cmd, lambda *_: True), b"linked\n")
        self.assertEqual(output.stat().st_mode & 0o7777, 0o700)
        self.run_command(f"! chmod 600 {output}", lambda kind, _: kind != b"w")
        self.assertEqual(output.stat().st_mode & 0o7777, 0o700)

    def test_process_maps_are_scoped_to_the_reader(self):
        script = """
import os
with open('/proc/self/maps') as maps:
    assert os.path.realpath('/proc/self/exe') in maps.read()
for path, flags in [('/proc/self/maps', os.O_WRONLY), ('/proc/self/mem', os.O_RDONLY),
                    (f'/proc/{os.getppid()}/maps', os.O_RDONLY)]:
    try:
        os.open(path, flags)
    except PermissionError:
        continue
    raise AssertionError(path)
print('own maps only')
"""
        cmd = shlex.join([sys.executable, "-I", "-c", script])
        self.assertEqual(self.run_command(cmd, lambda *_: True), b"own maps only\n")
        self.assertEqual(
            self.run_command(
                "! cat /proc/self/maps && echo denied",
                lambda _, path: path != "/proc/self/maps",
            ),
            b"denied\n",
        )

    def test_real_tcp_and_udp(self):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            tcp.listen()
            udp.bind(("127.0.0.1", 0))
            tcp.settimeout(2)
            udp.settimeout(2)
            t = tcp.getsockname()[1]
            u = udp.getsockname()[1]
            script = f"""
import socket
for kind,port in [(socket.SOCK_STREAM,{t}),(socket.SOCK_DGRAM,{u})]:
    for i in range(2):
        with socket.socket(type=kind) as sock:
            try:
                if kind==socket.SOCK_STREAM:
                    sock.connect(('127.0.0.1',port))
                    sock.sendall(b'ok')
                else:
                    sock.sendto(b'ok',('127.0.0.1',port))
            except PermissionError:
                assert i==0
            else:
                assert i==1
print('done')
"""
            flows = []

            def decide(kind, target):
                if kind not in (b"c", b"u"):
                    return True
                flows.append((kind, target))
                return len(flows) % 2 == 0

            cmd = shlex.join([sys.executable, "-I", "-c", script])
            self.assertEqual(self.run_command(cmd, decide), b"done\n")
            self.assertEqual(
                flows, [(b"c", f"127.0.0.1 {t}")] * 2 + [(b"u", f"127.0.0.1 {u}")] * 2
            )
            with tcp.accept()[0] as peer:
                self.assertEqual(peer.recv(10), b"ok")
            self.assertEqual(udp.recv(10), b"ok")

    def test_remote_clocks_exclude_approval_only_when_enabled(self):
        path = self.root / "wait"
        path.touch()

        def decide(_, target):
            if target == str(path):
                time.sleep(0.18)
            return True

        script = f"""
import time
wall = time.time()
boot = time.clock_gettime(time.CLOCK_BOOTTIME)
mono = time.monotonic()
open({str(path)!r}).close()
elapsed = time.time() - wall
print(elapsed - (time.monotonic() - mono), elapsed - (time.clock_gettime(time.CLOCK_BOOTTIME) - boot))
before = time.monotonic()
time.sleep(0.04)
assert time.monotonic() - before > 0.035
"""
        command = shlex.join([sys.executable, "-I", "-c", script])
        for enabled in (False, True):
            result = self.run_command(command, decide, pause=enabled)
            for delta in map(float, result.split()):
                self.assertEqual(delta > 0.14, enabled)

    def test_binary_streams(self):
        data = bytes(range(256)) * 1024
        self.assertEqual(
            self.run_command(shutil.which("cat"), lambda *_: True, data), data
        )

    def test_front_options(self):
        self.assertEqual(
            broker.parse(["-T", "-p", "22", "example", "cat", "file"]),
            ("example", 22, "cat file"),
        )
        self.assertEqual(
            broker.parse(
                [
                    "-x",
                    "-oPermitLocalCommand=no",
                    "-oClearAllForwardings=yes",
                    "-s",
                    "--",
                    "example",
                    "sftp",
                ]
            ),
            ("example", None, ""),
        )
        for args in [
            ["-A", "example", "true"],
            ["-t", "example", "true"],
            ["-oProxyCommand=cat", "example", "true"],
            ["-L", "8080:host:80", "example"],
            ["example"],
        ]:
            with self.assertRaises(ValueError):
                broker.parse(args)


if __name__ == "__main__":
    unittest.main()
