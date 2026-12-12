"""Relay credit-controlled SSH frames to the local proxy's connected sockets."""

import contextlib
import datetime
import json
import os
import socket
import subprocess
from collections import deque

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class Authority:
    def __init__(self):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "SSH session")])
        now = datetime.datetime.now(datetime.UTC)
        self.pem = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    False, False, False, False, False, True, True, False, False
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
        )
        self.key = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()


class Dns:
    def __init__(self, send, observe, ident):
        self.send = send
        self.observe = observe
        self.id = ident
        self.buffer = bytearray()
        self.pending = None
        self.connected = self.closed = False
        send(b"j", bytes([ident + 1]))

    def receive(self, kind, data):
        other = bytes([data[0] ^ 1])
        if kind == b"j":
            self.connected = True
            if self.pending:
                self.send(b"x", self.pending)
                self.pending = None
        elif kind == b"a":
            self.send(b"a", other)
        elif kind == b"e" or len(data) == 1:
            self.send(b"z", bytes([self.id]))
            self.closed = True
        elif not self.connected:
            self.pending = other + data[1:]
        else:
            if data[0] & 1:
                self.buffer.extend(data[1:])
                while len(self.buffer) >= 2:
                    size = int.from_bytes(self.buffer[:2], "big")
                    if len(self.buffer) < size + 2:
                        break
                    packet = self.buffer[2 : size + 2]
                    del self.buffer[: size + 2]
                    if size >= 12 and packet[2] & 0x82 == 0x80 and not packet[3] & 15:
                        self.observe(packet)
            self.send(b"x", other + data[1:])


class Stream:
    def __init__(self, ident, flow, sock=None):
        self.id = ident
        self.flow = flow
        self.sock = sock
        self.ready = ident == flow.id
        self.pending = None

    def emit(self, kind, payload=b""):
        self.flow.send(kind, bytes([self.id]) + payload)

    def flush(self):
        if self.pending:
            count = self.sock.send(self.pending)
            self.pending = self.pending[count:]
            if not self.pending:
                self.pending = None
                self.emit(b"a")
        else:
            self.sock.shutdown(socket.SHUT_WR)
            self.pending = None

    def read(self):
        data = self.sock.recv(16384)
        if data:
            self.ready = False
            self.emit(b"x", data)
        elif self.id >= 64 and self.flow.raw:
            # A request can end with FIN while the response is still in flight.
            self.ready = False
            self.emit(b"x")
        else:
            self.close()

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None
        if self.id < 64:
            self.flow.close()
        else:
            # Do not reuse the slot until the supervisor has drained old frames.
            self.emit(b"z")
            self.flow.streams[self.id] = None


class Flow:
    def __init__(self, send, streams, data, ca, names):
        self.send = send
        self.streams = streams
        self.id = data[0]
        self.udp = data[1:2] == b"Q"
        self.raw = False
        self.host, port = data[2:].decode().split()
        self.port = int(port)
        self.names = names
        self.closed = False
        self.dialing = False
        self.reviews = deque()
        self.control, worker = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with worker:
            self.proc = subprocess.Popen(
                [os.environ["AGENT_SANDBOX_REMOTE_PROXY"], "--remote"],
                stdin=worker,
                env={**os.environ, "TOKIO_WORKER_THREADS": "1"},
            )
        address = f"[{self.host}]" if ":" in self.host else self.host
        self.control.send(
            json.dumps(
                {
                    "destination": f"{address}:{port}",
                    "protocol": chr(data[1]),
                    "certificate": ca.pem.decode(),
                    "key": ca.key,
                }
            ).encode()
        )
        streams[self.id] = Stream(self.id, self)

    def dispatch(self):
        packet, fds, flags, _ = socket.recv_fds(
            self.control, 131072, 1, socket.MSG_CMSG_CLOEXEC
        )
        if not packet:
            self.control.close()
            self.control = None
            # Drain the final TCP response, including frames waiting for credit.
            if self.udp or not self.streams[self.id].sock:
                self.close()
            return
        if len(fds) != 1 or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            for fd in fds:
                os.close(fd)
            raise ValueError("invalid proxy message")
        sock = socket.socket(fileno=fds[0])
        sock.setblocking(False)
        if packet == b"d":
            self.streams[self.id].sock = sock
        elif packet == b"j":
            if self.udp:
                # QUIC creates its endpoint before the first approved request.
                self.streams[self.id + 1] = Stream(self.id + 1, self, sock)
            else:
                ident = next((i for i in range(64, 128) if i not in self.streams), None)
                if ident is None:
                    sock.close()
                    return
                stream = self.streams[ident] = Stream(ident, self, sock)
                stream.emit(b"j", bytes([self.id]))
        elif packet[:1] == b"q":
            request = json.loads(packet[1:])
            self.raw = request is None
            self.reviews.append((sock, request))
            if len(self.reviews) == 1:
                self.send(b"q", bytes([self.id]))
        else:
            sock.close()
            raise ValueError("unknown proxy operation")

    @property
    def access(self):
        if self.reviews[0][1] is None:
            return {
                "kind": "connect",
                "host": self.host,
                "port": self.port,
                "names": self.names,
            }
        return {
            "kind": "http",
            "request": self.reviews[0][1],
            "ip": self.host,
            "names": self.names,
        }

    def advance(self, allowed):
        sock, _ = self.reviews.popleft()
        with sock, contextlib.suppress(BrokenPipeError, ConnectionResetError):
            sock.send(b"+" if allowed else b"-")
        if allowed and self.udp and not self.dialing:
            self.dialing = True
            self.streams[self.id + 1].emit(b"j")
        if self.reviews:
            self.send(b"q", bytes([self.id]))

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.control:
            self.control.close()
            self.control = None
        for sock, _ in self.reviews:
            sock.close()
        for ident, stream in list(self.streams.items()):
            if stream and stream.flow is self:
                if ident >= 64:
                    stream.close()
                else:
                    if stream.sock:
                        stream.sock.close()
                    del self.streams[ident]
        self.send(b"z", bytes([self.id]))
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()


def poll(flows, streams, reads, writes):
    for flow in flows.values():
        if isinstance(flow, Flow) and flow.control:
            reads.append(flow.control)
    for stream in streams.values():
        if stream and stream.sock:
            if stream.ready:
                reads.append(stream.sock)
            if stream.pending is not None:
                writes.append(stream.sock)


def pump(flows, streams, readable, writable):
    for flow in list(flows.values()):
        if isinstance(flow, Flow) and flow.control in readable:
            flow.dispatch()
    for stream in list(streams.values()):
        if stream and stream.sock:
            try:
                if stream.sock in writable:
                    stream.flush()
                if stream.sock in readable:
                    stream.read()
            except BlockingIOError:
                continue
            except (BrokenPipeError, ConnectionResetError, ConnectionRefusedError):
                stream.close()
    for ident, flow in list(flows.items()):
        if flow.closed:
            del flows[ident]
