{
  lib,
  pkgs,
  inputs,
  ...
}:
let
  benchmark = pkgs.writeText "benchmark.c" ''
    #include <arpa/inet.h>
    #include <errno.h>
    #include <fcntl.h>
    #include <stdio.h>
    int main(void) {
      if (open("/tmp/remote-deny", O_RDONLY) != -1 || errno != EACCES) return 1;
      int fd = socket(AF_INET, SOCK_STREAM, 0);
      struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(19124),
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      if (fd < 0 || connect(fd, (void*)&addr, sizeof addr) != -1 || errno != EACCES) return 2;
      puts("benchmark ran");
      return 0;
    }
  '';
  curl = lib.getExe (pkgs.curl.override { http3Support = true; });
  e2e = import ../e2e/common.nix { inherit inputs lib pkgs; };
  probe = pkgs.writeText "remote-probe.py" ''
    import fcntl
    import http.client
    import os
    import signal
    import socket
    import ssl
    import subprocess
    import sys
    import time
    from pathlib import Path
    sys.path.insert(0, '${python}/${pkgs.python3.sitePackages}')
    import h2.connection
    import h2.events
    heartbeat = os.open('/tmp/heartbeat', os.O_WRONLY | os.O_CREAT, 0o600)
    sibling = os.fork()
    if not sibling:
        while True:
            os.write(heartbeat, b'.')
            time.sleep(0.01)
    while os.fstat(heartbeat).st_size == 0:
        time.sleep(0.01)
    wall = time.time()
    mono = time.monotonic()
    with open('/dev/zero', 'rb') as device:
        assert device.read(1) == b'\0'
    assert time.time() - wall - (time.monotonic() - mono) >= 0.15, 'approval counted against command clocks'
    with open('/dev/urandom', 'rb') as device:
        assert len(device.read(1)) == 1
    with open('/dev/ptmx', 'r+b', buffering=0) as device:
        assert len(fcntl.ioctl(device, 0x80045430, bytes(4))) == 4
    try:
        os.open('/dev/full', os.O_RDWR)
    except PermissionError:
        pass
    else:
        raise AssertionError('device deny lost to filesystem allow')
    home = Path.home()
    assert home == Path('${remoteHome}')
    assert (home / 'remote-read').read_text() == 'approved'
    assert (home / 'remote-read').read_text() == 'approved'
    assert (home / 'build/input').read_text() == 'input'
    assert (home / 'build/shared').read_text() == 'shared'
    assert os.path.realpath('/proc/self/exe') in Path('/proc/self/maps').read_text()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as uvm:
        name = f'\0cuda-uvmfd-{os.stat("/proc/self/ns/pid").st_ino}-{os.getpid()}\0'
        uvm.bind(name)
        uvm.listen(128)
        assert uvm.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
        assert uvm.getsockname() != name and not os.path.exists(uvm.getsockname())
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as ipc, socket.socket() as tcp:
        for action in [lambda: ipc.bind('\0other'), lambda: ipc.connect(name),
                       lambda: tcp.bind(('127.0.0.1', 0)), tcp.listen]:
            try:
                action()
            except PermissionError:
                continue
            raise AssertionError('unexpected host socket access')
    for path in ['/tmp/remote-deny', '/tmp/remote-group']:
        try:
            Path(path).read_bytes()
        except PermissionError:
            continue
        raise AssertionError(path)
    for host in ['127.0.0.4', '127.0.0.5', 'echo.remote.test']:
        addr = socket.getaddrinfo(host, 19123, socket.AF_INET, socket.SOCK_STREAM)[0][4]
        with socket.create_connection(addr) as sock:
            sock.sendall(b'allowed')
            assert sock.recv(7) == b'allowed'
    query = bytes.fromhex('beef01000001000000000000') + b'\x0ah3-allowed\x04test\x00\x00\x01\x00\x01'
    with socket.create_connection(('127.0.0.1', 53)) as sock:
        packet = len(query).to_bytes(2, 'big') + query
        sock.sendall(packet[:1])
        sock.sendall(packet[1:])
        with sock.makefile('rb') as answers:
            answer = answers.read(int.from_bytes(answers.read(2), 'big'))
            assert answer[-4:] == socket.inet_aton('127.0.0.3')
    with socket.create_connection(('127.0.0.3', 19123)) as sock:
        sock.sendall(b'tcpdns')
        assert sock.recv(6) == b'tcpdns'
    # No HTTP rule declares this port. Its first request must ask about the URL.
    with socket.create_connection(('127.0.0.3', 18080)) as conn:
        conn.sendall(b'GE')
        time.sleep(0.02)
        conn.sendall(b'T /allowed HTTP/1.1\r\nHost: h3-allowed.test:18080\r\n\r\n')
        response = http.client.HTTPResponse(conn)
        response.begin()
        assert response.status == 200 and response.read() == b'allowed-get\n'
    for port in [80, 443]:
        for method, path, status, body in [('GET', '/allowed', 200, b'allowed-get\n'),
                                           ('POST', '/allowed', 403, b""),
                                           ('GET', '/denied', 403, b"")]:
            with socket.create_connection(('127.0.0.3', port)) as raw:
                context = ssl.create_default_context(cafile=os.environ['SSL_CERT_FILE'])
                with (context.wrap_socket(raw, server_hostname='h3-allowed.test') if port == 443 else raw) as conn:
                    conn.sendall(f'{method} {path}?private=omitted HTTP/1.1\r\nHost: h3-allowed.test\r\nContent-Length: 0\r\n\r\n'.encode())
                    response = http.client.HTTPResponse(conn)
                    response.begin()
                    result = response.read()
                    assert response.status == status and (result == body if status == 200 else b'blocked' in result), (method, path, response.status, result)
    with socket.create_connection(('127.0.0.3', 80)) as conn:
        conn.sendall(b'GET /allowed HTTP/1.1\r\nHost: unrelated.test\r\n\r\n')
        response = http.client.HTTPResponse(conn)
        response.begin()
        assert response.status == 403
    context.set_alpn_protocols(['h2'])
    with socket.create_connection(('127.0.0.3', 443)) as raw, context.wrap_socket(raw, server_hostname='h3-allowed.test') as conn:
        assert conn.selected_alpn_protocol() == 'h2'
        h2c = h2.connection.H2Connection()
        h2c.initiate_connection()
        def request(stream, method, status):
            h2c.send_headers(stream, [(':method', method), (':scheme', 'https'), (':authority', 'h3-allowed.test'), (':path', '/allowed')], end_stream=True)
            body = bytearray()
            while True:
                conn.sendall(h2c.data_to_send())
                data = conn.recv(16384)
                assert data, 'H2 closed between requests'
                for event in h2c.receive_data(data):
                    if isinstance(event, h2.events.ResponseReceived):
                        assert dict(event.headers)[b':status'] == status, event
                    if isinstance(event, h2.events.DataReceived):
                        body.extend(event.data)
                    if isinstance(event, h2.events.StreamEnded):
                        assert (b'allowed-get' if status == b'200' else b'blocked') in body, body
                        return
        request(1, 'GET', b'200')
        request(3, 'POST', b'403')
        subprocess.run([home / 'build/true'], check=True)
        assert (home / 'live-file').read_text() == 'before'
        Path('/tmp/connected').touch()
        while not Path('/tmp/reloaded').exists():
            time.sleep(0.05)
        request(5, 'GET', b'403')
        try:
            subprocess.run([home / 'build/true'], check=True)
        except PermissionError:
            pass
        else:
            raise AssertionError('live read deny did not prevent loading an executable')
        try:
            (home / 'live-file').read_bytes()
        except PermissionError:
            pass
        else:
            raise AssertionError('package deny did not override user allow')
    with socket.create_connection(('127.0.0.3', 18080)) as conn:
        conn.sendall(b'GET /allowed HTTP/1.1\r\nHost: h3-allowed.test:18080\r\n\r\n')
        response = http.client.HTTPResponse(conn)
        response.begin()
        assert response.status == 200 and response.read() == b'allowed-get\n'
    for path, status in [('allowed', b'403'), ('permitted', b'200')]:
        cmd = ['${curl}', '-q', '--http3-only', '--resolve', 'h3-allowed.test:443:127.0.0.3', '-sS', '--max-time', '15', '-w', '%{http_version} %{http_code}', 'https://h3-allowed.test/' + path]
        result = subprocess.check_output(cmd)
        assert result.endswith(b'3 ' + status), result
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        try:
            sock.sendto(b'no raw QUIC', ('127.0.0.3', 443))
        except PermissionError:
            pass
        else:
            raise AssertionError('uninspected datagram')
    os.kill(sibling, signal.SIGTERM)
    os.waitpid(sibling, 0)
    work = home / 'build/fresh'
    work.mkdir()
    subprocess.run(['${pkgs.stdenv.cc}/bin/cc', '${benchmark}', '-o', 'bench'], cwd=work, check=True)
    assert subprocess.check_output(['./bench'], cwd=work) == b'benchmark ran\n'
    (work / 'current').symlink_to('bench')
    (work / 'current').rename(work / 'latest')
    os.utime(work / 'bench', (123, 123))
    assert (work / 'latest').stat().st_mtime == 123
    assert subprocess.check_output(['./latest'], cwd=work) == b'benchmark ran\n'
    try:
        subprocess.run([home / 'blocked/bench'], check=True)
    except PermissionError:
        pass
    else:
        raise AssertionError('group deny lost to filesystem allow')
    try:
        socket.create_connection(('127.0.0.1', 19124))
    except PermissionError:
        pass
    else:
        raise AssertionError('missing egress deny')
    Path('/tmp/remote-result').write_text('finished')
  '';
  python = pkgs.python3.withPackages (ps: [ ps.h2 ]);
  remoteHome = "/srv/cluster/alice";
in
pkgs.testers.runNixOSTest (_: {
  name = "e2e-remote-hosts";
  node.specialArgs = { inherit inputs; };

  nodes.machine = lib.recursiveUpdate e2e.baseNode {
    imports = [
      e2e.module
      (e2e.httpServers [
        { port = 80; }
        { port = 18080; }
        {
          certificate = "${e2e.tlsFixture}/server-cert.pem";
          port = 443;
          privateKey = "${e2e.tlsFixture}/server-key.pem";
          serviceName = "https";
        }
      ])
    ];

    agent-sandbox = {
      enable = true;

      gates = {
        filesystem.enable = true;
        resources.enable = true;
      };

      network.enable = true;
      packages = [ (e2e.mkBash "sandbox-ssh" { extraPkgs = e2e.commonExtraPkgs; }) ];

      policy = {
        filesystem.declarativeAllow = [
          {
            access = "all";
            path = "/";
          }
        ];

        remoteHosts.worker = {
          filesystem = {
            allow = [
              {
                access = "all";
                path = "~/blocked";
              }
              {
                access = "read";
                path = "/etc";
              }
              {
                access = "read";
                path = "/proc/self/maps";
              }
              {
                access = "all";
                path = "/dev";
              }
              {
                access = "all";
                path = "/tmp";
              }
            ];

            deny = [
              {
                access = "read";
                path = "/tmp/remote-{deny,other}";
              }
            ];
          };

          group_deny = [ "~/remote-deny.json" ];

          network = {
            direct = {
              allow = [
                {
                  host = "127.0.0.1";
                  port = 53;
                }
                {
                  host = "legacy.remote.test";
                  port = 19123;
                }
              ];

              deny = [
                {
                  host = "127.0.0.1";
                  port = 19124;
                }
              ];
            };

            http = {
              allow = [
                {
                  methods = [ "GET" ];
                  url = "http://h3-allowed.test/allowed";
                }
              ];

              deny =
                lib.concatMap
                  (scheme: [
                    {
                      methods = [ "POST" ];
                      url = "${scheme}://h3-allowed.test/allowed";
                    }
                    {
                      methods = [ "GET" ];
                      url = "${scheme}://h3-allowed.test/denied";
                    }
                  ])
                  [
                    "http"
                    "https"
                  ];
            };
          };

          resources.allow = [
            {
              access = "open_read_write";
              kind = "device";
              path = "/dev/null";
            }
            {
              access = "open_read";
              kind = "device";
              path = "/dev/urand?m";
            }
            {
              access = "open_read_write";
              kind = "device";
              path = "/dev/pts/ptmx";
            }
            {
              access = "open_read_write";
              kind = "device";
              path = "/dev/ptmx";
            }
            {
              access = "open_read_write";
              kind = "device";
              path = "/dev/full";
            }
          ];
        };

        uiBackend = "none";
      };

      remoteHosts = {
        enable = true;
        pauseClockWhileFrozen = true;
      };
    };

    environment.etc = {
      "remote-deny.json".text = builtins.toJSON {
        filesystem.deny = [
          {
            access = "execute";
            path = "~/blocked/**";
          }
          {
            access = "all";
            path = "/tmp/remote-gr[oa]up";
          }
        ];

        resources.deny = [
          {
            access = "open_write";
            kind = "device";
            path = "/dev/f*";
          }
        ];
      };

      "resolv.conf".text = "nameserver 127.0.0.1\n";
    };

    networking = {
      hosts."127.0.0.4" = [ "legacy.remote.test" ];
      resolvconf.enable = false;
    };

    services.openssh.enable = true;

    systemd = {
      services = {
        agent-sandbox-vm-http-80.serviceConfig.AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        agent-sandbox-vm-https-443.serviceConfig.AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];

        remote-denied-echo = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:19124,fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
        };

        remote-echo = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP4-LISTEN:19123,fork,reuseaddr EXEC:${pkgs.coreutils}/bin/cat";
        };

        remote-h3 = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${e2e.sandboxPkg}/bin/h3-origin --address 127.0.0.3 --port 443 --certificate ${e2e.tlsFixture}/server-cert.pem --private-key ${e2e.tlsFixture}/server-key.pem --log /var/log/remote-h3.log";
        };

        remote-resolver = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.dnsmasq}/bin/dnsmasq --no-daemon --no-resolv --no-hosts --bind-interfaces --listen-address=127.0.0.1 --address=/echo.remote.test/127.0.0.2 --address=/h3-allowed.test/127.0.0.3 --local-ttl=60";
        };
      };

      user.services.agent-sandbox-remote.environment.SSL_CERT_FILE = "${e2e.tlsFixture}/ca-cert.pem";
    };

    users.users.remote = {
      home = remoteHome;
      isNormalUser = true;
    };
  };

  testScript = ''
    import json
    import shlex
    machine.wait_for_unit('multi-user.target')
    machine.wait_for_unit('user@1000.service')
    machine.wait_for_open_port(22)
    machine.succeed('install -d -m700 -o sandbox /home/user/.ssh; install -d -m700 -o remote ${remoteHome}/.ssh')
    for key in ['worker', 'other']:
        machine.succeed(f'runuser -u sandbox -- ssh-keygen -q -t ed25519 -C {key} -N "" -f /home/user/.ssh/{key}')
    machine.succeed("runuser -u sandbox -- ssh-agent -a /run/user/1000/remote-agent.sock >/dev/null")
    machine.succeed("runuser -u sandbox -- env SSH_AUTH_SOCK=/run/user/1000/remote-agent.sock ssh-add /home/user/.ssh/{worker,other}")
    machine.succeed('install -m600 -o remote /home/user/.ssh/worker.pub ${remoteHome}/.ssh/authorized_keys')
    machine.succeed('install -m644 /etc/remote-deny.json ${remoteHome}/remote-deny.json')
    machine.succeed('ssh-keyscan -t ed25519 127.0.0.1 > /home/user/.ssh/known_hosts')
    machine.succeed("printf 'Host worker\\n HostName 127.0.0.1\\n User remote\\n IdentitiesOnly yes\\n IdentityFile ~/.ssh/worker\\n IdentityAgent /run/user/1000/remote-agent.sock\\n' > /home/user/.ssh/config")
    cache = '${remoteHome}/.agent-sandbox-remote'
    machine.fail('test -e ' + cache)
    binary = '${e2e.sandboxPkg}/bin/agent-sandbox-remote'
    helper = cache + '/$(uname -m)-$(sha256sum < ' + binary + ' | cut -d" " -f1)'
    machine.succeed('mkdir -p /usr/libexec/openssh; ln -s ${pkgs.openssh}/libexec/sftp-server /usr/libexec/openssh/sftp-server')
    machine.succeed('printf approved > ${remoteHome}/remote-read; touch /tmp/remote-deny /tmp/remote-group')
    machine.succeed('printf before > ${remoteHome}/live-file; install -d -o sandbox /home/user/.config/agent-sandbox/packages')
    def policy(name, rules):
        path = '/home/user/.config/agent-sandbox/' + name + '.json'
        data = shlex.quote(json.dumps({'remote_hosts': {'work*': rules}}))
        machine.succeed(f'printf %s {data} > {path}.new && chown sandbox {path}.new && mv {path}.new {path}')
    get = {'methods': ['GET'], 'url': 'https://h3-allowed.test/allowed'}
    live = {'path': '~/live-file', 'access': 'read'}
    machine.succeed('install -d -o remote ${remoteHome}/{build,blocked}; install -m755 ${pkgs.coreutils}/bin/true ${remoteHome}/blocked/bench')
    machine.succeed('printf input > ${remoteHome}/build/input; printf shared > ${remoteHome}/build/shared')
    project = '/home/user/sandbox-cwd/.agent-sandbox'
    machine.succeed(f'install -d -o sandbox {project}/packages')
    root = shlex.quote(json.dumps({'remote_hosts': {'worker': {'workspace': '~/build'}}}))
    machine.succeed(f'printf %s {root} > {project}/policy.json && chown sandbox {project}/policy.json')
    machine.succeed('install -m755 ${pkgs.coreutils}/bin/true ${remoteHome}/build/true')
    script = (
        'test -S "$SSH_AUTH_SOCK" && ! cat /home/user/.ssh/worker >/dev/null && '
        'keys=$(${pkgs.openssh}/bin/ssh-add -l) && [[ $keys == *other* && $keys != *worker* ]] && '
        'ssh -F ~/.ssh/config worker ${pkgs.python3}/bin/python3 -I ${probe} && '
        'scp -F ~/.ssh/config worker:/tmp/remote-result /tmp/copied && grep -q finished /tmp/copied && '
        'scp -F ~/.ssh/config /tmp/copied worker:/tmp/uploaded && '
        '! scp -F ~/.ssh/config worker:/tmp/remote-deny /tmp/denied'
    )
    machine.succeed('systemd-run --unit=remote-test --working-directory=/home/user/sandbox-cwd --setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin runuser -u sandbox -- env XDG_RUNTIME_DIR=/run/user/1000 sandbox-ssh -c ' + shlex.quote(script))
    cli = 'runuser -u sandbox -- agent-sandbox-approve '
    for target in ['worker: /dev/zero', 'worker: ~/remote-read', 'worker: ./input', 'worker: ./shared', 'tcp://127.0.0.4:19123 (remote /etc/hosts: legacy.remote.test)', 'tcp://127.0.0.5:19123 (remote loopback)', 'tcp://echo.remote.test:19123 (127.0.0.2:19123)', 'tcp://h3-allowed.test:19123 (127.0.0.3:19123)', 'GET http://h3-allowed.test:18080/allowed', 'GET https://h3-allowed.test/allowed (127.0.0.3)']:
        machine.wait_until_succeeds(f"systemctl is-failed --quiet remote-test.service || {cli}pending | grep -Fq '{target}'", timeout=60)
        machine.fail('systemctl is-failed --quiet remote-test.service')
        request = machine.succeed(cli + f"pending | grep -F '{target}' | cut -f1").strip()
        machine.fail('test -e /tmp/remote-result')
        machine.succeed('size=$(stat -c%s /tmp/heartbeat); sleep 0.2; test "$size" -gt 0 && test "$size" = "$(stat -c%s /tmp/heartbeat)"')
        if target.endswith('remote-read'):
            machine.succeed(f'cmp {binary} {helper} && mv {helper} {cache}/old && install -o remote -m700 /bin/sh {helper}')
            machine.succeed(cli + 'approve ' + request + ' global --home /home/user')
            machine.succeed("grep -F '~/remote-read' /home/user/.config/agent-sandbox/policy.json")
            continue
        if target.endswith('./input'):
            machine.succeed(cli + 'approve ' + request + ' project --project-root /home/user/sandbox-cwd')
            machine.succeed(f"grep -F './input' {project}/policy.json && grep -F '~/build' {project}/policy.json")
            continue
        if target.endswith('./shared'):
            machine.succeed(cli + 'approve ' + request + ' global --home /home/user')
            machine.succeed("grep -F '~/build/shared' /home/user/.config/agent-sandbox/policy.json")
            continue
        if target.startswith('tcp:'):
            machine.succeed(cli + "pending | grep -F 'python' | grep -F 'requests tcp://'")
        if target.startswith('GET https:'):
            machine.fail(cli + "pending | grep -F 'private=omitted'")
            build = shlex.quote(json.dumps({'remote_hosts': {'worker': {'filesystem': {'allow': [{'path': './', 'access': 'read_write'}]}}}}))
            machine.succeed(f'printf %s {build} > {project}/packages/sandbox-ssh.json')
            policy('policy', {'network': {'http': {'allow': [get]}}, 'filesystem': {'allow': [live]}})
        machine.succeed(cli + 'approve ' + request + ' once')
    machine.wait_until_succeeds('test -e /tmp/connected', timeout=30)
    policy('packages/sandbox-ssh', {'filesystem': {'deny': [live, {'path': '~/**/tru?', 'access': 'read'}]}, 'network': {'http': {'deny': [get], 'allow': [
        {'methods': ['GET'], 'url': 'http://h3-allowed.test:18080/allowed'},
        {'methods': ['GET'], 'url': 'https://h3-allowed.test/permitted'}
    ]}}})
    machine.succeed('touch /tmp/reloaded')
    machine.wait_until_succeeds('systemctl is-failed --quiet remote-test.service || grep -q finished /tmp/remote-result', timeout=30)
    machine.wait_until_fails('systemctl is-active --quiet remote-test.service')
    machine.fail('systemctl is-failed --quiet remote-test.service')
    machine.succeed('grep -q finished /tmp/uploaded')
    machine.succeed("grep -F 'request GET /permitted' /var/log/remote-h3.log")
    machine.fail("grep -F 'request GET /allowed' /var/log/remote-h3.log")
    machine.succeed(f'cmp {binary} {helper}')
  '';
})
