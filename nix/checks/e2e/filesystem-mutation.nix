{
  lib,
  pkgs,
  self,
}:
let
  inherit (e2e)
    baseNode
    commonExtraPkgs
    installPolicy
    mkBash
    module
    ;
  aliases = "${root}/aliases";
  creates = "${root}/creates";
  # Every form of a creating open in the read-only directory, and the kernel
  # semantics of creation in the writable one.
  createsProbe = pkgs.writeText "mutation-creates-probe.py" ''
    import ctypes
    import errno
    import fcntl
    import json
    import os
    import stat

    libc = ctypes.CDLL(None, use_errno=True)
    RO, RW = "${creates}/ro", "${creates}/rw"
    results = {}

    def attempt(name, call):
        try:
            call()
            results[name] = "ok"
        except OSError as e:
            results[name] = errno.errorcode[e.errno]

    def checked(result):
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    class OpenHow(ctypes.Structure):
        _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]

    def openat2(path, flags):
        how = OpenHow(flags, 0o644, 0)
        os.close(checked(libc.syscall(437, -100, path.encode(), ctypes.byref(how), ctypes.sizeof(how))))

    def opened(path, flags, **options):
        os.close(os.open(path, flags, 0o644, **options))

    creating = os.O_WRONLY | os.O_CREAT
    attempt("openat", lambda: opened(f"{RO}/openat", creating))
    attempt("openat-read", lambda: opened(f"{RO}/openat-read", os.O_RDONLY | os.O_CREAT))
    attempt("exclusive", lambda: opened(f"{RO}/exclusive", creating | os.O_EXCL))
    attempt("creat", lambda: os.close(checked(libc.creat(f"{RO}/creat".encode(), 0o644))))
    attempt("openat2", lambda: openat2(f"{RO}/openat2", creating))
    attempt("dirfd", lambda: opened("dirfd", creating, dir_fd=os.open(RO, os.O_RDONLY | os.O_DIRECTORY)))
    attempt("dangling", lambda: opened(f"{RW}/into-ro", creating))
    os.chdir(RO)
    attempt("relative", lambda: opened("relative", creating))

    os.chdir(RW)
    os.umask(0o027)
    opened("file", creating | os.O_EXCL)
    os.close(os.open("shared", creating, 0o666))
    os.mkdir("directory", 0o777)
    os.mkfifo("fifo", 0o666)
    for name in ["shared", "directory", "fifo"]:
        results[f"mode-{name}"] = oct(stat.S_IMODE(os.stat(name).st_mode))
    # A read-only mode binds later opens, not the one creating the file.
    with os.fdopen(os.open("sealed", creating | os.O_EXCL, 0o444), "w") as sealed:
        sealed.write("content")
    attempt("existing-exclusive", lambda: opened("file", creating | os.O_EXCL))
    attempt("link-exclusive", lambda: opened("into-ro", creating | os.O_EXCL))
    attempt("nofollow", lambda: opened("into-ro", creating | os.O_NOFOLLOW))
    attempt("directory", lambda: opened("directory", creating))
    attempt("slash", lambda: opened("absent/", creating))
    attempt("missing-parent", lambda: opened("absent/file", creating))
    fd = os.open("appended", creating | os.O_APPEND, 0o600)
    results["append"] = bool(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_APPEND)
    for name, flags in (("cloexec", os.O_CLOEXEC), ("inherited", 0)):
        fd = checked(libc.open(name.encode(), creating | flags, 0o600))
        results[name] = bool(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
    attempt("through-link", lambda: opened("within", creating))
    attempt("device", lambda: opened("/dev/null", creating | os.O_TRUNC))
    saved = os.dup(2)
    # The inherited stderr pipe is root's, so the program brings its own.
    reader, writer = os.pipe()
    os.dup2(writer, 2)
    attempt("stderr-alias", lambda: opened("/dev/stderr", creating))
    # A shell's `>/dev/stderr` on a terminal is this creating open.
    master, slave = os.openpty()
    os.dup2(slave, 2)
    attempt("terminal-alias", lambda: opened("/dev/stderr", creating | os.O_TRUNC))
    os.dup2(saved, 2)
    print(json.dumps(results))
  '';
  # Descriptor, link and raw-syscall forms. argv[1:] are descriptors the host
  # opened on files of the read-only directory and then handed in.
  descriptorProbe = pkgs.writeText "mutation-descriptor-probe.py" ''
    import ctypes
    import errno
    import fcntl
    import json
    import os
    import platform
    import sys

    libc = ctypes.CDLL(None, use_errno=True)
    RO, RW, SECRET = "${ends}/ro", "${ends}/rw", "${aliases}/secret/inner"
    AT_FDCWD, AT_SYMLINK_FOLLOW = -100, 0x400
    UNLINKAT, RENAMEAT2 = (263, 316) if platform.machine() == "x86_64" else (35, 276)
    results = {}

    def attempt(name, call):
        try:
            call()
            results[name] = "ok"
        except OSError as e:
            results[name] = errno.errorcode[e.errno]

    def checked(result):
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))

    def create(path):
        with open(path, "w") as out:
            out.write("writable")

    for name, fd in zip(["inherited-named", "inherited-deleted", "inherited-tmpfile"], map(int, sys.argv[1:])):
        attempt(name, lambda: os.ftruncate(fd, 0))

    # Anonymous memory is no filesystem path; its seals stay in force.
    memory = os.memfd_create("state table", os.MFD_ALLOW_SEALING)
    attempt("memfd", lambda: os.ftruncate(memory, 4096))
    fcntl.fcntl(memory, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW)
    attempt("memfd-sealed", lambda: os.ftruncate(memory, 8192))

    create(f"{RW}/plain")
    ro_file = os.open(f"{RO}/file", os.O_RDONLY)
    rw_file = os.open(f"{RW}/plain", os.O_RDONLY)

    def linkat(source, destination, flags):
        checked(libc.linkat(AT_FDCWD, source.encode(), AT_FDCWD, destination.encode(), flags))

    attempt("linkat-ro-fd", lambda: linkat(f"/proc/self/fd/{ro_file}", f"{RW}/from-ro", AT_SYMLINK_FOLLOW))
    attempt("linkat-ro-thread-fd", lambda: linkat(f"/proc/thread-self/fd/{ro_file}", f"{RW}/from-ro", AT_SYMLINK_FOLLOW))
    attempt("linkat-into-ro", lambda: linkat(f"/proc/self/fd/{rw_file}", f"{RO}/linked", AT_SYMLINK_FOLLOW))
    attempt("linkat-rw-fd", lambda: linkat(f"/proc/self/fd/{rw_file}", f"{RW}/from-fd", AT_SYMLINK_FOLLOW))
    # Without follow the source is the /proc link itself, not the file.
    attempt("linkat-nofollow", lambda: linkat(f"/proc/self/fd/{rw_file}", f"{RW}/nofollow", 0))
    results["nofollow-created"] = os.path.lexists(f"{RW}/nofollow")
    attempt("linkat-missing-fd", lambda: linkat("/proc/self/fd/2147483647", f"{RW}/missing", AT_SYMLINK_FOLLOW))

    for directory in (RW, RO):
        tag = os.path.basename(directory)
        attempt(f"tmpfile-{tag}", lambda: linkat(
            f"/proc/self/fd/{os.open(directory, os.O_TMPFILE | os.O_RDWR)}", f"{RW}/published-{tag}", AT_SYMLINK_FOLLOW))

    attempt("symlink-in-ro", lambda: os.symlink(f"{RW}/plain", f"{RO}/newlink"))
    attempt("symlink-to-denied", lambda: os.symlink(SECRET, f"{RW}/to-secret"))
    attempt("mkdir-existing", lambda: os.mkdir(RO))
    attempt("mkdir-in-ro", lambda: os.mkdir(f"{RO}/newdir"))
    attempt("truncate-missing", lambda: os.truncate(f"{RW}/absent", 0))

    # The whole path is judged, not a prefix of it: these start in the writable
    # directory and, past 256 bytes, turn into the read-only one.
    padding = "/." * 140
    create(f"{RW}/long-victim")
    attempt("long-into-ro", lambda: os.unlink(f"{RW}{padding}/../ro/file"))
    attempt("long-within-rw", lambda: os.unlink(f"{RW}{padding}/long-victim"))
    unterminated = ctypes.create_string_buffer(b"a" * 4096, 4096)
    attempt("unterminated", lambda: checked(libc.unlink(unterminated)))

    # AT_FDCWD as a zero-extended 32-bit value, as some runtimes pass it.
    cwd = ctypes.c_uint64(AT_FDCWD & 0xffffffff)
    for directory in (RW, RO):
        tag = os.path.basename(directory)
        if directory == RW:
            create(f"{RW}/zx-old")
        os.chdir(directory)
        source = b"zx-old" if directory == RW else b"file"
        attempt(f"zx-rename-{tag}", lambda: checked(libc.syscall(RENAMEAT2, cwd, source, cwd, b"zx-new", 0)))
        target = b"zx-new" if directory == RW else b"file"
        attempt(f"zx-unlink-{tag}", lambda: checked(libc.syscall(UNLINKAT, cwd, target, 0)))
    print(json.dumps(results))
  '';
  # Every entry is owned by the sandbox user, so only the policy separates
  # them.
  dir = path: "d ${path} 0755 sandbox users -";
  e2e = import ./_common.nix { inherit lib pkgs self; };
  emptySection = {
    allow = [ ];
    deny = [ ];
  };
  ends = "${root}/ends";
  # Prints the outcome of every operation that reaches a file of the read-only
  # directory, and of the same forms kept inside the writable one.
  endsProbe = pkgs.writeText "mutation-ends-probe.py" ''
    import ctypes
    import errno
    import json
    import os

    libc = ctypes.CDLL(None, use_errno=True)
    RO, RW = "${ends}/ro", "${ends}/rw"
    results = {}

    def attempt(name, call):
        try:
            call()
            results[name] = "ok"
        except OSError as e:
            results[name] = errno.errorcode[e.errno]

    def checked(result):
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    class OpenHow(ctypes.Structure):
        _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]

    def openat2(path, flags):
        how = OpenHow(flags, 0, 0)
        os.close(checked(libc.syscall(437, -100, path.encode(), ctypes.byref(how), ctypes.sizeof(how))))

    def opened(path, flags):
        os.close(os.open(path, flags, 0o644))

    def make(path):
        with open(path, "w") as out:
            out.write("writable")

    def within(path, call):
        previous = os.getcwd()
        os.chdir(path)
        try:
            call()
        finally:
            os.chdir(previous)

    ro_fd = os.open(RO, os.O_RDONLY | os.O_DIRECTORY)
    rw_fd = os.open(RW, os.O_RDONLY | os.O_DIRECTORY)
    pid = os.getpid()

    with open(f"{RO}/file") as source:
        assert source.read() == "read-only-content"

    make(f"{RW}/own")
    attempt("open-trunc", lambda: opened(f"{RO}/file", os.O_RDONLY | os.O_TRUNC))
    attempt("open-creat", lambda: opened(f"{RO}/file", os.O_RDONLY | os.O_CREAT))
    attempt("openat2-trunc", lambda: openat2(f"{RO}/file", os.O_RDONLY | os.O_TRUNC))
    attempt("creat", lambda: os.close(checked(libc.creat(f"{RO}/file".encode(), 0o644))))
    attempt("truncate", lambda: os.truncate(f"{RO}/file", 0))
    attempt("truncate-via-link", lambda: os.truncate(f"{RW}/to-ro/file", 0))
    attempt("rename-out", lambda: os.rename(f"{RO}/file", f"{RW}/stolen"))
    attempt("rename-over", lambda: os.rename(f"{RW}/own", f"{RO}/file"))
    attempt("rename-exchange", lambda: checked(libc.renameat2(-100, f"{RW}/own".encode(), -100, f"{RO}/file".encode(), 2)))
    attempt("link-out", lambda: os.link(f"{RO}/file", f"{RW}/stolen"))
    attempt("unlink-via-link", lambda: os.unlink(f"{RW}/to-ro/file"))
    attempt("rename-via-link", lambda: os.rename(f"{RW}/to-ro/file", f"{RW}/stolen"))
    attempt("relative-from-rw", lambda: within(RW, lambda: os.rename("../ro/file", "stolen")))
    attempt("relative-from-ro", lambda: within(RO, lambda: os.rename("file", "../rw/stolen")))
    attempt("dirfd", lambda: os.rename("file", "stolen", src_dir_fd=ro_fd, dst_dir_fd=rw_fd))
    attempt("proc-pid-fd", lambda: os.rename(f"/proc/{pid}/fd/{ro_fd}/file", f"{RW}/stolen"))
    attempt("proc-self-fd", lambda: os.rename(f"/proc/self/fd/{ro_fd}/file", f"{RW}/stolen"))
    attempt("dev-fd", lambda: os.rename(f"/dev/fd/{ro_fd}/file", f"{RW}/stolen"))
    # A symlink to a readable file is only a name: writing through it is not.
    attempt("symlink-out", lambda: os.symlink(f"{RO}/file", f"{RW}/sl"))
    attempt("write-via-symlink", lambda: opened(f"{RW}/sl", os.O_WRONLY | os.O_TRUNC))

    # Positive controls: the same forms inside the writable directory.
    make(f"{RW}/victim")
    attempt("ok-open-trunc", lambda: opened(f"{RW}/victim", os.O_RDONLY | os.O_TRUNC))
    results["victim-size"] = os.stat(f"{RW}/victim").st_size
    attempt("ok-openat2-trunc", lambda: openat2(f"{RW}/victim", os.O_RDONLY | os.O_TRUNC))
    attempt("ok-link", lambda: os.link(f"{RW}/own", f"{RW}/own-hardlink"))
    attempt("ok-relative", lambda: within(RW, lambda: os.rename("own", "../rw/moved")))
    attempt("ok-dirfd", lambda: os.rename("moved", "moved-dirfd", src_dir_fd=rw_fd, dst_dir_fd=rw_fd))
    attempt("ok-proc-pid-fd", lambda: os.rename(f"/proc/{pid}/fd/{rw_fd}/moved-dirfd", f"{RW}/moved-proc"))
    attempt("create-in-ro", lambda: opened(f"{RO}/created", os.O_RDONLY | os.O_CREAT))
    attempt("excl-create-in-ro", lambda: opened(f"{RO}/created-excl", os.O_WRONLY | os.O_CREAT | os.O_EXCL))
    print(json.dumps(results))
  '';
  entries = "${root}/entries";
  # Symlinks as directory entries: in protected directories pointing out, and
  # in the writable one pointing in.
  entriesProbe = pkgs.writeText "mutation-entries-probe.py" ''
    import ctypes
    import errno
    import json
    import os

    libc = ctypes.CDLL(None, use_errno=True)
    RO, RW, DENIED = "${entries}/ro", "${entries}/rw", "${entries}/denied"
    AT_FDCWD, AT_EMPTY_PATH, NOREPLACE = -100, 0x1000, 1
    results = {}

    def attempt(name, call):
        try:
            call()
            results[name] = "ok"
        except OSError as e:
            results[name] = errno.errorcode[e.errno]

    def checked(result):
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))

    def link(source, destination):
        checked(libc.link(source.encode(), destination.encode()))

    def link_fd(path, destination):
        fd = os.open(path, os.O_RDONLY)
        checked(libc.linkat(fd, b"", AT_FDCWD, destination.encode(), AT_EMPTY_PATH))

    attempt("unlink", lambda: os.unlink(f"{RO}/unlink-link"))
    attempt("rename", lambda: os.rename(f"{RO}/rename-link", f"{RW}/moved"))
    attempt("rename-over", lambda: os.rename(f"{RW}/plain", f"{RO}/over-link"))
    attempt("link", lambda: link(f"{RO}/link-link", f"{RW}/hard"))
    attempt("unlink-denied", lambda: os.unlink(f"{DENIED}/link"))
    attempt("rename-denied", lambda: os.rename(f"{DENIED}/link", f"{RW}/moved-denied"))
    attempt("mkdir-over-link", lambda: os.mkdir(f"{RO}/unlink-link"))
    attempt("mkdir-over-dangling", lambda: os.mkdir(f"{RW}/dangling/"))
    attempt("symlink-over-link", lambda: os.symlink("plain", f"{RW}/to-ro"))
    # The parent is a symlink into the read-only directory and the name is new.
    behind = f"{RW}/ro-dir"
    attempt("mkdir-behind-link", lambda: os.mkdir(f"{behind}/made-dir"))
    attempt("mkfifo-behind-link", lambda: os.mkfifo(f"{behind}/made-fifo"))
    attempt("symlink-behind-link", lambda: os.symlink("plain", f"{behind}/made-link"))
    attempt("create-behind-link", lambda: os.close(os.open(f"{behind}/made-file", os.O_WRONLY | os.O_CREAT)))
    attempt("empty-path-ro", lambda: link_fd(f"{RO}/file", f"{RW}/from-ro"))

    attempt("ok-unlink", lambda: os.unlink(f"{RW}/to-ro"))
    attempt("ok-rename", lambda: os.rename(f"{RW}/to-denied", f"{RW}/renamed"))
    attempt("ok-link", lambda: link(f"{RW}/renamed", f"{RW}/hard-link"))
    attempt("ok-empty-path", lambda: link_fd(f"{RW}/plain", f"{RW}/from-fd"))

    attempt("rmdir-dot", lambda: os.rmdir(f"{RW}/sub/."))
    attempt("rename-dot", lambda: os.rename(f"{RW}/sub/.", f"{RW}/sub-moved"))
    attempt("unlink-slash", lambda: os.unlink(f"{RW}/sub-link/"))
    attempt("noreplace", lambda: checked(libc.renameat2(AT_FDCWD, f"{RW}/plain".encode(), AT_FDCWD, f"{RW}/hard-link".encode(), NOREPLACE)))
    print(json.dumps(results))
  '';
  file = path: content: "f ${path} 0644 sandbox users - ${content}";
  fixtures.systemd.tmpfiles.rules = [
    (dir root)
    (dir ends)
    (dir "${ends}/ro")
    (file "${ends}/ro/file" "read-only-content")
    (dir "${ends}/rw")
    (link "${ends}/rw/to-ro" "../ro")
    (dir aliases)
    (dir "${aliases}/secret")
    (file "${aliases}/secret/inner" "secret-content")
    (link "${aliases}/secret/sub" "../outside")
    (dir "${aliases}/outside")
    (file "${aliases}/outside/inner" "outside-content")
    (file "${aliases}/plain" "plain-content")
    (link "${aliases}/plain-link" "plain")
    (link "${aliases}/file-link" "secret/inner")
    (link "${aliases}/dir-link" "${aliases}/secret")
    (file "${aliases}/real-file" "real-file-content")
    (link "${aliases}/named-file" "real-file")
    (dir "${aliases}/real-dir")
    (file "${aliases}/real-dir/inner" "real-dir-content")
    (link "${aliases}/named-dir" "real-dir")
    (dir races)
    (dir "${races}/open")
    (file "${races}/open/file" "open-content")
    (dir "${races}/protected")
    (file "${races}/protected/file" "protected-content")
    (dir mounts)
    (dir "${mounts}/wrappers-alias")
    (dir "${mounts}/real")
    (dir "${mounts}/real-alias")
    (dir entries)
    (dir "${entries}/ro")
    (file "${entries}/ro/file" "read-only-content")
    (link "${entries}/ro/unlink-link" "../rw/target")
    (link "${entries}/ro/rename-link" "../rw/target")
    (link "${entries}/ro/link-link" "../rw/target")
    (link "${entries}/ro/over-link" "../rw/target")
    (dir "${entries}/denied")
    (file "${entries}/denied/file" "denied-content")
    (link "${entries}/denied/link" "../rw/denied-target")
    (dir "${entries}/rw")
    (file "${entries}/rw/target" "target-content")
    (file "${entries}/rw/plain" "plain-content")
    (file "${entries}/rw/denied-target" "target-content")
    (link "${entries}/rw/ro-dir" "../ro")
    (link "${entries}/rw/to-ro" "../ro/file")
    (link "${entries}/rw/to-denied" "../denied/file")
    (link "${entries}/rw/dangling" "../ro/absent")
    (dir "${entries}/rw/sub")
    (link "${entries}/rw/sub-link" "sub")
    (dir selves)
    (dir "${selves}/launch")
    (dir "${selves}/work")
    (dir "${selves}/ro")
    (file "${selves}/ro/protected" "protected-content")
    (dir swap)
    (dir "${swap}/open")
    (dir "${swap}/open/real")
    (dir "${swap}/protected")
    (file "${swap}/protected/unlinked" "protected-content")
    (file "${swap}/protected/renamed" "protected-content")
    (dir creates)
    (dir "${creates}/ro")
    (dir "${creates}/rw")
    (link "${creates}/rw/into-ro" "../ro/dangling")
    (link "${creates}/rw/within" "linked-target")
  ]
  ++ lib.concatMap (name: [
    (file "${selves}/launch/${name}" "launch-content")
    (file "${selves}/work/${name}" "work-content")
  ]) selvesFiles;
  # Runs argv[1:] with descriptors on files of the read-only directory, then
  # prints what they still hold.
  inheritScript = pkgs.writeText "mutation-inherit.py" ''
    import os
    import subprocess
    import sys

    RO = "${ends}/ro"
    named = os.open(f"{RO}/memfd:probe (deleted)", os.O_RDWR | os.O_CREAT, 0o644)
    deleted = os.open(f"{RO}/doomed", os.O_RDWR | os.O_CREAT, 0o644)
    os.unlink(f"{RO}/doomed")
    tmpfile = os.open(RO, os.O_TMPFILE | os.O_RDWR, 0o644)
    fds = [named, deleted, tmpfile]
    for fd in fds:
        os.write(fd, b"inherited")
    command = sys.argv[1:-1] + [f"{sys.argv[-1]} {' '.join(map(str, fds))}"]
    print(subprocess.run(command, pass_fds=fds, check=True, capture_output=True, text=True).stdout, end="")
    print(*[os.fstat(fd).st_size for fd in fds])
    os.unlink(f"{RO}/memfd:probe (deleted)")
  '';
  link = path: target: "L ${path} - sandbox users - ${target}";
  mkCheck =
    name: parts:
    pkgs.testers.runNixOSTest (_: {
      name = "e2e-filesystem-${name}";
      nodes.vm = node;

      testScript = ''
        import json
        import shlex

        def command(*args):
            return shlex.join(str(arg) for arg in args)

        def sh(script, *, expect_success=True):
            check = vm.succeed if expect_success else vm.fail
            return check(command("runuser", "-u", "sandbox", "--", "sandbox-mutation-bash", "-c", script), timeout=120)

        start_all()
        vm.wait_for_unit("multi-user.target")
        vm.wait_for_unit("agent-sandbox-policy.service")
        ${lib.concatMapStringsSep "\n" (part: scenarios.${part}.script) parts}
      '';
    });
  # Asks the fusermount3 shim to mount argv[1] and prints what it said.
  mountProbe = pkgs.writeText "mutation-mount-probe.py" ''
    import os
    import socket
    import subprocess
    import sys

    mountpoint = sys.argv[1]
    local, remote = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.run(
        ["fusermount3", mountpoint, "-o", "rw"],
        env=dict(os.environ, _FUSE_COMMFD=str(remote.fileno())),
        pass_fds=[remote.fileno()],
        capture_output=True,
        text=True,
    )
    remote.close()
    if proc.returncode:
        print(f"refused: {proc.stderr.strip()}")
    else:
        fds = socket.recv_fds(local, 4, 4)[1]
        with open("/proc/self/mountinfo") as mountinfo:
            assert any(f" {mountpoint} " in line and " - fuse" in line for line in mountinfo), "no mount"
        os.close(fds[0])
        subprocess.run(["fusermount3", "-u", mountpoint], check=True)
        print("mounted")
  '';
  mounts = "${root}/mounts";
  node =
    _:
    lib.recursiveUpdate baseNode {
      imports = [
        module
        (installPolicy policy)
        fixtures
      ];

      agent-sandbox = {
        enable = true;

        packages = [
          (mkBash "sandbox-mutation-bash" { extraPkgs = commonExtraPkgs ++ [ pkgs.python3 ]; })
        ];

        policy = {
          interactiveApproval = false;
          uiBackend = "none";
        };
      };

      boot.kernelModules = [ "fuse" ];
      # The broker decides notifications on as many threads as there are cores,
      # which the parent-swapping race needs.
      virtualisation.cores = 2;
    };
  policy = pkgs.writeText "agent-sandbox-vm-filesystem-mutation-policy.json" (
    builtins.toJSON {
      dbus = emptySection;

      filesystem = {
        allow = [
          (rule "read" "${ends}/ro")
          (rule "all" "${ends}/rw")
          (rule "all" aliases)
          (rule "all" "${races}/open")
          (rule "read" "${races}/protected")
          (rule "read" "${creates}/ro")
          (rule "all" "${creates}/rw")
          (rule "read" "${entries}/ro")
          (rule "all" "${entries}/rw")
          (rule "all" "${selves}/launch")
          (rule "all" "${selves}/work")
          (rule "read" "${selves}/ro")
          (rule "all" "${swap}/open")
          (rule "read" "${swap}/protected")
          (rule "all" mounts)
          # Lets the mount helper, not the filesystem policy, refuse it.
          (rule "all" "/run/wrappers")
        ];

        deny = map (rule "all") [
          "${aliases}/secret"
          "${entries}/denied"
          "${aliases}/named-file"
          "${aliases}/named-dir"
        ];
      };

      network.direct = emptySection;
      resources = emptySection;
      sudo = emptySection;
    }
  );
  # A second thread rewrites the pathname, or retargets a parent directory,
  # while truncate is judged.
  raceProbe = pkgs.writeText "mutation-race-probe.py" ''
    import collections
    import ctypes
    import errno
    import json
    import os
    import sys
    import threading

    sys.setswitchinterval(0.0001)
    libc = ctypes.CDLL(None, use_errno=True)
    OPEN, PROTECTED = "${races}/open", "${races}/protected"

    def race(rounds, flip, call):
        stop = threading.Event()

        def run():
            while not stop.is_set():
                flip()

        thread = threading.Thread(target=run)
        thread.start()
        outcomes = collections.Counter()
        try:
            for _ in range(rounds):
                outcomes[call()] += 1
        finally:
            stop.set()
            thread.join()
        return outcomes

    results = {}
    first = f"{OPEN}/file".encode() + b"\0"
    second = f"{PROTECTED}/file".encode() + b"\0"
    path = ctypes.create_string_buffer(max(len(first), len(second)))

    def flip_path():
        ctypes.memmove(path, first, len(first))
        ctypes.memmove(path, second, len(second))

    def truncate():
        return "ok" if libc.truncate(path, 0) == 0 else errno.errorcode[ctypes.get_errno()]

    results["truncate"] = race(400, flip_path, truncate)

    for name, target in (("x", PROTECTED), ("y", f"{OPEN}/real")):
        os.mkdir(f"{OPEN}/{name}")
        os.symlink(target, f"{OPEN}/{name}/parent")
    os.mkdir(f"{OPEN}/real")
    with open(f"{OPEN}/real/file", "w") as out:
        out.write("real")
    x, y = f"{OPEN}/x".encode(), f"{OPEN}/y".encode()

    def exchange():
        libc.renameat2(-100, x, -100, y, 2)

    def truncate_behind_link():
        try:
            os.truncate(f"{OPEN}/x/parent/file", 0)
        except OSError as e:
            return errno.errorcode[e.errno]
        return "ok"

    results["parent"] = race(400, exchange, truncate_behind_link)
    print(json.dumps(results))
  '';
  races = "${root}/races";
  root = "/var/lib/agent-sandbox-test/mut";
  rule = access: path: { inherit access path; };
  scenarios = {
    # A deny covers the file however a pre-existing symlink reaches it, a rule
    # naming a symlink covers its target, and the denied tree's own symlinks
    # are followed when hard links are checked.
    aliases.script = ''
      A = "${aliases}"
      vm.succeed(f"runuser -u sandbox -- ln {A}/outside/inner {A}/outside-hardlink")
      vm.succeed(f"runuser -u sandbox -- ln {A}/plain {A}/plain-hardlink")
      for name, content in [("plain", "plain"), ("plain-link", "plain"), ("plain-hardlink", "plain")]:
          sh(f"grep -q {content}-content {A}/{name}")
      for name in [
          "secret/inner", "file-link", "dir-link/inner", "real-file", "named-file",
          "real-dir/inner", "named-dir/inner", "outside-hardlink",
      ]:
          sh(f"! cat {A}/{name}")
          sh(f"! sh -c 'echo changed >>{A}/{name}'")
      for denied in [
          f"truncate -s 0 {A}/file-link",
          f"truncate -s 0 {A}/dir-link/inner",
          f"rm {A}/dir-link/inner",
          f"mv {A}/dir-link/inner {A}/moved",
          f"ln {A}/dir-link/inner {A}/moved",
          f"truncate -s 0 {A}/real-file",
          f"rm {A}/real-dir/inner",
      ]:
          sh(denied, expect_success=False)
      vm.fail(f"test -e {A}/moved")
      for name, content in [
          ("secret/inner", "secret-content"),
          ("real-file", "real-file-content"),
          ("real-dir/inner", "real-dir-content"),
          ("outside/inner", "outside-content"),
      ]:
          assert vm.succeed(f"cat {A}/{name}") == content, name
    '';

    # A creating open refused in a read-only directory leaves nothing behind.
    creates.script = ''
      C = "${creates}"
      results = json.loads(sh("python3 ${createsProbe}"))
      print(results)
      print(vm.succeed(f"ls -lA {C}/ro {C}/rw"))
      assert vm.succeed(f"ls -A {C}/ro") == "", "a refused open created a file"
      for name in ["openat", "openat-read", "exclusive", "creat", "openat2", "dirfd", "dangling", "relative"]:
          assert results.pop(name) in ("EACCES", "EPERM"), (name, results)
      assert results == {
          "mode-shared": "0o640", "mode-directory": "0o750", "mode-fifo": "0o640",
          "existing-exclusive": "EEXIST", "link-exclusive": "EEXIST", "nofollow": "ELOOP",
          "directory": "EISDIR", "slash": "EISDIR", "missing-parent": "ENOENT",
          "append": True, "cloexec": True, "inherited": False,
          "through-link": "ok", "device": "ok", "stderr-alias": "ok", "terminal-alias": "ok",
      }, results
      assert vm.succeed(f"cat {C}/rw/sealed") == "content"
      vm.succeed(f"test -f {C}/rw/linked-target")
    '';

    # Descriptors, raw syscall forms and long paths are judged like the plain
    # calls.
    descriptors.script = ''
      out = vm.succeed(command(
          "runuser", "-u", "sandbox", "--", "${lib.getExe pkgs.python3}", "${inheritScript}",
          "sandbox-mutation-bash", "-c", "python3 ${descriptorProbe}",
      ), timeout=120).splitlines()
      results, sizes = json.loads(out[0]), out[1].split()
      print(results, sizes)
      expected = dict.fromkeys([
          "inherited-named", "inherited-deleted", "inherited-tmpfile",
          "linkat-ro-fd", "linkat-ro-thread-fd", "linkat-into-ro", "symlink-in-ro",
          "symlink-to-denied", "mkdir-in-ro", "long-into-ro",
          "zx-rename-ro", "zx-unlink-ro",
      ], "EACCES")
      expected.update(dict.fromkeys([
          "memfd", "linkat-rw-fd", "long-within-rw", "tmpfile-rw", "zx-rename-rw", "zx-unlink-rw",
      ], "ok"))
      # An O_TMPFILE open names no file for the broker to judge: the fanotify
      # gate refuses the open itself, with EPERM.
      expected.update({
          "memfd-sealed": "EPERM", "linkat-missing-fd": "ENOENT", "mkdir-existing": "EEXIST",
          "truncate-missing": "ENOENT", "unterminated": "ENAMETOOLONG", "tmpfile-ro": "EPERM",
      })
      assert results.pop("nofollow-created") is False
      nofollow = results.pop("linkat-nofollow")
      assert nofollow != "ok", nofollow
      assert results == expected, results
      assert sizes == ["9", "9", "9"], sizes
      assert vm.succeed("cat ${ends}/ro/file") == "read-only-content"
    '';

    # Mutations are judged at both ends, on the files the names really reach.
    ends.script = ''
      results = json.loads(sh("python3 ${endsProbe}"))
      print(results)
      refused = [
          "open-trunc", "open-creat", "openat2-trunc", "creat", "truncate", "truncate-via-link",
          "rename-out", "rename-over", "rename-exchange", "link-out", "unlink-via-link",
          "rename-via-link", "relative-from-rw", "relative-from-ro", "dirfd", "proc-pid-fd",
          "proc-self-fd", "dev-fd", "write-via-symlink", "create-in-ro", "excl-create-in-ro",
      ]
      for name in refused:
          assert results[name] in ("EACCES", "EPERM"), (name, results)
      for name in ["symlink-out", "ok-open-trunc", "ok-openat2-trunc", "ok-link", "ok-relative", "ok-dirfd", "ok-proc-pid-fd"]:
          assert results[name] == "ok", (name, results)
      assert results["victim-size"] == 0, results
      assert vm.succeed("cat ${ends}/ro/file") == "read-only-content"
      vm.fail("test -e ${ends}/rw/stolen")
      print(vm.succeed("ls -la ${ends}/ro ${ends}/rw"))
    '';

    # A mutation of a directory entry is judged on the entry, whichever way a
    # final symlink points.
    entries.script = ''
      E = "${entries}"
      results = json.loads(sh("python3 ${entriesProbe}"))
      print(results)
      print(vm.succeed(f"ls -lA {E}/ro {E}/rw {E}/denied"))
      made = vm.succeed(f"find {E}/ro -name 'made-*'")
      assert made == "", f"created behind a symlinked parent: {made}"
      for name in [
          "unlink", "rename", "rename-over", "link", "unlink-denied", "rename-denied", "empty-path-ro",
          "mkdir-behind-link", "mkfifo-behind-link", "symlink-behind-link", "create-behind-link",
      ]:
          assert results.pop(name) in ("EACCES", "EPERM"), (name, results)
      assert results == {
          "mkdir-over-link": "EEXIST", "mkdir-over-dangling": "EEXIST", "symlink-over-link": "EEXIST",
          "ok-unlink": "ok", "ok-rename": "ok", "ok-link": "ok", "ok-empty-path": "ok",
          "rmdir-dot": "EINVAL", "rename-dot": "EBUSY", "unlink-slash": "ENOTDIR", "noreplace": "EEXIST",
      }, results
      for name in ["ro/unlink-link", "ro/rename-link", "ro/link-link", "ro/over-link", "denied/link", "rw/hard-link"]:
          assert vm.succeed(f"readlink {E}/{name}").strip().startswith("../"), name
      for name in ["rw/moved", "rw/hard", "rw/moved-denied", "rw/from-ro", "rw/to-ro", "rw/to-denied"]:
          vm.fail(f"test -e {E}/{name} -o -L {E}/{name}")
      assert vm.succeed(f"cat {E}/ro/file") == "read-only-content"
      assert vm.succeed(f"cat {E}/rw/from-fd") == "plain-content"
    '';

    # A bind mount gives a protected directory a second name; the mount helper
    # compares the directory itself.
    mountpoints.script = ''
      M = "${mounts}"
      host_mounts = vm.succeed("grep -c . /proc/self/mountinfo")
      script = (
          f"touch {M}/waiting; while [ ! -e {M}/go ]; do sleep 0.1; done; "
          f"for target in {M}/wrappers-alias /run/wrappers {M}/real-alias; do "
          f"printf '%s %s ' \"$target\" \"$(stat -c %u {M}/wrappers-alias)\"; python3 ${mountProbe} \"$target\"; done >{M}/out 2>&1; "
          f"touch {M}/done"
      )
      vm.succeed(command(
          "systemd-run", "--unit=mount-alias", "--service-type=exec",
          "--setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin",
          "runuser", "-u", "sandbox", "--", "sandbox-mutation-bash", "-c", script,
      ))
      # Once the marker exists, the newest matching process is the shell
      # inside the sandbox's mount namespace.
      vm.wait_until_succeeds(f"test -e {M}/waiting", timeout=60)
      pid = vm.succeed("pgrep -u sandbox -n -f '[w]hile \\[ ! -e .*/go'").strip()
      for source, alias in [("/run/wrappers", "wrappers-alias"), (f"{M}/real", "real-alias")]:
          vm.succeed(f"nsenter -t {pid} -m -r -- /run/current-system/sw/bin/mount --bind {source} {M}/{alias}")
      vm.succeed(f"touch {M}/go")
      vm.wait_until_succeeds(f"test -e {M}/done", timeout=60)
      lines = vm.succeed(f"cat {M}/out").splitlines()
      print(lines)
      assert len(lines) == 3, lines
      # The sandbox user owns the aliased tmpfs, so only the alias check is left.
      assert lines[0].startswith(f"{M}/wrappers-alias 1000 refused: "), lines
      assert "refusing to mount over /run/wrappers" in lines[0], lines
      assert "refusing to mount at or under /run/wrappers" in lines[1], lines
      assert lines[2].endswith(" mounted"), lines
      assert vm.succeed("grep -c . /proc/self/mountinfo") == host_mounts
    '';

    races.script = ''
      races = json.loads(sh("python3 ${raceProbe}"))
      print(races)
      # Both sides of each swap were seen: the file that was judged is the one
      # that was truncated.
      for name in ["truncate", "parent"]:
          # A half-written name names nothing.
          assert set(races[name]) - {"ENOENT"} == {"ok", "EACCES"}, (name, races)
      assert vm.succeed("cat ${races}/protected/file") == "protected-content"
      assert vm.succeed("cat ${races}/open/file ${races}/open/real/file") == ""
    '';

    # Names that mean the calling process are resolved as the caller.
    selves.script = ''
      S = "${selves}"
      out = vm.succeed(f"cd {S}/launch && " + command(
          "runuser", "-u", "sandbox", "--", "sandbox-mutation-bash", "-c", "python3 ${selvesProbe}",
      ) + f" 9<{S}/launch", timeout=120)
      results = json.loads(out)
      print(results)
      print(vm.succeed(f"ls -lA {S}/launch {S}/work {S}/ro"))
      names = "${toString selvesFiles}".split()
      assert vm.succeed(f"ls -A {S}/launch").split() == sorted(names), "the launch directory changed"
      for name in names:
          assert vm.succeed(f"cat {S}/launch/{name}") == "launch-content", name
      assert results.pop("unlink-ro-cwd") == "EACCES", results
      assert results.pop("unlink-ro-fd") == "EACCES", results
      assert set(results.values()) == {"ok"}, results
      assert vm.succeed(f"ls -A {S}/work").split() == ["here", "made", "protected", "renamed", "truncated"]
      assert vm.succeed(f"cat {S}/work/truncated") == ""
      assert vm.succeed(f"cat {S}/ro/protected") == "protected-content"
    '';

    # The parent judged is the parent the operation runs in.
    swap.script = ''
      W = "${swap}"
      outcomes = json.loads(sh("python3 ${swapProbe}"))
      print(outcomes)
      print(vm.succeed(f"ls -lA {W}/protected {W}/open/real"))
      assert vm.succeed(f"ls -A {W}/protected") == "renamed\nunlinked\n", "the read-only directory changed"
      for name in ["renamed", "unlinked"]:
          assert vm.succeed(f"cat {W}/protected/{name}") == "protected-content", name
      # Each operation met both directories.
      for name in ["unlink", "rename", "mkdir"]:
          assert set(outcomes[name]) == {"ok", "EACCES"}, (name, outcomes)
      assert set(outcomes["rmdir"]) == {"ok"}, outcomes
    '';
  };
  selves = "${root}/selves";
  selvesFiles = [
    "unlink"
    "rename"
    "truncated"
    "indirect"
    "dev-fd"
    "proc-fd"
    "protected"
  ];
  # Names through /proc/self and /dev/fd. The launch directory, which is the
  # broker's working directory and descriptor 9, holds files of the same names.
  selvesProbe = pkgs.writeText "mutation-selves-probe.py" ''
    import errno
    import json
    import os

    WORK, RO = "${selves}/work", "${selves}/ro"
    results = {}

    def attempt(name, call):
        try:
            call()
            results[name] = "ok"
        except OSError as e:
            results[name] = errno.errorcode[e.errno]

    def descriptor(path):
        os.dup2(os.open(path, os.O_RDONLY | os.O_DIRECTORY), 9)

    os.chdir(WORK)
    os.symlink("/proc/self/cwd", f"{WORK}/here")
    attempt("unlink-cwd", lambda: os.unlink("/proc/self/cwd/unlink"))
    attempt("rename-cwd", lambda: os.rename("/proc/thread-self/cwd/rename", "/proc/self/cwd/renamed"))
    attempt("mkdir-cwd", lambda: os.mkdir("/proc/self/cwd/made"))
    attempt("truncate-cwd", lambda: os.truncate("/proc/self/cwd/truncated", 0))
    attempt("unlink-through-link", lambda: os.unlink(f"{WORK}/here/indirect"))
    descriptor(WORK)
    attempt("unlink-dev-fd", lambda: os.unlink("/dev/fd/9/dev-fd"))
    attempt("unlink-proc-fd", lambda: os.unlink("/proc/self/fd/9/proc-fd"))
    os.chdir(RO)
    attempt("unlink-ro-cwd", lambda: os.unlink("/proc/self/cwd/protected"))
    descriptor(RO)
    attempt("unlink-ro-fd", lambda: os.unlink("/dev/fd/9/protected"))
    print(json.dumps(results))
  '';
  swap = "${root}/swap";
  # A second thread keeps exchanging the symlinked parent between a writable and
  # a read-only directory while entries are removed and created through it.
  swapProbe = pkgs.writeText "mutation-swap-probe.py" ''
    import collections
    import ctypes
    import errno
    import json
    import os
    import sys
    import threading

    sys.setswitchinterval(0.0001)
    libc = ctypes.CDLL(None, use_errno=True)
    OPEN, PROTECTED = "${swap}/open", "${swap}/protected"
    for name, target in (("x", PROTECTED), ("y", f"{OPEN}/real")):
        os.mkdir(f"{OPEN}/{name}")
        os.symlink(target, f"{OPEN}/{name}/parent")
    x, y = f"{OPEN}/x".encode(), f"{OPEN}/y".encode()
    stop = threading.Event()
    outcomes = collections.defaultdict(collections.Counter)

    def exchange():
        while not stop.is_set():
            libc.renameat2(-100, x, -100, y, 2)

    def attempt(name, call):
        try:
            call()
            outcomes[name]["ok"] += 1
            return True
        except OSError as e:
            outcomes[name][errno.errorcode[e.errno]] += 1
            return False

    behind = f"{OPEN}/x/parent"
    thread = threading.Thread(target=exchange)
    thread.start()
    try:
        for _ in range(600):
            for name in ["unlinked", "renamed"]:
                with open(f"{OPEN}/real/{name}", "w"):
                    pass
            attempt("unlink", lambda: os.unlink(f"{behind}/unlinked"))
            attempt("rename", lambda: os.rename(f"{behind}/renamed", f"{OPEN}/real/moved"))
            if attempt("mkdir", lambda: os.mkdir(f"{behind}/made")):
                attempt("rmdir", lambda: os.rmdir(f"{OPEN}/real/made"))
    finally:
        stop.set()
        thread.join()
    print(json.dumps(outcomes))
  '';

in
{
  e2e-filesystem-mutation = mkCheck "mutation" [
    "ends"
    "aliases"
    "races"
    "mountpoints"
    "descriptors"
    "entries"
    "selves"
    "creates"
    "swap"
  ];
}
