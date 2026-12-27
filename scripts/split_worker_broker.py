"""One-shot unprivileged Linux launcher for ManagedSupervisor's split worker.

The host starts this broker under the worker's real UID/GID, not as root.
It pins the release and home out of band, uses mutual Unix peer credentials,
and never accepts a shell, a received command, or arbitrary environment.
"""
import argparse
from array import array
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
import select
import socket
import stat
import struct
import subprocess
import time

import install


_MAX_PACKET = 4096
_NUM_FDS = 5
_INT_SIZE = array("i").itemsize
_ENTRY = "/src/managed-main.mjs"
_FLAGS = ("--preserve-symlinks", "--preserve-symlinks-main")
_ENV = {"LANG", "AGENT_WEB_HOME", "AGENT_WEB_RELEASE_SHA", "AGENT_WEB_RELEASE_VERSION",
        "AGENT_WEB_HEALTH_NONCE", "AGENT_WEB_CONFIGURATION_SHA"}


class BrokerError(RuntimeError):
    pass


def _need(condition, message="MANAGED_BROKER_PROTOCOL_INVALID"):
    if not condition:
        raise BrokerError(message)


def _identity(value):
    return type(value) is int and 0 < value <= 0xfffffffe


def _path(value):
    _need(type(value) is str and value.startswith("/") and value != "/"
          and install.absolute_path(value) == value
          and not any(ord(ch) < 32 or ord(ch) == 127 for ch in value))
    return value


def _hash(value):
    return type(value) is str and install.HASH_RE.fullmatch(value) is not None


def _peer(connection):
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                      struct.calcsize("3i")))


def _send(connection, message, descriptors=()):
    packet = json.dumps(message, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    _need(0 < len(packet) <= _MAX_PACKET)
    rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", descriptors))] if descriptors else []
    _need(connection.sendmsg([packet], rights) == len(packet))


def _receive(connection, num_fds, *, flags=0):
    data, control, status, _ = connection.recvmsg(
        _MAX_PACKET, socket.CMSG_SPACE(_NUM_FDS * _INT_SIZE), flags | socket.MSG_CMSG_CLOEXEC)
    descriptors = []
    acceptable = True
    try:
        # Even rejected or truncated records may already have installed FDs.
        for level, kind, value in control:
            if (level, kind) != (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                acceptable = False
                continue
            usable = len(value) - len(value) % _INT_SIZE
            numbers = array("i")
            numbers.frombytes(value[:usable])
            descriptors.extend(numbers)
            if usable != len(value):
                acceptable = False
        _need(data and acceptable and not status & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
              and len(control) == int(bool(num_fds)) and len(descriptors) == num_fds)
        def unique(pairs):
            obj = dict(pairs)
            _need(len(obj) == len(pairs))
            return obj
        obj = json.loads(data.decode("ascii"), object_pairs_hook=unique)
        _need(type(obj) is dict)
        return obj, descriptors
    except BaseException:
        for fd in descriptors:
            os.close(fd)
        raise


def _verify_fields(message, expected_release, worker_home, expected_configuration):
    _need(message.keys() == {"release", "nonce", "version", "home", "uid", "gid",
                             "release_identity", "listener_identity", "configuration"})
    _need(_hash(message["release"]) and _hash(message["nonce"])
          and message["release"] == expected_release and message["home"] == worker_home
          and _hash(message["configuration"]) and message["configuration"] == expected_configuration
          and type(message["version"]) is str and install.VERSION_RE.fullmatch(message["version"])
          and _identity(message["uid"]) and _identity(message["gid"]))


def _epoch_timeout(timeout):
    _need(type(timeout) in (float, int) and 0 < timeout <= 120)
    return time.monotonic() + timeout


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("MANAGED_BROKER_TIMEOUT")
    return remaining


def _fd_identity(st):
    return f"{st.st_dev}:{st.st_ino}"


def _check_inputs(descriptors, message, writer_uid, expected_home_identity):
    release, home, report, listener, stdin = descriptors
    selected = os.fstat(release)
    _need(stat.S_ISDIR(selected.st_mode) and selected.st_uid == writer_uid
          and stat.S_IMODE(selected.st_mode) == 0o755
          and message["release_identity"] == _fd_identity(selected))
    info, _ = install.inspect_bundle(release)
    _need(info["bundle_sha256"] == message["release"]
          and info["manifest"]["version"] == message["version"]
          and _ENTRY[1:] in info["manifest"]["files"])
    runtime = os.fstat(home)
    with install.open_absolute_dir(message["home"]) as location:
        named = os.fstat(location)
        _need(stat.S_ISDIR(runtime.st_mode) and stat.S_IMODE(runtime.st_mode) == 0o700
              and (runtime.st_uid, runtime.st_gid) == (message["uid"], message["gid"])
              and _fd_identity(runtime) == _fd_identity(named) == expected_home_identity)
    report_stat, stdin_stat = os.fstat(report), os.fstat(stdin)
    _need(stat.S_ISFIFO(report_stat.st_mode) and stat.S_ISFIFO(stdin_stat.st_mode)
          and _fd_identity(report_stat) != _fd_identity(stdin_stat)
          and (fcntl.fcntl(report, fcntl.F_GETFL) & os.O_ACCMODE) == os.O_WRONLY
          and (fcntl.fcntl(stdin, fcntl.F_GETFL) & os.O_ACCMODE) == os.O_RDONLY)
    listener_stat = os.fstat(listener)
    _need(stat.S_ISSOCK(listener_stat.st_mode) and listener_stat.st_uid == writer_uid
          and _fd_identity(listener_stat) == message["listener_identity"])
    # Drop only the duplicate made to query the receiving kernel socket.
    with socket.socket(fileno=os.dup(listener)) as sock:
        _need(sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX
              and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
              and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1)
        _path(sock.getsockname())
    return selected


class _Process:
    def __init__(self, connection, stdin, nonce):
        self.pid, self.stdin, self._nonce = None, stdin, nonce
        self._connection, self._exit = connection, None
        self._pidfd = None

    def _lose(self):
        if self._pidfd is not None:
            os.close(self._pidfd)
            self._pidfd = None
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        # A possible child of an unacknowledged or lost launch observes EOF.
        self.stdin.close()

    def poll(self):
        if self._exit is not None or self._connection is None:
            return self._exit
        try:
            if not select.select([self._connection], [], [], 0)[0]:
                return None
            event, _ = _receive(self._connection, 0, flags=socket.MSG_DONTWAIT)
            _need(self.pid is not None and event.keys() == {"kind", "nonce", "pid", "status"}
                  and event["kind"] == "exit" and event["nonce"] == self._nonce
                  and type(event["pid"]) is int and event["pid"] == self.pid
                  and type(event["status"]) is int and -64 <= event["status"] <= 255)
            self._exit = event["status"]
            self._lose()
        except (BrokerError, OSError, ValueError):
            self._lose()
        return self._exit

    def confirmed_running(self):
        # poll() deliberately returns None when the exit outcome is unknown;
        # that is not a liveness proof. A live broker channel and unreadable
        # pidfd received with its authenticated STARTED frame are both required.
        return (self.poll() is None and self._connection is not None and self._pidfd is not None
                and not select.select([self._pidfd], [], [], 0)[0])

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if self._connection is None:
                if timeout is None:
                    raise BrokerError("MANAGED_BROKER_EXIT_UNPROVEN")
                raise subprocess.TimeoutExpired("managed split worker", timeout)
            remaining = None if deadline is None else max(0, deadline - time.monotonic())
            if not select.select([self._connection], [], [], remaining)[0]:
                raise subprocess.TimeoutExpired("managed split worker", timeout)
        return self._exit


class BrokerLauncher:
    """Writer-side ManagedSupervisor SplitWorker.launch implementation."""

    def __init__(self, socket_path, *, worker_uid, worker_gid, node_path, timeout=15):
        _epoch_timeout(timeout)
        _need(_identity(worker_uid) and _identity(worker_gid)
              and worker_uid not in (os.getuid(), os.geteuid()))
        self.path, self.node = _path(socket_path), _path(node_path)
        self.uid, self.gid, self.timeout = worker_uid, worker_gid, timeout
        self._used = False

    def __call__(self, command, *, cwd, stdin, stdout, stderr, pass_fds, env):
        _need(not self._used and cwd == "/" and stdin == subprocess.PIPE
              and stdout == stderr == subprocess.DEVNULL and len(command) == 16
              and type(pass_fds) is tuple and len(pass_fds) == 4
              and all(type(fd) is int and fd >= 3 for fd in pass_fds)
              and len(set(pass_fds)) == 4 and type(env) is dict and env.keys() == _ENV)
        release, home, report, listener = pass_fds
        selected = os.fstat(release)
        _need(command[:8] == [self.node, *_FLAGS, f"/proc/self/fd/{release}{_ENTRY}",
                               str(release), str(home), "-", str(report)]
              and command[8:] == [env["AGENT_WEB_RELEASE_SHA"], env["AGENT_WEB_HEALTH_NONCE"],
                                  str(selected.st_dev), str(selected.st_ino), str(listener),
                                  _fd_identity(os.fstat(listener)), str(self.uid), str(self.gid)]
              and env["LANG"] == "C.UTF-8")
        message = {"release": command[8], "nonce": command[9],
                   "version": env["AGENT_WEB_RELEASE_VERSION"], "home": _path(env["AGENT_WEB_HOME"]),
                   "uid": self.uid, "gid": self.gid,
                   "release_identity": _fd_identity(selected), "listener_identity": command[13],
                   "configuration": env["AGENT_WEB_CONFIGURATION_SHA"]}
        _verify_fields(message, message["release"], message["home"], message["configuration"])
        with ExitStack() as held:
            connection = held.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
            connection.settimeout(self.timeout)
            parent, name = os.path.split(self.path)
            with install.open_absolute_dir(parent) as directory:
                connection.connect(f"/proc/self/fd/{directory}/{name}")
            pid, uid, gid = _peer(connection)
            _need(pid > 0 and (uid, gid) == (self.uid, self.gid), "MANAGED_BROKER_PEER_INVALID")
            rfd, wfd = os.pipe()
            try:
                writer = os.fdopen(wfd, "wb", buffering=0)
            except BaseException:
                os.close(rfd)
                os.close(wfd)
                raise
            proc = _Process(connection, writer, message["nonce"])
            # From the first send attempt a worker may exist. Preserve an
            # unknown handle rather than raising and dropping the writer slot.
            self._used = True
            try:
                try:
                    _send(connection, message, (*pass_fds, rfd))
                finally:
                    os.close(rfd)
                ack, [pidfd] = _receive(connection, 1)
                proc._pidfd = pidfd
                _need(ack.keys() == {"kind", "nonce", "pid"} and ack["kind"] == "started"
                      and ack["nonce"] == message["nonce"]
                      and type(ack["pid"]) is int and 0 < ack["pid"] <= 0x7fffffff)
                with open(f"/proc/self/fdinfo/{pidfd}", encoding="ascii") as descriptor:
                    ids = [line.split()[1] for line in descriptor if line.startswith("Pid:")]
                _need(ids == [str(ack["pid"])], "MANAGED_BROKER_PIDFD_INVALID")
                proc.pid = ack["pid"]
                _send(connection, {"kind": "accepted", "nonce": message["nonce"], "pid": proc.pid})
                held.pop_all()  # The handle now owns the socket.
            except (BrokerError, OSError, ValueError):
                proc._lose()
            return proc


@contextmanager
def _endpoint(path):
    parent, name = os.path.split(_path(path))
    with install.open_absolute_dir(parent) as directory:
        owner = os.fstat(directory)
        _need(owner.st_uid == os.geteuid() and stat.S_IMODE(owner.st_mode) & 0o022 == 0)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
            # Writer may have a different GID. Gate IPC on kernel credentials,
            # not a shared group. The broker owns and protects the parent.
            server.bind(f"/proc/self/fd/{directory}/{name}")
            endpoint = os.stat(name, dir_fd=directory, follow_symlinks=False)
            try:
                os.chmod(name, 0o666, dir_fd=directory)
                server.listen(4)
                yield server
            finally:
                try:
                    observed = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if stat.S_ISSOCK(observed.st_mode) and _fd_identity(observed) == _fd_identity(endpoint):
                        os.unlink(name, dir_fd=directory)
                except FileNotFoundError:
                    pass


@contextmanager
def _worker_lock(home):
    # One cooperating broker/worker pair per home. The trusted worker passively
    # inherits a duplicate of the same open-file description, retaining the
    # lock on broker death. This is not a guard against hostile same-UID code.
    with install.open_absolute_dir(home) as directory:
        root = os.fstat(directory)
        _need((root.st_uid, root.st_gid) == (os.geteuid(), os.getegid())
              and stat.S_IMODE(root.st_mode) == 0o700)
        fd = os.open(".managed-worker-broker.lock", os.O_RDONLY | os.O_CREAT |
                     os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=directory)
        try:
            st = os.fstat(fd)
            _need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
                  and stat.S_IMODE(st.st_mode) == 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield fd, _fd_identity(root)
        finally:
            os.close(fd)


def _launch_received(connection, *, node, writer_uid, expected_release, worker_home,
                     expected_configuration, worker_lock, timeout):
    message, descriptors = _receive(connection, _NUM_FDS)
    with ExitStack() as held:
        for fd in descriptors:
            held.callback(os.close, fd)
        _verify_fields(message, expected_release, worker_home, expected_configuration)
        uid, gid = os.geteuid(), os.getegid()
        _need((message["uid"], message["gid"]) == (uid, gid)
              and os.getuid() == uid and os.getgid() == gid and set(os.getgroups()) <= {gid})
        lock_fd, expected_home_identity = worker_lock
        selected = _check_inputs(descriptors, message, writer_uid, expected_home_identity)
        release, home, report, listener, stdin = descriptors
        command = [node, *_FLAGS, f"/proc/self/fd/{release}{_ENTRY}", str(release), str(home), "-",
                   str(report), message["release"], message["nonce"], str(selected.st_dev),
                   str(selected.st_ino), str(listener), message["listener_identity"], str(uid), str(gid)]
        env = {"LANG": "C.UTF-8", "AGENT_WEB_HOME": worker_home, "AGENT_WEB_RELEASE_SHA": message["release"],
               "AGENT_WEB_RELEASE_VERSION": message["version"], "AGENT_WEB_HEALTH_NONCE": message["nonce"],
               "AGENT_WEB_CONFIGURATION_SHA": expected_configuration}
        process = subprocess.Popen(command, cwd="/", stdin=stdin, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, env=env,
                                   pass_fds=(*descriptors[:4], lock_fd))
    connection.settimeout(timeout)
    try:
        pidfd = os.pidfd_open(process.pid)
        try:
            _send(connection, {"kind": "started", "nonce": message["nonce"], "pid": process.pid}, (pidfd,))
        finally:
            os.close(pidfd)
        # Reaping a fast incompatible worker would turn its pidfd's Pid to -1
        # before the writer can validate the descriptor. Hold the zombie, for
        # this bounded ACK only, then send the authenticated terminal status.
        accepted, _ = _receive(connection, 0)
        _need(type(accepted.get("pid")) is int and
              accepted == {"kind": "accepted", "nonce": message["nonce"], "pid": process.pid})
    except (OSError, ValueError, BrokerError):
        # The writer closes its pipe on a lost ACK; retain and reap this child.
        process.wait()
        raise
    status = process.wait()
    _send(connection, {"kind": "exit", "nonce": message["nonce"], "pid": process.pid, "status": status})


def serve_once(socket_path, *, node_path, writer_uid, expected_release, worker_home,
               expected_configuration, timeout=15):
    """Serve one authenticated launch as the already unprivileged worker identity."""
    node, home = _path(node_path), _path(worker_home)
    _need(_identity(os.geteuid()) and _identity(os.getegid())
          and _identity(writer_uid) and writer_uid != os.geteuid() and _hash(expected_release)
          and _hash(expected_configuration))
    deadline = _epoch_timeout(timeout)
    with _worker_lock(home) as worker_lock, _endpoint(socket_path) as server:
        for _ in range(16):
            server.settimeout(_remaining(deadline))
            connection, _ = server.accept()
            with connection:
                pid, uid, _ = _peer(connection)
                if pid <= 0 or uid != writer_uid:
                    continue
                connection.settimeout(_remaining(deadline))
                _launch_received(connection, node=node, writer_uid=writer_uid,
                                 expected_release=expected_release, worker_home=home,
                                 expected_configuration=expected_configuration, worker_lock=worker_lock,
                                 timeout=timeout)
                return
        raise BrokerError("MANAGED_BROKER_PEER_INVALID")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["serve-once"])
    parser.add_argument("--socket", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--writer-uid", type=int, required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--worker-home", required=True)
    parser.add_argument("--configuration", required=True)
    args = parser.parse_args()
    try:
        serve_once(args.socket, node_path=args.node, writer_uid=args.writer_uid,
                   expected_release=args.release, worker_home=args.worker_home,
                   expected_configuration=args.configuration)
    except (BrokerError, OSError, ValueError, install.InstallError) as error:
        # Avoid emitting credentials, pathnames, or received protocol content.
        parser.exit(2, f"MANAGED_BROKER_FAILED: {type(error).__name__}\n")


if __name__ == "__main__":
    main()
