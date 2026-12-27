"""Foreground supervisor for a managed install, no service installation.

Host integrations supply independent owner authorization and durable admission.
The host must protect the release and writer trees from all other identities
(and from same-UID non-cooperating writers); this lock serializes cooperating
processes, not arbitrary local writers or a legacy process.
"""
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
import http.client
import json
import os
import re
import secrets
import selectors
import socket
import stat
import subprocess
import time

import install
from protected_web_update import Challenge, Observation


class SupervisorError(RuntimeError):
    pass


@dataclass(frozen=True)
class SplitWorker:
    """Host-provided isolated worker configuration, not an installer privilege."""

    uid: int
    gid: int
    home: str
    projection: str
    configuration_sha: str
    launch: object


def _checked_projection(fd, info):
    """Require writer-owned, worker-readable, non-writable executable bytes."""
    observed, _ = install.inspect_bundle(fd)
    if observed != info:
        raise SupervisorError("MANAGED_WORKER_PROJECTION_CHANGED")
    uid = os.geteuid()

    def check(directory):
        root = os.fstat(directory)
        if root.st_uid != uid or stat.S_IMODE(root.st_mode) != 0o755:
            raise SupervisorError("MANAGED_WORKER_PROJECTION_UNSAFE")
        for name in os.listdir(directory):
            entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISDIR(entry.st_mode):
                with install.subdir(directory, [name]) as child:
                    check(child)
            elif (not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1
                  or entry.st_uid != uid or stat.S_IMODE(entry.st_mode) != 0o644):
                raise SupervisorError("MANAGED_WORKER_PROJECTION_UNSAFE")

    check(fd)


@contextmanager
def _split_inputs(split, info):
    """Pin the runtime directory without reading files belonging to the worker."""
    with ExitStack() as held:
        try:
            runtime_parent = held.enter_context(install.open_absolute_dir(os.path.dirname(split.home)))
            runtime = os.open(os.path.basename(split.home), os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
                              | os.O_CLOEXEC, dir_fd=runtime_parent)
            held.callback(os.close, runtime)
            st = os.fstat(runtime)
            if (not stat.S_ISDIR(st.st_mode) or (st.st_uid, st.st_gid) != (split.uid, split.gid)
                    or stat.S_IMODE(st.st_mode) != 0o700):
                raise SupervisorError("MANAGED_WORKER_HOME_UNSAFE")
            projected = held.enter_context(install.open_absolute_dir(split.projection))
            _checked_projection(projected, info)
        except (OSError, install.InstallError) as error:
            raise SupervisorError("MANAGED_WORKER_INPUTS_UNPROVEN") from error
        yield projected, runtime, (st.st_dev, st.st_ino)


@contextmanager
def _private_ingress(listener):
    """Pin a host-owned listener; never create or replace a socket path here."""
    with ExitStack() as held:
        try:
            fd = os.dup(listener.fileno())
            try:
                sock = held.enter_context(socket.socket(fileno=fd))
            except BaseException:
                os.close(fd)
                raise
            path = sock.getsockname()
            if (sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) != socket.AF_UNIX
                    or sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                    or sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
                    or not isinstance(path, str) or not path.startswith("/")
                    or path != install.absolute_path(path)):
                raise SupervisorError("MANAGED_INGRESS_INVALID")
            directory, name = os.path.split(path)
            parent = held.enter_context(install.open_absolute_dir(directory))
            root = os.fstat(parent)
            endpoint = os.stat(name, dir_fd=parent, follow_symlinks=False)
            bound = os.fstat(fd)
            if (root.st_uid != os.geteuid() or stat.S_IMODE(root.st_mode) != 0o700
                    or not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != root.st_uid
                    or stat.S_IMODE(endpoint.st_mode) != 0o600 or bound.st_uid != root.st_uid):
                raise SupervisorError("MANAGED_INGRESS_INVALID")
        except (AttributeError, OSError, TypeError, ValueError, install.InstallError) as error:
            raise SupervisorError("MANAGED_INGRESS_INVALID") from error
        yield fd, f"{bound.st_dev}:{bound.st_ino}", f"/proc/self/fd/{parent}/{name}"


def _observe_ingress(path, challenge, timeout):
    """Read the proof from the private HTTP endpoint, not the worker's handler directly."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        conn.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with http.client.HTTPResponse(conn) as reply:
            reply.begin()
            if reply.status != 200:
                return False
            body = reply.read(1025)
        if len(body) > 1024:
            return False
        record = json.loads(body)
        return (type(record) is dict and record.keys() == {"ok", "release", "nonce"}
                and record["ok"] is True and record["release"] == challenge.state.active
                and record["nonce"] == challenge.nonce)


class _Worker:
    def __init__(self, process, reports, challenge):
        self.process, self.reports, self.challenge = process, reports, challenge
        self.buffer = bytearray()
        self.ready = False

    def frame(self, timeout):
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(self.reports, selectors.EVENT_READ)
            while b"\n" not in self.buffer:
                available = deadline - time.monotonic()
                if available <= 0 or len(self.buffer) >= 4096 or not selector.select(available):
                    raise SupervisorError("MANAGED_PROCESS_REPORT_UNPROVEN")
                chunk = os.read(self.reports, 4096 - len(self.buffer))
                if not chunk:
                    raise SupervisorError("MANAGED_PROCESS_REPORT_UNPROVEN")
                self.buffer.extend(chunk)
        line, rest = self.buffer.split(b"\n", 1)
        self.buffer[:] = rest
        try:
            return json.loads(line)
        except ValueError:
            raise SupervisorError("MANAGED_PROCESS_REPORT_INVALID") from None

    def expected(self, kind, **identity):
        return {"kind": kind, "pid": self.process.pid, "release": self.challenge.state.active,
                "nonce": self.challenge.nonce, **identity}

    def release(self):
        self.process.stdin.close()
        os.close(self.reports)


class ManagedSupervisor:
    def __init__(self, managed, *, node_path, admission, authorize, timeout=15, private_listener=None,
                 split_worker=None):
        if (type(node_path) is not str or node_path != install.absolute_path(node_path)
                or not callable(authorize) or type(timeout) not in (int,float) or not 0 < timeout <= 120):
            raise SupervisorError("MANAGED_SUPERVISOR_CONFIG_INVALID")
        self.managed, self.node_path, self.admission = managed, node_path, admission
        self._authorize_owner, self.timeout = authorize, timeout
        self._private_listener = private_listener
        self._private_listener_used = False
        self._split_worker = split_worker
        if split_worker is not None:
            if (type(split_worker) is not SplitWorker or private_listener is None
                    or not callable(split_worker.launch)
                    or type(split_worker.configuration_sha) is not str
                    or not re.fullmatch(r"[a-f0-9]{64}",split_worker.configuration_sha)
                    or any(type(value) is not int or not 1 <= value <= 0xfffffffe
                           for value in (split_worker.uid,split_worker.gid))
                    or split_worker.uid in (os.getuid(),os.geteuid())
                    or split_worker.home != install.absolute_path(split_worker.home)
                    or split_worker.projection != install.absolute_path(split_worker.projection)
                    or any(os.path.commonpath((a,b)) in (a,b) for a,b in (
                        (split_worker.home, self.managed.home),
                        (split_worker.projection, self.managed.home),
                        (split_worker.home, split_worker.projection),
                        (split_worker.home, str(self.managed.store._directory)),
                        (split_worker.projection, str(self.managed.store._directory))))):
                raise SupervisorError("MANAGED_SPLIT_WORKER_CONFIG_INVALID")
        self.slot = None
        self.worker = None
        self.update = None

    def __enter__(self):
        if self.slot is not None:
            raise SupervisorError("MANAGED_SUPERVISOR_ALREADY_OPEN")
        # Fail before touching the protected slot if the home enrollment differs.
        with self.managed._home():
            self.slot = self.managed.store.claim_process_slot()
        return self

    def __exit__(self, *_):
        if self.worker is not None:
            if self.worker.process.poll() is None:
                raise SupervisorError("MANAGED_PROCESS_STOP_UNPROVEN")
            self.worker.release()
            self.worker = None
        if self.slot is not None:
            os.close(self.slot)
            self.slot = None

    def authorize(self, plan):
        if self.slot is None:
            return False
        if self.update is not None:
            exact, lease = self.update
            return exact == plan and self.held(lease) and self._authorize_owner(plan) is True
        return (self._live_selection(plan.switch.expected)
                and self._authorize_owner(plan) is True)

    def _live_selection(self, expected):
        worker = self.worker
        return (worker is not None and worker.ready and worker.challenge.state == expected
                and self._confirmed_running(worker.process))

    def _confirmed_running(self, process):
        if self._split_worker is None:
            return process.poll() is None
        confirm = getattr(process, "confirmed_running", None)
        return callable(confirm) and confirm() is True

    def block_and_drain(self, plan):
        if (self._private_listener is not None or self.slot is None or self.update is not None
                or not self._live_selection(plan.switch.expected)):
            return None
        lease = self.admission.block_and_drain(plan)
        if lease is not None:
            self.update = (plan, lease)
        return lease

    def held(self, lease):
        return self.slot is not None and self.admission.held(lease) is True

    def _spawn(self, challenge, release_fd, home_fd):
        if self.slot is None or self.worker is not None:
            raise SupervisorError("MANAGED_PROCESS_SLOT_UNAVAILABLE")
        info, _ = install.inspect_bundle(release_fd)
        if (info["bundle_sha256"] != challenge.state.active
                or "src/managed-main.mjs" not in info["manifest"]["files"]):
            raise SupervisorError("MANAGED_PROCESS_SELECTION_CHANGED")
        ingress = (nullcontext(None) if self._private_listener is None
                   else _private_ingress(self._private_listener))
        split = self._split_worker
        inputs = nullcontext((release_fd,home_fd,None)) if split is None else _split_inputs(split,info)
        with ingress as listener, inputs as (executable, runtime, runtime_identity):
            selected = os.fstat(executable)
            dev, ino = str(selected.st_dev), str(selected.st_ino)
            if split is not None:
                # The host must bind authorization, protected launch and the
                # trusted Gateway to the committed, worker-owned runtime home.
                verify = getattr(self.admission, "verify_split_startup", None)
                if (not callable(verify) or verify(challenge.state, listener[1], runtime_identity,
                                                   split.uid, split.gid, split.configuration_sha) is not True):
                    raise SupervisorError("MANAGED_SPLIT_STARTUP_UNPROVEN")
            elif listener is not None:
                # The host must attest its closed ingress for this exact
                # listener; the legacy selection-only check cannot attest it.
                verify = getattr(self.admission, "verify_private_startup", None)
                if not callable(verify) or verify(challenge.state, listener[1]) is not True:
                    raise SupervisorError("MANAGED_STARTUP_ADMISSION_UNPROVEN")
            return self._spawn_selected(challenge, executable, runtime, info, dev, ino, listener)

    def _spawn_selected(self, challenge, release_fd, home_fd, info, dev, ino, listener):
        if listener is not None:
            if self._private_listener_used:
                raise SupervisorError("MANAGED_INGRESS_REUSE_REFUSED")
            # The host owns the original bound endpoint. Even on uncertainty,
            # never start a replacement that can consume its old backlog.
            self._private_listener_used = True
        reports, write_fd = os.pipe()
        split = self._split_worker
        command = [self.node_path, "--preserve-symlinks", "--preserve-symlinks-main",
                   f"/proc/self/fd/{release_fd}/src/managed-main.mjs",
                   str(release_fd), str(home_fd), "-" if split else str(self.slot), str(write_fd),
                   challenge.state.active, challenge.nonce, dev, ino]
        descriptors = (release_fd,home_fd,write_fd) if split else (release_fd,home_fd,self.slot,write_fd)
        if listener is not None:
            fd, identity, _ = listener
            command.extend((str(fd), identity))
            descriptors += (fd,)
        if split:
            command.extend((str(split.uid),str(split.gid)))
        launch = subprocess.Popen if split is None else split.launch
        environment = {"LANG":"C.UTF-8", "AGENT_WEB_HOME":self.managed.home if split is None else split.home,
                       "AGENT_WEB_RELEASE_SHA":challenge.state.active,
                       "AGENT_WEB_RELEASE_VERSION":info["manifest"]["version"],
                       "AGENT_WEB_HEALTH_NONCE":challenge.nonce}
        if split is not None:
            environment["AGENT_WEB_CONFIGURATION_SHA"] = split.configuration_sha
        try:
            proc = launch(command, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, pass_fds=descriptors,
                          env=environment)
        except BaseException:
            os.close(reports)
            raise
        finally:
            os.close(write_fd)
        worker = self.worker = _Worker(proc, reports, challenge)
        try:
            frame = worker.frame(self.timeout)
            identity = {"dev":dev, "ino":ino}
            if split is not None:
                identity.update(uid=split.uid,gid=split.gid,configurationSha=split.configuration_sha)
            if frame == worker.expected("ready", **identity) and self._confirmed_running(proc):
                if listener is not None and (not _observe_ingress(listener[2], challenge, self.timeout)
                                             or not self._confirmed_running(proc)):
                    return Observation(challenge,"unknown",False)
                worker.ready = True
                return Observation(challenge,"healthy",False)
            if frame == worker.expected("incompatible") and proc.wait(timeout=self.timeout) == 42:
                worker.release()
                self.worker = None
                return Observation(challenge,"failed",True)
        except (SupervisorError,OSError,ValueError,http.client.HTTPException,subprocess.TimeoutExpired):
            pass
        # Do not silently detach, signal, or start a replacement on a lost ACK.
        return Observation(challenge,"unknown",False)

    def start_active(self):
        """Host must attest protected ingress and its recovered startup policy."""
        if self.slot is None or self.worker is not None or self.update is not None:
            raise SupervisorError("MANAGED_PROCESS_SLOT_UNAVAILABLE")
        if self._split_worker is not None:
            with self.managed.open_split_launch() as (selection, release):
                return self._spawn(Challenge(selection,secrets.token_hex(32)),release,None)
        with self.managed.open_launch() as (selection, release, home):
            if self._private_listener is None and self.admission.verify_startup(selection) is not True:
                raise SupervisorError("MANAGED_STARTUP_ADMISSION_UNPROVEN")
            return self._spawn(Challenge(selection,secrets.token_hex(32)),release,home)

    def stop_current(self, expected):
        if self.worker is None or self.worker.challenge.state != expected:
            return False
        worker = self.worker
        try:
            worker.process.stdin.write(b'{"op":"stop"}\n')
            worker.process.stdin.flush()
            if (worker.frame(self.timeout) != worker.expected("stopped")
                    or worker.process.wait(timeout=self.timeout) != 0):
                return False
        except (SupervisorError,OSError,subprocess.TimeoutExpired):
            return False
        worker.release()
        self.worker = None
        return True

    def stop_previous(self, lease, expected):
        return self.held(lease) and self.stop_current(expected)

    def launch_and_observe(self, lease, challenge, release_fd):
        if (not self.held(lease) or self.update is None or self.update[1] != lease
                or self.admission.verify_cutover_start(lease,challenge) is not True):
            raise SupervisorError("MANAGED_PROCESS_FENCE_REQUIRED")
        with self.managed._home() as home:
            return self._spawn(challenge, release_fd, home)

    def resume(self, lease, challenge, *, verify_before_open):
        if (not self.held(lease) or not self._live_selection(challenge.state) or self.worker.challenge != challenge
                or self.update is None or self.update[1] != lease):
            return False
        def verify():
            return (self._live_selection(challenge.state) and self.worker.challenge == challenge
                    and verify_before_open() is True and self._live_selection(challenge.state)
                    and self.worker.challenge == challenge)
        restored = self.admission.resume(lease, challenge, verify_before_open=verify)
        if restored is True:
            self.update = None
        return restored
