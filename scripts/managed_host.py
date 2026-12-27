"""Installed bridge for a separately trusted managed-host supervisor.

Not a public endpoint or a daemon. The host chooses the protected writer
directory, owns the single launch route and verifies real owner consent.
An ordinary install/launch is not implicitly enrolled or made update-enabled.
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import os
import stat
from types import ModuleType

import install
from protected_release_cutover import ProtectedReleaseCutover
from protected_release_state import BACKUP_NAME, HASH, ID, Intent, State
from protected_web_update import (UpdatePlan, attempt_for, preflight_pending_protocol,
                                  run_update, snapshot_sha256)
from verified_update_artifact import LocalSignedArtifact

MAX_MANAGED_CLAIM = 4096


class ManagedHostError(RuntimeError):
    pass


@dataclass(frozen=True)
class EnrollmentPlan:
    home: str
    home_identity: tuple
    writer_identity: tuple
    backup_identity: tuple
    initial_journal: str
    state_digest: str
    settings_digest: str
    active: str
    key_fingerprint: str

    @property
    def digest(self):
        return install.digest(install.canonical(asdict(self)))


@dataclass(frozen=True)
class ConfigurationDraft:
    selection: State
    home_claim_sha256: str
    connection: bytes
    emblem_path: str | None

    @property
    def digest(self):
        return install.digest(install.canonical({"selection": asdict(self.selection),
            "homeClaimSha256": self.home_claim_sha256, "connectionSha256": install.digest(self.connection),
            "emblemPath": self.emblem_path}))


@dataclass(frozen=True)
class ConfigurationPlan:
    discovery: ConfigurationDraft
    configuration: bytes

    @property
    def digest(self):
        return install.digest(install.canonical({"discoverySha256": self.discovery.digest,
                                                "configurationSha256": install.digest(self.configuration)}))


def _identity(fd):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ManagedHostError("MANAGED_HOME_UNSAFE")
    return (info.st_dev, info.st_ino)


class ManagedInstall:
    def __init__(self, home, writer_directory):
        self.home = install.absolute_path(home)
        writer_directory = install.absolute_path(writer_directory)
        if os.path.commonpath((self.home, writer_directory)) in (self.home, writer_directory):
            raise ManagedHostError("MANAGED_ROOTS_OVERLAP")
        self.store = ProtectedReleaseCutover(writer_directory)
        self._configurator_cache = None

    def _configurator(self, selection):
        # Load the delivered configurator, not a module of the caller's host.
        with self.store.open_selected(selection) as release:
            info, _ = install.inspect_bundle(release)
            with install.subdir(release,["scripts"]) as directory:
                source = install.read_file(directory,"configure.py")
            source_digest = install.digest(source)
            if source_digest != info["manifest"]["files"].get("scripts/configure.py"):
                raise ManagedHostError("MANAGED_CONFIGURATOR_CHANGED")
        key = (selection.active,source_digest)
        if self._configurator_cache is not None and self._configurator_cache[0] == key:
            return self._configurator_cache[1]
        configurator = ModuleType("_awi_managed_configurator")
        exec(compile(source,"<verified managed release: configure.py>","exec"),configurator.__dict__)
        if not callable(getattr(configurator, "_apply_create_only", None)):
            raise ManagedHostError("MANAGED_CONFIGURATOR_UNAVAILABLE")
        self._configurator_cache = (key,configurator)
        return configurator

    def plan_enrollment(self, key_fingerprint):
        if type(key_fingerprint) is not str or not HASH.fullmatch(key_fingerprint):
            raise ManagedHostError("MANAGED_KEY_INVALID")
        with install.open_absolute_dir(self.home) as home, self.store.open_backups() as backups:
            if install.read_file(home, install.MANAGED_CLAIM, missing=True, private=True) is not None:
                raise ManagedHostError("MANAGED_HOME_ALREADY_CLAIMED")
            selected, _ = install.snapshot_fd(home)
            if (not selected["initial_journal_sha256"] or not selected["state"]["active"]
                    or selected["state"]["previous"] is not None):
                raise ManagedHostError("MANAGED_INITIAL_INSTALL_REQUIRED")
            plan = EnrollmentPlan(self.home, _identity(home), self.store.directory_identity(),
                                  _identity(backups), selected["initial_journal_sha256"],
                                  selected["state_sha256"], selected["settings_sha256"],
                                  selected["state"]["active"], key_fingerprint)
            if len(install.canonical(asdict(plan))) > MAX_MANAGED_CLAIM:
                raise ManagedHostError("MANAGED_CLAIM_TOO_LARGE")
            return plan

    def enroll(self, plan, confirm, *, verify_owner, verify_quiesced):
        """Enroll only while the host fences all prior launches/processes.

        The install lock serializes cooperating launchers during enrolment, but
        is not proof that a process executed before it was acquired has stopped.
        """
        if (type(plan) is not EnrollmentPlan or confirm != plan.digest or not callable(verify_owner)
                or not callable(verify_quiesced)
                or self.plan_enrollment(plan.key_fingerprint) != plan or verify_owner(plan) is not True):
            raise ManagedHostError("MANAGED_ENROLLMENT_NOT_AUTHORIZED")
        with install.open_absolute_dir(self.home) as home:
            lock = os.open(".install.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=home)
            try:
                entry = os.fstat(lock)
                if (not stat.S_ISREG(entry.st_mode) or entry.st_uid != os.geteuid()
                        or entry.st_nlink != 1 or entry.st_mode & 0o077 or entry.st_size != 0):
                    raise ManagedHostError("MANAGED_INSTALL_LOCK_UNSAFE")
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                visible = os.stat(".install.lock", dir_fd=home, follow_symlinks=False)
                if ((entry.st_dev, entry.st_ino) != (visible.st_dev, visible.st_ino)
                        or _identity(home) != plan.home_identity
                        or self.plan_enrollment(plan.key_fingerprint) != plan):
                    raise ManagedHostError("MANAGED_ENROLLMENT_STALE")
                if verify_quiesced(plan) is not True:
                    raise ManagedHostError("MANAGED_PRIOR_LAUNCH_UNPROVEN")
                install.reconcile_completed_initial(home, self.home)
                self.store.stage(os.path.join(self.home, "releases", plan.active), plan.active)
                if self.plan_enrollment(plan.key_fingerprint) != plan or verify_quiesced(plan) is not True:
                    raise ManagedHostError("MANAGED_ENROLLMENT_STALE")
                claim = install.canonical(asdict(plan))
                # Claim first, create-only. A crash before writer genesis
                # leaves the home blocked, never claimable by another writer.
                install.create_initial_file(home, install.MANAGED_CLAIM, claim)
                return self.store.initialize(plan.active, key_fingerprint=plan.key_fingerprint,
                                             home_identity=plan.home_identity, home_claim=plan.digest)
            finally:
                os.close(lock)

    @contextmanager
    def _home(self):
        with install.open_absolute_dir(self.home) as fd, self.store.open_backups() as backups:
            raw = install.read_file(fd, install.MANAGED_CLAIM, limit=MAX_MANAGED_CLAIM, private=True)
            claim = install.parse_json(raw, "MANAGED_CLAIM_INVALID")
            writer = [list(pair) for pair in self.store.directory_identity()]
            if (not isinstance(claim, dict) or claim.get("writer_identity") != writer
                    or claim.get("backup_identity") != list(_identity(backups))):
                raise ManagedHostError("MANAGED_CLAIM_INVALID")
            self.store.assert_managed_home(_identity(fd), install.digest(raw))
            yield fd

    def _claim_digest(self, home):
        return install.digest(install.read_file(home, install.MANAGED_CLAIM, limit=MAX_MANAGED_CLAIM, private=True))

    def _config_selection(self):
        selected = self.store.state()
        if (selected.generation != 0 or selected.previous is not None
                or self.store.pending_update() is not None):
            raise ManagedHostError("MANAGED_INITIAL_CONFIGURATION_ONLY")
        return selected

    def configuration_draft(self, connection, emblem_path=None):
        """Non-secret draft: no credential, emblem or Gateway reads."""
        if not isinstance(connection,dict) or ("schema" in connection and
                (type(connection["schema"]) is not int or connection["schema"] != 1)):
            raise ManagedHostError("MANAGED_CONFIGURATION_INVALID")
        with self._home() as home:
            selection = self._config_selection()
            claim = self._claim_digest(home)
            normalized = self._configurator(selection).check_connection(
                {key:value for key,value in connection.items() if key != "schema"})
            return ConfigurationDraft(selection, claim, install.canonical(normalized),
                                      None if emblem_path is None else install.absolute_path(emblem_path))

    def _check_config_host(self, draft, verify_isolated, verify_gateway):
        with self._home() as home:
            if self._config_selection() != draft.selection or self._claim_digest(home) != draft.home_claim_sha256:
                raise ManagedHostError("MANAGED_CONFIGURATION_STALE")
        if not callable(verify_isolated) or verify_isolated(draft) is not True:
            raise ManagedHostError("MANAGED_CONFIGURATION_ISOLATION_UNPROVEN")
        if not callable(verify_gateway) or verify_gateway(draft) is not True:
            raise ManagedHostError("MANAGED_GATEWAY_PEER_UNPROVEN")

    def plan_configuration(self, draft, confirm, *, verify_owner, verify_isolated, verify_gateway):
        """Check the exact local endpoint only after owner consent and host proof."""
        if (type(draft) is not ConfigurationDraft or confirm != draft.digest or not callable(verify_owner)
                or verify_owner(draft) is not True):
            raise ManagedHostError("MANAGED_DISCOVERY_NOT_CONFIRMED")
        with self._home():
            slot = self.store.claim_process_slot()
            try:
                def check():
                    self._check_config_host(draft, verify_isolated, verify_gateway)
                check()
                configuration = self._configurator(draft.selection).make_plan(
                    self.home, install.parse_json(draft.connection), draft.emblem_path, before_probe=check)
                if install.canonical(configuration["connection"]) != draft.connection:
                    raise ManagedHostError("MANAGED_CONFIGURATION_INVALID")
                check()
                return ConfigurationPlan(draft, install.canonical(configuration))
            finally:
                os.close(slot)

    def _configuration_marker(self, home):
        with install.subdir(home,["config"]) as directory:
            args = {"limit": 2048, "missing": True, "private": True}
            pending = install.read_file(directory,".configure-pending.json",**args)
            complete = install.read_file(directory,".configure-complete.json",**args)
        if pending is None or complete != pending:
            raise ManagedHostError("MANAGED_CONFIGURATION_UNPROVEN")
        return install.digest(complete)

    def _check_configuration(self, home):
        marker = self._configuration_marker(home)
        self.store.assert_managed_configuration(self._claim_digest(home),marker)
        selection = self.store.state()
        try:
            # Only local verification of previously authorized configuration,
            # no network probe and no new credential prompt.
            _, before = self._configurator(selection).inspect(self.home)
        except install.InstallError:
            raise ManagedHostError("MANAGED_CONFIGURATION_CHANGED") from None
        if (before["commitSha256"] != marker or tuple(before["homeIdentity"]) != _identity(home)
                or self.store.state() != selection):
            raise ManagedHostError("MANAGED_CONFIGURATION_CHANGED")

    def apply_configuration(self, plan, confirm, *, verify_owner, verify_isolated,
                            verify_gateway, read_credentials=None):
        """Supported first setup; does not replace existing settings or credentials.

        The independently trusted host must enforce isolation from all other
        configuration writers throughout the operation, not just attest mode 0700.
        """
        if (type(plan) is not ConfigurationPlan or type(plan.discovery) is not ConfigurationDraft
                or confirm != plan.digest or not callable(verify_owner)
                or not callable(verify_isolated) or verify_owner(plan) is not True):
            raise ManagedHostError("MANAGED_CONFIGURATION_NOT_CONFIRMED")
        config = install.parse_json(plan.configuration, "MANAGED_CONFIGURATION_INVALID")
        draft = plan.discovery
        if (not isinstance(config,dict) or config.get("home") != self.home
                or install.canonical(config.get("connection")) != draft.connection
                or config.get("emblemSource") != draft.emblem_path
                or install.canonical(config) != plan.configuration):
            raise ManagedHostError("MANAGED_CONFIGURATION_INVALID")
        with self._home():
            slot = self.store.claim_process_slot()
            try:
                def check():
                    self._check_config_host(draft, verify_isolated, verify_gateway)
                check()
                configurator = self._configurator(draft.selection)
                confirmation = config["plan_sha256"]
                configurator.revalidate_plan(config,confirmation,before_probe=check)
                credentials = None
                if config["expected"]["auth.json"] is None:
                    reader = configurator.local_credentials if read_credentials is None else read_credentials
                    credentials = reader()
                result = configurator._apply_create_only(config,confirmation,credentials,
                                                         fixture=False,before_write=check,before_probe=check)
                check()
                with self._home() as home:
                    marker = self._configuration_marker(home)
                    self.store.record_managed_configuration(draft.selection,draft.home_claim_sha256,marker)
                return result
            finally:
                os.close(slot)

    @contextmanager
    def open_launch(self):
        """Give the trusted supervisor the committed selection and checked FDs."""
        with self._home() as home:
            self._check_configuration(home)
            selection = self.store.state()
            if self.store.pending_update() is not None:
                raise ManagedHostError("MANAGED_UPDATE_RECONCILIATION_REQUIRED")
            with self.store.open_selected(selection) as release:
                if self.store.pending_update() is not None:
                    raise ManagedHostError("MANAGED_UPDATE_RECONCILIATION_REQUIRED")
                yield selection, release, home

    @contextmanager
    def open_split_launch(self):
        """Pin the enrolled writer's selection; no second auth/config copy.

        This must be used only by the split supervisor, which separately
        verifies the host's approval of the worker configuration. The worker
        itself must load that exact commit before contacting its Gateway.
        """
        with self._home():
            selection = self.store.state()
            if self.store.pending_update() is not None:
                raise ManagedHostError("MANAGED_UPDATE_RECONCILIATION_REQUIRED")
            with self.store.open_selected(selection) as release:
                if self.store.pending_update() is not None or self.store.state() != selection:
                    raise ManagedHostError("MANAGED_UPDATE_RECONCILIATION_REQUIRED")
                yield selection, release

    def plan_update(self, host, artifact, *, candidate, target, switch_id, rollback_id, backup_name,
                    append_only_paths=()):
        """Stage a local bundle without executing it; authorize only the resulting exact plan."""
        if type(artifact) is not LocalSignedArtifact:
            raise ManagedHostError("MANAGED_ARTIFACT_INVALID")
        if (type(switch_id) is not str or not ID.fullmatch(switch_id)
                or type(rollback_id) is not str or not ID.fullmatch(rollback_id)
                or switch_id == rollback_id or type(backup_name) is not str or not BACKUP_NAME.fullmatch(backup_name)):
            raise ManagedHostError("MANAGED_UPDATE_IDS_INVALID")
        with self._home() as home:
            self._check_configuration(home)
            if self.store.pending_update() is not None:
                raise ManagedHostError("MANAGED_UPDATE_RECONCILIATION_REQUIRED")
            active = self.store.state()
            self.store.stage(candidate, target)
            # Refuse known-incompatible content before producing a plan; the
            # commit boundary independently repeats this check.
            preflight_pending_protocol(self.store, active, target)
            proof = artifact.verify(self.store, active, target, node_path=host.node_path)
            snapshot = snapshot_sha256(home)
            self._check_configuration(home)
            order = install.digest(install.canonical({"selection": asdict(active), "artifact": asdict(proof),
                "backup": backup_name, "snapshot": snapshot, "operations": [switch_id, rollback_id],
                "append_only_paths": append_only_paths}))
            following = State(active.installation, active.generation + 1, target, active.active)
            plan = UpdatePlan(Intent(switch_id, order, active, target, "update"),
                              Intent(rollback_id, order, following, active.active, "rollback"),
                              backup_name, snapshot, proof, append_only_paths)
            attempt_for(plan)
            return plan

    def apply_update(self, host, plan, confirm, *, artifact):
        if confirm != attempt_for(plan).binding:
            raise ManagedHostError("MANAGED_UPDATE_NOT_CONFIRMED")
        with self._home() as home, self.store.open_backups() as backups:
            self._check_configuration(home)
            return run_update(self.store, host, plan, artifact=artifact, data_fd=home, backup_fd=backups)
