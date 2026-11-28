"""The state builder: resolved declarations written straight into the compiler's ``RecipeState``.

:func:`~tundravm.declarative.lower.lower` decides how variants map onto
profiles (the default one, profiles that extend it, standalone ones);
:class:`StateBuilder` writes each profile's :class:`~tundravm.models.ProfileState`
from a variant's declarations, in declaration order. Hooks keep their order
within a phase, runtime-init steps their priorities, and the runtime tools
(keys, disks, secrets) are rendered by ``tundravm._modules`` and recorded per
profile for ``check()``.

Nothing here touches the network; ``Path`` contents are read here.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shlex
import stat
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from tundravm._modules import (
    DiskEncryption,
    DiskSpec,
    KeyGeneration,
    KeySpec,
    SecretDelivery,
    instance_key,
    power_button,
    root_mode,
)
from tundravm._modules import execution as gate
from tundravm._modules import probe as probe_module
from tundravm._modules import tdxs as _tdxs
from tundravm._modules.base import TPM_PROGRAMS, Module, tools_source
from tundravm._modules.disk_encryption import (
    DISK_ENCRYPTION_BUILD_PACKAGES,
)
from tundravm._modules.init import wait_units
from tundravm._modules.key_generation import (
    KEY_GENERATION_BUILD_PACKAGES,
)
from tundravm._modules.probe import Probe
from tundravm._modules.secret_delivery import (
    BUILTIN_SECRET_PROVIDER,
    SECRET_DELIVERY_BUILD_PACKAGES,
)
from tundravm._platforms import azure, gcp
from tundravm._source import (
    BuildRecipe,
    GitSource,
    HttpSource,
    LocalSource,
    ScriptBuild,
    SourceBuild,
)
from tundravm._source import Install as SourceInstall
from tundravm._units.render import activation_unit, dropin_unit, render
from tundravm.errors import ValidationError
from tundravm.models import (
    MODULES_PATH,
    NETWORK_SETUP_UNIT,
    VALID_PHASES,
    CommandSpec,
    ContainerSpec,
    DebloatConfig,
    FileEntry,
    FileKind,
    GroupSpec,
    HookSpec,
    InitScriptEntry,
    OutputTarget,
    PartitionSpec,
    Phase,
    ProfileState,
    RecipeState,
    RepositorySpec,
    SecretSchema,
    SecretSpec,
    SecretTarget,
    ServiceSpec,
    TemplateEntry,
    UnitAction,
    UnitStateSpec,
    UserSpec,
    enable_unit,
    ships_unit,
    unit_name,
)

from ._network import HOSTS_FILE, hosts_file
from .model import (
    BootStep,
    Build,
    ContainerRoot,
    Debloat,
    Declaration,
    Declared,
    Disk,
    DropIn,
    ExternalDelivery,
    File,
    FileTree,
    Git,
    Group,
    Hook,
    Hosts,
    Kernel,
    KernelConfig,
    Key,
    Local,
    Mount,
    Package,
    Partition,
    Ready,
    Ref,
    Repository,
    RuntimeTools,
    Secret,
    SecretEnv,
    SecretFile,
    Secrets,
    Service,
    Setting,
    Target,
    Task,
    Template,
    Unit,
    UnitOutput,
    UnitReady,
    User,
    account_clash,
    recorded_local,
)
from .resolve import CLOUD_TARGETS, builtin_steps, order_hooks, step_nodes
from .systemd import UNIT_REF_KINDS, Condition, Dynamic, Root, UnitTarget, target_unit

INIT_SERVICE = "runtime-init.service"
UNIT_DIRECTORY = "/usr/lib/systemd/system"
NEEDS_DROPIN = "10-tundravm-needs.conf"
"""The drop-in a packaged :class:`Unit` waits for the steps it ``needs`` through."""
BUILD_SOURCES = ("Build", "BuildSources")
"""Per-variant ``Setting``: ``src[:dest]`` host directories mounted into the build."""
STRIP_IMAGE_VERSION = """sed -i '/^IMAGE_VERSION=/d' "$BUILDROOT/usr/lib/os-release" """
"""The finalize hook that drops ``IMAGE_VERSION`` from os-release for reproducible attestation."""

_ENV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# systemd resource limits (``Limit<RESOURCE>=``), see systemd.exec(5).
_LIMIT_RESOURCES = frozenset(
    {
        "AS",
        "CORE",
        "CPU",
        "DATA",
        "FSIZE",
        "LOCKS",
        "MEMLOCK",
        "MSGQUEUE",
        "NICE",
        "NOFILE",
        "NPROC",
        "RSS",
        "RTPRIO",
        "RTTIME",
        "SIGPENDING",
        "STACK",
    }
)


@dataclass(slots=True)
class StateBuilder:
    """Writes resolved declarations into :attr:`state`, one profile at a time.

    :attr:`modules` holds the runtime-tool configurations applied to each
    profile, which ``check()`` inspects.
    """

    state: RecipeState
    modules: dict[str, list[Module]] = field(default_factory=dict)

    # ── profiles ────────────────────────────────────────────────────────

    def strip_image_version(self, *, enabled: bool) -> None:
        """Add (or remove) the default profile's IMAGE_VERSION strip hook."""
        profile = self.state.ensure_profile(self.state.default_profile)
        if enabled:
            _shell(profile, STRIP_IMAGE_VERSION, phase="finalize")
            return
        if "finalize" in profile.phases:
            profile.phases["finalize"] = [
                cmd for cmd in profile.phases["finalize"] if "IMAGE_VERSION" not in cmd.argv[0]
            ]
            profile.hooks = [h for h in profile.hooks if not _is_strip_hook(h)]

    def root_size(self, name: str, size: str) -> None:
        """Cap profile *name*'s initramfs root tmpfs at *size*: ``systemd-remount-fs``
        remounts ``/`` with the options ``/etc/fstab`` gives it; the profiles extending it
        inherit it."""
        profile = self.state.ensure_profile(name)
        _add_file(profile, "/etc/fstab", ROOT_FSTAB.format(size=size))

    def extending(self, name: str) -> None:
        """Declare profile *name*, extending the default profile."""
        self.state.set_extends(name, self.state.default_profile)

    def standalone(self, name: str) -> None:
        """Declare profile *name* standalone; it gets the default profile's strip hook."""
        self.state.set_extends(name, None)
        default = self.state.ensure_profile(self.state.default_profile)
        profile = self.state.ensure_profile(name)
        strip = next((h for h in default.hooks if _is_strip_hook(h)), None)
        if strip is not None and not any(_is_strip_hook(h) for h in profile.hooks):
            profile.phases.setdefault("finalize", []).append(strip.command)
            profile.hooks.append(strip)

    def default_debloat(self, name: str) -> None:
        """Give standalone profile *name* the default debloat configuration."""
        _set_debloat(self.state.ensure_profile(name), _debloat_config())

    def targets(
        self, name: str, targets: Sequence[Target], *, inherited: Sequence[Target] | None
    ) -> None:
        """Set *targets* on profile *name* plus their platform integration, unless inherited.

        ``lower`` extends a cloud-targeted profile only with the same targets.
        """
        if inherited is not None and tuple(targets) == tuple(inherited):
            return
        assert inherited is None or not any(t in CLOUD_TARGETS for t in inherited)
        profile = self.state.ensure_profile(name)
        _set_targets(profile, targets)
        declared = len(profile.services)
        for target in targets:
            if target == "azure":
                self._azure(profile)
            elif target == "gcp":
                self._gcp(profile)
        _set_targets(profile, targets)  # platform integrations narrow the targets to their own
        # The cloud glue units come first, so a variant extending a cloud-targeted default
        # and one lowered standalone list (and enable) their units in the same order.
        glue = profile.services[declared:]
        del profile.services[declared:]
        profile.services[:0] = glue

    def hosts_files(self) -> None:
        """Write each profile's ``/etc/hosts`` from what it and the profiles it extends
        pin (:func:`hosts_file`), once every declaration and target is in: a profile that
        pins nothing of its own inherits the file."""
        for name, own in self.state.profiles.items():
            if own.hosts:
                effective = self.state.effective_profile(name)
                _add_file(own, HOSTS_FILE, hosts_file(effective.hosts))

    # ── declarations ────────────────────────────────────────────────────

    def declare(
        self,
        name: str,
        items: Sequence[Declaration],
        *,
        full: Sequence[Declaration],
        reemit: Sequence[Unit | Service | Task | Mount] = (),
    ) -> None:
        """Write *items* into profile *name*'s own state, in declaration order.

        *full* is the whole resolved variant: it decides runtime-init wiring. *reemit*
        units are written again so they wait for runtime-init.
        """
        profile = self.state.ensure_profile(name)
        steps = {step for step, _, _ in step_nodes(full)}
        hooks = iter(order_hooks([item for item in items if isinstance(item, Hook)]))
        units = declared_units(full)
        users = {item.name: item.owner for item in full if isinstance(item, User)}
        mounts = {item.mount for item in full if isinstance(item, Disk)}
        mounts |= {item.where for item in full if isinstance(item, Mount)}
        runtime_done = False
        for item in items:
            match item:
                case Package(role="runtime"):
                    profile.packages.add(item.name)
                case Package():
                    profile.build_packages.add(item.name)
                case File():
                    _file(profile, item)
                case FileTree():
                    _directory(profile, item)
                case Group():
                    _group(profile, item)
                case User():
                    _user(profile, item)
                case Unit():
                    _unit(profile, item, steps=steps, units=units)
                case Service():
                    _service(
                        profile,
                        item,
                        units,
                        users=users,
                        mounts=mounts,
                    )
                    _finish_service(profile, item)
                    _gate(profile, item.name)
                case Task():
                    _task(profile, item, users=users, units=units)
                    if item.schedule is not None:
                        _gate(profile, item.name)
                case Mount():
                    _mount(profile, item, steps=steps, units=units)
                case Template():
                    _template(profile, item)
                case Setting() if (item.section, item.key) == BUILD_SOURCES:
                    for value in item.values:
                        source, _, dest = value.partition(":")
                        if not source:
                            raise ValidationError(
                                f"Mkosi: settings= sets BuildSources={value!r}, which names no "
                                "host directory.",
                                hint="Write each value as 'src' or 'src:dest'.",
                            )
                        profile.build_sources.append((source, dest))
                case Hook():
                    hook = next(hooks)
                    _shell(profile, hook.script, phase=hook.phase, env=dict(hook.env), cwd=hook.cwd)
                case Repository():
                    profile.repositories.append(_repository(item))
                case Partition():
                    profile.partitions.append(
                        PartitionSpec(
                            name=item.name, size=item.size, mount_at=item.mount, fs=item.filesystem
                        )
                    )
                case Debloat():
                    _set_debloat(profile, _debloat(item))
                case Key() | Disk() | Secrets():
                    if not runtime_done:
                        self._runtime_tools(name, profile, items, dict(builtin_steps(full)))
                        runtime_done = True
                case Build():
                    self._build_from(profile, source_build(item))
                case Kernel():
                    profile.build_packages.update(item.build_packages)
                case ContainerRoot():
                    profile.containers.append(_container(item))
                case Hosts():
                    profile.hosts.extend(item.entries)
                case BootStep() | Setting() | KernelConfig() | RuntimeTools():
                    pass  # boot steps register below; the rest is per-tree configuration
        for unit in reemit:
            if isinstance(unit, Service):
                _service(profile, unit, units, users={unit.default_user}, mounts=mounts)
                _finish_service(profile, unit)
                _gate(profile, unit.name)
                continue
            if isinstance(unit, Task):
                _task(profile, unit, users={unit.unit[: -len(".service")]})
                if unit.schedule is not None:
                    _gate(profile, unit.name)
                continue
            if isinstance(unit, Mount):
                _mount(profile, unit, steps=steps, states=False)
                continue
            _unit(profile, unit, steps=steps, states=False, units=units)
        for step in (item for item in items if isinstance(item, BootStep)):
            profile.init_scripts.append(
                InitScriptEntry(
                    script=step.script,
                    name=step.name,
                    after=tuple(ref.step for ref in step.after),
                    before=tuple(ref.step for ref in step.before),
                )
            )

    def execution_gate(self, name: str, *, release: bool, default: bool, ships: bool) -> None:
        """Give profile *name* the execution gate (``tundravm._modules.execution``).

        *ships*: the profile writes the gate itself (the default profile, a standalone
        one), in the default variant's mode (*default* is its ``release``), so every
        profile shares one gate unit; a profile whose *release* differs sets its own mode
        through the gate's drop-in."""
        profile = self.state.ensure_profile(name)
        if ships:
            _add_file(profile, gate.GATE_SCRIPT, gate.SCRIPT, "0755")
            profile.services.append(gate.service(gate.execution(default)))
        if release != default:
            _add_file(profile, gate.GATE_DROPIN, gate.dropin(gate.execution(release)))

    def instance_key(self, name: str) -> None:
        """Give profile *name* the instance key's generator (``tundravm._modules.instance_key``):
        its script, its unit and ``openssl``. The profiles that ship the gate ship it."""
        profile = self.state.ensure_profile(name)
        _add_file(profile, instance_key.SCRIPT_PATH, instance_key.SCRIPT, "0755")
        profile.services.append(instance_key.service())
        profile.packages.add(instance_key.PACKAGE)

    def power_button(self, name: str) -> None:
        """Give profile *name* the ACPI power button's unit (``tundravm._modules.power_button``):
        acpid, its rule, and the package's own units masked."""
        profile = self.state.ensure_profile(name)
        _add_file(profile, power_button.RULE_PATH, power_button.RULE)
        profile.services.append(power_button.service())
        profile.packages.add(power_button.PACKAGE)
        for unit in power_button.MASKED_UNITS:
            _unit_state(profile, "mask", unit)

    def root_mode(self, name: str) -> None:
        """Give profile *name* the unit that makes the initramfs root ``root:root 0755``
        (``tundravm._modules.root_mode``); the profiles extending it inherit it."""
        self.state.ensure_profile(name).services.append(root_mode.service())

    def probe(self, name: str, probe: Probe) -> None:
        """Give profile *name* the boot probe (``tundravm._modules.probe``): its script,
        its unit and the binaries its checks run."""
        profile = self.state.ensure_profile(name)
        _add_file(profile, probe_module.SCRIPT_PATH, probe.script(), "0755")
        profile.services.append(probe.service())
        again = probe.again()
        if again is not None:
            profile.services.append(again)
        profile.keep_bins.update(probe.tools)

    def no_probe(self, name: str, probe: Probe | None) -> None:
        """Keep a production profile *name* from running the *probe* its development
        default ships, and its second run: a drop-in whose condition never holds."""
        text = (
            "# tundravm: a production profile runs no boot probe\n"
            f"[Unit]\nConditionPathExists=!{probe_module.SCRIPT_PATH}\n"
        )
        profile = self.state.ensure_profile(name)
        _add_file(profile, probe_module.DROPIN, text)
        if probe is not None and probe.again() is not None:
            _add_file(profile, probe_module.DROPIN_AGAIN, text)

    def issuer(self, name: str, *, release: bool) -> None:
        """Make profile *name*'s tdxs issuer follow its build (``tundravm._modules.tdxs``).

        A development profile whose tdxs has an issuer, and does not inherit the pick, gets
        the simulator's config and the script that picks at boot, which its ``tdxs.service``
        starts through. A production profile extending a development default gets
        ``tdxs.service`` back on the real config; the inherited simulator config stays,
        unread, and the gate never starts tdxs there without TDX anyway."""
        effective = self.state.effective_profile(name)
        unit = _tdxs.Tdxs().service_name
        service = next((s for s in effective.services if s.name == unit), None)
        if service is None:
            return
        own = self.state.ensure_profile(name)
        picks = service.command[:1] == (_tdxs.ISSUER_SCRIPT,)
        if release:
            if picks:
                _put_service(own, replace(service, command=_tdxs.real(service.command)))
            return
        config = next(
            (e.content for e in effective.files if e.path == _tdxs.TDXS_DEFAULT_CONFIG_PATH),
            None,
        )
        issuer = _tdxs.issuer_of(config) if isinstance(config, str) else None
        if picks or config is None or issuer is None:
            return
        _add_file(own, _tdxs.SIMULATOR_CONFIG_PATH, _tdxs.simulator_config(str(config), issuer))
        _add_file(own, _tdxs.ISSUER_SCRIPT, _tdxs.issuer_script(issuer), "0755")
        _put_service(own, replace(service, command=_tdxs.picking(service.command)))

    # ── source builds and runtime tools ─────────────────────────────────

    def _build_from(self, profile: ProfileState, spec: SourceBuild) -> None:
        """Record *spec* and its cached build hook (pinned through the lockfile at compile)."""
        if spec.name in profile.source_builds:
            raise ValidationError(
                f"Source build {spec.name!r} is already declared.",
                hint="Give each source build a unique name.",
                context={"profile": profile.name, "build_from": spec.name},
            )
        profile.build_packages.update(spec.build_packages())
        profile.source_builds[spec.name] = spec
        _shell(profile, spec.render(), phase="build")

    def _runtime_tools(
        self,
        name: str,
        profile: ProfileState,
        items: Sequence[Declaration],
        after: Mapping[str, tuple[str, ...]],
    ) -> None:
        """Configure key generation, disk setup and secret delivery for *items*, in that order.

        *after* maps each built-in step to the steps it runs after.
        """
        tools = next((item for item in items if isinstance(item, RuntimeTools)), None)
        source = tools_source() if tools is None else _lowered_source(tools.source)
        paths = tools or RuntimeTools(_declared(source))
        keys = [item for item in items if isinstance(item, Key)]
        disks = [item for item in items if isinstance(item, Disk)]
        secrets = [item for item in items if isinstance(item, Secrets)]
        secret_paths = _secret_paths(paths, secrets)
        applied = self.modules.setdefault(name, [])
        if keys:
            keygen = KeyGeneration(
                keys=tuple(_key_spec(k) for k in keys), config_path=paths.key_config, source=source
            )
            profile.build_packages.update(KEY_GENERATION_BUILD_PACKAGES)
            self._build_from(profile, keygen.source_spec())
            if any(spec.tpm_enabled() for spec in keygen.keys):
                profile.packages.update(TPM_PROGRAMS.values())
            _add_file(profile, keygen.config_path, keygen.render_config())
            handed = any(key.strategy == "pipe" for key in keys)
            _runtime_init(profile, keygen.init_script(), "keys", after, waits=handed)
            applied.append(keygen)
        if disks:
            setup = DiskEncryption(
                disks=tuple(_disk_spec(d, keys) for d in disks),
                config_path=paths.disk_config,
                source=source,
            )
            profile.build_packages.update(DISK_ENCRYPTION_BUILD_PACKAGES)
            self._build_from(profile, setup.source_spec())
            profile.packages.update(setup.packages())
            _add_file(profile, setup.config_path, setup.render_config())
            _runtime_init(profile, setup.render_init_script(), "disks", after)
            owners = setup.owner_service()
            if owners is not None:
                profile.services.append(owners)
            applied.append(setup)
        waited: set[str] = set()
        for entry, (config_path, manifest_path) in zip(secrets, secret_paths, strict=True):
            delivery = SecretDelivery(
                secrets=tuple(_secret_spec(s) for s in entry.entries),
                host=entry.host,
                port=entry.port,
                ssh_dir=entry.ssh_directory,
                key_path=entry.ssh_key_path,
                ssh_login=entry.ssh_login,
                ssh_authorized_keys=entry.ssh_authorized_keys,
                ssh_command=entry.ssh_command,
                ssh_terminal=entry.ssh_terminal,
                store_at=_store_name(entry),
                config_path=config_path,
                manifest_path=manifest_path,
                source=source,
                env_suffix=None if len(secrets) == 1 else entry.name,
                provider=BUILTIN_SECRET_PROVIDER if entry.delivery is None else entry.delivery.name,
                provider_supports=() if entry.delivery is None else entry.delivery.supports,
                volumes=_unlocked_volumes(disks, keys),
                attested_tls=entry.attested_tls,
                owners=tuple(disk.name for disk in disks if disk.owner),
                containers=entry.containers,
                container_owners=entry.container_owners,
            )
            spec = delivery.source_spec()
            if spec.name not in profile.source_builds:  # a second delivery reuses the binary
                profile.build_packages.update(SECRET_DELIVERY_BUILD_PACKAGES)
                self._build_from(profile, spec)
            profile.secrets.extend(delivery.secrets)
            _add_file(profile, delivery.config_path, delivery.render_config())
            _add_file(profile, delivery.manifest_path, delivery.render_manifest())
            for path, dropin in delivery.service_dropins().items():
                _add_file(profile, path, dropin)
            _runtime_init(profile, delivery.init_script(), "secrets", after)
            profile.services.append(delivery.service())
            applied.append(delivery)
            external = entry.delivery
            if external is not None and external.waits and external.step not in waited:
                waited.add(external.step)
                _runtime_init(profile, _delivery_wait(external), external.step, after)

    def _azure(self, profile: ProfileState) -> None:
        """The Azure integration: its packages, the provisioning script, its enabled unit."""
        profile.packages.update(azure.AZURE_PACKAGES)
        _add_file(
            profile, "/usr/bin/azure-complete-provisioning", azure.AZURE_PROVISIONING_SCRIPT, "0755"
        )
        network_setup = ships_unit(self.state.effective_profile(profile.name), NETWORK_SETUP_UNIT)
        provisioning = azure.provisioning_task(network_setup)
        _glue_group(profile, provisioning)
        _task(profile, provisioning, users=())
        _set_targets(profile, ("azure",))

    def _gcp(self, profile: ProfileState) -> None:
        """The GCP integration: the metadata server's name, hostname and forwarded-IP
        routes, Google's disk naming rules and their NVMe helper, each unit gated to Compute
        Engine. DNS is ``TeeBase``'s over TLS: the metadata resolver speaks none."""
        profile.packages.update(("udev", *gcp.GCP_PACKAGES))
        profile.hosts.append(gcp.GCP_METADATA_HOST)
        _add_file(profile, gcp.HOSTNAME_SCRIPT_PATH, gcp.HOSTNAME_SCRIPT, "0755")
        hostname, routes = gcp.metadata_units()
        _glue_group(profile, hostname)
        _service(profile, hostname, users=())
        _add_file(profile, gcp.ROUTES_SCRIPT_PATH, gcp.ROUTES_SCRIPT, "0755")
        _glue_group(profile, routes)
        _task(profile, routes, users=())
        _add_file(profile, gcp.DISK_RULES_PATH, gcp.GCE_DISK_NAMING_RULES)
        _add_file(profile, gcp.NVME_ID_PATH, gcp.GOOGLE_NVME_ID, "0755")
        _shell(profile, gcp.NVME_HOST_IDS, phase="postinst")
        for unit in gcp.NVME_MASKED_UNITS:
            _unit_state(profile, "mask", unit)
        _set_targets(profile, ("gcp",))


ROOT_FSTAB = (
    "# tundravm: RootFS.initramfs(max_size=...); systemd-remount-fs applies it at boot.\n"
    "rootfs / tmpfs size={size} 0 0\n"
)

# ── ProfileState writes ──────────────────────────────────────────────────


def _is_strip_hook(hook: HookSpec) -> bool:
    return hook.phase == "finalize" and "IMAGE_VERSION" in hook.command.argv[0]


def _shell(
    profile: ProfileState,
    command: str,
    *,
    phase: Phase,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
) -> None:
    """Append *command* to *profile*'s *phase* scripts (``boot`` runs it at VM boot)."""
    if phase not in VALID_PHASES:
        raise ValidationError(
            f"Invalid phase {phase!r}.",
            hint=f"Expected one of: {', '.join(sorted(VALID_PHASES))}",
        )
    spec = CommandSpec(argv=(command,), env=dict(env or {}), cwd=cwd)
    profile.phases.setdefault(phase, []).append(spec)
    profile.hooks.append(HookSpec(phase=phase, command=spec))


def _delivery_wait(delivery: ExternalDelivery) -> str:
    """The ``delivery-<name>`` step's script: start *unit*, or poll for *ready_path*."""
    if delivery.unit is not None:
        return f"# {delivery.name}: start {delivery.unit} and wait for its start job\n" + (
            f"systemctl start {shlex.quote(delivery.unit)}\n"
        )
    path = shlex.quote(str(delivery.ready_path))
    wait = f"until [ -e {path} ]; do sleep 1; done\n"
    return f"# {delivery.name}: wait for {delivery.ready_path}\n{wait}"


def _runtime_init(
    profile: ProfileState,
    script: str,
    step: str,
    after: Mapping[str, tuple[str, ...]],
    *,
    waits: bool = False,
) -> None:
    profile.init_scripts.append(
        InitScriptEntry(script=script, name=step, after=after[step], waits=waits)
    )


def _add_file(profile: ProfileState, path: str, content: str | bytes, mode: str = "0644") -> None:
    profile.files.append(FileEntry(path=path, content=content, mode=mode))


def _put_service(profile: ProfileState, spec: ServiceSpec) -> None:
    """*spec* in *profile*, in place of the service of its name the profile holds."""
    for at, held in enumerate(profile.services):
        if held.name == spec.name:
            profile.services[at] = spec
            return
    profile.services.append(spec)


def _set_targets(profile: ProfileState, targets: Sequence[OutputTarget]) -> None:
    profile.output_targets = tuple(dict.fromkeys(targets))
    profile.output_targets_explicit = True


def _set_debloat(profile: ProfileState, config: DebloatConfig) -> None:
    profile.debloat = config
    profile.debloat_explicit = True


def _debloat_config(
    *,
    paths_remove: tuple[str, ...] | None = None,
    paths_skip: tuple[str, ...] = (),
    extra_remove_paths: tuple[str, ...] = (),
    paths_skip_for_profiles: Mapping[str, tuple[str, ...]] | None = None,
    systemd_minimize: bool = True,
    systemd_units_keep: tuple[str, ...] | None = None,
    extra_keep_units: tuple[str, ...] = (),
    systemd_bins_keep: tuple[str, ...] | None = None,
    keep_modules: bool | None = None,
    declared: bool = False,
) -> DebloatConfig:
    """An enabled ``DebloatConfig``; unset (or empty) lists keep the defaults."""
    defaults = DebloatConfig()
    return DebloatConfig(
        enabled=True,
        paths_remove=paths_remove or defaults.paths_remove,
        paths_skip=(*paths_skip, MODULES_PATH) if keep_modules else tuple(paths_skip),
        extra_remove_paths=tuple(extra_remove_paths),
        paths_skip_for_profiles=tuple(sorted((paths_skip_for_profiles or {}).items())),
        systemd_minimize=systemd_minimize,
        systemd_units_keep=systemd_units_keep or defaults.systemd_units_keep,
        extra_keep_units=tuple(extra_keep_units),
        systemd_bins_keep=systemd_bins_keep or defaults.systemd_bins_keep,
        keep_modules=keep_modules,
        declared=declared,
    )


def _debloat(item: Debloat) -> DebloatConfig:
    """*item*'s config."""
    if not item.enabled:
        return DebloatConfig(enabled=False)
    return _debloat_config(
        paths_remove=item.remove,
        paths_skip=item.keep_paths,
        extra_remove_paths=item.extra_remove,
        paths_skip_for_profiles={k: tuple(v) for k, v in item.keep_paths_by_variant.items()},
        systemd_minimize=item.minimize_systemd,
        systemd_units_keep=item.keep_units or None,
        extra_keep_units=item.keep_units_extra,
        systemd_bins_keep=item.keep_binaries,
        keep_modules=item.keep_modules,
        declared=True,
    )


def _repository(item: Repository) -> RepositorySpec:
    return RepositorySpec(
        name=item.name,
        url=item.url,
        suite=item.suite,
        components=tuple(item.components),
        keyring=item.keyring,
        priority=item.priority,
        in_image=item.in_image,
        sha256=item.sha256,
    )


def _glue_group(profile: ProfileState, unit: Service | Task) -> None:
    """Declare the group a root glue unit runs with: the firewall tells it from every other
    root process by that group, and lets only it reach the metadata server."""
    assert unit.group is not None
    _group(profile, Group(unit.group))


def _group(profile: ProfileState, group: Group) -> None:
    if any(g.name == group.name for g in profile.groups):
        raise ValidationError(
            f"Duplicate group name '{group.name}' in profile '{profile.name}'.",
            hint="Group names must be unique within a profile.",
            context={"group": group.name, "profile": profile.name},
        )
    profile.groups.append(GroupSpec(name=group.name, system=group.system, gid=group.gid))


def _user(profile: ProfileState, user: User) -> None:
    known = next((u for u in profile.users if u.name == user.name), None)
    if known is not None:
        clash = account_clash(user.name, known.owner, user.owner)
        if clash is not None:
            raise ValidationError(
                f"{clash[0]}, in profile {profile.name!r}.",
                hint=clash[1],
                context={"user": user.name, "profile": profile.name},
            )
        raise ValidationError(
            f"Duplicate user name '{user.name}' in profile '{profile.name}'.",
            hint="User names must be unique within a profile.",
            context={"user": user.name, "profile": profile.name},
        )
    same = next((u for u in profile.users if user.uid is not None and u.uid == user.uid), None)
    if same is not None:
        raise ValidationError(
            f"Users {same.name!r} and {user.name!r} both take uid {user.uid} in profile "
            f"{profile.name!r}, so useradd refuses the second.",
            hint="Rename one of them (a container's uid follows its user's name), or give "
            "one another uid=.",
            context={"user": user.name, "profile": profile.name},
        )
    profile.users.append(
        UserSpec(
            name=user.name,
            system=user.system,
            home=user.home,
            shell=user.shell,
            uid=user.uid,
            gid=user.primary_group,
            groups=tuple(user.groups),
            owner=user.owner,
        )
    )


# ── files ────────────────────────────────────────────────────────────────


def read_source(path: Path) -> str | bytes:
    """Read *path* as UTF-8 text, or as raw bytes when it is not valid UTF-8."""
    data = path.read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data


def _read(path: Path, *, owner: str) -> str | bytes:
    try:
        return read_source(path)
    except OSError as exc:
        raise ValidationError(
            f"{owner}: cannot read {path}: {exc.strerror or exc}.",
            hint="Relative paths resolve against the working directory; check the file exists.",
            context={"path": str(path)},
        ) from exc


def _read_text(path: Path, *, owner: str, hint: str) -> str:
    raw = _read(path, owner=owner)
    if isinstance(raw, bytes):
        raise ValidationError(f"{owner}: {path} is not UTF-8 text.", hint=hint)
    return raw


def _mode(mode: int) -> str:
    return f"{mode:04o}"


def walk_tree(root: Path, exclude: Sequence[str]) -> list[tuple[str, Path]]:
    """``(relative posix path, host path)`` of every file under *root* not *exclude*d.

    *exclude* holds fnmatch globs matched against the relative path (``*`` also
    matches ``/``); a matching directory is skipped whole. Symlinked directories
    are not followed.
    """
    patterns = (exclude,) if isinstance(exclude, str) else tuple(exclude)

    def excluded(rel: str) -> bool:
        return any(fnmatch.fnmatchcase(rel, pattern) for pattern in patterns)

    found: list[tuple[str, Path]] = []
    for current, dirnames, filenames in os.walk(root):
        base = Path(current).relative_to(root)
        dirnames[:] = sorted(d for d in dirnames if not excluded((base / d).as_posix()))
        for filename in sorted(filenames):
            rel = (base / filename).as_posix()
            if not excluded(rel) and (Path(current) / filename).is_file():
                found.append((rel, Path(current) / filename))
    return found


def _file(profile: ProfileState, item: File) -> None:
    content = item.content
    data = _read(content, owner=f'File("{item.path}")') if isinstance(content, Path) else content
    mode = item.mode
    if mode is None:  # File.copy: the execute bit git records, nothing else
        executable = isinstance(content, Path) and content.stat().st_mode & 0o111
        mode = 0o755 if executable else 0o644
    entries = profile.skeleton_files if item.stage == "skeleton" else profile.files
    entries.append(FileEntry(path=item.path, content=data, mode=_mode(mode)))


def _container(item: ContainerRoot) -> ContainerSpec:
    """*item* as the subimage the emitter writes, its files read as ``File`` reads them."""
    shipped = ProfileState(name=item.name)
    for entry in item.files:
        _file(shipped, entry)
    if item.hosts:
        _add_file(shipped, HOSTS_FILE, hosts_file(item.hosts))
    user = item.account
    passwd: tuple[str, ...] = ()
    group: tuple[str, ...] = ()
    if user is not None:
        gid = user.primary_group
        passwd = (f"{user.name}:x:{user.uid}:{gid}::{user.home or '/'}:{user.shell}",)
        group = (f"{user.name}:x:{gid}:",)
    return ContainerSpec(
        name=item.name,
        packages=tuple(sorted(set(item.packages))),
        files=tuple(shipped.files),
        directories=tuple(dict.fromkeys(item.directories)),
        mount_files=tuple(dict.fromkeys(item.mount_files)),
        passwd=passwd,
        group=group,
    )


def walk_directory(
    root: Path, exclude: Sequence[str], *, follow: bool
) -> list[tuple[str, Path, FileKind]]:
    """``(relative posix path, host path, kind)`` of what ``FileTree`` imports from *root*.

    Files, directories empty on the host, and (unless *follow*) symlinks, which
    are not descended into. *follow* reads through symlinks and descends into
    linked directories, each real directory once. *exclude* is as for
    :func:`walk_tree`.
    """
    patterns = tuple(exclude)

    def excluded(rel: str) -> bool:
        return any(fnmatch.fnmatchcase(rel, pattern) for pattern in patterns)

    found: list[tuple[str, Path, FileKind]] = []
    seen: set[Path] = set()
    for current, dirnames, filenames in os.walk(root, followlinks=follow):
        here = Path(current)
        if follow:
            real = here.resolve()
            if real in seen:
                dirnames[:] = []
                continue
            seen.add(real)
        base = here.relative_to(root)
        if base != Path(".") and not dirnames and not filenames:
            found.append((base.as_posix(), here, "directory"))
        kept = sorted(d for d in dirnames if not excluded((base / d).as_posix()))
        links = [] if follow else [d for d in kept if (here / d).is_symlink()]
        dirnames[:] = [d for d in kept if d not in links]
        for name in sorted(
            {*links, *(f for f in filenames if not excluded((base / f).as_posix()))}
        ):
            path = here / name
            rel = (base / name).as_posix()
            if not follow and path.is_symlink():
                found.append((rel, path, "symlink"))
            elif path.is_file():
                found.append((rel, path, "file"))
            elif path.is_symlink():
                raise ValidationError(
                    f"FileTree: symlink {path} points to nothing to follow.",
                    hint="Fix the link, exclude it, or pass symlinks='preserve' to ship it as is.",
                    context={"path": str(path)},
                )
    return sorted(found)


def _directory(profile: ProfileState, item: FileTree) -> None:
    """What lies under ``item.source``, at ``item.path`` (see :class:`FileTree`).

    Without *mode* each file and empty directory keeps its permission bits;
    with it every file gets *mode* and every empty directory 0755.
    """
    if not item.source.is_dir():
        raise ValidationError(
            f'Tree("{item.source}", "{item.path}"): {item.source} is not a directory.',
            hint='Pass a directory beside the image file: Tree("app/static", "/srv/www").',
            context={"path": item.path, "source": str(item.source)},
        )
    found = walk_directory(item.source, item.exclude, follow=item.symlinks == "follow")
    if not found:
        raise ValidationError(
            f'Tree("{item.source}", "{item.path}"): {item.source} holds no file to copy.',
            hint="Check src= and exclude=.",
        )
    entries = profile.skeleton_files if item.stage == "skeleton" else profile.files
    prefix = item.path.rstrip("/")
    for rel, host, kind in found:
        path = f"{prefix}/{rel}"
        if kind == "symlink":
            entries.append(FileEntry(path, os.readlink(host), "0777", kind="symlink"))
            continue
        kept = _mode(stat.S_IMODE(host.stat().st_mode))
        if kind == "directory":
            mode = kept if item.mode is None else "0755"
            entries.append(FileEntry(path, b"", mode, kind="directory"))
            continue
        mode = kept if item.mode is None else _mode(item.mode)
        entries.append(
            FileEntry(path, _read(host, owner=f'Tree("{item.source}", "{item.path}")'), mode)
        )


def _template(profile: ProfileState, item: Template) -> None:
    source = item.template
    if isinstance(source, Path):
        source = _read_text(
            source,
            owner=f"Template {item.path}",
            hint="Save the template as UTF-8, or ship binary content with File().",
        )
    variables = {k: str(v) for k, v in sorted(item.variables.items())}
    try:
        rendered = source.format_map(variables)
    except KeyError as exc:
        raise ValidationError(
            f"Template {item.path}: no value for placeholder {exc}.",
            hint="Add it to variables=, or write a literal brace as '{{' or '}}'.",
            context={"path": item.path},
        ) from exc
    mode = _mode(item.mode)
    if item.stage == "extra":
        profile.templates.append(
            TemplateEntry(
                path=item.path,
                template=source,
                variables=variables,
                rendered=rendered,
                mode=mode,
            )
        )
    else:
        profile.skeleton_files.append(FileEntry(path=item.path, content=rendered, mode=mode))


# ── units and services ───────────────────────────────────────────────────


def _unit(
    profile: ProfileState,
    unit: Unit,
    *,
    steps: Collection[str],
    states: bool = True,
    units: Collection[str] | None = None,
) -> None:
    """Ship or control *unit*, waiting for the units of the steps it needs.

    A shipped unit gets them in its own ``[Unit]`` section; a packaged one
    through the :data:`NEEDS_DROPIN` drop-in. Without *states* its enable,
    disable and mask lines are left to the profile it extends.
    """
    _refuse_outputs("Unit", unit.name, unit.needs)
    waits = wait_units(_steps(unit.needs), steps=steps)
    waits = (*waits, *ready_units(unit.needs))
    if unit.content is not None:
        content = unit.content
        if isinstance(content, Path):
            content = _read_text(
                content,
                owner=f"the unit file of {unit.name}",
                hint="Save the unit file as UTF-8; systemd units are text.",
            )
        if waits:
            content = inject_after_init(content, waits)
        _add_file(profile, f"{UNIT_DIRECTORY}/{unit.name}", content)
    elif waits:
        listed = " ".join(waits)
        dropin = f"{UNIT_DIRECTORY}/{unit_name(unit.name)}.d/{NEEDS_DROPIN}"
        _add_file(profile, dropin, render([("Unit", [("After", listed), ("Requires", listed)])]))
    if unit.dropin is not None:
        path = f"{UNIT_DIRECTORY}/{unit_name(unit.name)}.d/{unit.dropin.name}.conf"
        _add_file(profile, path, _dropin(unit, unit.dropin, units))
    if not states:
        return
    if unit.enabled is True:
        enable_unit(profile, unit.name)
    elif unit.enabled is False:
        _unit_state(profile, "disable", unit.name)
    if unit.masked:
        _unit_state(profile, "mask", unit.name)


def declared_units(items: Sequence[Declaration]) -> frozenset[str]:
    """The unit names the declarations in *items* render or control (relation refs resolve
    against them), with the ``.socket`` of a socket-activated ``Service`` and the
    ``.timer`` of a scheduled ``Task``."""
    names = {
        target_unit(item.ref)
        for item in items
        if isinstance(item, Declared) and item.ref.kind in UNIT_REF_KINDS
    }
    for item in items:
        if isinstance(item, Service) and item.socket is not None:
            names.add(unit_name(item.name).removesuffix(".service").removesuffix("@") + ".socket")
        elif isinstance(item, Task) and item.schedule is not None:
            names.add(item.unit.removesuffix(".service") + ".timer")
    return frozenset(names)


def _unit_state(profile: ProfileState, action: UnitAction, unit: str) -> None:
    spec = UnitStateSpec(action=action, unit=unit_name(unit))
    if spec not in profile.unit_states:
        profile.unit_states.append(spec)


def _service(
    profile: ProfileState,
    service: Service,
    units: Collection[str] | None = None,
    *,
    users: Collection[str] = (),
    mounts: Collection[str] = (),
) -> None:
    """Lower *service*; ``user=None`` declares its system user unless *users* has it.
    A ``write_paths`` entry on one of *mounts* (declared mount points) is created before
    start and ordered after its mount (:func:`_mounted_paths`)."""
    name = service.name
    for key, value in service.env.items():
        if not _ENV_KEY.fullmatch(key):
            raise ValidationError(
                f"Invalid environment variable name {key!r} for service '{name}'.",
                hint="Use letters, digits and underscores, not starting with a digit.",
            )
        if "\n" in value:
            raise ValidationError(
                f"Environment value for {key!r} in service '{name}' contains a newline.",
                hint="Use env_file= for multi-line values.",
            )
    if any(s.name == name for s in profile.services):
        raise ValidationError(
            f"Duplicate service name '{name}' in profile '{profile.name}'.",
            hint="Service names must be unique within a profile.",
            context={"service": name, "profile": profile.name},
        )
    command = service.exec_start
    fields = _unit_fields(name, service, units)
    if service.user is None:
        fields["user"] = _system_user(profile, service.default_user, users, f"Service {name!r}")
    elif isinstance(service.user, str):
        _login_user(profile, service.user, users, f"Service {name!r}")
    if service.state and not service.working_dir:
        fields["working_dir"] = f"/var/lib/{service.state}"
    on_mounts = _mounted_paths(service, mounts)
    if on_mounts:
        owner = fields["user"]
        if service.user is not None and not isinstance(service.user, (str, Root)):
            raise ValidationError(
                f"Service {name!r} writes {on_mounts[0]} on a volume as a dynamic user, "
                "whose uid changes between boots.",
                hint="Run it as a system user (drop user=), or keep its state in state=.",
            )
        user = "root" if owner is None else str(owner)
        group = service.group or user
        made = tuple(f"+/usr/bin/install -d -o {user} -g {group} -m 0750 {p}" for p in on_mounts)
        fields["exec_start_pre"] = (*made, *fields["exec_start_pre"])  # type: ignore[misc]
        fields["mounts_for"] = on_mounts
        cwd = fields["working_dir"]
        if isinstance(cwd, str) and any(cwd == p or cwd.startswith(p + "/") for p in on_mounts):
            fields["working_dir"] = f"-{cwd}"  # the pre-start step runs before it exists
    sandbox = service.sandbox
    fields["hardening"] = None if sandbox is None else sandbox.entries()
    restart_sec = service.restart_sec
    profile.services.append(
        ServiceSpec(
            name=name,
            command=tuple(shlex.split(command)) if isinstance(command, str) else tuple(command),
            restart=service.restart,
            enabled=service.enabled,
            security_profile="strict" if sandbox is None else "default",
            wanted_by=service.wanted_by or None,
            type=service.type,
            remain_after_exit=service.remain_after_exit,
            restart_sec=None if restart_sec == "5" else restart_sec or "",
            conditions=tuple(condition.entry for condition in service.conditions),
            **fields,  # type: ignore[arg-type]
        )
    )


def _mounted_paths(service: Service, mounts: Collection[str]) -> tuple[str, ...]:
    """*service*'s ``write_paths`` that live on a declared mount point (a ``Disk`` or a
    ``Mount``), in order. Those directories cannot ship in the image: the mount hides
    them, and a ``Disk`` is mounted by runtime-init after ``systemd-tmpfiles-setup``, so
    a tmpfiles.d line would create them under the mount point. ``-``-prefixed (optional)
    entries are never created."""
    return tuple(
        path
        for path in service.write_paths
        if not path.startswith("-")
        and any(path == point or path.startswith(point.rstrip("/") + "/") for point in mounts)
    )


def _unit_fields(
    name: str, decl: Service | DropIn, units: Collection[str] | None
) -> dict[str, object]:
    """The ``ServiceSpec`` fields ``Service`` and ``DropIn`` share, lowered.

    Relation refs become unit names (one no declaration in the variant renders is
    ``unit-ref-undefined``); ``requires``/``wants``/``binds_to`` also order ``After=``.
    A drop-in's hardening is a patch over the unit it extends (``Hardening.patch_entries``).
    """
    rel: dict[str, tuple[str, ...]] = {}
    for what in ("after", "requires", "wants", "before", "part_of", "binds_to", "conflicts"):
        names: list[str] = []
        for target in getattr(decl, what):
            unit = target_unit(target)
            if isinstance(target, Ref) and units is not None and unit not in units:
                raise ValidationError(
                    f"unit-ref-undefined: {name} {what}= names {target}, which the profile "
                    "does not declare.",
                    hint="Declare the unit, or name a packaged unit by its unit name.",
                )
            names.append(unit)
        rel[what] = tuple(dict.fromkeys(names))
    rel["after"] = tuple(
        dict.fromkeys((*rel["after"], *rel["requires"], *rel["wants"], *rel["binds_to"]))
    )
    files = (decl.env_file,) if isinstance(decl.env_file, str) else tuple(decl.env_file or ())
    pre = decl.exec_start_pre
    return {
        **rel,
        "description": decl.description or None,
        "user": None if isinstance(decl.user, (Dynamic, Root)) else decl.user,
        "dynamic_user": isinstance(decl.user, Dynamic),
        "group": decl.group or None,
        "groups": tuple(decl.groups),
        "working_dir": decl.working_dir or None,
        "env": dict(decl.env),
        "env_file": files[0] if files else None,
        "env_files": files[1:],
        "exec_start_pre": (pre,) if isinstance(pre, str) else tuple(pre),
        "exec_start_post": tuple(decl.exec_start_post),
        "exec_reload": decl.exec_reload,
        "credentials": {
            key: target.path if isinstance(target, SecretFile) else target
            for key, target in sorted(decl.credentials.items())
        },
        "state": decl.state,
        "logs": decl.logs,
        "runtime": decl.runtime,
        "cache": decl.cache,
        "write_paths": tuple(decl.write_paths),
        "limits": _limits(name, decl.limits),
        "timeout_start": decl.timeout_start,
        "timeout_stop": decl.timeout_stop or None,
        "hardening": (
            None
            if decl.hardening is None
            else decl.hardening.patch_entries()
            if isinstance(decl, DropIn)
            else decl.hardening.entries()
        ),
        "extra_unit": _extra_unit(decl),
        "kill_mode": getattr(decl, "kill_mode", None),
        "needs": tuple(ref.step for ref in getattr(decl, "needs", ())),
    }


def _extra_unit(decl: Service | DropIn) -> dict[str, dict[str, str | tuple[str, ...]]]:
    """The directives no typed field renders: the keywords' own, then ``extra=``."""
    found: dict[str, dict[str, str | tuple[str, ...]]] = {}
    for part in (getattr(decl, "directives", {}), decl.extra):
        for section, keys in part.items():
            found.setdefault(section, {}).update(keys)
    return found


def _dropin(unit: Unit, dropin: DropIn, units: Collection[str] | None) -> str:
    """The text of *unit*'s typed drop-in."""
    fields = _unit_fields(unit.name, dropin, units)
    command = dropin.exec_start
    spec = ServiceSpec(
        name=unit_name(unit.name),
        command=tuple(shlex.split(command)) if isinstance(command, str) else tuple(command or ()),
        restart_sec=dropin.restart_sec,
        **fields,  # type: ignore[arg-type]
    )
    return dropin_unit(spec, restart=dropin.restart, reset_exec_start=True)


def _limits(service: str, limits: Mapping[str, str | int]) -> dict[str, str]:
    """``{"NOFILE": 1048576}`` (or ``LimitNOFILE``) as ``{"NOFILE": "1048576"}``, sorted."""
    normalized: dict[str, str] = {}
    for key, value in limits.items():
        resource = key.removeprefix("Limit").upper()
        if resource not in _LIMIT_RESOURCES:
            raise ValidationError(
                f"Unknown resource limit {key!r} for service '{service}'.",
                hint=f"Expected one of: {', '.join(sorted(_LIMIT_RESOURCES))}.",
            )
        text = str(value)
        if not text or any(ch.isspace() for ch in text):
            raise ValidationError(
                f"Invalid value {value!r} for limit {key!r} in service '{service}'.",
                hint="Use a number, 'infinity', or soft:hard.",
            )
        normalized[resource] = text
    return dict(sorted(normalized.items()))


def inject_after_init(text: str, services: str | Sequence[str] = INIT_SERVICE) -> str:
    """*text* with *services* first, in order, in its ``[Unit]`` ``After=`` and ``Requires=``."""
    if not isinstance(services, str):
        for service in reversed(services):
            text = inject_after_init(text, service)
        return text
    return _inject_one(text, services)


def _inject_one(text: str, service: str) -> str:
    """*text* with *service* first in its ``[Unit]`` ``After=`` and ``Requires=``.

    Existing directives get *service* prepended (what modules render through
    ``resolve_after``); missing ones are added after the last ``[Unit]`` line,
    ``After=`` before ``Requires=``.
    """
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines) if line.strip() == "[Unit]"), None)
    if start is None:
        return f"[Unit]\nAfter={service}\nRequires={service}\n\n{text}"
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")),
        len(lines),
    )

    def find(directive: str) -> int | None:
        prefix = f"{directive}="
        return next((i for i in range(start + 1, end) if lines[i].startswith(prefix)), None)

    after, requires = find("After"), find("Requires")
    for index, directive in ((after, "After"), (requires, "Requires")):
        if index is None:
            continue
        values = lines[index][len(directive) + 1 :].split()
        if service not in values:
            lines[index] = f"{directive}={' '.join((service, *values))}"
    if after is None and requires is None:
        last = max(
            (i for i in range(start + 1, end) if lines[i].strip()),
            default=start,
        )
        lines[last + 1 : last + 1] = [f"After={service}", f"Requires={service}"]
    elif requires is None:
        assert after is not None
        lines.insert(after + 1, f"Requires={service}")
    elif after is None:
        lines.insert(requires, f"After={service}")
    return "\n".join(lines)


# ── source builds and runtime-tool specs ─────────────────────────────────


def _git(source: Git) -> GitSource:
    return GitSource(
        source.url,
        source.ref,
        subdir=source.subdir,
        submodules=source.submodules,
        auth=source.auth,
    )


def _lowered_source(source: Git | Local) -> GitSource | LocalSource:
    if isinstance(source, Local):
        return LocalSource(source.path, directory=source.directory)
    return _git(source)


def _declared(source: GitSource | LocalSource) -> Git | Local:
    if isinstance(source, LocalSource):
        return recorded_local(source.path, source.directory)
    return Git(
        source.url, source.ref, subdir=source.subdir, submodules=source.submodules, auth=source.auth
    )


def source_build(build: Build) -> SourceBuild:
    """The compiler's source build for *build*."""
    source: GitSource | HttpSource | LocalSource
    if isinstance(build.source, (Git, Local)):
        source = _lowered_source(build.source)
    else:
        source = HttpSource(build.source.url, sha256=build.source.sha256, auth=build.source.auth)
    steps = tuple(
        SourceInstall.tree(step.source, step.destination)
        if step.directory
        else SourceInstall(
            "artifact" if step.artifact else "file",
            step.destination,
            None if step.artifact else step.source,
            None if step.mode is None else _mode(step.mode),
        )
        for step in build.install
    )
    recipe: BuildRecipe
    if build.using is not None:
        recipe = build.using
    else:
        script = build.script if build.command is None else shlex.join(build.command)
        assert script is not None  # Build allows exactly one of command, script and using
        recipe = ScriptBuild(
            script=script,
            output=build.install[0].source,
            packages=build.packages,
            env=dict(build.env),
        )
    return SourceBuild(
        name=build.name,
        source=source,
        build=recipe,
        install=steps,
        cache_key=build.cache_namespace,
    )


def _key_spec(key: Key) -> KeySpec:
    return KeySpec(
        key.name,
        strategy=key.strategy,
        output=key.output,
        size=key.size,
        pipe_path=key.pipe,
        persist_in_tpm=key.persist_in_tpm,
    )


def _unlocked_volumes(disks: Sequence[Disk], keys: Sequence[Key]) -> tuple[tuple[str, str], ...]:
    """``(disk, pipe)`` of each disk whose key an operator sends through key-gen's FIFO."""
    found: list[tuple[str, str]] = []
    for disk in disks:
        key = next((k for k in keys if isinstance(disk.key, Ref) and k.ref == disk.key), None)
        if key is not None and key.strategy == "pipe" and key.pipe:
            found.append((disk.name, key.pipe))
    return tuple(found)


def _store_name(secrets: Secrets) -> str | None:
    """The name of the disk *secrets* are stored on (``store`` holds its ref)."""
    store = secrets.store
    if store is None:
        return None
    return (store if isinstance(store, Ref) else store.ref).identity[0]


def _disk_spec(disk: Disk, keys: Sequence[Key]) -> DiskSpec:
    """*disk*'s spec, its key ref bound to the variant's key among *keys*."""
    key: Key | Path | None = disk.key if isinstance(disk.key, Path) else None
    if isinstance(disk.key, Ref):
        key = next(k for k in keys if k.ref == disk.key)
    common = {
        "device": disk.device,
        "mapper_name": disk.mapper,
        "mount_at": disk.mount,
        "format_policy": disk.format,
        "dirs": disk.directories,
        "owner": disk.owner,
    }
    if isinstance(key, Key) and key.output is None:
        return DiskSpec(disk.name, key_name=key.name, **common)  # type: ignore[arg-type]
    if isinstance(key, Key):
        return DiskSpec(disk.name, key=_key_spec(key), **common)  # type: ignore[arg-type]
    if isinstance(key, Path):
        return DiskSpec(disk.name, key_path=str(key), **common)  # type: ignore[arg-type]
    return DiskSpec(disk.name, **common)  # type: ignore[arg-type]


def _secret_spec(secret: Secret) -> SecretSpec:
    schema = secret.schema
    targets = tuple(
        SecretTarget.env(
            target.name,
            scope="global" if target.unit is None else "service",
            service=target.unit,
        )
        if isinstance(target, SecretEnv)
        else SecretTarget.file(
            target.path,
            mode=_mode(target.mode),
            owner=target.owner,
            key_options=target.key_options,
        )
        for target in secret.targets
    )
    return SecretSpec(
        name=secret.name,
        required=secret.required,
        schema=None
        if schema is None
        else SecretSchema(
            kind=schema.kind,
            min_length=schema.min_length,
            max_length=schema.max_length,
            pattern=schema.pattern,
            enum=schema.enum,
        ),
        targets=targets,
    )


def _secret_paths(tools: RuntimeTools, secrets: Sequence[Secrets]) -> list[tuple[str, str]]:
    """Config and manifest path of each of *secrets*.

    One ``Secrets`` uses the ``RuntimeTools`` paths; several get ``-<name>``
    appended to their stems (``/etc/tdx/secrets-api.yaml``). Raises when two
    paths coincide, or a file target is delivered by two of them.
    """
    if len(secrets) == 1:
        return [(tools.secret_config, tools.secret_manifest)]
    result = [
        (_suffixed(tools.secret_config, entry.name), _suffixed(tools.secret_manifest, entry.name))
        for entry in secrets
    ]
    owners: dict[str, str] = {tools.key_config: "the volume keys"}
    owners.setdefault(tools.disk_config, "the volumes")
    for entry, written in zip(secrets, result, strict=True):
        for path in written:
            if path in owners:
                raise ValidationError(
                    f"{path} is written twice: by secret delivery {entry.name!r} and by "
                    f"{owners[path]}.",
                    hint="Bind the Secret in a Service and let it read the secret's path.",
                    context={"path": path},
                )
            owners[path] = f"secret delivery {entry.name!r}"
    delivered: dict[str, str] = {}
    for entry in secrets:
        for secret in entry.entries:
            for target in secret.targets:
                if isinstance(target, SecretEnv):
                    continue
                if delivered.setdefault(target.path, entry.name) != entry.name:
                    raise ValidationError(
                        f"secret deliveries {entry.name!r} and {delivered[target.path]!r} both "
                        f"write {target.path}.",
                        hint="Give each delivered file its own path.",
                        context={"path": target.path},
                    )
    return result


def _suffixed(path: str, name: str) -> str:
    """*path* with ``-<name>`` appended to its stem."""
    pure = PurePosixPath(path)
    return str(pure.with_name(f"{pure.stem}-{name}{pure.suffix}"))


# ── tasks, sockets and mounts (docs/design/systemd-units.md 2.4-2.6) ───────


def ready_units(needs: Sequence[Ready]) -> tuple[str, ...]:
    """The units of the ``task.ready`` handles in *needs* (``After=`` + ``Requires=``)."""
    return tuple(
        ref.unit for ref in needs if isinstance(ref, UnitReady) and not isinstance(ref, UnitOutput)
    )


def output_units(needs: Sequence[Ready]) -> tuple[str, ...]:
    """The units of the ``task.output(path)`` handles in *needs* (``After=`` + ``Wants=``)."""
    return tuple(ref.unit for ref in needs if isinstance(ref, UnitOutput))


def output_conditions(needs: Sequence[Ready]) -> tuple[tuple[str, str], ...]:
    """``ConditionPathExists=`` on each ``task.output(path)``'s path in *needs*."""
    return tuple(
        Condition.path_exists(ref.path).entry for ref in needs if isinstance(ref, UnitOutput)
    )


def _refuse_outputs(kind: str, name: str, needs: Sequence[Ready]) -> None:
    if output_units(needs):
        raise ValidationError(
            f"{kind} {name!r} requires setup.output(...), which only a Service takes.",
            hint="Wait for the setup with requires=[setup.ready], or make it a Service.",
        )


def _steps(needs: Sequence[Ready]) -> tuple[str, ...]:
    return tuple(ref.step for ref in needs if not isinstance(ref, UnitReady))


def _merged(*groups: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(name for group in groups for name in group))


def _targets(
    name: str, what: str, targets: Sequence[UnitTarget], units: Collection[str] | None
) -> tuple[str, ...]:
    """Relation *targets* as unit names; a ref no declaration renders is refused."""
    out: list[str] = []
    for target in targets:
        unit = target_unit(target)
        if isinstance(target, Ref) and units is not None and unit not in units:
            raise ValidationError(
                f"unit-ref-undefined: {name} {what}= names {target}, which the profile "
                "does not declare.",
                hint="Declare the unit, or name a packaged unit by its unit name.",
            )
        out.append(unit)
    return tuple(dict.fromkeys(out))


def _finish_service(profile: ProfileState, service: Service) -> None:
    """Wire what :func:`_service` leaves to the shapes: ``needs=[task.ready]`` units and
    socket activation (``<name>.socket`` enabled, the service left for it to start)."""
    spec = profile.services[-1]
    units = ready_units(service.needs)
    outputs = output_units(service.needs)
    if not units and not outputs and service.socket is None:
        return
    first = list(units)
    changes: dict[str, object] = {
        "needs": _steps(service.needs),
        "wants": _merged(outputs, spec.wants),
        "conditions": (*spec.conditions, *output_conditions(service.needs)),
    }
    if service.socket is not None:
        stem = unit_name(service.name).removesuffix(".service").removesuffix("@")
        socket = f"{stem}.socket"
        first.append(socket)
        text = activation_unit(
            "Socket",
            [("Description", service.description or stem)],
            service.socket.entries(),
            [("WantedBy", "sockets.target")],
        )
        _add_file(profile, f"{UNIT_DIRECTORY}/{socket}", text)
        enable_unit(profile, socket)
        changes["enabled"] = False
    changes["after"] = _merged(first, outputs, spec.after)
    changes["requires"] = _merged(first, spec.requires)
    profile.services[profile.services.index(spec)] = replace(spec, **changes)  # type: ignore[arg-type]


def _gate(profile: ProfileState, name: str) -> None:
    """Make the unit of ``Service``/``Task`` *name* require the execution gate."""
    index = next(i for i, s in enumerate(profile.services) if s.name == name)
    profile.services[index] = gate.gated(profile.services[index])


def _owner(profile: ProfileState, name: str, users: Collection[str]) -> str | None:
    """Who owns the account *name* (``User(owner=)``), from *users* (a name-to-owner
    mapping) or the profile's accounts so far."""
    found = users.get(name) if isinstance(users, Mapping) else None
    known = next((u.owner for u in profile.users if u.name == name), None)
    return found or known


def _system_user(profile: ProfileState, name: str, users: Collection[str], unit: str) -> str:
    """*name*, declared as a system user (``User(name)``) unless *users* or the profile
    already has it: what a ``Service``/``Task`` without ``user=`` runs as. An account a
    ``Login`` or a ``Container`` owns is refused: the unit would run as it."""
    owner = _owner(profile, name, users)
    if owner is not None:
        raise ValidationError(
            f"{unit} would run as {name!r}, the account {owner} declares: it would hold "
            "that account's keys, sudo rules and files.",
            hint=f"Rename the unit, or pass user= an account of its own; {owner} keeps {name!r}.",
            context={"unit": unit, "user": name, "profile": profile.name},
        )
    if name not in users and not any(u.name == name for u in profile.users):
        _user(profile, User(name))
    return name


def _login_user(profile: ProfileState, name: str, users: Collection[str], unit: str) -> None:
    """Refuse *unit*'s ``user=`` *name* when a ``Login`` owns that account."""
    owner = _owner(profile, name, users)
    if owner is not None and owner.startswith("Login("):
        raise ValidationError(
            f"{unit} runs as {name!r}, the account {owner} declares: whoever logs in as it "
            "could change the unit's process, and the unit holds the login's sudo rules.",
            hint="Run the unit as its own user (drop user=), and keep the login for people.",
            context={"unit": unit, "user": name, "profile": profile.name},
        )


def _task(
    profile: ProfileState,
    task: Task,
    *,
    users: Collection[str],
    units: Collection[str] | None = None,
) -> None:
    """Lower *task*: a oneshot ``ServiceSpec``, plus an enabled ``.timer`` when scheduled."""
    name = task.unit
    stem = name.removesuffix(".service")
    if any(unit_name(s.name) == name and s.command for s in profile.services):
        raise ValidationError(
            f"Two services are named {stem!r} in profile {profile.name!r}.",
            hint="Give the scheduled one and the long-lived one their own names.",
            context={"unit": name, "profile": profile.name},
        )
    user = task.user
    if user is None:
        user = _system_user(profile, stem, users, f"Task {stem!r}")
    elif isinstance(user, str):
        _login_user(profile, user, users, f"Task {stem!r}")
    command = task.command
    boot = task.schedule is None
    wants = _merged(output_units(task.needs), _targets(name, "wants", task.wants, units))
    requires = _merged(ready_units(task.needs), _targets(name, "requires", task.requires, units))
    profile.services.append(
        ServiceSpec(
            name=task.name,
            command=tuple(shlex.split(command)) if isinstance(command, str) else command,
            user=None if isinstance(user, (Dynamic, Root)) else user,
            dynamic_user=isinstance(user, Dynamic),
            group=task.group,
            after=_merged(requires, _targets(name, "after", task.after, units), wants),
            requires=requires,
            wants=wants,
            restart="no",
            enabled=boot,
            type="oneshot",
            remain_after_exit=boot,
            description=task.description,
            state=task.state,
            working_dir=task.working_dir or (f"/var/lib/{task.state}" if task.state else None),
            env=dict(task.env),
            credentials=dict(task.credentials),
            groups=tuple(task.groups),
            logs=task.logs,
            runtime=task.runtime,
            write_paths=tuple(task.write_paths),
            timeout_stop=task.timeout_stop,
            kill_mode=task.kill_mode,
            extra_unit={section: dict(keys) for section, keys in task.directives.items()},
            timeout_start=task.timeout,
            hardening=task.hardening.entries(),
            wanted_by=task.wanted_by,
            needs=_steps(task.needs),
            conditions=(
                *(condition.entry for condition in task.conditions),
                *output_conditions(task.needs),
            ),
        )
    )
    if task.schedule is not None:
        # The task's conditions gate its timer too: a timer whose service never runs
        # here does not tick.
        timer = activation_unit(
            "Timer",
            [
                ("Description", task.description or stem),
                *(condition.entry for condition in task.conditions),
            ],
            task.schedule.entries(),
            [("WantedBy", "timers.target")],
        )
        _add_file(profile, f"{UNIT_DIRECTORY}/{stem}.timer", timer)
        enable_unit(profile, f"{stem}.timer")


def _mount(
    profile: ProfileState,
    mount: Mount,
    *,
    steps: Collection[str],
    states: bool = True,
    units: Collection[str] | None = None,
) -> None:
    """Lower *mount* to ``<escaped where>.mount``, enabled through the usual mechanism."""
    _refuse_outputs("Mount", mount.where, mount.needs)
    waits = _merged(wait_units(_steps(mount.needs), steps=steps), ready_units(mount.needs))
    requires = _merged(waits, _targets(mount.unit, "requires", mount.requires, units))
    after = _merged(requires, _targets(mount.unit, "after", mount.after, units))
    options = mount.options
    if waits and "nofail" not in options:
        options = (*options, "nofail")  # else ordered before local-fs.target: a cycle
    unit = [("Description", mount.description or mount.where)]
    unit += [(key, " ".join(names)) for key, names in (("After", after), ("Requires", requires))]
    own = [("What", mount.what), ("Where", mount.where)]
    own += [(k, v) for k, v in (("Type", mount.type), ("Options", ",".join(options))) if v]
    install = []
    if mount.enabled:
        target = mount.wanted_by or ("minimal.target" if waits else "local-fs.target")
        install.append(("WantedBy", target))
    text = activation_unit("Mount", [e for e in unit if e[1]], own, install)
    _add_file(profile, f"{UNIT_DIRECTORY}/{mount.unit}", text)
    if mount.enabled and states:
        enable_unit(profile, mount.unit)


__all__ = [
    "INIT_SERVICE",
    "StateBuilder",
    "inject_after_init",
    "read_source",
    "source_build",
    "walk_directory",
    "walk_tree",
]
