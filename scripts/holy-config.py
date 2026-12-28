#!/usr/bin/env python3
"""Resolve Holy configuration and project it into the existing infrastructure operations."""

import argparse
from fnmatch import fnmatchcase
from hashlib import sha256
from ipaddress import IPv4Network
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib

from jsonschema import Draft202012Validator, validators

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "config/schema-v1.json").read_text())
DEFAULTS = tomllib.loads((ROOT / "config/defaults.toml").read_text())
TomlValidator = validators.extend(
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine("integer", lambda _, value: type(value) is int),
)
OPERATIONS = ("provision", "configure", "storage", "development", "backup")
GRANTS = {"CREATE": "provision", "REPAIR_PROTECTION": "provision", "CONSOLE_VERIFIED": "configure"}
GIT_PROTECTED = {".git", ".agents", ".codex", ".aws", ".ssh", "AGENTS.md", ".env", "secrets"}
BORROWSER_ARTIFACTS = {
    "streaming_integration", "streaming_head", "css_instrumented",
    "aj9_debug", "aj9_release", "aj10_debug", "aj10_release", "ag2",
}
SPECIALISTS = ("architecture_scout", "regression_reviewer", "spec_conformance")


class ConfigError(ValueError):
    """An error whose message identifies a field without printing its value."""


def require(condition, field, fix):
    if not condition:
        raise ConfigError(f"{field}: {fix}")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def printable(value, field):
    if isinstance(value, dict):
        for key, entry in value.items():
            require(key.isprintable(), field, "remove control characters from the field name")
            printable(entry, f"{field}.{key}" if re.fullmatch(r"[A-Za-z0-9_-]+", key) else field)
    elif isinstance(value, list):
        for index, entry in enumerate(value):
            printable(entry, f"{field}.{index}")
    elif isinstance(value, str):
        require(value.isprintable() or not value, field, "remove control characters from the value")


def schema_check(kind, data):
    validator = TomlValidator({**SCHEMA, "$ref": f"#/$defs/{kind}"})
    error = next(validator.iter_errors(data), None)
    if error is None:
        require(type(data["schema_version"]) is int and data["schema_version"] == 1,
                f"{kind}.schema_version", "use supported schema version 1 (an integer)")
        printable(data, kind)
        return
    path = ".".join(str(item) for item in error.absolute_path if (
        isinstance(item, int) or re.fullmatch(r"[A-Za-z0-9._-]{1,60}", item)
    ))
    field = ".".join(filter(None, (kind, path)))
    if error.validator == "additionalProperties":
        unknown = set(error.instance) - set(error.schema["properties"])
        names = [name for name in sorted(unknown) if re.fullmatch(r"[A-Za-z0-9_-]{1,60}", name)]
        raise ConfigError(f"{field}: remove unknown field {', '.join(names) or '<redacted>'}")
    if error.validator == "required":
        absent = sorted(set(error.validator_value) - set(error.instance))
        raise ConfigError(f"{field}.{absent[0]}: add the required field")
    if path == "schema_version":
        raise ConfigError(f"{field}: use supported schema version 1")
    if error.validator == "type":
        expected = error.validator_value
        fix = "use an integer without a decimal point" if expected == "integer" else f"use a TOML {expected}"
        raise ConfigError(f"{field}: {fix}")
    if error.validator in ("minimum", "maximum"):
        bound = "at least" if error.validator == "minimum" else "at most"
        raise ConfigError(f"{field}: use a value {bound} {error.validator_value}")
    if error.validator == "enum":
        choices = ", ".join(json.dumps(choice) for choice in error.validator_value)
        raise ConfigError(f"{field}: choose one of {choices}")
    if error.validator == "pattern":
        fix = error.schema.get("description", f"use the format {error.validator_value}")
        raise ConfigError(f"{field}: {fix}")
    if error.validator in ("minItems", "maxItems", "minProperties", "maxProperties", "minLength", "maxLength"):
        bound = "at least" if error.validator.startswith("min") else "at most"
        unit = {"Items": "item", "Properties": "field", "Length": "character"}[error.validator[3:]]
        size = error.validator_value
        verb = "use" if unit == "character" else "provide"
        raise ConfigError(f"{field}: {verb} {bound} {size} {unit}{'' if size == 1 else 's'}")
    if error.validator == "uniqueItems":
        raise ConfigError(f"{field}: remove duplicate items")
    raise ConfigError(f"{field}: use the documented {error.validator} constraint")


def load_toml(path, kind):
    try:
        data = tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as error:
        location = re.search(r"\(at line [0-9]+, column [0-9]+\)$", str(error))
        where = f" {location[0]}" if location else ""
        raise ConfigError(f"{kind}: fix invalid or duplicate TOML{where}") from None
    except (OSError, UnicodeError):
        raise ConfigError(f"{kind}: select a readable UTF-8 TOML file") from None
    schema_check(kind, data)
    return data


def relative(value, field, *, directory=False):
    path = value.removesuffix("/") if directory else value
    require(
        re.fullmatch(r"[A-Za-z0-9_. /-]+", path) and not path.startswith("/")
        and all(part not in ("", ".", "..") and part == part.strip() for part in path.split("/")),
        field, "use a literal relative path without traversal or special characters",
    )
    return path


def project_path(value, field, *, directory=False):
    path = relative(value, field, directory=directory)
    parts = PurePosixPath(path).parts
    require(not any(part in GIT_PROTECTED or part.startswith(".env.") for part in parts)
            and parts[:2] not in ((".github", "workflows"), ("docs", "agentic")),
            field, "select a path outside protected metadata, policy and credential locations")
    return path


def validate_checkout(path):
    field = "deployment.paths.checkout"
    parts = PurePosixPath(relative(path, field)).parts
    require(not parts[0].startswith("."), field, "keep the checkout outside service state and credential directories")
    require(".git" not in parts, field, "keep the checkout outside Git metadata")
    # Unanchored basename exclusions apply at every depth. Leave the full
    # rsync filter semantics to capture, which independently checks coverage.
    for line in (ROOT / "playbooks/files/backup-filter").read_text().splitlines():
        if line.startswith("- "):
            pattern = line[2:].removesuffix("/")
            if "/" not in pattern:
                require(not any(fnmatchcase(part, pattern) for part in parts), field,
                        "select a checkout directory included by the backup filter")


def refname(value, field):
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", value)
            and ".." not in value and not value.endswith(".")
            and all(part and not part.startswith(".") and not part.endswith(".lock") for part in value.split("/")),
            field, "use a valid Git ref name")


def mount_unit(path):
    # systemd.unit(5) path escaping, restricted to the validated ASCII mount alphabet.
    escaped = path.strip("/").replace("-", r"\x2d").replace("/", "-")
    if escaped.startswith("."):
        escaped = r"\x2e" + escaped[1:]
    return escaped + ".mount"


def validate_project(project):
    refname(project["repository"]["base_branch"], "project.repository.base_branch")
    prefix = project["workflow"]["branch_prefix"]
    require(prefix.endswith("/"), "project.workflow.branch_prefix", "use a branch namespace ending in /")
    refname(prefix + "1-example", "project.workflow.branch_prefix")
    for key in ("engineering", "guide", "role_prompts", "project_rules"):
        if key in project["workflow"]:
            field = f"project.workflow.{key}"
            path = (ROOT / relative(project["workflow"][key], field)).resolve()
            require(path.is_relative_to(ROOT / "workflow") and path.is_file(), field,
                    "select an existing asset under the Holy release workflow directory")
    for name, specialist in project.get("specialists", {}).items():
        require(not specialist["enabled"] or
                (specialist["max_invocations"] > 0 and engineering_policy(project)["specialist_limit"] > 0),
                f"project.specialists.{name}", "enable a positive role limit and project specialist budget")
    for index, value in enumerate(project["policy"]["allowed_paths"]):
        project_path(value, f"project.policy.allowed_paths.{index}", directory=True)
    for index, command in enumerate(project["validation"]["reference_commands"]):
        require(bool(command[0].strip()) and all(arg.isprintable() for arg in command),
                f"project.validation.reference_commands.{index}", "use a literal argv with printable arguments")
    development = project.get("development", {})
    require(development.get("rustup") or not set(development) & {"cargo_build_jobs", "clippy_jobs", "rust_test_threads"},
            "project.development.rustup", "enable Rustup or remove the Rust resource settings")
    for i, path in enumerate(project.get("backup", {}).get("public_fixtures", [])):
        field = f"project.backup.public_fixtures.{i}"
        require(project_path(path, field).endswith(".pem"), field, "select an exact public .pem fixture")
    ci = project["ci"]
    borrowser = ci["contract"] == "borrowser"
    needed = BORROWSER_ARTIFACTS if borrowser else {"integration"}
    require(ci["artifacts"].keys() == needed and len(set(ci["artifacts"].values())) == len(needed),
            "project.ci.artifacts", "supply the distinct artifact stems for the selected contract")
    jobs = set(ci.get("qualification_jobs", [])) | set(ci["required_checks"])
    if borrowser:
        require(bool(ci.get("qualification_jobs")) and bool(ci.get("qualification_gate"))
                and "required_steps" in ci and "allowed_skipped_jobs" in ci,
                "project.ci", "supply the Borrowser prerequisite jobs, gate, steps and permitted skips")
        jobs.add(ci["qualification_gate"])
    require(ci["provenance_job"] in jobs, "project.ci.provenance_job", "name a required qualification job")
    require(set(ci.get("required_steps", {})) <= jobs, "project.ci.required_steps", "name required jobs only")
    require(not jobs.intersection(ci.get("allowed_skipped_jobs", [])), "project.ci.allowed_skipped_jobs",
            "remove required jobs from the skip list")
    publication = project["publication"]
    require(("commit_author" in publication) == ("commit_email" in publication),
            "project.publication", "set commit_author and commit_email together")


def requirements_digest(project):
    dev = project.get("development", {})
    repo = {key: project["repository"][key] for key in ("host", "owner", "name", "id")}
    payload = {"repository": repo, "rustup": dev.get("rustup", False),
               "ubuntu_packages": sorted(dev.get("ubuntu_packages", []))}
    return sha256(canonical(payload).encode()).hexdigest()


def validate_deployment(deployment):
    host, network, storage = (deployment[key] for key in ("host", "network", "storage"))
    require(host["admin_user"] != host["service_user"] and "root" not in (host["admin_user"], host["service_user"]),
            "deployment.host.service_user", "use distinct non-root administrator and service accounts")
    try:
        IPv4Network(network["ssh_ipv4_cidr"], strict=True)
        require("/" in network["ssh_ipv4_cidr"], "deployment.network.ssh_ipv4_cidr", "use IPv4 CIDR notation")
    except ValueError:
        raise ConfigError("deployment.network.ssh_ipv4_cidr: use a canonical IPv4 CIDR") from None
    mount = storage["mount"]
    require(mount.startswith(("/srv/", "/mnt/")) and " " not in mount,
            "deployment.storage.mount", "use an absolute mount below /srv or /mnt without spaces")
    relative(mount[1:], "deployment.storage.mount")
    validate_checkout(deployment["paths"]["checkout"])
    require(not storage.get("luks_uuid") or storage.get("luks_uuid") != storage.get("filesystem_uuid"),
            "deployment.storage.filesystem_uuid", "use the distinct verified filesystem UUID")
    if deployment["kind"] == "hetzner":
        require("hetzner" in deployment, "deployment.hetzner", "supply Hetzner settings")
        require("volume_gb" in storage and "device" not in storage, "deployment.storage",
                "supply volume_gb and let Holy derive the device from the volume ID")
        cloud = deployment["hetzner"]
        require(len({host["name"], cloud["firewall_name"], cloud["volume_name"]}) == 3,
                "deployment.hetzner", "use distinct server, firewall and volume names")
    else:
        require("hetzner" not in deployment, "deployment.hetzner", "remove provider settings for existing Linux")
        device = storage.get("device", "")
        require(device.startswith("/dev/disk/by-id/"), "deployment.storage.device", "set a stable by-id device path")
        relative(device[1:], "deployment.storage.device")
    if backup := deployment.get("backup"):
        relative(backup["prefix"], "deployment.backup.prefix")
        require(".." not in backup["bucket"], "deployment.backup.bucket", "use a valid S3 bucket name")


def engineering_policy(project):
    return DEFAULTS["engineering"] | project["policy"]


def resolved_roles(project, deployment):
    require(deployment["project"] == project["id"], "deployment.project", "select the supplied project id")

    def bind(role, field):
        require(role["provider_slot"] in deployment["provider_instances"], field,
                "bind this slot in deployment.provider_instances")
        return {**role, "provider_instance": deployment["provider_instances"][role["provider_slot"]]}

    roles = project["roles"]
    primary = {name: bind(role, f"project.roles.{name}.provider_slot") for name, role in roles.items()}
    specialists = {}
    for name in SPECIALISTS:
        settings = project.get("specialists", {}).get(name, {"enabled": False, "max_invocations": 0})
        inherited = roles[settings.get("inherit", "engineer")]
        specialists[name] = bind(
            inherited | settings, f"project.specialists.{name}.provider_slot",
        )
    return primary, specialists


def resolve(project, deployment, credentials):
    validate_project(project)
    validate_deployment(deployment)
    resolved_roles(project, deployment)
    if project["publication"]["mode"] == "owner-review":
        grant = credentials.get("publication", {})
        identity = {key: project["repository"][key] for key in ("host", "owner", "name", "base_branch")}
        identity["repository_id"] = project["repository"]["id"]
        identity["branch_prefix"] = project["workflow"]["branch_prefix"]
        for field, value in identity.items():
            require(grant.get(field) == value, f"credentials.publication.{field}",
                    "supply a private grant matching the selected repository and branch policy or disable publication")
    dev = project.get("development", {})
    approval = deployment.get("development", {}).get("requirements_sha256")
    requested = dev.get("rustup") or dev.get("ubuntu_packages")
    require((not requested and not approval) or approval == requirements_digest(project),
            "deployment.development.requirements_sha256",
            f"review the requested packages and repository, then set the approval to {requirements_digest(project)}"
            if requested else "remove the unused approval")
    fixtures = deployment.get("backup", {}).get("public_fixture_sha256", {})
    requested_fixtures = set(project.get("backup", {}).get("public_fixtures", [])) if "backup" in deployment else set()
    require(fixtures.keys() == requested_fixtures, "deployment.backup.public_fixture_sha256",
            "approve the public bytes for each requested fixture or omit backup for this deployment")
    return project, deployment, credentials


def controller_path(value, base, field):
    candidate = Path(value)
    require(value.isprintable() and not any(token in value for token in ("{{", "{%", "{#", "%", "\"", "'", "\\")),
            field, "use a literal controller path (spaces are supported)")
    return Path(os.path.abspath(base / candidate))


def network_settings(deployment):
    defaults = DEFAULTS["network"]
    if deployment["kind"] == "existing-linux":
        defaults = defaults | {"public_ipv4": None, "public_ipv6": None}
    return defaults | deployment["network"]


def tool_settings(deployment):
    return DEFAULTS["tools"] | deployment.get("tools", {})


def checkout_root(deployment):
    return f"{deployment['storage']['mount']}/{deployment['host']['service_user']}/{deployment['paths']['checkout']}"


def project_projection(project, deployment):
    roles, specialists = resolved_roles(project, deployment)
    return {
        **project,
        "checkout_root": checkout_root(deployment),
        "roles": roles,
        **({"specialists": specialists} if "specialists" in project else {}),
    }


def check_apply_network(deployment):
    require(deployment["kind"] == "hetzner", "deployment.kind", "existing-linux apply is supported from HS19")
    for key in ("ssh_port", "ssh_ipv4_cidr", "public_ipv4", "public_ipv6"):
        require(network_settings(deployment)[key] == DEFAULTS["network"][key], f"deployment.network.{key}",
                f"use the HS14 supported value {DEFAULTS['network'][key]} for apply")
    host = deployment["host"]
    require(host["architecture"] == "x86_64", "deployment.host.architecture", "use x86_64 for HS14 apply")
    require(host["os_image"] == "ubuntu-24.04", "deployment.host.os_image", "use ubuntu-24.04 for HS14 apply")


def inventory(project, deployment, *, ssh_file=None, keys=(), grants=(), legacy=False):
    host, storage, cloud = deployment["host"], deployment["storage"], deployment.get("hetzner", {})
    network = network_settings(deployment)
    home = f"{storage['mount']}/{host['service_user']}"
    backup = deployment.get("backup", {})
    dev = project.get("development", {})
    tools = tool_settings(deployment)
    values = {
        "holy_hostname": host["name"], "holy_admin_user": host["admin_user"],
        "holy_engineer_user": host["service_user"], "holy_engineer_home": home,
        "holy_checkout": deployment["paths"]["checkout"],
        "holy_project_root": checkout_root(deployment),
        "holy_mountpoint": storage["mount"], "holy_mount_unit": mount_unit(storage["mount"]),
        "holy_mapper_name": storage["mapper"], "holy_mapper": f"/dev/mapper/{storage['mapper']}",
        "holy_volume_device": storage.get("device") or f"/dev/disk/by-id/scsi-0HC_Volume_{cloud.get('volume_id')}",
        "holy_luks_uuid": storage.get("luks_uuid", ""), "holy_filesystem_uuid": storage.get("filesystem_uuid", ""),
        "holy_volume_gb": storage.get("volume_gb"), "holy_ssh_kex": network["ssh_kex"],
        "holy_ssh_port": network["ssh_port"], "holy_ssh_ipv4_cidr": network["ssh_ipv4_cidr"],
        "holy_public_ipv4": network["public_ipv4"], "holy_public_ipv6": network["public_ipv6"],
        "holy_image": host["os_image"], "holy_architecture": host["architecture"],
        "holy_server_type": cloud.get("machine_class"), "holy_location": cloud.get("region"),
        "holy_firewall_name": cloud.get("firewall_name"), "holy_volume_name": cloud.get("volume_name"),
        "holy_hetzner_ssh_key_id": cloud.get("ssh_key_id"),
        **{f"holy_{key}": cloud.get(key) for key in ("server_id", "firewall_id", "volume_id")},
        "holy_backup_repository": (f"s3:https://s3.{backup['region']}.amazonaws.com/{backup['bucket']}/{backup['prefix']}"
                                   if backup else ""),
        "holy_backup_region": backup.get("region", ""),
        "holy_backup_schedule": backup.get("enabled", False),
        "holy_backup_calendar": backup.get("schedule", DEFAULTS["backup"]["schedule"]),
        "holy_backup_fixtures": (DEFAULTS["legacy"]["public_fixture_blobs"] if legacy
                                 else backup.get("public_fixture_sha256", {})),
        "holy_rustup_enabled": dev.get("rustup", False),
        "holy_project_packages": sorted(dev.get("ubuntu_packages", [])),
        "holy_rust_jobs": {key: str(dev.get(setting, 1)) for key, setting in
                          (("CARGO_BUILD_JOBS", "cargo_build_jobs"), ("CLIPPY_JOBS", "clippy_jobs"),
                           ("RUST_TEST_THREADS", "rust_test_threads"))} if dev.get("rustup") else {},
        **{f"holy_{name}_{key}": value for name, release in tools.items() for key, value in release.items()},
        **{f"holy_{name.lower()}": name in grants for name in GRANTS},
    }
    if keys:
        values.update(holy_admin_key=keys[0], holy_engineer_key=keys[1])
    target = {"ansible_host": network["ssh_alias"], "ansible_user": host["admin_user"], "ansible_port": network["ssh_port"]}
    if ssh_file:
        target["ansible_ssh_common_args"] = shlex.join(("-F", str(ssh_file)))
    return {"all": {"vars": values, "children": {"holy_server": {"hosts": {"holy-server": target}}}}}


def private_file(path, field, *, secret=False):
    try:
        info = path.lstat()
        valid = stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
        valid = valid and not info.st_mode & (0o077 if secret else 0o022)
        valid = valid and not path.resolve().is_relative_to(ROOT)
    except OSError:
        valid = False
    fix = "use an owner-controlled regular file outside the checkout"
    if secret:
        fix += " with mode 0600 or stricter"
    require(valid, field, fix)


def public_keys(files):
    keys = []
    for field, read in files:
        try:
            key = read()
        except (OSError, UnicodeError):
            raise ConfigError(f"{field}: supply a readable Ed25519 public key file") from None
        key = key.strip() if isinstance(key, str) else ""
        require(isinstance(key, str) and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}( [^\r\n]+)?", key),
                field, "supply one Ed25519 public key")
        keys.append(" ".join(key.split()[:2]))
    require(keys[0] != keys[1], "credentials.ssh.service_public_key_file", "use a key distinct from the administrator's")
    return keys


def preflight(operation, deployment, credentials, grants, env):
    check_apply_network(deployment)
    cloud, storage = deployment["hetzner"], deployment["storage"]
    for grant in sorted(grants):
        require(GRANTS[grant] == operation, grant, f"select operation {GRANTS[grant]}")
    if operation == "provision":
        token_env = credentials.get("hetzner", {}).get("token_env")
        require(token_env and env.get(token_env, "").strip(), "credentials.hetzner.token_env",
                "provide the selected controller token in its private environment variable")
        if "CREATE" not in grants:
            for field in ("server_id", "firewall_id", "volume_id"):
                require(field in cloud, f"deployment.hetzner.{field}", "record the resource id or explicitly authorize creation")
        elif "server_id" in cloud:
            require("firewall_id" in cloud, "deployment.hetzner.firewall_id", "record the server's verified firewall")
        else:
            require("volume_id" not in cloud, "deployment.hetzner.volume_id", "verify the associated server before resuming creation")
            require("ssh_key_id" in cloud, "deployment.hetzner.ssh_key_id", "record the registered admin key id")
            require(network_settings(deployment)["ssh_kex"] == DEFAULTS["network"]["ssh_kex"],
                    "deployment.network.ssh_kex", "use the qualified Ubuntu bootstrap key exchange")
        return env[token_env]
    require("server_id" in cloud, "deployment.hetzner.server_id", "record the commissioned server id")
    if operation in ("storage", "development", "backup"):
        require("volume_id" in cloud, "deployment.hetzner.volume_id", "record the protected volume id")
        for field in ("luks_uuid", "filesystem_uuid"):
            require(field in storage, f"deployment.storage.{field}", "record the verified identity")
    if operation == "backup":
        require("backup" in deployment, "deployment.backup", "configure the private backup destination explicitly")
        if deployment["backup"]["enabled"]:
            require("backup" in credentials, "credentials.backup.source",
                    "select the protected systemd backup files before enabling the timer")
    return None


def legacy_inventory(path):
    # PyYAML is supplied by the normal Ansible dependencies. The TOML-only commands do not import it.
    import yaml

    class InventoryLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            mapping = {}
            for key, value in node.value:
                name = self.construct_object(key)
                require(isinstance(name, str) and name not in mapping, "legacy inventory",
                        "use unique string keys and no YAML merges")
                mapping[name] = self.construct_object(value, deep=deep)
            return mapping

    def fields(mapping, names, field):
        require(isinstance(mapping, dict) and mapping.keys() <= set(names.split()), field,
                "use only the fields in the documented HS13 inventory")
        return mapping

    try:
        data = path.read_text()
        require(not any(isinstance(token, (yaml.AliasToken, yaml.AnchorToken, yaml.TagToken))
                        for token in yaml.scan(data)), "legacy inventory", "use plain YAML without aliases or tags")
        document = yaml.load(data, Loader=InventoryLoader)
        group = fields(fields(document, "all", "legacy inventory")["all"], "vars children", "legacy inventory.all")
        old = fields(group["vars"], """
            holy_server_type holy_location holy_volume_gb holy_server_id holy_firewall_id holy_volume_id
            holy_hetzner_ssh_key_id holy_luks_uuid holy_filesystem_uuid holy_backup_repository holy_backup_schedule
            holy_admin_key holy_engineer_key holy_ssh_kex
        """, "legacy inventory.all.vars")
        children = fields(group["children"], "holy_server", "legacy inventory.all.children")
        hosts = fields(children["holy_server"], "hosts", "legacy inventory.holy_server")["hosts"]
        target = fields(fields(hosts, "holy-server", "legacy inventory.hosts")["holy-server"],
                        "ansible_host ansible_user ansible_ssh_common_args ansible_port", "legacy inventory.holy-server")
        require(target["ansible_user"] == "holy-admin", "legacy inventory.ansible_user",
                "use the HS13 administrator or migrate to TOML")
        ssh_file = None
        if "ansible_ssh_common_args" in target:
            try:
                ssh_args = shlex.split(target["ansible_ssh_common_args"])
            except ValueError:
                raise ConfigError("legacy inventory.ansible_ssh_common_args: fix the SSH config path quoting") from None
            require(len(ssh_args) == 2 and ssh_args[0] == "-F", "legacy inventory.ansible_ssh_common_args",
                    "specify a single private configuration file with -F")
            ssh_file = controller_path(ssh_args[1], path.parent, "legacy inventory.ssh")
        project = load_toml(ROOT / "profiles/borrowser.toml", "project")
        # A local project edit cannot silently change the historical privileged package set.
        require(requirements_digest(project) == DEFAULTS["legacy"]["requirements_sha256"],
                "legacy inventory.development", "migrate and explicitly approve the revised package request")
        deployment = {
            "schema_version": 1, "project": "borrowser", "kind": "hetzner",
            "host": {"name": "holy-server", "architecture": "x86_64", "os_image": "ubuntu-24.04",
                     "admin_user": "holy-admin", "service_user": "holy-engineer"},
            "network": {"ssh_alias": target["ansible_host"], "ssh_port": target.get("ansible_port", 22),
                        "ssh_ipv4_cidr": DEFAULTS["network"]["ssh_ipv4_cidr"], "ssh_kex": old["holy_ssh_kex"]},
            "hetzner": {"firewall_name": "holy-firewall", "volume_name": "holy-engineering",
                        "region": old["holy_location"], "machine_class": old["holy_server_type"],
                        **{key: old[f"holy_{key}"] for key in ("server_id", "firewall_id", "volume_id")
                           if old.get(f"holy_{key}") is not None}},
            "storage": {"volume_gb": old["holy_volume_gb"], "mapper": "holy-engineering",
                        "mount": "/srv/engineering",
                        **{key: old[f"holy_{key}"] for key in ("luks_uuid", "filesystem_uuid") if old.get(f"holy_{key}")}},
            "paths": {"checkout": "borrowser"}, "provider_instances": {"codex": "legacy"},
        }
        if old.get("holy_hetzner_ssh_key_id") is not None:
            deployment["hetzner"]["ssh_key_id"] = old["holy_hetzner_ssh_key_id"]
        if uri := old.get("holy_backup_repository"):
            match = re.fullmatch(r"s3:https://s3\.eu-central-1\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/holy-server", uri)
            require(match, "legacy inventory.holy_backup_repository", "use the HS13 S3 URI or migrate to TOML")
            deployment["backup"] = {"region": "eu-central-1", "bucket": match[1], "prefix": "holy-server",
                                    "enabled": old.get("holy_backup_schedule", False), **DEFAULTS["backup"]}
        else:
            require(not old.get("holy_backup_schedule"), "legacy inventory.holy_backup_schedule",
                    "configure the legacy backup destination before enabling the timer")
        schema_check("deployment", deployment)
        validate_deployment(deployment)
        credentials = {"hetzner": {"token_env": "HCLOUD_TOKEN"}, "backup": {"source": "protected-systemd-files"}}
        keys = (
            ("legacy inventory.holy_admin_key", lambda: old["holy_admin_key"]),
            ("legacy inventory.holy_engineer_key", lambda: old["holy_engineer_key"]),
        )
        return project, deployment, credentials, ssh_file, keys
    except (OSError, UnicodeError, yaml.YAMLError, KeyError, TypeError):
        raise ConfigError("legacy inventory: use the documented HS13 inventory and SSH settings") from None


def load_config(project, deployment, credentials):
    profile, host, refs = (load_toml(path, kind) for kind, path in
                           (("project", project), ("deployment", deployment), ("credentials", credentials)))
    refs["ssh"] = {
        key: str(controller_path(value, credentials.parent, f"credentials.ssh.{key}"))
        for key, value in refs["ssh"].items()
    }
    return resolve(profile, host, refs)


def make_apply(operation, env):
    require(not env.get("ARGS"), "ARGS", "use the documented typed operation flags")
    require(all(env.get(name, "") in ("", "1") for name in GRANTS), "operation flags", "use 1 to grant an operation")
    grants = {name for name in GRANTS if env.get(name)}
    legacy = env.get("INVENTORY")
    selectors = [env.get(name) for name in ("PROJECT", "DEPLOYMENT", "CREDENTIALS")]
    if legacy:
        require(not any(selectors), "INVENTORY", "select either the HS13 inventory or all three TOML files")
        path = Path(legacy).absolute()
        private_file(path, "INVENTORY", secret=True)
        project, deployment, credentials, ssh_file, key_files = legacy_inventory(path)
    else:
        require(all(selectors), "configuration", "set PROJECT, DEPLOYMENT and CREDENTIALS")
        profile, host, refs = [Path(value).absolute() for value in selectors]
        private_file(host, "DEPLOYMENT", secret=True)
        private_file(refs, "CREDENTIALS", secret=True)
        project, deployment, credentials = load_config(profile, host, refs)
    token = preflight(operation, deployment, credentials, grants, env)
    need_public_keys = operation in ("configure", "storage") or (
        operation == "provision" and "server_id" not in deployment["hetzner"]
    )
    if not legacy:
        ssh = credentials["ssh"]
        ssh_file = Path(ssh["config_file"])
        key_files = []
        if need_public_keys:
            for field in ("admin_public_key_file", "service_public_key_file"):
                name = f"credentials.ssh.{field}"
                key = Path(ssh[field])
                private_file(key, name)
                key_files.append((name, key.read_text))
    if operation != "provision":
        require(ssh_file is not None, "credentials.ssh.config_file", "select the pinned administrator SSH configuration")
        private_file(ssh_file, "credentials.ssh.config_file", secret=True)
    data = inventory(project, deployment, ssh_file=ssh_file, keys=public_keys(key_files) if need_public_keys else (),
                     grants=grants, legacy=bool(legacy))
    executable = shutil.which("ansible-playbook")
    require(executable, "ansible-playbook", "install the declared Ansible dependencies")
    child = {key: env[key] for key in ("PATH", "HOME", "USER", "LOGNAME", "SSH_AUTH_SOCK", "LANG", "LC_ALL") if key in env}
    if token is not None:
        child["HCLOUD_TOKEN"] = token
    child["ANSIBLE_CONFIG"] = str(ROOT / "ansible.cfg")
    with tempfile.TemporaryDirectory(prefix="holy-inventory-") as directory:
        path = Path(directory) / "inventory.json"
        path.write_text(canonical(data) + "\n")
        path.chmod(0o600)
        child["ANSIBLE_LOCAL_TEMP"] = str(Path(directory) / "local")
        return subprocess.run([executable, "-i", str(path), str(ROOT / f"playbooks/{operation}.yml")],
                              cwd=ROOT, env=child, check=False).returncode


def public_view(project, deployment, credentials):
    plan = project_projection(project, deployment)
    host, cloud = deployment["host"], deployment.get("hetzner", {})
    network = network_settings(deployment)
    backup = deployment.get("backup", {})
    applicability = "qualified Hetzner operations with preflight"
    try:
        check_apply_network(deployment)
    except ConfigError as error:
        applicability = f"preview only ({error})"
    return {
        "project": plan["id"],
        "repository": "<redacted>",
        "base_branch": plan["repository"]["base_branch"],
        "workflow": {key: plan["workflow"][key] for key in ("id", "version", "branch_prefix")},
        "roles": {name: {key: role[key] for key in ("model", "effort", "service_tier")}
                  for name, role in plan["roles"].items()},
        "deployment": deployment["kind"],
        "machine_class": cloud.get("machine_class"),
        "architecture": host["architecture"],
        "os_image": host["os_image"],
        "accounts": "<redacted>",
        "network": {"ssh_port": network["ssh_port"], "ingress": "<redacted>",
                    "public_ipv4": network["public_ipv4"], "public_ipv6": network["public_ipv6"]},
        "storage": {"volume_gb": deployment["storage"].get("volume_gb"), "identities": "<redacted>"},
        "checkout": "<redacted>",
        "provider_instances": "<redacted>",
        "backup": {"enabled": backup.get("enabled", False), "destination": "<redacted>",
                   "schedule": backup.get("schedule"), "object_lock_days": backup.get("object_lock_days")},
        "validation": {"strategy": plan["validation"]["strategy"], "contract": plan["ci"]["contract"]},
        "development_requirements": "approved in deployment" if deployment.get("development") else "none requested",
        "credential_references": "configured, unchecked" if credentials else "absent",
        "publication": plan["publication"]["mode"],
        "apply": applicability,
        "preview_basis": "declared configuration",
    }


def public_diff(before, after):
    def effective(project, deployment, credentials):
        project = project_projection(project, deployment)
        if "development" in project:
            dev = project["development"]
            project["development"] = {**dev, "ubuntu_packages": sorted(dev["ubuntu_packages"])}
            if dev["rustup"]:
                for key in ("cargo_build_jobs", "clippy_jobs", "rust_test_threads"):
                    project["development"].setdefault(key, 1)
        deployment = {**deployment, "network": network_settings(deployment), "tools": tool_settings(deployment)}
        if "backup" in deployment:
            deployment["backup"] = DEFAULTS["backup"] | deployment["backup"]
        return project, deployment, credentials

    old_effective, new_effective = effective(*before), effective(*after)
    old_public, new_public = public_view(*before), public_view(*after)
    changes = {key: {"before": value, "after": new_public[key]}
               for key, value in old_public.items() if old_effective != new_effective and value != new_public[key]}
    public_fields = {("project", "repository"): "base_branch", ("deployment", "hetzner"): "machine_class"}
    for domain, old, new in zip(("project", "deployment"), old_effective, new_effective):
        for key in sorted(old.keys() | new.keys()):
            old_value, new_value = old.get(key), new.get(key)
            if field := public_fields.get((domain, key)):
                # The public view above already compared these two fields.
                old_value, new_value = ({k: v for k, v in (value or {}).items() if k != field}
                                        for value in (old_value, new_value))
            if (key in old) != (key in new) or old_value != new_value:
                changes[f"{domain}.{key}"] = "<changed; values redacted>"
    if old_effective[2] != new_effective[2]:
        changes["credentials"] = "<changed; values redacted>"
    return {"changes": changes, "provider_state": "unobserved",
            "apply_consequence": "existing server class changes require drift reconciliation"
            if "machine_class" in changes else "see the documented gates for the selected operation"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "preview", "diff"):
        options = commands.add_parser(name)
        for field in ("project", "deployment", "credentials"):
            options.add_argument(f"--{field}", required=True, type=Path)
            if name == "diff":
                options.add_argument(f"--against-{field}", type=Path)
    request = commands.add_parser("requirements-digest")
    request.add_argument("--project", required=True, type=Path)
    apply = commands.add_parser("apply-from-make")
    apply.add_argument("operation", choices=OPERATIONS)
    args = parser.parse_args()
    try:
        if args.command == "apply-from-make":
            return make_apply(args.operation, os.environ)
        if args.command == "requirements-digest":
            project = load_toml(args.project, "project")
            validate_project(project)
            print(requirements_digest(project))
            return 0
        config = load_config(args.project, args.deployment, args.credentials)
        result = public_view(*config)
        if args.command == "diff":
            comparison = (args.against_project, args.against_deployment, args.against_credentials)
            require(any(comparison), "diff", "supply at least one --against file")
            result = public_diff(load_config(*(other or original for other, original in
                                               zip(comparison, (args.project, args.deployment, args.credentials)))), config)
        print("Configuration valid." if args.command == "validate" else json.dumps(result, indent=2, sort_keys=True))
    except ConfigError as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 64
    return 0


if __name__ == "__main__":
    sys.exit(main())
