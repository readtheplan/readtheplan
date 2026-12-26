from __future__ import annotations

import fnmatch
import io
import json
import ntpath
import os
import re
import stat
import tempfile
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from readtheplan._risk import RISK_ORDER
from readtheplan.adapters.ansible_code import ansible_code_metadata
from readtheplan.adapters.bolt_content import bolt_task_implementation_language
from readtheplan.adapters.puppet_external_fact import puppet_external_fact_metadata
from readtheplan.adapters.puppet_ruby import puppet_ruby_metadata

PROJECT_SCAN_SCHEMA = "rtp-agent-gate-v1"
PROJECT_SCAN_ADAPTER = "project-scan"

DEFAULT_EXCLUDED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".mypy_cache",
        ".next",
        ".pytest_cache",
        ".ruff_cache",
        ".svn",
        ".terraform",
        ".terragrunt-cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "site-packages",
        "vendor",
        "venv",
    }
)

_SYSTEMD_SUFFIXES = (
    ".service",
    ".socket",
    ".timer",
    ".mount",
    ".automount",
    ".path",
    ".slice",
    ".target",
    ".swap",
)
_YAML_SUFFIXES = (".yaml", ".yml")
_CONTENT_IDENTIFICATION_SUFFIXES = (*_YAML_SUFFIXES, ".json", ".env", ".ini")
_CONTENT_IDENTIFICATION_BYTES = 256 * 1024
_METADATA_IDENTIFICATION_BYTES = 4096
_POSIX_OPEN_SUPPORTS_DIR_FD = os.open in os.supports_dir_fd
_POSIX_STAT_SUPPORTS_DIR_FD = os.stat in os.supports_dir_fd
_POSIX_STAT_SUPPORTS_NOFOLLOW = os.stat in os.supports_follow_symlinks
_WINDOWS_INVALID_FILENAME_CHARACTERS = frozenset('<>:"\\|?*')
_WINDOWS_RESERVED_FILENAMES = frozenset(
    {"aux", "clock$", "con", "conin$", "conout$", "nul", "prn"}
    | {f"com{suffix}" for suffix in (*range(1, 10), "¹", "²", "³")}
    | {f"lpt{suffix}" for suffix in (*range(1, 10), "¹", "²", "³")}
)
_CONFIG_BASENAME_SOURCE_SUFFIXES = frozenset(
    {
        ".c",
        ".cc",
        ".cpp",
        ".go",
        ".h",
        ".hpp",
        ".java",
        ".js",
        ".json",
        ".md",
        ".py",
        ".pyi",
        ".rb",
        ".rs",
        ".sh",
        ".toml",
        ".ts",
        ".txt",
        ".yaml",
        ".yml",
    }
)
_KUBERNETES_HINT = re.compile(r"(?ms)^\s*apiVersion\s*:\s*[^\s#]+.*?^\s*kind\s*:\s*[^\s#]+")
_CROSSPLANE_CONTROL_PLANE_HINT = re.compile(
    r"(?m)^\s*apiVersion\s*:\s*(?:apiextensions|meta[.]pkg|pkg|protection|secrets)"
    r"[.]crossplane[.]io/"
)
_CROSSPLANE_MANAGED_RESOURCE_HINT = re.compile(
    r"(?m)^\s+(?:forProvider|managementPolicies|providerConfigRef|"
    r"publishConnectionDetailsTo|writeConnectionSecretToRef)\s*:"
)
_CARVEL_API_HINT = re.compile(
    r"(?m)^\s*apiVersion\s*:\s*"
    r"(?P<family>vendir[.]k14s[.]io|kbld[.]k14s[.]io|imgpkg[.]carvel[.]dev|"
    r"kapp[.]k14s[.]io)/"
)
_YTT_HINT = re.compile(
    r"(?m)^\s*#@\s*(?:load\s*\(|data/|overlay/|def\b|if\b|for\b)"
)
_SAM_TRANSFORM_HINT = re.compile(r"(?m)^\s*Transform\s*:")
_SERVERLESS_SERVICE_HINT = re.compile(r"(?m)^\s*service\s*:")
_SERVERLESS_PROVIDER_HINT = re.compile(r"(?m)^\s*provider\s*:")
_SERVERLESS_FUNCTIONS_HINT = re.compile(r"(?m)^\s*functions\s*:")
_JENKINS_JCASC_ROOT_HINT = re.compile(r"(?m)^jenkins\s*:")
_JENKINS_JCASC_SETTING_HINT = re.compile(
    r"(?m)^\s+(?:authorizationStrategy|clouds|nodes|numExecutors|securityRealm)\s*:"
)
_PULUMI_EVENT_HINT = re.compile(r'"resourcePreEvent"\s*:')
_ANSIBLE_HINT = re.compile(r"(?ms)^\s*-?\s*hosts\s*:.*?^\s*(?:tasks|roles)\s*:")
_ANSIBLE_RULEBOOK_HINT = re.compile(
    r"(?ms)^\s*-\s+name\s*:.*?^\s+hosts\s*:.*?^\s+sources\s*:.*?^\s+rules\s*:"
)
_ANSIBLE_INVENTORY_PLUGIN_HINT = re.compile(
    r"(?m)^\s*plugin\s*:\s*(?:ansible\.builtin\.[A-Za-z0-9_]+|"
    r"[A-Za-z0-9_]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_]+)\s*(?:#.*)?$"
)
_CHEF_OHAI_PLUGIN_HINT = re.compile(r"(?m)^\s*(?:::)?Ohai\.plugin\b")
_CONCOURSE_HINT = re.compile(
    r"(?ms)^\s*jobs\s*:\s*\n.*?^\s*-\s*name\s*:.*?^\s*plan\s*:\s*\n"
    r".*?^\s*-\s*(?:task|get|put|set_pipeline|load_var)\s*:"
)
_SOPS_YAML_HINT = re.compile(r"(?m)^sops\s*:\s*$")
_SOPS_DOTENV_HINT = re.compile(r"(?m)^sops_(?:mac|version|lastmodified)\s*=")
_SOPS_INI_HINT = re.compile(r"(?m)^\[sops\]\s*$")
_SOPS_ENCRYPTED_HINT = re.compile(r"ENC\[AES256_GCM,data:")
_HABITAT_HOOK_NAMES = frozenset(
    {
        "file-updated",
        "health-check",
        "init",
        "install",
        "post-run",
        "post-stop",
        "reconfigure",
        "reload",
        "run",
        "suitability",
        "uninstall",
    }
)


class ProjectScanError(ValueError):
    """Raised when a project scan cannot be performed safely."""


@dataclass(frozen=True)
class DiscoveredInput:
    path: Path
    relative_path: str
    tool: str
    size: int


def discover_project_inputs(
    root: Path,
    *,
    excludes: Sequence[str] = (),
    max_files: int = 500,
) -> list[DiscoveredInput]:
    """Find high-confidence infrastructure inputs without following symlinks."""
    if max_files < 1:
        raise ProjectScanError("max_files must be at least 1")
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise ProjectScanError(f"scan path cannot be resolved: {exc}") from exc

    if resolved.is_file():
        candidates = [resolved]
        scan_root = resolved.parent
    elif resolved.is_dir():
        candidates = _walk_files(resolved, excludes)
        scan_root = resolved
    else:
        raise ProjectScanError("scan path must be a regular file or directory")

    discovered: list[DiscoveredInput] = []
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(scan_root).as_posix()
        if _excluded(relative, excludes):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            size = -1
        tool = identify_project_input(path, relative, inspect_content=False)
        content_limit = _content_identification_limit(path, relative)
        if tool is None and size >= 0 and content_limit is not None:
            try:
                content = _read_prefix(path, content_limit)
            except OSError:
                content = None
            if content is not None:
                tool = identify_project_input(
                    path,
                    relative,
                    content=content,
                    inspect_content=False,
                )
        if tool is None:
            continue
        discovered.append(
            DiscoveredInput(
                path=path,
                relative_path=relative,
                tool=tool,
                size=size,
            )
        )
        if len(discovered) > max_files:
            raise ProjectScanError(
                f"scan discovered more than {max_files} supported inputs; narrow the path, "
                "add --exclude patterns, or raise --max-files explicitly"
            )
    return sorted(discovered, key=lambda item: (item.relative_path.casefold(), item.tool))


def _walk_files(root: Path, excludes: Sequence[str]) -> Iterator[Path]:
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept: list[str] = []
        for directory in sorted(directories, key=str.casefold):
            candidate = current_path / directory
            relative = candidate.relative_to(root).as_posix()
            if directory in DEFAULT_EXCLUDED_DIRECTORIES:
                continue
            if candidate.is_symlink() or _excluded(relative, excludes, directory=True):
                continue
            kept.append(directory)
        directories[:] = kept
        for filename in sorted(files, key=str.casefold):
            yield current_path / filename


def _excluded(relative: str, patterns: Sequence[str], *, directory: bool = False) -> bool:
    normalized = relative.replace("\\", "/")
    candidates = (normalized, f"{normalized}/" if directory else normalized)
    return any(
        fnmatch.fnmatchcase(candidate, pattern.replace("\\", "/"))
        for pattern in patterns
        for candidate in candidates
    )


def identify_project_input(
    path: Path,
    relative_path: str,
    *,
    content: bytes | None = None,
    inspect_content: bool = True,
) -> str | None:
    """Return the adapter command for one high-confidence path/content pair."""
    relative = PurePosixPath(relative_path)
    lowered = relative_path.casefold()
    name = relative.name.casefold()
    suffix = path.suffix.casefold()
    parts = tuple(part.casefold() for part in relative.parts)

    if name == ".terraform.lock.hcl":
        return "terraform-lock"
    if name.endswith((".tfstate", ".tfstate.backup", ".tfstate.json")):
        return "terraform-state"
    if name.endswith((".tfcomponent.hcl", ".tfdeploy.hcl")):
        return "terraform-stack"
    if name == "terragrunt.hcl" or name.endswith(".terragrunt.hcl"):
        return "terragrunt"
    if name.endswith((".tm.hcl", ".tm.json", ".tmgen")) or name == "terramate.tm.hcl":
        return "terramate"
    if lowered.endswith(".spacelift/config.yml") or lowered.endswith(".spacelift/config.yaml"):
        return "spacelift"
    if "cdk.out" in parts and (name == "manifest.json" or name.endswith(".assets.json")):
        return "cdk"
    if name in {"pulumi.yaml", "pulumi.yml", "pulumipolicy.yaml", "pulumipolicy.yml"}:
        return "pulumi-project"
    if name.startswith("pulumi.") and suffix in _YAML_SUFFIXES:
        return "pulumi-project"

    if name == "bolt-project.yaml" or (
        name in {"inventory.yaml", "inventory.yml"}
        and (
            any(part in {"bolt", ".puppetlabs"} for part in parts[:-1])
            or (path.parent / "bolt-project.yaml").is_file()
        )
    ):
        return "puppet-project"
    if suffix == ".yaml" and "plans" in parts[:-1] and _bolt_content_context(path, parts, "plans"):
        return "puppet-project"
    if suffix == ".json" and "tasks" in parts[:-1] and _bolt_content_context(path, parts, "tasks"):
        return "puppet-project"
    if "tasks" in parts[:-1] and _bolt_content_context(path, parts, "tasks"):
        implementation_source = ""
        if content is not None:
            try:
                implementation_source = content[:_METADATA_IDENTIFICATION_BYTES].decode("utf-8")
            except UnicodeDecodeError:
                implementation_source = ""
        elif not suffix and inspect_content:
            try:
                implementation_source = _read_prefix(path, _METADATA_IDENTIFICATION_BYTES).decode(
                    "utf-8"
                )
            except (OSError, UnicodeDecodeError):
                implementation_source = ""
        if bolt_task_implementation_language(relative_path, implementation_source):
            return "puppet-project"

    if puppet_ruby_metadata(relative_path) is not None:
        return "puppet-project"

    external_fact_source = ""
    if "facts.d" in parts[:-1] and puppet_external_fact_metadata(relative_path) is None:
        if content is not None:
            try:
                external_fact_source = content[:_METADATA_IDENTIFICATION_BYTES].decode("utf-8")
            except UnicodeDecodeError:
                external_fact_source = ""
        elif inspect_content:
            try:
                external_fact_source = _read_prefix(path, _METADATA_IDENTIFICATION_BYTES).decode(
                    "utf-8"
                )
            except (OSError, UnicodeDecodeError):
                external_fact_source = ""
    if puppet_external_fact_metadata(relative_path, external_fact_source) is not None:
        return "puppet-project"

    ansible_code = ansible_code_metadata(relative_path)
    if ansible_code is not None and _ansible_code_context(path, parts):
        return "ansible-project"

    if name == "ansible.cfg":
        return "ansible-project"
    if suffix in _YAML_SUFFIXES and _ansible_role_content_context(path, parts):
        return "ansible"
    if name in {
        ".ansible-lint",
        ".ansible-lint.yaml",
        ".ansible-lint.yml",
        "ansible-lint.yaml",
        "ansible-lint.yml",
        "galaxy.yaml",
        "galaxy.yml",
    }:
        return "ansible-project"
    if (
        len(parts) > 1
        and parts[-2] == "meta"
        and name
        in {
            "argument_specs.yaml",
            "argument_specs.yml",
            "runtime.yaml",
            "runtime.yml",
        }
    ):
        return "ansible-project"
    if len(parts) > 1 and parts[-2] == "meta" and name in {"main.yaml", "main.yml"}:
        role_markers = {"defaults", "files", "handlers", "tasks", "templates", "vars"}
        role_root = path.parent.parent
        if "roles" in parts[:-2] or any((role_root / marker).is_dir() for marker in role_markers):
            return "ansible-project"
    if name in {"molecule.yaml", "molecule.yml"} or (
        name in {"config.yaml", "config.yml"} and "molecule" in parts[:-1]
    ):
        return "ansible-project"
    if name in {
        "execution-environment.yaml",
        "execution-environment.yml",
        "ansible-navigator.json",
        "ansible-navigator.yaml",
        "ansible-navigator.yml",
        ".ansible-navigator.json",
        ".ansible-navigator.yaml",
        ".ansible-navigator.yml",
    }:
        return "ansible-project"
    if name in {
        "ansible-controller-export.json",
        "ansible-controller-export.yaml",
        "ansible-controller-export.yml",
        "awx-export.json",
        "awx-export.yaml",
        "awx-export.yml",
        "awx_export.json",
        "awx_export.yaml",
        "awx_export.yml",
        "controller-export.json",
        "controller-export.yaml",
        "controller-export.yml",
        "controller_export.json",
        "controller_export.yaml",
        "controller_export.yml",
        "tower-export.json",
        "tower-export.yaml",
        "tower-export.yml",
    }:
        return "ansible-project"
    if name in {"resources.json", "resources.yaml", "resources.yml"} and any(
        part in {"aap", "ansible-controller", "automation-controller", "awx", "tower"}
        for part in parts[:-1]
    ):
        return "ansible-project"
    if name in {
        "hosts",
        "hosts.ini",
        "hosts.yaml",
        "hosts.yml",
        "inventory",
        "inventory.ini",
        "inventory.yaml",
        "inventory.yml",
    }:
        return "ansible-project"
    if suffix in _YAML_SUFFIXES and re.search(
        r"[.](?:aws_ec2|azure_rm|constructed|gcp_compute|openstack)[.](?:ya?ml)$", name
    ):
        return "ansible-project"
    if name in {"requirements.yaml", "requirements.yml"} and any(
        part in {"ansible", "collections", "roles"} for part in parts[:-1]
    ):
        return "ansible-project"
    if suffix in _YAML_SUFFIXES and (
        name in {"rulebook.yaml", "rulebook.yml"}
        or name.startswith("rulebook-")
        or name.endswith((".rulebook.yaml", ".rulebook.yml"))
        or "rulebooks" in parts[:-1]
    ):
        return "ansible-project"
    if name in {"playbook.yml", "playbook.yaml"} or (
        name.startswith("playbook-") and suffix in _YAML_SUFFIXES
    ):
        return "ansible"
    if _named_config_variant(name, suffix, "jenkinsfile"):
        return "jenkins"
    if name in {"jenkins-plugins.txt", "jenkins-plugins.yaml", "jenkins-plugins.yml"}:
        return "jenkins-project"
    if name in {
        "jenkins-job-builder.json",
        "jenkins-job-builder.yaml",
        "jenkins-job-builder.yml",
        "jenkins-jobs.json",
        "jenkins-jobs.yaml",
        "jenkins-jobs.yml",
        "jjb.json",
        "jjb.yaml",
        "jjb.yml",
    }:
        return "jenkins-project"
    if suffix in {".json", ".yaml", ".yml"} and any(
        part in {".jjb", "jenkins-job-builder", "jenkins-jobs", "jjb"} for part in parts[:-1]
    ):
        return "jenkins-project"
    if name == "plugins.txt" and (
        len(parts) == 1
        or any(part in {"jenkins", ".jenkins", "jenkins_home"} for part in parts[:-1])
    ):
        return "jenkins-project"
    if name in {"plugins.yaml", "plugins.yml"} and any(
        part in {"jenkins", ".jenkins", "jenkins_home"} for part in parts[:-1]
    ):
        return "jenkins-project"
    if suffix == ".groovy" and _jenkins_groovy_hook_context(parts):
        return "jenkins-project"
    if suffix == ".groovy" and len(parts) > 1 and parts[-2] == "vars":
        return "jenkins-project"
    if suffix == ".groovy" and "src" in parts[:-1]:
        for ancestor in path.parents:
            if ancestor.name.casefold() != "src":
                continue
            library_root = ancestor.parent
            if (library_root / "vars").is_dir() or (library_root / "resources").is_dir():
                return "jenkins-project"
            break
    if ".teamcity" in parts and suffix in {".kt", ".kts"}:
        return "teamcity"
    if name in {"jenkins.yaml", "jenkins.yml"} and any(
        part in {"jenkins", "jcasc", "casc_configs"} for part in parts[:-1]
    ):
        return "jenkins-jcasc"
    if name in {
        ".kitchen.yaml",
        ".kitchen.yml",
        "berksfile",
        "berksfile.lock",
        "kitchen.local.yaml",
        "kitchen.local.yml",
        "kitchen.yaml",
        "kitchen.yml",
        "policyfile.rb",
        "policyfile.lock.json",
    }:
        return "chef-project"
    if name in {"plan.sh", "plan.ps1"}:
        return "chef-project"
    habitat_hook_name = name.removesuffix(".sh").removesuffix(".ps1").replace("_", "-")
    if (
        habitat_hook_name in _HABITAT_HOOK_NAMES
        and "hooks" in parts[:-1]
        and (
            "habitat" in parts[:-1]
            or (path.parent.parent / "plan.sh").is_file()
            or (path.parent.parent / "plan.ps1").is_file()
        )
    ):
        return "chef-project"
    if name in {"inspec.yml", "inspec.yaml", "inspec.lock"}:
        return "inspec"
    if suffix == ".rb" and any(part in {"controls", "libraries"} for part in parts[:-1]):
        for profile_root in path.parents:
            if (profile_root / "inspec.yml").is_file() or (profile_root / "inspec.yaml").is_file():
                return "inspec"
    if suffix in {".yml", ".yaml", ".json", ".csv"} and (
        "waivers" in parts[:-1] or "waiver" in name
    ):
        return "inspec"
    if name in {"chef-server.rb", "knife.rb"}:
        return "chef-project"
    if name in {"client.rb", "solo.rb"} and (
        len(parts) == 1 or any(part in {".chef", "chef", "opscode"} for part in parts[:-1])
    ):
        return "chef-project"
    if name == "config.rb" and any(part in {".chef", "chef", "workstation"} for part in parts[:-1]):
        return "chef-project"
    if suffix == ".rb" and any(part in {"client.d", "config.d", "solo.d"} for part in parts[:-1]):
        return "chef-project"
    if name == "metadata.rb" and (
        len(parts) == 1 or any(part in {"chef", "cookbooks"} for part in parts[:-1])
    ):
        return "chef-project"
    if _chef_cookbook_content_context(path, parts, suffix):
        return "chef"
    if suffix == ".rb":
        source = ""
        if content is not None:
            try:
                source = content[:_METADATA_IDENTIFICATION_BYTES].decode("utf-8")
            except UnicodeDecodeError:
                source = ""
        elif inspect_content:
            try:
                source = _read_prefix(path, _METADATA_IDENTIFICATION_BYTES).decode("utf-8")
            except (OSError, UnicodeDecodeError):
                source = ""
        if _CHEF_OHAI_PLUGIN_HINT.search(source):
            return "chef"
    if suffix == ".rb" and "recipes" in parts:
        return "chef"
    if name in {
        "environment.conf",
        "hiera.yaml",
        "hiera.yml",
        "puppet.conf",
        "puppetdb.conf",
        "puppetfile",
        "puppetserver.conf",
        "r10k.yaml",
        "r10k.yml",
        "web-routes.conf",
    }:
        return "puppet-project"
    if name in {"auth.conf", "ca.conf", "webserver.conf"} and (
        any("puppet" in part for part in parts[:-1])
        or (path.parent / "puppetserver.conf").is_file()
    ):
        return "puppet-project"
    if suffix == ".pp":
        return "puppet"
    if suffix == ".sls":
        return "salt"
    if name in {"master", "minion", "roster"} and any(
        part in {"salt", "saltstack"} for part in parts[:-1]
    ):
        return "salt-project"
    if suffix == ".nix" or name == "flake.lock":
        return "nix"
    if name.endswith((".dsc.yaml", ".dsc.yml", ".dsc.json")):
        return "dsc"
    if suffix == ".ps1" and "dsc" in name:
        return "dsc"
    if suffix == ".cf":
        return "cfengine"
    if suffix == ".rego" or name == "conftest.toml":
        return "opa"
    if suffix == ".sentinel" or name in {"sentinel.hcl", "sentinel.json"}:
        return "sentinel"
    if name == ".sops.yaml" or (
        ".sops." in name and suffix in (*_YAML_SUFFIXES, ".json", ".env", ".ini")
    ):
        return "sops"

    if _named_config_variant(name, suffix, "vagrantfile"):
        return "vagrant"
    if name in {
        "docker-bake.hcl",
        "docker-bake.json",
        "docker-bake.override.hcl",
        "docker-bake.override.json",
    }:
        return "docker-bake"
    if _named_config_variant(name, suffix, "dockerfile", "containerfile"):
        return "dockerfile"
    if name in {
        "compose.yaml",
        "compose.yml",
        "docker-compose.yaml",
        "docker-compose.yml",
    }:
        return "docker-compose"
    if name == ".gitlab-ci.yml" or name == ".gitlab-ci.yaml":
        return "gitlab-ci"
    if name in {".travis.yml", ".travis.yaml"}:
        return "travis-ci"
    if name in {".drone.yml", ".drone.yaml"}:
        return "drone-ci"
    if name in {".woodpecker.yml", ".woodpecker.yaml"} or (
        ".woodpecker" in parts and suffix in _YAML_SUFFIXES
    ):
        return "woodpecker-ci"
    if lowered.startswith(".github/workflows/") and suffix in _YAML_SUFFIXES:
        return "github-actions"
    if lowered in {".circleci/config.yml", ".circleci/config.yaml"}:
        return "circleci"
    if name in {"azure-pipelines.yml", "azure-pipelines.yaml"}:
        return "azure-pipelines"
    if name in {"bitbucket-pipelines.yml", "bitbucket-pipelines.yaml"}:
        return "bitbucket-pipelines"
    if ".buildkite" in parts and name in {"pipeline.yml", "pipeline.yaml"}:
        return "buildkite"
    if lowered in {"bamboo-specs/bamboo.yml", "bamboo-specs/bamboo.yaml"}:
        return "bamboo"
    if name in {".concourse.yml", ".concourse.yaml", "concourse.yml", "concourse.yaml"} or (
        ".concourse" in parts and suffix in _YAML_SUFFIXES
    ):
        return "concourse"
    if name.startswith("buildspec") and suffix in _YAML_SUFFIXES:
        return "codebuild"
    if name.startswith("cloudbuild") and suffix in (*_YAML_SUFFIXES, ".json"):
        return "cloud-build"
    if name.startswith("codepipeline") and suffix in (*_YAML_SUFFIXES, ".json"):
        return "codepipeline"
    if name in {"atlantis.yaml", "atlantis.yml"} or (
        name in {"repos.yaml", "repos.yml"}
        and any(part in {".atlantis", "atlantis"} for part in parts[:-1])
    ):
        return "atlantis"

    if name in {"chart.yaml", "chart.yml"} or ("templates" in parts and suffix in _YAML_SUFFIXES):
        return "helm"
    if name in {"kustomization.yaml", "kustomization.yml"}:
        return "kustomize"
    if name.startswith("helmfile") and (
        suffix in _YAML_SUFFIXES or name.endswith((".gotmpl", ".lock"))
    ):
        return "helmfile"
    if name.startswith("skaffold") and suffix in _YAML_SUFFIXES:
        return "skaffold"
    if name.startswith("devspace") and suffix in _YAML_SUFFIXES:
        return "devspace"
    if _named_config_variant(name, suffix, "tiltfile"):
        return "tilt"
    if suffix == ".cue" or lowered.endswith("cue.mod/module.cue"):
        return "cue"
    if name in {"spec.json", "main.jsonnet"} and "environments" in parts:
        return "tanka"
    if suffix == ".jsonnet" or name in {"jsonnetfile.json", "jsonnetfile.lock.json"}:
        return "jsonnet"
    if name in {"vendir.yml", "vendir.yaml", "vendir.lock.yml", "vendir.lock.yaml"}:
        return "vendir"
    if name in {"kbld.yml", "kbld.yaml"}:
        return "kbld"
    if name in {"kapp-config.yml", "kapp-config.yaml"}:
        return "kapp"
    if name in {"serverless.yml", "serverless.yaml"}:
        return "serverless"

    if name.endswith((".nomad.hcl", ".nomad.json")):
        return "nomad"
    if name.endswith((".pkr.hcl", ".pkr.json")):
        return "packer"
    if suffix == ".bicep":
        return "bicep"
    if suffix in _SYSTEMD_SUFFIXES:
        return "systemd"
    if name in {"cloud-init.yml", "cloud-init.yaml", "user-data.yml", "user-data.yaml"}:
        return "cloud-init"
    if name == "nginx.conf":
        return "nginx"
    if name in {"haproxy.cfg", "haproxy.conf"}:
        return "haproxy"
    if name in {"envoy.yaml", "envoy.yml", "envoy.json"}:
        return "envoy"
    if name in {"traefik.yaml", "traefik.yml", "traefik.toml"}:
        return "traefik"
    if relative.name == "Caddyfile" or name == "caddy.json":
        return "caddy"
    if name == "grafana.ini" or (
        "provisioning" in parts
        and any(
            part in {"alerting", "dashboards", "datasources", "notifiers", "plugins"}
            for part in parts
        )
        and suffix in (*_YAML_SUFFIXES, ".json")
    ):
        return "grafana"
    if name in {"loki.yaml", "loki.yml"}:
        return "loki"
    if name in {"vault.hcl", "vault.json"}:
        return "vault"
    if name in {"consul.hcl", "consul.json"}:
        return "consul"
    if name in {"prometheus.yml", "prometheus.yaml"}:
        return "prometheus"
    if name in {"alertmanager.yml", "alertmanager.yaml"}:
        return "alertmanager"
    if name in {"otel-collector.yml", "otel-collector.yaml", "otelcol.yml", "otelcol.yaml"}:
        return "otel-collector"

    if suffix == ".tf" or name.endswith(".tf.json"):
        return "terraform-config"

    if content is not None:
        return _identify_from_content_bytes(content, suffix)
    if inspect_content:
        return _identify_from_content(path, suffix)
    return None


def _content_identification_limit(path: Path, relative_path: str) -> int | None:
    """Return the bounded prefix size needed for content-only identification."""
    relative = PurePosixPath(relative_path)
    suffix = path.suffix.casefold()
    parts = tuple(part.casefold() for part in relative.parts)
    if suffix in _CONTENT_IDENTIFICATION_SUFFIXES:
        return _CONTENT_IDENTIFICATION_BYTES
    if suffix == ".rb":
        return _METADATA_IDENTIFICATION_BYTES
    if "facts.d" in parts[:-1] and puppet_external_fact_metadata(relative_path) is None:
        return _METADATA_IDENTIFICATION_BYTES
    if not suffix and "tasks" in parts[:-1] and _bolt_content_context(path, parts, "tasks"):
        return _METADATA_IDENTIFICATION_BYTES
    return None


def _named_config_variant(name: str, suffix: str, *basenames: str) -> bool:
    """Recognize extensionless config basenames without matching similarly named source code."""
    for basename in basenames:
        if name == basename:
            return True
        if name.startswith((f"{basename}.", f"{basename}-")) and suffix not in (
            _CONFIG_BASENAME_SOURCE_SUFFIXES
        ):
            return True
    return False


def _identify_from_content(path: Path, suffix: str) -> str | None:
    if suffix not in _CONTENT_IDENTIFICATION_SUFFIXES:
        return None
    try:
        raw = _read_prefix(path, _CONTENT_IDENTIFICATION_BYTES)
    except OSError:
        return None
    return _identify_from_content_bytes(raw, suffix)


def _read_prefix(path: Path, max_bytes: int) -> bytes:
    """Securely read at most ``max_bytes`` from one stable regular file."""
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise OSError("project input is not a regular file")

    if os.name == "nt":
        descriptor = _open_windows_input(path, before)
    else:
        descriptor = _open_posix_input(path, before)
    try:
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _input_open_flags(*, directory: bool = False) -> int:
    """Return non-following, nonblocking descriptor flags for project inputs."""
    flags = os.O_RDONLY
    for flag_name in (
        "O_BINARY",
        "O_CLOEXEC",
        "O_NOINHERIT",
        "O_NOFOLLOW",
        "O_NONBLOCK",
    ):
        flags |= getattr(os, flag_name, 0)
    if directory:
        flags |= getattr(os, "O_DIRECTORY", 0)
    return flags


def _open_windows_input(path: Path, before: os.stat_result) -> int:
    """Open and verify one stable regular input with a Windows file handle."""
    descriptor = os.open(path, _input_open_flags())
    try:
        opened = os.fstat(descriptor)
        after = os.lstat(path)
        opened_path = _windows_final_path_from_descriptor(descriptor)
        intended_path = os.path.abspath(path)
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(after.st_mode)
            or not _same_file_identity(before, opened)
            or not _same_file_identity(opened, after)
            or opened_path is None
            or _normalize_windows_path_for_comparison(opened_path)
            != _normalize_windows_path_for_comparison(intended_path)
        ):
            raise OSError("project input changed while it was opened")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_posix_input(path: Path, before: os.stat_result) -> int:
    """Open a POSIX path component-by-component without following symlinks."""
    if (
        not getattr(os, "O_DIRECTORY", 0)
        or not getattr(os, "O_NOFOLLOW", 0)
        or not _POSIX_OPEN_SUPPORTS_DIR_FD
        or not _POSIX_STAT_SUPPORTS_DIR_FD
        or not _POSIX_STAT_SUPPORTS_NOFOLLOW
    ):
        raise OSError("secure project input opening is unsupported")

    absolute_path = PurePosixPath(os.path.abspath(path))
    components = absolute_path.parts[1:]
    if not absolute_path.is_absolute() or not components:
        raise OSError("project input path is invalid")

    directory_descriptor = os.open(absolute_path.anchor, _input_open_flags(directory=True))
    descriptor = -1
    try:
        for component in components[:-1]:
            next_descriptor = os.open(
                component,
                _input_open_flags(directory=True),
                dir_fd=directory_descriptor,
            )
            try:
                if not stat.S_ISDIR(os.fstat(next_descriptor).st_mode):
                    raise OSError("project input ancestor is not a directory")
            except BaseException:
                os.close(next_descriptor)
                raise
            os.close(directory_descriptor)
            directory_descriptor = next_descriptor

        final_component = components[-1]
        descriptor = os.open(
            final_component,
            _input_open_flags(),
            dir_fd=directory_descriptor,
        )
        opened = os.fstat(descriptor)
        entry_after = os.stat(
            final_component,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        path_after = os.lstat(path)
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(entry_after.st_mode)
            or not stat.S_ISREG(path_after.st_mode)
            or not _same_file_identity(before, opened)
            or not _same_file_identity(opened, entry_after)
            or not _same_file_identity(opened, path_after)
        ):
            raise OSError("project input changed while it was opened")
        return descriptor
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        raise
    finally:
        os.close(directory_descriptor)


@lru_cache(maxsize=1)
def _windows_final_path_api() -> tuple[Any, Any, Any] | None:
    """Resolve kernel32 GetFinalPathNameByHandleW once per process."""
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes

        get_final_path = ctypes.WinDLL(
            "kernel32", use_last_error=True
        ).GetFinalPathNameByHandleW
        get_final_path.argtypes = [
            wintypes.HANDLE,
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        get_final_path.restype = wintypes.DWORD
        return (get_final_path, msvcrt.get_osfhandle, ctypes.create_unicode_buffer)
    except (AttributeError, ImportError, OSError, TypeError, ValueError):
        return None


def _windows_final_path_from_descriptor(descriptor: int) -> str | None:
    """Return the raw final Windows path opened by ``descriptor``."""
    api = _windows_final_path_api()
    if api is None:
        return None
    get_final_path, get_osfhandle, create_unicode_buffer = api
    try:
        handle = get_osfhandle(descriptor)
        size = get_final_path(handle, None, 0, 0)
        if size == 0:
            return None
        buffer = create_unicode_buffer(size + 1)
        written = get_final_path(handle, buffer, len(buffer), 0)
        if written == 0 or written >= len(buffer):
            return None
        return buffer.value
    except (AttributeError, OSError, OverflowError, TypeError, ValueError):
        return None


def _normalize_windows_path_for_comparison(path: str | os.PathLike[str]) -> str:
    """Normalize DOS and UNC extended syntax without corrupting volume paths."""
    value = os.fspath(path)
    folded = value.casefold()
    if folded.startswith("\\\\?\\unc\\"):
        value = "\\\\" + value[8:]
    elif (
        folded.startswith("\\\\?\\")
        and len(value) >= 7
        and value[4].isalpha()
        and value[5] == ":"
        and value[6] in "\\/"
    ):
        value = value[4:]
    return ntpath.normcase(ntpath.normpath(value))


def _same_file_identity(left: os.stat_result, right: os.stat_result) -> bool:
    """Compare strong file identities and fail closed when either inode is unavailable."""
    return (
        left.st_ino != 0
        and right.st_ino != 0
        and (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)
    )


def _looks_like_ansible_inventory_yaml(text: str) -> bool:
    """Recognize canonical static inventory structure in linear time."""
    root_indent: int | None = None
    for line in text.splitlines():
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
            continue

        indent = len(line) - len(stripped)
        content = stripped.split("#", 1)[0].rstrip()
        key, separator, remainder = content.partition(":")
        if not separator:
            if root_indent is not None and indent <= root_indent:
                return False
            continue

        key = key.strip()
        if root_indent is None:
            if key not in {"all", "ungrouped"}:
                return False
            root_indent = indent
            inline_mapping = remainder.strip()
            if inline_mapping.startswith("{") and any(
                f"{child}:" in inline_mapping for child in ("children", "hosts", "vars")
            ):
                return True
            continue

        if indent <= root_indent:
            return False
        if key in {"children", "hosts", "vars"}:
            return True
    return False


def _bolt_content_context(path: Path, parts: tuple[str, ...], directory: str) -> bool:
    """Recognize Bolt content in projects and Puppet module layouts."""
    if any(part in {"modules", "site-modules", "site_modules"} for part in parts[:-1]):
        return True
    for ancestor in path.parents:
        if ancestor.name.casefold() != directory:
            continue
        content_root = ancestor.parent
        return (content_root / "bolt-project.yaml").is_file() or (
            content_root / "metadata.json"
        ).is_file()
    return False


def _jenkins_groovy_hook_context(parts: tuple[str, ...]) -> bool:
    """Recognize Jenkins controller hook paths without matching generic Groovy source."""
    if not parts:
        return False
    name = parts[-1]
    if name in {"init.groovy", "boot-failure.groovy"}:
        return True
    return any(part in {"init.groovy.d", "boot-failure.groovy.d"} for part in parts[:-1])


def _ansible_role_content_context(path: Path, parts: tuple[str, ...]) -> bool:
    """Recognize executable task/handler YAML in standard role layouts."""
    for index, part in enumerate(parts[:-2]):
        if part == "roles" and parts[index + 2] in {"tasks", "handlers"}:
            return True
    if len(parts) > 2 and parts[-2] in {"tasks", "handlers"}:
        role_root = path.parent.parent
        role_markers = {"defaults", "files", "handlers", "meta", "tasks", "templates", "vars"}
        return sum((role_root / marker).exists() for marker in role_markers) >= 2
    return False


def _ansible_code_context(path: Path, parts: tuple[str, ...]) -> bool:
    """Require project or role evidence before treating Python/PowerShell as Ansible code."""
    if "collections" in parts[:-1]:
        collection_index = parts.index("collections")
        if len(parts) > collection_index + 4 and parts[collection_index + 3] == "plugins":
            return True
    if "roles" in parts[:-1] and any(
        part in {"library", "plugins"} or part.endswith("_plugins") for part in parts[:-1]
    ):
        return True
    for ancestor in path.parents:
        if (ancestor / "galaxy.yml").is_file() or (ancestor / "galaxy.yaml").is_file():
            return True
        if (ancestor / "ansible.cfg").is_file():
            return True
        role_markers = {"defaults", "handlers", "meta", "tasks", "vars"}
        if sum((ancestor / marker).exists() for marker in role_markers) >= 2:
            return True
    return False


def _chef_cookbook_content_context(
    path: Path,
    parts: tuple[str, ...],
    suffix: str,
) -> bool:
    """Recognize executable content in high-confidence Chef cookbook layouts."""
    directories = {
        "attributes",
        "definitions",
        "libraries",
        "ohai",
        "providers",
        "recipes",
        "resources",
        "templates",
    }
    for index, part in enumerate(parts[:-1]):
        if part not in directories:
            continue
        if part == "templates":
            if suffix not in {".erb", ".rb"}:
                continue
        elif suffix != ".rb":
            continue
        if "cookbooks" in parts[:index]:
            return True
        for ancestor in path.parents:
            if ancestor.name.casefold() != part:
                continue
            cookbook_root = ancestor.parent
            if (cookbook_root / "metadata.rb").is_file():
                return True
            break
    return False


def _identify_from_content_bytes(raw: bytes, suffix: str) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if suffix in (*_YAML_SUFFIXES, ".json", ".env", ".ini") and _SOPS_ENCRYPTED_HINT.search(text):
        return "sops"
    if suffix in _YAML_SUFFIXES and _SOPS_YAML_HINT.search(text):
        return "sops"
    if suffix == ".env":
        return "sops" if _SOPS_DOTENV_HINT.search(text) else None
    if suffix == ".ini":
        return "sops" if _SOPS_INI_HINT.search(text) else None
    if suffix in _YAML_SUFFIXES:
        if _SAM_TRANSFORM_HINT.search(text) and "AWS::Serverless-2016-10-31" in text:
            return "sam"
        if (
            _SERVERLESS_SERVICE_HINT.search(text)
            and _SERVERLESS_PROVIDER_HINT.search(text)
            and _SERVERLESS_FUNCTIONS_HINT.search(text)
        ):
            return "serverless"
        if _JENKINS_JCASC_ROOT_HINT.search(text) and _JENKINS_JCASC_SETTING_HINT.search(text):
            return "jenkins-jcasc"
        if _YTT_HINT.search(text):
            return "ytt"
        carvel = _CARVEL_API_HINT.search(text)
        if carvel is not None:
            return {
                "vendir.k14s.io": "vendir",
                "kbld.k14s.io": "kbld",
                "imgpkg.carvel.dev": "imgpkg",
                "kapp.k14s.io": "kapp",
            }[carvel.group("family")]
        if _KUBERNETES_HINT.search(text):
            if _CROSSPLANE_CONTROL_PLANE_HINT.search(
                text
            ) or _CROSSPLANE_MANAGED_RESOURCE_HINT.search(text):
                return "crossplane"
            return "kubernetes"
        if _ANSIBLE_RULEBOOK_HINT.search(text):
            return "ansible-project"
        if _ANSIBLE_HINT.search(text):
            return "ansible"
        if _ANSIBLE_INVENTORY_PLUGIN_HINT.search(text) or _looks_like_ansible_inventory_yaml(text):
            return "ansible-project"
        if _CONCOURSE_HINT.search(text):
            return "concourse"
        return None
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        if _PULUMI_EVENT_HINT.search(text):
            return "pulumi"
        if _looks_like_terraform_plan_prefix(text):
            return "terraform"
        return None
    if isinstance(document, list):
        if any(isinstance(event, dict) and "resourcePreEvent" in event for event in document):
            return "pulumi"
        return None
    if not isinstance(document, dict):
        return None
    if isinstance(document.get("sops"), dict):
        return "sops"
    if (
        isinstance(document.get("format_version"), str)
        and isinstance(document.get("terraform_version"), str)
        and isinstance(document.get("values"), dict)
        and "resource_changes" not in document
        and "planned_values" not in document
    ):
        return "terraform-state"
    if (
        document.get("version") == 4
        and isinstance(document.get("terraform_version"), str)
        and isinstance(document.get("serial"), int)
        and isinstance(document.get("lineage"), str)
        and isinstance(document.get("resources"), list)
    ):
        return "terraform-state"
    bake_targets = document.get("target")
    if isinstance(bake_targets, dict) and any(
        isinstance(target, dict)
        and {
            "context",
            "dockerfile",
            "dockerfile-inline",
            "output",
            "attest",
            "cache-to",
        }
        & set(target)
        for target in bake_targets.values()
    ):
        return "docker-bake"
    if "format_version" in document and (
        "resource_changes" in document or "planned_values" in document
    ):
        return "terraform"
    if isinstance(document.get("Changes"), list):
        return "cloudformation"
    pulumi_steps = document.get("steps")
    if isinstance(pulumi_steps, list) and any(
        isinstance(step, dict) and {"op", "urn"} <= set(step) for step in pulumi_steps
    ):
        return "pulumi"
    azure_changes = document.get("changes")
    if isinstance(azure_changes, list) and any(
        isinstance(change, dict) and {"changeType", "resourceId"} <= set(change)
        for change in azure_changes
    ):
        return "azure"
    pipeline = document.get("pipeline")
    if isinstance(pipeline, dict) and isinstance(pipeline.get("stages"), list):
        return "codepipeline"
    if isinstance(document.get("steps"), list) and any(
        isinstance(step, dict) and "name" in step for step in document["steps"]
    ):
        return "cloud-build"
    if "properties" in document and "changeType" in document:
        return "azure"
    return None


def _looks_like_terraform_plan_prefix(text: str) -> bool:
    head = text[:4096]
    has_format = re.search(r'^\s*\{.{0,4000}"format_version"\s*:', head, re.DOTALL)
    has_plan_shape = any(
        f'"{key}"' in text for key in ("terraform_version", "planned_values", "resource_changes")
    )
    return has_format is not None and has_plan_shape


def scan_project(
    root: Path,
    *,
    display_root: str,
    framework: str | None = None,
    excludes: Sequence[str] = (),
    max_files: int = 500,
    max_file_bytes: int = 10 * 1024 * 1024,
) -> dict[str, Any]:
    """Discover, analyze, and aggregate supported infrastructure inputs."""
    if max_file_bytes < 1:
        raise ProjectScanError("max_file_bytes must be at least 1")
    discovered = discover_project_inputs(root, excludes=excludes, max_files=max_files)
    return scan_discovered_inputs(
        discovered,
        display_root=display_root,
        framework=framework,
        max_file_bytes=max_file_bytes,
    )


def scan_discovered_inputs(
    discovered: Sequence[DiscoveredInput],
    *,
    display_root: str,
    framework: str | None = None,
    max_file_bytes: int = 10 * 1024 * 1024,
) -> dict[str, Any]:
    """Analyze an already discovered, trusted set of infrastructure inputs."""
    if max_file_bytes < 1:
        raise ProjectScanError("max_file_bytes must be at least 1")
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    use_in_memory_terraform = _analyze_input is _default_analyze_input
    try:
        with ExitStack() as cleanup:
            snapshot_root: Path | None = None
            snapshot_paths: set[str] = set()
            for item in discovered:
                if item.size < 0:
                    errors.append(_scan_error(item, "unreadable"))
                    continue
                if item.size > max_file_bytes:
                    errors.append(_scan_error(item, "file-too-large"))
                    continue
                relative_parts = _snapshot_relative_parts(item.relative_path)
                if relative_parts is None:
                    errors.append(_scan_error(item, "unreadable"))
                    continue
                snapshot_key = os.path.normcase(os.path.join(*relative_parts))
                if snapshot_key in snapshot_paths:
                    errors.append(_scan_error(item, "unreadable"))
                    continue
                try:
                    source = _read_prefix(item.path, max_file_bytes + 1)
                except OSError:
                    source = None
                if source is None:
                    errors.append(_scan_error(item, "unreadable"))
                    continue
                if len(source) > max_file_bytes:
                    errors.append(_scan_error(item, "file-too-large"))
                    continue
                if use_in_memory_terraform and item.tool == "terraform":
                    snapshot_paths.add(snapshot_key)
                    payload = _analyze_terraform_bytes(
                        source,
                        relative_path=item.relative_path,
                        framework=framework,
                    )
                    del source
                    if payload is None:
                        errors.append(_scan_error(item, "analysis-failed"))
                        continue
                    results.append(_file_result(item, payload))
                    continue
                if snapshot_root is None:
                    temporary = cleanup.enter_context(
                        tempfile.TemporaryDirectory(prefix="readtheplan-project-scan-")
                    )
                    snapshot_root = Path(temporary)
                snapshot_path = snapshot_root.joinpath(*relative_parts)
                try:
                    snapshot_path.relative_to(snapshot_root)
                except ValueError:
                    errors.append(_scan_error(item, "unreadable"))
                    continue
                try:
                    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
                    snapshot_path.write_bytes(source)
                except OSError:
                    snapshot_path.unlink(missing_ok=True)
                    errors.append(_scan_error(item, "unreadable"))
                    continue
                snapshot_paths.add(snapshot_key)
                snapshot = DiscoveredInput(
                    path=snapshot_path,
                    relative_path=item.relative_path,
                    tool=item.tool,
                    size=len(source),
                )
                del source
                try:
                    payload = _analyze_input(snapshot, framework=framework)
                finally:
                    snapshot_path.unlink()
                if payload is None:
                    errors.append(_scan_error(item, "analysis-failed"))
                    continue
                results.append(_file_result(item, payload))
    except OSError as exc:
        raise ProjectScanError(
            "project scan temporary snapshot could not be created or cleaned up"
        ) from exc
    return aggregate_project_scan(
        display_root=display_root,
        discovered=discovered,
        results=results,
        errors=errors,
        framework=framework,
    )


def _snapshot_relative_parts(relative_path: str) -> tuple[str, ...] | None:
    """Validate one trusted project-relative path before placing it in a snapshot."""
    relative = PurePosixPath(relative_path)
    if not relative.parts or relative.is_absolute() or any(
        part == ".." for part in relative.parts
    ):
        return None
    if os.name == "nt":
        windows = PureWindowsPath(*relative.parts)
        if (
            "\\" in relative_path
            or windows.drive
            or windows.root
            or any(not _safe_windows_filename_component(part) for part in relative.parts)
        ):
            return None
    return relative.parts


def _safe_windows_filename_component(component: str) -> bool:
    """Return whether one snapshot component is portable to Windows without aliases/ADS."""
    if (
        component.endswith((" ", "."))
        or any(
            ord(character) < 32 or character in _WINDOWS_INVALID_FILENAME_CHARACTERS
            for character in component
        )
    ):
        return False
    basename = component.split(".", 1)[0].rstrip(" .").casefold()
    return basename not in _WINDOWS_RESERVED_FILENAMES


def _analyze_terraform_bytes(
    source: bytes,
    *,
    relative_path: str,
    framework: str | None,
) -> dict[str, Any] | None:
    """Analyze one TOCTOU-bounded Terraform plan snapshot directly in memory."""
    from readtheplan.agent_gate import agent_gate_to_dict
    from readtheplan.plan import PlanError, analyze_plan_file

    catalog = None
    if framework:
        from readtheplan.controls import (
            CatalogSchemaError,
            FrameworkNotFoundError,
            load_catalog,
        )

        try:
            catalog = load_catalog(framework)
        except (CatalogSchemaError, FrameworkNotFoundError):
            return None

    try:
        raw = source.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None

    try:
        summary = analyze_plan_file(
            data,
            use_rules=True,
            _original_path=Path(relative_path),
        )
    except (PlanError, RecursionError, ValueError):
        return None

    payload = agent_gate_to_dict(summary, catalog, mode="kernel")
    if not isinstance(payload, dict) or not isinstance(payload.get("risk_counts"), dict):
        return None
    return payload


def _analyze_input(item: DiscoveredInput, *, framework: str | None) -> dict[str, Any] | None:
    from readtheplan.cli import main

    command = "agent-gate" if item.tool == "terraform" else item.tool
    arguments = [command]
    if framework:
        arguments.extend(("--framework", framework))
    arguments.append(str(item.path))
    stdout = io.StringIO()
    stderr = io.StringIO()
    try:
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(arguments, include_git_version=False)
    except (SystemExit, OSError, UnicodeError, ValueError):
        return None
    if status not in {0, 1, 2}:
        return None
    try:
        payload = json.loads(stdout.getvalue())
    except (json.JSONDecodeError, RecursionError):
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("risk_counts"), dict):
        return None
    return payload


_default_analyze_input = _analyze_input


def _scan_error(item: DiscoveredInput, code: str) -> dict[str, str]:
    return {"path": item.relative_path, "tool": item.tool, "code": code}


def _file_result(item: DiscoveredInput, payload: dict[str, Any]) -> dict[str, Any]:
    counts = _normalized_counts(payload.get("risk_counts"))
    total_changes = payload.get("total_changes")
    if not isinstance(total_changes, int):
        total_changes = sum(counts.values())
    required = payload.get("required_checks")
    result = {
        "path": item.relative_path,
        "tool": item.tool,
        "adapter": str(payload.get("adapter") or item.tool),
        "decision": str(payload.get("decision") or "warn"),
        "risk": str(payload.get("risk") or "review"),
        "risk_counts": counts,
        "total_changes": total_changes,
        "required_checks": sorted(str(check) for check in required)
        if isinstance(required, list)
        else [],
        "reason": str(payload.get("reason") or "Analysis completed without a reason."),
    }
    if isinstance(payload.get("artifact_type"), str):
        result["artifact_type"] = payload["artifact_type"]
    if isinstance(payload.get("platform_count"), int):
        result["platform_count"] = payload["platform_count"]
    if isinstance(payload.get("suite_count"), int):
        result["suite_count"] = payload["suite_count"]
    if isinstance(payload.get("dynamic_erb"), bool):
        result["dynamic_erb"] = payload["dynamic_erb"]
    for field in (
        "artifact",
        "component_name",
        "external_fact_type",
        "extension_type",
        "fact_count",
        "format",
        "language",
        "hook_name",
        "plugin_type",
        "source_kind",
        "task_name",
    ):
        if isinstance(payload.get(field), str):
            result[field] = payload[field]
    for field in (
        "line_count",
        "output_count",
        "command_count",
        "credential_binding_count",
        "dynamic_count",
        "lookup_count",
        "resource_count",
        "property_count",
        "variable_count",
        "callback_count",
        "template_count",
        "step_count",
        "task_count",
        "handler_count",
        "parameter_count",
        "plugin_count",
        "named_plugin_count",
        "provides_count",
        "depends_count",
        "collect_data_count",
        "dynamic_provides_count",
        "dynamic_depends_count",
        "implementation_count",
        "file_count",
        "sensitive_parameter_count",
        "source_line_count",
        "resource_change_count",
        "secret_interpolation_count",
        "serial",
        "plan_finding_count",
    ):
        if isinstance(payload.get(field), int):
            result[field] = payload[field]
    if isinstance(payload.get("asset_count"), int):
        result["asset_count"] = payload["asset_count"]
    lookup_capabilities = payload.get("lookup_capabilities")
    if isinstance(lookup_capabilities, list) and all(
        isinstance(item, str) for item in lookup_capabilities
    ):
        result["lookup_capabilities"] = sorted(set(lookup_capabilities))
    credential_capabilities = payload.get("credential_exposure_capabilities")
    if isinstance(credential_capabilities, list) and all(
        isinstance(item, str) for item in credential_capabilities
    ):
        result["credential_exposure_capabilities"] = sorted(
            set(credential_capabilities)
        )
    if isinstance(payload.get("asset_type_count"), int):
        result["asset_type_count"] = payload["asset_type_count"]
    for field in ("ruleset_count", "source_count", "rule_count", "action_count"):
        if isinstance(payload.get(field), int):
            result[field] = payload[field]
    return result


def aggregate_project_scan(
    *,
    display_root: str,
    discovered: Sequence[DiscoveredInput],
    results: Sequence[dict[str, Any]],
    errors: Sequence[dict[str, str]],
    framework: str | None,
) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    required_checks: set[str] = set()
    total_changes = 0
    for result in results:
        counts.update(_normalized_counts(result.get("risk_counts")))
        total_changes += int(result.get("total_changes") or 0)
        required_checks.update(str(check) for check in result.get("required_checks", []))
    if errors:
        counts["review"] += len(errors)
        total_changes += len(errors)
        required_checks.add("rtp.check.input_validation")
    normalized_counts = {risk: counts.get(risk, 0) for risk in RISK_ORDER}
    risk = _maximum_risk(normalized_counts)
    if not discovered:
        decision = "warn"
        risk = "review"
        reason = (
            "No supported infrastructure inputs were discovered; narrow or verify the scan path."
        )
    else:
        decision = _decision_for_risk(risk)
        reason = _aggregate_reason(
            decision=decision,
            risk=risk,
            file_count=len(results),
            error_count=len(errors),
            total_changes=total_changes,
        )
    score = max(
        0.0,
        min(
            100.0,
            100.0
            - normalized_counts["review"] * 5
            - normalized_counts["dangerous"] * 15
            - normalized_counts["irreversible"] * 30,
        ),
    )
    return {
        "schema": PROJECT_SCAN_SCHEMA,
        "adapter": PROJECT_SCAN_ADAPTER,
        "root": display_root,
        "decision": decision,
        "risk": risk,
        "compliance_score": score,
        "required_checks": sorted(required_checks),
        "allowed_next_actions": _allowed_actions(decision),
        "prohibited_next_actions": _prohibited_actions(decision),
        "reason": reason,
        "pr_comment": _project_pr_comment(
            decision=decision,
            risk=risk,
            reason=reason,
            results=results,
            errors=errors,
            required_checks=sorted(required_checks),
        ),
        "evidence_checklist": [
            "Record the scanned repository revision and readtheplan version.",
            "Attach this aggregate gate and the per-file analyzer summaries to the change record.",
            "Review every unanalysed input and confirm excluded paths are intentional.",
            "Record reviewer identity, approval decision, and recovery notes before apply.",
        ],
        "auditor_summary": (
            f"readtheplan scanned {len(results)} supported infrastructure file(s), found "
            f"{total_changes} change or validation item(s), and could not analyze "
            f"{len(errors)} discovered file(s). The aggregate decision is {decision} with "
            f"maximum risk {risk}."
        ),
        "risk_counts": normalized_counts,
        "mode": "kernel",
        "framework": framework,
        "discovered_file_count": len(discovered),
        "scanned_file_count": len(results),
        "error_count": len(errors),
        "total_changes": total_changes,
        "files": list(results),
        "errors": list(errors),
    }


def _normalized_counts(value: Any) -> dict[str, int]:
    source = value if isinstance(value, dict) else {}
    return {
        risk: int(source.get(risk, 0)) if isinstance(source.get(risk, 0), int) else 0
        for risk in RISK_ORDER
    }


def _maximum_risk(counts: dict[str, int]) -> str:
    present = [risk for risk, rank in RISK_ORDER.items() if counts.get(risk, 0) > 0]
    if not present:
        return "safe"
    return max(present, key=RISK_ORDER.__getitem__)


def _decision_for_risk(risk: str) -> str:
    if risk in {"dangerous", "irreversible"}:
        return "block"
    if risk == "review":
        return "warn"
    return "proceed"


def _aggregate_reason(
    *, decision: str, risk: str, file_count: int, error_count: int, total_changes: int
) -> str:
    suffix = f" {error_count} discovered file(s) require input validation." if error_count else ""
    return (
        f"{decision.capitalize()} because {file_count} infrastructure file(s) produced "
        f"{total_changes} change or validation item(s) with maximum risk {risk}.{suffix}"
    )


def _allowed_actions(decision: str) -> list[str]:
    if decision == "block":
        return ["post_pr_comment", "request_human_review", "collect_evidence", "open_change_record"]
    if decision == "warn":
        return ["request_review", "post_pr_comment", "collect_evidence", "open_change_record"]
    return ["continue", "post_pr_comment", "collect_evidence"]


def _prohibited_actions(decision: str) -> list[str]:
    if decision == "block":
        return ["merge", "apply", "auto_approve", "auto_apply"]
    if decision == "warn":
        return ["merge_without_review", "apply_without_review", "auto_approve"]
    return ["auto_apply_without_policy"]


def _project_pr_comment(
    *,
    decision: str,
    risk: str,
    reason: str,
    results: Sequence[dict[str, Any]],
    errors: Sequence[dict[str, str]],
    required_checks: Sequence[str],
) -> str:
    lines = [
        f"**readtheplan project gate:** {decision.upper()}",
        "",
        reason,
        "",
        f"- Highest risk: `{risk}`",
        f"- Analyzed files: `{len(results)}`",
        f"- Unanalysed files: `{len(errors)}`",
        "- Required checks: " + (", ".join(required_checks) or "none"),
    ]
    if results:
        lines.extend(("", "- File gates:"))
        for result in results[:10]:
            lines.append(
                f"  - {_markdown_code(result['path'])} ({result['tool']}): "
                f"`{result['decision']}` / `{result['risk']}`"
            )
        if len(results) > 10:
            lines.append(f"  - ...and {len(results) - 10} more")
    if errors:
        lines.extend(("", "- Inputs requiring validation:"))
        for error in errors[:10]:
            lines.append(
                f"  - {_markdown_code(error['path'])} ({error['tool']}): `{error['code']}`"
            )
        if len(errors) > 10:
            lines.append(f"  - ...and {len(errors) - 10} more")
    return "\n".join(lines)


def _markdown_code(value: object) -> str:
    cleaned = "".join(
        character if character >= " " and character != "\x7f" else " " for character in str(value)
    ).replace("`", "\N{MODIFIER LETTER GRAVE ACCENT}")
    return f"`{cleaned}`"
