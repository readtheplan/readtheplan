from __future__ import annotations

import threading
from importlib import import_module
from typing import Any

from readtheplan.adapters.base import BaseAdapter

#: Entry point group external packages use to contribute adapters.
ADAPTER_ENTRY_POINT_GROUP = "readtheplan.adapters"

# Built-in adapters in deterministic detection precedence order:
# (adapter_name, module_path, class_name)
_BUILTIN_ADAPTER_SPECS: tuple[tuple[str, str, str], ...] = (
    ("cloudformation", "readtheplan.adapters.cloudformation", "CloudFormationAdapter"),
    ("crossplane", "readtheplan.adapters.crossplane", "CrossplaneAdapter"),
    ("cue", "readtheplan.adapters.cue", "CueAdapter"),
    ("caddy", "readtheplan.adapters.caddy", "CaddyAdapter"),
    ("carvel", "readtheplan.adapters.carvel", "CarvelAdapter"),
    ("cdk", "readtheplan.adapters.cdk", "CdkAdapter"),
    ("atlantis", "readtheplan.adapters.atlantis", "AtlantisAdapter"),
    ("cloud-init", "readtheplan.adapters.cloud_init", "CloudInitAdapter"),
    ("docker-bake", "readtheplan.adapters.docker_bake", "DockerBakeAdapter"),
    ("dockerfile", "readtheplan.adapters.dockerfile", "DockerfileAdapter"),
    ("dsc", "readtheplan.adapters.dsc", "DscAdapter"),
    ("devspace", "readtheplan.adapters.devspace", "DevSpaceAdapter"),
    ("envoy", "readtheplan.adapters.envoy", "EnvoyAdapter"),
    ("grafana", "readtheplan.adapters.grafana", "GrafanaAdapter"),
    ("vault", "readtheplan.adapters.hashicorp", "VaultAdapter"),
    ("consul", "readtheplan.adapters.hashicorp", "ConsulAdapter"),
    ("kubernetes", "readtheplan.adapters.kubernetes", "KubernetesAdapter"),
    ("helm", "readtheplan.adapters.helm", "HelmAdapter"),
    ("helmfile", "readtheplan.adapters.helmfile", "HelmfileAdapter"),
    ("inspec", "readtheplan.adapters.inspec", "InSpecAdapter"),
    ("kustomize", "readtheplan.adapters.kustomize", "KustomizeAdapter"),
    ("loki", "readtheplan.adapters.loki", "LokiAdapter"),
    ("prometheus", "readtheplan.adapters.monitoring", "PrometheusAdapter"),
    ("alertmanager", "readtheplan.adapters.monitoring", "AlertmanagerAdapter"),
    ("otel-collector", "readtheplan.adapters.otel_collector", "OTelCollectorAdapter"),
    ("nix", "readtheplan.adapters.nix", "NixProjectAdapter"),
    ("opa", "readtheplan.adapters.opa", "OPAAdapter"),
    ("ansible", "readtheplan.adapters.ansible", "AnsibleAdapter"),
    ("ansible-project", "readtheplan.adapters.ansible_project", "AnsibleProjectAdapter"),
    ("jenkins", "readtheplan.adapters.jenkins", "JenkinsAdapter"),
    ("jenkins-jcasc", "readtheplan.adapters.jenkins_jcasc", "JenkinsJCasCAdapter"),
    ("jenkins-project", "readtheplan.adapters.jenkins_project", "JenkinsProjectAdapter"),
    ("jsonnet", "readtheplan.adapters.jsonnet", "JsonnetAdapter"),
    ("chef", "readtheplan.adapters.chef", "ChefAdapter"),
    ("chef-project", "readtheplan.adapters.chef_project", "ChefProjectAdapter"),
    ("cfengine", "readtheplan.adapters.cfengine", "CFEngineAdapter"),
    ("puppet", "readtheplan.adapters.puppet", "PuppetAdapter"),
    ("puppet-project", "readtheplan.adapters.puppet_project", "PuppetProjectAdapter"),
    ("pulumi", "readtheplan.adapters.pulumi", "PulumiAdapter"),
    ("pulumi-project", "readtheplan.adapters.pulumi_project", "PulumiProjectAdapter"),
    ("nginx", "readtheplan.adapters.proxy_configs", "NginxAdapter"),
    ("haproxy", "readtheplan.adapters.proxy_configs", "HAProxyAdapter"),
    ("azure", "readtheplan.adapters.azure", "AzureWhatIfAdapter"),
    ("bicep", "readtheplan.adapters.bicep", "BicepAdapter"),
    ("github-actions", "readtheplan.adapters.pipelines", "GitHubActionsAdapter"),
    ("azure-pipelines", "readtheplan.adapters.pipelines", "AzurePipelinesAdapter"),
    ("bitbucket-pipelines", "readtheplan.adapters.pipelines", "BitbucketPipelinesAdapter"),
    ("buildkite", "readtheplan.adapters.pipelines", "BuildkiteAdapter"),
    ("gitlab-ci", "readtheplan.adapters.pipelines", "GitLabCIAdapter"),
    ("circleci", "readtheplan.adapters.pipelines", "CircleCIAdapter"),
    ("travis-ci", "readtheplan.adapters.pipelines", "TravisCIAdapter"),
    ("drone-ci", "readtheplan.adapters.pipelines", "DroneCIAdapter"),
    ("woodpecker-ci", "readtheplan.adapters.pipelines", "WoodpeckerCIAdapter"),
    ("concourse", "readtheplan.adapters.pipelines", "ConcourseAdapter"),
    ("bamboo", "readtheplan.adapters.pipelines", "BambooAdapter"),
    ("teamcity", "readtheplan.adapters.teamcity", "TeamCityAdapter"),
    ("codebuild", "readtheplan.adapters.cloud_ci", "CodeBuildAdapter"),
    ("cloud-build", "readtheplan.adapters.cloud_ci", "GoogleCloudBuildAdapter"),
    ("codepipeline", "readtheplan.adapters.cloud_ci", "CodePipelineAdapter"),
    ("docker-compose", "readtheplan.adapters.workloads", "DockerComposeAdapter"),
    ("nomad", "readtheplan.adapters.workloads", "NomadPlanAdapter"),
    ("packer", "readtheplan.adapters.packer", "PackerInspectAdapter"),
    ("salt", "readtheplan.adapters.salt", "SaltAdapter"),
    ("salt-project", "readtheplan.adapters.salt_project", "SaltProjectAdapter"),
    ("serverless", "readtheplan.adapters.serverless", "ServerlessFrameworkAdapter"),
    ("sam", "readtheplan.adapters.serverless", "SamTemplateAdapter"),
    ("sentinel", "readtheplan.adapters.sentinel", "SentinelAdapter"),
    ("skaffold", "readtheplan.adapters.skaffold", "SkaffoldAdapter"),
    ("spacelift", "readtheplan.adapters.spacelift", "SpaceliftAdapter"),
    ("sops", "readtheplan.adapters.sops", "SOPSAdapter"),
    ("systemd", "readtheplan.adapters.systemd", "SystemdUnitAdapter"),
    ("terraform-config", "readtheplan.adapters.terraform_config", "TerraformConfigAdapter"),
    ("terraform-lock", "readtheplan.adapters.terraform_lock", "TerraformLockAdapter"),
    ("terraform-state", "readtheplan.adapters.terraform_state", "TerraformStateAdapter"),
    ("terraform-stack", "readtheplan.adapters.terraform_stack", "TerraformStackAdapter"),
    ("terramate", "readtheplan.adapters.terramate", "TerramateAdapter"),
    ("tilt", "readtheplan.adapters.tiltfile", "TiltfileAdapter"),
    ("terragrunt", "readtheplan.adapters.terraform_config", "TerragruntAdapter"),
    ("traefik", "readtheplan.adapters.traefik", "TraefikAdapter"),
    ("vagrant", "readtheplan.adapters.vagrant", "VagrantAdapter"),
)

_BUILTIN_BY_NAME: dict[str, tuple[str, str]] = {
    name: (module_path, class_name)
    for name, module_path, class_name in _BUILTIN_ADAPTER_SPECS
}
_BUILTIN_CLASS_EXPORTS: dict[str, tuple[str, str]] = {
    class_name: (module_path, class_name)
    for _, module_path, class_name in _BUILTIN_ADAPTER_SPECS
}

_registry: dict[str, BaseAdapter] = {}
_registry_lock = threading.RLock()
_all_adapters_loaded = False


def register_adapter(adapter: BaseAdapter) -> None:
    with _registry_lock:
        _registry[adapter.adapter_name] = adapter


def _load_builtin_adapter(name: str) -> BaseAdapter:
    with _registry_lock:
        existing = _registry.get(name)
        if existing is not None:
            return existing
        module_path, class_name = _BUILTIN_BY_NAME[name]
        cls = getattr(import_module(module_path), class_name)
        adapter = cls()
        _registry[adapter.adapter_name] = adapter
        return adapter


def _ensure_all_adapters_loaded() -> None:
    """Populate all built-in adapters (in canonical order) plus external entry points."""
    global _all_adapters_loaded
    if _all_adapters_loaded:
        return
    with _registry_lock:
        if _all_adapters_loaded:
            return
        # Build canonical ordering completely before replacing registry contents,
        # and finish external entry-point loading before marking loaded.
        pre_registered = dict(_registry)
        ordered: dict[str, BaseAdapter] = {}
        for name, module_path, class_name in _BUILTIN_ADAPTER_SPECS:
            existing = pre_registered.pop(name, None)
            if existing is not None:
                ordered[name] = existing
            else:
                cls = getattr(import_module(module_path), class_name)
                ordered[name] = cls()
        ordered.update(pre_registered)
        _registry.clear()
        _registry.update(ordered)
        load_entry_point_adapters()
        _all_adapters_loaded = True


def get_adapter(name: str) -> BaseAdapter:
    with _registry_lock:
        if name in _registry:
            return _registry[name]
    if name in _BUILTIN_BY_NAME:
        return _load_builtin_adapter(name)
    _ensure_all_adapters_loaded()
    with _registry_lock:
        return _registry[name]


def detect_adapter(input_data: dict[str, Any]) -> BaseAdapter | None:
    _ensure_all_adapters_loaded()
    with _registry_lock:
        adapters = tuple(_registry.values())
    for adapter in adapters:
        if adapter.can_handle(input_data):
            return adapter
    return None


def load_entry_point_adapters() -> list[str]:
    """Discover and register adapters contributed by external packages via the
    ``readtheplan.adapters`` entry point group.

    Each entry point may resolve to a :class:`BaseAdapter` subclass, an adapter
    instance, or a zero-arg factory returning one. Best-effort and idempotent
    (registration is keyed by ``adapter_name``); a failure in any single plugin
    is isolated and never breaks import of the core package. Returns the list of
    discovered entry point names.
    """
    from importlib.metadata import entry_points

    discovered: list[str] = []
    try:
        eps = entry_points(group=ADAPTER_ENTRY_POINT_GROUP)
    except Exception:
        return discovered
    for ep in eps:
        try:
            obj = ep.load()
            adapter = obj() if isinstance(obj, type) else obj
            if not isinstance(adapter, BaseAdapter) and callable(adapter):
                adapter = adapter()
            if isinstance(adapter, BaseAdapter):
                register_adapter(adapter)
                discovered.append(ep.name)
        except Exception:
            continue
    return discovered


def __getattr__(name: str) -> Any:
    spec = _BUILTIN_CLASS_EXPORTS.get(name)
    if spec is not None:
        module_path, class_name = spec
        value = getattr(import_module(module_path), class_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


__all__ = [
    "ADAPTER_ENTRY_POINT_GROUP",
    "BaseAdapter",
    *(class_name for _, _, class_name in _BUILTIN_ADAPTER_SPECS),
    "register_adapter",
    "get_adapter",
    "detect_adapter",
    "load_entry_point_adapters",
]
