from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache, lru_cache
from importlib import resources
from types import MappingProxyType
from typing import Any


class FrameworkNotFoundError(ValueError):
    """Raised when a requested compliance framework catalog is unavailable."""


class CatalogSchemaError(ValueError):
    """Raised when a compliance framework catalog fails schema validation."""


@dataclass(frozen=True)
class ControlEntry:
    id: str
    title: str
    rationale: str


@dataclass(frozen=True)
class ControlMatch:
    """A control plus the catalog mapping that produced it."""

    control: ControlEntry
    mapping_kind: str
    coverage_eligible: bool


@dataclass(frozen=True)
class _ControlMapping:
    actions: tuple[str, ...]
    controls: tuple[ControlEntry, ...]
    mapping_kind: str
    coverage_eligible: bool


def _default_mapping_kind(resource_type: str, actions: Sequence[str]) -> str:
    if resource_type == "*" and "*" in actions:
        return "framework_baseline"
    return "resource_specific"


@dataclass(frozen=True)
class ControlCatalog:
    framework: str
    framework_version: str
    schema_version: int
    _mappings: Mapping[str, tuple[_ControlMapping, ...]] = field(
        repr=False,
        compare=False,
    )
    _match_lookup: Callable[[str, str], tuple[ControlMatch, ...]] = field(
        init=False,
        repr=False,
        compare=False,
    )
    _control_lookup: Callable[[str, str], tuple[ControlEntry, ...]] = field(
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        # Cached packaged catalogs are shared process-wide. Copy and freeze the
        # private index so one caller cannot alter later analyses, and bind
        # thread-safe bounded LRU lookups over the frozen mapping without
        # referencing `self` (no reference cycles).
        frozen = MappingProxyType(dict(self._mappings))
        object.__setattr__(self, "_mappings", frozen)

        @lru_cache(maxsize=4096)
        def _lookup_matches(resource_type: str, action: str) -> tuple[ControlMatch, ...]:
            seen: set[str] = set()
            out: list[ControlMatch] = []
            # Resource-specific mappings win so their detailed rationale is preserved.
            # A catalog-wide wildcard supplies a heuristic framework baseline for
            # adapters and providers that do not have a bespoke resource mapping yet.
            for resource_key in (resource_type, "*"):
                for mapping in frozen.get(resource_key, ()):
                    if action not in mapping.actions and "*" not in mapping.actions:
                        continue
                    for control in mapping.controls:
                        if control.id in seen:
                            continue
                        seen.add(control.id)
                        out.append(
                            ControlMatch(
                                control=control,
                                mapping_kind=mapping.mapping_kind,
                                coverage_eligible=mapping.coverage_eligible,
                            )
                        )
            return tuple(out)

        @lru_cache(maxsize=4096)
        def _lookup_controls(resource_type: str, action: str) -> tuple[ControlEntry, ...]:
            return tuple(
                match.control for match in _lookup_matches(resource_type, action)
            )

        object.__setattr__(self, "_match_lookup", _lookup_matches)
        object.__setattr__(self, "_control_lookup", _lookup_controls)

    def control_matches_for(
        self, *, resource_type: str, actions: Sequence[str]
    ) -> tuple[ControlMatch, ...]:
        return self._match_lookup(resource_type, _canonical_action(actions))

    def controls_for(
        self, *, resource_type: str, actions: Sequence[str]
    ) -> tuple[ControlEntry, ...]:
        """Return all control annotations, including framework baselines."""
        return self._control_lookup(resource_type, _canonical_action(actions))


def _canonical_action(actions: Sequence[str]) -> str:
    action_set = set(actions)
    if not action_set:
        return "unknown"
    if "delete" in action_set and "create" in action_set:
        return "delete/create"
    if len(action_set) == 1:
        return next(iter(action_set))
    return "/".join(sorted(action_set))


@lru_cache(maxsize=1)
def available_frameworks() -> tuple[str, ...]:
    """Sorted list of YAML basenames in the data dir."""

    data_dir = resources.files("readtheplan.data.controls")
    return tuple(
        sorted(
            item.name[:-5] for item in data_dir.iterdir() if item.name.endswith(".yaml")
        )
    )


@cache
def load_catalog(framework: str) -> ControlCatalog:
    """Load one immutable packaged catalog by short name.

    Catalog resources cannot change during an installed process, and
    ``ControlCatalog`` is frozen.  Reusing the parsed catalog avoids decoding
    the same YAML once per file in framework-enabled project scans.
    """

    available = available_frameworks()
    if framework not in available:
        listing = ", ".join(available) if available else "(none)"
        raise FrameworkNotFoundError(
            f'unknown framework "{framework}"; available: {listing}'
        )
    return _load_from_path(
        resources.files("readtheplan.data.controls") / f"{framework}.yaml"
    )


def _load_from_path(path: Any) -> ControlCatalog:
    import yaml

    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=loader)
    except yaml.YAMLError as exc:
        raise CatalogSchemaError(f"{path}: invalid YAML: {exc}") from exc
    except OSError as exc:
        raise CatalogSchemaError(f"{path}: cannot read catalog: {exc}") from exc

    catalog = _expect_mapping(data, path, "$")
    framework = _required_str(catalog, "framework", path, "$")
    framework_version = _required_str(catalog, "framework_version", path, "$")
    schema_version = _required_int(catalog, "schema_version", path, "$")
    mapping_items = _required_list(catalog, "mappings", path, "$")

    mappings: dict[str, list[_ControlMapping]] = defaultdict(list)
    for index, raw_mapping in enumerate(mapping_items):
        mapping_path = f"$.mappings[{index}]"
        mapping = _expect_mapping(raw_mapping, path, mapping_path)
        resource_type = _required_str(mapping, "resource_type", path, mapping_path)
        actions = tuple(
            _expect_str(action, path, f"{mapping_path}.actions[{action_index}]")
            for action_index, action in enumerate(
                _required_list(mapping, "actions", path, mapping_path)
            )
        )
        controls = tuple(
            _control_entry(
                raw_control, path, f"{mapping_path}.controls[{control_index}]"
            )
            for control_index, raw_control in enumerate(
                _required_list(mapping, "controls", path, mapping_path)
            )
        )
        inferred_kind = _default_mapping_kind(resource_type, actions)
        mapping_kind = _expect_str(
            mapping.get("mapping_kind", inferred_kind),
            path,
            f"{mapping_path}.mapping_kind",
        )
        if mapping_kind not in {"resource_specific", "framework_baseline"}:
            raise CatalogSchemaError(
                f"{path}: invalid mapping kind at {mapping_path}.mapping_kind"
            )
        if inferred_kind == "framework_baseline" and mapping_kind != inferred_kind:
            raise CatalogSchemaError(
                f"{path}: */* mappings must use framework_baseline at "
                f"{mapping_path}.mapping_kind"
            )
        coverage_eligible = mapping.get(
            "coverage_eligible",
            mapping_kind != "framework_baseline",
        )
        if not isinstance(coverage_eligible, bool):
            raise CatalogSchemaError(
                f"{path}: expected boolean at {mapping_path}.coverage_eligible"
            )
        if mapping_kind == "framework_baseline" and coverage_eligible:
            raise CatalogSchemaError(
                f"{path}: framework baselines cannot be coverage eligible at "
                f"{mapping_path}.coverage_eligible"
            )
        mappings[resource_type].append(
            _ControlMapping(
                actions=actions,
                controls=controls,
                mapping_kind=mapping_kind,
                coverage_eligible=coverage_eligible,
            )
        )

    return ControlCatalog(
        framework=framework,
        framework_version=framework_version,
        schema_version=schema_version,
        _mappings={key: tuple(value) for key, value in mappings.items()},
    )


def _control_entry(raw: Any, path: Any, key_path: str) -> ControlEntry:
    control = _expect_mapping(raw, path, key_path)
    return ControlEntry(
        id=_required_str(control, "id", path, key_path),
        title=_required_str(control, "title", path, key_path),
        rationale=_required_str(control, "rationale", path, key_path),
    )


def _required_str(
    data: Mapping[str, Any],
    key: str,
    path: Any,
    key_path: str,
) -> str:
    if key not in data:
        raise CatalogSchemaError(f"{path}: missing required key {key_path}.{key}")
    return _expect_str(data[key], path, f"{key_path}.{key}")


def _required_int(
    data: Mapping[str, Any],
    key: str,
    path: Any,
    key_path: str,
) -> int:
    if key not in data:
        raise CatalogSchemaError(f"{path}: missing required key {key_path}.{key}")
    value = data[key]
    if not isinstance(value, int):
        raise CatalogSchemaError(f"{path}: expected integer at {key_path}.{key}")
    return value


def _required_list(
    data: Mapping[str, Any],
    key: str,
    path: Any,
    key_path: str,
) -> list[Any]:
    if key not in data:
        raise CatalogSchemaError(f"{path}: missing required key {key_path}.{key}")
    value = data[key]
    if not isinstance(value, list):
        raise CatalogSchemaError(f"{path}: expected list at {key_path}.{key}")
    return value


def _expect_mapping(
    value: Any,
    path: Any,
    key_path: str,
) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise CatalogSchemaError(f"{path}: expected mapping at {key_path}")
    return value


def _expect_str(value: Any, path: Any, key_path: str) -> str:
    if not isinstance(value, str):
        raise CatalogSchemaError(f"{path}: expected string at {key_path}")
    return value
