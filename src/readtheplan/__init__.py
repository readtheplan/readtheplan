"""Terraform plan risk explainer."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from readtheplan.plan import PlanSummary, ResourceChange, analyze

__all__ = [
    "__version__",
    "PlanSummary",
    "ResourceChange",
    "analyze",
]

__version__ = "0.5.2"

_LAZY_EXPORTS = frozenset({"PlanSummary", "ResourceChange", "analyze"})


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        from readtheplan import plan

        return getattr(plan, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
