"""Shared risk tier ordering — single source of truth with zero dependencies."""

from __future__ import annotations

RISK_ORDER: dict[str, int] = {
    "safe": 0,
    "review": 1,
    "dangerous": 2,
    "irreversible": 3,
}

__all__ = ["RISK_ORDER"]
