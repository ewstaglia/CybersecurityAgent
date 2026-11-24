"""模块集合：新增模块时在这里注册即可被 agent 发现。"""

from __future__ import annotations

from typing import Optional

from ..core.registry import ModuleRegistry
from .lan_scan import LanScanModule


def build_registry(db_path: Optional[str] = None) -> ModuleRegistry:
    registry = ModuleRegistry()
    registry.register(LanScanModule(db_path).spec())
    return registry


__all__ = ["build_registry", "LanScanModule"]
