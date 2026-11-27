"""模块集合：新增模块时在这里注册即可被 agent 发现。"""

from __future__ import annotations

from typing import Optional

from ..core.registry import ModuleRegistry
from .asset_diff import AssetDiffModule
from .asset_query import AssetQueryModule
from .asset_table import AssetTableModule
from .auth_check import HostAuthCheckModule
from .baseline import ConfigBaselineModule
from .credential import CredentialModule
from .credential_import import CredentialImportModule
from .facts_refresh import FactsRefreshModule
from .facts_view import FactsViewModule
from .host_facts import HostFactsModule
from .lan_scan import LanScanModule
from .remote_exec import RemoteExecModule


def build_registry(db_path: Optional[str] = None) -> ModuleRegistry:
    registry = ModuleRegistry()
    registry.register(LanScanModule(db_path).spec())
    registry.register(AssetQueryModule(db_path).spec())
    registry.register(AssetTableModule(db_path).spec())
    registry.register(AssetDiffModule(db_path).spec())
    registry.register(CredentialModule(db_path).spec())
    registry.register(CredentialImportModule(db_path).spec())
    registry.register(HostAuthCheckModule(db_path).spec())
    registry.register(HostFactsModule(db_path).spec())
    registry.register(FactsRefreshModule(db_path).spec())
    registry.register(FactsViewModule(db_path).spec())
    registry.register(ConfigBaselineModule(db_path).spec())
    registry.register(RemoteExecModule(db_path).spec())
    return registry


__all__ = ["build_registry", "LanScanModule", "AssetQueryModule",
           "AssetTableModule", "AssetDiffModule", "CredentialModule",
           "CredentialImportModule", "HostAuthCheckModule", "HostFactsModule",
           "FactsRefreshModule", "FactsViewModule", "ConfigBaselineModule",
           "RemoteExecModule"]
