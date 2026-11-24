"""模块注册表：agent 通过它发现模块、拿到 function-calling schema、派发调用。"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

from .contract import ModuleResult, ModuleSpec, ParamError, Status


class ModuleRegistry:
    def __init__(self) -> None:
        self._modules: Dict[str, ModuleSpec] = {}

    # ---------------------------------------------------------------- 注册
    def register(self, spec: ModuleSpec) -> ModuleSpec:
        if not spec.name:
            raise ValueError("模块必须提供 name")
        if spec.name in self._modules:
            raise ValueError(f"模块重复注册：{spec.name}")
        if spec.handler is None:
            raise ValueError(f"模块 {spec.name} 缺少 handler")
        self._modules[spec.name] = spec
        return spec

    def register_all(self, specs: Iterable[ModuleSpec]) -> None:
        for s in specs:
            self.register(s)

    # ---------------------------------------------------------------- 查询
    def get(self, name: str) -> ModuleSpec:
        if name not in self._modules:
            raise KeyError(f"未注册的模块：{name}（可用：{', '.join(self._modules)}）")
        return self._modules[name]

    def names(self) -> List[str]:
        return sorted(self._modules)

    def specs(self) -> List[ModuleSpec]:
        return [self._modules[n] for n in self.names()]

    def tool_schemas(self) -> List[Dict[str, Any]]:
        """直接喂给 LLM 的 tools 参数。"""
        return [s.tool_schema() for s in self.specs()]

    # ---------------------------------------------------------------- 派发
    def dispatch(self, name: str, params: Dict[str, Any] | None = None) -> ModuleResult:
        """校验参数后调用模块，模块内部异常统一收敛成 error 结果。"""
        spec = self.get(name)
        try:
            clean = spec.validate(params or {})
        except ParamError as e:
            return ModuleResult.fail(str(e), summary=f"参数错误：{e}")
        try:
            result = spec.handler(**clean)  # type: ignore[misc]
        except Exception as e:  # noqa: BLE001 —— 模块异常不能击穿 agent 主循环
            return ModuleResult.fail(f"{type(e).__name__}: {e}", summary=f"模块 {name} 执行异常：{e}")
        if not isinstance(result, ModuleResult):
            return ModuleResult.fail(
                f"模块 {name} 返回类型非法：{type(result).__name__}")
        return result


def build_default_registry() -> ModuleRegistry:
    """构建默认注册表（包含当前已实现的所有运维模块）。"""
    from ..modules import build_registry as _build
    return _build()
