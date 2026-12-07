"""模块契约层。

目标：任何一个运维能力封装为 Module 后，agent 只需拿到它的 JSON Schema
就能决策调用，不需要理解内部实现；模块返回统一信封，便于 agent 消化。

契约要点
--------
1. 输入只来自显式参数，不读全局状态、不依赖"上一次结果"。
2. 返回 ModuleResult：status / summary / data / artifacts / error。
3. summary 是给 LLM 读的一句话结论；data 是给程序用的结构化结果。
4. destructive=True 的模块默认不可自动执行，必须用户显式放行。
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional


class Status:
    SUCCESS = "success"
    PARTIAL = "partial"   # 部分成功：部分目标不可达 / 部分步骤降级
    ERROR = "error"


class ParamError(ValueError):
    """参数校验失败。"""


@dataclass
class ModuleResult:
    status: str = Status.SUCCESS
    summary: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    artifacts: List[str] = field(default_factory=list)
    error: Optional[str] = None
    duration_ms: int = 0

    # ---- 构造捷径 ----
    @classmethod
    def ok(cls, summary: str, data: Optional[Dict[str, Any]] = None,
           artifacts: Optional[List[str]] = None, status: str = Status.SUCCESS,
           duration_ms: int = 0) -> "ModuleResult":
        return cls(status=status, summary=summary, data=data or {},
                   artifacts=artifacts or [], duration_ms=duration_ms)

    @classmethod
    def fail(cls, error: str, summary: str = "",
             data: Optional[Dict[str, Any]] = None,
             duration_ms: int = 0) -> "ModuleResult":
        return cls(status=Status.ERROR, summary=summary or f"执行失败：{error}",
                   data=data or {}, error=error, duration_ms=duration_ms)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, default=str, indent=2)


@dataclass
class ModuleSpec:
    """模块自描述信息。agent 侧只需要这份描述即可选择并调用模块。"""

    name: str
    title: str
    description: str
    parameters: Dict[str, Any] = field(default_factory=lambda: {
        "type": "object", "properties": {}, "required": []
    })
    handler: Optional[Callable[..., ModuleResult]] = None
    risk: str = "low"            # low / medium / high
    destructive: bool = False    # 是否可能改变目标状态
    tags: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)   # 用户常用说法，帮助 agent 判别意图
    examples: List[str] = field(default_factory=list)   # 示例请求，界面可直接填入
    category: str = "其他"       # 界面分组：资产发现 / 资产查询 / 配置详情 / 凭证与登录
    # 界面英文文案（可选）；缺省时前端回落到中文
    title_en: str = ""
    description_en: str = ""
    keywords_en: List[str] = field(default_factory=list)

    def tool_schema(self) -> Dict[str, Any]:
        """OpenAI / 兼容 function-calling 的工具声明。"""
        description = f"{self.title}。{self.description}"
        if self.keywords:
            description += f" 适用说法：{'、'.join(self.keywords)}。"
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": description,
                "parameters": self.parameters,
            },
        }

    def validate(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """按 JSON Schema 做最小校验，返回净化后的参数。"""
        schema = self.parameters or {}
        props = schema.get("properties", {}) or {}
        required = schema.get("required", []) or []

        for key in required:
            if params.get(key) in (None, ""):
                raise ParamError(f"缺少必填参数：{key}")

        unknown = [k for k in params if k not in props]
        if unknown and schema.get("additionalProperties", False) is False:
            raise ParamError(f"未知参数：{', '.join(unknown)}")

        cleaned: Dict[str, Any] = {}
        for key, value in params.items():
            rule = props.get(key) or {}
            if value is None:
                continue
            expected = rule.get("type")
            if expected == "integer" and isinstance(value, str) and value.strip().lstrip("-").isdigit():
                value = int(value)
            elif expected == "number" and isinstance(value, str):
                value = float(value)
            elif expected == "boolean" and isinstance(value, str):
                value = value.strip().lower() in ("1", "true", "yes", "y")
            elif expected == "array" and isinstance(value, str):
                value = [v.strip() for v in value.split(",") if v.strip()]

            if expected == "integer" and not isinstance(value, int):
                raise ParamError(f"参数 {key} 应为整数")
            if expected == "number" and not isinstance(value, (int, float)):
                raise ParamError(f"参数 {key} 应为数字")
            if expected == "boolean" and not isinstance(value, bool):
                raise ParamError(f"参数 {key} 应为布尔值")
            if expected == "array" and not isinstance(value, (list, tuple)):
                raise ParamError(f"参数 {key} 应为数组")
            if expected == "string" and not isinstance(value, str):
                raise ParamError(f"参数 {key} 应为字符串")

            enum = rule.get("enum")
            if enum and value not in enum:
                raise ParamError(f"参数 {key} 取值必须是 {enum} 之一")
            if rule.get("minimum") is not None and isinstance(value, (int, float)) and value < rule["minimum"]:
                raise ParamError(f"参数 {key} 不能小于 {rule['minimum']}")
            if rule.get("maximum") is not None and isinstance(value, (int, float)) and value > rule["maximum"]:
                raise ParamError(f"参数 {key} 不能大于 {rule['maximum']}")
            cleaned[key] = value
        return cleaned


class Timed:
    """上下文管理器：统计模块耗时。"""

    def __init__(self) -> None:
        self.started = time.perf_counter()

    @property
    def elapsed_ms(self) -> int:
        return int((time.perf_counter() - self.started) * 1000)

    def __enter__(self) -> "Timed":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False
