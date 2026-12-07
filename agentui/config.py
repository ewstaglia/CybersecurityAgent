"""运行配置：模型地址 / 模型名 / API Key。

优先级：环境变量 > data/ui_config.json > 默认值。
界面上填的 Key 会写进 data/ui_config.json（本机文件，不会提交到 git）。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "data" / "ui_config.json"

DEFAULTS: Dict[str, Any] = {
    "base_url": "https://api.deepseek.com/v1",
    "model": "deepseek-chat",
    "api_key": "",
    "lang": "zh",
}

_ENV_KEYS = ("SECAGENT_API_KEY", "DEEPSEEK_API_KEY", "OPENAI_API_KEY", "DASHSCOPE_API_KEY")
_ENV_BASE = ("SECAGENT_BASE_URL", "OPENAI_BASE_URL", "DEEPSEEK_BASE_URL")
_ENV_MODEL = ("SECAGENT_MODEL", "OPENAI_MODEL", "DEEPSEEK_MODEL")


def load() -> Dict[str, Any]:
    cfg = dict(DEFAULTS)
    if CONFIG_PATH.exists():
        try:
            cfg.update(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass

    for name in _ENV_KEYS:
        if os.environ.get(name):
            cfg["api_key"] = os.environ[name]
            break
    for name in _ENV_BASE:
        if os.environ.get(name):
            cfg["base_url"] = os.environ[name]
            break
    for name in _ENV_MODEL:
        if os.environ.get(name):
            cfg["model"] = os.environ[name]
            break
    return cfg


def save(patch: Dict[str, Any]) -> Dict[str, Any]:
    """局部更新并落盘；api_key 传空字符串表示清除。"""
    data = dict(DEFAULTS)
    if CONFIG_PATH.exists():
        try:
            data.update(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass
    for key in ("base_url", "model", "api_key", "lang"):
        if key in patch and patch[key] is not None:
            data[key] = str(patch[key]).strip()
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def public_view(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """给前端看的配置：不返回完整 Key。"""
    key = cfg.get("api_key") or ""
    return {
        "base_url": cfg.get("base_url", ""),
        "model": cfg.get("model", ""),
        "has_key": bool(key),
        "key_hint": f"{key[:3]}…{key[-4:]}" if len(key) > 8 else "",
        "mode": "llm" if key else "rule",
        "lang": cfg.get("lang") or "zh",
    }
