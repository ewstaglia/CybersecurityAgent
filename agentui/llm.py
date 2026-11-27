"""OpenAI 兼容的流式对话客户端（DeepSeek / Qwen / 本地 vLLM 都适用）。"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, Iterable, List, Optional

import requests


class LLMError(RuntimeError):
    pass


def _post(cfg: Dict[str, Any], url: str, payload: Dict[str, Any],
          headers: Dict[str, str], timeout: int) -> requests.Response:
    """发请求；默认绕开系统代理（Windows 上常配着 127.0.0.1:xxx 的代理，
    它会拦 TLS 导致 SSLEOFError）。确实需要代理时在配置里写 proxy。"""
    proxy = (cfg.get("proxy") or "").strip()
    last: Optional[Exception] = None
    for attempt in range(2):
        sess = requests.Session()
        sess.trust_env = False
        try:
            return sess.post(url, json=payload, headers=headers, stream=True,
                             timeout=(15, timeout),
                             proxies={"http": proxy, "https": proxy} if proxy else None)
        except requests.RequestException as exc:
            last = exc
            time.sleep(0.8)
    raise LLMError(f"连接模型服务失败：{last}") from last


def chat_stream(cfg: Dict[str, Any], messages: List[Dict[str, Any]],
                tools: Optional[List[Dict[str, Any]]] = None,
                timeout: int = 300) -> Iterable[Dict[str, Any]]:
    """逐段产出 {"type":"delta","text":...}，最后可能产出一次 {"type":"tool_calls",...}。"""
    base = (cfg.get("base_url") or "").rstrip("/")
    if not base:
        raise LLMError("未配置模型服务地址（base_url）")
    url = f"{base}/chat/completions"

    payload: Dict[str, Any] = {
        "model": cfg.get("model"),
        "messages": messages,
        "stream": True,
        "temperature": 0.2,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"

    headers = {"Content-Type": "application/json"}
    if cfg.get("api_key"):
        headers["Authorization"] = f"Bearer {cfg['api_key']}"

    resp = _post(cfg, url, payload, headers, timeout)

    if resp.status_code >= 400:
        body = resp.text[:600]
        raise LLMError(f"模型服务返回 {resp.status_code}：{body}")

    calls: Dict[int, Dict[str, str]] = {}
    try:
        for raw in resp.iter_lines(decode_unicode=False):
            if not raw:
                continue
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                obj = json.loads(data)
            except json.JSONDecodeError:
                continue
            choices = obj.get("choices") or []
            if not choices:
                continue
            delta = choices[0].get("delta") or {}
            text = delta.get("content")
            if text:
                yield {"type": "delta", "text": text}
            for tc in delta.get("tool_calls") or []:
                idx = int(tc.get("index", 0))
                entry = calls.setdefault(idx, {"id": "", "name": "", "arguments": ""})
                if tc.get("id"):
                    entry["id"] = tc["id"]
                fn = tc.get("function") or {}
                if fn.get("name"):
                    entry["name"] += fn["name"]
                if fn.get("arguments"):
                    entry["arguments"] += fn["arguments"]
    finally:
        resp.close()

    if calls:
        yield {"type": "tool_calls",
               "calls": [calls[i] for i in sorted(calls) if calls[i]["name"]]}
