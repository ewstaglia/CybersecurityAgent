"""Flask 应用：静态聊天页 + SSE 流式接口。"""

from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path
from typing import Any, Iterator, Optional

# 项目内依赖目录（全局 site-packages 受限时用 pip --target 装到这里）
_DEPS = Path(__file__).resolve().parents[1] / ".deps"
if _DEPS.exists():
    sys.path.insert(0, str(_DEPS))

from flask import Flask, Response, jsonify, request, send_from_directory

from secagent.core.registry import build_default_registry

from . import agent, config

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")
app.config["JSON_AS_ASCII"] = False


def _sse(payload: dict) -> str:
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


@app.get("/")
def index():
    return send_from_directory(str(STATIC_DIR), "index.html")


@app.get("/api/state")
def state():
    cfg = config.load()
    overview: dict = {}
    try:
        from secagent.core.db import Database
        from secagent.modules.lan_scan.module import PROJECT_ROOT
        db_path = PROJECT_ROOT / "data" / "secops.db"
        if db_path.exists():
            with Database(db_path) as db:
                overview = db.overview()
    except Exception as exc:  # noqa: BLE001
        overview = {"error": str(exc)}
    return jsonify({"config": config.public_view(cfg), "overview": overview,
                    "modules": [s.name for s in build_default_registry().specs()]})


@app.get("/api/modules")
def modules():
    registry = build_default_registry()
    return jsonify({
        "tools": registry.tool_schemas(),
        "specs": [{"name": s.name, "title": s.title, "risk": s.risk,
                   "destructive": s.destructive, "description": s.description,
                   "keywords": s.keywords, "examples": s.examples,
                   "category": s.category, "tags": s.tags}
                  for s in registry.specs()],
    })


@app.get("/api/config")
def get_config():
    return jsonify(config.public_view(config.load()))


@app.post("/api/config")
def set_config():
    body = request.get_json(silent=True) or {}
    config.save(body)
    return jsonify(config.public_view(config.load()))


@app.post("/api/chat")
def chat():
    body = request.get_json(silent=True) or {}
    messages = body.get("messages") or []

    def stream() -> Iterator[str]:
        try:
            for event in agent.run(messages):
                yield _sse(event)
        except GeneratorExit:
            return
        except Exception as exc:  # noqa: BLE001 —— 任何异常都不能弄断前端连接
            yield _sse({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
        finally:
            yield _sse({"type": "done"})

    return Response(stream(), mimetype="text/event-stream", headers={
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
    })


def _pick_port(host: str, port: int, tries: int = 10) -> int:
    """端口被占用时自动往后找，避免两个进程抢同一端口（Windows 上会同时监听）。"""
    for candidate in range(port, port + tries):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((host, candidate))
            return candidate
        except OSError:
            continue
        finally:
            probe.close()
    return port


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(prog="agentui", description="SecAgent 对话界面")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8771)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass

    port = _pick_port(args.host, args.port)
    if port != args.port:
        print(f"端口 {args.port} 已被占用（可能有旧服务没退干净），改用 {port}")
    print(f"SecAgent 控制台已启动：http://{args.host}:{port}")
    print("按 Ctrl+C 停止")
    app.run(host=args.host, port=port, threaded=True,
            debug=args.debug, use_reloader=False)
    return 0
