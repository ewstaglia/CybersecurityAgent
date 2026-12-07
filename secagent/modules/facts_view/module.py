"""facts_view：从 SQLite 读取设备详情快照（只读，不登录）。

定位：用户"看某台设备的详细信息"时，先回答库里的快照——可能过期，所以必须带上采集时间。
要最新数据才走 host_facts（现场采集，需确认）。
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database, now_iso

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

STALE_HOURS = 24


def _age_text(collected_at: Optional[str]) -> str:
    if not collected_at:
        return "未知"
    try:
        then = datetime.fromisoformat(collected_at)
    except ValueError:
        return "未知"
    now = datetime.now(then.tzinfo) if then.tzinfo else datetime.now()
    seconds = (now - then).total_seconds()
    if seconds < 60:
        return "刚刚"
    if seconds < 3600:
        return f"{int(seconds // 60)} 分钟前"
    if seconds < 86400:
        return f"{int(seconds // 3600)} 小时前"
    return f"{int(seconds // 86400)} 天前"


class FactsViewModule:
    name = "facts_view"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="设备详情快照",
            description=(
                "从资产库读取某台设备最近一次采集的详细配置（系统/硬件/网络/账号/服务等）。"
                "只读数据库、不登录目标，因此数据可能是旧的——返回里一定包含采集时间与是否过期。"
                "需要最新数据时改用 host_facts（现场采集，需用户确认）。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "目标设备 IP"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": ["ip"],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="low",
            destructive=False,
            tags=["facts", "report", "readonly"],
            keywords=["详情", "配置信息", "快照"],
            title_en="Read facts snapshot",
            description_en=(
                "Reads the latest stored snapshot for one host from SQLite, with collection time and "
                "staleness. Read-only: never logs in."
            ),
            keywords_en=["details", "snapshot", "config info"],
            examples=["看看 192.168.8.35 的详细信息", "这台设备上次采集到的配置是什么"],
            category="配置详情",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, ip: str = "", db_path: Optional[str] = None) -> ModuleResult:
        ip = (ip or "").strip()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return ModuleResult.fail("请提供有效的目标 IP")

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        with Database(db_file) as db:
            host = db.get_host(ip)
            snapshot = db.latest_facts(ip) if host else None

        if host is None:
            return ModuleResult.fail(f"资产库里没有 {ip}，请先扫描登记")

        if snapshot is None:
            return ModuleResult.ok(
                f"{ip} 还没有采集过详细配置。可用 facts_refresh 批量刷新，"
                f"或对单台执行 host_facts（需要你确认登录）。",
                data={"ip": ip, "has_snapshot": False})

        payload: Dict[str, str] = snapshot.get("payload") or {}
        collected_at = snapshot.get("collected_at")
        age = _age_text(collected_at)
        stale = True
        try:
            then = datetime.fromisoformat(collected_at)
            now = datetime.now(then.tzinfo) if then.tzinfo else datetime.now()
            stale = (now - then).total_seconds() > STALE_HOURS * 3600
        except (TypeError, ValueError):
            stale = True

        key_facts: List[Dict[str, str]] = [
            {"label": "采集时间", "value": f"{collected_at}（{age}）"},
            {"label": "操作系统", "value": payload.get("os", "—").splitlines()[0] if payload.get("os") else "—"},
            {"label": "内核", "value": payload.get("kernel", "—")},
            {"label": "架构", "value": payload.get("arch", "—")},
            {"label": "主机名", "value": payload.get("hostname", "—")},
            {"label": "CPU", "value": f"{payload.get('cpu', '—')} 核 {payload.get('cpu_model', '')}".strip()},
            {"label": "内存", "value": payload.get("mem", "—")},
            {"label": "根分区", "value": payload.get("disk", "—")},
            {"label": "运行时长(秒)", "value": (payload.get("uptime") or "—").split()[0] if payload.get("uptime") else "—"},
            {"label": "负载", "value": payload.get("load", "—")},
        ]

        summary = (f"{ip} 的配置快照采集于 {collected_at}（{age}）"
                   + ("，**数据已过期**" if stale else "")
                   + f"：{snapshot.get('os_name') or '未知系统'}"
                   f"，{payload.get('cpu') or '?'} 核 / "
                   f"{snapshot.get('mem_total_mb') or '?'} MB 内存"
                   f"，根盘 {snapshot.get('disk_used_pct') if snapshot.get('disk_used_pct') is not None else '?'}%"
                   f"，运行 {snapshot.get('uptime_days') or '?'} 天。"
                   f"（来自库中快照，非实时）")

        return ModuleResult.ok(summary, data={
            "ip": ip,
            "has_snapshot": True,
            "collected_at": collected_at,
            "age_text": age,
            "stale": stale,
            "stale_hours": STALE_HOURS,
            "source": snapshot.get("source"),
            "profile": snapshot.get("profile"),
            "derived": {
                "os_name": snapshot.get("os_name"),
                "kernel": snapshot.get("kernel"),
                "mem_total_mb": snapshot.get("mem_total_mb"),
                "disk_used_pct": snapshot.get("disk_used_pct"),
                "uptime_days": snapshot.get("uptime_days"),
            },
            "key_facts": key_facts,
            "sections": payload,
            "note": "数据来自 SQLite 快照，可能不是最新；需要实时数据请调用 host_facts。",
        })
