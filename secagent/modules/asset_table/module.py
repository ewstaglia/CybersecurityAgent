"""asset_table：把 SQLite 里的资产基本信息整表展示出来。

与 asset_query 的分工：
    asset_table  面向"看"——固定排序（有主机名优先 → 按设备类型），附带数据更新时间
    asset_query  面向"筛"——按类型/端口/关键字过滤，给 agent 做条件查询

因为只读库不扫描，展示的可能是旧数据，所以必须把"这批数据是什么时候的"一起带出去。
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database
from ..lan_scan.classify import DEVICE_TYPES

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

STATUS_TEXT = {"up": "在线", "down": "离线"}


def _ip_key(ip: str) -> tuple:
    try:
        return tuple(int(p) for p in str(ip).split("."))
    except ValueError:
        return (999, 999, 999, 999)


def _type_rank(device_type: Optional[str]) -> int:
    try:
        return DEVICE_TYPES.index(device_type or "")
    except ValueError:
        return len(DEVICE_TYPES)


def _sort_key(row: Dict[str, Any]) -> tuple:
    # 要求：先展示有主机名的，再按类型排序；同类型内按 IP 升序
    has_name = 0 if str(row.get("hostname") or "").strip() else 1
    return (has_name, _type_rank(row.get("device_type")), _ip_key(row.get("ip", "")))


def _parse_time(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _age_text(then: Optional[datetime]) -> str:
    if then is None:
        return "未知"
    now = datetime.now(then.tzinfo) if then.tzinfo else datetime.now()
    seconds = (now - then).total_seconds()
    if seconds < 0:
        return "刚刚"
    if seconds < 60:
        return "刚刚"
    if seconds < 3600:
        return f"{int(seconds // 60)} 分钟前"
    if seconds < 86400:
        return f"{int(seconds // 3600)} 小时前"
    return f"{int(seconds // 86400)} 天前"


def _markdown(rows: List[Dict[str, Any]], cred_map: Optional[Dict[str, str]] = None) -> str:
    if cred_map:
        head = "| IP | 主机名 | 类型 | 开放端口 | 状态 | 凭证 |\n|---|---|---|---|---|---|\n"
        body = "\n".join(
            f"| {r['ip']} | {r.get('hostname') or '-'} | {r.get('device_type') or '-'} | "
            f"{r.get('open_ports') or '-'} | {STATUS_TEXT.get(r.get('status'), r.get('status') or '-')} | "
            f"{('✓ ' + cred_map[r['ip']]) if r['ip'] in cred_map else '—'} |"
            for r in rows
        )
        return head + body
    head = "| IP | 主机名 | 类型 | 开放端口 | 状态 |\n|---|---|---|---|---|\n"
    body = "\n".join(
        f"| {r['ip']} | {r.get('hostname') or '-'} | {r.get('device_type') or '-'} | "
        f"{r.get('open_ports') or '-'} | {STATUS_TEXT.get(r.get('status'), r.get('status') or '-')} |"
        for r in rows
    )
    return head + body


class AssetTableModule:
    name = "asset_table"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="资产台账展示",
            description=(
                "把资产库里的基本信息整理成一张表格：IP、主机名、设备类型、开放端口、状态。"
                "排序规则固定为「有主机名的排前面，再按设备类型」，并附带这批数据的最近更新时间。"
                "只读数据库，不扫描、不连接目标——数据可能不是最新的，需以返回的更新时间为准。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "servers_only": {"type": "boolean", "default": False,
                                     "description": "只看服务器（排除打印机、网关等），默认 false 展示全部"},
                    "limit": {"type": "integer", "minimum": 0, "maximum": 2000, "default": 0,
                              "description": "最多展示多少行，0 表示全部"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": [],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="low",
            destructive=False,
            tags=["asset", "report", "readonly"],
            keywords=["台账", "表格", "资产清单", "全部资产"],
            title_en="Asset inventory table",
            description_en=(
                "Renders the whole inventory as one Markdown table (hosts with names first, then by "
                "type), with the data timestamp and staleness note. Read-only."
            ),
            keywords_en=["inventory", "table", "asset list", "all assets"],
            examples=["把资产台账完整展示出来", "给我看全部资产的表格", "现在台账里都有些什么"],
            category="资产查询",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, servers_only: bool = False, limit: int = 0,
            db_path: Optional[str] = None) -> ModuleResult:
        db_file = Path(db_path).expanduser() if db_path else self.db_path
        if not db_file.exists():
            return ModuleResult.ok(
                "资产库还没有数据，先执行一次 lan_scan 建立台账。",
                data={"rows": [], "count": 0, "markdown": "", "last_updated": None})

        with Database(db_file) as db:
            sql = "SELECT * FROM hosts"
            if servers_only:
                sql += " WHERE is_server=1"
            rows = [dict(r) for r in db.conn.execute(sql)]
            cred_map = db.credential_map()
            scan = db.conn.execute(
                "SELECT id, subnet, started_at, finished_at FROM scans "
                "WHERE status='success' ORDER BY id DESC LIMIT 1").fetchone()

        rows.sort(key=_sort_key)
        total = len(rows)
        if limit and total > limit:
            rows = rows[:limit]

        # 数据时间：优先用最近一次成功扫描的完成时间，没有则退回最大的 last_seen
        updated_raw = (scan["finished_at"] if scan else None) or \
            max((r.get("last_seen") or "" for r in rows), default=None)
        updated = _parse_time(updated_raw)
        age = _age_text(updated)
        stale = updated is None or (datetime.now(updated.tzinfo) - updated).total_seconds() > 86400

        by_type: Dict[str, int] = {}
        for r in rows:
            by_type[r.get("device_type") or "未知"] = by_type.get(r.get("device_type") or "未知", 0) + 1

        markdown = _markdown(rows, cred_map)
        head_line = (f"数据更新时间：{updated.strftime('%Y-%m-%d %H:%M:%S') if updated else '未知'}"
                     f"（{age}）"
                     + (f"，来自扫描 #{scan['id']} {scan['subnet']}" if scan else ""))
        notice = "⚠️ 数据已超过 24 小时，可能已过期，建议重新扫描。" if stale else ""

        summary = f"{head_line}。台账共 {total} 条" + (f"，本次展示 {len(rows)} 条" if total > len(rows) else "") + "。"
        if notice:
            summary += notice

        return ModuleResult.ok(summary, data={
            "count": total,
            "shown": len(rows),
            "rows": [{
                "ip": r["ip"], "hostname": r.get("hostname") or "",
                "device_type": r.get("device_type") or "",
                "open_ports": r.get("open_ports") or "",
                "status": STATUS_TEXT.get(r.get("status"), r.get("status")),
                "is_server": bool(r.get("is_server")),
                "credential": cred_map.get(r["ip"], ""),
                "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
            } for r in rows],
            "by_type": by_type,
            "credential_count": len(cred_map),
            "markdown": markdown,
            "header": head_line,
            "notice": notice,
            "last_updated": updated_raw,
            "last_updated_text": updated.strftime("%Y-%m-%d %H:%M:%S") if updated else None,
            "age_text": age,
            "stale": stale,
            "scan": dict(scan) if scan else None,
            "db_path": str(db_file),
        })
