"""asset_query：只读查询资产库（不改动目标、不触发扫描）。"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"


def _ip_key(ip: str) -> tuple:
    try:
        return tuple(int(p) for p in str(ip).split("."))
    except ValueError:
        return (999, 999, 999, 999)


class AssetQueryModule:
    name = "asset_query"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="资产库查询",
            description=(
                "查询本地 SQLite 资产库中已登记的资产：按类型/端口/关键字筛选主机，"
                "返回 IP、主机名、设备类型、开放端口和历史变更。"
                "只读，不扫描、不连接目标——需要最新状态时才用 lan_scan。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "server_only": {"type": "boolean", "default": True,
                                    "description": "只返回服务器，默认 true"},
                    "device_type": {"type": "string",
                                    "description": "按设备类型模糊筛选，如 Web、数据库、Windows"},
                    "keyword": {"type": "string",
                                "description": "按 IP / 主机名 / MAC / 厂商 模糊匹配"},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535,
                             "description": "只返回开放了该端口的主机"},
                    "status": {"type": "string", "enum": ["up", "down", "any"], "default": "up",
                               "description": "在线状态筛选"},
                    "only_with_credential": {"type": "boolean", "default": False,
                                             "description": "只看已登记登录凭证的主机"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
                    "include_events": {"type": "boolean", "default": False,
                                       "description": "是否附带最近变更事件"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": [],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="low",
            destructive=False,
            tags=["asset", "query", "readonly"],
            keywords=["查询", "筛选", "数量", "设备类型", "端口", "关键字"],
            title_en="Asset query",
            description_en=(
                "Queries the local SQLite inventory by device type, port or keyword and returns "
                "IP, hostname, type, open ports and history. Read-only: no scan, no connection."
            ),
            keywords_en=["query", "filter", "count", "device type", "port", "keyword"],
            examples=["台账里有多少台 Web 服务器", "哪几台开了 3389 端口", "找出所有数据库服务器"],
            category="资产查询",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, server_only: bool = True, device_type: str = "",
            keyword: str = "", port: Optional[int] = None, status: str = "up",
            limit: int = 50, include_events: bool = False,
            only_with_credential: bool = False,
            db_path: Optional[str] = None) -> ModuleResult:
        db_file = Path(db_path).expanduser() if db_path else self.db_path
        if not db_file.exists():
            return ModuleResult.ok(
                "资产库还没有数据，先执行一次 lan_scan 建立台账。",
                data={"hosts": [], "count": 0, "stats": {}})

        sql = "SELECT * FROM hosts WHERE 1=1"
        args: List[Any] = []
        if server_only:
            sql += " AND is_server=1"
        if status != "any":
            sql += " AND status=?"
            args.append(status)
        if device_type:
            sql += " AND device_type LIKE ?"
            args.append(f"%{device_type}%")
        if keyword:
            like = f"%{keyword}%"
            sql += " AND (ip LIKE ? OR hostname LIKE ? OR mac LIKE ? OR vendor LIKE ?)"
            args.extend([like, like, like, like])
        if port:
            sql += (" AND EXISTS (SELECT 1 FROM ports p WHERE p.host_id=hosts.id"
                    " AND p.port=? AND p.state='open')")
            args.append(int(port))
        if only_with_credential:
            sql += " AND EXISTS (SELECT 1 FROM credentials c WHERE c.host_id=hosts.id)"

        with Database(db_file) as db:
            rows = [dict(r) for r in db.conn.execute(sql, args)]
            total = len(rows)
            rows.sort(key=lambda r: _ip_key(r["ip"]))
            rows = rows[:limit]
            stats = db.overview()
            cred_map = db.credential_map()
            facts_map = {}
            for fr in db.conn.execute(
                    "SELECT h.ip, f.collected_at FROM host_facts f "
                    "JOIN hosts h ON h.id=f.host_id ORDER BY f.id"):
                facts_map[fr["ip"]] = fr["collected_at"]
            events = [dict(r) for r in db.recent_events(10)] if include_events else []

        conds = []
        if device_type:
            conds.append(f"类型含「{device_type}」")
        if keyword:
            conds.append(f"关键字「{keyword}」")
        if port:
            conds.append(f"开放 {port} 端口")
        if status != "any":
            conds.append("在线" if status == "up" else "离线")
        cond_text = "、".join(conds) if conds else "全部服务器"

        hosts = [{
            "ip": r["ip"], "hostname": r.get("hostname") or "",
            "mac": r.get("mac") or "", "vendor": r.get("vendor") or "",
            "device_type": r.get("device_type") or "",
            "os_guess": r.get("os_guess") or "",
            "open_ports": r.get("open_ports") or "",
            "port_count": r.get("port_count") or 0,
            "credential": cred_map.get(r["ip"], ""),
            "facts_collected_at": facts_map.get(r["ip"]),
            "status": r.get("status"), "first_seen": r.get("first_seen"),
            "last_seen": r.get("last_seen"),
        } for r in rows]

        summary = (f"资产库共 {stats['hosts_total']} 条记录（在线 {stats['hosts_up']} 台、"
                   f"服务器 {stats['servers_up']} 台）。条件：{cond_text}，命中 {total} 台"
                   + (f"，返回前 {len(hosts)} 台。" if total > len(hosts) else "。")
                   + (f" 全库已登记登录凭证 {len(cred_map)} 台。" if cred_map else ""))

        return ModuleResult.ok(summary, data={
            "count": total, "shown": len(hosts), "hosts": hosts,
            "stats": stats, "events": events, "db_path": str(db_file),
            "credential_count": len(cred_map),
        })
