"""facts_refresh：批量刷新"所有已登记凭证的设备"的详细信息。

流程：
    1. 从 credentials 表取出所有带凭证的设备
    2. 逐个用 host_facts 的能力登录采集（只读命令）
    3. 结果写进 host_facts 快照表，逐台留审计事件
    4. 汇总成功/失败，失败给出可读原因（协议不支持、端口不通、认证失败…）

安全：只有真正带凭证的设备才会被尝试；默认逐台串行（间隔可调），避免打爆老设备。
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database
from ..host_facts.module import HostFactsModule

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"


class FactsRefreshModule:
    name = "facts_refresh"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="批量刷新设备详情",
            description=(
                "把资产库中【所有已登记凭证】的设备逐个登录，采集并更新它们的详细配置"
                "（系统、硬件、网络、账号、服务等），结果写入 host_facts 快照表。"
                "只处理有凭证的设备，没有凭证的会被跳过并说明。会真实登录多台目标，"
                "必须用户明确同意后传 confirm=true 才执行。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "confirm": {"type": "boolean", "default": False,
                                "description": "用户是否已明确同意批量登录采集"},
                    "profile": {"type": "string", "enum": ["basic", "full"], "default": "basic"},
                    "only": {"type": "array", "items": {"type": "string"},
                             "description": "只刷新这些 IP（缺省=全部有凭证设备）"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                    "delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 300,
                                 "description": "每台之间的间隔，避免压力过大"},
                    "dry_run": {"type": "boolean", "default": False,
                                "description": "只列出将要处理的设备，不登录"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": [],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="high",
            destructive=True,
            tags=["facts", "inventory", "batch"],
            keywords=["批量刷新", "刷新详情", "批量采集"],
            title_en="Refresh all facts",
            description_en=(
                "Batch-collects facts for every host that has an SSH credential, one by one with a "
                "configurable delay. Needs confirmation."
            ),
            keywords_en=["refresh all", "batch collect", "update facts"],
            examples=["更新所有有凭证设备的详细信息",
                      "刷新一下所有设备的详细配置"],
            category="配置详情",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, confirm: bool = False, profile: str = "basic",
            only: Optional[List[str]] = None, limit: int = 50, delay_ms: int = 300,
            dry_run: bool = False, db_path: Optional[str] = None) -> ModuleResult:
        db_file = Path(db_path).expanduser() if db_path else self.db_path
        only_set = {str(x).strip() for x in (only or []) if str(x).strip()}

        with Database(db_file) as db:
            rows = [dict(r) for r in db.conn.execute(
                "SELECT h.ip, h.hostname, c.username, c.protocol, c.port "
                "FROM credentials c JOIN hosts h ON h.id = c.host_id ORDER BY h.ip")]
        if only_set:
            rows = [r for r in rows if r["ip"] in only_set]

        if not rows:
            return ModuleResult.ok("资产库里还没有任何带凭证的设备，先登记凭证再刷新。",
                                   data={"total": 0, "ok": 0, "failed": 0, "results": []})

        targets = rows[:limit]
        if dry_run:
            return ModuleResult.ok(
                f"待刷新 {len(targets)} 台（dry-run，未登录）："
                + "、".join(f"{r['ip']}({r['protocol']})" for r in targets),
                data={"total": len(targets), "executed": False,
                      "targets": [{"ip": r["ip"], "protocol": r["protocol"],
                                   "username": r["username"]} for r in targets]})

        if not confirm:
            return ModuleResult.fail(
                f"将登录 {len(targets)} 台设备采集信息，需要用户明确同意后才能执行"
                "（本次未登录任何设备）。",
                summary="未执行：缺少用户确认。")

        mod = HostFactsModule(str(db_file))
        results: List[Dict[str, Any]] = []
        ok_count = 0

        for idx, row in enumerate(targets):
            ip = row["ip"]
            protocol = (row["protocol"] or "ssh").lower()
            if protocol != "ssh":
                results.append({"ip": ip, "status": "skipped",
                                "reason": f"凭证协议为 {protocol}，当前采集仅支持 SSH"})
                continue
            if idx:
                time.sleep(max(0, delay_ms) / 1000.0)

            res = mod.run(ip=ip, confirm=True, profile=profile, db_path=str(db_file))
            if res.status == "success":
                ok_count += 1
                d = (res.data or {}).get("derived") or {}
                results.append({
                    "ip": ip, "hostname": row["hostname"] or "",
                    "status": "ok", "summary": res.summary,
                    "os_name": d.get("os_name"), "kernel": d.get("kernel"),
                    "disk_used_pct": d.get("disk_used_pct"),
                    "uptime_days": d.get("uptime_days"),
                })
            else:
                results.append({"ip": ip, "hostname": row["hostname"] or "",
                                "status": "failed", "error": res.error or res.summary})

        failed = [r for r in results if r["status"] == "failed"]
        skipped = [r for r in results if r["status"] == "skipped"]
        summary = f"已刷新 {len(results)} 台带凭证设备：成功 {ok_count} 台"
        if failed:
            summary += f"，失败 {len(failed)} 台（" + "；".join(
                f"{r['ip']}：{r['error'][:40]}" for r in failed[:3]) + "）"
        if skipped:
            summary += f"，跳过 {len(skipped)} 台（协议不支持）"
        summary += "。"

        return ModuleResult.ok(summary, data={
            "total": len(results), "ok": ok_count, "failed": len(failed),
            "skipped": len(skipped), "results": results, "profile": profile,
        })
