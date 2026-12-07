"""asset_diff：对比一段时间内的资产变化（纯读库，不联网、不登录）。

数据来源全部是已有的表：
    host_events   新资产 / 掉线 / 端口开关 / 凭证变更 / 采集与基线记录
    hosts         first_seen、status
    ports         first_seen（新开）、closed_at（关闭）
    host_facts    最近两次快照 → 磁盘、重启、系统变更
    baseline_runs 最近两次结果 → 新增/已修复的问题

为什么按"时间窗"而不是"两次扫描"：扫描、详情采集、基线检查是三条独立的时间线，
用时间窗才能把三类变化放在同一份报告里。
"""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

SEVERITY_RANK = {"high": 0, "warn": 1, "info": 2}


def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _iso(dt: datetime) -> str:
    return dt.astimezone().isoformat(timespec="seconds")


def _age_text(dt: Optional[datetime]) -> str:
    if dt is None:
        return "未知"
    now = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now()
    seconds = (now - dt).total_seconds()
    if seconds < 60:
        return "刚刚"
    if seconds < 3600:
        return f"{int(seconds // 60)} 分钟前"
    if seconds < 86400:
        return f"{int(seconds // 3600)} 小时前"
    return f"{int(seconds // 86400)} 天前"


class AssetDiffModule:
    name = "asset_diff"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="资产变更对比",
            description=(
                "对比最近一段时间内资产发生了什么变化：新增/掉线主机、端口新开/关闭、"
                "磁盘与重启等详情变化、基线问题的新增与修复。纯读数据库，不联网、不登录，"
                "数据来自历次扫描、详情采集与基线检查。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "hours": {"type": "integer", "minimum": 1, "maximum": 720, "default": 24,
                              "description": "回看多少小时，默认 24"},
                    "since": {"type": "string",
                              "description": "指定起始时间（ISO 格式），优先于 hours"},
                    "ip": {"type": "string", "description": "只看某一台设备"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": [],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="low",
            destructive=False,
            tags=["diff", "change", "readonly"],
            keywords=["变化", "变更", "对比", "差异", "新增", "掉线"],
            title_en="Asset change report",
            description_en=(
                "Compares inventory snapshots over a time window: new/offline/recovered hosts, port "
                "open/close, disk and reboot changes, baseline deltas. Read-only."
            ),
            keywords_en=["change", "diff", "compare", "new", "offline"],
            examples=["最近 24 小时网络里有什么变化", "192.168.8.35 相比上次有什么变化"],
            category="资产查询",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    # ------------------------------------------------------------------ 主流程
    def run(self, hours: int = 24, since: str = "", ip: str = "",
            db_path: Optional[str] = None) -> ModuleResult:
        now = datetime.now().astimezone()
        if since:
            start = _parse_dt(since)
            if start is None:
                return ModuleResult.fail("since 需要 ISO 时间，例如 2026-11-24T00:00:00+08:00")
        else:
            start = now - timedelta(hours=max(1, int(hours)))
        start_iso = _iso(start)
        end_iso = _iso(now)

        if ip:
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                return ModuleResult.fail("请提供有效的目标 IP")

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        if not db_file.exists():
            return ModuleResult.fail("资产库不存在，请先执行一次扫描")

        with Database(db_file) as db:
            host_filter = ""
            args: List[Any] = [start_iso]
            if ip:
                host_filter = " AND h.ip=?"
                args.append(ip)

            events = [dict(r) for r in db.conn.execute(
                "SELECT e.ts, e.event, e.detail, h.ip FROM host_events e "
                "JOIN hosts h ON h.id=e.host_id WHERE e.ts>=?" + host_filter +
                " ORDER BY e.id", args)]

            new_hosts = [dict(r) for r in db.conn.execute(
                "SELECT ip, hostname, device_type, first_seen FROM hosts "
                "WHERE first_seen>=?" + (" AND ip=?" if ip else "") + " ORDER BY ip",
                [start_iso] + ([ip] if ip else []))]

            down_hosts = [dict(r) for r in db.conn.execute(
                "SELECT h.ip, h.hostname, h.last_seen FROM hosts h WHERE h.status='down' "
                "AND EXISTS (SELECT 1 FROM host_events e WHERE e.host_id=h.id "
                "AND e.event='host_down' AND e.ts>=?)" + (" AND h.ip=?" if ip else "") +
                " ORDER BY h.ip", [start_iso] + ([ip] if ip else []))]
            # 事件里掉过线但现在已恢复的：只报总数，不逐条刷屏
            recovered = [dict(r) for r in db.conn.execute(
                "SELECT DISTINCT h.ip FROM host_events e JOIN hosts h ON h.id=e.host_id "
                "WHERE e.event='host_down' AND e.ts>=? AND h.status='up'" + host_filter +
                " ORDER BY h.ip", args)]

            opened = [dict(r) for r in db.conn.execute(
                "SELECT h.ip, p.port, p.service, p.first_seen FROM ports p "
                "JOIN hosts h ON h.id=p.host_id WHERE p.first_seen>=?" + host_filter +
                " ORDER BY h.ip, p.port", args)]
            closed = [dict(r) for r in db.conn.execute(
                "SELECT h.ip, p.port, p.service, p.closed_at FROM ports p "
                "JOIN hosts h ON h.id=p.host_id WHERE p.closed_at IS NOT NULL AND p.closed_at>=?"
                + host_filter + " ORDER BY h.ip, p.port", args)]

            fact_hosts = [dict(r) for r in db.conn.execute(
                "SELECT DISTINCT h.id, h.ip FROM host_facts f JOIN hosts h ON h.id=f.host_id "
                "WHERE f.collected_at>=?" + host_filter, args)]
            baseline_hosts = [dict(r) for r in db.conn.execute(
                "SELECT DISTINCT h.id, h.ip FROM baseline_runs b JOIN hosts h ON h.id=b.host_id "
                "WHERE b.collected_at>=?" + host_filter, args)]

            items: List[Dict[str, Any]] = []
            new_ips = {h["ip"] for h in new_hosts}
            # 新发现主机的端口不单独计为"新开端口"，避免同一件事报两次
            opened = [p for p in opened if p["ip"] not in new_ips]
            closed = [p for p in closed if p["ip"] not in new_ips]

            # 首次建台账时所有主机都是"新增"，逐条列出没有意义，合并成一条
            total_hosts = db.conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
            bulk_new = len(new_hosts) >= 20 and len(new_hosts) >= total_hosts * 0.5
            if bulk_new:
                items.append({"type": "bootstrap", "ip": "-", "severity": "info",
                              "title": f"首次纳入 {len(new_hosts)} 台资产",
                              "detail": "台账建立批次，不逐条列出"})
            else:
                for h in new_hosts:
                    items.append({"type": "host_new", "ip": h["ip"], "severity": "info",
                                  "title": f"新增主机 {h['ip']}",
                                  "detail": f"{h.get('device_type') or '未知类型'}"
                                            f"（{_age_text(_parse_dt(h['first_seen']))}首次发现）"})

            if len(down_hosts) > 20:
                sample = "、".join(h["ip"] for h in down_hosts[:5])
                items.append({"type": "host_down", "ip": "-", "severity": "warn",
                              "title": f"{len(down_hosts)} 台设备当前离线",
                              "detail": f"如 {sample} 等，详见台账"})
            else:
                for h in down_hosts:
                    items.append({"type": "host_down", "ip": h["ip"], "severity": "warn",
                                  "title": f"{h['ip']} 离线",
                                  "detail": f"最后存活 {h.get('last_seen') or '未知'}"})
            if recovered:
                items.append({"type": "host_up", "ip": "-", "severity": "info",
                              "title": f"{len(recovered)} 台曾短暂离线后恢复",
                              "detail": "扫描抖动或短暂不可达，已自动恢复在线"})
            for p in opened:
                items.append({"type": "port_opened", "ip": p["ip"], "severity": "warn",
                              "title": f"{p['ip']} 新开端口 {p['port']}",
                              "detail": p.get("service") or "未知服务"})
            for p in closed:
                items.append({"type": "port_closed", "ip": p["ip"], "severity": "info",
                              "title": f"{p['ip']} 端口 {p['port']} 关闭",
                              "detail": p.get("service") or "-"})

            for e in events:
                if e["event"] in ("credential_set", "credential_delete"):
                    items.append({"type": "credential", "ip": e["ip"],
                                  "severity": "info",
                                  "title": f"{e['ip']} 凭证变更",
                                  "detail": f"{e['detail']}（{_age_text(_parse_dt(e['ts']))}）"})

            items.extend(self._facts_changes(db, fact_hosts, start_iso))
            items.extend(self._baseline_changes(db, baseline_hosts, start_iso))

        items.sort(key=lambda x: (SEVERITY_RANK.get(x["severity"], 3), x["ip"]))
        new_host_count = len([i for i in items if i["type"] == "host_new"])
        counts = {
            "hosts_new": new_host_count,
            "hosts_new_total": len(new_hosts),
            "hosts_down": len(down_hosts),
            "hosts_up": len(recovered),
            "ports_opened": len(opened),
            "ports_closed": len(closed),
            "facts_changed": len([i for i in items if i["type"].startswith("facts_")]),
            "baseline_new": len([i for i in items if i["type"] == "baseline_new"]),
            "baseline_fixed": len([i for i in items if i["type"] == "baseline_fixed"]),
            "credentials": len([i for i in items if i["type"] == "credential"]),
        }

        window_text = f"{start_iso} → {end_iso}"
        if not items:
            summary = (f"{window_text}（近 {hours} 小时）内没有检测到资产变化。"
                       "若这段时间没有跑过扫描/采集/基线，变化不会被记录。")
        else:
            new_phrase = (f"首次纳入 {counts['hosts_new_total']} 台资产（台账建立批次）"
                          if bulk_new else f"新增 {counts['hosts_new_total']} 台")
            parts = [new_phrase, f"离线 {counts['hosts_down']} 台",
                     f"端口新开 {counts['ports_opened']} 个、关闭 {counts['ports_closed']} 个",
                     f"详情变化 {counts['facts_changed']} 项"]
            if counts["baseline_new"] or counts["baseline_fixed"]:
                parts.append(f"基线新问题 {counts['baseline_new']} 项、已修复 {counts['baseline_fixed']} 项")
            summary = f"{window_text}（近 {hours} 小时）：" + "，".join(parts) + "。"
            highs = [i for i in items if i["severity"] in ("high", "warn")][:3]
            if highs:
                summary += "需关注：" + "；".join(i["title"] for i in highs) + "。"

        return ModuleResult.ok(summary, data={
            "window": {"since": start_iso, "until": end_iso, "hours": hours},
            "counts": counts, "items": items,
        })

    # ------------------------------------------------------------ 详情变化
    def _facts_changes(self, db: Database, hosts: List[Dict[str, Any]],
                       start_iso: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        cols = "collected_at, disk_used_pct, uptime_days, os_name, kernel"
        for h in hosts:
            hid = int(h["id"])
            latest = db.conn.execute(
                f"SELECT {cols} FROM host_facts WHERE host_id=? AND collected_at>=? "
                "ORDER BY id DESC LIMIT 1", (hid, start_iso)).fetchone()
            if latest is None:
                continue
            latest = dict(latest)
            # 基线取"窗口前最后一次"；窗口内第一次采集也算基线（否则首次采集期看不到变化）
            prev = db.conn.execute(
                f"SELECT {cols} FROM host_facts WHERE host_id=? AND collected_at<? "
                "ORDER BY id DESC LIMIT 1", (hid, start_iso)).fetchone()
            if prev is None:
                prev = db.conn.execute(
                    f"SELECT {cols} FROM host_facts WHERE host_id=? AND collected_at>=? "
                    "ORDER BY id ASC LIMIT 1", (hid, start_iso)).fetchone()
            prev = dict(prev) if prev else None
            if prev is not None and prev.get("collected_at") == latest.get("collected_at"):
                prev = None
            ip = h["ip"]
            if prev is None:
                out.append({"type": "facts_first", "ip": ip, "severity": "info",
                            "title": f"{ip} 首次采集详情",
                            "detail": f"{latest.get('os_name') or '未知系统'}"
                                      f"（{_age_text(_parse_dt(latest.get('collected_at')))}）"})
                continue

            old_disk, new_disk = prev.get("disk_used_pct"), latest.get("disk_used_pct")
            if old_disk is not None and new_disk is not None and abs(new_disk - old_disk) >= 5:
                out.append({"type": "facts_disk", "ip": ip,
                            "severity": "high" if new_disk >= 90 else "warn",
                            "title": f"{ip} 磁盘使用率 {old_disk}% → {new_disk}%",
                            "detail": f"{'上升' if new_disk > old_disk else '下降'} "
                                      f"{abs(new_disk - old_disk)} 个百分点"})

            old_up, new_up = prev.get("uptime_days"), latest.get("uptime_days")
            if old_up is not None and new_up is not None and new_up < old_up - 0.1:
                out.append({"type": "facts_reboot", "ip": ip, "severity": "warn",
                            "title": f"{ip} 发生重启",
                            "detail": f"运行时长 {old_up} 天 → {new_up} 天"})

            if (prev.get("os_name") and latest.get("os_name")
                    and prev["os_name"] != latest["os_name"]):
                out.append({"type": "facts_os", "ip": ip, "severity": "warn",
                            "title": f"{ip} 操作系统变更",
                            "detail": f"{prev['os_name']} → {latest['os_name']}"})
        return out

    # ------------------------------------------------------------ 基线变化
    def _baseline_changes(self, db: Database, hosts: List[Dict[str, Any]],
                          start_iso: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for h in hosts:
            hid = int(h["id"])
            latest = db.conn.execute(
                "SELECT collected_at, findings FROM baseline_runs "
                "WHERE host_id=? AND collected_at>=? ORDER BY id DESC LIMIT 1",
                (hid, start_iso)).fetchone()
            if latest is None:
                continue
            latest = dict(latest)
            prev = db.conn.execute(
                "SELECT collected_at, findings FROM baseline_runs "
                "WHERE host_id=? AND collected_at<? ORDER BY id DESC LIMIT 1",
                (hid, start_iso)).fetchone()
            if prev is None:
                prev = db.conn.execute(
                    "SELECT collected_at, findings FROM baseline_runs "
                    "WHERE host_id=? AND collected_at>=? ORDER BY id ASC LIMIT 1",
                    (hid, start_iso)).fetchone()
            if prev is None:
                continue
            prev = dict(prev)
            if prev.get("collected_at") == latest.get("collected_at"):
                continue
            try:
                new_map = {f["id"]: f for f in json.loads(latest["findings"] or "[]")
                           if f.get("status") in ("fail", "warn")}
                old_map = {f["id"]: f for f in json.loads(prev["findings"] or "[]")
                           if f.get("status") in ("fail", "warn")}
            except (json.JSONDecodeError, KeyError, TypeError):
                continue
            ip = h["ip"]
            for fid, f in new_map.items():
                if fid not in old_map:
                    sev = "high" if f.get("severity") in ("critical", "high") else "warn"
                    out.append({"type": "baseline_new", "ip": ip, "severity": sev,
                                "title": f"{ip} 新增基线问题：{f.get('title')}",
                                "detail": str(f.get("evidence") or "")[:160]})
            for fid, f in old_map.items():
                if fid not in new_map:
                    out.append({"type": "baseline_fixed", "ip": ip, "severity": "info",
                                "title": f"{ip} 已修复：{f.get('title')}",
                                "detail": "本次检查未再命中"})
        return out
