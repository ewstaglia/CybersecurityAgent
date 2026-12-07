"""lan_scan 模块：扫描局域网服务器资产，增量写入 SQLite。

一次扫描做四件事：
    1. 发现存活主机（ARP 缓存 + ICMP，ICMP 被禁时用端口探测兜底）
    2. 探测服务器特征端口（默认 40 个）
    3. 抓取轻量指纹（SSH/HTTP/TLS 证书）推断类型与系统
    4. 增量落库（hosts / ports / scans / host_events），并标记掉线主机

"服务设备"的处理：所有存活主机都会入库并打上 is_server 标记，
默认输出只给服务器；打印设备、网关、终端等通过 include_non_server
参数或 CLI 的 --all 才展示，避免误把打印机当成服务器。
"""

from __future__ import annotations

import csv
import ipaddress
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec, Status, Timed
from ...core.db import Database
from . import classify, discovery, portscan
from .oui import vendor as oui_vendor

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"
REPORT_DIR = PROJECT_ROOT / "reports"

# ICMP 被拦截时用于"主机是否在线"的轻量端口集
LIVENESS_PORTS = [21, 22, 23, 53, 80, 135, 139, 443, 445, 3389, 8080]


def _parse_networks(text: str) -> List[ipaddress.IPv4Network]:
    nets: List[ipaddress.IPv4Network] = []
    for part in str(text).replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            nets.append(ipaddress.IPv4Network(part, strict=False))
        elif " " in part:
            ip, mask = part.split()[:2]
            nets.append(ipaddress.IPv4Network(f"{ip}/{mask}", strict=False))
        else:
            nets.append(ipaddress.IPv4Network(f"{ipaddress.IPv4Address(part)}/24", strict=False))
    return nets


class LanScanModule:
    name = "lan_scan"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    # ------------------------------------------------------------------ 描述
    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="局域网资产扫描",
            description=(
                "扫描指定网段（缺省自动识别本机所在网段）内的存活主机，探测服务器特征端口，"
                "抓取服务指纹并推断设备类型，把 IP/端口/类型等基本信息增量更新到 SQLite 资产库。"
                "只做 TCP connect 探测与 banner 抓取，不利用漏洞、不修改目标。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "subnet": {
                        "type": "string",
                        "description": "目标网段，如 192.168.8.0/24；多个用逗号分隔；留空自动探测",
                    },
                    "ports": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "要探测的 TCP 端口列表，缺省使用内置服务器特征端口集",
                    },
                    "timeout_ms": {
                        "type": "integer", "minimum": 100, "maximum": 3000, "default": 350,
                        "description": "单端口连接超时（毫秒）",
                    },
                    "include_non_server": {
                        "type": "boolean", "default": False,
                        "description": "是否在结果中包含非服务器设备（网关、打印、终端等）",
                    },
                    "exclude_ips": {
                        "type": "array", "items": {"type": "string"},
                        "description": "不参与扫描的 IP 列表",
                    },
                    "max_hosts": {
                        "type": "integer", "minimum": 1, "maximum": 4096, "default": 1024,
                        "description": "单次扫描的主机数上限",
                    },
                    "resolve_dns": {
                        "type": "boolean", "default": True,
                        "description": "是否做反向 DNS 解析主机名",
                    },
                    "db_path": {
                        "type": "string",
                        "description": "SQLite 数据库路径，缺省为 data/secops.db",
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="medium",
            destructive=False,
            tags=["asset", "discovery", "network"],
            keywords=["扫描", "探活", "发现主机", "资产发现", "网段"],
            title_en="LAN asset scan",
            description_en=(
                "Scans a subnet for live hosts, probes server ports, grabs service banners and "
                "infers device type, then upserts IP/port/type facts into SQLite. TCP connect only — "
                "no exploitation and no changes to targets."
            ),
            keywords_en=["scan", "discover", "subnet", "live hosts", "inventory"],
            examples=["扫描一下局域网", "重新扫描 192.168.8.0/24", "看看有没有新上线的机器"],
            category="资产发现",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    # ------------------------------------------------------------------ 执行
    def run(self, subnet: Optional[str] = None, ports: Optional[List[int]] = None,
            timeout_ms: int = 350, include_non_server: bool = False,
            exclude_ips: Optional[List[str]] = None, max_hosts: int = 1024,
            resolve_dns: bool = True, db_path: Optional[str] = None) -> ModuleResult:
        started = time.perf_counter()
        db_file = Path(db_path).expanduser() if db_path else self.db_path
        ports = sorted({int(p) for p in (ports or portscan.DEFAULT_PORTS) if 0 < int(p) < 65536})
        exclude = {str(ip).strip() for ip in (exclude_ips or []) if str(ip).strip()}
        timings: Dict[str, int] = {}

        def mark(step: str, t0: float) -> None:
            timings[step] = int((time.perf_counter() - t0) * 1000)

        # 1) 定网段 ------------------------------------------------------------
        t0 = time.perf_counter()
        try:
            networks = _parse_networks(subnet) if subnet else discovery.detect_networks(max_hosts)
        except ValueError as e:
            return ModuleResult.fail(f"网段格式错误：{e}（示例：192.168.8.0/24）")
        if not networks:
            return ModuleResult.fail("无法识别本机所在网段，请显式指定 subnet，例如 192.168.8.0/24")
        subnet_text = ",".join(str(n) for n in networks)
        mark("subnet", t0)

        self_ip = discovery.primary_local_ip()
        gateway_ip = discovery.default_gateway()

        # 2) 主机发现 ----------------------------------------------------------
        t0 = time.perf_counter()
        candidates: List[str] = []
        for net in networks:
            candidates.extend(discovery.host_addresses(net, max_hosts))
        candidates = [ip for ip in dict.fromkeys(candidates)
                      if ip not in exclude and ip != self_ip][:max_hosts]

        arp = discovery.arp_table()
        arp_hits = {ip: arp[ip] for ip in candidates if ip in arp}
        ping_alive = discovery.ping_sweep(candidates, timeout_ms=max(300, timeout_ms),
                                          workers=128)
        # ICMP 常被终端防火墙拦截：此时用少量常用端口做 TCP 探活兜底
        icmp_ok = len(ping_alive) >= 3
        tcp_alive: set = set()
        if not icmp_ok:
            quick = portscan.scan_ports(candidates, LIVENESS_PORTS, timeout=0.25, workers=256)
            tcp_alive = {ip for ip, ps in quick.items() if ps}
        probe_targets = sorted(set(ping_alive) | tcp_alive | set(arp_hits))
        mark("discovery", t0)

        # 3) 端口扫描 ----------------------------------------------------------
        t0 = time.perf_counter()
        open_ports = portscan.scan_ports(probe_targets, ports,
                                         timeout=timeout_ms / 1000.0, workers=256)
        mark("portscan", t0)

        # ICMP 没通但端口有响应，同样算存活
        alive = sorted({ip for ip, ps in open_ports.items() if ps}
                       | set(ping_alive) | tcp_alive)

        # 4) 指纹 --------------------------------------------------------------
        t0 = time.perf_counter()
        pairs = [(ip, p) for ip in alive for p in open_ports.get(ip, [])]
        fingerprints = portscan.fingerprint_many(pairs, timeout=0.9, workers=48)
        mark("fingerprint", t0)

        # 5) 主机名 ------------------------------------------------------------
        t0 = time.perf_counter()
        hostnames = discovery.resolve_hostnames(alive, budget=1.5) if resolve_dns else {}
        if resolve_dns:
            # 无 PTR 记录的 Windows 主机用 NetBIOS 名兜底
            smb_hosts = [ip for ip in alive if not hostnames.get(ip)
                         and any(p in (139, 445) for p in open_ports.get(ip, []))]
            for ip, name in discovery.netbios_names(smb_hosts).items():
                hostnames.setdefault(ip, name)
        mark("dns", t0)

        # 6) 分类 --------------------------------------------------------------
        t0 = time.perf_counter()
        hosts: List[Dict[str, Any]] = []
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        for ip in alive:
            ps = open_ports.get(ip, [])
            mac = arp_hits.get(ip) or arp.get(ip)
            products = classify.products_by_port(fingerprints, ip)
            verdict = classify.classify(ps, products, mac=mac, ip=ip, gateway_ip=gateway_ip)
            hosts.append({
                "ip": ip,
                "mac": mac,
                "vendor": oui_vendor(mac),
                "hostname": hostnames.get(ip, ""),
                "device_type": verdict["device_type"],
                "is_server": verdict["is_server"],
                "os_guess": verdict["os_guess"],
                "confidence": verdict["confidence"],
                "open_ports": ",".join(str(p) for p in ps),
                "port_count": len(ps),
                "ports": [
                    {
                        "port": p,
                        "service": classify.service_of(p)[0],
                        "category": classify.service_of(p)[1],
                        "product": products.get(p, ""),
                    }
                    for p in ps
                ],
                "first_seen": now,
                "last_seen": now,
            })
        mark("classify", t0)

        # 7) 落库 --------------------------------------------------------------
        t0 = time.perf_counter()
        stats = {"alive": len(alive), "servers": 0, "created": 0, "updated": 0,
                 "ports_open": sum(len(v) for v in open_ports.values()), "down": 0}
        scan_id = None
        try:
            with Database(db_file) as db:
                scan_id = db.begin_scan(self.name, subnet_text, {
                    "ports": ports, "timeout_ms": timeout_ms, "include_non_server": include_non_server,
                })
                for h in hosts:
                    host_id, created, _changes = db.upsert_host(h, scan_id)
                    db.sync_ports(host_id, h["ports"])
                    stats["created" if created else "updated"] += 1
                    if h["is_server"]:
                        stats["servers"] += 1

                scanned_nets = networks
                seen = set(alive)
                down_ips = []
                for row in db.list_hosts(servers_only=False, status="up"):
                    try:
                        addr = ipaddress.IPv4Address(row["ip"])
                    except ValueError:
                        continue
                    if any(addr in n for n in scanned_nets) and row["ip"] not in seen:
                        down_ips.append(row["ip"])

                # 安全阀：本次存活数远低于上次扫描时，说明扫描本身残缺（网络抖动/超时），
                # 不能据此把大批资产标成掉线——否则一次抖动会污染整个台账。
                prev = db.conn.execute(
                    "SELECT hosts_alive FROM scans WHERE subnet=? AND status='success' "
                    "AND id<? ORDER BY id DESC LIMIT 1", (subnet_text, scan_id)).fetchone()
                prev_alive = int(prev["hosts_alive"]) if prev else 0
                skipped_down = False
                if down_ips and prev_alive >= 20 and stats["alive"] < prev_alive * 0.5:
                    skipped_down = True
                    stats["down_candidates"] = len(down_ips)
                else:
                    stats["down"] = db.mark_down(down_ips)
                    stats["down_candidates"] = len(down_ips)
                db.finish_scan(scan_id, "success", {
                    "hosts_alive": stats["alive"], "servers": stats["servers"],
                    "created": stats["created"], "updated": stats["updated"],
                })
                db_rows = [dict(r) for r in db.list_hosts(servers_only=not include_non_server)]
                overview = db.overview()
        except Exception as e:  # noqa: BLE001
            return ModuleResult.fail(f"数据库写入失败：{type(e).__name__}: {e}",
                                     duration_ms=int((time.perf_counter() - started) * 1000))
        mark("persist", t0)

        # 8) 报告 --------------------------------------------------------------
        t0 = time.perf_counter()
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        csv_path = REPORT_DIR / f"lan_scan_{stamp}.csv"
        self._write_csv(csv_path, db_rows)
        mark("report", t0)

        by_type: Dict[str, int] = {}
        for h in hosts:
            by_type[h["device_type"]] = by_type.get(h["device_type"], 0) + 1
        excluded = [h for h in hosts if not h["is_server"]]

        data = {
            "scan_id": scan_id,
            "subnet": subnet_text,
            "self_ip": self_ip,
            "gateway": gateway_ip,
            "hosts": db_rows,
            "excluded": [
                {"ip": h["ip"], "device_type": h["device_type"], "open_ports": h["open_ports"]}
                for h in excluded
            ] if not include_non_server else [],
            "stats": stats,
            "by_type": by_type,
            "icmp_available": icmp_ok,
            "overview": overview,
            "timings_ms": timings,
            "db_path": str(db_file),
        }

        total_ms = int((time.perf_counter() - started) * 1000)
        summary = (
            f"扫描 {subnet_text} 完成：存活 {stats['alive']} 台，其中服务器 {stats['servers']} 台；"
            f"新增 {stats['created']} 台、更新 {stats['updated']} 台、掉线 {stats['down']} 台；"
            f"开放端口 {stats['ports_open']} 个；耗时 {total_ms / 1000:.1f}s。"
        )
        if stats.get("down_candidates", 0) and not stats.get("down", 0):
            summary += (f"⚠️ 本次仅探活 {stats['alive']} 台，远低于上次，"
                        f"判定为扫描异常，未把 {stats['down_candidates']} 台候选标记为掉线。")
        if by_type:
            top = "、".join(f"{k} {v} 台" for k, v in sorted(by_type.items(), key=lambda x: -x[1]))
            summary += f"类型分布：{top}。"

        return ModuleResult.ok(summary, data=data, artifacts=[str(csv_path)],
                               duration_ms=total_ms)

    # ------------------------------------------------------------------ 工具
    @staticmethod
    def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        headers = ["IP", "主机名", "MAC", "厂商", "设备类型", "操作系统指纹",
                   "开放端口", "端口数", "首次发现", "最后发现", "状态"]
        with path.open("w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.writer(fh)
            writer.writerow(headers)
            for r in rows:
                writer.writerow([
                    r.get("ip"), r.get("hostname") or "", r.get("mac") or "",
                    r.get("vendor") or "", r.get("device_type") or "",
                    r.get("os_guess") or "", r.get("open_ports") or "",
                    r.get("port_count") or 0, r.get("first_seen") or "",
                    r.get("last_seen") or "", r.get("status") or "",
                ])
