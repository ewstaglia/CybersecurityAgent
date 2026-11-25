"""SQLite 存储层：资产台账 + 端口台账 + 扫描记录 + 变更事件。

设计原则
--------
* 增量更新：同一 IP 反复扫描只更新基本信息（last_seen / 变更字段），
  first_seen 永不被覆盖，端口表保留历史关闭记录。
* 每次扫描留痕：scans 表记录一次任务；host_events 表记录资产变化，
  便于 agent 回答"最近有什么变化"。
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    module      TEXT NOT NULL,
    subnet      TEXT,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    params      TEXT,
    status      TEXT DEFAULT 'running',
    hosts_alive INTEGER DEFAULT 0,
    servers     INTEGER DEFAULT 0,
    created     INTEGER DEFAULT 0,
    updated     INTEGER DEFAULT 0,
    error       TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip          TEXT NOT NULL UNIQUE,
    mac         TEXT,
    vendor      TEXT,
    hostname    TEXT,
    device_type TEXT,
    os_guess    TEXT,
    is_server   INTEGER DEFAULT 0,
    open_ports  TEXT,
    port_count  INTEGER DEFAULT 0,
    status      TEXT DEFAULT 'up',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    scan_count  INTEGER DEFAULT 1,
    last_scan_id INTEGER,
    notes       TEXT
);
CREATE INDEX IF NOT EXISTS idx_hosts_type ON hosts(device_type);
CREATE INDEX IF NOT EXISTS idx_hosts_server ON hosts(is_server, status);

CREATE TABLE IF NOT EXISTS ports (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL,
    proto      TEXT NOT NULL DEFAULT 'tcp',
    service    TEXT,
    product    TEXT,
    category   TEXT,
    state      TEXT DEFAULT 'open',
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    closed_at  TEXT,
    UNIQUE(host_id, port, proto)
);
CREATE INDEX IF NOT EXISTS idx_ports_host ON ports(host_id);
CREATE INDEX IF NOT EXISTS idx_ports_open ON ports(state);

CREATE TABLE IF NOT EXISTS host_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id   INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ts        TEXT NOT NULL,
    scan_id   INTEGER,
    event     TEXT NOT NULL,
    detail    TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_host ON host_events(host_id, ts);

-- 登录凭证：与设备基本信息一一对应，密文存储，只允许 credential 模块写入
CREATE TABLE IF NOT EXISTS credentials (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     INTEGER NOT NULL UNIQUE REFERENCES hosts(id) ON DELETE CASCADE,
    username    TEXT NOT NULL,
    secret_enc  TEXT NOT NULL,
    secret_type TEXT NOT NULL DEFAULT 'password',
    protocol    TEXT DEFAULT 'ssh',
    port        INTEGER,
    note        TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  TEXT DEFAULT 'credential_save'
);

-- 设备配置快照（登录后采集）
CREATE TABLE IF NOT EXISTS host_facts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id       INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    collected_at  TEXT NOT NULL,
    source        TEXT NOT NULL,
    profile       TEXT,
    os_name       TEXT,
    kernel        TEXT,
    mem_total_mb  INTEGER,
    disk_used_pct INTEGER,
    uptime_days   REAL,
    payload       TEXT
);
CREATE INDEX IF NOT EXISTS idx_facts_host ON host_facts(host_id, id DESC);

-- SSH 主机密钥指纹（TOFU 固定，防中间人）
CREATE TABLE IF NOT EXISTS host_keys (
    host_id     INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    key_type    TEXT,
    fingerprint TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);

-- 配置基线检查结果（只读检查的结论）
CREATE TABLE IF NOT EXISTS baseline_runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id      INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    collected_at TEXT NOT NULL,
    os_name      TEXT,
    critical     INTEGER DEFAULT 0,
    high         INTEGER DEFAULT 0,
    medium       INTEGER DEFAULT 0,
    low          INTEGER DEFAULT 0,
    findings     TEXT
);
CREATE INDEX IF NOT EXISTS idx_baseline_host ON baseline_runs(host_id, id DESC);
"""


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _ip_sort_key(ip: str) -> tuple:
    try:
        return tuple(int(part) for part in str(ip).split("."))
    except ValueError:
        return (999, 999, 999, 999)


class Database:
    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=15)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # ------------------------------------------------------------------ 基础
    def close(self) -> None:
        try:
            self.conn.commit()
        finally:
            self.conn.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *exc: Any) -> bool:
        self.close()
        return False

    @contextmanager
    def tx(self):
        try:
            yield self.conn
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    # ------------------------------------------------------------- 扫描记录
    def begin_scan(self, module: str, subnet: str, params: Dict[str, Any]) -> int:
        cur = self.conn.execute(
            "INSERT INTO scans(module, subnet, started_at, params, status) VALUES (?,?,?,?, 'running')",
            (module, subnet, now_iso(), json.dumps(params, ensure_ascii=False)),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def finish_scan(self, scan_id: int, status: str, stats: Dict[str, int],
                    error: Optional[str] = None) -> None:
        self.conn.execute(
            "UPDATE scans SET finished_at=?, status=?, hosts_alive=?, servers=?, "
            "created=?, updated=?, error=? WHERE id=?",
            (now_iso(), status, stats.get("hosts_alive", 0), stats.get("servers", 0),
             stats.get("created", 0), stats.get("updated", 0), error, scan_id),
        )
        self.conn.commit()

    # ----------------------------------------------------------------- 资产
    def get_host(self, ip: str) -> Optional[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM hosts WHERE ip=?", (ip,)).fetchone()

    def upsert_host(self, host: Dict[str, Any], scan_id: int) -> Tuple[int, bool, List[str]]:
        """按 IP 增量更新资产基本信息，返回 (host_id, 是否新建, 变更说明列表)。"""
        ip = host["ip"]
        now = host.get("last_seen") or now_iso()
        row = self.get_host(ip)
        changes: List[str] = []

        if row is None:
            cur = self.conn.execute(
                """INSERT INTO hosts(ip, mac, vendor, hostname, device_type, os_guess,
                       is_server, open_ports, port_count, status, first_seen, last_seen,
                       scan_count, last_scan_id, notes)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)""",
                (ip, host.get("mac"), host.get("vendor"), host.get("hostname"),
                 host.get("device_type"), host.get("os_guess"), int(bool(host.get("is_server"))),
                 host.get("open_ports"), host.get("port_count", 0), "up",
                 now, now, scan_id, host.get("notes")),
            )
            host_id = int(cur.lastrowid)
            self.conn.commit()
            self.record_event(host_id, scan_id, "new_host",
                              f"新发现资产 {ip}（{host.get('device_type') or '未知'}）")
            return host_id, True, changes

        host_id = int(row["id"])
        field_map = {
            "mac": "mac", "vendor": "厂商", "hostname": "主机名",
            "device_type": "设备类型", "os_guess": "系统指纹",
        }
        updates: Dict[str, Any] = {}
        for key, label in field_map.items():
            new_val = host.get(key)
            old_val = row[key]
            if new_val and new_val != old_val:
                if old_val:  # 只在原本有值时记为变更，避免把空值补全刷成噪声
                    changes.append(f"{label}: {old_val} → {new_val}")
                updates[key] = new_val

        if int(bool(host.get("is_server"))) != int(row["is_server"] or 0):
            changes.append("服务器标记: %s → %s" % (
                "是" if row["is_server"] else "否",
                "是" if host.get("is_server") else "否"))
        if host.get("open_ports") != row["open_ports"]:
            changes.append(f"开放端口: {row['open_ports'] or '-'} → {host.get('open_ports') or '-'}")
        if (row["status"] or "up") != "up":
            changes.append(f"状态恢复: down → up")

        sets = ["mac=?", "vendor=?", "hostname=?", "device_type=?", "os_guess=?",
                "is_server=?", "open_ports=?", "port_count=?", "status='up'",
                "last_seen=?", "scan_count=scan_count+1", "last_scan_id=?"]
        params: List[Any] = [
            updates.get("mac", row["mac"]), updates.get("vendor", row["vendor"]),
            updates.get("hostname", row["hostname"]), updates.get("device_type", row["device_type"]),
            updates.get("os_guess", row["os_guess"]), int(bool(host.get("is_server"))),
            host.get("open_ports"), host.get("port_count", 0), now, scan_id,
        ]
        self.conn.execute(f"UPDATE hosts SET {', '.join(sets)} WHERE id=?", (*params, host_id))
        self.conn.commit()
        for c in changes:
            self.record_event(host_id, scan_id, "changed", c)
        return host_id, False, changes

    def sync_ports(self, host_id: int, ports: Iterable[Dict[str, Any]]) -> Tuple[List[int], List[int]]:
        """同步端口台账：新开端口插入、已见端口刷新、消失端口置 closed。"""
        now = now_iso()
        seen: List[int] = []
        opened: List[int] = []

        existing = {int(r["port"]) for r in self.conn.execute(
            "SELECT port FROM ports WHERE host_id=? AND proto='tcp'", (host_id,))}
        open_before = {int(r["port"]) for r in self.conn.execute(
            "SELECT port FROM ports WHERE host_id=? AND proto='tcp' AND state='open'", (host_id,))}

        for p in ports or []:
            port = int(p["port"])
            seen.append(port)
            cur = self.conn.execute(
                """INSERT INTO ports(host_id, port, proto, service, product, category,
                       state, first_seen, last_seen)
                   VALUES (?,?,'tcp',?,?,?, 'open', ?,?)
                   ON CONFLICT(host_id, port, proto) DO UPDATE SET
                       service=excluded.service, product=excluded.product,
                       category=excluded.category, state='open',
                       last_seen=excluded.last_seen, closed_at=NULL""",
                (host_id, port, p.get("service"), p.get("product"), p.get("category"), now, now),
            )
            if port not in existing:
                opened.append(port)
                self.record_event(host_id, None, "port_open",
                                  f"端口 {port}/{p.get('service') or '?'} 开放")

        closed = sorted(open_before - set(seen))
        for port in closed:
            self.conn.execute(
                "UPDATE ports SET state='closed', closed_at=? WHERE host_id=? AND port=? AND proto='tcp'",
                (now, host_id, port))
            self.record_event(host_id, None, "port_close", f"端口 {port} 关闭")
        self.conn.commit()
        return opened, closed

    def mark_down(self, ips: Iterable[str]) -> int:
        n = 0
        now = now_iso()
        for ip in ips:
            row = self.get_host(ip)
            if row and (row["status"] or "up") == "up":
                self.conn.execute(
                    "UPDATE hosts SET status='down', notes=? WHERE id=?",
                    (f"最后一次存活 {row['last_seen']}", int(row["id"])))
                self.record_event(int(row["id"]), None, "host_down", f"{ip} 本次扫描未探活")
                n += 1
        self.conn.commit()
        return n

    def record_event(self, host_id: int, scan_id: Optional[int], event: str, detail: str) -> None:
        self.conn.execute(
            "INSERT INTO host_events(host_id, ts, scan_id, event, detail) VALUES (?,?,?,?,?)",
            (host_id, now_iso(), scan_id, event, detail))

    # ----------------------------------------------------------------- 凭证
    def set_credential(self, ip: str, username: str, secret: str,
                       secret_type: str = "password", protocol: str = "ssh",
                       port: Optional[int] = None, note: Optional[str] = None) -> Dict[str, Any]:
        """保存/更新设备登录凭证（密文落库）。

        只允许 credential 模块调用：lan_scan 等其他模块不得写这张表。
        """
        from .secrets import encrypt

        host = self.get_host(ip)
        if host is None:
            raise ValueError(f"资产库里没有 {ip}，请先扫描或登记该设备")
        host_id = int(host["id"])
        now = now_iso()
        enc = encrypt(secret)

        existing = self.conn.execute(
            "SELECT id, created_at FROM credentials WHERE host_id=?", (host_id,)).fetchone()
        if existing:
            self.conn.execute(
                "UPDATE credentials SET username=?, secret_enc=?, secret_type=?, protocol=?, "
                "port=?, note=?, updated_at=?, updated_by='credential_save' WHERE id=?",
                (username, enc, secret_type, protocol, port, note, now, int(existing["id"])))
            created, created_at = False, existing["created_at"]
        else:
            self.conn.execute(
                "INSERT INTO credentials(host_id, username, secret_enc, secret_type, protocol, "
                "port, note, created_at, updated_at, updated_by) "
                "VALUES (?,?,?,?,?,?,?,?,?,'credential_save')",
                (host_id, username, enc, secret_type, protocol, port, note, now, now))
            created, created_at = True, now
        self.conn.commit()
        self.record_event(host_id, None, "credential_set",
                          f"凭证{'创建' if created else '更新'}：{username} / {protocol}")
        return {"ip": ip, "username": username, "protocol": protocol, "port": port,
                "secret_type": secret_type, "created": created,
                "created_at": created_at, "updated_at": now}

    def get_credential(self, ip: str, reveal: bool = False) -> Optional[Dict[str, Any]]:
        """内部读取（供登录类模块使用）。默认脱敏，绝不把明文交给模型。"""
        from .secrets import decrypt

        row = self.conn.execute(
            "SELECT c.* FROM credentials c JOIN hosts h ON h.id=c.host_id WHERE h.ip=?",
            (ip,)).fetchone()
        if row is None:
            return None
        return {
            "ip": ip, "username": row["username"], "protocol": row["protocol"],
            "port": row["port"], "secret_type": row["secret_type"],
            "updated_at": row["updated_at"], "note": row["note"],
            "secret": decrypt(row["secret_enc"]) if reveal else "******",
        }

    def credential_map(self) -> Dict[str, str]:
        """{ip: username}，给展示类模块标注"是否有凭证"。"""
        return {r["ip"]: r["username"] for r in self.conn.execute(
            "SELECT h.ip, c.username FROM credentials c JOIN hosts h ON h.id=c.host_id")}

    # ------------------------------------------------------- 配置快照 / 主机密钥
    def save_facts(self, host_id: int, source: str, profile: str,
                   facts: Dict[str, Any], derived: Dict[str, Any]) -> int:
        now = now_iso()
        cur = self.conn.execute(
            "INSERT INTO host_facts(host_id, collected_at, source, profile, os_name, kernel, "
            "mem_total_mb, disk_used_pct, uptime_days, payload) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (host_id, now, source, profile, derived.get("os_name"), derived.get("kernel"),
             derived.get("mem_total_mb"), derived.get("disk_used_pct"),
             derived.get("uptime_days"), json.dumps(facts, ensure_ascii=False)))
        self.conn.execute(
            "DELETE FROM host_facts WHERE host_id=? AND id NOT IN "
            "(SELECT id FROM host_facts WHERE host_id=? ORDER BY id DESC LIMIT 10)",
            (host_id, host_id))
        self.conn.commit()
        return int(cur.lastrowid)

    def latest_facts(self, ip: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT f.*, h.ip FROM host_facts f JOIN hosts h ON h.id=f.host_id "
            "WHERE h.ip=? ORDER BY f.id DESC LIMIT 1", (ip,)).fetchone()
        if not row:
            return None
        out = dict(row)
        try:
            out["payload"] = json.loads(out["payload"] or "{}")
        except json.JSONDecodeError:
            out["payload"] = {}
        return out

    def host_key_fingerprint(self, host_id: int) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM host_keys WHERE host_id=?", (host_id,)).fetchone()
        return dict(row) if row else None

    def remember_host_key(self, host_id: int, key_type: str, fingerprint: str) -> None:
        now = now_iso()
        row = self.conn.execute("SELECT host_id FROM host_keys WHERE host_id=?", (host_id,)).fetchone()
        if row:
            self.conn.execute(
                "UPDATE host_keys SET key_type=?, fingerprint=?, last_seen=? WHERE host_id=?",
                (key_type, fingerprint, now, host_id))
        else:
            self.conn.execute(
                "INSERT INTO host_keys(host_id, key_type, fingerprint, first_seen, last_seen) "
                "VALUES (?,?,?,?,?)", (host_id, key_type, fingerprint, now, now))
        self.conn.commit()

    # ------------------------------------------------------------ 基线检查
    def save_baseline(self, host_id: int, os_name: str,
                      findings: List[Dict[str, Any]], counts: Dict[str, int]) -> int:
        now = now_iso()
        cur = self.conn.execute(
            "INSERT INTO baseline_runs(host_id, collected_at, os_name, critical, high, "
            "medium, low, findings) VALUES (?,?,?,?,?,?,?,?)",
            (host_id, now, os_name, counts.get("critical", 0), counts.get("high", 0),
             counts.get("medium", 0), counts.get("low", 0),
             json.dumps(findings, ensure_ascii=False)))
        self.conn.execute(
            "DELETE FROM baseline_runs WHERE host_id=? AND id NOT IN "
            "(SELECT id FROM baseline_runs WHERE host_id=? ORDER BY id DESC LIMIT 10)",
            (host_id, host_id))
        self.conn.commit()
        return int(cur.lastrowid)

    def latest_baseline(self, ip: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT b.*, h.ip FROM baseline_runs b JOIN hosts h ON h.id=b.host_id "
            "WHERE h.ip=? ORDER BY b.id DESC LIMIT 1", (ip,)).fetchone()
        if not row:
            return None
        out = dict(row)
        try:
            out["findings"] = json.loads(out["findings"] or "[]")
        except json.JSONDecodeError:
            out["findings"] = []
        return out

    # ----------------------------------------------------------------- 查询
    def list_hosts(self, servers_only: bool = True, status: str = "up") -> List[sqlite3.Row]:
        sql = "SELECT * FROM hosts WHERE 1=1"
        args: List[Any] = []
        if servers_only:
            sql += " AND is_server=1"
        if status:
            sql += " AND status=?"
            args.append(status)
        rows = list(self.conn.execute(sql, args))
        rows.sort(key=lambda r: _ip_sort_key(r["ip"]))
        return rows

    def recent_events(self, limit: int = 20) -> List[sqlite3.Row]:
        return list(self.conn.execute(
            """SELECT e.ts, h.ip, e.event, e.detail FROM host_events e
               JOIN hosts h ON h.id=e.host_id ORDER BY e.id DESC LIMIT ?""", (limit,)))

    def overview(self) -> Dict[str, Any]:
        c = self.conn
        total = c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        up = c.execute("SELECT COUNT(*) FROM hosts WHERE status='up'").fetchone()[0]
        servers = c.execute("SELECT COUNT(*) FROM hosts WHERE status='up' AND is_server=1").fetchone()[0]
        open_ports = c.execute(
            "SELECT COUNT(*) FROM ports p JOIN hosts h ON h.id=p.host_id "
            "WHERE p.state='open' AND h.status='up'").fetchone()[0]
        by_type = {r[0]: r[1] for r in c.execute(
            "SELECT device_type, COUNT(*) FROM hosts WHERE status='up' GROUP BY device_type ORDER BY 2 DESC")}
        last = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return {
            "hosts_total": total, "hosts_up": up, "servers_up": servers,
            "open_ports": open_ports, "by_type": by_type,
            "last_scan": dict(last) if last else None,
        }
