"""remote_exec：按白名单在带凭证的设备上执行只读命令。

安全设计（这是本模块存在的全部意义）：
1. **不接受自由命令**，只接受预定义 action；命令模板写死在代码里；
2. 参数（服务名、日志路径、行数）逐项用正则校验，杜绝拼接注入；
3. 全部为用户确认后执行（confirm=true），单台串行 + 限速；
4. 每台执行都写 host_events 审计，输出截断，避免把上下文撑爆；
5. 只允许读操作（uptime/df/free/ps/ss/tail/rpm -q…），不含任何改状态命令。
"""

from __future__ import annotations

import ipaddress
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database
from ..host_facts.module import HostFactsModule

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

# action -> (命令模板, 需要的参数, 说明)
ACTIONS: Dict[str, Tuple[str, List[str], str]] = {
    "uptime": ("uptime", [], "运行时长与负载"),
    "disk": ("df -h", [], "磁盘使用率"),
    "memory": ("free -m", [], "内存使用"),
    "top_cpu": ("ps aux --sort=-%cpu | head -n 11", [], "CPU 占用前 10 进程"),
    "listening": ("(ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null)", [], "监听端口"),
    "users": ("who; echo ---; last -n 10", [], "当前与最近登录"),
    "kernel": ("uname -a", [], "内核版本"),
    "dmesg": ("dmesg 2>/dev/null | tail -n 30", [], "内核日志尾部"),
    "service_status": (
        "(systemctl status {service} --no-pager 2>/dev/null || service {service} status 2>/dev/null)",
        ["service"], "服务运行状态"),
    "log_tail": ("tail -n {lines} {path}", ["path", "lines"], "日志尾部"),
    "package": (
        "(rpm -q {package} 2>/dev/null || dpkg -l {package} 2>/dev/null)",
        ["package"], "软件包版本"),
}

_ARG_PATTERNS = {
    "service": re.compile(r"^[A-Za-z0-9_.@-]{1,64}$"),
    "package": re.compile(r"^[A-Za-z0-9_.+-]{1,64}$"),
    "path": re.compile(r"^/var/log/[A-Za-z0-9_./-]{1,120}$"),
}
MAX_OUTPUT = 2000


def _is_blank(value: Any) -> bool:
    return value is None or value == "" or value == 0


def build_command(action: str, args: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """按白名单拼命令。返回 (命令, 错误信息)。"""
    if action not in ACTIONS:
        return None, f"不支持的操作：{action}（可选：{', '.join(sorted(ACTIONS))}）"
    template, needed, _desc = ACTIONS[action]
    params: Dict[str, Any] = {}

    for name in needed:
        value = args.get(name)
        if _is_blank(value):
            return None, f"缺少参数：{name}"
        if name == "lines":
            try:
                num = int(value)
            except (TypeError, ValueError):
                return None, "lines 需要是整数"
            if not 1 <= num <= 500:
                return None, "lines 必须在 1~500 之间"
            params["lines"] = num
            continue
        text = str(value).strip()
        pattern = _ARG_PATTERNS.get(name)
        if pattern is None or not pattern.match(text):
            return None, f"参数 {name} 含非法字符：{text[:40]}"
        if name == "path" and ".." in text:
            return None, "路径不允许包含 .."
        params[name] = text

    if not needed and args:
        extra = [k for k in args if not _is_blank(args[k])]
        if extra:
            return None, f"该操作不需要参数：{', '.join(extra)}"
    return template.format(**params), ""


class RemoteExecModule:
    name = "remote_exec"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="远程只读执行",
            description=(
                "在白名单范围内，对带 SSH 凭证的设备批量执行只读命令：uptime、df、free、"
                "进程、监听端口、登录用户、内核、dmesg、服务状态、日志尾部、软件包版本。"
                "不接受任意 shell 命令；参数（服务名/路径/行数）严格校验；会真实登录，"
                "必须用户确认后传 confirm=true。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": sorted(ACTIONS),
                               "description": "要执行的操作"},
                    "ips": {"type": "array", "items": {"type": "string"},
                            "description": "目标 IP 列表，缺省=所有带 SSH 凭证的设备"},
                    "service": {"type": "string", "description": "service_status 用"},
                    "path": {"type": "string", "description": "log_tail 用，需在 /var/log 下"},
                    "lines": {"type": "integer", "minimum": 1, "maximum": 500},
                    "package": {"type": "string", "description": "package 用"},
                    "confirm": {"type": "boolean", "default": False,
                                "description": "用户是否已明确同意执行"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
                    "timeout": {"type": "integer", "minimum": 5, "maximum": 120, "default": 20},
                    "delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 300},
                    "dry_run": {"type": "boolean", "default": False,
                                "description": "只列出将执行的主机与命令"},
                    "db_path": {"type": "string"},
                },
                "required": ["action"],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="high",
            destructive=True,
            tags=["exec", "ops", "ssh"],
            keywords=["执行命令", "服务状态", "磁盘", "内存", "进程", "日志"],
            title_en="Read-only remote exec",
            description_en=(
                "Runs whitelisted read-only diagnostics on one host (uptime, disk, memory, top CPU, "
                "listening ports, users, kernel, dmesg, service status, log tail, packages). "
                "Needs confirmation; no arbitrary commands."
            ),
            keywords_en=["run command", "service status", "disk", "memory", "logs"],
            examples=["看看这台机器的磁盘和内存", "查一下 192.168.8.35 的服务状态"],
            category="配置详情",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, action: str = "", ips: Optional[List[str]] = None,
            service: str = "", path: str = "", lines: int = 0,
            package: str = "", confirm: bool = False, limit: int = 10,
            timeout: int = 20, delay_ms: int = 300, dry_run: bool = False,
            db_path: Optional[str] = None) -> ModuleResult:
        command, err = build_command(action, {
            "service": service, "path": path, "lines": lines, "package": package})
        if command is None:
            return ModuleResult.fail(err, summary=f"命令校验未通过：{err}")

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        with Database(db_file) as db:
            rows = [dict(r) for r in db.conn.execute(
                "SELECT h.ip, c.username, c.protocol, c.port FROM credentials c "
                "JOIN hosts h ON h.id=c.host_id ORDER BY h.ip")]
        rows = [r for r in rows if (r["protocol"] or "ssh").lower() == "ssh"]

        wanted = {str(x).strip() for x in (ips or []) if str(x).strip()}
        for ip in wanted:
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                return ModuleResult.fail(f"IP 格式不正确：{ip}")
        if wanted:
            rows = [r for r in rows if r["ip"] in wanted]

        if not rows:
            return ModuleResult.ok("没有可执行的设备（需要已登记 SSH 凭证）。",
                                   data={"total": 0, "results": [], "command": command})
        targets = rows[:limit]

        if dry_run:
            return ModuleResult.ok(
                f"将在 {len(targets)} 台设备执行 `{command}`（dry-run，未登录）："
                + "、".join(r["ip"] for r in targets),
                data={"total": len(targets), "executed": False, "command": command,
                      "targets": [r["ip"] for r in targets]})

        if not confirm:
            return ModuleResult.fail(
                f"将在 {len(targets)} 台设备执行 `{command}`，需要用户明确同意"
                "（本次未登录任何设备）。", summary="未执行：缺少用户确认。")

        try:
            import paramiko
        except ImportError:
            return ModuleResult.fail("缺少 paramiko 依赖，请 pip install paramiko --target ./.deps")
        import logging
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)

        results: List[Dict[str, Any]] = []
        for idx, row in enumerate(targets):
            if idx:
                time.sleep(max(0, delay_ms) / 1000.0)
            ip = row["ip"]
            started = time.perf_counter()
            with Database(db_file) as db:
                cred = db.get_credential(ip, reveal=True)
                host = db.get_host(ip)
                known = db.host_key_fingerprint(int(host["id"])) if host else None
            if cred is None or cred["secret_type"] != "password":
                results.append({"ip": ip, "status": "skipped",
                                "error": "凭证不可用（仅支持密码认证）"})
                continue

            ssh, conn_err = HostFactsModule._connect(
                paramiko, ip, cred["username"], cred["secret"],
                cred.get("port") or 22, timeout)
            if ssh is None:
                results.append({"ip": ip, "status": "failed", "error": conn_err})
                continue
            try:
                key = ssh.get_transport().get_remote_server_key()
                fp = key.get_fingerprint().hex()
                if known and known["fingerprint"] != fp:
                    results.append({"ip": ip, "status": "failed",
                                    "error": "主机密钥指纹变化，已中止"})
                    continue
                _, stdout, stderr = ssh.exec_command(command, timeout=timeout + 10)
                out = stdout.read().decode("utf-8", "replace")
                err_out = stderr.read().decode("utf-8", "replace").strip()
                results.append({
                    "ip": ip, "status": "ok",
                    "output": out[:MAX_OUTPUT].strip(),
                    "truncated": len(out) > MAX_OUTPUT,
                    "stderr": err_out[:200],
                    "elapsed_ms": int((time.perf_counter() - started) * 1000),
                })
                with Database(db_file) as db:
                    db.remember_host_key(int(host["id"]), key.get_name(), fp)
                    db.record_event(int(host["id"]), None, "exec_run",
                                    f"只读执行 {action}：{command[:60]}")
            except Exception as exc:  # noqa: BLE001
                results.append({"ip": ip, "status": "failed",
                                "error": f"{type(exc).__name__}: {exc}"[:200]})
            finally:
                ssh.close()

        ok = [r for r in results if r["status"] == "ok"]
        failed = [r for r in results if r["status"] == "failed"]
        summary = f"在 {len(results)} 台设备执行 `{command}`：成功 {len(ok)} 台"
        if failed:
            summary += f"，失败 {len(failed)} 台（" + "；".join(
                f"{r['ip']}：{r['error'][:40]}" for r in failed[:3]) + "）"
        summary += "。"
        return ModuleResult.ok(summary, data={
            "action": action, "command": command,
            "total": len(results), "ok": len(ok), "failed": len(failed),
            "results": results,
        })
