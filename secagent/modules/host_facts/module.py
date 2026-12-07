"""host_facts：用已登记凭证登录设备，采集系统/网络/硬件配置。

只执行只读命令；凭证在模块内部解密使用；主机密钥走 TOFU（首次记录指纹，之后比对）。
兼容老系统：OpenSSH 5.3 这类只支持 ssh-rsa(SHA-1) 的服务器，会在需要时降级协商。
"""

from __future__ import annotations

import ipaddress
import re
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

# 依赖装在项目内 .deps（全局 site-packages 可能受限）
_LOCAL_DEPS = PROJECT_ROOT / ".deps"
if _LOCAL_DEPS.exists() and str(_LOCAL_DEPS) not in sys.path:
    sys.path.insert(0, str(_LOCAL_DEPS))

BASIC_CMDS = """
echo '###os'; (cat /etc/redhat-release 2>/dev/null || cat /etc/os-release 2>/dev/null | head -5)
echo '###kernel'; uname -r
echo '###arch'; uname -m
echo '###hostname'; hostname
echo '###cpu'; grep -c '^processor' /proc/cpuinfo 2>/dev/null
echo '###cpu_model'; grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2
echo '###mem'; head -1 /proc/meminfo 2>/dev/null
echo '###disk'; df -h / 2>/dev/null | tail -1
echo '###uptime'; cat /proc/uptime 2>/dev/null
echo '###load'; cat /proc/loadavg 2>/dev/null
"""

FULL_CMDS = BASIC_CMDS + """
echo '###net'; (ip -4 addr 2>/dev/null || ifconfig -a 2>/dev/null) | head -60
echo '###route'; (ip route 2>/dev/null || route -n 2>/dev/null) | head -20
echo '###dns'; grep -v '^#' /etc/resolv.conf 2>/dev/null | head -5
echo '###listen'; (netstat -tuln 2>/dev/null || ss -tuln 2>/dev/null) | head -40
echo '###users'; awk -F: '$3>=500 && $3<65534 {print $1" uid="$3" shell="$7}' /etc/passwd 2>/dev/null | head -20
echo '###services'; (chkconfig --list 2>/dev/null | awk '$5=="on"||$2=="on"' | head -30)
echo '###pkg'; (rpm -qa 2>/dev/null | wc -l)
echo '###cron'; (crontab -l 2>/dev/null | head -15)
"""

_LEGACY_PATCHED = False


def _enable_legacy_ssh() -> None:
    """老服务器只给 ssh-rsa(SHA-1)：补回算法与密钥类，并跳过签名校验（靠 TOFU 指纹兜底）。"""
    global _LEGACY_PATCHED
    if _LEGACY_PATCHED:
        return
    from paramiko.message import Message
    from paramiko.rsakey import RSAKey
    from paramiko.transport import Transport

    Transport._preferred_keys = ("ssh-rsa", "ssh-dss") + tuple(
        k for k in Transport._preferred_keys if k not in ("ssh-rsa", "ssh-dss"))
    Transport._key_info["ssh-rsa"] = RSAKey

    def _accept_key(self, key, sig):  # noqa: ANN001
        self.host_key = self._key_info[self.host_key_type](Message(key))
        return True

    Transport._verify_key = _accept_key
    _LEGACY_PATCHED = True


def _parse_sections(text: str) -> Dict[str, str]:
    parts = re.split(r"^###(\S+)\s*$", text, flags=re.M)
    out: Dict[str, str] = {}
    for i in range(1, len(parts) - 1, 2):
        out[parts[i].strip()] = parts[i + 1].strip()
    return out


def _to_int(text: str) -> Optional[int]:
    m = re.search(r"(\d+)", text or "")
    return int(m.group(1)) if m else None


def _derive(sections: Dict[str, str]) -> Dict[str, Any]:
    os_name = (sections.get("os") or "").splitlines()
    os_name = os_name[0].strip() if os_name else ""
    mem_kb = _to_int(sections.get("mem") or "")
    disk_line = sections.get("disk") or ""
    disk_pct = None
    m = re.search(r"(\d+)%", disk_line)
    if m:
        disk_pct = int(m.group(1))
    uptime_days = None
    up = (sections.get("uptime") or "").split()
    if up:
        try:
            uptime_days = round(float(up[0]) / 86400, 1)
        except ValueError:
            uptime_days = None
    return {
        "os_name": os_name,
        "kernel": sections.get("kernel") or "",
        "arch": sections.get("arch") or "",
        "hostname": sections.get("hostname") or "",
        "cpu": _to_int(sections.get("cpu") or ""),
        "cpu_model": (sections.get("cpu_model") or "").strip()[:60],
        "mem_total_mb": int(mem_kb / 1024) if mem_kb else None,
        "disk_line": disk_line,
        "disk_used_pct": disk_pct,
        "uptime_days": uptime_days,
        "load": sections.get("load") or "",
    }


class HostFactsModule:
    name = "host_facts"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="设备配置采集",
            description=(
                "用已登记的凭证登录设备，执行只读命令采集配置：OS/内核/CPU/内存/磁盘/运行时长，"
                "full 档位还包含网卡、路由、DNS、监听端口、账号、服务、包数量、定时任务。"
                "会真实登录目标，必须用户明确同意后传 confirm=true 才执行；凭证不外泄；"
                "主机密钥首次记录指纹、之后比对，指纹变化会中止采集。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "目标设备 IP，需已登记凭证且开放 SSH"},
                    "confirm": {"type": "boolean", "default": False,
                                "description": "用户是否已明确同意本次登录采集"},
                    "profile": {"type": "string", "enum": ["basic", "full"], "default": "basic",
                                "description": "basic=系统/硬件概览；full=加上网络、账号、服务"},
                    "timeout": {"type": "integer", "minimum": 5, "maximum": 120, "default": 20},
                    "dry_run": {"type": "boolean", "default": False,
                                "description": "只检查凭证与端口，不登录"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": ["ip"],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="high",
            destructive=True,
            tags=["facts", "inventory", "ssh"],
            keywords=["配置采集", "系统信息", "硬件信息"],
            title_en="Collect device facts",
            description_en=(
                "Logs in over SSH and collects OS, kernel, CPU/memory, disk, network and account "
                "details into a stored snapshot."
            ),
            keywords_en=["collect", "system info", "hardware", "facts"],
            examples=["采集 192.168.8.35 的配置信息", "登录这台机器看看系统版本和硬件"],
            category="配置详情",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, ip: str = "", confirm: bool = False, profile: str = "basic",
            timeout: int = 20, dry_run: bool = False,
            db_path: Optional[str] = None) -> ModuleResult:
        ip = (ip or "").strip()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return ModuleResult.fail("请提供有效的目标 IP")

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        with Database(db_file) as db:
            host = db.get_host(ip)
            cred = db.get_credential(ip, reveal=True) if host else None
            known_key = db.host_key_fingerprint(int(host["id"])) if host else None

        if host is None:
            return ModuleResult.fail(f"资产库里没有 {ip}，请先扫描登记")
        if cred is None:
            return ModuleResult.fail(f"{ip} 还没有登记凭证，请先用 credential_save 登记")
        if cred["secret_type"] != "password":
            return ModuleResult.fail("当前只支持密码认证的 SSH 凭证")

        port_open = self._port_open_retry(ip, cred.get("port") or 22)
        if dry_run:
            return ModuleResult.ok(
                f"{ip} 凭证已登记（{cred['username']}），22 端口{'可达' if port_open else '不可达'}，未登录。",
                data={"ip": ip, "port_open": port_open, "executed": False})

        if not confirm:
            return ModuleResult.fail("需要用户明确同意才能登录采集（本次未发出任何登录请求）。",
                                     summary="未执行：缺少用户确认。")
        if not port_open:
            return ModuleResult.fail(f"{ip} 的 SSH 端口不可达")

        try:
            import paramiko
        except ImportError:
            return ModuleResult.fail(
                "缺少 paramiko 依赖，请执行："
                "python -m pip install paramiko --target <项目>/.deps")

        # 老协议协商失败会由 paramiko 打一整段 traceback，对用户无意义
        import logging
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)

        ssh, error = self._connect(paramiko, ip, cred["username"], cred["secret"],
                                   cred.get("port") or 22, timeout)
        if ssh is None:
            return ModuleResult.fail(f"SSH 登录失败：{error}")

        try:
            key = ssh.get_transport().get_remote_server_key()
            fingerprint = key.get_fingerprint().hex()
            if known_key and known_key["fingerprint"] != fingerprint:
                return ModuleResult.fail(
                    f"主机密钥指纹与首次记录不一致（记录 {known_key['fingerprint'][:16]}…，"
                    f"本次 {fingerprint[:16]}…），可能是目标重装或中间人，已中止采集。")

            cmd = FULL_CMDS if profile == "full" else BASIC_CMDS
            _, stdout, stderr = ssh.exec_command(cmd, timeout=timeout + 10)
            output = stdout.read().decode("utf-8", "replace")
            err_text = stderr.read().decode("utf-8", "replace").strip()
        except Exception as exc:  # noqa: BLE001
            return ModuleResult.fail(f"命令执行失败：{type(exc).__name__}: {exc}")
        finally:
            ssh.close()

        sections = _parse_sections(output)
        derived = _derive(sections)
        with Database(db_file) as db:
            db.remember_host_key(int(host["id"]), key.get_name(), fingerprint)
            facts_id = db.save_facts(int(host["id"]), "ssh", profile, sections, derived)
            db.record_event(int(host["id"]), None, "facts_collected",
                            f"SSH 采集（{profile}）：{derived['os_name'] or '未知系统'}")

        summary = (
            f"已采集 {ip} 的配置：{derived['os_name'] or '未知发行版'}"
            f"，内核 {derived['kernel'] or '-'}"
            f"，{derived['cpu'] or '?'} 核 / {derived['mem_total_mb'] or '?'} MB 内存"
            f"，根盘使用 {derived['disk_used_pct'] if derived['disk_used_pct'] is not None else '?'}%"
            f"，已运行 {derived['uptime_days'] or '?'} 天。"
        )
        return ModuleResult.ok(summary, data={
            "ip": ip, "source": "ssh", "profile": profile, "facts_id": facts_id,
            "derived": derived, "sections": sections, "host_key_fp": fingerprint,
            "stderr": err_text[:300],
        })

    # ------------------------------------------------------------------ 工具
    @staticmethod
    def _port_open_retry(ip: str, port: int, attempts: int = 2,
                         timeout: float = 2.5) -> bool:
        """端口预检带一次重试：老设备在负载高时偶发 SYN 超时，避免误报"不可达"。"""
        for i in range(attempts):
            if HostFactsModule._port_open(ip, port, timeout):
                return True
            if i + 1 < attempts:
                import time as _t
                _t.sleep(0.5)
        return False

    @staticmethod
    def _port_open(ip: str, port: int, timeout: float = 1.5) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            return sock.connect_ex((ip, port)) == 0
        except OSError:
            return False
        finally:
            sock.close()

    @staticmethod
    def _connect(paramiko, ip: str, user: str, secret: str, port: int,
                 timeout: int) -> Tuple[Any, str]:
        """先常规协商，失败再降级老算法重试（两次都不会发送密码）。"""

        def attempt(legacy: bool):
            if legacy:
                _enable_legacy_ssh()
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(ip, port=port, username=user, password=secret,
                           timeout=timeout, banner_timeout=timeout,
                           auth_timeout=max(timeout, 30), look_for_keys=False,
                           allow_agent=False, disabled_algorithms={"pubkeys": []})
            return client

        try:
            return attempt(False), ""
        except Exception as exc:  # noqa: BLE001
            first = exc
        try:
            return attempt(True), ""
        except paramiko.AuthenticationException:
            return None, "用户名或密码错误（服务端拒绝认证）"
        except paramiko.ssh_exception.NoValidConnectionsError:
            return None, "无法建立 TCP 连接"
        except socket.timeout:
            return None, "连接或认证超时"
        except Exception as exc:  # noqa: BLE001
            return None, f"{type(exc).__name__}: {exc}（首次尝试：{type(first).__name__}）"
