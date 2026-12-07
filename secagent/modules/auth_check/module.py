"""host_auth_check：用已登记的凭证做一次登录校验（SMB）。

约束：
1. 凭证只在模块内部解密使用，**绝不写进返回值、日志或模型上下文**；
2. 必须用户显式同意（confirm=true）才执行，默认拒绝；
3. 只做一次认证尝试，不重试、不爆破——避免触发账户锁定；
4. 只做校验与只读枚举（列共享），不修改目标；
5. 每次尝试都写 host_events，成功失败都留痕。
"""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

_CREATE_NO_WINDOW = 0x08000000 if __import__("os").name == "nt" else 0

# Windows 系统错误码 → 人话
CODE_MEANING = {
    5: "认证已通过但权限不足，或被目标策略拒绝",
    53: "找不到网络路径（SMB 不可达）",
    67: "找不到网络名（目标可能禁用了 IPC$）",
    1219: "凭据冲突（本机已用其他账号连过该目标，需先断开）",
    1231: "网络位置不可达",
    1311: "没有可用的登录服务器",
    1326: "用户名或密码错误",
    1327: "账户限制（如仅允许空密码登录）",
    1909: "账户已被锁定",
}


def _decode(raw: bytes) -> str:
    for enc in ("gbk", "cp936", "utf-8", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _port_open(ip: str, port: int, timeout: float = 0.8) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def _run(cmd: List[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, timeout=timeout,
                          creationflags=_CREATE_NO_WINDOW)


def _parse_error_code(text: str) -> Optional[int]:
    m = re.search(r"(?:系统发生|System error)\s*(\d+)", text, re.I)
    if m:
        return int(m.group(1))
    for code in sorted(CODE_MEANING, key=lambda c: -c):
        if re.search(rf"\b{code}\b", text) and ("错误" in text or "error" in text.lower()):
            return code
    return None


def _parse_shares(text: str) -> List[str]:
    shares: List[str] = []
    for line in text.splitlines():
        m = re.match(r"\s*(\S+)\s+(Disk|磁盘|打印机|Print|IPC)\b", line, re.I)
        if m:
            name = m.group(1)
            if name.lower().startswith("\\\\"):
                name = name.rsplit("\\", 1)[-1]
            if name not in shares:
                shares.append(name)
    return shares


class HostAuthCheckModule:
    name = "host_auth_check"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="凭证登录校验",
            description=(
                "用资产库里已登记的凭证，对目标设备做一次真实的登录校验（当前支持 SMB），"
                "并可只读列出共享目录。只尝试一次、不重试，凭证不外泄。"
                "执行会真实登录目标，属于敏感操作：必须用户明确同意后才能传 confirm=true 调用。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "目标设备 IP，需已登记凭证"},
                    "confirm": {"type": "boolean", "default": False,
                                "description": "用户是否已明确同意本次登录（必须为 true 才执行）"},
                    "check": {"type": "string", "enum": ["auth", "shares"], "default": "auth",
                              "description": "auth=只验证密码；shares=验证并列出共享"},
                    "timeout": {"type": "integer", "minimum": 3, "maximum": 60, "default": 15},
                    "dry_run": {"type": "boolean", "default": False,
                                "description": "只做通道与凭证存在性检查，不实际登录"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": ["ip"],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="high",
            destructive=True,
            tags=["auth", "login", "smb"],
            keywords=["登录校验", "验证密码", "账号可用"],
            title_en="Credential login check",
            description_en=(
                "Validates a saved credential against one host over SMB. Needs confirmation; maps "
                "common error codes and reports undetermined when the port is unreachable."
            ),
            keywords_en=["login check", "verify password", "account"],
            examples=["验证一下 192.168.8.128 的凭证能不能登录",
                      "用登记的凭证登进去看看"],
            category="凭证与登录",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, ip: str = "", confirm: bool = False, check: str = "auth",
            timeout: int = 15, dry_run: bool = False,
            db_path: Optional[str] = None) -> ModuleResult:
        ip = (ip or "").strip()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return ModuleResult.fail("请提供有效的目标 IP")

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        if not db_file.exists():
            return ModuleResult.fail("资产库不存在，请先扫描登记资产")

        with Database(db_file) as db:
            cred = db.get_credential(ip, reveal=True)
            host = db.get_host(ip)
        if host is None:
            return ModuleResult.fail(f"资产库里没有 {ip}，请先扫描或手动登记")
        if cred is None:
            return ModuleResult.fail(f"{ip} 还没有登记凭证，请先用 credential_save 登记")

        # 通道探测（不涉及认证）
        channels = {"smb": _port_open(ip, 445), "ssh": _port_open(ip, 22),
                    "winrm": _port_open(ip, 5985), "rdp": _port_open(ip, 3389)}
        available = [c for c, ok in channels.items() if ok]

        if dry_run:
            return ModuleResult.ok(
                f"{ip} 通道探测：{'、'.join(available) or '无可用登录通道'}；"
                f"已登记凭证（{cred['username']}/{cred['protocol']}），未执行登录。",
                data={"ip": ip, "channels": channels, "available": available,
                      "username": cred["username"], "executed": False})

        if not confirm:
            return ModuleResult.fail(
                "需要用户明确同意才能登录目标设备。请确认后由 agent 传 confirm=true 重试"
                "（本次未发出任何认证请求）。",
                summary="未执行：缺少用户确认。")

        if not channels["smb"]:
            return ModuleResult.fail(
                f"{ip} 的 445/SMB 未开放，当前模块只支持 SMB 校验"
                f"（探测到：{'、'.join(available) or '无'}）。RDP 无法用于信息采集。")

        started = time.perf_counter()
        user, secret = cred["username"], cred["secret"]
        unc = f"\\\\{ip}\\IPC$"
        outcome = {"authenticated": False, "detail": "", "code": None, "shares": []}

        try:
            proc = _run(["net", "use", unc, f"/user:{user}", secret], timeout)
            out = _decode(proc.stdout + proc.stderr)
            if proc.returncode == 0:
                outcome["authenticated"] = True
                outcome["detail"] = "SMB 认证成功"
                if check == "shares":
                    try:
                        view = _run(["net", "view", f"\\\\{ip}"], timeout)
                        outcome["shares"] = _parse_shares(_decode(view.stdout + view.stderr))
                    except Exception as exc:  # noqa: BLE001
                        outcome["detail"] += f"；共享枚举失败：{exc}"
            else:
                code = _parse_error_code(out)
                outcome["code"] = code
                outcome["detail"] = CODE_MEANING.get(code or 0, "认证失败（未识别的错误）")
        except subprocess.TimeoutExpired:
            outcome["detail"] = "登录尝试超时：目标无响应，或本机/网络策略拦截了 SMB 流量"
        finally:
            try:
                _run(["net", "use", unc, "/delete", "/y"], 8)
            except Exception:  # noqa: BLE001
                pass

        elapsed = int((time.perf_counter() - started) * 1000)
        event = "auth_ok" if outcome["authenticated"] else "auth_fail"
        with Database(db_file) as db:
            db.record_event(int(host["id"]), None, event,
                            f"{user} via SMB：{outcome['detail']}")

        if outcome["authenticated"]:
            summary = (f"{ip} 凭证验证通过（SMB，用户 {user}）。"
                       + (f" 共享目录：{'、'.join(outcome['shares']) or '无'}" if check == "shares" else ""))
            return ModuleResult.ok(summary, duration_ms=elapsed, data={
                "ip": ip, "channel": "smb", "authenticated": True,
                "username": user, "shares": outcome["shares"],
                "detail": outcome["detail"], "elapsed_ms": elapsed,
            })

        return ModuleResult.fail(
            f"凭证验证失败：{outcome['detail']}"
            + (f"（错误码 {outcome['code']}）" if outcome["code"] else "")
            + ("" if outcome["code"] else "；注意：超时/无响应不等于密码错误"),
            summary=f"{ip} 登录失败：{outcome['detail']}",
            duration_ms=elapsed)
