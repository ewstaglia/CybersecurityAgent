"""credential_save：登记设备登录凭证。

设计约束（重要）：
1. 凭证与设备基本信息一一对应，存在同一个 SQLite 库里；
2. **只有本模块能写 credentials 表**，扫描/查询类模块不得触碰；
3. 明文只在加密函数内部出现，落库是密文，返回给 agent 的永远是脱敏信息；
4. 用户没给全凭证（IP / 用户名 / 密码或私钥）时必须报错，不允许猜测或留空。
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

_MISSING_IP = "缺少目标设备 IP：请在需求里说明是哪台设备，例如「给 192.168.8.10 存凭证」。"
_MISSING_USER = "缺少用户名：请提供登录该设备的账号，例如 root / administrator。"
_MISSING_SECRET = "缺少凭证内容：请提供登录密码（或私钥）。我不会猜测、也不会用占位符代替真实凭证。"


class CredentialModule:
    name = "credential_save"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="设备凭证登记",
            description=(
                "把某台设备的登录凭证（用户名 + 密码或私钥）加密后，与设备基本信息一起存进资产库，"
                "供后续登录类模块使用。凭证只能通过本模块写入，其他模块不会修改它；"
                "存储为密文，任何查询和回复都只返回脱敏信息。"
                "调用前必须由用户提供目标 IP、用户名、密码或私钥，缺任何一项都必须报错并要求补充。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "目标设备 IP，必须已存在于资产库"},
                    "username": {"type": "string", "description": "登录用户名"},
                    "password": {"type": "string", "description": "登录密码（secret_type=password 时必填）"},
                    "private_key": {"type": "string", "description": "私钥内容（secret_type=key 时必填）"},
                    "secret_type": {"type": "string", "enum": ["password", "key"], "default": "password"},
                    "protocol": {"type": "string", "enum": ["ssh", "rdp", "web", "other"],
                                 "default": "ssh", "description": "凭证用途协议"},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535,
                             "description": "服务端口，缺省按协议推断"},
                    "note": {"type": "string", "description": "备注，如「跳板机账号」"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": ["ip", "username"],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="medium",
            destructive=False,
            tags=["credential", "auth", "secret"],
            keywords=["凭证", "密码", "账号", "凭据", "私钥"],
            title_en="Save device credential",
            description_en=(
                "Stores one credential (SSH / RDP / web) for a host in the local encrypted store; "
                "secrets are never echoed back."
            ),
            keywords_en=["credential", "password", "account", "secret", "private key"],
            examples=["给 192.168.8.10 存一下登录凭证，用户名 root",
                      "把这台设备的 SSH 账号密码存起来"],
            category="凭证与登录",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, ip: str = "", username: str = "", password: str = "",
            private_key: str = "", secret_type: str = "password",
            protocol: str = "ssh", port: Optional[int] = None,
            note: str = "", db_path: Optional[str] = None) -> ModuleResult:
        # 1) 必填项校验：用户没给凭证就必须明确报错
        ip = (ip or "").strip()
        username = (username or "").strip()
        password = (password or "").strip()
        private_key = (private_key or "").strip()

        if not ip:
            return ModuleResult.fail(_MISSING_IP, summary="缺少目标 IP，无法登记凭证。")
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return ModuleResult.fail(f"IP 格式不正确：{ip}")

        if not username:
            return ModuleResult.fail(_MISSING_USER, summary="缺少用户名，无法登记凭证。")

        # 密码/私钥都没给 → 直接报错，不落库
        if not password and not private_key:
            return ModuleResult.fail(_MISSING_SECRET, summary="没有收到凭证内容，未做任何修改。")

        if secret_type not in ("password", "key"):
            secret_type = "password"
        if secret_type == "key" and not private_key:
            return ModuleResult.fail("secret_type=key 但没有提供私钥内容。")
        if secret_type == "password" and not password:
            # 只给了私钥 → 按私钥处理，避免把私钥当密码存
            secret_type = "key"

        secret = private_key if secret_type == "key" else password
        default_port = {"ssh": 22, "rdp": 3389, "web": 443, "other": None}.get(protocol)
        port = int(port) if port else default_port

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        if not db_file.exists():
            return ModuleResult.fail("资产库还不存在，请先执行一次 lan_scan 建立台账。")

        try:
            with Database(db_file) as db:
                info = db.set_credential(ip=ip, username=username, secret=secret,
                                         secret_type=secret_type, protocol=protocol,
                                         port=port, note=note or None)
        except ValueError as exc:
            return ModuleResult.fail(str(exc), summary=f"登记失败：{exc}")
        except Exception as exc:  # noqa: BLE001
            return ModuleResult.fail(f"凭证写入失败：{type(exc).__name__}: {exc}")

        action = "已创建" if info["created"] else "已更新"
        kind = "私钥" if secret_type == "key" else "密码"
        summary = (f"{action} {ip} 的登录凭证：用户 {username}，协议 {protocol}"
                   f"{('/' + str(port)) if port else ''}，{kind}已加密存储（不对外展示）。"
                   f"凭证仅能通过 credential_save 修改。")
        return ModuleResult.ok(summary, data={
            "ip": ip,
            "username": username,
            "protocol": protocol,
            "port": port,
            "secret_type": secret_type,
            "has_secret": True,
            "secret_masked": "******",
            "created": info["created"],
            "created_at": info["created_at"],
            "updated_at": info["updated_at"],
            "storage": "SQLite credentials 表（密文）",
        })
