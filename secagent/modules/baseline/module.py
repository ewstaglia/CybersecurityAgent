"""config_baseline：用凭证登录后做配置基线检查（只读）。

和"漏洞扫描"的区别：这里给的是**确定的配置问题**（root 直登、空密码账号、
防火墙未启用、数据库对 0.0.0.0 暴露…），不依赖版本号猜测，也不需要 CVE 库。

复用 host_facts 的 SSH 通道（含 OpenSSH 5.3 降级协商与主机密钥 TOFU）。
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database
from ..host_facts.module import HostFactsModule, _parse_sections

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_TEXT = {"critical": "严重", "high": "高", "medium": "中", "low": "低", "info": "提示"}

# 只读检查脚本：全部是读取，不修改任何配置
CHECK_SCRIPT = r"""
echo '###ssh'; grep -Ei '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|Port)' /etc/ssh/sshd_config 2>/dev/null
echo '###empty_pw'; awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null
echo '###uid0'; awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null
echo '###sudo'; grep -RhE 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -10
echo '###suid'; _suid=$(timeout 45 find / -xdev -perm -4000 -type f 2>/dev/null); _rc=$?; printf '%s\n' "$_suid" | head -25; echo "count=$(printf '%s\n' "$_suid" | grep -c .)"; echo "rc=$_rc"
echo '###fw'; echo "rules=$(iptables -L -n 2>/dev/null | wc -l)"; systemctl is-active firewalld 2>/dev/null; ufw status 2>/dev/null | head -1
echo '###selinux'; getenforce 2>/dev/null
echo '###pwp'; grep -E '^(PASS_MAX_DAYS|PASS_MIN_LEN)' /etc/login.defs 2>/dev/null
echo '###kernel'; rpm -q --last kernel 2>/dev/null | head -2
echo '###os'; cat /etc/redhat-release 2>/dev/null
echo '###listen'; (netstat -tuln 2>/dev/null || ss -tuln 2>/dev/null) | grep -E ':(1521|3306|5432|6379|9200|27017|11211|1433)[[:space:]]' | head -20
"""

DB_PORTS = {"1521": "Oracle", "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis",
            "9200": "Elasticsearch", "27017": "MongoDB", "11211": "Memcached", "1433": "MSSQL"}

EOL_YEARS = {5: 2017, 6: 2020, 7: 2024}


def _finding(fid: str, title: str, severity: str, status: str,
             evidence: str, advice: str) -> Dict[str, str]:
    return {"id": fid, "title": title, "severity": severity, "status": status,
            "evidence": evidence.strip()[:300], "advice": advice}


def evaluate(sections: Dict[str, str]) -> List[Dict[str, str]]:
    """把采集到的原始片段判成问题清单。纯函数，便于单测。"""
    out: List[Dict[str, str]] = []

    # 1) SSH 配置
    ssh_conf: Dict[str, str] = {}
    for line in (sections.get("ssh") or "").splitlines():
        m = re.match(r"\s*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)\s+(\S+)", line, re.I)
        if m:
            ssh_conf[m.group(1).lower()] = m.group(2).lower()
    root_login = ssh_conf.get("permitrootlogin", "yes")  # OpenSSH 旧版默认 yes
    if root_login in ("yes", "prohibit-password", "without-password"):
        out.append(_finding("ssh_root_login", "允许 root 直接登录 SSH", "high", "fail",
                            f"PermitRootLogin {root_login}",
                            "改为 PermitRootLogin no，用普通账号 + sudo 提权"))
    else:
        out.append(_finding("ssh_root_login", "已禁止 root 直接登录 SSH", "high", "pass",
                            f"PermitRootLogin {root_login}", "保持"))
    if ssh_conf.get("passwordauthentication", "yes") == "yes":
        out.append(_finding("ssh_password_auth", "SSH 允许密码认证", "medium", "fail",
                            "PasswordAuthentication yes",
                            "改用密钥认证，并配合 fail2ban 限制爆破"))
    if ssh_conf.get("permitemptypasswords", "no") == "yes":
        out.append(_finding("ssh_empty_pw", "SSH 允许空密码登录", "critical", "fail",
                            "PermitEmptyPasswords yes", "立即关闭该选项"))

    # 2) 空密码账号
    empties = [x for x in (sections.get("empty_pw") or "").splitlines() if x.strip()]
    if empties:
        out.append(_finding("empty_password_accounts", "存在空密码账号", "critical", "fail",
                            "、".join(empties[:10]), "立即设置强密码或锁定账号"))
    else:
        out.append(_finding("empty_password_accounts", "无空密码账号", "critical", "pass",
                            "-", "保持"))

    # 3) UID=0 账号
    uid0 = [x for x in (sections.get("uid0") or "").splitlines() if x.strip()]
    if len(uid0) > 1:
        out.append(_finding("uid0_accounts", "存在多个 UID=0 账号", "critical", "fail",
                            "、".join(uid0), "核查非 root 的 UID=0 账号，确认后删除或改 UID"))
    else:
        out.append(_finding("uid0_accounts", "UID=0 账号正常（仅 root）", "critical", "pass",
                            "、".join(uid0) or "-", "保持"))

    # 4) sudo NOPASSWD
    nopasswd = [x for x in (sections.get("sudo") or "").splitlines() if "NOPASSWD" in x]
    if nopasswd:
        out.append(_finding("sudo_nopasswd", "存在免密 sudo 配置", "high", "fail",
                            nopasswd[0][:200], "移除不必要的 NOPASSWD，或限定到具体命令"))

    # 5) 防火墙
    fw_raw = sections.get("fw") or ""
    m = re.search(r"rules=(\d+)", fw_raw)
    rules = int(m.group(1)) if m else 0
    fw_lines = [ln.strip().lower() for ln in fw_raw.splitlines() if ln.strip()]
    # 注意："inactive" 里包含 "active"，必须整行比较
    firewalld = "active" in fw_lines
    ufw = any(ln.startswith("status: active") for ln in fw_lines)
    if rules <= 5 and not firewalld and not ufw:
        out.append(_finding("firewall_disabled", "未启用主机防火墙", "high", "fail",
                            f"iptables 规则行数 {rules}，firewalld/ufw 均未启用",
                            "启用 firewalld 或 iptables 并只放行必要端口"))
    else:
        out.append(_finding("firewall_disabled", "已启用主机防火墙", "high", "pass",
                            f"iptables 规则行数 {rules}", "保持"))

    # 6) 数据库端口对外暴露
    exposed: List[str] = []
    for line in (sections.get("listen") or "").splitlines():
        for port, name in DB_PORTS.items():
            if re.search(rf":{port}\s", line) and re.match(r".*(0\.0\.0\.0|\*|::|\[::\])", line):
                exposed.append(f"{name}({port})")
    if exposed:
        out.append(_finding("db_exposed", "数据库/缓存端口对所有地址开放", "high", "fail",
                            "、".join(sorted(set(exposed))), "绑定到内网地址，或用防火墙限制来源"))

    # 7) 系统 EOL
    os_text = (sections.get("os") or "").strip()
    m = re.search(r"release\s+(\d+)", os_text)
    if m and int(m.group(1)) <= 7 and "centos" in os_text.lower():
        major = int(m.group(1))
        eol = EOL_YEARS.get(major)
        out.append(_finding("os_eol", "操作系统已停止维护", "high", "fail",
                            f"{os_text}（官方支持于 {eol} 年结束）",
                            "规划升级或迁移到仍受支持的发行版"))
    else:
        out.append(_finding("os_eol", "操作系统仍在支持周期内或未识别", "info", "pass",
                            os_text or "未知", "确认发行版支持周期"))

    # 8) SELinux
    selinux = (sections.get("selinux") or "").strip()
    if selinux.lower() not in ("enforcing",):
        out.append(_finding("selinux", "SELinux 未处于 enforcing", "medium", "warn",
                            selinux or "未安装/未启用", "评估后开启 enforcing，或用其他强制访问控制"))

    # 9) 密码策略
    pwp = sections.get("pwp") or ""
    max_days = _kv(pwp, "PASS_MAX_DAYS")
    min_len = _kv(pwp, "PASS_MIN_LEN")
    problems = []
    if max_days is None or max_days > 90:
        problems.append(f"PASS_MAX_DAYS={max_days or '未设置'}")
    if min_len is None or min_len < 8:
        problems.append(f"PASS_MIN_LEN={min_len or '未设置'}")
    if problems:
        out.append(_finding("password_policy", "密码策略过弱", "medium", "fail",
                            "，".join(problems), "设置 PASS_MAX_DAYS<=90、PASS_MIN_LEN>=8"))
    else:
        out.append(_finding("password_policy", "密码策略符合基本要求", "medium", "pass",
                            f"PASS_MAX_DAYS={max_days}, PASS_MIN_LEN={min_len}", "保持"))

    # 10) 内核补丁时效
    kernel_line = ((sections.get("kernel") or "").splitlines() or [""])[0]
    days = _kernel_age_days(kernel_line)
    if days is not None and days > 365:
        out.append(_finding("kernel_outdated", "内核补丁超过一年未更新", "medium", "fail",
                            f"{kernel_line.strip()[:120]}（约 {days} 天前安装）",
                            "安排维护窗口更新内核并重启"))
    elif days is not None:
        out.append(_finding("kernel_outdated", "内核补丁较新", "medium", "pass",
                            f"约 {days} 天前安装", "保持"))
    else:
        out.append(_finding("kernel_outdated", "未能判断内核更新时间", "info", "info",
                            kernel_line.strip()[:120] or "（rpm 不可用）",
                            "确认系统包管理器可用（rpm/dpkg）"))

    # 11) SUID 文件清单（只做提示；超时要单独标注，不能报成 0 个）
    suid_raw = sections.get("suid") or ""
    m = re.search(r"rc=(\d+)", suid_raw)
    rc = int(m.group(1)) if m else None
    m = re.search(r"count=(\d+)", suid_raw)
    total = int(m.group(1)) if m else None
    suid_lines = [x for x in suid_raw.splitlines()
                  if x.startswith("/")]
    if total is None:
        total = len(suid_lines)
    if rc == 124:
        out.append(_finding("suid_files", "SUID 文件检查超时，未完成", "info", "info",
                            "find / 在 45 秒内未跑完（磁盘较慢）", "可在维护窗口手工执行 find 排查"))
    else:
        out.append(_finding("suid_files", "SUID 文件清单", "info", "info",
                            f"共 {total} 个（样例：{'、'.join(suid_lines[:5])}）",
                            "定期核查 SUID 文件，删除不必要的"))

    return out


def _kv(text: str, key: str) -> Optional[int]:
    m = re.search(rf"^{key}\s+(\d+)", text, re.M)
    return int(m.group(1)) if m else None


def _kernel_age_days(line: str) -> Optional[int]:
    """兼容 rpm --last 的两种日期格式（Thu 22 Nov 2018 / Thu Nov 22 2018）。"""
    line = line or ""
    patterns = [
        (r"(\w{3}\s+\d{1,2}\s+\w{3}\s+\d{4}\s+\d{1,2}:\d{2}:\d{2}\s*(?:AM|PM)?)",
         "%a %d %b %Y %I:%M:%S %p"),
        (r"(\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})",
         "%a %b %d %H:%M:%S %Y"),
    ]
    for pattern, fmt in patterns:
        m = re.search(pattern, line, re.I)
        if not m:
            continue
        try:
            when = datetime.strptime(m.group(1), fmt)
        except ValueError:
            continue
        return (datetime.now() - when).days
    return None


def summarize(findings: List[Dict[str, str]]) -> Dict[str, Any]:
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        if f["status"] in ("fail", "warn"):
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    fails = [f for f in findings if f["status"] in ("fail", "warn")]
    fails.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return {"counts": counts, "top": fails[:3], "total_fail": len(fails)}


class ConfigBaselineModule:
    name = "config_baseline"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="配置基线检查",
            description=(
                "用已登记凭证登录设备，做只读的配置安全检查：root 直登、空密码账号、"
                "UID=0 账号、免密 sudo、防火墙、数据库端口暴露、系统 EOL、SELinux、"
                "密码策略、内核补丁时效、SUID 文件。给出确定的问题项与修复建议，"
                "不做版本号推测、也不做 PoC 验证。会真实登录，必须用户确认后传 confirm=true。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "目标设备 IP，需已登记 SSH 凭证"},
                    "confirm": {"type": "boolean", "default": False,
                                "description": "用户是否已明确同意本次登录检查"},
                    "timeout": {"type": "integer", "minimum": 5, "maximum": 120, "default": 30},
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
            tags=["security", "baseline", "audit", "ssh"],
            keywords=["基线", "安全配置", "配置审计", "合规", "加固"],
            title_en="Config baseline check",
            description_en=(
                "Runs 11 read-only security checks (root login, passwordless sudo, firewall, DB "
                "exposure, OS EOL, password policy, SELinux, kernel age, SUID...) and grades findings."
            ),
            keywords_en=["baseline", "security config", "audit", "hardening", "compliance"],
            examples=["给 192.168.8.35 做一次配置基线检查", "这台机器有哪些安全配置问题"],
            category="安全评估",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    def run(self, ip: str = "", confirm: bool = False, timeout: int = 30,
            dry_run: bool = False, db_path: Optional[str] = None) -> ModuleResult:
        ip = (ip or "").strip()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return ModuleResult.fail("请提供有效的目标 IP")

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        with Database(db_file) as db:
            host = db.get_host(ip)
            cred = db.get_credential(ip, reveal=True) if host else None
            known = db.host_key_fingerprint(int(host["id"])) if host else None

        if host is None:
            return ModuleResult.fail(f"资产库里没有 {ip}，请先扫描登记")
        if cred is None:
            return ModuleResult.fail(f"{ip} 还没有登记凭证，请先用 credential_save 登记")
        if cred["secret_type"] != "password":
            return ModuleResult.fail("当前只支持密码认证的 SSH 凭证")

        port = cred.get("port") or 22
        port_open = HostFactsModule._port_open_retry(ip, port)
        if dry_run:
            return ModuleResult.ok(
                f"{ip} 凭证已登记（{cred['username']}），{port} 端口"
                f"{'可达' if port_open else '不可达'}，未登录。",
                data={"ip": ip, "port_open": port_open, "executed": False})
        if not confirm:
            return ModuleResult.fail("需要用户明确同意才能登录做检查（本次未发出登录请求）。",
                                     summary="未执行：缺少用户确认。")
        if not port_open:
            return ModuleResult.fail(f"{ip} 的 SSH 端口不可达")

        try:
            import paramiko
        except ImportError:
            return ModuleResult.fail("缺少 paramiko 依赖，请 pip install paramiko --target ./.deps")
        import logging
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)

        ssh, err = HostFactsModule._connect(paramiko, ip, cred["username"], cred["secret"],
                                            port, timeout)
        if ssh is None:
            return ModuleResult.fail(f"SSH 登录失败：{err}")

        try:
            key = ssh.get_transport().get_remote_server_key()
            fp = key.get_fingerprint().hex()
            if known and known["fingerprint"] != fp:
                return ModuleResult.fail(
                    f"主机密钥指纹不一致（记录 {known['fingerprint'][:16]}…，"
                    f"本次 {fp[:16]}…），已中止检查。")
            _, stdout, _ = ssh.exec_command(CHECK_SCRIPT, timeout=timeout + 20)
            output = stdout.read().decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            return ModuleResult.fail(f"检查命令执行失败：{type(exc).__name__}: {exc}")
        finally:
            ssh.close()

        sections = _parse_sections(output)
        findings = evaluate(sections)
        stats = summarize(findings)

        with Database(db_file) as db:
            db.remember_host_key(int(host["id"]), key.get_name(), fp)
            run_id = db.save_baseline(int(host["id"]), sections.get("os", "").strip(),
                                      findings, stats["counts"])
            db.record_event(int(host["id"]), None, "baseline_run",
                            f"基线检查：严重 {stats['counts']['critical']} / "
                            f"高 {stats['counts']['high']} / 中 {stats['counts']['medium']}")

        top = "；".join(f"[{SEVERITY_TEXT[f['severity']]}] {f['title']}" for f in stats["top"])
        summary = (f"{ip} 基线检查完成：严重 {stats['counts']['critical']}、"
                   f"高 {stats['counts']['high']}、中 {stats['counts']['medium']}、"
                   f"低 {stats['counts']['low']}。")
        if top:
            summary += f"优先处理：{top}。"

        return ModuleResult.ok(summary, data={
            "ip": ip, "run_id": run_id,
            "counts": stats["counts"], "total_fail": stats["total_fail"],
            "findings": findings, "sections": sections, "host_key_fp": fp,
        })
