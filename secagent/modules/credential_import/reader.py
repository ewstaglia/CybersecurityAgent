"""凭证表格读取：xlsx / csv → 表头 + 数据行 + 列映射。

只负责「把表格变成结构化数据」：不碰数据库、不打印明文密码、不做任何登录。
列名尽量自动识别（IP / 用户名 / 密码 / 端口 / 认证方式 / 备注），认不出来就让调用方显式指定列。
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# 列名别名。比较前会转小写并去掉空格、下划线、连字符、冒号
ALIASES: Dict[str, List[str]] = {
    "ip": ["ip", "ip地址", "ipaddress", "ipaddress", "地址", "主机ip", "设备ip",
           "设备地址", "管理ip", "address", "hostip", "ip_address"],
    "username": ["用户名", "用户", "账号", "账户", "登录名", "登录用户", "登录账号",
                 "user", "username", "user_name", "userid", "login", "account", "ssh账号"],
    "secret": ["密码", "口令", "password", "passwd", "pwd", "pass", "secret",
               "私钥", "密钥", "private_key", "privatekey", "key", "密码或私钥"],
    "port": ["端口", "port", "ssh端口", "服务端口", "连接端口"],
    "protocol": ["协议", "protocol", "认证方式", "认证类型", "类型", "连接方式",
                 "auth", "auth_type", "secret_type"],
    "note": ["备注", "说明", "描述", "note", "remark", "comment"],
}

DEFAULT_PORTS = {"ssh": 22, "rdp": 3389, "web": 443}
_MAX_ROWS = 5000


@dataclass
class Table:
    """一张读进来的表。header_row 是表头所在行号（1 基），用于报错时指到具体行。"""

    headers: List[str]
    rows: List[List[str]]
    header_row: int = 1
    sheet: str = ""


# ------------------------------------------------------------------ 基础工具
def _norm(value: Any) -> str:
    text = str(value or "").strip().lower()
    return re.sub(r"[\s_\-:：/]+", "", text)


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _trim(grid: List[List[str]]) -> List[List[str]]:
    """去掉首尾的全空行、每行尾部的空单元格。"""
    rows = [[_cell(v) for v in row] for row in grid]
    rows = [r for r in rows if any(r)]
    if rows:
        width = max((max((i + 1 for i, c in enumerate(r) if c), default=0)) for r in rows)
        rows = [r[:width] + [""] * (width - len(r[:width])) for r in rows]
    return rows


def _looks_like_key(secret: str) -> bool:
    return secret.lstrip().startswith("-----BEGIN")


# --------------------------------------------------------------------- 读文件
def _read_csv(path: Path) -> List[List[str]]:
    raw = path.read_bytes()
    text = ""
    for enc in ("utf-8-sig", "utf-8", "gbk"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if not text:
        text = raw.decode("utf-8", errors="replace")

    try:
        dialect: Any = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    return [[_cell(v) for v in row] for row in csv.reader(io.StringIO(text), dialect)]


def _read_xlsx(path: Path, sheet: str = "") -> Tuple[List[List[str]], str]:
    from openpyxl import load_workbook

    wb = load_workbook(path, read_only=True, data_only=True)
    try:
        if sheet:
            if sheet not in wb.sheetnames:
                raise ValueError(f"表格里没有名为 {sheet} 的工作表，现有：{'、'.join(wb.sheetnames)}")
            ws = wb[sheet]
        else:
            ws = wb.active
        grid = [[_cell(v) for v in row] for row in ws.iter_rows(values_only=True)]
        return grid, ws.title or ""
    finally:
        wb.close()


def read_table(path: Path, sheet: str = "") -> Table:
    """读表格，返回 Table（表头 + 数据行，去掉全空行）。"""
    suffix = path.suffix.lower()
    if suffix in (".csv", ".txt"):
        grid, sheet_name = _read_csv(path), ""
    elif suffix in (".xlsx", ".xlsm"):
        grid, sheet_name = _read_xlsx(path, sheet)
    elif suffix == ".xls":
        raise ValueError("不支持老版 .xls，请另存为 .xlsx 或 .csv 再上传")
    else:
        raise ValueError(f"不支持的表格类型：{suffix or '（无扩展名）'}（只支持 .xlsx / .csv）")

    grid = _trim(grid)
    if not grid:
        raise ValueError("表格是空的，没有读到任何内容")

    header_idx = _find_header(grid)
    raw_headers = grid[header_idx]
    headers: List[str] = []
    for i, name in enumerate(raw_headers):
        headers.append(name.strip() if name.strip() else f"第{i + 1}列")

    body = grid[header_idx + 1:]
    if len(body) > _MAX_ROWS:
        raise ValueError(f"表格行数过多（{len(body)} 行），单次最多导入 {_MAX_ROWS} 行")

    return Table(headers=headers, rows=body, header_row=header_idx + 1, sheet=sheet_name)


def _find_header(grid: List[List[str]]) -> int:
    """表头 = 第一行「至少两个非空单元格」的行；单格标题行（如「凭证清单」）会被跳过。"""
    for i, row in enumerate(grid):
        if sum(1 for c in row if c) >= 2:
            return i
    return 0


# --------------------------------------------------------------- 列映射/记录
def detect_columns(headers: List[str]) -> Dict[str, Optional[int]]:
    mapping: Dict[str, Optional[int]] = {key: None for key in ALIASES}
    for key, names in ALIASES.items():
        wanted = {_norm(n) for n in names}
        for i, header in enumerate(headers):
            if _norm(header) in wanted:
                mapping[key] = i
                break
    return mapping


def resolve_mapping(headers: List[str],
                    overrides: Optional[Dict[str, str]] = None) -> Dict[str, Optional[int]]:
    """自动识别 + 用户显式指定（列名或 1 基列号）。"""
    mapping = detect_columns(headers)
    for key, value in (overrides or {}).items():
        if key not in ALIASES or value is None or value == "":
            continue
        text = str(value).strip()
        if text.isdigit():
            idx = int(text) - 1
            if not 0 <= idx < len(headers):
                raise ValueError(f"{key} 指定的列号 {text} 超出范围（共 {len(headers)} 列）")
            mapping[key] = idx
            continue
        wanted = _norm(text)
        for i, header in enumerate(headers):
            if _norm(header) == wanted:
                mapping[key] = i
                break
        else:
            raise ValueError(f"找不到列「{text}」，现有列：{'、'.join(headers)}")
    return mapping


def column_names(headers: List[str], mapping: Dict[str, Optional[int]]) -> Dict[str, str]:
    return {key: (headers[idx] if idx is not None and idx < len(headers) else "")
            for key, idx in mapping.items()}


def _normalize_protocol(value: str, secret: str) -> Tuple[str, str]:
    v = _norm(value)
    if v in {"rdp", "3389", "远程桌面"}:
        return "rdp", "password"
    if v in {"web", "https", "http", "443", "网页"}:
        return "web", "password"
    if v in {"key", "私钥", "密钥", "privatekey", "密钥认证", "publickey"}:
        return "ssh", "key"
    return "ssh", ("key" if _looks_like_key(secret) else "password")


def build_records(table: Table, mapping: Dict[str, Optional[int]]
                  ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """把数据行变成凭证记录；有问题的行放进 issues（带行号和原因），不静默丢弃。"""
    records: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    missing = [key for key in ("ip", "username", "secret") if mapping.get(key) is None]
    if missing:
        labels = {"ip": "IP", "username": "用户名", "secret": "密码/私钥"}
        raise ValueError("没能识别出这些列：" + "、".join(labels[k] for k in missing)
                         + f"。现有列：{'、'.join(table.headers)}")

    for offset, row in enumerate(table.rows):
        row_no = table.header_row + 1 + offset

        def get(key: str) -> str:
            idx = mapping.get(key)
            if idx is None or idx >= len(row):
                return ""
            return _cell(row[idx])

        ip = get("ip").replace(" ", "")
        username = get("username")
        secret = get("secret")
        if not any((ip, username, secret)):
            continue

        if not ip:
            issues.append({"row": row_no, "reason": "IP 是空的"})
            continue
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            issues.append({"row": row_no, "reason": f"IP 格式不正确：{ip}"})
            continue
        if not username:
            issues.append({"row": row_no, "reason": "用户名为空"})
            continue
        if not secret:
            issues.append({"row": row_no, "reason": "密码/私钥为空（不允许留空导入）"})
            continue

        protocol, secret_type = _normalize_protocol(get("protocol"), secret)
        port_text = get("port")
        port: Optional[int]
        if port_text:
            try:
                port = int(float(port_text))
            except ValueError:
                issues.append({"row": row_no, "reason": f"端口不是数字：{port_text}"})
                continue
            if not 1 <= port <= 65535:
                issues.append({"row": row_no, "reason": f"端口超出范围：{port}"})
                continue
        else:
            port = DEFAULT_PORTS.get(protocol)

        records.append({
            "row": row_no,
            "ip": ip,
            "username": username,
            "secret": secret,
            "secret_type": secret_type,
            "protocol": protocol,
            "port": port,
            "note": get("note") or None,
        })

    # 同一份表里 IP 重复：只保留第一条，其余报出来
    seen: Dict[str, int] = {}
    deduped: List[Dict[str, Any]] = []
    for rec in records:
        if rec["ip"] in seen:
            issues.append({"row": rec["row"],
                           "reason": f"IP 与第 {seen[rec['ip']]} 行重复，已忽略本行"})
            continue
        seen[rec["ip"]] = rec["row"]
        deduped.append(rec)
    return deduped, sorted(issues, key=lambda x: x["row"])


def masked(row: Dict[str, Any]) -> Dict[str, Any]:
    """对外展示用：密码永远不出现。"""
    return {"row": row["row"], "ip": row["ip"], "username": row["username"],
            "protocol": row["protocol"], "port": row["port"],
            "secret_type": row["secret_type"], "note": row.get("note") or ""}


def preview(path: Path, sheet: str = "", limit: int = 5) -> Dict[str, Any]:
    """上传后给界面/agent 的预览：识别到哪些列、多少行、前几行长什么样。"""
    table = read_table(path, sheet)
    mapping = resolve_mapping(table.headers)
    records, issues = build_records(table, mapping)
    return {
        "sheets": _sheet_names(path),
        "sheet": table.sheet,
        "headers": table.headers,
        "rows": len(table.rows),
        "usable": len(records),
        "issues": issues[:5],
        "columns": column_names(table.headers, mapping),
        "preview": [masked(r) for r in records[:limit]],
    }


def _sheet_names(path: Path) -> List[str]:
    if path.suffix.lower() not in (".xlsx", ".xlsm"):
        return []
    try:
        from openpyxl import load_workbook
        wb = load_workbook(path, read_only=True)
        try:
            return list(wb.sheetnames)
        finally:
            wb.close()
    except Exception:  # noqa: BLE001
        return []
