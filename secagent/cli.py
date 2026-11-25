"""命令行入口：不经过 agent 也能直接验证模块。

用法：
    python -m secagent lan_scan                       # 自动识别网段并扫描
    python -m secagent lan_scan --subnet 192.168.8.0/24
    python -m secagent lan_scan --all                 # 连非服务器设备一起显示
    python -m secagent lan_scan --json                # 输出完整结构化结果
    python -m secagent modules                        # 列出已注册模块及 schema
"""

from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from typing import Any, Dict, List, Sequence

from .core.registry import build_default_registry
from .modules.lan_scan import portscan


def _width(text: Any) -> int:
    """终端显示宽度：中文/全角按 2 列计算。"""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in str(text))


def _cut(text: Any, limit: int) -> str:
    text = str(text)
    if _width(text) <= limit:
        return text
    out, used = "", 0
    for ch in text:
        step = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if used + step > limit - 1:
            break
        out += ch
        used += step
    return out + "…"


def _pad(text: Any, width: int) -> str:
    text = str(text)
    return text + " " * max(0, width - _width(text))


def render_table(headers: Sequence[str], rows: List[Sequence[Any]],
                 max_col: int = 34) -> str:
    rows = [[_cut(c, max_col) for c in row] for row in rows]
    widths = []
    for idx, head in enumerate(headers):
        widths.append(max([_width(head)] + [_width(r[idx]) for r in rows]))
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    lines = [sep, "| " + " | ".join(_pad(h, w) for h, w in zip(headers, widths)) + " |", sep]
    for row in rows:
        lines.append("| " + " | ".join(_pad(c, w) for c, w in zip(row, widths)) + " |")
    lines.append(sep)
    return "\n".join(lines)


def _setup_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def _print_overview(overview: Dict[str, Any]) -> None:
    print("\n【数据库总览】")
    print(f"  资产总数 {overview['hosts_total']}，在线 {overview['hosts_up']}，"
          f"服务器 {overview['servers_up']}，开放端口 {overview['open_ports']}")
    last = overview.get("last_scan") or {}
    if last:
        print(f"  最近一次扫描 #{last.get('id')} {last.get('subnet')} "
              f"{last.get('started_at')} → {last.get('status')}")


def cmd_modules(_args: argparse.Namespace) -> int:
    registry = build_default_registry()
    print("已注册模块：")
    for spec in registry.specs():
        flag = "破坏性" if spec.destructive else "只读"
        print(f"  - {spec.name}（{spec.title}，风险 {spec.risk}，{flag}）")
        print(f"    {spec.description}")
    print("\nfunction-calling schema：")
    print(json.dumps(registry.tool_schemas(), ensure_ascii=False, indent=2))
    return 0


def cmd_lan_scan(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {
        "timeout_ms": args.timeout_ms,
        "include_non_server": args.all,
        "resolve_dns": not args.no_dns,
        "max_hosts": args.max_hosts,
    }
    if args.subnet:
        params["subnet"] = args.subnet
    if args.db:
        params["db_path"] = args.db
    if args.ports:
        params["ports"] = [int(p) for p in args.ports.replace(",", " ").split()]

    result = registry.dispatch("lan_scan", params)

    if args.json:
        print(result.to_json())
        return 0 if result.status != "error" else 1

    print(f"[{result.status}] {result.summary}")
    if result.status == "error":
        return 1

    data = result.data or {}
    hosts = data.get("hosts") or []
    rows = [
        [
            h.get("ip"), h.get("hostname") or "-", h.get("mac") or "-",
            h.get("vendor") or "-", h.get("device_type") or "-",
            h.get("open_ports") or "-", h.get("first_seen") or "-",
        ]
        for h in hosts
    ]
    print()
    print(render_table(["IP", "主机名", "MAC", "厂商", "类型", "开放端口", "首次发现"], rows))

    excluded = data.get("excluded") or []
    if excluded:
        print(f"\n【已排除的非服务器设备 {len(excluded)} 台】")
        print(render_table(["IP", "设备类型", "开放端口"],
                           [[e["ip"], e["device_type"], e["open_ports"] or "-"] for e in excluded]))

    stats = data.get("stats") or {}
    timings = data.get("timings_ms") or {}
    print(f"\n耗时 {result.duration_ms / 1000:.1f}s 明细：" +
          "，".join(f"{k} {v}ms" for k, v in timings.items()))
    print(f"端口数 {stats.get('ports_open', 0)}，新增 {stats.get('created', 0)}，"
          f"更新 {stats.get('updated', 0)}，掉线 {stats.get('down', 0)}")
    if data.get("overview"):
        _print_overview(data["overview"])
    if result.artifacts:
        print("\n报告文件：" + "；".join(result.artifacts))
    return 0


def cmd_asset_table(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {"servers_only": args.servers_only, "limit": args.limit}
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("asset_table", params)

    if args.json:
        print(result.to_json())
        return 0 if result.status != "error" else 1

    data = result.data or {}
    print(f"[{result.status}] {result.summary}")
    if result.status == "error":
        return 1

    rows = data.get("rows") or []
    show_cred = bool(data.get("credential_count"))
    headers = ["IP", "主机名", "类型", "开放端口", "状态"]
    table_rows = [
        [r.get("ip"), r.get("hostname") or "-", r.get("device_type") or "-",
         r.get("open_ports") or "-", r.get("status") or "-"]
        for r in rows
    ]
    if show_cred:
        headers.append("凭证")
        for row, r in zip(table_rows, rows):
            row.append(f"✓ {r['credential']}" if r.get("credential") else "—")
    print()
    print(render_table(headers, table_rows))
    if data.get("by_type"):
        print("\n按类型：" + "，".join(f"{k} {v}" for k, v in data["by_type"].items()))
    if data.get("notice"):
        print(data["notice"])
    return 0


def cmd_credential(args: argparse.Namespace) -> int:
    import getpass

    registry = build_default_registry()
    password = args.password or ""
    private_key = args.private_key or ""
    if not password and not private_key:
        if not args.ask:
            print("缺少凭证：请用 --password 或 --private-key 提供，"
                  "或用 --ask 交互输入（不回显）。")
            return 2
        password = getpass.getpass("登录密码（输入不回显）: ")
    params: Dict[str, Any] = {
        "ip": args.ip, "username": args.user or "",
        "password": password, "private_key": private_key,
        "secret_type": "key" if private_key else "password",
        "protocol": args.protocol, "note": args.note or "",
    }
    if args.port:
        params["port"] = args.port
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("credential_save", params)
    print(f"[{result.status}] {result.summary}")
    if result.error:
        print(f"原因：{result.error}")
    return 0 if result.status != "error" else 1


def cmd_auth_check(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {"ip": args.ip, "check": args.check,
                              "confirm": args.confirm, "dry_run": args.dry_run}
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("host_auth_check", params)
    print(f"[{result.status}] {result.summary}")
    if result.data.get("channels"):
        print("通道：", result.data["channels"])
    if result.data.get("shares"):
        print("共享：", "、".join(result.data["shares"]))
    if result.error:
        print("原因：", result.error)
    return 0 if result.status != "error" else 1


def cmd_facts(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {"ip": args.ip, "confirm": args.confirm,
                              "profile": args.profile, "dry_run": args.dry_run}
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("host_facts", params)
    print(f"[{result.status}] {result.summary}")
    if result.error:
        print("原因：", result.error)
        return 1
    d = (result.data or {}).get("derived") or {}
    if d:
        print("\n系统：", d.get("os_name") or "-", "| 内核", d.get("kernel") or "-",
              "| 架构", d.get("arch") or "-")
        print("主机：", d.get("hostname") or "-", "| CPU", d.get("cpu"), "核",
              "| 内存", d.get("mem_total_mb"), "MB")
        print("磁盘：", d.get("disk_line") or "-")
        print("运行：", d.get("uptime_days"), "天 | 负载", d.get("load") or "-")
    print("主机密钥指纹：", (result.data or {}).get("host_key_fp", "-"))
    return 0


def cmd_refresh(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {"confirm": args.confirm, "profile": args.profile,
                              "dry_run": args.dry_run, "delay_ms": args.delay_ms}
    if args.only:
        params["only"] = [x.strip() for x in args.only.replace(" ", ",").split(",") if x.strip()]
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("facts_refresh", params)
    print(f"[{result.status}] {result.summary}")
    if result.error:
        print("原因：", result.error)
        return 1
    rows = (result.data or {}).get("results") or []
    for r in rows:
        if r["status"] == "ok":
            print(f"  ✓ {r['ip']:<15} {r.get('os_name') or '-'} | 磁盘 {r.get('disk_used_pct')}%"
                  f" | 运行 {r.get('uptime_days')} 天")
        else:
            print(f"  ✗ {r['ip']:<15} {r['status']}: {r.get('error') or r.get('reason')}")
    return 0


def cmd_view(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {"ip": args.ip}
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("facts_view", params)
    print(f"[{result.status}] {result.summary}")
    if result.error:
        print("原因：", result.error)
        return 1
    for item in (result.data or {}).get("key_facts") or []:
        print(f"  {item['label']:<12} {item['value']}")
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    from secagent.modules.baseline.module import SEVERITY_TEXT
    registry = build_default_registry()
    params: Dict[str, Any] = {"ip": args.ip, "confirm": args.confirm, "dry_run": args.dry_run}
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("config_baseline", params)
    print(f"[{result.status}] {result.summary}")
    if result.error:
        print("原因：", result.error)
        return 1
    mark = {"fail": "✗", "warn": "!", "pass": "✓", "info": "·"}
    for f in (result.data or {}).get("findings") or []:
        print(f"  {mark.get(f['status'], '·')} [{SEVERITY_TEXT.get(f['severity'], f['severity'])}] "
              f"{f['title']} — {f['evidence']}")
        if f["status"] in ("fail", "warn"):
            print(f"      建议：{f['advice']}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {"hours": args.hours}
    if args.since:
        params["since"] = args.since
    if args.ip:
        params["ip"] = args.ip
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("asset_diff", params)
    print(f"[{result.status}] {result.summary}")
    if result.error:
        print("原因：", result.error)
        return 1
    labels = {"high": "高", "warn": "关注", "info": "信息"}
    for it in (result.data or {}).get("items") or []:
        print(f"  [{labels.get(it['severity'], it['severity'])}] {it['title']} — {it['detail']}")
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    registry = build_default_registry()
    params: Dict[str, Any] = {"action": args.action, "confirm": args.confirm,
                              "dry_run": args.dry_run, "limit": args.limit}
    if args.ips:
        params["ips"] = [x.strip() for x in args.ips.replace(" ", ",").split(",") if x.strip()]
    for key in ("service", "path", "package"):
        val = getattr(args, key)
        if val:
            params[key] = val
    if args.lines:
        params["lines"] = args.lines
    if args.db:
        params["db_path"] = args.db
    result = registry.dispatch("remote_exec", params)
    print(f"[{result.status}] {result.summary}")
    if result.error:
        print("原因：", result.error)
        return 1
    for r in (result.data or {}).get("results") or []:
        if r["status"] == "ok":
            print(f"\n=== {r['ip']} ===")
            print(r.get("output") or "(无输出)")
        else:
            print(f"\n=== {r['ip']} === {r['status']}: {r.get('error')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secagent", description="网络安全运维 agent 模块集")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("modules", help="列出已注册模块").set_defaults(func=cmd_modules)

    p = sub.add_parser("lan_scan", help="局域网资产扫描并更新 SQLite")
    p.add_argument("--subnet", help="目标网段，如 192.168.8.0/24（缺省自动探测）")
    p.add_argument("--ports", help="自定义端口列表，逗号分隔")
    p.add_argument("--timeout-ms", type=int, default=350, dest="timeout_ms")
    p.add_argument("--all", action="store_true", help="结果中包含非服务器设备")
    p.add_argument("--no-dns", action="store_true", help="跳过反向 DNS 解析")
    p.add_argument("--max-hosts", type=int, default=1024, dest="max_hosts")
    p.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    p.add_argument("--json", action="store_true", help="输出 JSON")
    p.set_defaults(func=cmd_lan_scan)

    t = sub.add_parser("asset_table", help="以表格展示资产库基本信息")
    t.add_argument("--servers-only", action="store_true", dest="servers_only",
                   help="只看服务器")
    t.add_argument("--limit", type=int, default=0, help="最多展示行数，0 为全部")
    t.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    t.add_argument("--json", action="store_true", help="输出 JSON")
    t.set_defaults(func=cmd_asset_table)

    c = sub.add_parser("credential", help="登记设备登录凭证（加密存储）")
    c.add_argument("--ip", required=True, help="目标设备 IP")
    c.add_argument("--user", required=True, help="登录用户名")
    c.add_argument("--password", help="登录密码（省略则交互输入，避免留在命令历史里）")
    c.add_argument("--private-key", dest="private_key", help="私钥内容（与 --password 二选一）")
    c.add_argument("--ask", action="store_true", help="交互输入密码（不回显）")
    c.add_argument("--protocol", default="ssh", choices=["ssh", "rdp", "web", "other"])
    c.add_argument("--port", type=int)
    c.add_argument("--note")
    c.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    c.set_defaults(func=cmd_credential)

    a = sub.add_parser("auth_check", help="用已登记凭证做一次登录校验（SMB）")
    a.add_argument("--ip", required=True, help="目标设备 IP")
    a.add_argument("--check", default="auth", choices=["auth", "shares"],
                   help="auth=只验证密码；shares=验证并列出共享")
    a.add_argument("--confirm", action="store_true", help="确认执行真实登录（不加则拒绝）")
    a.add_argument("--dry-run", action="store_true", dest="dry_run",
                   help="只探测通道，不实际登录")
    a.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    a.set_defaults(func=cmd_auth_check)

    f = sub.add_parser("facts", help="登录设备采集配置（SSH，只读）")
    f.add_argument("--ip", required=True, help="目标设备 IP")
    f.add_argument("--profile", default="basic", choices=["basic", "full"],
                   help="basic=系统/硬件概览；full=加网络/账号/服务")
    f.add_argument("--confirm", action="store_true", help="确认执行真实登录")
    f.add_argument("--dry-run", action="store_true", dest="dry_run",
                   help="只检查凭证与端口，不登录")
    f.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    f.set_defaults(func=cmd_facts)

    r = sub.add_parser("refresh", help="批量刷新所有有凭证设备的详细信息")
    r.add_argument("--profile", default="basic", choices=["basic", "full"])
    r.add_argument("--only", help="只刷新这些 IP，逗号分隔")
    r.add_argument("--confirm", action="store_true", help="确认执行真实登录")
    r.add_argument("--dry-run", action="store_true", dest="dry_run",
                   help="只列出待处理设备")
    r.add_argument("--delay-ms", type=int, default=300, dest="delay_ms")
    r.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    r.set_defaults(func=cmd_refresh)

    v = sub.add_parser("view", help="从库里读设备详情快照（不登录）")
    v.add_argument("--ip", required=True, help="目标设备 IP")
    v.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    v.set_defaults(func=cmd_view)

    b = sub.add_parser("baseline", help="配置基线检查（SSH，只读）")
    b.add_argument("--ip", required=True, help="目标设备 IP")
    b.add_argument("--confirm", action="store_true", help="确认执行真实登录")
    b.add_argument("--dry-run", action="store_true", dest="dry_run", help="只检查凭证与端口")
    b.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    b.set_defaults(func=cmd_baseline)

    d = sub.add_parser("diff", help="对比一段时间内的资产变化")
    d.add_argument("--hours", type=int, default=24, help="回看小时数，默认 24")
    d.add_argument("--since", help="起始时间（ISO），优先于 --hours")
    d.add_argument("--ip", help="只看某台设备")
    d.add_argument("--db", help="SQLite 路径，缺省 data/secops.db")
    d.set_defaults(func=cmd_diff)

    e = sub.add_parser("exec", help="远程只读执行（白名单）")
    e.add_argument("--action", required=True,
                   choices=["uptime", "disk", "memory", "top_cpu", "listening", "users",
                            "kernel", "dmesg", "service_status", "log_tail", "package"])
    e.add_argument("--ips", help="目标 IP，逗号分隔；缺省=所有带 SSH 凭证设备")
    e.add_argument("--service", help="service_status 的服务名")
    e.add_argument("--path", help="log_tail 的日志路径（/var/log 下）")
    e.add_argument("--lines", type=int, help="log_tail 的行数")
    e.add_argument("--package", help="package 的包名")
    e.add_argument("--limit", type=int, default=10)
    e.add_argument("--confirm", action="store_true", help="确认执行")
    e.add_argument("--dry-run", action="store_true", dest="dry_run")
    e.add_argument("--db", help="SQLite 路径")
    e.set_defaults(func=cmd_exec)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _setup_stdout()
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
