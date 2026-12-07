"""对话循环：LLM 决策 → 调用模块 → 结构化结果回灌 → 最终答复。

没有配置 API Key 时进入"规则模式"：用关键词把请求映射到模块，
保证界面在没有大模型也能完成一次真实的扫描/查询（演示与兜底用）。
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterator, List, Optional

from secagent.core.db import Database
from secagent.core.registry import build_default_registry
from secagent.modules.lan_scan.module import PROJECT_ROOT

from . import config, llm

MAX_ROUNDS = 6
DB_PATH = PROJECT_ROOT / "data" / "secops.db"

SYSTEM_PROMPT = """你是 SecAgent，一个网络安全运维助手，运行在用户自己的内网环境里。
你的能力来自已注册的运维模块（工具），请优先调用模块获取真实数据。

行为准则：
1. 用户要求"扫描/发现/看看最新情况"时调用 lan_scan；只是"查台账/有哪些/多少台/哪类设备/哪个端口"
   时调用 asset_query（只读、秒回），不要为了查数据而重新扫描。
2. 用户要"看台账表格 / 把资产列表展示出来"时调用 asset_table。它返回的 `markdown` 字段
   是已经排好序（有主机名优先 → 按类型）的整张表，**必须原样输出，不要重排、不要增删列**，
   并在表格前用一句话说明数据更新时间。
3. 回复用中文，简洁；展示列表时用 Markdown 表格，列数控制在 5 列以内。
4. 调用模块前用一句话说明你要做什么；拿到结果后给结论和关键数字，不要粘贴原始 JSON。
5. 结果为空、部分失败或被排除的设备，如实说明，不要编造数据。
6. 只读操作可以直接执行；模块标了 destructive 时，必须先征得用户同意。
7. 用户问"有哪些模块/能做什么"时，简要列出模块名和用途。
8. 用户要求"保存/登记登录凭证"时调用 credential_save。必须先拿到【目标 IP + 用户名 + 密码或私钥】，
   缺任何一项就明确说明缺什么、等用户补充——禁止猜测、禁止用占位符、禁止编造凭证。
   凭证不会回显：模块只返回脱敏结果，回复里也不要复述密码或私钥，也不要索取无关设备的凭证。
9. 问"哪些机器已有凭证"时，看模块返回的 `credential` 字段（asset_query/asset_table 都带），
   或用 asset_query 的 only_with_credential=true。**不要因为某个模块没返回凭证字段就断言"没有凭证"**，
   更不要自行推测——查不到就说明查询口径，不要下相反结论。
10. 用户说"更新/刷新详细信息、刷新详情、更新所有设备信息"时用 facts_refresh（批量，
    只处理有凭证的设备）；只针对某一台时说 host_facts。两者都会真实登录、属敏感操作：
    先向用户说明会登录哪几台，得到明确同意后才传 confirm=true。
    没凭证的设备不要尝试登录，直接说明"未登记凭证"。
11. 用户要看某台设备的详细信息时，**先调 facts_view 读库里的快照**（只读、不登录），
    回复里必须写明采集时间和"可能已过期"；只有库里没有快照、或用户明确要最新数据时，
    才提议 host_facts 现场采集（需确认）。**不要为了"看详情"就直接登录**，
    也不要在没有快照时编造配置。
12. 用户问"有没有安全漏洞 / 做安全检查 / 配置审计"时用 config_baseline：
    它做的是**配置基线**（root 直登、空密码、防火墙、数据库暴露、EOL 等），
    **不是 CVE 漏洞验证**。回答时必须说清这个边界：可以说"发现 N 个配置问题"，
    但不能说"存在 CVE-XXXX"；版本号只能作为线索，不能当结论。同样需要用户确认后才登录。
13. 用户问"有什么变化 / 对比一下 / 新增了什么"时用 asset_diff（纯读库）。它只能反映
    库里记录过的变化——这段时间没跑过扫描/采集/基线，就不会有变化记录，要如实说明，
    不能推断"没有变化"= "网络没动过"。
14. 用户要"看一下机器状态 / 查服务 / 看磁盘内存 / 看日志"时用 remote_exec（白名单只读）。
    它不支持任意命令：遇到白名单外的需求，如实说明并给出可选 action，**不要伪造命令或改用其他方式执行**。
    执行前说明会在哪几台跑什么命令，得到同意后再传 confirm=true。
15. 用户上传表格（消息里带 upload:<id> 标识）要求导入凭证时用 credential_import：
    先 dry_run 预检，把账目说清楚（可导入几台、哪些不在资产库、哪些已有凭证、哪几行有问题），
    等用户明确确认后再传 dry_run=false + confirm=true 写库；用户没说要覆盖就不要传 overwrite=true。
    回复里绝不能写出表格中的密码，只能给 IP、用户名、行号和结果。"""


LANG_HINT_EN = """

17. The user interface is set to English. Answer in English. Keep module names, IP addresses,
    commands, file paths and field names exactly as they are; do not translate them."""


def run(messages: List[Dict[str, Any]], lang: str = "zh") -> Iterator[Dict[str, Any]]:
    """messages: [{"role": "user"/"assistant", "content": "..."}]；lang= en 时用英文回答。"""
    registry = build_default_registry()
    cfg = config.load()
    history = [m for m in messages if m.get("role") in ("user", "assistant")][-20:]

    if not cfg.get("api_key"):
        yield {"type": "mode", "mode": "rule"}
        yield from _rule_mode(history, registry)
        return

    yield {"type": "mode", "mode": "llm"}
    yield from _llm_mode(history, registry, cfg, lang)


# ---------------------------------------------------------------- LLM 模式
def _llm_mode(messages: List[Dict[str, Any]], registry, cfg: Dict[str, Any],
              lang: str = "zh") -> Iterator[Dict[str, Any]]:
    tools = registry.tool_schemas()
    system = SYSTEM_PROMPT + (LANG_HINT_EN if lang == "en" else "")
    history: List[Dict[str, Any]] = [{"role": "system", "content": system}] + messages

    for _round in range(MAX_ROUNDS):
        text_parts: List[str] = []
        calls: List[Dict[str, str]] = []
        try:
            for ev in llm.chat_stream(cfg, history, tools):
                if ev["type"] == "delta":
                    text_parts.append(ev["text"])
                    yield ev
                elif ev["type"] == "tool_calls":
                    calls = ev["calls"]
        except llm.LLMError as exc:
            yield {"type": "error", "message": str(exc)}
            return

        if not calls:
            return

        assistant_calls = []
        for idx, call in enumerate(calls):
            assistant_calls.append({
                "id": call.get("id") or f"call_{_round}_{idx}",
                "type": "function",
                "function": {"name": call["name"], "arguments": call.get("arguments") or "{}"},
            })
        history.append({
            "role": "assistant",
            "content": "".join(text_parts) or None,
            "tool_calls": assistant_calls,
        })

        for idx, call in enumerate(calls):
            name = call["name"]
            try:
                args = json.loads(call.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            if not isinstance(args, dict):
                args = {}

            yield {"type": "tool_start", "name": name, "args": args}
            result = registry.dispatch(name, args)
            yield {
                "type": "tool_result", "name": name, "status": result.status,
                "summary": result.summary, "duration_ms": result.duration_ms,
                "artifacts": result.artifacts,
            }
            history.append({
                "role": "tool",
                "tool_call_id": assistant_calls[idx]["id"],
                "content": json.dumps(_compact(result), ensure_ascii=False),
            })

    yield {"type": "delta", "text": "\n\n（已达到单轮最大工具调用次数，请继续提问或缩小范围。）"}


def _compact(result) -> Dict[str, Any]:
    """工具结果太长会撑爆上下文：保留结论 + 统计 + 前 25 行明细。"""
    data = result.data or {}
    out: Dict[str, Any] = {"status": result.status, "summary": result.summary}
    if data.get("stats"):
        out["stats"] = data["stats"]
    if data.get("by_type"):
        out["by_type"] = data["by_type"]
    hosts = data.get("hosts")
    if isinstance(hosts, list):
        out["hosts_total"] = len(hosts)
        out["hosts"] = [
            {k: h.get(k) for k in ("ip", "hostname", "device_type", "open_ports", "credential")}
            for h in hosts[:25]
        ]
    if data.get("excluded"):
        out["excluded"] = data["excluded"][:10]
    # 展示类模块：表格已排好序，原样交给模型输出
    if data.get("markdown"):
        out["markdown"] = data["markdown"]
        out["header"] = data.get("header")
        out["last_updated_text"] = data.get("last_updated_text")
        out["stale"] = data.get("stale")
        out.pop("hosts", None)
    if result.artifacts:
        out["artifacts"] = result.artifacts
    if result.error:
        out["error"] = result.error
    return out


# ---------------------------------------------------------------- 规则模式
_SCAN_WORDS = ("扫描", "扫一下", "扫段", "探活", "资产发现", "发现主机", "扫网")
_LIST_WORDS = ("台账", "清单", "列表", "有哪些", "多少台", "资产", "库存", "列出")
_HELP_WORDS = ("模块", "能做什么", "帮助", "help", "怎么用")
_CIDR = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}")


def _rule_mode(messages: List[Dict[str, Any]], registry) -> Iterator[Dict[str, Any]]:
    text = ""
    for msg in reversed(messages):
        if msg.get("role") == "user":
            text = str(msg.get("content") or "")
            break

    if any(w in text for w in _SCAN_WORDS):
        params: Dict[str, Any] = {}
        m = _CIDR.search(text)
        if m:
            params["subnet"] = m.group(0)
        yield {"type": "tool_start", "name": "lan_scan", "args": params}
        result = registry.dispatch("lan_scan", params)
        yield {"type": "tool_result", "name": "lan_scan", "status": result.status,
               "summary": result.summary, "duration_ms": result.duration_ms,
               "artifacts": result.artifacts}
        if result.status == "error":
            yield {"type": "delta", "text": f"扫描失败：{result.error}"}
            return
        hosts = result.data.get("hosts") or []
        yield {"type": "delta", "text": _hosts_markdown(result.summary, hosts)}
        return

    if any(w in text for w in _LIST_WORDS):
        yield {"type": "delta", "text": _inventory_markdown()}
        return

    if any(w in text for w in _HELP_WORDS):
        lines = ["当前已注册的模块：", ""]
        for spec in registry.specs():
            lines.append(f"- **{spec.name}**（{spec.title}，风险 {spec.risk}）：{spec.description[:60]}…")
        lines += ["", "试试：「扫描局域网」「192.168.8.0/24 有哪些服务器」「列出资产台账」"]
        yield {"type": "delta", "text": "\n".join(lines)}
        return

    yield {"type": "delta", "text": (
        "当前是**规则模式**（未配置大模型 API Key），只能识别扫描/查询类指令，例如：\n\n"
        "- 扫描局域网\n"
        "- 192.168.8.0/24 有哪些服务器\n"
        "- 列出资产台账\n\n"
        "点右上角 ⚙ 填入 API Key 与模型地址后，即可用自然语言自由对话。")}


def _hosts_markdown(summary: str, hosts: List[Dict[str, Any]], limit: int = 30) -> str:
    head = f"{summary}\n\n| IP | 主机名 | 类型 | 开放端口 |\n|---|---|---|---|\n"
    rows = []
    for h in hosts[:limit]:
        rows.append(f"| {h.get('ip')} | {h.get('hostname') or '-'} | "
                    f"{h.get('device_type') or '-'} | {h.get('open_ports') or '-'} |")
    tail = ""
    if len(hosts) > limit:
        tail = f"\n\n（共 {len(hosts)} 台，此处显示前 {limit} 台；完整清单见 reports/ 下的 CSV）"
    return head + "\n".join(rows) + tail


def _inventory_markdown(limit: int = 30) -> str:
    if not DB_PATH.exists():
        return "资产库还没有数据，先说一句「扫描局域网」建立台账。"
    with Database(DB_PATH) as db:
        overview = db.overview()
        rows = db.list_hosts(servers_only=True)
    lines = [
        f"资产库共 {overview['hosts_total']} 条记录，在线 {overview['hosts_up']} 台，"
        f"其中服务器 {overview['servers_up']} 台，开放端口 {overview['open_ports']} 个。",
        "",
        "| IP | 主机名 | 类型 | 开放端口 |",
        "|---|---|---|---|",
    ]
    for r in rows[:limit]:
        lines.append(f"| {r['ip']} | {r['hostname'] or '-'} | {r['device_type'] or '-'} | "
                     f"{r['open_ports'] or '-'} |")
    if len(rows) > limit:
        lines.append(f"| … | 共 {len(rows)} 台 | | |")
    return "\n".join(lines)
