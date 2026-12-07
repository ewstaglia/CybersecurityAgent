# secagent —— 网络安全运维 agent 的能力模块层

[中文](README.md) | [English](README.en.md)

对话层（LLM 理解需求 → 拆解为模块调用）之下，是这里的**模块层**：
每个运维能力封装成一个自描述模块，agent 只靠 JSON Schema 就能选择并调用，
不需要了解内部实现。

> 使用手册（中文）：`docs/使用手册.md`，也可看 `docs/SecAgent-使用手册.pdf` / `.docx`
> User manual (English): `docs/Manual-en.md`，或 `docs/SecAgent-User-Manual.pdf` / `.docx`
> 有界面截图、12 个模块逐个说明和常见问答。

## 目录结构

```
secagent/                 模块层
├── core/
│   ├── contract.py      # 模块契约：ModuleSpec / ModuleResult / 参数校验
│   ├── registry.py      # 注册表：tool_schema 生成 + 参数校验 + 异常收敛
│   ├── db.py            # SQLite 台账：hosts / ports / scans / host_events / credentials / host_facts
│   └── secrets.py       # 凭证加密（DPAPI / 本地密钥兜底）
├── modules/
│   ├── lan_scan/        # 局域网资产扫描（主动探测）
│   │   ├── module.py    # 模块入口（编排 + 落库 + 报告）
│   │   ├── discovery.py # 网段推断 / ARP / ICMP / NetBIOS 命名
│   │   ├── portscan.py  # TCP connect 探测 + banner 指纹
│   │   ├── classify.py  # 端口/厂商 → 设备类型推断
│   │   └── oui.py       # MAC 厂商库
│   ├── asset_query/     # 资产库查询（只读）
│   │   └── module.py
│   ├── asset_table/     # 资产台账展示（只读）
│   │   └── module.py
│   ├── credential/      # 设备凭证登记（加密写入）
│   │   └── module.py
│   ├── auth_check/      # 凭证登录校验（SMB）
│   │   └── module.py
│   ├── host_facts/      # 登录采集配置（SSH）
│   │   └── module.py
│   ├── facts_refresh/   # 批量刷新所有有凭证设备的详情
│   │   └── module.py
│   └── facts_view/      # 读取库里已存的详情快照（只读）
│       └── module.py
│   └── baseline/        # 配置基线检查（SSH，只读）
│       └── module.py
└── cli.py               # 命令行入口（不经过 agent 也能验证模块）

agentui/                  对话界面
├── app.py               # Flask：静态页 + SSE 流式接口
├── agent.py             # 对话循环：LLM 决策 → 调用模块 → 结果回灌
├── llm.py               # OpenAI 兼容的流式客户端
├── config.py            # 模型地址/Key 配置（环境变量 > ui_config.json）
└── static/index.html    # 单页聊天界面（零前端依赖）

tests/test_core.py        离线自测
start_ui.bat              一键启动界面
```

## 快速开始

```bash
# 1) 对话界面（推荐）
python -m agentui          # 或双击 start_ui.bat，浏览器打开 http://127.0.0.1:8771
                           # 端口被占用会自动顺延（8771→8772…）并打印实际地址
# 2) 命令行直接跑模块
python -m secagent lan_scan
# 3) 自测
python -m unittest discover -s tests -v
```

界面首次启动是**规则模式**（无需 Key）：能识别扫描/查台账类指令。
点右上角 ⚙ 填入任意 OpenAI 兼容接口的 Key（DeepSeek / 通义 / 本地 vLLM）后，
切换为**大模型模式**，由 LLM 自主决定调用哪个模块。

也可用环境变量注入，不必落到配置文件：

```bash
set SECAGENT_API_KEY=sk-xxx
set SECAGENT_BASE_URL=https://api.deepseek.com/v1
set SECAGENT_MODEL=deepseek-chat
```

## 模块契约

```python
ModuleSpec(
    name="lan_scan",           # 唯一名 = function-calling 的函数名
    title="局域网资产扫描",
    description="...",         # 给 LLM 看的"什么时候该调用我"
    parameters={...},          # JSON Schema，直接塞进 tools 参数
    handler=self.run,          # 真正执行
    risk="medium",             # low / medium / high
    destructive=False,         # True 时默认禁止自动执行
)
```

调用结果统一信封：

```python
ModuleResult(
    status="success",          # success / partial / error
    summary="扫描 192.168.8.0/24 完成：存活 108 台……",  # 给 LLM 读的一句话
    data={"hosts": [...], "stats": {...}},                # 给程序用的结构化数据
    artifacts=["reports/lan_scan_20261124_142001.csv"],   # 落盘文件
    error=None,
    duration_ms=18600,
)
```

注册与派发：

```python
from secagent.core.registry import build_default_registry

registry = build_default_registry()
registry.tool_schemas()                     # → 直接给 LLM 的 tools
result = registry.dispatch("lan_scan", {"subnet": "192.168.8.0/24"})
```

## 已实现模块

### lan_scan — 局域网资产扫描（主动探测，risk=medium）

扫描本机所在网段（或指定网段）的存活主机，探测服务器特征端口，
抓取 SSH/HTTP/TLS 指纹推断设备类型，把 IP/端口/类型等基本信息**增量**更新到 SQLite。

| 参数 | 类型 | 缺省 | 说明 |
|---|---|---|---|
| `subnet` | string | 自动探测 | 目标网段，如 `192.168.8.0/24`，多个逗号分隔 |
| `ports` | int[] | 40 个常见服务器端口 | 探测端口 |
| `timeout_ms` | int | 350 | 单端口超时 |
| `include_non_server` | bool | false | 结果是否包含非服务器设备 |
| `exclude_ips` | string[] | [] | 排除的 IP |
| `max_hosts` | int | 1024 | 主机数上限 |
| `resolve_dns` | bool | true | 反向 DNS + NetBIOS 取主机名 |
| `db_path` | string | data/secops.db | SQLite 路径 |

命令行：

```bash
python -m secagent modules                  # 列出已注册模块与 schema
python -m secagent lan_scan                 # 自动识别网段并扫描
python -m secagent lan_scan --all           # 含非服务器设备
python -m secagent lan_scan --json          # 结构化输出
python -m unittest discover -s tests -v     # 离线自测
```

### asset_query — 资产库查询（只读，risk=low）

从 SQLite 里查已登记的资产，**不扫描、不连接目标**，毫秒级返回。
"台账里有多少台 Web 服务器"这类问题走这个模块，而不是重新扫一遍。

| 参数 | 类型 | 缺省 | 说明 |
|---|---|---|---|
| `server_only` | bool | true | 只返回服务器 |
| `device_type` | string | 空 | 按类型模糊筛选，如 `Web`、`数据库`、`Windows` |
| `keyword` | string | 空 | 匹配 IP / 主机名 / MAC / 厂商 |
| `port` | int | 空 | 只返回开放该端口的主机 |
| `status` | enum | `up` | `up` / `down` / `any` |
| `limit` | int | 50 | 返回条数上限（≤500） |
| `include_events` | bool | false | 附带最近变更事件 |

返回 `data`: `count`（命中总数）、`hosts`（明细）、`stats`（全库统计）、`events`（可选）。

### asset_table — 资产台账展示（只读，risk=low）

面向"看"的模块：把库里的基本信息整表吐出来，**排序固定**，并强制带上数据时效。

| 参数 | 类型 | 缺省 | 说明 |
|---|---|---|---|
| `servers_only` | bool | false | 只看服务器 |
| `limit` | int | 0 | 最多几行，0 = 全部 |
| `db_path` | string | data/secops.db | SQLite 路径 |

排序规则：**有主机名的排前面 → 按设备类型（Web/数据库/Linux/Windows/文件/DNS/邮件/FTP/应用/容器/…）→ 同类型按 IP 升序**。

因为只读库不扫描，返回里一定包含：

- `header`：`数据更新时间：2026-11-24 14:53:18（19 分钟前），来自扫描 #6 192.168.8.0/24`
- `last_updated` / `last_updated_text` / `age_text`：机器可读的时间与相对时间
- `stale`：超过 24 小时为 true，`notice` 会提示"可能已过期"
- `markdown`：已排好序的整张表，agent 被要求原样输出、不许重排

```bash
python -m secagent asset_table            # 终端表格
python -m secagent asset_table --servers-only --limit 20
```

### asset_diff — 资产变更对比（只读，risk=low）

对比一段时间内的变化，数据全部来自库里已有记录（不联网、不登录）：

| 变化类型 | 数据来源 |
|---|---|
| 新增主机 / 首次纳入 | `hosts.first_seen`（首批入库会合并成一条，不刷屏） |
| 离线主机 | `hosts.status='down'` 且窗口内有 `host_down` 事件 |
| 曾掉线又恢复 | 只报总数，不逐条列出（避免扫描抖动刷屏） |
| 端口新开 / 关闭 | `ports.first_seen` / `ports.closed_at` |
| 磁盘、重启、系统变更 | `host_facts` 窗口末次 vs 窗口前（或窗口首次）快照 |
| 基线新增/已修复 | `baseline_runs` 两次结果按 finding.id 对比 |

```bash
python -m secagent diff --hours 24
python -m secagent diff --hours 6 --ip 192.168.8.35
```

注意：只反映**库里记录过**的变化。这段时间没跑扫描/采集/基线，就不会有记录。

### remote_exec — 远程只读执行（risk=high，destructive）

在白名单内对带 SSH 凭证的设备批量执行只读命令。**不接受自由 shell**：

| action | 命令 | 参数 |
|---|---|---|
| `uptime` / `disk` / `memory` / `kernel` | `uptime` / `df -h` / `free -m` / `uname -a` | - |
| `top_cpu` | `ps aux --sort=-%cpu \| head -n 11` | - |
| `listening` | `ss -tuln \|\| netstat -tuln` | - |
| `users` | `who; last -n 10` | - |
| `dmesg` | `dmesg \| tail -n 30` | - |
| `service_status` | `systemctl status` / `service status` | `service` |
| `log_tail` | `tail -n N /var/log/...` | `path`（限 /var/log 下）、`lines`(1~500) |
| `package` | `rpm -q` / `dpkg -l` | `package` |

防注入：参数逐项正则校验（服务名 `[A-Za-z0-9_.@-]`、包名 `[A-Za-z0-9_.+-]`、路径必须是
`/var/log/` 下且不含 `..`），命令由模板拼接，**不经过 shell 变量**。

```bash
python -m secagent exec --action disk --ips 192.168.8.35 --confirm
python -m secagent exec --action service_status --service nginx --confirm
python -m secagent exec --action log_tail --path /var/log/messages --lines 50 --confirm
```

只读即安全：不含重启、删除、修改类命令；每台执行都写 `host_events`（`exec_run`）。

### credential_save — 设备凭证登记（risk=medium）

用户提供登录凭证（用户名 + 密码/私钥），加密后与设备基本信息一起存进 SQLite，
供后续登录类模块使用。**凭证只能通过这个模块写入**，`lan_scan` / `asset_query` / `asset_table` 都不碰这张表。

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `ip` | string | ✓ | 目标设备，必须已在资产库 |
| `username` | string | ✓ | 登录账号 |
| `password` | string | 二选一 | 登录密码 |
| `private_key` | string | 二选一 | 私钥内容 |
| `secret_type` | enum | | `password` / `key`，缺省 password |
| `protocol` | enum | | `ssh` / `rdp` / `web` / `other`，缺省 ssh |
| `port` | int | | 缺省按协议（22/3389/443） |
| `note` | string | | 备注 |

**缺凭证就报错**：只给 IP 不给用户名 → `缺少用户名`；用户名有了但没密码/私钥 → `缺少凭证内容，我不会猜测、也不会用占位符代替真实凭证`。
agent 侧也被要求先索取、再调用，禁止编造。

安全设计：

- 加密：Windows 用 **DPAPI**（绑定当前用户，换用户/换机器解不开）；其他平台退回 `data/.secret.key` + HMAC 校验
- 落库只有密文，形如 `dpapi:AQAAANCMnd8BFdERj…`
- 任何返回都是脱敏的（`secret: "******"`），模型与日志都拿不到明文
- 写入留痕：`host_events` 记一条 `credential_set`
- 台账里多一列「凭证」，显示 `✓ 用户名`，**列只在库里存在凭证时才出现**

```bash
python -m secagent credential --ip 192.168.8.107 --user root --password 'xxx'
python -m secagent credential --ip 192.168.8.107 --user root --ask   # 交互输入，不进命令历史
```

### credential_import — 表格批量导入凭证（risk=high，destructive）

针对"20 台以上、手里有表格"的场景：把 xlsx / csv 交给对话界面，一次导入。

用法：界面点输入框左边的「＋表」（或直接把文件拖进窗口）→ 表格解析预览 →
按 Enter，agent 会先做**预检**并报账，你说「继续」才真正写库。

**两步走，不会一口气写错一表人：**

| 步骤 | 调用参数 | 行为 |
|---|---|---|
| 预检 | `dry_run=true`（默认） | 只解析，报告可导入几台、哪些不在资产库、哪些已有凭证、哪些行有问题 |
| 写库 | `dry_run=false` + `confirm=true` | 逐台加密写库，返回每台的结果 |

| 参数 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `source` | string | ✓ | 上传文件标识 `upload:xxxxxxxx`，或服务器上的文件路径 |
| `sheet` | string | | xlsx 工作表名，缺省第一个 |
| `ip_col` / `username_col` / `secret_col` | string | | 列名或 1 基列号，自动识别不出时指定 |
| `port_col` / `protocol_col` / `note_col` | string | | 同上 |
| `dry_run` | bool | | 默认 true（只预检） |
| `overwrite` | bool | | 已有凭证是否覆盖，默认 false |
| `confirm` | bool | | 写库必须显式 true |

**列名自动识别**（大小写、空格、下划线都不敏感）：

- IP：`ip` / `IP地址` / `地址` / `主机IP` / `设备地址` / `address`
- 用户名：`用户名` / `用户` / `账号` / `账户` / `登录名` / `user` / `username` / `login`
- 密码：`密码` / `口令` / `password` / `pwd` / `私钥` / `private_key` / `key`
- 端口：`端口` / `port`；认证方式：`认证方式` / `协议` / `auth` / `type`；备注：`备注` / `note`

**解析规则**（不静默丢数据）：

- 单格标题行（如「凭证清单」）自动跳过，表头取"第一个至少两列有值的行"
- 空行忽略；同一份表里 IP 重复只留第一条
- 坏行（IP 不合法 / 用户名为空 / 密码为空 / 端口越界）**带行号报出来**，不进库
- 值看起来像 `-----BEGIN …` 私钥的，按 `secret_type=key` 存，其余按密码

**安全处理：**

- 上传文件落在 `data/uploads/`，**导入成功后立即删除**；没导入的超过 24 小时启动时清理
- 密码只经过内存，落库走同一套加密（DPAPI / 本地密钥）
- 预览、摘要、模块返回的 `data` 里都不含明文密码（测试断言过）
- 不在资产库的 IP 默认跳过，不凭空建资产；要入库先扫描
- 每台写入都走 `credential_save` 同一张表、同一条 `credential_set` 留痕

### host_auth_check — 凭证登录校验（risk=high，destructive）

用已登记的凭证对目标做**一次**真实登录校验（SMB），可只读列出共享。

| 参数 | 类型 | 缺省 | 说明 |
|---|---|---|---|
| `ip` | string | 必填 | 目标设备，需已登记凭证 |
| `confirm` | bool | **false** | 必须 true 才执行；否则直接拒绝，不发任何认证请求 |
| `check` | enum | `auth` | `auth` 只验密码；`shares` 验证并列共享 |
| `timeout` | int | 15 | 单次尝试超时 |
| `dry_run` | bool | false | 只探测通道，不登录 |

安全与工程约束：

- **只尝试一次**，不重试、不爆破，避免触发账户锁定
- 凭证在模块内解密后只用于子进程，**不进返回值、不进模型上下文**
- 结果区分「密码错」与「网络不通」：`1326 用户名或密码错误` / `1909 账户已锁定` /
  `5 权限不足` / `53 路径不可达` / `1219 凭据冲突` / 超时=无法判定
- 每次尝试写 `host_events`（`auth_ok` / `auth_fail`），成功失败都留痕
- 用 `net use` 建 IPC$ 会话，结束立即 `/delete` 清理

```bash
python -m secagent auth_check --ip 192.168.8.128 --dry-run      # 只看通道
python -m secagent auth_check --ip 192.168.8.128 --check shares --confirm
```

> 实测结论：本机环境对远端 445 的 SMB 报文会被重置（对照组 192.168.8.103/.58 同样被 RST，
> 而回环 SMB 正常），因此在本机无法完成远端凭证校验。模块把这归为"超时/无法判定"，
> 不会误报成密码错误。

### host_facts — 设备配置采集（risk=high，destructive）

用已登记凭证通过 **SSH** 登录，执行**只读**命令采集配置，结果存进 `host_facts` 表（保留最近 10 次快照）。

| 参数 | 类型 | 缺省 | 说明 |
|---|---|---|---|
| `ip` | string | 必填 | 目标设备，需已登记 SSH 凭证 |
| `confirm` | bool | **false** | 必须 true 才登录，否则拒绝且不发请求 |
| `profile` | enum | `basic` | `basic`：OS/内核/CPU/内存/磁盘/负载/运行时长；`full`：另加网卡、路由、DNS、监听端口、账号、服务、包数、cron |
| `timeout` | int | 20 | 连接与命令超时 |
| `dry_run` | bool | false | 只查凭证与端口 |

工程细节：

- **兼容老系统**：OpenSSH 5.3 这类只给 `ssh-rsa`(SHA-1) 的服务器，先常规协商、失败再降级重试
- **主机密钥 TOFU**：首次记录指纹到 `host_keys`，之后每次比对，**指纹变化立即中止**（防中间件冒充/重装未告知）
- **只读命令**：`cat /proc/*`、`df`、`netstat`、`chkconfig`、`rpm -qa | wc -l`，不改目标
- 凭证只在模块内解密，输出里没有明文
- 失败分类：认证失败 / 端口不可达 / 超时 / 指纹变化，分别给不同提示

```bash
python -m secagent facts --ip 192.168.8.35 --confirm --profile full
```

依赖：仅本模块需要 `paramiko`。全局 site-packages 受限时装到项目内：

```bash
python -m pip install paramiko --target ./.deps
set PYTHONPATH=%CD%\.deps
```

### facts_refresh — 批量刷新设备详情（risk=high，destructive）

一次把所有**已登记凭证**的设备逐个登录、采集详情并写库。用户说"更新/刷新详细信息"时走这里。

| 参数 | 类型 | 缺省 | 说明 |
|---|---|---|---|
| `confirm` | bool | **false** | 必须 true，否则只列清单不登录 |
| `profile` | enum | basic | 同 host_facts |
| `only` | string[] | 全部 | 只刷新指定 IP |
| `limit` | int | 50 | 最多处理多少台 |
| `delay_ms` | int | 300 | 每台间隔，避免压垮老设备 |
| `dry_run` | bool | false | 只列将要处理的目标 |

行为：

- 只处理**有凭证**的设备；没凭证的一律跳过并说明（不会去猜密码）
- 凭证协议不是 SSH 的（比如 RDP）跳过，原因写清楚
- 每台成功/失败单独记录，部分失败不影响整体；失败原因区分「协议不支持 / 端口不可达 / 认证失败 / 指纹变化」
- 每台都写 `host_facts` 快照 + `host_events` 审计

```bash
python -m secagent refresh --dry-run                 # 先看清单
python -m secagent refresh --confirm --profile full   # 执行
```

### facts_view — 设备详情快照（只读，risk=low）

"看某台设备的详细信息"走这里：**从 SQLite 读最近一次快照，不登录目标**。
快照可能过期，所以返回里一定带采集时间、相对时间和过期标记。

| 参数 | 说明 |
|---|---|
| `ip` | 目标设备 |
| `db_path` | 缺省 data/secops.db |

返回：`collected_at`、`age_text`（"8 分钟前"）、`stale`（>24h 为 true）、
`derived`（系统/内核/内存/磁盘/运行时长）、`key_facts`（标签+值，可直接排版成表）、
`sections`（原始分节：网卡、路由、监听端口、账号、服务…）。

库里没有快照时**不会自动登录**，而是提示先采集。

三个"看详情"的入口差别：

| 用户想 | 模块 | 数据来源 | 是否登录 |
|---|---|---|---|
| 看某台详情（可能旧） | `facts_view` | SQLite 快照 | 否 |
| 要这台最新的 | `host_facts` | 现场采集 | 是（需确认） |
| 全部刷新 | `facts_refresh` | 现场 ×N | 是（需确认） |

```bash
python -m secagent view --ip 192.168.8.35
```

### config_baseline — 配置基线检查（risk=high，destructive）

登录后执行**只读**检查，给出确定的配置问题（不是 CVE 漏洞验证）：

| 检查项 | 判据 | 级别 |
|---|---|---|
| root 直接登录 SSH | `PermitRootLogin yes/prohibit-password` | 高 |
| 空密码账号 | `/etc/shadow` 第二字段为空 | 严重 |
| 多个 UID=0 账号 | 除 root 外还有 UID=0 | 严重 |
| 免密 sudo | sudoers 含 `NOPASSWD` | 高 |
| 防火墙未启用 | iptables 规则 ≤5 且 firewalld/ufw 未启用 | 高 |
| 数据库端口对外 | 1521/3306/5432/6379/9200/27017 监听 0.0.0.0 | 高 |
| 系统 EOL | CentOS ≤7 等已停止维护版本 | 高 |
| SELinux | 非 enforcing | 中 |
| 密码策略 | PASS_MAX_DAYS>90 或 PASS_MIN_LEN<8 | 中 |
| 内核补丁时效 | 内核包安装超过 365 天 | 中 |
| SUID 文件 | 清单与总数（超时会标注，不报 0） | 提示 |

```bash
python -m secagent baseline --ip 192.168.8.35 --confirm
```

结果写 `baseline_runs` 表（保留最近 10 次），并记 `host_events`。
**边界**：这里不做版本号 → CVE 匹配，也不发 PoC；"OpenSSH 5.3" 只是线索，不是漏洞结论。

## 对话界面

| 路由 | 说明 |
|---|---|
| `GET /` | 聊天页 |
| `POST /api/chat` | 入参 `{"messages":[{"role":"user","content":"…"}]}`，返回 SSE 流 |
| `GET/POST /api/config` | 读取/保存模型地址、模型名、API Key（Key 不回传明文） |
| `GET /api/state` | 资产总览 + 当前模式 |
| `GET /api/modules` | 已注册模块及其 function-calling schema、关键词、示例说法 |

SSE 事件类型：

| 事件 | 含义 |
|---|---|
| `mode` | 当前模式：`llm`（大模型）或 `rule`（未配 Key 的规则模式） |
| `delta` | 一段增量文本（前端按 Markdown 渲染，支持表格） |
| `tool_start` | 开始调用模块，带 `name` / `args` |
| `tool_result` | 模块返回，带 `status` / `summary` / `duration_ms` |
| `error` | 模型或模块异常 |
| `done` | 本次回复结束 |

对话循环最多 6 轮工具调用；工具结果会先压缩（只保留结论、统计和前 25 行明细）
再回灌给模型，避免一次扫描的 100+ 行资产把上下文撑爆。

### 模块关键字面板

界面顶栏「模块」按钮（或 **Ctrl+K**）打开面板，按**分类**分组（资产发现 / 资产查询 / 配置详情 / 凭证与登录），
支持**关键词搜索**（匹配模块名、描述、关键词、示例），点关键词即填入输入框。
数据来自各模块 `ModuleSpec.category` / `keywords` / `examples`——**新增模块自动出现在面板里，前端不用改**。

关键词还会拼进 function-calling 的工具描述（`适用说法：…`），让模型分清"扫描 / 展示 / 查询"这类相近意图，
减少把"看台账"理解成"重新扫描"的情况。

### 中英文切换

设置弹窗（右上角齿轮）里有「中文 / English」切换：

- 界面文案、模块面板（标题/描述/关键词）随语言切换；
- 语言存到 `data/ui_config.json` 的 `lang`，也在 `localStorage` 里留一份，刷新后保持；
- 英文模式下发给模型的消息带 `lang=en`，系统提示会要求它用英文回答（模块名、IP、命令保持原样）；
- 模块英文文案写在 `ModuleSpec.title_en / description_en / keywords_en`，缺省回落到中文。

## 数据表

| 表 | 用途 |
|---|---|
| `hosts` | 资产台账，IP 唯一；`first_seen` 保留首次发现时间，`last_seen` 每次刷新 |
| `ports` | 端口台账，`(host_id, port, proto)` 唯一；消失的端口置 `closed` 并记录 `closed_at` |
| `scans` | 每次扫描的任务记录（网段、耗时、新增/更新/存活数） |
| `host_events` | 变更事件：新资产、字段变化、端口开/关、掉线、凭证变更 |
| `credentials` | 设备登录凭证，与 `hosts` 一对一；密文列 `secret_enc`，只由 `credential_save` 写入 |

**增量更新语义**：同一 IP 重复扫描不会新增行，只更新 `last_seen`、`scan_count`
和真正变化的字段；端口表保留历史关闭记录，供后续"资产变化"类问题使用。

**掉线判定有安全阀**：一次扫描的存活数若低于上次的 50%，判定为扫描残缺（网络抖动/超时），
只提示、不把候选主机标成离线——否则一次抖动会污染整个台账（实测踩过：一次异常扫描把
69 台在线设备标成掉线）。

## 新增一个模块的步骤

1. 在 `secagent/modules/<name>/` 下实现 `run(**params) -> ModuleResult`；
2. 写一个 `ModuleSpec`（`name` 用 snake_case 动词短语，`description` 写清适用场景和副作用）；
3. 在 `secagent/modules/__init__.py` 的 `build_registry()` 里注册；
4. 在 `tests/` 加离线用例，确保不依赖真实设备也能验证解析与分类逻辑。

## 已知限制

* ICMP 被终端防火墙拦截时（本机即如此），发现阶段退化为 ARP 缓存 + TCP 探活，
  **全程不响应扫描的主机会被漏掉**（本次 119 条 ARP 记录中 11 台未确认）。
* 只探测 40 个常见端口，非标端口的服务不会被发现；可用 `ports` 参数扩展。
* 设备类型是启发式推断（端口 + 厂商 + 是否网关），`confidence` 字段标注置信度。
* 未做漏洞验证，只做服务识别；TCP connect 扫描会在目标日志留痕。

## 赞赏支持

如果这个项目帮你省了时间，可以请我喝杯咖啡。金额随意，心意到了就行。

<details>
<summary>展开赞赏码（微信 / 支付宝）</summary>

<br>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/reward-wechat.jpg" width="250" alt="微信赞赏码"><br>
      <sub>微信</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/reward-alipay.jpg" width="250" alt="支付宝赞赏码"><br>
      <sub>支付宝</sub>
    </td>
  </tr>
</table>

</details>

