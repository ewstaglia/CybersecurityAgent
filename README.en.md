# secagent — capability module layer for a network security ops agent

[中文](README.md) | English

Beneath the conversation layer (LLM understands the request → breaks it into module calls) sits the **module layer** described here:
each ops capability is packaged as a self-describing module, so the agent can pick and call one from its JSON Schema alone,
with no need to understand the internals.

> User manual (Chinese): `docs/使用手册.md`, also available as `docs/SecAgent-使用手册.pdf` / `.docx`
> User manual (English): `docs/Manual-en.md`, or `docs/SecAgent-User-Manual.pdf` / `.docx`
> Includes UI screenshots, a module-by-module walkthrough of all 12, and an FAQ.

## Directory layout

```
secagent/                 module layer
├── core/
│   ├── contract.py      # module contract: ModuleSpec / ModuleResult / param validation
│   ├── registry.py      # registry: tool_schema generation + param validation + error normalization
│   ├── db.py            # SQLite inventory: hosts / ports / scans / host_events / credentials / host_facts
│   └── secrets.py       # credential encryption (DPAPI / local key fallback)
├── modules/
│   ├── lan_scan/        # LAN asset scan (active probing)
│   │   ├── module.py    # module entry (orchestration + persistence + report)
│   │   ├── discovery.py # subnet inference / ARP / ICMP / NetBIOS naming
│   │   ├── portscan.py  # TCP connect probing + banner fingerprinting
│   │   ├── classify.py  # port/vendor → device type inference
│   │   └── oui.py       # MAC vendor database (OUI)
│   ├── asset_query/     # asset inventory query (read-only)
│   │   └── module.py
│   ├── asset_table/     # asset inventory table view (read-only)
│   │   └── module.py
│   ├── credential/      # device credential registry (encrypted writes)
│   │   └── module.py
│   ├── auth_check/      # credential login check (SMB)
│   │   └── module.py
│   ├── host_facts/      # log in and collect config (SSH)
│   │   └── module.py
│   ├── facts_refresh/   # bulk-refresh details for every credentialed device
│   │   └── module.py
│   └── facts_view/      # read stored detail snapshots from the DB (read-only)
│       └── module.py
│   └── baseline/        # config baseline check (SSH, read-only)
│       └── module.py
└── cli.py               # CLI entry point (verify modules without going through the agent)

agentui/                  chat UI
├── app.py               # Flask: static page + SSE streaming API
├── agent.py             # chat loop: LLM decides → calls module → result fed back
├── llm.py               # OpenAI-compatible streaming client
├── config.py            # model URL/key config (env vars > ui_config.json)
└── static/index.html    # single-page chat UI (zero frontend dependencies)

tests/test_core.py        offline self-tests
start_ui.bat              one-click UI launcher
```

## Quick start

```bash
# 1) chat UI (recommended)
python -m agentui          # or double-click start_ui.bat, then open http://127.0.0.1:8771
                           # if the port is taken it shifts to the next one (8771→8772…) and prints the real address
# 2) run a module straight from the CLI
python -m secagent lan_scan
# 3) self-tests
python -m unittest discover -s tests -v
```

On first launch the UI runs in **rule mode** (no key needed): it recognizes scan and inventory-style commands.
Click the ⚙ in the top-right corner and enter a key for any OpenAI-compatible endpoint (DeepSeek / Qwen / local vLLM),
and it switches to **LLM mode**, where the model decides which module to call.

You can also inject the settings through environment variables instead of writing a config file:

```bash
set SECAGENT_API_KEY=sk-xxx
set SECAGENT_BASE_URL=https://api.deepseek.com/v1
set SECAGENT_MODEL=deepseek-chat
```

## Module contract

```python
ModuleSpec(
    name="lan_scan",           # unique name = the function name used for function calling
    title="LAN asset scan",
    description="...",         # "when should I be called", as read by the LLM
    parameters={...},          # JSON Schema, dropped straight into the tools params
    handler=self.run,          # the actual implementation
    risk="medium",             # low / medium / high
    destructive=False,         # when True, automatic execution is blocked by default
)
```

Every call returns the same envelope:

```python
ModuleResult(
    status="success",          # success / partial / error
    summary="Scanned 192.168.8.0/24: 108 hosts alive…",   # one line for the LLM to read
    data={"hosts": [...], "stats": {...}},                # structured data for programs
    artifacts=["reports/lan_scan_20261124_142001.csv"],   # files written to disk
    error=None,
    duration_ms=18600,
)
```

Registration and dispatch:

```python
from secagent.core.registry import build_default_registry

registry = build_default_registry()
registry.tool_schemas()                     # → the tools handed straight to the LLM
result = registry.dispatch("lan_scan", {"subnet": "192.168.8.0/24"})
```

## Implemented modules

### lan_scan — LAN asset scan (active probing, risk=medium)

Scans the local subnet (or a given one) for live hosts, probes characteristic server ports,
grabs SSH/HTTP/TLS fingerprints to infer device type, and **incrementally** updates basic info such as IP/ports/type in SQLite.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `subnet` | string | auto-detect | target subnet(s), e.g. `192.168.8.0/24`; comma-separate multiple |
| `ports` | int[] | 40 common server ports | ports to probe |
| `timeout_ms` | int | 350 | per-port timeout |
| `include_non_server` | bool | false | whether results include non-server devices |
| `exclude_ips` | string[] | [] | IPs to exclude |
| `max_hosts` | int | 1024 | upper bound on host count |
| `resolve_dns` | bool | true | reverse DNS + NetBIOS for hostnames |
| `db_path` | string | data/secops.db | SQLite path |

CLI:

```bash
python -m secagent modules                  # list registered modules and schemas
python -m secagent lan_scan                 # auto-detect the subnet and scan
python -m secagent lan_scan --all           # include non-server devices
python -m secagent lan_scan --json          # structured output
python -m unittest discover -s tests -v     # offline self-tests
```

### asset_query — asset inventory query (read-only, risk=low)

Looks up already-registered assets in SQLite with **no scanning and no connections to targets**, returning in milliseconds.
Questions like "how many web servers are in the inventory" go through this module instead of rescanning.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `server_only` | bool | true | servers only |
| `device_type` | string | empty | fuzzy filter by type; values are the Chinese labels stored in the DB, e.g. `Web`, `数据库`, `Windows`, `文件` |
| `keyword` | string | empty | matches IP / hostname / MAC / vendor |
| `port` | int | empty | only hosts with this port open |
| `status` | enum | `up` | `up` / `down` / `any` |
| `limit` | int | 50 | max rows returned (≤500) |
| `include_events` | bool | false | attach the most recent change events |

Returns `data`: `count` (total matches), `hosts` (details), `stats` (whole-DB statistics), `events` (optional).

### asset_table — asset inventory table view (read-only, risk=low)

The "viewing" module: dumps the basic info from the DB as one whole table, with a **fixed sort order**,
and always carries data freshness.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `servers_only` | bool | false | servers only |
| `limit` | int | 0 | max rows; 0 = all |
| `db_path` | string | data/secops.db | SQLite path |

Sort rule: **hosts with a hostname first → by device type (Web/database/Linux/Windows/file/DNS/mail/FTP/application/container/…) → ascending IP within a type**.

Because it only reads the DB and never scans, the result always includes:

- `header`: `数据更新时间：2026-11-24 14:53:18（19 分钟前），来自扫描 #6 192.168.8.0/24` (this line is produced by the module and stays Chinese), e.g. the module returns the data timestamp, relative age and source scan
- `last_updated` / `last_updated_text` / `age_text`: machine-readable time and relative time
- `stale`: true once older than 24 hours; `notice` then warns "may be out of date"
- `markdown`: the whole table, already sorted; the agent is told to output it verbatim and not re-sort it

```bash
python -m secagent asset_table            # table in the terminal
python -m secagent asset_table --servers-only --limit 20
```

### asset_diff — asset change diff (read-only, risk=low)

Compares changes over a window of time; all data comes from records already in the DB (no network, no logins):

| Change type | Data source |
|---|---|
| New hosts / first seen | `hosts.first_seen` (a first batch is merged into one entry, no spam) |
| Hosts offline | `hosts.status='down'` with a `host_down` event inside the window |
| Dropped and recovered | total count only, not itemized (avoids scan-jitter spam) |
| Ports newly opened / closed | `ports.first_seen` / `ports.closed_at` |
| Disk, reboot, OS changes | `host_facts` last snapshot in the window vs. before it (or the window's first snapshot) |
| New/fixed baseline findings | two `baseline_runs` results compared by finding.id |

```bash
python -m secagent diff --hours 24
python -m secagent diff --hours 6 --ip 192.168.8.35
```

Note: this only reflects changes **recorded in the DB**. If no scan/collection/baseline ran during the window, there is nothing to report.

### remote_exec — remote read-only execution (risk=high, destructive)

Runs read-only commands in bulk against whitelisted devices that hold SSH credentials. **No free-form shell**:

| action | Command | Parameters |
|---|---|---|
| `uptime` / `disk` / `memory` / `kernel` | `uptime` / `df -h` / `free -m` / `uname -a` | - |
| `top_cpu` | `ps aux --sort=-%cpu \| head -n 11` | - |
| `listening` | `ss -tuln \|\| netstat -tuln` | - |
| `users` | `who; last -n 10` | - |
| `dmesg` | `dmesg \| tail -n 30` | - |
| `service_status` | `systemctl status` / `service status` | `service` |
| `log_tail` | `tail -n N /var/log/...` | `path` (must be under /var/log), `lines` (1–500) |
| `package` | `rpm -q` / `dpkg -l` | `package` |

Injection defense: every parameter is regex-validated (service names `[A-Za-z0-9_.@-]`, package names `[A-Za-z0-9_.+-]`, paths must be
under `/var/log/` and contain no `..`); commands are assembled from templates and **never go through shell variables**.

```bash
python -m secagent exec --action disk --ips 192.168.8.35 --confirm
python -m secagent exec --action service_status --service nginx --confirm
python -m secagent exec --action log_tail --path /var/log/messages --lines 50 --confirm
```

Read-only, therefore safe: no reboot, delete, or modify commands; every execution writes `host_events` (`exec_run`).

### credential_save — device credential registry (risk=medium)

The user supplies login credentials (username + password/private key); they are encrypted and stored in SQLite together with basic device info,
for later login-type modules to use. **Credentials can only be written through this module**; `lan_scan` / `asset_query` / `asset_table` never touch that table.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `ip` | string | ✓ | target device; must already be in the asset inventory |
| `username` | string | ✓ | login account |
| `password` | string | one of the two | login password |
| `private_key` | string | one of the two | private key contents |
| `secret_type` | enum | | `password` / `key`, defaults to password |
| `protocol` | enum | | `ssh` / `rdp` / `web` / `other`, defaults to ssh |
| `port` | int | | defaults per protocol (22/3389/443) |
| `note` | string | | free-form note |

**Missing credentials are an error**: IP only with no username → `缺少用户名` ("missing username"); a username but neither password nor private key →
`缺少凭证内容，我不会猜测、也不会用占位符代替真实凭证` ("missing credential contents — I won't guess, and I won't put placeholders in place of real credentials").
The agent side is likewise told to ask first and call second — no fabrication.

Security design:

- Encryption: **DPAPI** on Windows (bound to the current user — unreadable under a different user or machine); other platforms fall back to `data/.secret.key` + HMAC verification
- Only ciphertext reaches the DB, e.g. `dpapi:AQAAANCMnd8BFdERj…`
- Every return value is redacted (`secret: "******"`); neither the model nor the logs ever see plaintext
- Write trail: one `credential_set` row in `host_events`
- The inventory gains an extra "credential" column showing `✓ username`; **the column only appears when credentials exist in the DB**

```bash
python -m secagent credential --ip 192.168.8.107 --user root --password 'xxx'
python -m secagent credential --ip 192.168.8.107 --user root --ask   # interactive prompt, kept out of command history
```

### credential_import — bulk credential import from a spreadsheet (risk=high, destructive)

For the "20+ devices and I have a spreadsheet" case: hand the xlsx / csv to the chat UI and import it in one go.

Usage: click "＋表" (add table) left of the input box (or drag the file into the window) → spreadsheet parse preview →
press Enter; the agent first runs a **pre-check** and reports back, and only writes to the DB after you say "continue".

**Two steps, so you never write a whole sheet of people wrong in one shot:**

| Step | Arguments | Behavior |
|---|---|---|
| Pre-check | `dry_run=true` (default) | parse only; report how many devices can be imported, which are not in the inventory, which already have credentials, which rows are bad |
| Write | `dry_run=false` + `confirm=true` | encrypt and write device by device, returning each result |

| Parameter | Type | Required | Description |
|---|---|---|---|
| `source` | string | ✓ | uploaded file id `upload:xxxxxxxx`, or a file path on the server |
| `sheet` | string | | xlsx sheet name; defaults to the first |
| `ip_col` / `username_col` / `secret_col` | string | | column name or 1-based column number; set them when auto-detection fails |
| `port_col` / `protocol_col` / `note_col` | string | | same as above |
| `dry_run` | bool | | default true (pre-check only) |
| `overwrite` | bool | | whether to overwrite existing credentials; default false |
| `confirm` | bool | | must be explicitly true to write |

**Automatic column detection** (case-, space-, and underscore-insensitive):

- IP: `ip` / `IP地址` / `地址` / `主机IP` / `设备地址` / `address`
- Username: `用户名` / `用户` / `账号` / `账户` / `登录名` / `user` / `username` / `login`
- Password: `密码` / `口令` / `password` / `pwd` / `私钥` / `private_key` / `key`
- Port: `端口` / `port`; auth type: `认证方式` / `协议` / `auth` / `type`; note: `备注` / `note`

**Parse rules** (nothing is silently dropped):

- single-cell title rows (e.g. "Credential list") are skipped; the header is "the first row with values in at least two columns"
- blank rows are ignored; duplicate IPs within one sheet keep only the first
- bad rows (invalid IP / empty username / empty password / out-of-range port) are **reported with their row numbers** and never enter the DB
- values that look like a `-----BEGIN …` private key are stored as `secret_type=key`; the rest as passwords

**Security handling:**

- uploads land in `data/uploads/` and are **deleted immediately after a successful import**; un-imported files are cleaned at startup once older than 24 hours
- passwords stay in memory only and go through the same encryption on the way to the DB (DPAPI / local key)
- previews, summaries, and the module's returned `data` never contain plaintext passwords (asserted in tests)
- IPs that are not in the inventory are skipped by default; no assets are invented — to add one, scan first
- every write goes through the same table as `credential_save`, with the same `credential_set` trail

### host_auth_check — credential login check (risk=high, destructive)

Performs **one** real login check (SMB) against the target with a registered credential; can also list shares read-only.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `ip` | string | required | target device; needs a registered credential |
| `confirm` | bool | **false** | must be true to run; otherwise the call is refused and no auth request is sent |
| `check` | enum | `auth` | `auth` checks the password only; `shares` authenticates and lists shares |
| `timeout` | int | 15 | per-attempt timeout |
| `dry_run` | bool | false | probe the channel only, no login |

Security and engineering constraints:

- **One attempt only** — no retries, no brute force, so accounts don't get locked
- credentials are decrypted inside the module and used only for the subprocess; **they never enter the return value or the model context**
- results distinguish "wrong password" from "network down": `1326` wrong username or password / `1909` account locked /
  `5` access denied / `53` path unreachable / `1219` credential conflict / timeout = undecidable
- every attempt writes `host_events` (`auth_ok` / `auth_fail`); success and failure both leave a trail
- builds an IPC$ session with `net use` and cleans it up immediately with `/delete`

```bash
python -m secagent auth_check --ip 192.168.8.128 --dry-run      # channel check only
python -m secagent auth_check --ip 192.168.8.128 --check shares --confirm
```

> Field finding: on this machine, SMB packets to remote port 445 get reset (control hosts 192.168.8.103/.58 are RST too,
> while loopback SMB works), so remote credential checks cannot complete here. The module classifies this as "timeout/undecidable"
> and never misreports it as a wrong password.

### host_facts — device config collection (risk=high, destructive)

Logs in over **SSH** with a registered credential and runs **read-only** commands to collect config; the result goes into the `host_facts` table
(the last 10 snapshots are kept).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `ip` | string | required | target device; needs a registered SSH credential |
| `confirm` | bool | **false** | must be true to log in; otherwise refused with no request sent |
| `profile` | enum | `basic` | `basic`: OS/kernel/CPU/memory/disk/load/uptime; `full`: adds NICs, routes, DNS, listening ports, accounts, services, package count, cron |
| `timeout` | int | 20 | connect and command timeout |
| `dry_run` | bool | false | check only the credential and port |

Engineering details:

- **Old-system compatibility**: for servers like OpenSSH 5.3 that only offer `ssh-rsa`(SHA-1), negotiate normally first and retry with a downgrade on failure
- **Host key TOFU**: record the fingerprint in `host_keys` on first contact, compare on every later connection, and **abort immediately if the fingerprint changes** (guards against impostors/reinstalls without notice)
- **Read-only commands**: `cat /proc/*`, `df`, `netstat`, `chkconfig`, `rpm -qa | wc -l` — nothing on the target is modified
- credentials are decrypted only inside the module; the output contains no plaintext
- failure classes: auth failure / port unreachable / timeout / fingerprint change, each with its own message

```bash
python -m secagent facts --ip 192.168.8.35 --confirm --profile full
```

Dependency: only this module needs `paramiko`. If the global site-packages is restricted, install it into the project:

```bash
python -m pip install paramiko --target ./.deps
set PYTHONPATH=%CD%\.deps
```

### facts_refresh — bulk refresh of device details (risk=high, destructive)

Logs into every device that has a **registered credential**, one by one, collects details, and writes them to the DB. "update/refresh the details" lands here.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `confirm` | bool | **false** | must be true; otherwise it only lists the targets and logs into nothing |
| `profile` | enum | basic | same as host_facts |
| `only` | string[] | all | refresh only these IPs |
| `limit` | int | 50 | max devices to process |
| `delay_ms` | int | 300 | delay between devices, so old gear isn't overwhelmed |
| `dry_run` | bool | false | list the targets that would be processed |

Behavior:

- only **credentialed** devices are processed; the rest are skipped with an explanation (it does not guess passwords)
- devices whose credential protocol isn't SSH (RDP, say) are skipped, with the reason spelled out
- each device's success/failure is recorded separately; a partial failure doesn't stop the run; reasons distinguish "protocol unsupported / port unreachable / auth failure / fingerprint change"
- every device gets a `host_facts` snapshot plus a `host_events` audit row

```bash
python -m secagent refresh --dry-run                 # preview the list first
python -m secagent refresh --confirm --profile full   # execute
```

### facts_view — device detail snapshot (read-only, risk=low)

"Show the details of device X" lands here: **read the latest snapshot from SQLite, never log in to the target**.
Snapshots can go stale, so the result always carries the collection time, a relative time, and a stale flag.

| Parameter | Description |
|---|---|
| `ip` | target device |
| `db_path` | defaults to data/secops.db |

Returns: `collected_at`, `age_text` ("8 minutes ago"), `stale` (true past 24h),
`derived` (OS/kernel/memory/disk/uptime), `key_facts` (label + value, ready to lay out as a table),
`sections` (raw sections: NICs, routes, listening ports, accounts, services…).

With no snapshot in the DB it **won't log in automatically**; it tells you to collect first.

The three "show details" entry points, compared:

| You want | Module | Data source | Logs in? |
|---|---|---|---|
| Details for one device (possibly stale) | `facts_view` | SQLite snapshot | No |
| The freshest data for this one | `host_facts` | live collection | Yes (needs confirm) |
| Refresh everything | `facts_refresh` | live ×N | Yes (needs confirm) |

```bash
python -m secagent view --ip 192.168.8.35
```

### config_baseline — config baseline check (risk=high, destructive)

Logs in and runs **read-only** checks that report definite configuration problems (not CVE vulnerability testing):

| Check | Criterion | Severity |
|---|---|---|
| Direct root SSH login | `PermitRootLogin yes/prohibit-password` | High |
| Accounts with empty passwords | second field of `/etc/shadow` is empty | Critical |
| Multiple UID=0 accounts | another UID=0 besides root | Critical |
| Passwordless sudo | sudoers contains `NOPASSWD` | High |
| Firewall not enabled | ≤5 iptables rules and firewalld/ufw not enabled | High |
| Database ports exposed | 1521/3306/5432/6379/9200/27017 listening on 0.0.0.0 | High |
| OS end-of-life | versions past end of maintenance, e.g. CentOS ≤7 | High |
| SELinux | not enforcing | Medium |
| Password policy | PASS_MAX_DAYS>90 or PASS_MIN_LEN<8 | Medium |
| Kernel patch age | kernel package installed more than 365 days ago | Medium |
| SUID files | listing and count (flagged on timeout, never reported as 0) | Info |

```bash
python -m secagent baseline --ip 192.168.8.35 --confirm
```

Results go to the `baseline_runs` table (last 10 runs kept) and are recorded in `host_events`.
**Boundary**: no version → CVE matching and no PoC is ever sent; "OpenSSH 5.3" is a lead, not a vulnerability verdict.

## Chat UI

| Route | Description |
|---|---|
| `GET /` | chat page |
| `POST /api/chat` | takes `{"messages":[{"role":"user","content":"…"}]}`, returns an SSE stream |
| `GET/POST /api/config` | read/save model URL, model name, API key (the key is never returned in plaintext) |
| `GET /api/state` | asset overview + current mode |
| `GET /api/modules` | registered modules with their function-calling schema, keywords, and example phrasings |

SSE event types:

| Event | Meaning |
|---|---|
| `mode` | current mode: `llm` (model) or `rule` (rule mode, no key configured) |
| `delta` | a chunk of incremental text (the frontend renders Markdown, tables supported) |
| `tool_start` | a module call starts, with `name` / `args` |
| `tool_result` | module returned, with `status` / `summary` / `duration_ms` |
| `error` | model or module error |
| `done` | end of this reply |

The chat loop allows at most 6 rounds of tool calls; tool results are compressed first (keeping only the conclusion, statistics, and the first 25 detail rows)
before being fed back to the model, so a single scan's 100+ asset rows don't blow up the context.

### Module keyword panel

The "Modules" button in the top bar (or **Ctrl+K**) opens a panel grouped by **category** (asset discovery / asset query / config details / credentials & login),
with **keyword search** (matching module name, description, keywords, examples); clicking a keyword fills it into the input box.
The data comes from each module's `ModuleSpec.category` / `keywords` / `examples` — **a new module shows up in the panel automatically, no frontend changes needed**.

Keywords are also folded into the function-calling tool description (`适用说法：…` — "when to use: …"), helping the model tell apart near-synonymous intents
like "scan / show / query" and reducing the cases where it reads "show the inventory" as "rescan".

### Chinese/English toggle

The settings dialog (gear icon, top right) has a "中文 / English" toggle:

- UI strings and the module panel (title/description/keywords) follow the language;
- the language is stored as `lang` in `data/ui_config.json` and mirrored in `localStorage`, so it survives a refresh;
- in English mode, messages sent to the model carry `lang=en` and the system prompt asks it to answer in English (module names, IPs, and commands stay as-is);
- English module text lives in `ModuleSpec.title_en / description_en / keywords_en`, falling back to Chinese when missing.

## Data tables

| Table | Purpose |
|---|---|
| `hosts` | asset inventory, IP is unique; `first_seen` keeps the first-seen time, `last_seen` refreshes on every scan |
| `ports` | port ledger, `(host_id, port, proto)` unique; ports that disappear are marked `closed` with `closed_at` recorded |
| `scans` | one record per scan job (subnet, duration, added/updated/alive counts) |
| `host_events` | change events: new assets, field changes, ports opening/closing, hosts dropping off, credential changes |
| `credentials` | device login credentials, one-to-one with `hosts`; ciphertext column `secret_enc`, written only by `credential_save` |

**Incremental update semantics**: rescanning the same IP adds no rows; it only updates `last_seen`, `scan_count`,
and fields that actually changed. The port table keeps historical closed records for later "what changed" questions.

**Offline detection has a safety valve**: if a scan's live count falls below 50% of the previous scan, it is treated as a truncated scan
(network jitter/timeouts) — the module only warns and does not mark candidate hosts offline; otherwise one hiccup would poison the whole inventory
(we've been burned: one bad scan marked 69 online devices as offline).

## Adding a module

1. implement `run(**params) -> ModuleResult` under `secagent/modules/<name>/`;
2. write a `ModuleSpec` (`name` as a snake_case verb phrase; `description` should state when to use it and what side effects it has);
3. register it in `build_registry()` in `secagent/modules/__init__.py`;
4. add offline cases under `tests/` so parsing and classification logic can be verified without real devices.

## Known limitations

* When endpoint firewalls block ICMP (as on this machine), discovery degrades to ARP cache + TCP liveness,
  and **hosts that never answer a scan are missed** (11 of 119 ARP entries were unconfirmed in the last run).
* Only 40 common ports are probed, so services on non-standard ports are missed; extend with the `ports` parameter.
* Device type is a heuristic inference (ports + vendor + whether it is a gateway); the `confidence` field records the confidence.
* No vulnerability verification, only service identification; TCP connect scans leave traces in target logs.

## Support the project

If this project saved you some time, you can buy me a coffee. Any amount is fine — it's the thought that counts.

<details>
<summary>Show the tip QR codes (WeChat / Alipay)</summary>

<br>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/reward-wechat.jpg" width="250" alt="WeChat tip QR code"><br>
      <sub>WeChat</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/reward-alipay.jpg" width="250" alt="Alipay tip QR code"><br>
      <sub>Alipay</sub>
    </td>
  </tr>
</table>

</details>
