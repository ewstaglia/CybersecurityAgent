# SecAgent User Manual

> Version 1.0 · 2026-12 · Applies to the current release with 12 modules
>
> Screenshots in this manual use demo data (subnet `10.20.30.0/24`, all assets are
> fictitious). In real use you see your own intranet data.

---

## Contents

1. [What It Is](#1-what-it-is)
2. [Quick Start](#2-quick-start)
3. [Interface Tour](#3-interface-tour)
4. [How to Talk to It](#4-how-to-talk-to-it)
5. [Module Reference](#5-module-reference)
6. [Typical Scenarios](#6-typical-scenarios)
7. [Data, Credentials, and Security](#7-data-credentials-and-security)
8. [FAQ](#8-faq)
9. [Extending: Adding a Module](#9-extending-adding-a-module)
10. [Appendix](#10-appendix)

---

## 1. What It Is

SecAgent is **an intranet operations console that takes instructions in natural language**.

You say plain words in the chat box — "scan this subnet", "take a look at the database servers", "run a configuration baseline check on this machine" — and it works out what you want, calls the matching module, and hands the results back as a table or a conclusion.

It solves the problem of "SSH-ing into one machine at a time to type commands, with results scattered across terminals": scan results, credentials, configuration snapshots, and baseline findings all land in a local SQLite database that you can query and compare again and again.

### What it does

| Category | Capability |
|---|---|
| Asset discovery | Scan a subnet; identify live hosts, open ports, device types, hostnames, vendors |
| Asset query | Filter by type/port/keyword; full inventory table; change comparison over a time window |
| Credential management | Single-host registration, bulk import from a spreadsheet, login verification (SMB); all stored encrypted |
| Configuration details | Log in over SSH to collect system/hardware/network/account information into a snapshot you can review anytime |
| Security assessment | 11 configuration baseline checks (direct root login, passwordless sudo, firewall, EOL, etc.) |
| Remote execution | Whitelisted read-only commands (disk, memory, processes, service status, logs, packages) |

### What it doesn't do (capability boundaries)

This part matters, to avoid misunderstandings:

- **No exploitation, no CVE verification.** Without a reliable version database and PoCs there is no "vulnerability scanning" capability;
  the configuration baseline check gives you **configuration risk leads**, not vulnerability verdicts.
- **No password brute-forcing.** Neither the compliance risk nor the account-lockout risk is worth it.
- **Doesn't modify the target system.** All modules are read-only; `remote_exec` only allows whitelisted read-only commands.
- **Doesn't send data out.** Data is stored only on this machine in `data/secops.db`; apart from the LLM endpoint you configure,
  no asset information is sent to any third party.

---

## 2. Quick Start

### 2.1 Requirements

| Item | Requirement |
|---|---|
| Operating system | Windows 10/11 (Linux/macOS also supported; the credential encryption method switches automatically) |
| Python | 3.9 or later |
| Network | Able to reach the target subnet you want to manage (blocked ICMP is fine — it automatically falls back to TCP probing) |
| Browser | Any modern browser: Edge / Chrome / Firefox |

### 2.2 Installation

```bash
git clone https://github.com/ewstaglia/CybersecurityAgent.git
cd CybersecurityAgent
python -m pip install -r requirements.txt
```

If package installs are slow on your corporate network, add a mirror:

```bash
python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
```

### 2.3 Starting

Double-click **`start_ui.bat`** in the project root, or run this in the project directory:

```bash
python -m agentui
```

Output like this means it worked:

```
SecAgent console started: http://127.0.0.1:8771
```

Open that address in your browser. **Closing the startup window = stopping the service.**

> **What if the port is already in use?**
> The program starts at 8771 and automatically walks forward to a free port (8772, 8773…); trust the address printed in the window.
> If the printed address doesn't match an old page you have open, an old process is most likely still holding the port — close it and start again.

### 2.4 Configuring the model

Click **⚙** in the top-right corner to open `Settings`:

![Settings](images/05-设置.png)

| Field | What to enter |
|---|---|
| Endpoint | `https://api.deepseek.com/v1` (any OpenAI-compatible endpoint works) |
| Model name | `deepseek-chat` |
| API Key | Your key, e.g. `sk-…`. After saving only the tail is shown; leave blank to keep the current one |

After saving, the indicator at the top changes from `Rule mode` to `LLM mode`.

**You can use it without a key**, but only in `Rule mode`: it recognizes fixed phrasings only (e.g. "scan 192.168.1.0/24",
"show the asset inventory"), and any slight rewording falls through. Configuring a key is recommended.

### 2.5 Your first scan

Type this in the input box:

```
scan 192.168.1.0/24
```

Press Enter. You will see a green tool-call line, and about 20 seconds later:

```
Scan complete: 42 hosts alive, 38 of them servers, 156 open ports.
```

The data is now in the local database. Next, ask "show the asset inventory" and it gives you the whole table.

![Home](images/01-首页.png)

---

## 3. Interface Tour

The interface has only three parts: the top bar, the conversation area, and the input box.

| Where | Element | Purpose |
|---|---|---|
| Top bar, left | `SecAgent` | Product name |
| Top bar, right | **`Modules`** | Opens the "Modules & Commands" panel to browse the 12 modules and search keywords (shortcut `Ctrl+K`) |
| Top bar, right | **＋** | Start a new session (clears the context, leaves the database untouched) |
| Top bar, right | **⚙** | Configure the model endpoint and key, and the interface language |
| Center | Conversation area | Your messages sit in blue bubbles on the right; answers appear on the left and can render tables, lists, and code blocks |
| Conversation area | Tool line | For example `● asset_query completed`, one small line telling you which module actually ran |
| Bottom, left | **＋** | Upload a credential spreadsheet (xlsx / csv); you can also drag a file into the window |
| Bottom, center | Input box | Type your request; `Enter` sends, `Shift+Enter` inserts a newline |
| Bottom, right | **`Send`** | Submit |

### Switching languages

The settings dialog (**⚙** in the top-right corner) has a row labeled `Language` with two buttons: `中文` / `English`.

- Clicking takes effect immediately; there is no need to press save;
- The choice is persisted: the backend writes it into `data/ui_config.json` under `lang`, and the browser keeps a copy too, so a refresh or restart keeps the same language;
- After switching, the interface text, the module panel (titles/descriptions/keywords), buttons, and error messages all change with it;
- In English mode the agent also answers in English (module names, IPs, and commands stay as they are).

To switch back to Chinese, just click `中文` again; conversation history is not lost.

### How to use the module panel

![Module panel](images/02-模块面板.png)

- The top shows the number of modules and keywords
- Below are category tabs: `All`, `Asset discovery`, `Asset query`, `Configuration details`, `Credentials & login`, `Security assessment`
- Each module card shows: category, name, risk level (`Read-only` / `Needs confirm`), description, keywords
- Click any keyword to put that word straight into the input box
- The search box filters by words such as "device, port, password, config"

### What a conversation looks like

![Conversation result](images/03-对话结果.png)

Three things are worth noticing:

1. The green-dot line at the top is the module it actually called (`asset_query`), not a guess;
2. Every row in the table comes from the database, and the end states the data's timestamp ("last scan was 2026-12-07 10:52");
3. If the data may be stale, it proactively reminds you "you can rescan if you need the latest state".

---

## 4. How to Talk to It

### 4.1 Just say what you want

No need to memorize command names or parameter formats. All of the following phrasings are recognized correctly:

| What you want | You can say |
|---|---|
| Scan a subnet | scan 192.168.1.0/24 / show me the machines in this subnet |
| Query the inventory | asset inventory / list all servers / how many web servers are there |
| Query by port | which machines have 3389 open / find hosts with port 445 |
| See changes | compare changes over the last 24 hours / did any new machines come online yesterday |
| Register a credential | register SSH account root for 192.168.1.20, password is … |
| Bulk import | (upload a spreadsheet and press Enter) / import this credential sheet |
| Login verification | verify whether the password for 192.168.1.20 is correct |
| Collect configuration | collect the configuration of 192.168.1.20 / show this machine's hardware |
| View a snapshot | configuration details for 192.168.1.20 |
| Baseline check | run a configuration baseline check on 192.168.1.20 / is this machine's security configuration compliant |
| Remote troubleshooting | show the disk on 192.168.1.20 / check the nginx service status / show the last 50 lines of /var/log/messages |

### 4.2 Say these three things

A sentence that contains all three usually gets the most accurate result:

1. **Scope**: which subnet, which machine (IP or hostname)
2. **Conditions**: servers only, only those with 443 open, the last 24 hours
3. **Desired form**: a table, a one-line conclusion, sorted by what

### 4.3 When it asks you back

For operations that involve "logging in to a target machine" or "writing to the database", it does not execute directly — it asks first:

| Operation | What you'll see |
|---|---|
| Collect configuration / baseline check / bulk refresh / remote execution | "This requires logging in to 3 devices to run read-only collection. Continue?" |
| Login verification | "This will perform one SMB authentication against 192.168.1.20. Confirm?" |
| Importing credentials into the database | You first get a pre-check report (how many can be imported, how many already exist, how many rows have problems); it writes only after you say "continue" |

It executes only after you say "confirm", "okay", or "continue"; say "never mind" and it stops. This is a hard gate, not a hint.

### 4.4 Context within a session

You can keep asking in the same session:

```
You: scan 192.168.1.0/24
It: scan complete, 42 hosts alive…
You: servers only
It: (filters the previous result) there are 3 database servers in the asset database…
You: what about the configuration of 192.168.1.35
It: (calls facts_view to read the snapshot)
```

Clicking **＋** in the top bar opens a new session: the context is cleared, but everything in the database is still there.

---

## 5. Module Reference

There are 12 modules in total. Risk levels:

- **`Read-only`**: does not log in to targets and changes nothing; use it freely
- **`Needs confirm`**: logs in to targets or writes the local database; you must approve before it runs

| # | Module | Category | Risk | One-liner |
|---|---|---|---|---|
| 1 | `lan_scan` | Asset discovery | Read-only | Scan a subnet and update the asset database |
| 2 | `asset_query` | Asset query | Read-only | Query assets by condition |
| 3 | `asset_table` | Asset query | Read-only | Full inventory table |
| 4 | `asset_diff` | Asset query | Read-only | Changes over a time window |
| 5 | `credential_save` | Credentials & login | Read-only* | Register a single credential (encrypted write) |
| 6 | `credential_import` | Credentials & login | Needs confirm | Bulk import credentials from a spreadsheet |
| 7 | `host_auth_check` | Credentials & login | Needs confirm | Verify whether an account password works |
| 8 | `host_facts` | Configuration details | Needs confirm | Collect one host's configuration over SSH |
| 9 | `facts_refresh` | Configuration details | Needs confirm | Bulk-collect every device with a credential |
| 10 | `facts_view` | Configuration details | Read-only | Read configuration snapshots from the database |
| 11 | `config_baseline` | Security assessment | Needs confirm | 11-point configuration baseline check |
| 12 | `remote_exec` | Configuration details | Needs confirm | Whitelisted read-only commands |

* `credential_save` writes only to the local encrypted database and never touches the target, so the interface marks it `Read-only`.

---

### 5.1 `lan_scan`: LAN asset scan

**What it does**: probes a subnet, identifies each machine's open ports, device type, hostname, and vendor, and writes them into the asset database.

**When to use it**: building the inventory for the first time; suspecting that a new device came online; asset data is too old and you want to refresh it.

**Main parameters**

| Parameter | Description | Default |
|---|---|---|
| `subnet` | Subnet, e.g. `192.168.1.0/24`; separate multiple with commas | Leave blank to auto-detect the local subnet |
| `ports` | List of TCP ports to probe | Built-in set of server-characteristic ports |
| `include_non_server` | Whether to count gateways, printers, and endpoints in the results | `false` |
| `resolve_dns` | Whether to reverse-resolve hostnames | `true` |
| `max_hosts` | Host cap for a single scan | 1024 |

**Examples**

```
scan 192.168.1.0/24
scan 10.0.0.0/24,10.0.1.0/24, including printers
```

**Time**: about 20 seconds for a /24 subnet.

**Notes**

- When ICMP is blocked by a firewall, it automatically falls back to TCP probing; the results are the same, just a little slower;
- A scan is "open a TCP connection + grab the banner + read the TLS certificate"; it sends no attack traffic;
- When a scan finds noticeably fewer hosts than the previous one (say only 40), it does not mark the rest as "offline";
  instead it warns that "the live count this time is unusually low", to avoid false alarms.

---

### 5.2 `asset_query`: Asset database query

**What it does**: filters assets from the database by condition, answers instantly, and needs no network.

**When to use it**: the daily "which machines are there"; finding services by port; finding machines with no credential registered.

**Main parameters**

| Parameter | Description |
|---|---|
| `device_type` | Fuzzy filter by type: Web, database, Windows, file, network device, printer… |
| `keyword` | Fuzzy match on IP / hostname / MAC / vendor |
| `port` | Return only hosts that have this port open |
| `status` | Online status |
| `only_with_credential` | Only those with a registered credential |
| `limit` | Maximum number of rows to return |

**Examples**

```
which web servers are there
which machines have 3389 open
find hosts whose hostname contains db
which machines have no credential registered yet
```

**Notes**: it reads the **snapshot from the last scan**, not live state. For live data, run `lan_scan` first.
Answers usually carry "data from the most recent scan: <date>".

---

### 5.3 `asset_table`: Asset inventory

**What it does**: turns the whole asset database into a single table, all at once.

**Sort order**: hosts with a hostname first → by device type → by IP.

**Examples**

```
asset inventory
list all servers as a table
```

**Notes**

- By default it includes non-server devices such as printers and gateways; say "servers only" and it lists servers only;
- When the inventory is long (hundreds of rows) the answer is a little slower; you can ask for "at most 30 rows".

---

### 5.4 `asset_diff`: Asset change comparison

**What it does**: compares what happened over a time window — hosts added/offline/recovered, ports newly opened/closed, disk changes, reboots, baseline findings added or removed.

**Main parameters**

| Parameter | Description | Default |
|---|---|---|
| `hours` | How many hours to look back | 24 |
| `since` | Explicit start time (ISO format); takes precedence over hours | — |
| `ip` | Look at a single host only | — |

**Examples**

```
compare changes over the last 24 hours
what new machines appeared since yesterday
show changes on 192.168.1.35 this week
```

**Notes**: no historical snapshots, no comparison. Right after the system is installed you need to scan and collect a few times before there is anything to compare.

---

### 5.5 `credential_save`: Register a single credential

**What it does**: registers a login credential for one device and stores it locally, encrypted.

**Parameters**

| Parameter | Description |
|---|---|
| `ip` | Target IP (must already be in the asset database) |
| `username` | Username |
| `password` | Password |
| `private_key` | Or paste the private key contents |
| `protocol` | `ssh` / `rdp` / `web` / `other`, default `ssh` |
| `port` | Port, inferred from the protocol by default |
| `note` | Note, e.g. "jump-host account" |

**Examples**

```
register SSH account root for 192.168.1.20, password is Abc123456
```

**Notes**

- One credential per device; registering again overwrites it;
- Passwords are encrypted with Windows DPAPI (bound to the current user); non-Windows uses a local key file + HMAC;
- **The interface always echoes `******`**; plaintext is never visible in the database. If you forget the password, you can only register it again;
- This step does not verify the password — use `host_auth_check` for that.

---

### 5.6 `credential_import`: Bulk import from a spreadsheet (important)

**What it does**: reads an xlsx/csv spreadsheet and registers credentials for dozens or hundreds of devices at once.

**When to use it**: you have an Excel inventory in hand (IP, account, password) and don't want to dictate them one by one.

#### How to prepare the spreadsheet

The first row is the header; each following row is one device. Column names need not match exactly — all of these spellings are recognized:

| Field | Recognized column names |
|---|---|
| IP | `IP`, `IP地址`, `主机IP`, `ip_address`, `address` |
| Username | `用户名`, `账号`, `用户`, `username`, `user` |
| Password | `密码`, `口令`, `password`, `passwd`, `pwd` |
| Port | `端口`, `port` |
| Auth method | `协议`, `认证方式`, `protocol` |
| Note | `备注`, `说明`, `note`, `remark` |

Example:

| IP address | Username | Password | Auth method | Note |
|---|---|---|---|---|
| 10.20.30.11 | root | pass-01 | ssh | Primary database |
| 10.20.30.12 | oracle | pass-02 | ssh | Standby database |
| 10.20.30.41 | administrator | pass-03 | rdp | Domain controller |

**A single-cell title row is skipped automatically** (e.g. the first row says "Server credential list"); the header is
taken to start at the first row with "at least two non-empty cells".

#### Steps

1. Click **＋** to the left of the input box (or drag the file straight into the window);
2. Once the file is selected, a small chip appears in the input box:

   ![Attachment chip](images/04-附件标签.png)

3. Press **Enter** directly; it runs a **pre-check** first and writes nothing:

   ```
   Read "credential-list.xlsx": 12 rows, 10 importable, 2 with problems
   ```

   It then gives the pre-check report: which hosts can be imported, which are already registered and will be skipped, which rows have problems (with row numbers).

4. Once everything looks right, reply "continue" or "overwrite existing", and only then does it actually write, returning a result table:

   ```
   Import complete: 10 added, 1 skipped (credential already exists), 1 failed (invalid IP format, row 7)
   ```

**Notes**

- By default it **does not overwrite** existing credentials; to overwrite you must explicitly say "overwrite";
- The uploaded temporary file is deleted after the import;
- A single sheet may have at most 5000 rows;
- Passwords pass through memory only; the conversation and logs show only `******`;
- If IPs repeat in the spreadsheet, only the first row is kept and the rest are reported in the pre-check.

---

### 5.7 `host_auth_check`: Login verification

**What it does**: takes a registered credential and performs **one** authentication against the target to confirm the password still works.

**Parameters**

| Parameter | Description |
|---|---|
| `ip` | Target IP (credential must be registered) |
| `check` | `auth` verifies the password only; `shares` verifies share enumeration (SMB) |
| `confirm` | Must be `true` for it to run |

**Examples**

```
verify whether the password for 192.168.1.20 is correct
```

**Possible results**

| Result | Meaning |
|---|---|
| Authentication succeeded | The account and password work |
| Wrong password (1326) | The password is incorrect |
| Account locked (1909) | Locked out after repeated failures; unlock it first |
| Insufficient privilege (5) | The account can log in but lacks permission |
| Undetermined | Port 445 unreachable or timed out; this does not mean the password is wrong |

**Notes**: it tries exactly once and never retries, to avoid locking accounts.

---

### 5.8 `host_facts`: Single-host configuration collection

**What it does**: logs in to a device over SSH, collects system, hardware, network, account, and service information, and stores it as a snapshot.

**Parameters**

| Parameter | Description |
|---|---|
| `ip` | Target IP (SSH credential registered and port 22 open) |
| `profile` | `basic` for a system/hardware overview; `full` adds network, accounts, services |
| `confirm` | Must be `true` |

**What it collects**

- System: distribution, kernel version, uptime
- Hardware: CPU cores, total memory, disk usage
- Network: IP, gateway, routes, DNS
- Accounts: user list, UID=0 accounts, login status
- Services: listening ports, running services

**Examples**

```
collect the configuration of 192.168.1.20
show this machine's hardware and disks
```

**Notes**: old systems (e.g. OpenSSH 5.3) only support legacy algorithms; the program downgrades the negotiation automatically
and records the host fingerprint on first connection (TOFU). If the fingerprint changes it refuses to connect and raises an alert.

---

### 5.9 `facts_refresh`: Bulk collection

**What it does**: logs in to every device that has a registered credential and collects from each one in turn.

**Parameters**

| Parameter | Description |
|---|---|
| `only` | Collect only these IPs (default: all devices with credentials) |
| `profile` | Collection profile |
| `limit` | Maximum number of hosts to collect |
| `delay_ms` | Interval between hosts, to avoid excessive load |
| `dry_run` | Only list the devices that would be processed, without logging in |
| `confirm` | Must be `true` |

**Examples**

```
refresh the configuration of all devices
re-collect details for these 5 machines: 192.168.1.20, .21, .22
```

**Notes**: non-SSH credentials (e.g. RDP) are skipped; a failing device does not affect the others.

---

### 5.10 `facts_view`: Read configuration snapshots

**What it does**: reads the most recent collected details for a device from the database, without logging in.

**Examples**

```
configuration details for 192.168.1.20
show db-01's disks and memory
```

**Returns**: collection time, data age (how many hours ago), whether it is stale (over 24 hours),
key metrics, and the content of each section.

**Notes**: it reads a snapshot. For the latest, use "collect the configuration of …".

---

### 5.11 `config_baseline`: Configuration baseline check

**What it does**: logs in to the device, runs 11 read-only security configuration checks, and reports problems and recommendations graded high/medium/low.

**The 11 checks**

| # | Check | Common problem |
|---|---|---|
| 1 | Whether root may log in directly | `PermitRootLogin yes` |
| 2 | Whether empty-password accounts exist | `!!` or an empty hash |
| 3 | Whether UID=0 accounts other than root exist | Backdoor accounts |
| 4 | Whether sudo is passwordless | `NOPASSWD:` |
| 5 | Whether the firewall is enabled | iptables/firewalld not running |
| 6 | Whether the database listens on 0.0.0.0 | 1521/3306 exposed |
| 7 | Whether the OS is EOL | CentOS 6/7, etc. |
| 8 | SELinux status | Disabled |
| 9 | Password policy | `PASS_MIN_LEN` too short |
| 10 | Kernel version currency | Kernel release date too old |
| 11 | Whether SUID files are anomalous | Unknown SUID programs |

**Examples**

```
run a configuration baseline check on 192.168.1.20
is this machine's security configuration compliant
```

**Output**: a one-line conclusion first (e.g. "4 high-risk and 4 medium-risk findings"), then each item by severity:
what the problem is, the current value, and how to fix it.

**Notes**

- All checks are read-only; no configuration is changed;
- Remediation is up to you (or your ops team following the recommendations); rerun afterwards to compare;
- On old systems, a missing command causes that item to be skipped and noted as "could not check" in the results.

---

### 5.12 `remote_exec`: Remote read-only execution

**What it does**: picks one action from the whitelist and runs a read-only command on one or more devices.

**Whitelisted actions**

| action | Effect | Extra parameters |
|---|---|---|
| `uptime` | Uptime and load | — |
| `disk` | Disk usage | — |
| `memory` | Memory usage | — |
| `top_cpu` | Top CPU-consuming processes | — |
| `listening` | Listening ports | — |
| `users` | Currently logged-in users | — |
| `kernel` | Kernel version | — |
| `dmesg` | Tail of the kernel log | — |
| `service_status` | Service status | `service` |
| `log_tail` | Tail of a log | `path` (restricted to under `/var/log`), `lines` |
| `package` | Package version | `package` |

**Examples**

```
show db-01's disks
check the nginx service status
show the last 50 lines of /var/log/messages
```

**Notes**

- Only whitelisted actions; you cannot type arbitrary commands;
- Service names allow only letters, digits, and `_.@-`; log paths are restricted to under `/var/log` and `..` is forbidden;
- Every execution is recorded in the `host_events` audit table.

---

## 6. Typical Scenarios

### Scenario A: First inventory, building the ledger

1. Start the service and open the interface;
2. Fill in the model key in `Settings`;
3. Type: `scan 192.168.1.0/24`;
4. Wait about 20 seconds and look at the returned live-host count, server count, and port count;
5. Type: `asset inventory` and confirm the table looks right;
6. Optional: `servers only`, `which machines have 3389 open`.

**Done when**: `asset_table` can list every asset, each with IP, type, ports, and last scan time.

### Scenario B: Bulk credential registration

1. Prepare an Excel file (columns: IP address, username, password, auth method);
2. Click **＋**, choose the file, and `📎 credential-list.xlsx` appears in the input box;
3. Press Enter and wait for the pre-check report;
4. Review the "problem" rows (usually a malformed IP or an empty password);
5. Reply `continue`; devices that already have credentials are skipped by default — to overwrite, say `overwrite existing`;
6. Review the import result: how many added, how many skipped, how many failed.

**Done when**: asking "which machines have credentials registered" lists those machines.

### Scenario C: Baseline health check and remediation

1. Register an SSH credential for the target first (see Scenario B);
2. Type: `run a configuration baseline check on 192.168.1.20`;
3. It asks "This requires logging in to this device to run read-only checks. Confirm?", reply `confirm`;
4. Review the results: handle high-risk items first (direct root login, passwordless sudo, exposed database, EOL);
5. Remediate as recommended (edit sshd_config, stop listening on 0.0.0.0, upgrade the OS);
6. Rerun afterwards and compare whether the findings decreased.

**Done when**: two consecutive checks on the same device produce a changed and explainable finding list.

### Scenario D: Watching changes every day

1. Once a day (or every few hours) run `scan 192.168.1.0/24`;
2. When needed, ask: `compare changes over the last 24 hours`;
3. Watch four categories: new hosts (possibly an unauthorized device), offline hosts (possibly a failure),
   newly opened ports (possibly a new service or a backdoor), new baseline findings (configuration was changed).

**Note**: comparison depends on historical snapshots; the more regular your scans, the more meaningful the comparison.

### Scenario E: Single-host troubleshooting

Take "disk full" as the example — one conversation is enough to pin it down:

```
You: show db-01's disks
It: (remote_exec disk) root partition / is 99% used, 1.2G free

You: which directory is taking up the space
It: notes that remote_exec does not support du; suggests looking at the log directory
   and the growth of /var/lib/mysql first (or using log_tail to look at the logs)

You: show the last 30 lines of /var/log/messages
It: (remote_exec log_tail) returns the tail of the log
```

**Done when**: you have located the specific partition and the likely cause, and can decide whether to clean up or expand.

### Scenario F: A new session

When the conversation gets long and the context is muddled, click **＋** in the top bar to start a new session.
The database is unaffected: credentials, snapshots, and the inventory are all still there.

---

## 7. Data, Credentials, and Security

### 7.1 Where data lives

| Path | Content | In git |
|---|---|---|
| `data/secops.db` | All structured data (SQLite, WAL mode) | Ignored, not in git |
| `data/uploads/` | Uploaded temporary spreadsheets, deleted after import | Ignored |
| `data/.secret.key` | Local encryption key on non-Windows | Ignored |
| `data/ui_config.json` | Model endpoint and key | Ignored |

### 7.2 Database tables

| Table | Content |
|---|---|
| `hosts` | Basic asset information: IP, hostname, MAC, vendor, type, status, first/last seen |
| `ports` | Open ports, services, and banners per device |
| `scans` | Record and statistics for each scan |
| `host_events` | Event stream: new discoveries, credential registration, login verification, remote execution |
| `credentials` | Encrypted credentials (ciphertext); the interface only echoes `******` |
| `host_facts` | Configuration collection snapshots (JSON) |
| `host_keys` | SSH host fingerprints (TOFU) |
| `baseline_runs` | History of baseline check results |

### 7.3 How credentials are protected

- **Windows**: encrypted with DPAPI; the ciphertext is bound to the current Windows user.
  Switching user or machine makes it undecryptable (this is a feature, not a bug).
- **Non-Windows**: key-stream encryption with `data/.secret.key`, plus an HMAC-SHA256 check
  to prevent the ciphertext from being tampered with.
- The interface shows only `******` anywhere; module returns, logs, and conversations contain no plaintext.
- The uploaded file is deleted once the import completes.

### 7.4 Audit

`host_events` records these actions: `new_host` (new discovery), `credential_set` (credential registered),
`auth_check` (login verification), `facts_collect` (configuration collection), `baseline` (baseline check),
`remote_exec` (remote execution). When something goes wrong you can find out "who did what to which machine, and when".

### 7.5 Network behavior

| Module | Outbound behavior |
|---|---|
| `lan_scan` | TCP connect probing + banner reading; no attack payloads |
| `host_facts` / `facts_refresh` / `config_baseline` / `remote_exec` | SSH login, read-only commands |
| `host_auth_check` | One SMB authentication |
| Others | No network access; read the local database only |

Every action is **initiated from this machine and read-only against the target**: nothing is written to the target, no configuration is changed.

---

## 8. FAQ

### Startup

**Q: I double-click the bat file and the window vanishes.**
A: Most likely Python is not installed or not on PATH. Run `python --version` in a command prompt to check;
or start with `python -m agentui` to see the error.

**Q: It says the port is in use, or the page I open is an old version.**
A: 8771 is still held by a previous process (sometimes the process is a zombie but the port is still LISTENING).
End the old `python.exe` in Task Manager and start again; the program also walks forward to find a port automatically, so trust the address printed in the window.

**Q: The interface opens, but sending a message does nothing.**
A: Check the startup window for errors. The usual cause is an unreachable model endpoint (see the next item).

### Model

**Q: It reports `SSLEOFError` / `EOF occurred in violation of protocol`.**
A: The system proxy cut the connection during the handshake. The program already disables the system proxy for model requests
(`trust_env=False`); if it still fails, check whether security software is forcing a proxy, and if necessary switch to
a directly reachable endpoint in `Settings`.

**Q: What is the difference between rule mode and LLM mode?**
A: Rule mode matches fixed phrasings only and does not call the model; LLM mode understands varied phrasing and can chain multiple steps.
With a key configured, LLM mode is used automatically.

### Scanning and data

**Q: The scan finds far fewer machines than there actually are.**
A: First confirm the subnet is right; then check whether a VLAN boundary or a firewall separates them. Blocked ICMP is not a problem —
the program falls back to TCP probing; but if the target does not respond on high ports either, probing will fail.

**Q: Why is the data in the answer several days old?**
A: `asset_query`, `asset_table`, and `facts_view` all read snapshots from the database.
For the latest data, say "scan …" or "collect …" first.

**Q: After a scan a device is marked offline, but it is actually online.**
A: The program has a safety valve: when the live count this time is below 50% of last time, it does not bulk-mark devices offline,
but warns "unusually low". If you really need the marks, run one more manual scan to confirm.

### Credentials and login

**Q: SMB authentication keeps timing out — is the password wrong?**
A: No. A timeout means port 445 is unreachable (firewall/subnet isolation); the program returns "undetermined".
Use SSH verification instead, or confirm network reachability first.

**Q: Collection fails on old servers (CentOS 6 / OpenSSH 5.3).**
A: The program already negotiates a downgrade for legacy algorithms. If it still fails, check whether the target sshd allows
`ssh-rsa` and `diffie-hellman-group14-sha1`; some hardened machines disable them.

**Q: Spreadsheet import says "no columns recognized".**
A: When the header is not on the first row, the program skips to the first row with "at least two non-empty cells";
if the header uses merged cells, recognition may fail. Specify columns by number (1-based) with parameters such as `ip_col`,
e.g. "use columns 1, 2, 3".

**Q: If the import says "IP already exists", will it overwrite?**
A: Not by default — it skips them and reports them. To overwrite, explicitly say "overwrite existing".

### Other

**Q: Can it scan for vulnerabilities or run CVE checks?**
A: No. See "capability boundaries" in section 1. The baseline check reports configuration risk, not vulnerability verdicts.

**Q: Can I add my own command execution?**
A: `remote_exec` is whitelist-only; you cannot type arbitrary commands. To extend it, add a module as described in section 9.

**Q: How do I switch the interface to English?**
A: In the settings dialog (**⚙** in the top-right corner), choose `English` under "Language". The switch takes effect immediately and is remembered; in English mode the agent answers in English too.

**Q: If I change browser or computer, does the language setting stay?**
A: Yes. The language is stored on the server in `data/ui_config.json`, so the same deployment opened in another browser still uses the last language.

---

## 9. Extending: Adding a Module

Modules are "self-describing": adding one takes three steps — write the implementation, register it, test it.

### 9.1 Minimal example

```python
# secagent/modules/hello/module.py
from secagent.core.contract import ModuleResult, ModuleSpec


class HelloModule:
    def __init__(self, db_path):
        self.db_path = db_path

    def spec(self) -> ModuleSpec:
        return ModuleSpec(
            name="hello",
            title="Example module",
            description="Returns a greeting, demonstrating the module contract.",
            category="Other",
            risk="low",
            destructive=False,
            keywords=["greeting", "test"],
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Name to greet"},
                },
                "required": [],
            },
            handler=self.run,
        )

    def run(self, name: str = "world") -> ModuleResult:
        return ModuleResult.ok(f"Hello, {name}.", data={"name": name})
```

### 9.2 Registration

In `secagent/modules/__init__.py`:

```python
from .hello.module import HelloModule

def build_registry(db_path):
    ...
    registry.register(HelloModule(db_path).spec())
```

### 9.3 Testing

```bash
python -m unittest discover -s tests -v
```

After refreshing the interface, the module appears in the module panel automatically — no front-end changes needed.

### 9.4 Conventions

- Accept explicit parameters only; do not read global state;
- Return `ModuleResult`: `status / summary / data / artifacts / error / duration_ms`;
- Operations that change target state use `destructive=True` and must check `confirm`;
- `summary` is the one-liner for the model to read; `data` is the structured result for programs.

---

## 10. Appendix

### 10.1 Command-line usage

Outside the interface you can also use the command line directly (handy for scripts):

```bash
python -m secagent modules                 # list modules
python -m secagent lan_scan --subnet 192.168.1.0/24
python -m secagent asset_table --servers-only
python -m secagent credential --ip 192.168.1.20 --user root --ask
python -m secagent auth_check --ip 192.168.1.20 --confirm
python -m secagent facts --ip 192.168.1.20 --confirm
python -m secagent refresh --confirm
python -m secagent view --ip 192.168.1.20
python -m secagent baseline --ip 192.168.1.20 --confirm
python -m secagent diff --hours 24
python -m secagent exec --action disk --ips 192.168.1.20 --confirm
```

Add `--json` to output structured results, which makes it easy to feed a monitoring system.

### 10.2 Response envelope

Every module returns the same set of fields:

| Field | Description |
|---|---|
| `status` | `success` / `partial` / `error` |
| `summary` | One-line conclusion (the model reads this) |
| `data` | Structured result (programs read this) |
| `artifacts` | Paths of generated files (e.g. exports) |
| `error` | Failure reason |
| `duration_ms` | Duration in milliseconds |

### 10.3 Directory layout

```
secagent/
  core/          contracts, registry, database
  modules/       12 modules, one directory each
    lan_scan/    scanning: probing, ports, fingerprints, device classification
    credential_import/  spreadsheet parsing and bulk import
    ...
agentui/
  app.py         Flask routes and upload endpoint
  agent.py       conversation loop and tool calls
  llm.py         model requests (system proxy disabled)
  static/        single-page interface
tests/           unit tests
data/            database and configuration (not in git)
```

### 10.4 Environment variables

| Variable | Purpose |
|---|---|
| `SECAGENT_API_KEY` | Model key (takes precedence over the config file) |
| `SECAGENT_BASE_URL` | Model endpoint |
| `SECAGENT_MODEL` | Model name |
| `PYTHONUTF8=1` | Avoids garbled text on Windows |

### 10.5 Anatomy of a typical answer

```
● asset_query completed                ← which module was called
Let me check the asset database… (data from 2026-12-07 10:52)
| IP | Hostname | Device type | Open ports | Credential |
|----|--------|----------|----------|------|
| …  | …      | …        | …        | …    |
Notes:
· data timestamp and scope
· whether a rescan is needed
· suggested next steps
```

When reading an answer, look at the tool line first — it tells you where the conclusion came from and how trustworthy it is.

---

*The manual is updated along with the code. If you find a problem or want a feature, open an issue:
<https://github.com/ewstaglia/CybersecurityAgent/issues>*
