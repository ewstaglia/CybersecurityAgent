"""局域网发现：网段推断、ARP 表、ICMP 探活、反向解析。

只依赖标准库 + 系统自带命令（ipconfig / arp / ping / route），
因此换机器即可运行，不需要装 nmap 或 scapy。
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, List, Optional, Set, Tuple

IS_WINDOWS = os.name == "nt"
_CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _run(cmd: List[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, capture_output=True, timeout=timeout,
        creationflags=_CREATE_NO_WINDOW,
    )


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "gbk", "cp936", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _is_mask(text: str) -> bool:
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{text}")
        return str(net.netmask) == text and text != "0.0.0.0"
    except ValueError:
        return False


def local_interfaces() -> List[Tuple[str, str]]:
    """返回 [(ip, mask)]，按 ipconfig 顺序。"""
    out: List[Tuple[str, str]] = []
    if not IS_WINDOWS:
        return out
    try:
        text = _decode(_run(["ipconfig"], timeout=10).stdout)
    except Exception:
        return out

    pending_ip: Optional[str] = None
    for line in text.splitlines():
        if "IPv4" in line:
            m = _IPV4.search(line.split(":", 1)[-1])
            pending_ip = m.group(1) if m else None
            continue
        if pending_ip:
            m = _IPV4.search(line.split(":", 1)[-1])
            if m and _is_mask(m.group(1)):
                out.append((pending_ip, m.group(1)))
                pending_ip = None
    return out


def default_gateway() -> Optional[str]:
    """从路由表取默认网关（0.0.0.0 路由）。"""
    try:
        if IS_WINDOWS:
            text = _decode(_run(["route", "print", "0.0.0.0"], timeout=10).stdout)
        else:
            text = _decode(_run(["ip", "route"], timeout=10).stdout)
    except Exception:
        return None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            return parts[2]
        if len(parts) >= 3 and parts[0] == "default":
            return parts[2]
    return None


def primary_local_ip() -> Optional[str]:
    """通过 UDP 路由探测本机出口 IP（不会真的发包）。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def detect_networks(max_hosts: int = 1024) -> List[ipaddress.IPv4Network]:
    """推断本机所在的局域网段（排除 WSL/虚拟网卡等超大网段）。"""
    candidates: List[ipaddress.IPv4Network] = []
    for ip, mask in local_interfaces():
        try:
            net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        except ValueError:
            continue
        if net.num_addresses - 2 > max_hosts:
            continue
        if net.is_loopback or net.is_link_local:
            continue
        candidates.append(net)

    primary = primary_local_ip()
    if primary:
        for net in candidates:
            if ipaddress.IPv4Address(primary) in net:
                return [net]
    if candidates:
        return [candidates[0]]
    if primary:
        return [ipaddress.IPv4Network(f"{primary}/24", strict=False)]
    return []


def arp_table() -> Dict[str, str]:
    """ARP 缓存：{ip: mac}，只保留单播、非组播地址。"""
    table: Dict[str, str] = {}
    try:
        text = _decode(_run(["arp", "-a"], timeout=10).stdout)
    except Exception:
        return table
    for line in text.splitlines():
        m = re.match(r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2)
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if addr.is_multicast or addr.is_unspecified or str(addr) == "255.255.255.255":
            continue
        if str(addr).endswith(".255"):   # 常见 /24 广播地址
            continue
        table[ip] = mac.replace("-", ":").upper()
    return table


def _ping_once(ip: str, timeout_ms: int) -> bool:
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        proc = _run(cmd, timeout=timeout_ms / 1000 + 2.5)
    except Exception:
        return False
    out = _decode(proc.stdout + proc.stderr).lower()
    if IS_WINDOWS:
        return "ttl=" in out and "无法访问" not in out and "unreachable" not in out
    return "ttl=" in out or " 1 received" in out or "1 packets received" in out


def ping_sweep(ips: Iterable[str], timeout_ms: int = 400, workers: int = 128) -> Set[str]:
    """并发 ICMP 探活。ICMP 被禁用的主机会由后续端口扫描兜底。"""
    ips = list(ips)
    alive: Set[str] = set()
    if not ips:
        return alive
    with ThreadPoolExecutor(max_workers=min(workers, len(ips))) as pool:
        futures = {pool.submit(_ping_once, ip, timeout_ms): ip for ip in ips}
        for fut, ip in futures.items():
            try:
                if fut.result():
                    alive.add(ip)
            except Exception:
                continue
    return alive


def resolve_hostnames(ips: Iterable[str], budget: float = 1.5) -> Dict[str, str]:
    """反向 DNS 解析，整体限时 budget 秒；超时的线程直接放弃（daemon）。"""
    ips = list(ips)
    found: Dict[str, str] = {}
    lock = threading.Lock()

    def work(ip: str) -> None:
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            return
        with lock:
            found[ip] = name

    threads = [threading.Thread(target=work, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    deadline = time.monotonic() + budget
    for t in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        t.join(remaining)
    return dict(found)


_NB_WILDCARD = b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"  # NetBIOS 通配名 "*" 的编码形式


def _parse_nbstat(data: bytes) -> Optional[str]:
    """解析 NBSTAT 应答，取 <00> 唯一名的机器名。"""
    if len(data) < 12 + 34 + 13 or data[12] != 0x20:
        return None
    off = 12 + 34 + 10          # 跳过 header / answer name / type+class+ttl+rdlen
    if off >= len(data):
        return None
    num_names = data[off]
    off += 1
    for i in range(num_names):
        entry = data[off + i * 18: off + i * 18 + 18]
        if len(entry) < 18:
            break
        name = entry[:15].decode("latin-1").strip("\x00 ")
        if entry[15] == 0x00 and name:
            return name
    return None


def _nbstat_query(ip: str, timeout: float = 0.8) -> Optional[str]:
    """直接发 NBSTAT 查询（比 nbtstat -A 快两个数量级，后者会遍历所有网卡）。"""
    header = (os.urandom(2) + b"\x00\x00" + b"\x00\x01"
              + b"\x00\x00" + b"\x00\x00" + b"\x00\x00")
    question = b"\x20" + _NB_WILDCARD + b"\x00" + b"\x00\x21" + b"\x00\x01"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(header + question, (ip, 137))
        data, _ = sock.recvfrom(2048)
    except OSError:
        return None
    finally:
        sock.close()
    return _parse_nbstat(data)


def netbios_names(ips: Iterable[str], workers: int = 32,
                  timeout: float = 0.8) -> Dict[str, str]:
    """对开放 139/445 的主机做 NetBIOS 名称查询（Windows 主机通常能拿到机器名）。"""
    ips = list(ips)
    found: Dict[str, str] = {}
    if not ips:
        return found

    def work(ip: str) -> Optional[tuple]:
        name = _nbstat_query(ip, timeout)
        return (ip, name) if name else None

    with ThreadPoolExecutor(max_workers=min(workers, len(ips))) as pool:
        for item in pool.map(work, ips):
            if item:
                found[item[0]] = item[1]
    return found


def host_addresses(network: ipaddress.IPv4Network, max_hosts: int) -> List[str]:
    hosts = [str(h) for h in network.hosts()]
    if len(hosts) > max_hosts:
        hosts = hosts[:max_hosts]
    return hosts
