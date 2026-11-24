"""TCP 端口探测 + 轻量指纹（不做漏洞利用，只做服务识别）。"""

from __future__ import annotations

import os
import re
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Iterable, List, Optional

# 默认扫描的"服务器特征端口"：覆盖常见运维资产，避免全端口扫描拖慢任务
DEFAULT_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 587, 631, 873,
    993, 995, 1433, 1521, 2049, 2375, 2379, 3000, 3306, 3389, 5000, 5432,
    5900, 6379, 8000, 8080, 8443, 8888, 9000, 9090, 9200, 10000, 11211, 27017,
]

WEB_PORTS = {80, 3000, 5000, 8000, 8080, 8888, 9000, 9090, 10000}
TLS_PORTS = {443, 8443}
PASSIVE_BANNER_PORTS = {21, 22, 23, 25, 110, 143, 993, 995}

_HTTP_REQ = (
    "GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: secagent/0.1\r\n"
    "Accept: */*\r\nConnection: close\r\n\r\n"
)


def _connect_ok(ip: str, port: int, timeout: float) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def scan_ports(ips: Iterable[str], ports: Iterable[int],
               timeout: float = 0.35, workers: int = 256) -> Dict[str, List[int]]:
    """并发 TCP connect 探测，返回 {ip: [open ports]}。"""
    ips = list(ips)
    ports = list(ports)
    hits: Dict[str, List[int]] = {ip: [] for ip in ips}
    tasks = [(ip, port) for ip in ips for port in ports]
    if not tasks:
        return hits

    with ThreadPoolExecutor(max_workers=min(workers, len(tasks))) as pool:
        futures = {pool.submit(_connect_ok, ip, port, timeout): (ip, port) for ip, port in tasks}
        for fut in as_completed(futures):
            ip, port = futures[fut]
            try:
                if fut.result():
                    hits[ip].append(port)
            except Exception:
                continue
    for ip in hits:
        hits[ip].sort()
    return hits


# --------------------------------------------------------------- 指纹识别
def _recv_some(sock: socket.socket, limit: int = 2048, timeout: float = 0.8) -> bytes:
    sock.settimeout(timeout)
    try:
        return sock.recv(limit)
    except (socket.timeout, OSError):
        return b""


def _http_probe(ip: str, port: int, timeout: float) -> Dict[str, str]:
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return {}
    try:
        sock.sendall(_HTTP_REQ.format(ip=ip).encode("latin-1"))
        data = _recv_some(sock, 8192, timeout)
    finally:
        sock.close()
    text = data.decode("latin-1", "replace")
    result: Dict[str, str] = {}
    m = re.search(r"(?im)^server:\s*(.+?)\s*$", text)
    if m:
        result["product"] = m.group(1)
    m = re.search(r"(?im)^x-powered-by:\s*(.+?)\s*$", text)
    if m:
        result["powered_by"] = m.group(1)
    m = re.search(r"(?is)<title>\s*(.{1,80}?)\s*</title>", text)
    if m:
        result["title"] = m.group(1)
    return result


def _tls_probe(ip: str, port: int, timeout: float) -> Dict[str, str]:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        pem = ssl.get_server_certificate((ip, port))
    except Exception:
        return {}
    finally:
        socket.setdefaulttimeout(old)

    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False,
                                         encoding="ascii") as fh:
            fh.write(pem)
            path = fh.name
        info = ssl._ssl._test_decode_cert(path)  # 标准库内部接口，失败则降级
    except Exception:
        return {"product": "TLS"}
    finally:
        if path and os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                pass

    out: Dict[str, str] = {}
    subject = info.get("subject") or []
    for rdn in subject:
        for key, value in rdn:
            if key == "commonName" and value:
                out["product"] = f"TLS CN={value}"
                break
    sans = [v for k, v in info.get("subjectAltName", ()) if k == "DNS"]
    if sans:
        out["san"] = ",".join(sans[:4])
    return out


def _banner_probe(ip: str, port: int, timeout: float) -> Dict[str, str]:
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return {}
    try:
        data = _recv_some(sock, 512, min(timeout, 0.6))
        if not data:                       # 服务端等客户端先说话
            sock.sendall(b"\r\n")
            data = _recv_some(sock, 512, min(timeout, 0.6))
    finally:
        sock.close()
    if not data:
        return {}
    line = data.decode("latin-1", "replace").splitlines()[0][:120].strip()
    return {"product": line} if line else {}


def fingerprint(ip: str, port: int, timeout: float = 0.9,
                workers: int = 48) -> Dict[tuple, Dict[str, str]]:
    """对一组 (ip, port) 做指纹抓取。"""
    pairs = [(ip, port)]
    return fingerprint_many(pairs, timeout=timeout, workers=workers)


def fingerprint_many(pairs: Iterable[tuple], timeout: float = 0.9,
                     workers: int = 48) -> Dict[tuple, Dict[str, str]]:
    pairs = [tuple(p) for p in pairs]
    results: Dict[tuple, Dict[str, str]] = {}
    if not pairs:
        return results

    def work(item: tuple) -> tuple:
        ip, port = item
        if port in WEB_PORTS:
            return item, _http_probe(ip, port, timeout)
        if port in TLS_PORTS:
            return item, _tls_probe(ip, port, timeout)
        if port in PASSIVE_BANNER_PORTS:
            return item, _banner_probe(ip, port, timeout)
        return item, {}

    with ThreadPoolExecutor(max_workers=min(workers, len(pairs))) as pool:
        futures = [pool.submit(work, p) for p in pairs]
        for fut in as_completed(futures):
            try:
                key, value = fut.result()
            except Exception:
                continue
            if value:
                results[key] = value
    return results
