"""端口 → 服务映射 + 主机类型推断。

推断只用"可观测证据"（开放端口、banner、MAC 厂商、是否网关），
不做端口敲击或漏洞探测；结论带 confidence 字段，便于 agent 说明不确定性。
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Set

from . import oui

# port -> (service, category)
SERVICE_MAP: Dict[int, tuple] = {
    21: ("ftp", "ftp"),
    22: ("ssh", "ssh"),
    23: ("telnet", "telnet"),
    25: ("smtp", "mail"),
    53: ("dns", "dns"),
    80: ("http", "web"),
    110: ("pop3", "mail"),
    111: ("rpcbind", "rpc"),
    135: ("msrpc", "windows"),
    139: ("netbios-ssn", "smb"),
    143: ("imap", "mail"),
    443: ("https", "web"),
    445: ("microsoft-ds", "smb"),
    587: ("smtp-submission", "mail"),
    631: ("ipp", "printer"),
    873: ("rsync", "file"),
    993: ("imaps", "mail"),
    995: ("pop3s", "mail"),
    1433: ("mssql", "db"),
    1521: ("oracle", "db"),
    2049: ("nfs", "file"),
    2375: ("docker-api", "container"),
    2379: ("etcd", "container"),
    3000: ("http-alt", "web"),
    3306: ("mysql", "db"),
    3389: ("rdp", "rdp"),
    5000: ("http-alt", "web"),
    5432: ("postgresql", "db"),
    5900: ("vnc", "vnc"),
    6379: ("redis", "cache"),
    6443: ("kube-apiserver", "container"),
    8000: ("http-alt", "web"),
    8080: ("http-proxy", "web"),
    8443: ("https-alt", "web"),
    8888: ("http-alt", "web"),
    9000: ("http-alt", "web"),
    9090: ("prometheus", "web"),
    9200: ("elasticsearch", "db"),
    10000: ("webmin", "web"),
    11211: ("memcached", "cache"),
    27017: ("mongodb", "db"),
}

PRINTER_VENDORS = ("hp", "canon", "epson", "brother", "xerox", "ricoh", "lexmark")

# 视为"服务器"的类型
SERVER_TYPES = {
    "Web 服务器", "数据库/缓存服务器", "Linux/Unix 服务器", "Windows 服务器",
    "文件服务器", "DNS 服务器", "邮件服务器", "FTP 服务器",
    "应用/中间件服务器", "容器/K8s 节点",
}

DEVICE_TYPES = [
    "Web 服务器", "数据库/缓存服务器", "Linux/Unix 服务器", "Windows 服务器",
    "文件服务器", "DNS 服务器", "邮件服务器", "FTP 服务器",
    "应用/中间件服务器", "容器/K8s 节点", "远程桌面主机", "网络设备",
    "打印设备", "终端/工作站", "未知主机",
]


def service_of(port: int) -> tuple:
    return SERVICE_MAP.get(port, ("unknown", "misc"))


def label(port: int) -> str:
    service, _ = service_of(port)
    return f"{port}/{service}"


def classify(open_ports: Iterable[int], products: Optional[Dict[int, str]] = None,
             mac: Optional[str] = None, ip: str = "",
             gateway_ip: Optional[str] = None) -> Dict[str, object]:
    ports: List[int] = sorted(set(open_ports))
    products = products or {}
    cats: Set[str] = {service_of(p)[1] for p in ports}
    vendor = oui.vendor(mac) or ""
    vendor_l = vendor.lower()
    has = lambda *ps: any(p in ports for p in ps)  # noqa: E731

    device_type, confidence = "未知主机", "low"

    if ip and gateway_ip and ip == gateway_ip:
        device_type, confidence = "网络设备", "high"
    elif has(9100, 515) or (has(631) and any(v in vendor_l for v in PRINTER_VENDORS)):
        # 631 单独出现多为 Linux 上的 CUPS 服务，不能直接判成打印机
        device_type, confidence = "打印设备", "high"
    elif has(6443, 10250) or ("container" in cats and has(6443, 10250)):
        device_type, confidence = "容器/K8s 节点", "high"
    elif "db" in cats or "cache" in cats:
        device_type, confidence = "数据库/缓存服务器", "high"
    elif "rdp" in cats:
        # Windows 服务器默认就开 445，有 RDP 时按 Windows 服务器归类更准确
        device_type, confidence = "Windows 服务器", "high"
    elif "smb" in cats or has(2049, 873):
        device_type, confidence = "文件服务器", "high"
    elif "web" in cats:
        device_type, confidence = "Web 服务器", "high"
    elif "mail" in cats:
        device_type, confidence = "邮件服务器", "medium"
    elif "dns" in cats:
        device_type, confidence = "DNS 服务器", "medium"
    elif "ftp" in cats:
        device_type, confidence = "FTP 服务器", "medium"
    elif "ssh" in cats:
        device_type, confidence = "Linux/Unix 服务器", "high"
    elif "vnc" in cats:
        device_type, confidence = "远程桌面主机", "medium"
    elif "telnet" in cats or "misc" in cats:
        device_type, confidence = "网络设备", "low"
    elif ports:
        device_type, confidence = "应用/中间件服务器", "low"
    elif oui.is_virtual(mac):
        device_type, confidence = "未知主机", "low"

    is_server = device_type in SERVER_TYPES
    os_guess = guess_os(products, device_type)
    return {
        "device_type": device_type,
        "is_server": is_server,
        "os_guess": os_guess,
        "confidence": confidence,
    }


def guess_os(products: Dict[int, str], device_type: str) -> str:
    blob = " ".join(str(v) for v in products.values()).lower()
    if "microsoft-httpapi" in blob or " iis" in blob or "iis/" in blob:
        return "Windows Server"
    if "openssh" in blob:
        return "Linux/Unix"
    if "postgresql" in blob or "mysql" in blob:
        return "Linux/Unix"
    if device_type == "Windows 服务器":
        return "Windows"
    if device_type == "网络设备":
        return "网络设备固件"
    return ""


def products_by_port(fingerprints: Dict[tuple, Dict[str, str]], ip: str) -> Dict[int, str]:
    out: Dict[int, str] = {}
    for (fip, port), info in fingerprints.items():
        if fip != ip:
            continue
        text = info.get("product") or info.get("title") or info.get("san") or ""
        if text:
            out[int(port)] = str(text)[:80]
    return out


def port_labels(open_ports: Iterable[int]) -> str:
    return ",".join(label(p) for p in sorted(set(open_ports)))
