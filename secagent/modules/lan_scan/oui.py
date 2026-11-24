"""MAC OUI 厂商库（只收录可确定的条目，避免瞎猜）。

未命中的 MAC 会检查 locally-administered 位：置位说明是手机/终端的
随机化 MAC，而不是真实厂商分配。
"""

from __future__ import annotations

from typing import Optional

# 前缀（12 位十六进制，大写无分隔） -> 厂商
OUI: dict[str, str] = {
    # 虚拟化平台
    "000C29": "VMware", "005056": "VMware", "000569": "VMware", "001C14": "VMware",
    "080027": "VirtualBox",
    "525400": "QEMU/KVM",
    "00155D": "Microsoft Hyper-V",
    "001C42": "Parallels",
    "0003FF": "Microsoft",
    # 服务器/网络设备主流厂商
    "002590": "Super Micro", "0CC47A": "Super Micro", "AC1F6B": "Super Micro",
    "3CA82A": "HP",
    "00E04C": "Realtek",
    "001B21": "Intel",
    "001E67": "Intel",
    "000E1E": "Cisco",
    "00E0FC": "Huawei",
}

# 虚拟化特征 MAC 前缀：说明是虚机而非物理设备
VIRTUAL_PREFIXES = ("000C29", "005056", "000569", "001C14", "080027",
                    "525400", "00155D", "001C42")


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    digits = "".join(ch for ch in mac if ch.isalnum()).upper()
    if len(digits) != 12:
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: Optional[str]) -> bool:
    """随机化 MAC 判断：第一个字节的第 2 位为 1。"""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first = int(norm[:2], 16)
    return bool(first & 0x02)


def vendor(mac: Optional[str]) -> Optional[str]:
    norm = normalize_mac(mac)
    if not norm:
        return None
    prefix = norm.replace(":", "")[:6]
    if prefix in OUI:
        return OUI[prefix]
    if is_locally_administered(norm):
        return "随机 MAC（终端/手机）"
    return None


def is_virtual(mac: Optional[str]) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return False
    return norm.replace(":", "")[:6] in VIRTUAL_PREFIXES
