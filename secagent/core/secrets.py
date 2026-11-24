"""凭证加密存储。

Windows 优先用 DPAPI（CryptProtectData，绑定当前用户，无需额外依赖）；
非 Windows 或 DPAPI 不可用时退回本地密钥文件方案（data/.secret.key，0600）。

存储格式带前缀，便于将来换算法时兼容旧数据：
    dpapi:<base64>    DPAPI 加密
    local:<hex>       HMAC 校验 + 密钥流异或
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sys
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
KEY_PATH = PROJECT_ROOT / "data" / ".secret.key"

_DPAPI_PREFIX = "dpapi:"
_LOCAL_PREFIX = "local:"
_MAGIC = b"secagent-v1"


# --------------------------------------------------------------------- DPAPI
def _dpapi(data: bytes, protect: bool) -> Optional[bytes]:
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        def to_blob(raw: bytes) -> DATA_BLOB:
            buf = ctypes.create_string_buffer(raw, len(raw))
            return DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        blob_in = to_blob(data)
        blob_out = DATA_BLOB()
        func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        # CRYPTPROTECT_UI_FORBIDDEN = 0x1，避免弹窗
        ok = func(ctypes.byref(blob_in), None, None, None, None, 0x1,
                  ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None


# ----------------------------------------------------------------- 本地兜底
def _local_key() -> bytes:
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if KEY_PATH.exists():
        raw = KEY_PATH.read_bytes()
        if len(raw) >= 32:
            return raw[:32]
    key = os.urandom(32)
    KEY_PATH.write_bytes(key)
    try:
        os.chmod(KEY_PATH, 0o600)
    except OSError:
        pass
    return key


def _keystream(key: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(key + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def _local_encrypt(plain: bytes) -> str:
    key = _local_key()
    stream = _keystream(key, len(plain))
    body = bytes(a ^ b for a, b in zip(plain, stream))
    tag = hmac.new(key, _MAGIC + body, hashlib.sha256).digest()[:16]
    return _LOCAL_PREFIX + base64.b64encode(tag + body).decode("ascii")


def _local_decrypt(token: str) -> str:
    raw = base64.b64decode(token[len(_LOCAL_PREFIX):])
    tag, body = raw[:16], raw[16:]
    key = _local_key()
    expect = hmac.new(key, _MAGIC + body, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expect):
        raise ValueError("凭证校验失败（密钥文件可能已更换）")
    stream = _keystream(key, len(body))
    return bytes(a ^ b for a, b in zip(body, stream)).decode("utf-8")


# ------------------------------------------------------------------- 对外 API
def encrypt(plain: str) -> str:
    if not plain:
        raise ValueError("空凭证不能加密")
    data = plain.encode("utf-8")
    blob = _dpapi(data, protect=True)
    if blob is not None:
        return _DPAPI_PREFIX + base64.b64encode(blob).decode("ascii")
    return _local_encrypt(data)


def decrypt(token: str) -> str:
    if token.startswith(_DPAPI_PREFIX):
        blob = _dpapi(base64.b64decode(token[len(_DPAPI_PREFIX):]), protect=False)
        if blob is None:
            raise ValueError("DPAPI 解密失败（换用户或换机器后无法解密）")
        return blob.decode("utf-8")
    if token.startswith(_LOCAL_PREFIX):
        return _local_decrypt(token)
    raise ValueError("未知的凭证格式")


def mask(secret: Optional[str], keep: int = 0) -> str:
    """对外展示用：永不返回明文。"""
    if not secret:
        return "（未设置）"
    if keep and len(secret) > keep * 2:
        return secret[:keep] + "*" * 6 + secret[-keep:]
    return "******"
