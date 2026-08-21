# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）蓝牙传输层 —— 仅小米

小米 TWS 的私有控制通道（MMA 协议）跑在**经典蓝牙 RFCOMM (SPP)** 上：
- LineageOS 移植版依次尝试 SPP UUID ``0000FD2D-…``（快连）与
  ``00001101-…-008584D01810``（小爱）；
- MiBudsClient 在 **Redmi Buds 6 Play** 上直接用固定**通道 6** 实测可用。
与其他三个品牌同构，因此真实连接同样可用 **纯 ctypes 调 ws2_32.dll**，
零第三方依赖（iOS 官方 App 走 BLE GATT 是另一条路，本仓库不做）。

本文件提供：
- ``WinSockRfcommTransport``：Windows 真实 RFCOMM 客户端（ctypes + ws2_32），
  默认用快连 UUID 走隐式 SDP，也可显式 ``channel=6``。
- ``list_paired_devices``：读注册表枚举已配对蓝牙（与其他品牌一致，免 winrt）。
"""

from __future__ import annotations

import ctypes
import threading
import time
import traceback
import uuid as _uuid
import winreg
from abc import ABC, abstractmethod
from typing import List, Optional, Tuple

from xiaomi_protocol import XIAOMI_FAST_CONNECT_UUID


# =====================================================================
# 传输层抽象
# =====================================================================

class Transport(ABC):
    @abstractmethod
    def connect(self) -> None:
        ...

    @abstractmethod
    def send(self, data: bytes) -> None:
        ...

    @abstractmethod
    def recv(self, timeout: Optional[float] = None) -> bytes:
        ...

    @abstractmethod
    def close(self) -> None:
        ...

    @property
    def connected(self) -> bool:
        return False


# =====================================================================
# Windows 真实 RFCOMM —— 纯 ctypes 调 ws2_32.dll（无需任何第三方包）
# 与 vivo/transport.py 同一套 WinSock2 Bluetooth 结构（已在 vivo 上验证可行）
# =====================================================================

AF_BTH = 32
SOCK_STREAM = 1
BTHPROTO_RFCOMM = 3
SIO_RFCOMM_CONNECT = 0x8004667E
WSAEWOULDBLOCK = 10035


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_uint8 * 8),
    ]


class _SOCKADDR_BTH(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("addressFamily", ctypes.c_ushort),
        ("btAddr", ctypes.c_ulonglong),
        ("serviceClassId", _GUID),
        ("port", ctypes.c_uint32),
    ]


_WS = ctypes.WinDLL("ws2_32.dll")
_WS.WSAStartup.argtypes = [ctypes.c_uint16, ctypes.c_void_p]
_WS.WSAStartup.restype = ctypes.c_int
_WS.WSACleanup.restype = ctypes.c_int
_WS.WSAGetLastError.restype = ctypes.c_int
_WS.socket.restype = ctypes.c_void_p
_WS.socket.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
_WS.closesocket.restype = ctypes.c_int
_WS.closesocket.argtypes = [ctypes.c_void_p]
_WW = _WS.connect
_WW.restype = ctypes.c_int
_WW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
_WS.send.restype = ctypes.c_int
_WS.send.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
_WS.recv.restype = ctypes.c_int
_WS.recv.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
_WS.ioctlsocket.restype = ctypes.c_int
_WS.ioctlsocket.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p]

_WSA_STARTED = False


def _ensure_wsa() -> None:
    global _WSA_STARTED
    if not _WSA_STARTED:
        _WSA_STARTED = True
        _WS.WSAStartup(0x0202, (ctypes.c_ubyte * 400)())


def _uuid_to_guid(uuid_str: str) -> _GUID:
    b = _uuid.UUID(uuid_str).bytes
    d4 = (ctypes.c_uint8 * 8)(*b[8:16])
    return _GUID(
        int.from_bytes(b[0:4], "big"),
        int.from_bytes(b[4:6], "big"),
        int.from_bytes(b[6:8], "big"),
        d4,
    )


class WinSockRfcommTransport(Transport):
    """Windows 真实 RFCOMM 客户端，纯 ctypes 调 ws2_32.dll（**无需 winrt**）。

    默认 ``port=0`` + 快连 UUID ``0000FD2D-…`` 走 WinSock 隐式 SDP 解析通道；
    若 SDP 失败（部分型号不广播），可显式 ``channel=6``（Redmi Buds 6 Play
    实测通道，MiBudsClient 即如此直连）。

    要求：耳机已在 Windows 系统里**配对**（设置 → 蓝牙 → 已配对）。
    """

    def __init__(
        self,
        address: str,
        device_name: Optional[str] = None,
        uuid: str = XIAOMI_FAST_CONNECT_UUID,
        channel: Optional[int] = None,
    ) -> None:
        self.address = address
        self.device_name = device_name
        self.uuid = uuid
        self.channel = channel
        self._sock = None
        self._lock = threading.Lock()
        self._connected = False

    @property
    def connected(self) -> bool:
        return self._connected

    def connect(self) -> None:
        _ensure_wsa()
        s = _WS.socket(AF_BTH, SOCK_STREAM, BTHPROTO_RFCOMM)
        if not s:
            raise RuntimeError("无法创建 Bluetooth socket（ws2_32）")
        addr_int = int(self.address.replace(":", ""), 16)
        sa = _SOCKADDR_BTH()
        sa.addressFamily = AF_BTH
        sa.btAddr = addr_int
        sa.serviceClassId = _uuid_to_guid(self.uuid)
        sa.port = self.channel or 0  # port=0 + serviceClassId → 隐式 SDP 查通道
        ret = _WS.connect(s, ctypes.byref(sa), ctypes.sizeof(sa))
        if ret != 0:
            err = _WS.WSAGetLastError()
            _WS.closesocket(s)
            raise RuntimeError(
                f"连接 {self.address} 失败（WSA 错误 {err}）。"
                "请确认耳机已配对且在范围内；若 SDP 解析失败，可尝试 channel=6"
                "（Redmi Buds 6 Play 实测通道）。"
            )
        m = ctypes.c_ulong(1)
        _WS.ioctlsocket(s, SIO_RFCOMM_CONNECT, ctypes.byref(m))
        self._sock = s
        self._connected = True

    def send(self, data: bytes) -> None:
        if self._sock is None:
            raise RuntimeError("通道未连接")
        with self._lock:
            _WS.send(self._sock, data, len(data), 0)

    def recv(self, timeout: Optional[float] = 1.0) -> bytes:
        if self._sock is None:
            return b""
        chunks: List[bytes] = []
        end = time.time() + (timeout or 0)
        while time.time() < end:
            buf = (ctypes.c_ubyte * 1024)()
            g = _WS.recv(self._sock, buf, 1024, 0)
            if g > 0:
                chunks.append(bytes(buf[:g]))
            elif g < 0 and _WS.WSAGetLastError() == WSAEWOULDBLOCK:
                time.sleep(0.02)
                continue
            else:
                break
        return b"".join(chunks)

    def close(self) -> None:
        self._connected = False
        if self._sock is not None:
            try:
                _WS.closesocket(self._sock)
            except Exception:
                pass
        self._sock = None


# =====================================================================
# 系统已配对蓝牙设备枚举（读注册表，免手动输入 MAC、免 winrt）
# =====================================================================

last_enum_error: Optional[str] = None

_BTH_DEVICES_KEY = r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"
# 注册表里设备名以「UTF-8 字节的十六进制字符串」存储（NUL 结尾）。
# 先试 Name（经典蓝牙）再试 LEName（BLE）。
_NAME_VALUES = ("Name", "LEName")


def _decode_reg_name(raw) -> str:
    if isinstance(raw, bytes):
        s = raw.decode("utf-8", "replace")
    elif isinstance(raw, str):
        try:
            s = bytes.fromhex(raw).decode("utf-8", "replace")
        except Exception:
            s = raw
    else:
        return ""
    return s.rstrip("\x00").strip()


def list_paired_devices(
    keywords: Optional[Tuple[str, ...]] = None,
) -> List[Tuple[str, str]]:
    """枚举 Windows **已配对**蓝牙设备，返回 ``[(名称, MAC), ...]``。

    数据来自注册表 ``BTHPORT\\Parameters\\Devices``（子键名即 MAC，12 位十六进制）。
    ``keywords`` 为大小写不敏感子串白名单；``None`` 返回全部。
    """
    global last_enum_error
    last_enum_error = None
    out: List[Tuple[str, str]] = []
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _BTH_DEVICES_KEY)
    except Exception as exc:  # pragma: no cover
        last_enum_error = f"{type(exc).__name__}: {exc}"
        print("[list_paired_devices] 注册表读取失败：\n" + traceback.format_exc(),
              file=__import__("sys").stderr)
        return []

    try:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(k, i)
            except OSError:
                break
            i += 1
            if len(sub) != 12:
                continue
            mac = ":".join(sub[j:j + 2] for j in range(0, 12, 2))
            name = ""
            try:
                dk = winreg.OpenKey(k, sub)
                try:
                    for valname in _NAME_VALUES:
                        try:
                            v, _ = winreg.QueryValueEx(dk, valname)
                        except FileNotFoundError:
                            continue
                        name = _decode_reg_name(v)
                        if name:
                            break
                finally:
                    winreg.CloseKey(dk)
            except Exception:
                pass

            if keywords:
                low = (name or "").lower()
                if not any(kw.lower() in low for kw in keywords):
                    continue
            out.append((name or mac, mac))
    finally:
        winreg.CloseKey(k)
    return out
