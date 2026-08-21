# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）蓝牙传输层 —— 仅小米

与其他品牌（vivo/Huawei/Moondrop，经典蓝牙 RFCOMM/SPP）不同，小米 TWS 的
私有控制通道是 **BLE GATT**：连接后向写特征发认证挑战，从通知特征收应答。
**Windows 上 BLE GATT 客户端无法用纯 ctypes/ws2_32 实现**（WinSock 不暴露
GATT，必须走 WinRT ``BluetoothLEDevice``），与本仓库「零第三方依赖」原则
冲突，故真实 BLE 传输暂只提供占位类（见 ``WinBleGattTransport``），完整
方案与可选路径见 PROTOCOL.md「传输层与已知限制」。

本文件提供：
- ``SimulatedTransport``：纯软件模拟一台小米耳机，**耳机侧用同一套逆向算法**
  （默认 linkKey）计算应答码，可离线演示完整认证管线（含认证失败分支）。
- ``list_paired_devices``：读注册表枚举已配对蓝牙（与其他品牌一致，免 winrt）。
"""

from __future__ import annotations

import traceback
import winreg
from abc import ABC, abstractmethod
from typing import List, Optional, Tuple

from xiaomi_protocol import (
    AUTH_OP_REQUEST,
    AUTH_OP_RESPONSE,
    build_auth_request,
    get_encrypted_auth_check_data,
    parse_auth_frame,
)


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


class SimulatedTransport(Transport):
    """模拟一台小米 TWS 耳机，按逆向出的认证协议应答。

    耳机侧逻辑（与真机一致）：收到 ``0x01 ‖ random`` 后，用
    ``get_encrypted_auth_check_data(random)``（同一套算法 + 默认 linkKey）
    计算 realCode，回 ``0x01 ‖ realCode``。

    演示「认证失败」分支：``broken=True`` 时回包错一个字节。
    """

    def __init__(
        self,
        address: str = "AA:BB:CC:00:33:44",
        device_name: Optional[str] = "Xiaomi Buds 5 Pro",
        broken: bool = False,
    ) -> None:
        self.address = address
        self.device_name = device_name
        self.broken = broken
        self._connected = False
        self._pending: List[bytes] = []

    def connect(self) -> None:
        self._connected = True

    @property
    def connected(self) -> bool:
        return self._connected

    def send(self, data: bytes) -> None:
        self._pending = []
        parsed = parse_auth_frame(bytes(data))
        if parsed is None:
            return
        op, payload = parsed
        if op != AUTH_OP_REQUEST:
            return
        real_code = get_encrypted_auth_check_data(payload)
        if self.broken:
            code = bytearray(real_code)
            code[0] ^= 0xFF          # 模拟被篡改 / 算法不一致的回包
            real_code = bytes(code)
        self._pending.append(bytes([AUTH_OP_RESPONSE]) + real_code)

    def recv(self, timeout: Optional[float] = None) -> bytes:
        if self._pending:
            return self._pending.pop(0)
        return b""

    def close(self) -> None:
        self._connected = False


class WinBleGattTransport(Transport):
    """Windows 真实 BLE GATT 客户端（占位）。

    ⚠️ 未实现：WinSock (ws2_32) 不暴露 BLE GATT 客户端 API，零依赖方案不可行。
    真实连接需走 WinRT ``BluetoothLEDevice.FromBluetoothAddressAsync`` +
    GATT 特征读写/订阅（可用 Python winrt 包，或改由宿主语言实现后接入本协议层）。
    认证算法与帧格式（``xiaomi_protocol``）与传输无关，可直接复用。
    """

    def __init__(self, address: str, device_name: Optional[str] = None) -> None:
        self.address = address
        self.device_name = device_name

    def connect(self) -> None:
        raise NotImplementedError(
            "Windows 上 BLE GATT 客户端需 WinRT API（ws2_32 不支持），"
            "与零依赖原则冲突，暂未实现。认证协议层见 xiaomi_protocol.py，"
            "接上任意 GATT 通道即可用。"
        )

    def send(self, data: bytes) -> None:
        raise NotImplementedError("BLE GATT 传输未实现")

    def recv(self, timeout: Optional[float] = None) -> bytes:
        raise NotImplementedError("BLE GATT 传输未实现")

    def close(self) -> None:
        pass


# =====================================================================
# 系统已配对蓝牙设备枚举（读注册表，免手动输入 MAC、免 winrt）
# =====================================================================

last_enum_error: Optional[str] = None

_BTH_DEVICES_KEY = r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"
# 注册表里设备名以「UTF-8 字节的十六进制字符串」存储（NUL 结尾）。
# BLE 设备（小米耳机）通常只有 LEName，故先试 Name 再试 LEName。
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
