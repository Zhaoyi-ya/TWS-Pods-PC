"""
vivo FastPair BLE 广播解析 —— 移植自 FxRayHughes/vivopods-mac 的 ``VivoFastPairAdvertisement``

用途：BLE 扫描时发现 vivo/iQOO 耳机，并从厂商数据段里直接读出 **型号 id** 与 **MAC**，
无需先配对、无需读注册表。对应上游 ``VivoModelCatalog.modelIdLabel`` 做型号名反查。

与 Swift 版的差异（已对齐）：
- Swift 吃的是 CoreBluetooth 的 ``CBAdvertisementDataManufacturerDataKey``（AD type 已被剥掉，
  只给厂商数据段）；本模块同样吃「厂商数据段」，所以偏移与上游一致。
- 上游实测样本（vivo TWS 5）：``37 08 08 01 aa bb cc 11 22 33``
  → uuid ``0x0837``、bleType ``0x08``、版本 V1、随后 6 字节为 MAC ``AA:BB:CC:11:22:33``。

零依赖（仅标准库）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from vivo_models import model_id_label

# 新标记（vivo TWS 系列常用）
UUID_NEW: int = 0x0837
# 旧标记（部分老机型）
UUID_LEGACY: int = 0x8486

_TWS_BLE_TYPE: int = 0x08
_VERSION_V1: int = 0x01
_VERSION_V2: int = 0x02
_EXTENDED_MODEL_MARKER: int = 0xFF


@dataclass
class VivoFastPairIdentity:
    """从一次 BLE 广播里解析出的 vivo 设备标识。"""

    uuid: int
    ble_type: int
    protocol_version: int
    model_id: Optional[int] = None
    mac_address: Optional[str] = None

    @property
    def uuid_label(self) -> str:
        if self.uuid == UUID_NEW:
            return "0x0837（新标记）"
        if self.uuid == UUID_LEGACY:
            return "0x8486（旧标记）"
        return f"0x{self.uuid:04X}"

    @property
    def model_label(self) -> Optional[str]:
        return model_id_label(self.model_id) if self.model_id is not None else None

    def __str__(self) -> str:
        parts = [self.uuid_label, f"ver={self.protocol_version}"]
        if self.model_label:
            parts.append(f"型号={self.model_label}({self.model_id})")
        elif self.model_id is not None:
            parts.append(f"modelId={self.model_id}")
        if self.mac_address:
            parts.append(self.mac_address)
        return " | ".join(parts)


def parse(bytes_: bytes) -> Optional[VivoFastPairIdentity]:
    """解析 BLE 厂商数据段。

    ``bytes_`` 应为厂商数据段（不含 AD length / AD type 字节）。
    返回 ``None`` 表示不是 vivo TWS 广播或长度不足。
    """
    # 至少要能读出 uuid(2) + bleType(1) + version(1)
    if len(bytes_) < 4:
        return None

    # 厂商 ID 为小端
    uuid = bytes_[0] | (bytes_[1] << 8)
    if uuid not in (UUID_NEW, UUID_LEGACY):
        return None

    ble_type = bytes_[2]
    if ble_type != _TWS_BLE_TYPE:
        return None

    version = bytes_[3]
    if version not in (_VERSION_V1, _VERSION_V2):
        return None

    # 型号 id：厂商数据段内索引 15
    model_id: Optional[int] = None
    if len(bytes_) > 15:
        marker = bytes_[15]
        if version == _VERSION_V2 and marker == _EXTENDED_MODEL_MARKER and len(bytes_) > 19:
            # 扩展型号：小端 16 位
            model_id = bytes_[18] | (bytes_[19] << 8)
        else:
            model_id = marker

    # 短布局里紧跟版本的 6 字节是 MAC
    mac: Optional[str] = None
    if len(bytes_) >= 10:
        mac = ":".join(f"{b:02X}" for b in bytes_[4:10])

    return VivoFastPairIdentity(
        uuid=uuid,
        ble_type=ble_type,
        protocol_version=version,
        model_id=model_id,
        mac_address=mac,
    )
