# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）TWS 家族识别 —— 仅小米

小米 / Redmi 的 TWS 耳机（Buds 系列）蓝牙名一般形如 ``Xiaomi Buds 5 Pro``、
``Redmi Buds 6`` 等。认证走同一套 ``libxm_bluetooth.so``（挑战-应答，
默认 linkKey），因此这里只需要「家族识别 + 展示名」，不需要逐型号 Profile。

注意：小米耳机名有时带 ``Mi`` 前缀旧机型（如 ``Mi True Wireless Earphones``），
那批是早期 ANC 老协议（非本仓库逆向的 BLE 认证通道），初筛时命中但认证
协议不同，故不在型号表里标「已适配」。
"""

from __future__ import annotations

from typing import Optional


XIAOMI_KEYWORDS = ("xiaomi", "redmi", "小米")

# 已知小米系 TWS（精确匹配展示名用；认证协议均一致）
_MODELS = [
    "Xiaomi Buds 5 Pro",
    "Xiaomi Buds 5",
    "Xiaomi Buds 4 Pro",
    "Xiaomi Buds 4",
    "Xiaomi Buds 3T Pro",
    "Xiaomi Buds 3",
    "Redmi Buds 6 Pro",
    "Redmi Buds 6",
    "Redmi Buds 5 Pro",
    "Redmi Buds 5",
    "Redmi Buds 4 Pro",
    "Redmi Buds 4",
]


def normalize(value: str) -> str:
    """小写 + 仅保留字母数字（与其他品牌一致）。"""
    return "".join(c for c in value.lower() if c.isalnum())


def is_family_name(device_name: Optional[str]) -> bool:
    """名称是否落入小米家族（用于初筛进入私有协议）。"""
    if not device_name:
        return False
    n = normalize(device_name)
    return any(kw in n for kw in XIAOMI_KEYWORDS)


def find_model(device_name: Optional[str]) -> Optional[str]:
    """按归一化名匹配具体型号，返回零售名或 None。"""
    if not device_name:
        return None
    n = normalize(device_name)
    for canonical in _MODELS:
        if n == normalize(canonical):
            return canonical
    return None


def canonical_for(address: str, device_name: Optional[str]) -> str:
    """页面展示用：有型号名用型号名，否则用家族名，否则 unknown。"""
    if device_name:
        exact = find_model(device_name)
        if exact:
            return exact
        if is_family_name(device_name):
            return "Xiaomi Buds（家族）"
    return "未知蓝牙设备"
