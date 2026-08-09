"""
vivo / iQOO 型号能力矩阵

数据来源：官方 vivo TWS App 反编译出的 ``resources/assets/tws_config.json``
（87 条 model 配置，归一化后 41 个型号），字段对应 ``EarbudFeatures.FeatureID``。

用途：界面显示哪些控件必须由型号能力决定，不能硬编码。已知型号只显示其能力集合内的
功能；未知型号乐观全开，靠运行期超时探测再收敛。

⚠ 能力声明 ≠ GAIA 命令字。``tws_config.json`` 只说「这个型号有这个功能」，
命令码得另外抓包确认（见 ``PROTOCOL.md``）。
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Optional, Set

from vivo_models import normalize

# ---- FeatureID（仅列出本项目关心的）----
WEAR_DETECTION = 1     # 内部映射键，正式值待与 tws_config.json 对齐
NOISE_REDUCTION = 2
FIND_EARPHONE = 9
SPATIAL_AUDIO = 12
DUAL_CONNECTION = 17
LOW_LATENCY_GAMING = 19

# feature id → 界面控件 key
FEATURE_CONTROL_KEYS: Dict[int, str] = {
    FIND_EARPHONE: "find-device",
    LOW_LATENCY_GAMING: "game-mode",
    SPATIAL_AUDIO: "spatial-sound",
    WEAR_DETECTION: "wear-detection",
    DUAL_CONNECTION: "dual-device",
}

_N = NOISE_REDUCTION
_F = FIND_EARPHONE
_S = SPATIAL_AUDIO
_D = DUAL_CONNECTION
_G = LOW_LATENCY_GAMING
_W = WEAR_DETECTION

# 型号归一化名 → 声明支持的 feature id 集合
KNOWN_SUPPORTED: Dict[str, FrozenSet[int]] = {
    "iqooheadphones": frozenset({_N, _F, _S, _D, _G}),
    "iqootws1": frozenset({_N, _F}),
    "iqootws1e": frozenset({_N, _F}),
    "iqootws1i": frozenset({_F}),
    "iqootws2": frozenset({_N, _F, _G}),
    "iqootws5": frozenset({_N, _F, _S, _D, _G}),
    "iqootws5e": frozenset({_N, _F, _D, _G}),
    "iqootws5i": frozenset({_F, _D, _G}),
    "iqootwsair": frozenset({_F}),
    "iqootwsair2": frozenset({_F}),
    "iqootwsair3": frozenset({_F, _G}),
    "iqootwsair3pro": frozenset({_N, _F, _G}),
    "iqootwsairpro": frozenset({_N, _F}),
    "vivoheadphones": frozenset({_N, _F, _S, _D, _G}),
    "vivotws1": frozenset(),
    "vivotws2": frozenset({_N, _F}),
    "vivotws2e": frozenset({_F}),
    "vivotws3": frozenset({_N, _F}),
    # TWS 3e：本机实测型号。降噪 + 查找 + 佩戴检测 + 双连（双连为强制开启，见 KNOWN_FORCED）。
    "vivotws3e": frozenset({_N, _F, _W, _D}),
    "vivotws3i": frozenset({_F}),
    "vivotws3pro": frozenset({_N, _F}),
    "vivotws4": frozenset({_N, _F, _G}),
    "vivotws4hifi": frozenset({_N, _F, _G}),
    "vivotws5": frozenset({_N, _F, _S, _D, _G}),
    "vivotws5e": frozenset({_N, _F, _D, _G}),
    "vivotws5hifi": frozenset({_N, _F, _S, _D, _G}),
    "vivotws5i": frozenset({_F, _D, _G}),
    "vivotws5pro": frozenset({_N, _F, _S, _D, _G}),
    "vivotwsa1": frozenset({_F}),
    "vivotwsa1pro": frozenset({_N, _F}),
    "vivotwsa2": frozenset({_F}),
    "vivotwsa3": frozenset({_F}),
    "vivotwsa4": frozenset({_F, _G}),
    "vivotwsa5": frozenset({_F, _D, _G}),
    "vivotwsair": frozenset({_F}),
    "vivotwsair2": frozenset({_F}),
    "vivotwsair3": frozenset({_F, _G}),
    "vivotwsair3pro": frozenset({_N, _F, _G}),
    "vivotwsairpro": frozenset({_N, _F}),
    "vivotwsneo": frozenset({_F}),
    "vivotwsx1": frozenset({_N, _F}),
}

# 强制开启（硬件支持但没有用户开关）的功能。
# TWS 3e 实测：能同时连两台设备，但 0x014C 开关下发与 0x0249 列表查询都超时——
# 说明双连是常开的，耳机压根没实现「关闭双连」这条路径。此类功能既不该显示控件，
# 也不该发起查询，否则用户看到的是一个点了报错、几十秒后才消失的死勾选框。
KNOWN_FORCED: Dict[str, FrozenSet[int]] = {
    "vivotws3e": frozenset({DUAL_CONNECTION}),
}


def is_forced(device_name: Optional[str], feature_id: int) -> bool:
    """该型号的该功能是否为「强制开启、不可切换」。"""
    forced = KNOWN_FORCED.get(normalize(device_name or ""))
    return bool(forced and feature_id in forced)


def is_supported(device_name: Optional[str], feature_id: int) -> bool:
    """已知型号按白名单判定；未知型号乐观返回 True，交给运行期探测收敛。"""
    supported = KNOWN_SUPPORTED.get(normalize(device_name or ""))
    if supported is None:
        return True
    return feature_id in supported


def resolve_visible_controls(device_name: Optional[str]) -> Set[str]:
    """解析该型号应显示的控件 key 集合（强制开启的功能不显示控件）。"""
    return {
        key
        for feature_id, key in FEATURE_CONTROL_KEYS.items()
        if is_supported(device_name, feature_id) and not is_forced(device_name, feature_id)
    }
