# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）耳机会话状态机 —— 仅小米

把「识别 → 通道(RFCOMM) → 协议(挑战-应答认证) → 状态映射」建模为会话阶段，
每个蓝牙地址一个逻辑会话。与 vivo / Moondrop 的差异：

- 通道是经典蓝牙 **RFCOMM (SPP)**（UUID ``0000FD2D-…``，或通道 6 直连）。
- 协议阶段是 MMA 包序列，不是多条独立查询：
  ``initial_read_commands()`` 发认证挑战（opcode 0x50），``offer()`` 校验回包；
  认证通过后 ``next_commands()`` 给出后续序列（0x51 认证通知 → 电量查询 →
  降噪查询），直至状态映射（电量 / 降噪模式）完成。
- 所有 MMA 包带单调递增的 SN（与 MMADevice.newOpCodeSN 语义一致）。
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import IntEnum
from typing import List, Optional

from xiaomi_protocol import (
    AUTH_PAYLOAD_LEN,
    BatteryInfo,
    CONFIG_NOISE_CANCELLATION_MODE,
    NOISE_MODE_NAMES,
    OP_GET_DEVICE_CONFIG,
    OP_GET_DEVICE_INFO,
    OP_NOTIFY_AUTH,
    OP_SEND_AUTH,
    build_auth_challenge_packet,
    build_auth_status_packet,
    build_battery_query_packet,
    build_noise_mode_query_packet,
    build_noise_mode_set_packet,
    get_encrypted_auth_check_data,
    get_random_auth_check_data,
    hexlify,
    parse_battery_info_data,
    parse_config_response_data,
    parse_noise_mode_value,
    verify_auth_response_packet,
    MmaDecoder,
    MmaPacket,
)
from xiaomi_models import canonical_for


class Stage(IntEnum):
    """会话阶段（看板卡片左侧的 chip 序列）。"""

    IDENTIFIED = 0       # 识别：名称命中小米家族
    CHANNEL = 1          # 通道：RFCOMM 已建立
    PROTOCOL = 2         # 协议：认证挑战已发出
    PUBLISHED = 3        # 状态映射：认证通过，电量/降噪已读到
    DISCONNECTED = 4     # 断开


STAGE_LABELS = {
    Stage.IDENTIFIED: "识别",
    Stage.CHANNEL: "通道",
    Stage.PROTOCOL: "认证",
    Stage.PUBLISHED: "状态映射",
    Stage.DISCONNECTED: "断开",
}


@dataclass
class AuthResult:
    """一次认证握手的结果（事件 payload）。"""

    ok: bool
    challenge_hex: str
    response_hex: Optional[str] = None
    expected_hex: Optional[str] = None

    @property
    def detail(self) -> str:
        if self.ok:
            return f"挑战 {self.challenge_hex[:23]}… 应答一致"
        if self.response_hex is None:
            return "耳机无有效回包"
        return "应答码不一致（密钥或算法不匹配）"


@dataclass
class BatteryEvent:
    """电量刷新事件（GET_DEVICE_INFO 回包）。"""

    info: BatteryInfo

    @property
    def detail(self) -> str:
        def fmt(r):
            if r is None or r.percent is None:
                return "—"
            return f"{r.percent}%{'（充电中）' if r.charging else ''}"

        return f"左 {fmt(self.info.left)} · 右 {fmt(self.info.right)} · 盒 {fmt(self.info.case)}"


@dataclass
class NoiseEvent:
    """降噪模式事件（GET/SET_DEVICE_CONFIG 回包）。"""

    mode: Optional[int]

    @property
    def detail(self) -> str:
        if self.mode is None:
            return "不支持"
        return NOISE_MODE_NAMES.get(self.mode, f"未知({self.mode})")


class EarbudSession:
    """每个蓝牙地址一个逻辑会话。"""

    def __init__(self, address: str, device_name: Optional[str] = None) -> None:
        self.address = address
        self.device_name = device_name
        self.display_name = canonical_for(address, device_name)
        self.stage = Stage.IDENTIFIED
        self.auth: Optional[AuthResult] = None
        self.auth_acked = False
        self.battery: Optional[BatteryInfo] = None
        self.noise_mode: Optional[int] = None
        # 当前握手挂起的挑战（发出后等待回包）
        self._pending_challenge: Optional[bytes] = None
        # MMA 包序号：随机初值单调递增（与 MMADevice.newOpCodeSN 一致）
        self._sn = int.from_bytes(os.urandom(1), "big")
        self._decoder = MmaDecoder()

    def _next_sn(self) -> int:
        self._sn = (self._sn + 1) & 0xFF
        return self._sn

    # ---- 控制编码（对应逆向协议）----

    def initial_read_commands(self) -> List[bytes]:
        """握手第一步：随机挑战包（MMA opcode 0x50）。"""
        challenge = get_random_auth_check_data()
        self._pending_challenge = challenge
        self.stage = Stage.PROTOCOL
        return [build_auth_challenge_packet(challenge, self._next_sn())]

    def next_commands(self) -> List[bytes]:
        """依据当前状态给出后续命令（认证通过 → 通知 → 状态查询）。"""
        if self.auth is None:
            return []
        if not self.auth.ok:
            return []
        if not self.auth_acked:
            return [build_auth_status_packet(self._next_sn())]
        return [
            build_battery_query_packet(self._next_sn()),
            build_noise_mode_query_packet(self._next_sn()),
        ]

    def encode_refresh(self) -> List[bytes]:
        """刷新状态：重新查电量与降噪模式。"""
        return [
            build_battery_query_packet(self._next_sn()),
            build_noise_mode_query_packet(self._next_sn()),
        ]

    def encode_reauth(self) -> List[bytes]:
        """重新认证（新挑战）。"""
        return self.initial_read_commands()

    def encode_set_noise(self, mode: int) -> List[bytes]:
        """设置降噪模式（configId 0x000B）。"""
        return [build_noise_mode_set_packet(mode, self._next_sn())]

    # ---- 接收解码：返回事件列表 ----

    def offer(self, data: bytes) -> List[object]:
        """喂入耳机回包（原始字节，可含多包），返回事件列表。"""
        events: List[object] = []
        if not data:
            return events
        for packet in self._decoder.offer(bytes(data)):
            events.extend(self._handle_packet(packet))
        return events

    def _handle_packet(self, packet: MmaPacket) -> List[object]:
        if packet.is_request:
            return []                      # 耳机主动上报暂未处理
        if packet.opcode == OP_SEND_AUTH and self._pending_challenge is not None:
            return self._handle_auth_response(packet)
        if packet.opcode == OP_NOTIFY_AUTH and self.auth is not None and self.auth.ok:
            if packet.ok and packet.data == bytes([0x01]):
                self.auth_acked = True
            return []
        if packet.opcode == OP_GET_DEVICE_INFO and packet.ok:
            info = parse_battery_info_data(packet.data)
            if info is not None:
                self.battery = info
                self.stage = Stage.PUBLISHED
                return [BatteryEvent(info=info)]
            return []
        if packet.opcode == OP_GET_DEVICE_CONFIG and packet.ok:
            parsed = parse_config_response_data(packet.data)
            if parsed is None:
                return []
            config_id, value = parsed
            if config_id == CONFIG_NOISE_CANCELLATION_MODE:
                self.noise_mode = parse_noise_mode_value(value)
                self.stage = Stage.PUBLISHED
                return [NoiseEvent(mode=self.noise_mode)]
            return []
        return []

    def _handle_auth_response(self, packet: MmaPacket) -> List[object]:
        challenge = self._pending_challenge
        expected = bytes([0x01]) + get_encrypted_auth_check_data(challenge)
        ok = verify_auth_response_packet(challenge, packet)
        result = AuthResult(
            ok=ok,
            challenge_hex=hexlify(challenge),
            response_hex=hexlify(packet.data) if packet.data else None,
            expected_hex=hexlify(expected),
        )
        self.auth = result
        self._pending_challenge = None
        if ok:
            self.stage = Stage.PUBLISHED
        return [result]
