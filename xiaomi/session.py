# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）耳机会话状态机 —— 仅小米

把「识别 → 通道(BLE GATT) → 协议(挑战-应答认证) → 状态映射」建模为会话阶段，
每个蓝牙地址一个逻辑会话。与 vivo / Moondrop 的差异：
- 通道是 **BLE GATT**（本仓库真实传输暂未实现，模拟通道可完整演示）。
- 协议阶段是**一次认证握手**（不是多条查询命令）：
  ``initial_read_commands()`` 生成随机挑战，``offer()`` 校验耳机回包。
- 认证之后的控制命令（电量 / 降噪 / 手势，走同一 GATT 通道的自定义协议）
  **尚未逆向**：认证通过即停在 PUBLISHED，PROTOCOL.md 有说明。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import List, Optional

from xiaomi_protocol import (
    build_auth_request,
    get_random_auth_check_data,
    hexlify,
    verify_auth_response,
)
from xiaomi_models import canonical_for


class Stage(IntEnum):
    """会话阶段（看板卡片左侧的 chip 序列）。"""

    IDENTIFIED = 0       # 识别：名称命中小米家族
    CHANNEL = 1          # 通道：BLE GATT 已建立
    PROTOCOL = 2         # 协议：认证挑战已发出
    PUBLISHED = 3        # 状态映射：认证通过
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


class EarbudSession:
    """每个蓝牙地址一个逻辑会话。"""

    def __init__(self, address: str, device_name: Optional[str] = None) -> None:
        self.address = address
        self.device_name = device_name
        self.display_name = canonical_for(address, device_name)
        self.stage = Stage.IDENTIFIED
        self.auth: Optional[AuthResult] = None
        # 当前握手挂起的挑战（发出后等待回包）
        self._pending_challenge: Optional[bytes] = None

    # ---- 控制编码（对应逆向协议）----

    def initial_read_commands(self) -> List[bytes]:
        """生成一次完整认证握手的第一步：随机挑战帧。"""
        challenge = get_random_auth_check_data()
        self._pending_challenge = challenge
        self.stage = Stage.PROTOCOL
        return [build_auth_request(challenge)]

    def encode_refresh(self) -> List[bytes]:
        """重新认证（新挑战）。"""
        return self.initial_read_commands()

    # ---- 接收解码：返回事件列表 ----

    def offer(self, data: bytes) -> List[AuthResult]:
        """喂入耳机回包。若当前有挂起挑战则校验，返回认证结果事件。"""
        if self._pending_challenge is None or not data:
            return []
        challenge = self._pending_challenge
        expected = build_auth_request(challenge)[1:]  # 期望的 realCode
        ok = verify_auth_response(challenge, bytes(data))
        result = AuthResult(
            ok=ok,
            challenge_hex=hexlify(challenge),
            response_hex=hexlify(bytes(data)) if data else None,
            expected_hex=hexlify(expected),
        )
        self.auth = result
        self._pending_challenge = None
        if ok:
            self.stage = Stage.PUBLISHED
        return [result]
