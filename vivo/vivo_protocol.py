"""
vivo TWS GAIA 帧编解码（仅 vivo）

本文件分两层，**不要混用**：

1. **移植层（0x30 族）** —— HyperEars Kotlin 移植，源 ``VivoTwsProtocol.kt``。
   噪声走 ``0x0130/0x0230``，配合三套 wire ``Profile``。依据是 Air3 Pro 抓包与
   ``Pods-Protocol-Reverse-Engineering/handmade/vivo-Protocol.txt``，二者互相印证。

2. **实测层（0x31 族及其余命令）** —— 2026-08-09 在 **vivo TWS 3e** 上用官方 App
   做 HCI(btsnoop) 抓包，逐条以控制变量法验证（发已知帧 → 看耳机状态变化 → 对照官方 App UI）。

**命令语义仲裁（2026-08，官方 App APK 逆向，见 ``OPPO-Pods-For-Windows/VIVO_COMMANDS.md``，
另一台 TWS 3e fw 2.5.9 真机复核）**：

- **当前降噪模式切换 = ``0x0130``（set_noise_mode）**：payload ``[mode, reduceModel]``
  （TWS4=``[mode,0x03,0x01]``、TWS3e=``[mode,0x03]``、Air3 Pro=``[mode,0x04,0x00]``），
  模式字节全型号统一 ``0=降噪 / 1=关闭 / 2=通透``。这是官方 App 真正切出声模式的命令
  （真机反证：``0x010C`` 切模式只回 ACK 不出声；``0x8230`` 主动推送 000201=通透 / 000104=降噪）。
- **``0x0131`` 不是降噪命令**：APK 实锤为 ``set_long_press`` / ``set_triple_press``
  （长按/三击功能，logical 305），payload = ``[5/6, leftCode, rightCode]``。实测层抓到的
  ``[05][左][右]`` 帧正是它——官方 App 把「长按功能=切换噪声控制」的 per-ear 循环集合编码在
  leftCode/rightCode（0x0B/0x0A/0x08/0x09/0xFF），曾误读为「噪声循环集合」命令。
  **它不能用于当前模式切换。**
- **``0x0150`` 是 ``set_touch_operation_button``（触摸操作按钮映射）**，不是「长按功能」；
  长按功能设置走 ``0x0131``。官方 App 的「长按功能」UI 底层即 0x0150（实测 payload ``[03][功能码]``）。

**为什么两层并存**：0x30 族是权威当前模式切换（APK 逆向 + TWS 3e / TWS 5 真机验证）；
实测层的 0x31 族帧是长按/三击命令（0x0131），不是独立的降噪命令族。新代码一律走 0x30 族
（session / app / probe 均如此），实测层保留仅作「已抓包帧」的历史记录与回归基线。

帧格式（Compact GAIA，两层通用）::

    FF [version] [flags] [payloadLen] [vendor_hi] [vendor_lo] [cmd_hi] [cmd_lo] [payload...] [(checksum)]

- ``flags`` 默认 0；``FLAG_CHECKSUM=0x01`` 时末尾附加 1 字节异或校验；
  ``FLAG_LENGTH_EXTENSION=0x02`` 时 ``payloadLen`` 扩为 2 字节、头部长度 5。
- vendor / command 均为**大端** 16 位；``report = query | 0x8000``。
- 版本分层（TWS 3e 实测）：握手 ``0x0300`` 与注册通知链 ``0x0202~0x0206`` 用 **v4**，
  其余全部控制帧用 **v3**。移植层沿用各自 Profile 的 ``gaia_version``。

许可：GNU GPL-3.0-only（与上游一致）
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from typing import List, Optional

PREAMBLE = 0xFF
FLAG_CHECKSUM = 0x01
FLAG_LENGTH_EXTENSION = 0x02
COMMAND_BYTES = 4
MAX_FRAME_BYTES = 65_544


class NoiseMode(IntEnum):
    """统一降噪状态域（与 Kotlin NoiseMode 对齐）。

    APK 权威字节语义（全 vivo 型号统一，VIVO_COMMANDS.md 第五节）：
    0=降噪(NC) / 1=关闭(Off) / 2=通透(Trans)。早期曾把 NC/Off 搞反，已按 APK 对调。
    """

    ANC = 0
    OFF = 1
    TRANSPARENCY = 2


# 命令 / 厂商常量
VIVO_VENDOR = 0x001B
GAIA_VENDOR = 0x000A

# 【权威】噪声 0x30 族：当前降噪模式切换（APK 逆向 set_noise_mode + TWS 3e / TWS 5 真机验证）。
# payload = [mode, reduceModel]（TWS4=[mode,0x03,0x01]、TWS3e=[mode,0x03]、Air3 Pro=[mode,0x04,0x00]）。
# 注意 0x0131 实为长按/三击命令（set_long_press/set_triple_press），勿用于当前模式切换（见实测层）。
SET_NOISE_MODE = 0x0130
QUERY_NOISE_MODE = 0x0230
ACK_NOISE_MODE = 0x8130
REPORT_NOISE_MODE = 0x8230
# 电量与握手两层通用（TWS 3e 实测一致）。
QUERY_BATTERY = 0x0207
REPORT_BATTERY = 0x8207
HANDSHAKE = 0x0300
HANDSHAKE_RESPONSE = 0x8300

# vivo TWS 私有 RFCOMM 通道入口（与 Kotlin VivoEarbudAdapter.VIVO_GAIA_UUID 一致）
VIVO_GAIA_UUID = "00000837-d102-11e1-9b23-00025b00a5a5"

# ---- BLE GATT 通道（issue #1 / FxRayHughes，vivo TWS 5 实机）----
# 官方 **iOS** App 走 GATT，官方 **Android** App 走上面的 RFCOMM/SPP。两端共用同一套命令空间，
# 但 GATT 侧是「裸 content」——没有 FF 帧头、没有 version/flags/length，因为 GATT 自身提供
# 消息边界与长度：``vendor(2) cmd(2) payload``。
GATT_SERVICE_UUID = "00001100-d102-11e1-9b23-00025b00a5a5"
GATT_WRITE_UUID = "00001101-d102-11e1-9b23-00025b00a5a5"   # properties = 0x04
GATT_NOTIFY_UUID = "00001102-d102-11e1-9b23-00025b00a5a5"  # properties = 0x12
GATT_OTHER_UUID = "00001103-d102-11e1-9b23-00025b00a5a5"   # properties = 0x16，官方 App 判为非目标忽略
# ⚠ 踩坑：GATT 写特征 properties=0x04 是 **writeWithoutResponse**，不是 writeWithResponse(0x08)。
# 用「带响应写」会得到 CoreBluetooth "Writing is not permitted."，现象是「能收不能发」，
# 极易误判为权限不足或 UUID 写错。
GATT_WRITE_WITHOUT_RESPONSE = 0x04
GATT_WRITE_WITH_RESPONSE = 0x08


class Profile:
    """字节级 wire profile。只描述帧层面的差异，不含型号名/能力/传输策略。

    对应 Kotlin ``VivoTwsProtocol.Profile``。
    """

    def __init__(
        self,
        label: str,
        note: str,
        gaia_version: int,
        noise_query_payload: bytes,
        noise_set_suffix: bytes,
    ) -> None:
        self.label = label
        self.note = note
        self.gaia_version = gaia_version
        self.noise_query_payload = bytes(noise_query_payload)
        self.noise_set_suffix = bytes(noise_set_suffix)


# 实机抓包确认：Air3 Pro 用 GAIA v3，设置载荷 mode 04 00
AIR3_PRO_CAPTURED = Profile(
    label="Air3 Pro 抓包 v3",
    note="当前项目实机确认：设置载荷 mode 04 00",
    gaia_version=3,
    noise_query_payload=b"",
    noise_set_suffix=bytes([4, 0]),
)
# Star-ZER0 公共画像：家族默认 v4 兼容参数
FAMILY_DEFAULT_V4 = Profile(
    label="vivo 家族默认 v4",
    note="Star-ZER0 公共画像：具体型号未注明，作为家族默认兼容参数",
    gaia_version=4,
    noise_query_payload=bytes([0]),
    noise_set_suffix=bytes([3, 1]),
)
# ScrewVivoTWS：TWS 3e 参考 v3
TWS_3E_V3 = Profile(
    label="TWS 3e 参考 v3",
    note="ScrewVivoTWS：设置载荷 mode 03",
    gaia_version=3,
    noise_query_payload=b"",
    noise_set_suffix=bytes([3]),
)


@dataclass
class Frame:
    version: int
    flags: int
    vendor: int
    command: int
    payload: bytes
    raw: bytes


@dataclass
class NoiseState:
    mode: NoiseMode
    noise_effect: Optional[int]
    transparency_effect: Optional[int]
    acknowledged: bool
    version: int


@dataclass
class BatteryState:
    left_percent: Optional[int]
    right_percent: Optional[int]
    case_percent: Optional[int]
    left_charging: bool
    right_charging: bool
    case_charging: bool
    version: int


@dataclass
class HandshakeState:
    accepted: bool
    payload: bytes
    version: int


@dataclass
class BatteryReading:
    """单个部件的当前电量读数（可能过期）。

    移植自 FxRayHughes/vivopods-mac 的 ``BatteryReading``：``level`` 在掉线或
    收到无效值（固件 0xFF）时保留旧值，但 ``is_stale`` 置 True，UI 据此置灰。
    """

    level: Optional[int] = None
    charging: bool = False
    is_stale: bool = True

    @property
    def is_valid(self) -> bool:
        return self.level is not None and not self.is_stale


class BatteryCache:
    """电量缓存：吸收每一次上报，断开时整体置灰，换设备时清空。

    移植自 FxRayHughes/vivopods-mac 的 ``BatteryCache.swift``：

    - 某部件本次上报无效值（``None``，对应固件 0xFF）→ **保留旧读数**，但移出
      fresh 集合（``is_stale = True``），UI 把它置灰而不是显示 0 或旧值。
    - 换设备（``reset``）清空所有读数。
    - 断开（``mark_all_stale``）把全部 ``is_stale`` 置 True。
    """

    def __init__(self) -> None:
        self.left = BatteryReading()
        self.right = BatteryReading()
        self.case = BatteryReading()
        self._components = (self.left, self.right, self.case)

    def update(self, reading: "BatteryState") -> None:
        self._update_one(self.left, reading.left_percent, reading.left_charging)
        self._update_one(self.right, reading.right_percent, reading.right_charging)
        self._update_one(self.case, reading.case_percent, reading.case_charging)

    @staticmethod
    def _update_one(comp: "BatteryReading", percent: Optional[int], charging: bool) -> None:
        if percent is None:
            # 无效值：保留旧 level，但移出 fresh 集合
            comp.is_stale = True
            return
        comp.level = percent
        comp.charging = charging
        comp.is_stale = False

    def mark_all_stale(self) -> None:
        for comp in self._components:
            comp.is_stale = True

    def reset(self) -> None:
        for comp in self._components:
            comp.level = None
            comp.charging = False
            comp.is_stale = True

    @property
    def lowest_fresh_level(self) -> Optional[int]:
        fresh = [c.level for c in self._components if c.is_valid]
        return min(fresh) if fresh else None


def _u8(value: int) -> int:
    return value & 0xFF


def _xor(bytes_: bytes, count: int) -> int:
    """Kotlin checksum：对 [0, count) 字节做异或。"""
    value = 0
    for i in range(count):
        value ^= bytes_[i] & 0xFF
    return value & 0xFF


def frame(
    version: int,
    vendor: int,
    command: int,
    payload: bytes = b"",
    flags: int = 0,
) -> bytes:
    """构造一帧。与 Kotlin ``VivoTwsProtocol.frame`` 对齐。"""
    if not (0 <= version <= 255):
        raise ValueError("version out of range")
    if not (0 <= vendor <= 0xFFFF):
        raise ValueError("vendor out of range")
    if not (0 <= command <= 0xFFFF):
        raise ValueError("command out of range")
    if len(payload) > 254:
        raise ValueError("Compact GAIA payload is limited to 254 bytes")

    extended = bool(flags & FLAG_LENGTH_EXTENSION)
    header_size = 5 if extended else 4
    out = bytearray(header_size + COMMAND_BYTES + len(payload))
    out[0] = PREAMBLE
    out[1] = _u8(version)
    out[2] = _u8(flags)
    if extended:
        out[3] = _u8((len(payload) >> 8) & 0xFF)
        out[4] = _u8(len(payload) & 0xFF)
    else:
        out[3] = _u8(len(payload))
    voff = header_size  # vendor 起始
    out[voff] = _u8((vendor >> 8) & 0xFF)
    out[voff + 1] = _u8(vendor & 0xFF)
    out[voff + 2] = _u8((command >> 8) & 0xFF)
    out[voff + 3] = _u8(command & 0xFF)
    out[voff + COMMAND_BYTES:] = payload
    if flags & FLAG_CHECKSUM:
        out.append(_u8(_xor(out, len(out))))
    return bytes(out)


class Decoder:
    """流式解码器：支持去前导噪声、拆包、粘包、可选异或校验。

    对应 Kotlin ``VivoTwsProtocol.Decoder``。
    """

    def __init__(self, initial_capacity: int = 256) -> None:
        self._bytes = bytearray(max(16, initial_capacity))
        self._size = 0

    def offer(self, chunk: bytes) -> List[Frame]:
        self._append(chunk)
        frames: List[Frame] = []
        while True:
            self._discard_noise()
            if self._size < 4:
                return frames

            flags = self._peek(2)
            extended = bool(flags & FLAG_LENGTH_EXTENSION)
            header_size = 5 if extended else 4
            if self._size < header_size:
                return frames

            payload_length = (
                (self._peek(3) << 8) | self._peek(4) if extended else self._peek(3)
            )
            checksum_bytes = 1 if (flags & FLAG_CHECKSUM) else 0
            total_length = header_size + COMMAND_BYTES + payload_length + checksum_bytes
            if total_length > MAX_FRAME_BYTES:
                self._discard(1)
                continue
            if self._size < total_length:
                return frames

            raw = self._take(total_length)
            if checksum_bytes == 1 and _xor(raw, len(raw) - 1) != raw[-1]:
                continue

            content_offset = header_size
            payload_offset = content_offset + COMMAND_BYTES
            frames.append(
                Frame(
                    version=raw[1],
                    flags=raw[2],
                    vendor=(raw[content_offset] << 8) | raw[content_offset + 1],
                    command=(raw[content_offset + 2] << 8) | raw[content_offset + 3],
                    payload=bytes(raw[payload_offset : payload_offset + payload_length]),
                    raw=bytes(raw),
                )
            )

    def reset(self) -> None:
        self._size = 0

    def _append(self, chunk: bytes) -> None:
        self._ensure_capacity(self._size + len(chunk))
        self._bytes[self._size : self._size + len(chunk)] = chunk
        self._size += len(chunk)

    def _discard_noise(self) -> None:
        count = 0
        while count < self._size and self._bytes[count] != PREAMBLE:
            count += 1
        if count > 0:
            self._discard(count)

    def _peek(self, index: int) -> int:
        return self._bytes[index] & 0xFF

    def _take(self, count: int) -> bytearray:
        chunk = self._bytes[:count]
        self._discard(count)
        return chunk

    def _discard(self, count: int) -> None:
        if count >= self._size:
            self._size = 0
            return
        self._bytes[: self._size - count] = self._bytes[count : self._size]
        self._size -= count

    def _ensure_capacity(self, required: int) -> None:
        if required <= len(self._bytes):
            return
        capacity = len(self._bytes)
        while capacity < required:
            capacity *= 2
        self._bytes = bytearray(self._bytes) + bytearray(capacity - len(self._bytes))


# ---- BLE GATT「裸 content」帧（无 FF 头 / 无 version）----
# 与上面的 frame()/Decoder 平行：GATT 通道下用这两个函数，而非带 GAIA 头的 frame()。

def encode_gatt_frame(vendor: int, command: int, payload: bytes = b"") -> bytes:
    """构造 GATT 裸帧：``vendor(2) cmd(2) payload``，无帧头。"""
    if not (0 <= vendor <= 0xFFFF):
        raise ValueError("vendor out of range")
    if not (0 <= command <= 0xFFFF):
        raise ValueError("command out of range")
    return bytes(
        [(vendor >> 8) & 0xFF, vendor & 0xFF, (command >> 8) & 0xFF, command & 0xFF]
    ) + bytes(payload)


def parse_gatt_frame(data: bytes) -> Frame:
    """把 GATT 裸帧解析成 Frame（``version=0`` 表示「无 GAIA 头」），可直接喂给现有 parse_*。"""
    if len(data) < 4:
        raise ValueError("GATT frame too short")
    vendor = (data[0] << 8) | data[1]
    command = (data[2] << 8) | data[3]
    payload = bytes(data[4:])
    return Frame(version=0, flags=0, vendor=vendor, command=command, payload=payload, raw=bytes(data))


# ---- 编码器便捷函数（对应 Kotlin 顶层函数）----


def handshake() -> bytes:
    return frame(version=4, vendor=GAIA_VENDOR, command=HANDSHAKE)


def query_noise_mode(profile: Profile) -> bytes:
    return frame(
        version=profile.gaia_version,
        vendor=VIVO_VENDOR,
        command=QUERY_NOISE_MODE,
        payload=profile.noise_query_payload,
    )


def set_noise_mode(mode: NoiseMode, profile: Profile) -> bytes:
    return frame(
        version=profile.gaia_version,
        vendor=VIVO_VENDOR,
        command=SET_NOISE_MODE,
        payload=bytes([mode]) + profile.noise_set_suffix,
    )


def query_battery() -> bytes:
    return frame(version=4, vendor=VIVO_VENDOR, command=QUERY_BATTERY)


# ---- 解析器（对应 Kotlin parseXxx）----


def parse_noise_state(frame: Frame) -> Optional[NoiseState]:
    """0x8130 / 0x8230 → [00][mode][reduceModel...]，对应 APK receiveNoiseModelState
    （bArr[1]=mode, bArr[2]=reduceModel；TWS 3e 推送 000201=通透 / 000104=降噪）。"""
    if frame.vendor != VIVO_VENDOR:
        return None
    if frame.command not in (ACK_NOISE_MODE, REPORT_NOISE_MODE):
        return None
    if len(frame.payload) < 2 or frame.payload[0] != 0:
        return None
    try:
        mode = NoiseMode(frame.payload[1])
    except ValueError:
        return None
    return NoiseState(
        mode=mode,
        noise_effect=frame.payload[2] if len(frame.payload) > 2 else None,
        transparency_effect=frame.payload[3] if len(frame.payload) > 3 else None,
        acknowledged=frame.command == ACK_NOISE_MODE,
        version=frame.version,
    )


def parse_battery_state(frame: Frame) -> Optional[BatteryState]:
    if frame.vendor != VIVO_VENDOR or frame.command != REPORT_BATTERY:
        return None
    if len(frame.payload) < 5 or frame.payload[0] != 0:
        return None
    charging = frame.payload[4]

    def pct(b: int) -> Optional[int]:
        v = b & 0xFF
        return v if 0 <= v <= 100 else None

    return BatteryState(
        left_percent=pct(frame.payload[1]),
        right_percent=pct(frame.payload[2]),
        case_percent=pct(frame.payload[3]),
        left_charging=bool(charging & 0x01),
        right_charging=bool(charging & 0x02),
        case_charging=bool(charging & 0x04),
        version=frame.version,
    )


def parse_handshake_state(frame: Frame) -> Optional[HandshakeState]:
    if frame.vendor != GAIA_VENDOR or frame.command != HANDSHAKE_RESPONSE:
        return None
    return HandshakeState(
        accepted=(frame.payload[0] == 0) if frame.payload else False,
        payload=frame.payload,
        version=frame.version,
    )


def hexlify(data: bytes, sep: str = " ") -> str:
    return sep.join(f"{b:02X}" for b in data)


# =====================================================================================
# 实测层 —— vivo TWS 3e，2026-08-09 官方 App HCI(btsnoop) 抓包逐条验证
# =====================================================================================
#
# 验证方法：控制变量法。用官方 App 触发单个动作 → 从 btsnoop 提取该动作前后新增的帧 →
# 用本实现重放该帧 → 观察耳机行为与官方 App UI 是否同步变化。
#
# 标注约定：
#   [实测]  已在 TWS 3e 上双向验证（发得出去、回得回来、状态对得上）
#   [推断]  抓包中出现过或来自反编译，但未单独验证
#   [证伪]  曾被推断为某功能，真机验证不成立，保留仅为防止回填
#
# 版本：控制帧 v3；握手与注册通知链 v4。

# ---- vivo TWS 5 实机确认（issue #1 / FxRayHughes，固件 2.11.1）----
# TWS 5 不在型号表里，命中 FAMILY_DEFAULT_V4：noise 走 0x30 族（set payload 后缀 [3,1]）、控制帧用 v4。
# 这反过来印证了「两层并存」的设计：0x30 族**不是伪协议**，只是属于 TWS 5 这一代际，
# 而 TWS 3e 实测有效的是 0x31 族。两者命令空间相同、wire 不同。TWS 5 的 0x30 族回读确认模式真会变。
TWS5_INTERNAL_ID = 192            # 内部型号 id 192 = DPD2523_BASE
MODEL_INTERNAL_IDS = {"DPD2523_BASE": 192}

CONTROL_VERSION = 3
HANDSHAKE_VERSION = 4

# ---- 注册通知链 [实测] ----
# 连接后依次发 5 条空载荷帧（v4），耳机回 0x82xx 后即开始主动推送电量/佩戴等 report。
# 坑：0x0202 与「双击手势查询」、0x0203 与「佩戴检测查询」复用同一命令字，
# 解析时须按 payload 形态区分（空/短帧=注册 ACK，[00 L R]=双击配置，[.. state]=佩戴检测）。
REGISTER_NOTIFICATIONS_START = 0x0202
REGISTER_NOTIFICATIONS_QUERY = 0x0203
REGISTER_NOTIFICATIONS_ENABLE = 0x0204
REGISTER_NOTIFICATION = 0x0205
REGISTER_NOTIFICATIONS_END = 0x0206
REGISTER_NOTIFICATION_ACK = 0x8205
REGISTER_CHAIN = (
    REGISTER_NOTIFICATIONS_START,
    REGISTER_NOTIFICATIONS_QUERY,
    REGISTER_NOTIFICATIONS_ENABLE,
    REGISTER_NOTIFICATION,
    REGISTER_NOTIFICATIONS_END,
)

# ---- 长按/三击功能 [实测帧 + APK 实锤，语义已更正] ----
# 注意：0x0131 不是「噪声循环集合」命令，而是 set_long_press / set_triple_press
# （长按/三击功能，APK logical 305），payload = [5/6, leftCode, rightCode]。
# TWS 3e 抓包帧 [05][L][R] 即官方 App 设「长按功能=切换噪声控制」时下发的 per-ear 循环集合，
# 曾误读为独立降噪命令族。**当前模式切换请用 0x0130 族（set_noise_mode），不要用这里。**
#   SET   0x0131 payload = [05][左耳循环集合][右耳循环集合]   （type 5=长按 / 6=三击）
#   QUERY 0x0231 payload = [05]
#   ACK/REPORT 0x8131 / 0x8231 payload = [00][05][左耳][右耳]
SET_LONG_PRESS = 0x0131
QUERY_LONG_PRESS = 0x0231
ACK_LONG_PRESS = 0x8131
REPORT_LONG_PRESS = 0x8231
LONG_PRESS_SUBCMD = 0x05     # type=5 长按
TRIPLE_PRESS_SUBCMD = 0x06   # type=6 三击

# 循环集合字节（长按功能=切换噪声控制 时 leftCode/rightCode 的值域），官方 App 强制至少选 2 项：
NOISE_ALL = 0x0B            # {关闭, 通透, 降噪} 全选（出厂基线）
NOISE_EXCLUDE_OFF = 0x0A    # {通透, 降噪}
NOISE_EXCLUDE_TRANS = 0x08  # {关闭, 降噪}
NOISE_EXCLUDE_ANC = 0x09    # {关闭, 通透}
NOISE_NONE = 0xFF           # {} —— 长按功能设为「无」

NOISE_CYCLE_TO_SET = {
    NOISE_ALL: frozenset({"关闭", "通透", "降噪"}),
    NOISE_EXCLUDE_OFF: frozenset({"通透", "降噪"}),
    NOISE_EXCLUDE_TRANS: frozenset({"关闭", "降噪"}),
    NOISE_EXCLUDE_ANC: frozenset({"关闭", "通透"}),
    NOISE_NONE: frozenset(),
}

# ---- 双击手势 [实测] ----
# SET 0x0102 payload = [动作码]（单字节；耳机按数值范围判左右，无需额外的左右选择字节）
# QUERY 0x0202 空载荷；REPORT 0x8202 payload = [00][左动作码][右动作码]
# 注意：0x8202 是「配置变更上报」，不是「双击事件触发」，收不到敲击事件。
SET_DOUBLE_TAP = 0x0102
QUERY_DOUBLE_TAP = 0x0202
REPORT_DOUBLE_TAP_CONFIG = 0x8202
TAP_LEFT_CODES = {
    0x00: "语音助手", 0x01: "播放/暂停", 0x02: "上一首",
    0x03: "下一首", 0x05: "翻译", 0x06: "无",
}
TAP_RIGHT_CODES = {
    0x10: "语音助手", 0x11: "播放/暂停", 0x12: "上一首",
    0x13: "下一首", 0x15: "翻译", 0x16: "无",
}

# ---- 触摸操作按钮映射 [实测帧 + APK 实锤] ----
# 注意：0x0150 是 set_touch_operation_button（触摸操作按钮映射，APK logical 336），
# 不是「长按功能」——长按功能设置走 0x0131。官方 App 的「长按功能」UI 底层即此命令。
# SET 0x0150 payload = [03][功能码]；QUERY 0x0250 空；ACK/REPORT 0x8150 / 0x8250 = [00][03][功能码]
SET_TOUCH_OPERATION_BUTTON = 0x0150
QUERY_TOUCH_OPERATION_BUTTON = 0x0250
ACK_TOUCH_OPERATION_BUTTON = 0x8150
REPORT_TOUCH_OPERATION_BUTTON = 0x8250
TOUCH_OPERATION_SUBCMD = 0x03
TOUCH_OPERATION_FUNC_CODES = {0x01: "无", 0x02: "切换噪声控制", 0x03: "来电拒接"}

# ---- 查找耳机 [实测 + APK 实锤] ----
# 官方 App 无独立 set_find_device 命令：查找响铃底层即 set_audio_play_state（APK logical 288 = 0x0120），
# 命令字正确。SET payload = [01] 两耳同时响铃 / [00] 停止；ACK 0x8120 = [00 01] / [00 00]
SET_FIND_DEVICE = 0x0120
ACK_FIND_DEVICE = 0x8120

# ---- 佩戴：两套完全不同的帧，别混 [实测] ----
# (a) 佩戴检测「功能开关」：SET 0x0103 / QUERY 0x0203 / REPORT 0x8203，payload [..][state]，0=关 1=开。
#     只在连接时与改设置时各推一次，**不随取放变化**。
# (b) 实时佩戴/在盒状态：QUERY 0x020D / REPORT 0x820D，取放耳机时主动推送，才是 UI 的实时数据源。
# 踩过的坑：早期把 (a) 当成 (b) 订阅，导致佩戴状态永远不刷新。
SET_WEAR_DETECTION = 0x0103
ACK_WEAR_DETECTION = 0x8103
QUERY_WEAR_DETECTION = 0x0203
REPORT_WEAR_DETECTION = 0x8203
QUERY_WEAR_STATE = 0x020D
REPORT_WEAR_STATE = 0x820D

# 0x820D payload = [status:0][flags]，flags 为**每耳 2 位**：
#   右耳 [1:0]：0x01=在盒、0x02=佩戴中
#   左耳 [3:2]：0x04=在盒、0x08=佩戴中
#   某耳两位皆 0 = 已摘下（放在桌面）
# 修正说明：早期实现读作「0x01/0x02=左右佩戴、0x0C=在盒」，真机上「戴着」显示成「在盒」，
# 即佩戴/在盒语义颠倒；改为上面的每耳 2 位后与真机一致。0x0C 不是「在盒充电」，
# 而是「左右两耳同时佩戴」。
WEAR_RIGHT_IN_CASE = 0x01
WEAR_RIGHT_WORN = 0x02
WEAR_LEFT_IN_CASE = 0x04
WEAR_LEFT_WORN = 0x08

# ---- 音效 / EQ 预设 [实测] ----
# SET 0x0118 payload = [eq]；QUERY 0x0218；ACK/REPORT 0x8118 / 0x8218 = [00][eq]
SET_AUDIO_EFFECT = 0x0118
QUERY_AUDIO_EFFECT = 0x0218
ACK_AUDIO_EFFECT = 0x8118
REPORT_AUDIO_EFFECT = 0x8218
AUDIO_EFFECT_CODES = {
    0x00: "标准", 0x01: "清澈人声", 0x02: "超重低音",
    0x03: "清亮高音", 0x05: "悠扬听书",
}

# ---- 设备信息 [实测] ----
# vivo 空闲态**不主动推送**固件版本，必须首次连接主动查询。
QUERY_FIRMWARE = 0x021C
REPORT_FIRMWARE = 0x821C
QUERY_MODEL = 0x021B
REPORT_MODEL = 0x821B
QUERY_SERIAL = 0x0215
REPORT_SERIAL = 0x8215

# ---- 手机时间同步 [实测]：耳机主动发 0x8509 请求，手机回 0x0509 ----
PEER_TIME_REQUEST = 0x8509
HOST_TIME_RESPONSE = 0x0509

# ---- 埋点上报 [实测]：吸收忽略即可；V 字段形如 "2.5.9_2.5.9"，仅取下划线左侧 ----
TELEMETRY_REPORT = 0x8224

# ---- 多连接 / 双设备 ----
# TWS 3e 实测：0x0249 / 0x014C 双双超时 → 该型号双连为「硬件强制开启、无用户开关」，
#   不应暴露 UI 控件、也不该发这些帧（见 vivo_features.KNOWN_FORCED）。
# 但 **vivo TWS 5（issue #1 / FxRayHughes）完整验证了这套命令**，故这里由「推断」升为「实测」：
#   查询 0x0249 → 0x8249，payload 为 [全局状态:1][设备数:1] 后接每台设备记录；
#   设置 0x014A 是全量列表（每台 MAC[6]+state[1]），不是单台指令；
#   开关 0x014C = [本机MAC:6][enable:1]；移除 0x014D = [目标MAC:6][本机MAC:6]。
# 命令号来自官方 Android APK 反编译（W4/a.java，混淆后 DualConnectionManager）：
#   设置设备列表 e(330=0x014A)、开关 e(332=0x014C)、移除 e(333=0x014D)，命令号不做偏移。
QUERY_MULTI_CONNECT = 0x0249
REPORT_MULTI_CONNECT = 0x8249
SET_MULTI_CONNECT = 0x014A       # 全量设置设备列表（每台 MAC[6] + state[1]）
ACK_MULTI_CONNECT = 0x814A
ENABLE_MULTI_CONNECT = 0x014C    # [本机MAC:6][enable:1]
ACK_ENABLE_MULTI_CONNECT = 0x814C
REMOVE_MULTI_CONNECT = 0x014D    # [目标MAC:6][本机MAC:6]
ACK_REMOVE_MULTI_CONNECT = 0x814D

# 0x8249 设备记录里的状态字节（下发 0x014A 观察变化确定，非单样本猜测）
MC_DISCONNECTED = 0x00           # 未连接
MC_CONNECTED_INACTIVE = 0x01     # 已连接，但非当前活动设备
MC_CONNECTED_ACTIVE = 0x02       # 已连接，且为当前活动设备

# ---- 未实测 / 已证伪 ----
# 防回填：0x010C = set_anc_mode（APK logical 268）仅改 ancModeConfig 配置项，**不切当前模式**；
# 真机反证（TWS 3e fw 2.5.9）：发 0x010C [mode] 收到 0x810C ACK 但耳机不出声切换。
# 切模式一律用 0x0130 族。0x0220 = get_audio_play_state（APK logical 544），曾误作游戏模式。
SET_SPATIAL_AUDIO = 0x0139       # [推断] 来自反编译 set_spatial_audio，未抓包确认
QUERY_SPATIAL_AUDIO = 0x0239
ACK_SPATIAL_AUDIO = 0x8139
REPORT_SPATIAL_AUDIO = 0x8239
SET_LOW_LATENCY_GAMING = 0x0151  # [推断] TWS 3e 可能不支持
QUERY_LOW_LATENCY_GAMING = 0x0251
ACK_LOW_LATENCY_GAMING = 0x8151
REPORT_LOW_LATENCY_GAMING = 0x8251
# [证伪] 0x0220 曾被当作游戏模式、0x0218 曾被当作空间音效：
#   - 0x0218 实为 EQ 预设（已实锤，见上），切勿回填为空间音效；
#   - 0x0220 在 TWS 3e 上查询超时，语义未知。
LEGACY_GAME_MODE_QUERY = 0x0220


@dataclass
class WearSnapshot:
    """实时佩戴快照。``left`` / ``right`` 取值 ``"worn"`` / ``"in_case"`` / ``"removed"``。"""

    left: str
    right: str
    flags: int

    def describe(self) -> str:
        label = {"worn": "佩戴", "in_case": "在盒", "removed": "摘下"}
        return f"左={label[self.left]} 右={label[self.right]} (flags=0x{self.flags:02X})"


@dataclass
class LongPressCycleState:
    """长按=切换噪声控制 时的循环集合（per-ear），承载 0x0131 [5][L][R] 的 L/R。"""

    left_byte: int
    right_byte: int
    acknowledged: bool
    version: int

    @property
    def left_modes(self) -> frozenset:
        return NOISE_CYCLE_TO_SET.get(self.left_byte, frozenset())

    @property
    def right_modes(self) -> frozenset:
        return NOISE_CYCLE_TO_SET.get(self.right_byte, frozenset())


@dataclass
class TapConfigState:
    left_code: int
    right_code: int

    @property
    def left_action(self) -> str:
        return TAP_LEFT_CODES.get(self.left_code, f"0x{self.left_code:02X}(未知)")

    @property
    def right_action(self) -> str:
        return TAP_RIGHT_CODES.get(self.right_code, f"0x{self.right_code:02X}(未知)")


@dataclass
class MultiConnectDevice:
    """多连接设备列表里的一条记录（0x8249 上报 / 0x014A 下发共用）。"""

    mac: bytes            # 6 字节
    raw3: bytes           # MAC 后 3 字节，语义未知，原样保留
    status: int           # MC_DISCONNECTED / MC_CONNECTED_INACTIVE / MC_CONNECTED_ACTIVE
    name: str

    @property
    def connected(self) -> bool:
        return self.status != MC_DISCONNECTED

    @property
    def active(self) -> bool:
        return self.status == MC_CONNECTED_ACTIVE

    def describe(self) -> str:
        label = {
            MC_DISCONNECTED: "未连接",
            MC_CONNECTED_INACTIVE: "已连接(非活动)",
            MC_CONNECTED_ACTIVE: "已连接(活动)",
        }.get(self.status, f"0x{self.status:02X}")
        return f"{self.name} {self.mac.hex(':', 1)} [{label}]"


@dataclass
class MultiConnectState:
    """0x8249 上报的整体多连接状态。"""

    status: int
    devices: List["MultiConnectDevice"]


def cycle_set_text(value: int) -> str:
    """循环集合字节 → 文本（0x0B=关闭+通透+降噪 …）。"""
    modes = NOISE_CYCLE_TO_SET.get(value)
    if modes is None:
        return f"0x{value:02X}(未知)"
    return "+".join(sorted(modes)) if modes else "无(禁用)"


def cycle_set_byte(modes) -> int:
    """模式集合 → 循环集合字节。空集合 → 0xFF；未知组合回退全选 0x0B。"""
    wanted = frozenset(modes or ())
    if not wanted:
        return NOISE_NONE
    for value, preset in NOISE_CYCLE_TO_SET.items():
        if preset == wanted:
            return value
    return NOISE_ALL


# ---- 实测层编码器 ----


def _v3(command: int, payload: bytes = b"") -> bytes:
    return frame(version=CONTROL_VERSION, vendor=VIVO_VENDOR, command=command, payload=payload)


def _v4(command: int, payload: bytes = b"") -> bytes:
    return frame(version=HANDSHAKE_VERSION, vendor=VIVO_VENDOR, command=command, payload=payload)


def register_notifications() -> List[bytes]:
    """连接后依次发送的 5 条注册通知帧（v4、空载荷），发完耳机开始主动推送。"""
    return [_v4(command) for command in REGISTER_CHAIN]


def query_long_press() -> bytes:
    """0x0231 查询长按配置（payload=[05] 表示 type=5 长按）。"""
    return _v3(QUERY_LONG_PRESS, bytes([LONG_PRESS_SUBCMD]))


def set_long_press(left_byte: int, right_byte: int, press_type: int = LONG_PRESS_SUBCMD) -> bytes:
    """0x0131 设置长按/三击功能：payload = [type][左][右]（type 5=长按 / 6=三击）。"""
    return _v3(SET_LONG_PRESS, bytes([press_type & 0xFF, left_byte & 0xFF, right_byte & 0xFF]))


def query_double_tap() -> bytes:
    return _v3(QUERY_DOUBLE_TAP)


def set_double_tap(action_code: int) -> bytes:
    """左右耳由动作码数值区分：0x00~0x06=左耳，0x10~0x16=右耳。"""
    return _v3(SET_DOUBLE_TAP, bytes([action_code & 0xFF]))


def query_touch_operation_button() -> bytes:
    return _v3(QUERY_TOUCH_OPERATION_BUTTON)


def set_touch_operation_button(func_code: int) -> bytes:
    return _v3(SET_TOUCH_OPERATION_BUTTON, bytes([TOUCH_OPERATION_SUBCMD, func_code & 0xFF]))


def find_device(start: bool = True) -> bytes:
    return _v3(SET_FIND_DEVICE, bytes([1 if start else 0]))


def query_wear_state() -> bytes:
    return _v3(QUERY_WEAR_STATE)


def query_wear_detection() -> bytes:
    return _v3(QUERY_WEAR_DETECTION)


def set_wear_detection(enabled: bool) -> bytes:
    return _v3(SET_WEAR_DETECTION, bytes([1 if enabled else 0]))


def query_audio_effect() -> bytes:
    return _v3(QUERY_AUDIO_EFFECT)


def set_audio_effect(eq_code: int) -> bytes:
    return _v3(SET_AUDIO_EFFECT, bytes([eq_code & 0xFF]))


def set_multi_connect_table(devices: List["MultiConnectDevice"]) -> bytes:
    """0x014A 全量下发：每台 7 字节 ``MAC[6] + state[1]``。

    断开某台 = 把它的 state 置 0，然后连整张表一起发。其余设备必须**原样回传各自 state**，
    不要统一写 1（写 1 会把当前活动设备从 0x02 降级为 0x01）。
    """
    payload = bytearray()
    for d in devices:
        payload += bytes(d.mac[:6])
        payload += bytes([d.status & 0xFF])
    return _v3(SET_MULTI_CONNECT, bytes(payload))


def set_enable_multi_connect(local_mac: bytes, enable: bool) -> bytes:
    """0x014C 开关多连接功能：``[本机MAC:6][enable:1]``。"""
    return _v3(ENABLE_MULTI_CONNECT, bytes(local_mac[:6]) + bytes([1 if enable else 0]))


def set_remove_multi_connect(target_mac: bytes, local_mac: bytes) -> bytes:
    """0x014D 从耳机记录中移除设备：``[目标MAC:6][本机MAC:6]``。"""
    return _v3(REMOVE_MULTI_CONNECT, bytes(target_mac[:6]) + bytes(local_mac[:6]))


def query_multi_connect() -> bytes:
    """0x0249 查询多连接设备列表（TWS 5 实机验证；TWS 3e 超时，见 KNOWN_FORCED）。"""
    return _v3(QUERY_MULTI_CONNECT)


def initial_commands_v4(profile: "Profile" = FAMILY_DEFAULT_V4) -> "List[bytes]":
    """TWS 5 / 家族默认 v4 的连接初始化序列（参考 FxRayHughes vivopods-mac 的 refresh()）。

    与 TWS 3e 的 ``initial_commands_measured()`` 不同，**这里不发注册通知链**
    （0x0202~0x0206）：TWS 5 走 GATT 通道，电量/降噪/多连接靠立即查询 + 耳机主动推送，
    不需要先注册。其余控制帧统一 v4。此函数供 Python 参考实现在无真机时构造 TWS 5 请求序列。
    """
    return [
        frame(version=HANDSHAKE_VERSION, vendor=GAIA_VENDOR, command=HANDSHAKE),
        query_battery(),
        query_noise_mode(profile),
        query_multi_connect(),
    ]


def query_firmware() -> bytes:
    return _v3(QUERY_FIRMWARE)


def query_model() -> bytes:
    return _v3(QUERY_MODEL)


def query_serial() -> bytes:
    return _v3(QUERY_SERIAL)


def initial_commands_measured() -> List[bytes]:
    """TWS 3e 实测的连接初始化序列（与官方 App 顺序一致）。"""
    return [
        frame(version=HANDSHAKE_VERSION, vendor=GAIA_VENDOR, command=HANDSHAKE),
        *register_notifications(),
        query_battery(),
        query_long_press(),
        query_firmware(),
        query_model(),
        query_wear_state(),
        query_wear_detection(),
    ]


# ---- 实测层解析器 ----


def parse_long_press_cycle(frame_: Frame) -> Optional[LongPressCycleState]:
    """0x8231 / 0x8131 → [00][05][左][右]，承载长按=切换噪声控制的循环集合。"""
    if frame_.vendor != VIVO_VENDOR:
        return None
    if frame_.command not in (ACK_LONG_PRESS, REPORT_LONG_PRESS):
        return None
    p = frame_.payload
    if len(p) < 4 or p[0] != 0 or p[1] != LONG_PRESS_SUBCMD:
        return None
    return LongPressCycleState(
        left_byte=p[2],
        right_byte=p[3],
        acknowledged=frame_.command == ACK_LONG_PRESS,
        version=frame_.version,
    )


def parse_wear_state(frame_: Frame) -> Optional[WearSnapshot]:
    """0x820D → [status:0][flags]，每耳 2 位。"""
    if frame_.vendor != VIVO_VENDOR or frame_.command != REPORT_WEAR_STATE:
        return None
    p = frame_.payload
    if not p:
        return None
    flags = p[1] if len(p) >= 2 else p[0]

    def ear(in_case_bit: int, worn_bit: int) -> str:
        # 真机实测：取放过渡态可能同时在 case/worn 位都置 1（如 0x0C）。
        # 此时「佩戴」是更活跃的状态，应优先于「在盒」。
        if flags & worn_bit:
            return "worn"
        if flags & in_case_bit:
            return "in_case"
        return "removed"

    return WearSnapshot(
        left=ear(WEAR_LEFT_IN_CASE, WEAR_LEFT_WORN),
        right=ear(WEAR_RIGHT_IN_CASE, WEAR_RIGHT_WORN),
        flags=flags,
    )


def parse_wear_detection(frame_: Frame) -> Optional[bool]:
    """0x8203 → 佩戴检测功能开关（不是实时佩戴状态）。"""
    if frame_.vendor != VIVO_VENDOR or frame_.command != REPORT_WEAR_DETECTION:
        return None
    p = frame_.payload
    if len(p) < 2:
        return None
    return p[1] != 0


def parse_tap_config(frame_: Frame) -> Optional[TapConfigState]:
    """0x8202 → [00][左][右]。注意与注册通知 ACK 共用命令字，按长度与首字节区分。"""
    if frame_.vendor != VIVO_VENDOR or frame_.command != REPORT_DOUBLE_TAP_CONFIG:
        return None
    p = frame_.payload
    if len(p) < 3 or p[0] != 0:
        return None
    return TapConfigState(left_code=p[1], right_code=p[2])


def parse_touch_operation_button(frame_: Frame) -> Optional[int]:
    """0x8250 / 0x8150 → [00][03][功能码]（触摸操作按钮映射）。"""
    if frame_.vendor != VIVO_VENDOR:
        return None
    if frame_.command not in (ACK_TOUCH_OPERATION_BUTTON, REPORT_TOUCH_OPERATION_BUTTON):
        return None
    p = frame_.payload
    if len(p) < 3 or p[0] != 0 or p[1] != TOUCH_OPERATION_SUBCMD:
        return None
    return p[2]


def parse_audio_effect(frame_: Frame) -> Optional[int]:
    """0x8218 / 0x8118 → [00][eq]。"""
    if frame_.vendor != VIVO_VENDOR:
        return None
    if frame_.command not in (ACK_AUDIO_EFFECT, REPORT_AUDIO_EFFECT):
        return None
    p = frame_.payload
    if len(p) < 2 or p[0] != 0:
        return None
    return p[1]


def parse_multi_connect_state(frame_: Frame) -> Optional["MultiConnectState"]:
    """0x8249 → [全局状态:1][设备数:1] 后接每台设备记录：

        [MAC:6][未知:3][状态:1][名称长度:1][UTF-8 名称]

    状态字节：0x00 未连接 / 0x01 已连接非活动 / 0x02 已连接且活动。MAC 后 3 字节语义未知，原样保留。
    """
    if frame_.vendor != VIVO_VENDOR or frame_.command != REPORT_MULTI_CONNECT:
        return None
    p = frame_.payload
    if len(p) < 2:
        return None
    status = p[0]
    if status != 0:
        return None
    count = p[1]
    offset = 2
    devices: List["MultiConnectDevice"] = []
    for _ in range(count):
        if offset + 11 > len(p):
            return None
        mac = bytes(p[offset : offset + 6])
        raw3 = bytes(p[offset + 6 : offset + 9])
        dev_status = p[offset + 9]
        name_len = p[offset + 10]
        if offset + 11 + name_len > len(p):
            return None
        name = p[offset + 11 : offset + 11 + name_len].decode("utf-8", errors="replace")
        devices.append(MultiConnectDevice(mac=mac, raw3=raw3, status=dev_status, name=name))
        offset += 11 + name_len
    return MultiConnectState(status=status, devices=devices)


def parse_firmware(frame_: Frame) -> Optional[str]:
    """0x821C → 紧凑二进制版本。

    实测 ``00 01 02 03 04 05 09 0C`` → **2.5.9**（与官方 App 显示一致）：
    版本三段固定落在 ``[2]``=主、``[5]``=次、``[6]``=修订，其余字节含义未知。
    非此形态则回退按 UTF-8 字符串解析（跳过 2 字节头），仍不可打印则返回十六进制。
    """
    if frame_.vendor != VIVO_VENDOR or frame_.command != REPORT_FIRMWARE:
        return None
    p = frame_.payload
    if not p:
        return None

    printable = sum(1 for b in p if b == 0x2E or 0x20 <= b <= 0x7E)
    mostly_text = printable * 2 >= len(p)

    if p[0] == 0 and len(p) >= 7 and not mostly_text:
        major, minor, patch = p[2], p[5], p[6]
        if major <= 99 and minor <= 99 and patch <= 99:
            return f"{major}.{minor}.{patch}"

    raw = p[2:] if (p[0] == 0 and len(p) >= 3) else p
    text = raw.decode("utf-8", errors="replace").rstrip("\x00 ")
    if text and all(c == "." or 0x20 <= ord(c) <= 0x7E for c in text):
        return normalize_firmware(text)
    return hexlify(p, sep="")


def normalize_firmware(firmware: str) -> str:
    """埋点 0x8224 的 V 字段形如 ``2.5.9_2.5.9``，官方 App 只显示下划线左侧。"""
    head, _, _tail = firmware.partition("_")
    return head


# ---- 时间同步 / 埋点（0x8509 / 0x8224）----

def encode_host_time_payload(dt: Optional[datetime] = None) -> bytes:
    """主机应答 0x0509 的 7 字节载荷：**纯二进制，非 BCD**（issue #1 实测）。

    ``[世纪, 年, 月, 日, 时, 分, 秒]``，例 ``14 1a 08 06 0b 0c 1d`` → 2026-08-06 11:12:29。
    完整年份 = 世纪*100 + 年（世纪 0x14=20 → 2026）。
    """
    dt = dt or datetime.now()
    year = dt.year
    return bytes([(year // 100) & 0xFF, year % 100, dt.month, dt.day, dt.hour, dt.minute, dt.second])


def respond_peer_time(dt: Optional[datetime] = None, version: int = CONTROL_VERSION) -> bytes:
    """主机应答耳机的 0x8509 时间请求（RFCOMM 通道下用；GATT 通道直接用 encode_host_time_payload）。"""
    return frame(version=version, vendor=VIVO_VENDOR, command=HOST_TIME_RESPONSE, payload=encode_host_time_payload(dt))


def parse_peer_time_request(frame_: Frame) -> Optional[bytes]:
    """耳机主动发 0x8509 索要手机时间，payload 一般为单个字节（如 0x00）。"""
    if frame_.vendor != VIVO_VENDOR or frame_.command != PEER_TIME_REQUEST:
        return None
    return frame_.payload


def parse_host_time_payload(data: bytes) -> Optional[datetime]:
    """把 7 字节二进制时间载荷解析回 datetime（与 encode_host_time_payload 互逆）。"""
    if len(data) != 7:
        return None
    return datetime(data[0] * 100 + data[1], data[2], data[3], data[4], data[5], data[6])


def parse_telemetry_json(frame_: Frame) -> Optional[dict]:
    """0x8224 埋点上报：payload 内嵌 JSON（issue #1：含 ``"C":"85_94"`` 左右耳电量等）。"""
    if frame_.vendor != VIVO_VENDOR or frame_.command != TELEMETRY_REPORT:
        return None
    try:
        import json

        return json.loads(frame_.payload.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError):
        return None


def parse_telemetry_battery(frame_: Frame) -> Optional[tuple]:
    """从 0x8224 埋点的 ``"C":"85_94"`` 字段提取左右耳电量，用于交叉验证 0x8207 解析结果。

    返回 ``(left_percent, right_percent)``；字段缺失或格式不对返回 None。
    """
    data = parse_telemetry_json(frame_)
    if not data:
        return None
    raw = data.get("C")
    if not isinstance(raw, str) or "_" not in raw:
        return None
    parts = raw.split("_")
    if len(parts) != 2:
        return None
    try:
        return int(parts[0]), int(parts[1])
    except ValueError:
        return None
