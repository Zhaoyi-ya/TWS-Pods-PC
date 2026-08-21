# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）移植的单元测试 —— 纯标准库 unittest。

运行：``python test_xiaomi.py``
覆盖：
- 数据表常量（SBOX/T1/T2/linkKey 长度与抽样字节、来自 .so 提取）；
- 认证算法 36 组真值逐字节对拍（Unicorn 跑原生 libxm_bluetooth.so 的产物，
  见 ``ground_truth.json``）——这是「逆向正确性」的硬证据；
- 裸认证帧编解码（构造/解析/校验，含拒绝分支）；
- MMA 包协议：帧构造的已知字节向量（对齐 LineageOS/MiBudsClient 逆向结论）、
  流式解码（拆包/粘包/噪声）、电量与配置项编解码；
- models 家族识别；
- 假耳机桩往返（认证 / 电量 / 降噪，含 broken 认证失败分支）；
- session 认证状态机（挑战 → 通知 → 状态查询的完整序列）。
"""

from __future__ import annotations

import json
import os
import unittest

from xiaomi_protocol import (
    AUTH_OP_REQUEST,
    AUTH_OP_RESPONSE,
    LINKKEY_DEFAULT,
    SBOX,
    T1,
    T2,
    CONFIG_NOISE_CANCELLATION_MODE,
    NOISE_MODE_OFF,
    NOISE_MODE_ON,
    NOISE_MODE_TRANSPARENCY,
    OP_GET_DEVICE_CONFIG,
    OP_GET_DEVICE_CONFIG,
    OP_GET_DEVICE_INFO,
    OP_NOTIFY_AUTH,
    OP_SEND_AUTH,
    OP_SET_DEVICE_CONFIG,
    BatteryReading,
    build_auth_request,
    build_auth_challenge_packet,
    build_auth_status_packet,
    build_battery_query_packet,
    build_mma_request,
    build_mma_response,
    build_noise_mode_query_packet,
    build_noise_mode_set_packet,
    calc_auth_request_response_data,
    expected_auth_response,
    get_encrypted_auth_check_data,
    get_random_auth_check_data,
    hexlify,
    key_schedule,
    parse_auth_frame,
    parse_battery_info_data,
    parse_config_response_data,
    parse_noise_mode_value,
    verify_auth_response,
    verify_auth_response_packet,
    MmaDecoder,
    MmaPacket,
)
import xiaomi_models as models
from xiaomi_models import canonical_for, find_model, is_family_name
from transport import (
    WinSockRfcommTransport,
    list_paired_devices,
)
from session import EarbudSession, Stage, AuthResult, BatteryEvent, NoiseEvent


def hx(data: bytes) -> str:
    return hexlify(data).replace(" ", "").lower()


class FakeBudsTransport:
    """测试专用假耳机（不进产品代码）：按逆向出的 MMA 协议应答。

    - 收到 MMA(0x50, 01‖random) 挑战后，用 ``calc_auth_request_response_data``
      （同一套算法 + 默认 linkKey）算 realCode，回 Response(data=01‖realCode)；
    - 收到 MMA(0x51, 01 00) 认证完成通知后，回 Response(data=01)；
    - 收到 MMA(0x02, 00000080) 电量查询后，回 ``[04][07][LL RR CC]``；
    - 收到 0xF3 / 0xF2 配置查询 / 设置后，按内存状态回包或置 OK。
    ``broken=True`` 时挑战回包错一个字节（认证失败分支）。
    """

    def __init__(
        self,
        broken: bool = False,
        battery=(83, 82, 95),
        charging=(False, False, False),
        noise_mode: int = NOISE_MODE_ON,
    ) -> None:
        self.broken = broken
        self._battery = list(battery)
        self._charging = list(charging)
        self.noise_mode = noise_mode
        self._pending = []
        self._decoder = MmaDecoder()

    def connect(self) -> None:
        pass

    @property
    def connected(self) -> bool:
        return True

    def send(self, data: bytes) -> None:
        self._pending = []
        for packet in self._decoder.offer(bytes(data)):
            resp = self._respond(packet)
            if resp:
                self._pending.append(resp)

    def _respond(self, packet: MmaPacket):
        if not packet.is_request:
            return None
        if packet.opcode == OP_SEND_AUTH:
            data = calc_auth_request_response_data(packet)
            if self.broken and len(data) == 17:
                corrupt = bytearray(data)
                corrupt[1] ^= 0xFF          # 模拟被篡改 / 算法不一致的回包
                data = bytes(corrupt)
            if not data:
                return build_mma_response(OP_SEND_AUTH, packet.sn, status=0xFF)
            return build_mma_response(OP_SEND_AUTH, packet.sn, data=data)
        if packet.opcode == OP_NOTIFY_AUTH:
            return build_mma_response(OP_NOTIFY_AUTH, packet.sn,
                                      data=bytes([0x01]))
        if packet.opcode == OP_GET_DEVICE_INFO:
            if len(packet.data) == 4 and (packet.data[3] & (1 << 7)):
                body = bytes([0x04, 0x07]
                             + [self._encode_battery(i) for i in range(3)])
                return build_mma_response(OP_GET_DEVICE_INFO, packet.sn,
                                          data=body)
            return build_mma_response(OP_GET_DEVICE_INFO, packet.sn,
                                      status=0xFF)
        if packet.opcode == OP_GET_DEVICE_CONFIG:
            if len(packet.data) == 2:
                config_id = (packet.data[0] << 8) | packet.data[1]
                if config_id == CONFIG_NOISE_CANCELLATION_MODE:
                    value = bytes([self.noise_mode, 0x00])
                    body = bytes([len(value) + 2,
                                  (config_id >> 8) & 0xFF, config_id & 0xFF]) + value
                    return build_mma_response(OP_GET_DEVICE_CONFIG, packet.sn,
                                              data=body)
            return build_mma_response(OP_GET_DEVICE_CONFIG, packet.sn,
                                      status=0xFF)
        if packet.opcode == OP_SET_DEVICE_CONFIG:
            if len(packet.data) >= 3:
                config_id = (packet.data[1] << 8) | packet.data[2]
                value = packet.data[3:]
                if config_id == CONFIG_NOISE_CANCELLATION_MODE and value:
                    mode = parse_noise_mode_value(value)
                    if mode is not None:
                        self.noise_mode = mode
                        return build_mma_response(OP_SET_DEVICE_CONFIG,
                                                  packet.sn)
            return build_mma_response(OP_SET_DEVICE_CONFIG, packet.sn,
                                      status=0xFF)
        return None

    def _encode_battery(self, i: int) -> int:
        b = self._battery[i] & 0x7F
        if self._charging[i]:
            b |= 0x80
        return b

    def recv(self, timeout=None) -> bytes:
        if self._pending:
            return self._pending.pop(0)
        return b""

    def close(self) -> None:
        pass


_GT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ground_truth.json")


class TestConstants(unittest.TestCase):
    def test_tables(self):
        self.assertEqual(len(SBOX), 256)
        self.assertEqual(len(T1), 256)
        self.assertEqual(len(T2), 256)
        # 抽样字节（与 .so file offset 0x970 / 0xa70 / 0xb70 提取值对齐）
        self.assertEqual(hx(SBOX[:8]), "64ac285ac9b337c5")
        self.assertEqual(hx(T1[:8]), "012de293be4515ae")
        self.assertEqual(hx(T2[:8]), "8000b00960efb9fd")
        # 默认 linkKey（CTX 常量）
        self.assertEqual(
            hx(LINKKEY_DEFAULT), "06775f87918dd423005df1d8cf0c142b"
        )

    def test_key_schedule_shape(self):
        rk = key_schedule(bytes(range(16)))
        self.assertEqual(len(rk), 17)
        self.assertTrue(all(len(k) == 16 for k in rk))
        self.assertEqual(bytes(rk[0]), bytes(range(16)))  # rk[0] = 输入原样


class TestGroundTruth(unittest.TestCase):
    """36 组 Unicorn oracle 真值：Python 复刻必须逐字节一致。"""

    @classmethod
    def setUpClass(cls):
        with open(_GT_PATH, "r", encoding="utf-8") as f:
            cls.vectors = json.load(f)

    def test_all_36_vectors(self):
        self.assertEqual(len(self.vectors), 36)
        for inp_hex, exp_hex in self.vectors:
            got = hx(get_encrypted_auth_check_data(bytes.fromhex(inp_hex)))
            self.assertEqual(got, exp_hex, f"in={inp_hex}")

    def test_known_vectors(self):
        # 首组：全零挑战
        self.assertEqual(
            hx(get_encrypted_auth_check_data(bytes(16))),
            "d7aa553b54d77bb0c9db70fcc959a405",
        )

    def test_ctx_changes_output(self):
        """CTX（linkKey）参与运算：换 key 输出必变。"""
        inp = bytes(range(16))
        other = bytes((b ^ 0xFF) for b in LINKKEY_DEFAULT)
        self.assertNotEqual(
            get_encrypted_auth_check_data(inp),
            get_encrypted_auth_check_data(inp, other),
        )


class TestAuthFrames(unittest.TestCase):
    def test_build_and_parse(self):
        rnd = bytes(range(16))
        frame = build_auth_request(rnd)
        self.assertEqual(frame[0], AUTH_OP_REQUEST)
        self.assertEqual(len(frame), 17)
        parsed = parse_auth_frame(frame)
        self.assertIsNotNone(parsed)
        op, payload = parsed
        self.assertEqual(op, 0x01)
        self.assertEqual(payload, rnd)

    def test_parse_rejects_bad_length(self):
        self.assertIsNone(parse_auth_frame(b""))
        self.assertIsNone(parse_auth_frame(b"\x01" + bytes(15)))
        self.assertIsNone(parse_auth_frame(b"\x01" + bytes(17)))

    def test_expected_response_and_verify(self):
        rnd = get_random_auth_check_data()
        resp = expected_auth_response(rnd)
        self.assertEqual(resp[0], AUTH_OP_RESPONSE)
        self.assertTrue(verify_auth_response(rnd, resp))

    def test_verify_rejects_tampered(self):
        rnd = bytes(range(16))
        resp = bytearray(expected_auth_response(rnd))
        resp[5] ^= 0x01
        self.assertFalse(verify_auth_response(rnd, bytes(resp)))
        self.assertFalse(verify_auth_response(rnd, b"\x02" + resp[1:]))  # 错误 op


class TestMmaCodec(unittest.TestCase):
    """MMA 帧编解码：字节向量对齐 LineageOS MMADevice / EarbudsConstants 逆向结论。"""

    def test_request_frame_layout(self):
        # type=0xC4（Request|needReply|ver4），opcode=0x02，len=0005，SN=0x90，
        # data=00 00 00 80（bit7=电量掩码），footer=EF
        frame = build_mma_request(OP_GET_DEVICE_INFO,
                                  bytes([0x00, 0x00, 0x00, 0x80]), sn=0x90)
        self.assertEqual(hx(frame), "fedcbac402000590" + "00000080" + "ef")

    def test_battery_query_packet(self):
        frame = build_battery_query_packet(sn=0x90)
        self.assertEqual(hx(frame), "fedcbac402000590" + "00000080" + "ef")

    def test_auth_challenge_packet(self):
        rnd = bytes(range(16))
        frame = build_auth_challenge_packet(rnd, sn=0x0B)
        # len = 17(data) + 1(SN) = 0x0012；data = 01 ‖ random
        expected = "fedcbac45000120b" + "01" + rnd.hex() + "ef"
        self.assertEqual(hx(frame), expected)

    def test_auth_status_packet(self):
        frame = build_auth_status_packet(sn=0x11)
        self.assertEqual(hx(frame), "fedcbac4510003" + "11" + "0100" + "ef")

    def test_noise_set_packet(self):
        frame = build_noise_mode_set_packet(NOISE_MODE_TRANSPARENCY, sn=0x2A)
        # data = [len=4][00 0B][02 00]（5 字节）；帧 len = 5 + 1(SN) = 6
        self.assertEqual(hx(frame), "fedcbac4f200062a" + "04000b0200" + "ef")

    def test_decoder_roundtrip(self):
        rnd = bytes(range(16))
        frame = build_auth_challenge_packet(rnd, sn=0x33)
        packets = MmaDecoder().offer(b"\x00\xff" + frame + b"\x12")
        self.assertEqual(len(packets), 1)
        p = packets[0]
        self.assertTrue(p.is_request)
        self.assertTrue(p.need_reply)
        self.assertEqual(p.opcode, OP_SEND_AUTH)
        self.assertEqual(p.sn, 0x33)
        self.assertEqual(p.data, bytes([0x01]) + rnd)
        self.assertEqual(p.version, 0x04)

    def test_decoder_split_and_sticky(self):
        """半包 + 粘包：分三段喂入两个包，应解出两包。"""
        sn = 0x01
        f1 = build_battery_query_packet(sn)
        f2 = build_auth_status_packet(sn)
        d = MmaDecoder()
        got = []
        for chunk in (f1[:5], f1[5:] + f2[:3], f2[3:]):
            got.extend(d.offer(chunk))
        self.assertEqual(len(got), 2)
        self.assertEqual([p.opcode for p in got],
                         [OP_GET_DEVICE_INFO, OP_NOTIFY_AUTH])

    def test_decoder_drops_bad_footer(self):
        frame = bytearray(build_battery_query_packet(0x09))
        frame[-1] = 0xEE                     # 破坏 footer
        self.assertEqual(MmaDecoder().offer(bytes(frame)), [])

    def test_battery_parse(self):
        # [len=4][mask=7][83 82 0x95]；0x95 = 充电 + 21%
        info = parse_battery_info_data(bytes([0x04, 0x07, 0x53, 0x52, 0x95]))
        self.assertIsNotNone(info)
        self.assertEqual(info.left.percent, 83)
        self.assertFalse(info.left.charging)
        self.assertEqual(info.right.percent, 82)
        self.assertEqual(info.case.percent, 21)
        self.assertTrue(info.case.charging)

    def test_battery_reading_invalid_percent(self):
        self.assertIsNone(BatteryReading.from_byte(0x00).percent)   # 0 无效
        self.assertIsNone(BatteryReading.from_byte(0x7A).percent)   # 122 无效
        self.assertEqual(BatteryReading.from_byte(0x81).percent, 1)  # 充电 + 1%

    def test_battery_parse_rejects_bad(self):
        self.assertIsNone(parse_battery_info_data(b""))
        self.assertIsNone(parse_battery_info_data(bytes([0x04, 0x03, 1, 2, 3])))  # 错 mask
        self.assertIsNone(parse_battery_info_data(bytes([0x09, 0x07, 1, 2, 3])))  # 错 len

    def test_config_parse_and_noise(self):
        parsed = parse_config_response_data(bytes([0x04, 0x00, 0x0B, 0x01, 0x00]))
        self.assertEqual(parsed, (CONFIG_NOISE_CANCELLATION_MODE, bytes([NOISE_MODE_ON, 0x00])))
        self.assertEqual(parse_noise_mode_value(parsed[1]), NOISE_MODE_ON)
        self.assertIsNone(parse_noise_mode_value(bytes([0xFF])))      # 不支持
        self.assertEqual(parse_noise_mode_value(bytes([NOISE_MODE_OFF, 0x00])), NOISE_MODE_OFF)

    def test_noise_query_packet(self):
        frame = build_noise_mode_query_packet(sn=0x07)
        self.assertEqual(hx(frame), "fedcbac4f3000307" + "000b" + "ef")

    def test_noise_set_rejects_unknown_mode(self):
        with self.assertRaises(ValueError):
            build_noise_mode_set_packet(0x42, sn=0x01)


class TestModels(unittest.TestCase):
    def test_family(self):
        self.assertTrue(is_family_name("Xiaomi Buds 5 Pro"))
        self.assertTrue(is_family_name("REDMI BUDS 6"))
        self.assertTrue(is_family_name("小米耳机"))
        self.assertFalse(is_family_name("Moondrop Space Travel"))
        self.assertFalse(is_family_name(None))

    def test_find_model(self):
        self.assertEqual(find_model("xiaomi buds 5 pro"), "Xiaomi Buds 5 Pro")
        self.assertIsNone(find_model("Xiaomi Buds 99"))

    def test_canonical(self):
        self.assertEqual(canonical_for("A", "Redmi Buds 5"), "Redmi Buds 5")
        self.assertEqual(canonical_for("A", "Xiaomi unknown"), "Xiaomi Buds（家族）")
        self.assertEqual(canonical_for("A", None), "未知蓝牙设备")


class TestFakeBudsTransport(unittest.TestCase):
    def _decoder(self):
        return MmaDecoder()

    def test_auth_roundtrip(self):
        t = FakeBudsTransport()
        t.connect()
        rnd = bytes(range(16))
        t.send(build_auth_challenge_packet(rnd, sn=0x21))
        resp = t.recv()
        packets = self._decoder().offer(resp)
        self.assertEqual(len(packets), 1)
        self.assertTrue(verify_auth_response_packet(rnd, packets[0]))

    def test_broken_auth(self):
        t = FakeBudsTransport(broken=True)
        t.connect()
        rnd = bytes(16)
        t.send(build_auth_challenge_packet(rnd, sn=0x21))
        packets = self._decoder().offer(t.recv())
        self.assertEqual(len(packets), 1)
        self.assertFalse(verify_auth_response_packet(rnd, packets[0]))

    def test_battery_and_config_roundtrip(self):
        t = FakeBudsTransport(battery=(83, 82, 21), charging=(False, False, True))
        t.connect()
        d = self._decoder()

        t.send(build_battery_query_packet(sn=0x01))
        packets = d.offer(t.recv())
        self.assertEqual(len(packets), 1)
        info = parse_battery_info_data(packets[0].data)
        self.assertEqual((info.left.percent, info.right.percent, info.case.percent),
                         (83, 82, 21))
        self.assertTrue(info.case.charging)

        t.send(build_noise_mode_query_packet(sn=0x02))
        packets = d.offer(t.recv())
        config_id, value = parse_config_response_data(packets[0].data)
        self.assertEqual(config_id, CONFIG_NOISE_CANCELLATION_MODE)
        self.assertEqual(parse_noise_mode_value(value), NOISE_MODE_ON)  # 默认降噪

        # 设置通透 → 回 OK → 再查为通透
        t.send(build_noise_mode_set_packet(NOISE_MODE_TRANSPARENCY, sn=0x03))
        packets = d.offer(t.recv())
        self.assertTrue(packets[0].ok)
        t.send(build_noise_mode_query_packet(sn=0x04))
        packets = d.offer(t.recv())
        _, value = parse_config_response_data(packets[0].data)
        self.assertEqual(parse_noise_mode_value(value), NOISE_MODE_TRANSPARENCY)

    def test_auth_status_roundtrip(self):
        t = FakeBudsTransport()
        t.connect()
        t.send(build_auth_status_packet(sn=0x05))
        packets = self._decoder().offer(t.recv())
        self.assertEqual(len(packets), 1)
        self.assertTrue(packets[0].ok)
        self.assertEqual(packets[0].data, bytes([0x01]))

    def test_ignores_garbage(self):
        t = FakeBudsTransport()
        t.connect()
        t.send(b"\x02" + bytes(16))
        self.assertEqual(t.recv(), b"")


class TestSession(unittest.TestCase):
    def _drive(self, session: EarbudSession, transport) -> None:
        """驱动完整序列：挑战 → 认证通知 → 电量/降噪查询。"""
        commands = session.initial_read_commands()
        for _ in range(8):
            for cmd in commands:
                transport.send(cmd)
                resp = transport.recv()
                if resp:
                    session.offer(resp)
            commands = session.next_commands()
            if not commands:
                break

    def test_full_success_flow(self):
        session = EarbudSession("AA:BB:CC:00:33:44", "Xiaomi Buds 5 Pro")
        self.assertEqual(session.display_name, "Xiaomi Buds 5 Pro")
        transport = FakeBudsTransport()
        transport.connect()
        session.stage = Stage.CHANNEL
        self._drive(session, transport)

        self.assertIsNotNone(session.auth)
        self.assertTrue(session.auth.ok)
        self.assertTrue(session.auth_acked)
        self.assertEqual(session.stage, Stage.PUBLISHED)
        self.assertIsNotNone(session.battery)
        self.assertEqual(session.battery.left.percent, 83)
        self.assertEqual(session.noise_mode, NOISE_MODE_ON)

    def test_full_failure_flow(self):
        session = EarbudSession("AA:BB:CC:00:33:44", "Xiaomi Buds 5 Pro")
        transport = FakeBudsTransport(broken=True)
        transport.connect()
        session.stage = Stage.CHANNEL
        self._drive(session, transport)

        self.assertIsNotNone(session.auth)
        self.assertFalse(session.auth.ok)
        self.assertFalse(session.auth_acked)
        self.assertNotEqual(session.stage, Stage.PUBLISHED)
        self.assertIsNone(session.battery)      # 失败后不应继续查询
        self.assertIsNone(session.noise_mode)

    def test_refresh_and_set_noise(self):
        session = EarbudSession("AA:BB:CC:00:33:44")
        transport = FakeBudsTransport()
        transport.connect()
        session.stage = Stage.CHANNEL
        self._drive(session, transport)

        for cmd in session.encode_set_noise(NOISE_MODE_OFF):
            transport.send(cmd)
            session.offer(transport.recv())
        self.assertEqual(session.noise_mode, NOISE_MODE_ON)  # set 回包不带值

        for cmd in session.encode_refresh():
            transport.send(cmd)
            resp = transport.recv()
            if resp:
                session.offer(resp)
        self.assertEqual(session.noise_mode, NOISE_MODE_OFF)  # 查询读到新值

    def test_offer_garbage(self):
        session = EarbudSession("AA:BB:CC:00:33:44")
        self.assertEqual(session.offer(b"\x01" + bytes(16)), [])
        self.assertEqual(session.offer(b""), [])

    def test_sn_monotonic(self):
        session = EarbudSession("A")
        sns = [session._next_sn() for _ in range(300)]
        for a, b in zip(sns, sns[1:]):
            self.assertEqual((a + 1) & 0xFF, b)


class TestRealTransport(unittest.TestCase):
    def test_winsock_transport_smoke(self):
        # 只构造不连接（真实连接需已配对真机）
        t = WinSockRfcommTransport("AA:BB:CC:00:33:44", device_name="Xiaomi Buds 5 Pro")
        self.assertEqual(t.address, "AA:BB:CC:00:33:44")
        self.assertFalse(t.connected)
        self.assertIsNone(t.channel)
        t2 = WinSockRfcommTransport("AA:BB:CC:00:33:44", channel=6)
        self.assertEqual(t2.channel, 6)

    def test_list_paired_devices_smoke(self):
        # 注册表读取冒烟：不崩溃即可（机器上可能有/没有已配对设备）
        devices = list_paired_devices()
        self.assertIsInstance(devices, list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
