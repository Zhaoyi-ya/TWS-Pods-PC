# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）移植的单元测试 —— 纯标准库 unittest。

运行：``python test_xiaomi.py``
覆盖：
- 数据表常量（SBOX/T1/T2/linkKey 长度与抽样字节、来自 .so 提取）；
- 认证算法 36 组真值逐字节对拍（Unicorn 跑原生 libxm_bluetooth.so 的产物，
  见 ``ground_truth.json``）——这是「逆向正确性」的硬证据；
- 认证帧编解码（构造/解析/校验，含拒绝分支）；
- models 家族识别；
- SimulatedTransport 往返（含 broken 认证失败分支）；
- session 认证状态机。
"""

from __future__ import annotations

import json
import os
import unittest
import unittest.mock

from xiaomi_protocol import (
    AUTH_OP_REQUEST,
    AUTH_OP_RESPONSE,
    LINKKEY_DEFAULT,
    SBOX,
    T1,
    T2,
    build_auth_request,
    expected_auth_response,
    get_encrypted_auth_check_data,
    get_random_auth_check_data,
    hexlify,
    key_schedule,
    parse_auth_frame,
    verify_auth_response,
)
import xiaomi_models as models
from xiaomi_models import canonical_for, find_model, is_family_name
from transport import SimulatedTransport, WinBleGattTransport, list_paired_devices
from session import EarbudSession, Stage


def hx(data: bytes) -> str:
    return hexlify(data).replace(" ", "").lower()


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


class TestSimulatedTransport(unittest.TestCase):
    def test_auth_roundtrip(self):
        t = SimulatedTransport()
        t.connect()
        rnd = bytes(range(16))
        t.send(build_auth_request(rnd))
        resp = t.recv()
        self.assertTrue(verify_auth_response(rnd, resp))

    def test_broken_auth(self):
        t = SimulatedTransport(broken=True)
        t.connect()
        rnd = bytes(16)
        t.send(build_auth_request(rnd))
        resp = t.recv()
        self.assertFalse(verify_auth_response(rnd, resp))

    def test_ignores_garbage(self):
        t = SimulatedTransport()
        t.connect()
        t.send(b"\x02" + bytes(16))
        self.assertEqual(t.recv(), b"")


class TestSession(unittest.TestCase):
    def _run(self, broken: bool):
        session = EarbudSession("AA:BB:CC:00:33:44", "Xiaomi Buds 5 Pro")
        self.assertEqual(session.display_name, "Xiaomi Buds 5 Pro")
        transport = SimulatedTransport(broken=broken)
        transport.connect()
        session.stage = Stage.CHANNEL
        for cmd in session.initial_read_commands():
            transport.send(cmd)
            resp = transport.recv()
            if resp:
                events = session.offer(resp)
                self.assertEqual(len(events), 1)
                return session, events[0]
        return session, None

    def test_auth_success_flow(self):
        session, ev = self._run(broken=False)
        self.assertIsNotNone(ev)
        self.assertTrue(ev.ok)
        self.assertEqual(session.stage, Stage.PUBLISHED)

    def test_auth_failure_flow(self):
        session, ev = self._run(broken=True)
        self.assertIsNotNone(ev)
        self.assertFalse(ev.ok)
        self.assertIsNotNone(ev.response_hex)
        self.assertNotEqual(session.stage, Stage.PUBLISHED)


class TestSessionDirect(unittest.TestCase):
    """不走 helper，直接驱动状态机（避免闭包共享状态）。"""

    def test_stages(self):
        session = EarbudSession("AA:BB:CC:00:33:44", "Xiaomi Buds 5 Pro")
        transport = SimulatedTransport()
        transport.connect()
        session.stage = Stage.CHANNEL
        cmds = session.initial_read_commands()
        self.assertEqual(len(cmds), 1)
        self.assertEqual(session.stage, Stage.PROTOCOL)
        transport.send(cmds[0])
        resp = transport.recv()
        events = session.offer(resp)
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0].ok)
        self.assertEqual(session.stage, Stage.PUBLISHED)
        self.assertIsNotNone(session.auth)

    def test_offer_without_pending(self):
        session = EarbudSession("AA:BB:CC:00:33:44")
        self.assertEqual(session.offer(b"\x01" + bytes(16)), [])


class TestRealTransport(unittest.TestCase):
    def test_winble_gatt_placeholder(self):
        t = WinBleGattTransport("AA:BB:CC:00:33:44")
        with self.assertRaises(NotImplementedError):
            t.connect()

    def test_list_paired_devices_smoke(self):
        # 注册表读取冒烟：不崩溃即可（机器上可能有/没有已配对设备）
        devices = list_paired_devices()
        self.assertIsInstance(devices, list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
