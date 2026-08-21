"""
vivo 协议移植验证 —— 对齐 Kotlin 测试向量

对应 protocol/src/test/.../vivo/VivoTwsProtocolTest.kt 的逐条断言。
运行：python test_vivo.py
"""

import unittest

import probe as vp_probe
import vivo_fastpair
import vivo_features as vf
import vivo_protocol as vp
from session import Stage
from vivo_protocol import (
    ACK_NOISE_MODE,
    AIR3_PRO_CAPTURED,
    BatteryCache,
    BatteryState,
    Decoder,
    FAMILY_DEFAULT_V4,
    GAIA_VENDOR,
    HANDSHAKE,
    HANDSHAKE_RESPONSE,
    HOST_TIME_RESPONSE,
    NoiseMode,
    NoiseState,
    PEER_TIME_REQUEST,
    QUERY_BATTERY,
    QUERY_MULTI_CONNECT,
    QUERY_NOISE_MODE,
    REPORT_BATTERY,
    REPORT_MULTI_CONNECT,
    REPORT_NOISE_MODE,
    SET_NOISE_MODE,
    TWS_3E_V3,
    VIVO_VENDOR,
    frame,
    handshake,
    parse_battery_state,
    parse_handshake_state,
    parse_multi_connect_state,
    parse_noise_state,
    query_battery,
    query_noise_mode,
    set_noise_mode,
)


def hx(text: str) -> bytes:
    compact = "".join(c for c in text if c.isalnum())
    return bytes.fromhex(compact)


class TestEncode(unittest.TestCase):
    def test_set_noise_variants(self):
        self.assertEqual(
            hx("FF 03 00 03 00 1B 01 30 00 04 00"),
            set_noise_mode(NoiseMode.ANC, AIR3_PRO_CAPTURED),
        )
        self.assertEqual(
            hx("FF 04 00 03 00 1B 01 30 02 03 01"),
            set_noise_mode(NoiseMode.TRANSPARENCY, FAMILY_DEFAULT_V4),
        )
        self.assertEqual(
            hx("FF 03 00 02 00 1B 01 30 01 03"),
            set_noise_mode(NoiseMode.OFF, TWS_3E_V3),
        )

    def test_readonly_probe_packets(self):
        self.assertEqual(hx("FF 04 00 00 00 0A 03 00"), handshake())
        self.assertEqual(
            hx("FF 03 00 00 00 1B 02 30"),
            query_noise_mode(AIR3_PRO_CAPTURED),
        )
        self.assertEqual(
            hx("FF 04 00 01 00 1B 02 30 00"),
            query_noise_mode(FAMILY_DEFAULT_V4),
        )
        self.assertEqual(hx("FF 04 00 00 00 1B 02 07"), query_battery())


class TestDecoder(unittest.TestCase):
    def test_resync_and_split_noise_report(self):
        dec = Decoder()
        self.assertEqual(dec.offer(hx("11 22 FF 03 00 04 00 1B")).__len__(), 0)
        frame_ = dec.offer(hx("82 30 00 02 04 00")).pop()
        state = parse_noise_state(frame_)
        self.assertEqual(NoiseMode.TRANSPARENCY, state.mode)
        self.assertEqual(4, state.noise_effect)
        self.assertEqual(0, state.transparency_effect)
        self.assertFalse(state.acknowledged)

    def test_short_family_noise_without_optional_effects(self):
        frame_ = Decoder().offer(hx("FF 03 00 03 00 1B 81 30 00 02 03")).pop()
        state = parse_noise_state(frame_)
        self.assertEqual(NoiseMode.TRANSPARENCY, state.mode)
        self.assertEqual(3, state.noise_effect)
        self.assertIsNone(state.transparency_effect)
        self.assertTrue(state.acknowledged)

    def test_battery_and_charging_bitmap(self):
        frame_ = Decoder().offer(hx("FF 03 00 05 00 1B 82 07 00 5C 59 48 05")).pop()
        b = parse_battery_state(frame_)
        self.assertEqual(92, b.left_percent)
        self.assertEqual(89, b.right_percent)
        self.assertEqual(72, b.case_percent)
        self.assertTrue(b.left_charging)
        self.assertFalse(b.right_charging)
        self.assertTrue(b.case_charging)

    def test_air3pro_responses_captured_on_device(self):
        dec = Decoder()
        hs = dec.offer(hx("FF 03 00 04 00 0A 83 00 00 03 03 01")).pop()
        noise = dec.offer(hx("FF 03 00 04 00 1B 82 30 00 01 04 00")).pop()
        batt = dec.offer(hx("FF 03 00 05 00 1B 82 07 00 53 52 5F 00")).pop()
        ack = dec.offer(hx("FF 03 00 04 00 1B 81 30 00 02 04 00")).pop()

        self.assertTrue(parse_handshake_state(hs).accepted)
        self.assertEqual(3, parse_handshake_state(hs).version)

        self.assertEqual(NoiseMode.OFF, parse_noise_state(noise).mode)
        self.assertFalse(parse_noise_state(noise).acknowledged)

        self.assertEqual(83, parse_battery_state(batt).left_percent)
        self.assertEqual(82, parse_battery_state(batt).right_percent)
        self.assertEqual(95, parse_battery_state(batt).case_percent)

        self.assertEqual(NoiseMode.TRANSPARENCY, parse_noise_state(ack).mode)
        self.assertTrue(parse_noise_state(ack).acknowledged)

    def test_concatenated_reports(self):
        frames = Decoder().offer(
            hx(
                "FF 03 00 04 00 1B 82 30 00 01 04 00 "
                "FF 03 00 05 00 1B 82 07 00 53 52 FF 00 "
                "FF 03 00 02 00 1B 82 0D 00 04"
            )
        )
        self.assertEqual(3, len(frames))
        self.assertEqual(REPORT_NOISE_MODE, frames[0].command)
        self.assertEqual(REPORT_BATTERY, frames[1].command)
        self.assertIsNone(parse_battery_state(frames[1]).case_percent)
        self.assertEqual(0x820D, frames[2].command)

    def test_rejects_failed_or_unrelated(self):
        failed = Decoder().offer(hx("FF 03 00 04 00 1B 82 30 03 02 04 00")).pop()
        unrelated = Decoder().offer(hx("FF 03 00 01 00 1B 82 55 00")).pop()
        self.assertIsNone(parse_noise_state(failed))
        self.assertIsNone(parse_battery_state(unrelated))


class _FakeVivoBuds:
    """测试专用假耳机（不进产品代码）：按 vivo GAIA 协议回包。

    状态在内存中维护，可被 set 命令改变。"""

    def __init__(self, profile, battery=(83, 82, 95), noise=NoiseMode.ANC):
        self.profile = profile
        self._battery = list(battery)
        self._noise = noise
        self._pending = []

    def connect(self):
        pass

    @property
    def connected(self):
        return True

    def send(self, data: bytes) -> None:
        self._pending = []
        for fr in Decoder().offer(data):
            resp = self._respond(fr)
            if resp:
                self._pending.append(resp)

    def _respond(self, fr) -> bytes:
        if fr.command == HANDSHAKE:
            return frame(
                version=3, vendor=GAIA_VENDOR, command=HANDSHAKE_RESPONSE,
                payload=bytes([0, 3, 3, 1]),
            )
        if fr.command == QUERY_NOISE_MODE:
            return frame(
                version=self.profile.gaia_version, vendor=VIVO_VENDOR,
                command=REPORT_NOISE_MODE, payload=bytes([0, self._noise, 4, 0]),
            )
        if fr.command == SET_NOISE_MODE:
            m = NoiseMode(fr.payload[0]) if fr.payload else self._noise
            self._noise = m
            return frame(
                version=self.profile.gaia_version, vendor=VIVO_VENDOR,
                command=ACK_NOISE_MODE, payload=bytes([0, m, 4, 0]),
            )
        if fr.command == QUERY_BATTERY:
            l, r, c = self._battery
            return frame(
                version=4, vendor=VIVO_VENDOR, command=REPORT_BATTERY,
                payload=bytes([0, l, r, c, 0]),
            )
        return b""

    def recv(self, timeout=None) -> bytes:
        if self._pending:
            return self._pending.pop(0)
        return b""

    def close(self):
        pass


class TestSessionPipeline(unittest.TestCase):
    """端到端：用测试桩假耳机跑通 编码→发送→解码→状态。"""

    def test_pipeline_roundtrip(self):
        from session import EarbudSession

        session = EarbudSession("AA:BB:CC:00:11:22", "vivo TWS Air3 Pro")
        transport = _FakeVivoBuds(profile=session.profile, battery=(83, 82, 95),
                                  noise=NoiseMode.ANC)
        transport.connect()
        session.stage = 1  # CHANNEL
        for cmd in session.initial_read_commands():
            transport.send(cmd)
            resp = transport.recv()
            # 多连接查询在模拟器 / TWS 3e 上可能无回包（该机双连强制开启、无开关），
            # 容忍空响应；其余命令必须有回包。
            if not resp:
                continue
            session.offer(resp)

        self.assertEqual(Stage.PUBLISHED, session.stage)
        self.assertEqual(83, session.battery.left_percent)
        self.assertEqual(95, session.battery.case_percent)
        self.assertEqual(NoiseMode.ANC, session.noise.mode)

        # 切换到通透
        for cmd in session.encode_set_noise(NoiseMode.TRANSPARENCY):
            transport.send(cmd)
            resp = transport.recv()
            session.offer(resp)
        self.assertEqual(NoiseMode.TRANSPARENCY, session.noise.mode)


class TestHandmadeVivoProtocol(unittest.TestCase):
    """对照独立逆向文档 Pods-Protocol-Reverse-Engineering/handmade/vivo-Protocol.txt。

    该文档与 Kotlin 测试向量相互印证，专门锁定 v4 家族默认 Profile：
    - 查询响应载荷为 ``00 mode 03 01``；
    - 设置包为 ``FF040003001b0130 [mode] 03 01``；
    - 电量 ``00 LL RR MM CC``，CC 的 bit0/1/2 = 左/右/盒充电（组合见文档）。
    """

    def test_handmade_handshake(self):
        self.assertEqual(hx("ff040000000a0300"), handshake())
        self.assertEqual(
            hx("ff030004000a830000030301"),
            Decoder().offer(hx("ff030004000a830000030301")).pop().raw,
        )

    def test_handmade_query_responses_three_modes(self):
        # 期望接受：降噪关 01 / 降噪开 00 / 通透 02
        off = Decoder().offer(hx("ff030004001b823000010301")).pop()
        on = Decoder().offer(hx("ff030004001b823000000301")).pop()
        tp = Decoder().offer(hx("ff030004001b823000020301")).pop()
        self.assertEqual(NoiseMode.OFF, parse_noise_state(off).mode)
        self.assertEqual(NoiseMode.ANC, parse_noise_state(on).mode)
        self.assertEqual(NoiseMode.TRANSPARENCY, parse_noise_state(tp).mode)

    def test_handmade_set_packets_match_v4_profile(self):
        self.assertEqual(
            hx("ff040003001b0130010301"),
            set_noise_mode(NoiseMode.OFF, FAMILY_DEFAULT_V4),
        )
        self.assertEqual(
            hx("ff040003001b0130000301"),
            set_noise_mode(NoiseMode.ANC, FAMILY_DEFAULT_V4),
        )
        self.assertEqual(
            hx("ff040003001b0130020301"),
            set_noise_mode(NoiseMode.TRANSPARENCY, FAMILY_DEFAULT_V4),
        )

    def test_handmade_battery_charging_combos(self):
        # CC 单/组合：01 左, 02 右, 04 盒, 03 左右, 05 左+盒, 06 右+盒, 07 全部
        combos = {
            0x01: (True, False, False),
            0x02: (False, True, False),
            0x04: (False, False, True),
            0x03: (True, True, False),
            0x05: (True, False, True),
            0x06: (False, True, True),
            0x07: (True, True, True),
        }
        for cc, (l, r, c) in combos.items():
            frame_ = Decoder().offer(hx(f"ff030005001b82070053 52 5F {cc:02X}")).pop()
            b = parse_battery_state(frame_)
            self.assertEqual(83, b.left_percent)
            self.assertEqual(82, b.right_percent)
            self.assertEqual(95, b.case_percent)
            self.assertEqual(l, b.left_charging)
            self.assertEqual(r, b.right_charging)
            self.assertEqual(c, b.case_charging)


class TestMeasuredTws3e(unittest.TestCase):
    """实测层向量 —— vivo TWS 3e，2026-08-09 官方 App HCI 抓包验证。

    命令语义已按官方 App APK 逆向（VIVO_COMMANDS.md）更正：0x0131 是长按/三击命令
    （set_long_press/set_triple_press），曾误读为「噪声循环集合」；0x0150 是触摸操作按钮
    （set_touch_operation_button），曾误标为「长按功能」。当前降噪模式切换请用 0x30 族。
    """

    # ---- 编码 ----

    def test_long_press_frames(self):
        """0x0131 = set_long_press（APK logical 305），payload [type][左][右]。
        注：曾误读为「噪声循环集合」命令；语义更正见 PROTOCOL.md。"""
        self.assertEqual(hx("FF 03 00 01 00 1B 02 31 05"), vp.query_long_press())
        self.assertEqual(
            hx("FF 03 00 03 00 1B 01 31 05 0B 0B"),
            vp.set_long_press(vp.NOISE_ALL, vp.NOISE_ALL),
        )
        # 左耳排除通透(关闭+降噪)、右耳排除降噪(关闭+通透)
        self.assertEqual(
            hx("FF 03 00 03 00 1B 01 31 05 08 09"),
            vp.set_long_press(vp.NOISE_EXCLUDE_TRANS, vp.NOISE_EXCLUDE_ANC),
        )
        # type=6 三击
        self.assertEqual(
            hx("FF 03 00 03 00 1B 01 31 06 0B 0B"),
            vp.set_long_press(vp.NOISE_ALL, vp.NOISE_ALL, press_type=vp.TRIPLE_PRESS_SUBCMD),
        )

    def test_register_chain_is_v4_and_empty(self):
        frames = vp.register_notifications()
        self.assertEqual(5, len(frames))
        self.assertEqual(hx("FF 04 00 00 00 1B 02 02"), frames[0])
        self.assertEqual(hx("FF 04 00 00 00 1B 02 06"), frames[-1])
        for raw in frames:
            self.assertEqual(4, raw[1], "注册通知链必须用 v4，用 v3 耳机不回包")

    def test_control_frames_are_v3(self):
        for raw in (
            vp.query_wear_state(),
            vp.query_firmware(),
            vp.find_device(True),
            vp.set_touch_operation_button(0x02),
        ):
            self.assertEqual(3, raw[1], "普通控制帧必须用 v3")
        self.assertEqual(hx("FF 03 00 01 00 1B 01 20 01"), vp.find_device(True))
        self.assertEqual(hx("FF 03 00 02 00 1B 01 50 03 02"), vp.set_touch_operation_button(0x02))
        self.assertEqual(hx("FF 03 00 01 00 1B 01 18 05"), vp.set_audio_effect(0x05))

    # ---- 解码 ----

    def test_long_press_cycle_report(self):
        fr = Decoder().offer(hx("FF 03 00 04 00 1B 82 31 00 05 0B 0A")).pop()
        state = vp.parse_long_press_cycle(fr)
        self.assertEqual({"关闭", "通透", "降噪"}, set(state.left_modes))
        self.assertEqual({"通透", "降噪"}, set(state.right_modes))
        self.assertFalse(state.acknowledged)
        # 0x30 族解析器不该误吃 0x31 族的帧
        self.assertIsNone(parse_noise_state(fr))

    def test_cycle_set_byte_roundtrip(self):
        for value in (vp.NOISE_ALL, vp.NOISE_EXCLUDE_OFF, vp.NOISE_EXCLUDE_TRANS,
                      vp.NOISE_EXCLUDE_ANC, vp.NOISE_NONE):
            self.assertEqual(value, vp.cycle_set_byte(vp.NOISE_CYCLE_TO_SET[value]))
        self.assertEqual("无(禁用)", vp.cycle_set_text(vp.NOISE_NONE))

    def test_wear_state_bitfield_per_ear(self):
        """0x820D flags 每耳 2 位：右 0x01 在盒 / 0x02 佩戴，左 0x04 在盒 / 0x08 佩戴。
        真机实测（TWS 3e）：取放过渡态可能同耳双位同时置位（如 0x0C=左04|08），
        此时「佩戴」优先于「在盒」（更活跃状态胜出）。"""
        cases = {
            0x0A: ("worn", "worn"),        # 左佩戴 + 右佩戴
            0x05: ("in_case", "in_case"),  # 两耳都在盒
            0x00: ("removed", "removed"),  # 都摘下放桌上
            0x09: ("worn", "in_case"),     # 左佩戴、右在盒
            0x06: ("in_case", "worn"),     # 左在盒、右佩戴
            0x02: ("removed", "worn"),     # 左摘下、右佩戴
            0x0C: ("worn", "removed"),     # [真机抓包]左耳过渡态双位置1→佩戴优先；右耳全0→摘下
        }
        for flags, (left, right) in cases.items():
            fr = Decoder().offer(hx(f"FF 03 00 02 00 1B 82 0D 00 {flags:02X}")).pop()
            snap = vp.parse_wear_state(fr)
            self.assertEqual(left, snap.left, f"flags=0x{flags:02X} 左耳")
            self.assertEqual(right, snap.right, f"flags=0x{flags:02X} 右耳")

    def test_wear_detection_switch_is_not_wear_state(self):
        """0x8203 是功能总开关，不能当实时佩戴用。"""
        fr = Decoder().offer(hx("FF 03 00 02 00 1B 82 03 00 01")).pop()
        self.assertTrue(vp.parse_wear_detection(fr))
        self.assertIsNone(vp.parse_wear_state(fr))
        off = Decoder().offer(hx("FF 03 00 02 00 1B 82 03 00 00")).pop()
        self.assertFalse(vp.parse_wear_detection(off))

    def test_firmware_binary_decode(self):
        """实测 00 01 02 03 04 05 09 0C → 2.5.9（官方 App 显示一致）。"""
        fr = Decoder().offer(hx("FF 03 00 08 00 1B 82 1C 00 01 02 03 04 05 09 0C")).pop()
        self.assertEqual("2.5.9", vp.parse_firmware(fr))

    def test_firmware_normalize_underscore(self):
        self.assertEqual("2.5.9", vp.normalize_firmware("2.5.9_2.5.9"))
        self.assertEqual("2.5.9", vp.normalize_firmware("2.5.9"))

    def test_tap_config_and_long_press_and_eq(self):
        tap = Decoder().offer(hx("FF 03 00 03 00 1B 82 02 00 01 11")).pop()
        cfg = vp.parse_tap_config(tap)
        self.assertEqual("播放/暂停", cfg.left_action)
        self.assertEqual("播放/暂停", cfg.right_action)

        lp = Decoder().offer(hx("FF 03 00 03 00 1B 82 50 00 03 02")).pop()
        self.assertEqual("切换噪声控制", vp.TOUCH_OPERATION_FUNC_CODES[vp.parse_touch_operation_button(lp)])

        eq = Decoder().offer(hx("FF 03 00 02 00 1B 82 18 00 05")).pop()
        self.assertEqual("悠扬听书", vp.AUDIO_EFFECT_CODES[vp.parse_audio_effect(eq)])


class TestFeatureMatrix(unittest.TestCase):
    def test_model_count(self):
        self.assertEqual(41, len(vf.KNOWN_SUPPORTED))

    def test_tws3e_hides_forced_dual_device(self):
        """TWS 3e 支持双连但强制常开（0x014C/0x0249 均超时）→ 不显示控件。"""
        self.assertTrue(vf.is_supported("vivo TWS 3e", vf.DUAL_CONNECTION))
        self.assertTrue(vf.is_forced("vivo TWS 3e", vf.DUAL_CONNECTION))
        visible = vf.resolve_visible_controls("vivo TWS 3e")
        self.assertNotIn("dual-device", visible)
        self.assertIn("wear-detection", visible)
        self.assertIn("find-device", visible)
        self.assertNotIn("game-mode", visible)
        self.assertNotIn("spatial-sound", visible)

    def test_other_models_keep_dual_device(self):
        self.assertIn("dual-device", vf.resolve_visible_controls("vivo TWS 5"))
        self.assertFalse(vf.is_forced("vivo TWS 5", vf.DUAL_CONNECTION))

    def test_unknown_model_is_optimistic(self):
        self.assertTrue(vf.is_supported("vivo TWS 9x", vf.SPATIAL_AUDIO))


class TestIssue1Tws5(unittest.TestCase):
    """GitHub issue #1（FxRayHughes，vivo TWS 5，固件 2.11.1，macOS/BLE GATT 实机）。

    回馈内容：BLE GATT 裸帧通道、多连接设备管理、耳机主动时间请求、埋点电量交叉验证，
    以及 0x30 噪声族在 TWS 5 上实锤（印证两层并存设计）。
    """

    # ---- GATT 裸帧通道 ----

    def test_gatt_frame_roundtrip(self):
        raw = vp.encode_gatt_frame(vp.VIVO_VENDOR, vp.PEER_TIME_REQUEST, b"\x00")
        self.assertEqual(hx("00 1B 85 09 00"), raw)
        fr = vp.parse_gatt_frame(raw)
        self.assertEqual(0x001B, fr.vendor)
        self.assertEqual(0x8509, fr.command)
        self.assertEqual(b"\x00", fr.payload)
        # GATT 帧可直接喂给现有 parse_*（version=0 哨兵表示无 GAIA 头）
        self.assertIsNotNone(vp.parse_peer_time_request(fr))

        # 主机应答 0x0509 帧也要能构造（呼应耳机 0x8509 请求）
        resp = vp.respond_peer_time()
        self.assertEqual(vp.HOST_TIME_RESPONSE, vp.Decoder().offer(resp).pop().command)

    def test_gatt_battery_report_parses(self):
        """issue 样本：00 55 5E FF 00 → 左 85% 右 94%（盒不在 → case=None）。"""
        raw = vp.encode_gatt_frame(vp.VIVO_VENDOR, vp.REPORT_BATTERY, hx("00 55 5E FF 00"))
        fr = vp.parse_gatt_frame(raw)
        b = vp.parse_battery_state(fr)
        self.assertEqual(85, b.left_percent)
        self.assertEqual(94, b.right_percent)
        self.assertIsNone(b.case_percent)

    def test_gatt_noise_set_family_v4_matches_issue(self):
        """issue：setNoiseMode(ANC) = 00 1B 01 30 00 03 01（GATT 裸帧，0x30 族 + [3,1] 后缀）。"""
        raw = vp.encode_gatt_frame(
            vp.VIVO_VENDOR, vp.SET_NOISE_MODE,
            bytes([0]) + vp.FAMILY_DEFAULT_V4.noise_set_suffix,
        )
        self.assertEqual(hx("00 1B 01 30 00 03 01"), raw)

    # ---- 多连接设备管理（TWS 5 实测）----

    def _build_multi_connect_payload(self) -> bytes:
        p = bytearray([0x00, 0x02])  # 全局状态, 设备数
        p += bytes.fromhex("AABBCC445566") + bytes.fromhex("38010C") + bytes([0x02, 0x07]) + b"Phone A"
        p += bytes.fromhex("DDEEFF778899") + bytes.fromhex("5A020C") + bytes([0x00, 0x06]) + b"Tablet"
        return bytes(p)

    def test_multi_connect_state_parse(self):
        fr = vp.parse_gatt_frame(vp.encode_gatt_frame(vp.VIVO_VENDOR, vp.REPORT_MULTI_CONNECT, self._build_multi_connect_payload()))
        state = vp.parse_multi_connect_state(fr)
        self.assertIsNotNone(state)
        self.assertEqual(0x00, state.status)
        self.assertEqual(2, len(state.devices))
        d0 = state.devices[0]
        self.assertEqual(bytes.fromhex("AABBCC445566"), d0.mac)
        self.assertEqual(0x02, d0.status)
        self.assertTrue(d0.active)
        self.assertEqual("Phone A", d0.name)
        d1 = state.devices[1]
        self.assertEqual(0x00, d1.status)
        self.assertFalse(d1.connected)
        self.assertEqual("Tablet", d1.name)

    def test_multi_connect_table_full_list_download(self):
        """0x014A 是全量下发，每台 MAC[6]+state[1]；断开=把该台 state 置 0。"""
        devices = [
            vp.MultiConnectDevice(bytes.fromhex("AABBCC445566"), b"", 0x02, "A"),
            vp.MultiConnectDevice(bytes.fromhex("DDEEFF778899"), b"", 0x00, "B"),
        ]
        fr = vp.Decoder().offer(vp.set_multi_connect_table(devices)).pop()
        self.assertEqual(vp.SET_MULTI_CONNECT, fr.command)
        self.assertEqual(hx("AA BB CC 44 55 66 02 DD EE FF 77 88 99 00"), fr.payload)

        # 把设备 A 断开：state 置 0，整表重发
        devices[0].status = 0x00
        fr2 = vp.Decoder().offer(vp.set_multi_connect_table(devices)).pop()
        self.assertEqual(hx("AA BB CC 44 55 66 00 DD EE FF 77 88 99 00"), fr2.payload)

    def test_enable_and_remove_multi_connect_payloads(self):
        local = bytes.fromhex("112233445566")
        fr_en = vp.Decoder().offer(vp.set_enable_multi_connect(local, True)).pop()
        self.assertEqual(vp.ENABLE_MULTI_CONNECT, fr_en.command)
        self.assertEqual(hx("11 22 33 44 55 66 01"), fr_en.payload)

        target = bytes.fromhex("AABBCC445566")
        fr_rm = vp.Decoder().offer(vp.set_remove_multi_connect(target, local)).pop()
        self.assertEqual(vp.REMOVE_MULTI_CONNECT, fr_rm.command)
        self.assertEqual(hx("AA BB CC 44 55 66 11 22 33 44 55 66"), fr_rm.payload)

    # ---- 耳机主动时间请求 + 埋点电量 ----

    def test_host_time_payload_roundtrip(self):
        dt = __import__("datetime").datetime(2026, 8, 6, 11, 12, 29)
        payload = vp.encode_host_time_payload(dt)
        self.assertEqual(hx("14 1a 08 06 0b 0c 1d"), payload)
        self.assertEqual(dt, vp.parse_host_time_payload(payload))

    def test_telemetry_battery_cross_check(self):
        """0x8224 的 "C":"85_94" 可交叉验证 0x8207 电量解析。"""
        import json

        raw = vp.encode_gatt_frame(
            vp.VIVO_VENDOR, vp.TELEMETRY_REPORT,
            json.dumps({"C": "85_94", "V": "2.11.1_2.11.1"}).encode("utf-8"),
        )
        fr = vp.parse_gatt_frame(raw)
        self.assertEqual((85, 94), vp.parse_telemetry_battery(fr))
        self.assertEqual({"C": "85_94", "V": "2.11.1_2.11.1"}, vp.parse_telemetry_json(fr))


class TestCrossRepoSwiftSelfTest(unittest.TestCase):
    """逐字节锁定与 FxRayHughes vivopods-mac 的 Swift SelfTest 一致。

    他把自己的 ``GaiaCodecChecks`` / ``ParseChecks`` / ``MultiConnectChecks`` /
    ``MultiConnectControlChecks`` 注明「逐条移植自 TWS-Pods-PC/vivo/test_vivo.py」。
     reciprocate：把他仓库里**本机真机抓包**的向量搬回来，确保两个实现永远字节一致。
     ｜ 来源文件：vivopods-mac-main/Sources/VivoSelfTest/*.swift
    """

    # ---- ParseChecks：电量 / 降噪 / 握手 ----

    def test_battery_classic_frame(self):
        """FF 03 00 05 00 1B 82 07 00 5C 59 48 05 → L92 R89 盒72，左耳+盒充电。"""
        fr = vp.Decoder().offer(hx("FF 03 00 05 00 1B 82 07 00 5C 59 48 05")).pop()
        b = vp.parse_battery_state(fr)
        self.assertEqual(92, b.left_percent)
        self.assertEqual(89, b.right_percent)
        self.assertEqual(72, b.case_percent)
        self.assertTrue(b.left_charging)
        self.assertFalse(b.right_charging)
        self.assertTrue(b.case_charging)

    def test_battery_gatt_frame(self):
        fr = vp.parse_gatt_frame(hx("00 1B 82 07 00 5C 59 48 05"))
        b = vp.parse_battery_state(fr)
        self.assertEqual(92, b.left_percent)
        self.assertEqual(89, b.right_percent)
        self.assertEqual(72, b.case_percent)
        self.assertTrue(b.left_charging)
        self.assertTrue(b.case_charging)

    def test_noise_report_off_and_ack_transparency(self):
        rep = vp.Decoder().offer(hx("FF 03 00 04 00 1B 82 30 00 01 04 00")).pop()
        n = vp.parse_noise_state(rep)
        self.assertEqual(vp.NoiseMode.OFF, n.mode)
        self.assertFalse(n.acknowledged)
        self.assertEqual(4, n.noise_effect)

        ack = vp.Decoder().offer(hx("FF 03 00 03 00 1B 81 30 00 02 03")).pop()
        n2 = vp.parse_noise_state(ack)
        self.assertEqual(vp.NoiseMode.TRANSPARENCY, n2.mode)
        self.assertTrue(n2.acknowledged)
        self.assertEqual(3, n2.noise_effect)
        self.assertIsNone(n2.transparency_effect)

    def test_handshake_parse(self):
        fr = vp.Decoder().offer(hx("FF 03 00 04 00 0A 83 00 00 03 03 01")).pop()
        h = vp.parse_handshake_state(fr)
        self.assertTrue(h.accepted)
        self.assertEqual(3, h.version)

    # ---- MultiConnectChecks：真机抓包 3 台设备（含中文名）----

    def _real_capture_multi_connect(self) -> bytes:
        return hx(
            "00 1b 82 49 00 03 "
            "AA BB CC 44 55 66 38 01 0C 02 17 "
            "E5 BC A0 E5 B0 8F E6 98 8E E7 9A 84 4D 61 63 42 6F 6F 6B 20 41 69 72 "
            "DD EE FF 77 88 99 5A 02 0C 00 10 "
            "E5 B0 8F E6 98 8E E7 9A 84 69 51 4F 4F 20 31 33 "
            "11 22 33 AA BB CC 5A 41 1C 00 0D "
            "69 51 4F 4F 20 50 61 64 32 20 50 72 6F"
        )

    def test_multi_connect_real_capture_parse(self):
        fr = vp.parse_gatt_frame(self._real_capture_multi_connect())
        self.assertEqual(vp.REPORT_MULTI_CONNECT, fr.command)
        self.assertEqual(0, fr.payload[0])        # 全局状态 = 成功
        self.assertEqual(3, fr.payload[1])        # 设备数 = 3
        state = vp.parse_multi_connect_state(fr)
        self.assertIsNotNone(state)
        self.assertEqual(3, len(state.devices))

        d0 = state.devices[0]
        self.assertEqual(bytes.fromhex("AABBCC445566"), d0.mac)
        self.assertEqual("张小明的MacBook Air", d0.name)
        self.assertEqual(0x17, len(d0.name.encode("utf-8")))
        self.assertTrue(d0.connected)

        d1 = state.devices[1]
        self.assertEqual(bytes.fromhex("DDEEFF778899"), d1.mac)
        self.assertEqual("小明的iQOO 13", d1.name)
        self.assertEqual(0x10, len(d1.name.encode("utf-8")))
        self.assertFalse(d1.connected)

        d2 = state.devices[2]
        self.assertEqual(bytes.fromhex("112233AABBCC"), d2.mac)
        self.assertEqual("iQOO Pad2 Pro", d2.name)
        self.assertEqual(0x0D, len(d2.name.encode("utf-8")))

        # macBytes 往返一致
        self.assertEqual(bytes.fromhex("AABBCC445566"), d0.mac)
        self.assertEqual(bytes.fromhex("DDEEFF778899"), d1.mac)
        self.assertEqual(bytes.fromhex("112233AABBCC"), d2.mac)

    # ---- MultiConnectControlChecks：全量下发 / 移除（GATT 裸帧）----

    def test_multi_connect_set_gatt_full_table(self):
        mac1 = bytes.fromhex("AABBCC445566")
        mac2 = bytes.fromhex("DDEEFF778899")
        mac3 = bytes.fromhex("112233AABBCC")
        payload = mac1 + bytes([0x01]) + mac2 + bytes([0x00]) + mac3 + bytes([0x00])
        gatt = vp.encode_gatt_frame(vp.VIVO_VENDOR, vp.SET_MULTI_CONNECT, payload)
        self.assertEqual(
            hx("00 1B 01 4A AA BB CC 44 55 66 01 DD EE FF 77 88 99 00 11 22 33 AA BB CC 00"),
            gatt,
        )
        # 单台 connect（state=2）
        gatt2 = vp.encode_gatt_frame(
            vp.VIVO_VENDOR, vp.SET_MULTI_CONNECT, mac2 + bytes([0x02])
        )
        self.assertEqual(hx("00 1B 01 4A DD EE FF 77 88 99 02"), gatt2)

    def test_multi_connect_remove_gatt(self):
        mac1 = bytes.fromhex("AABBCC445566")
        mac2 = bytes.fromhex("DDEEFF778899")
        gatt = vp.encode_gatt_frame(
            vp.VIVO_VENDOR, vp.REMOVE_MULTI_CONNECT, mac2 + mac1
        )
        self.assertEqual(hx("00 1B 01 4D DD EE FF 77 88 99 AA BB CC 44 55 66"), gatt)
        # 与经典通道编码器产出的 payload 一致
        self.assertEqual(mac2 + mac1, vp.Decoder().offer(
            vp.set_remove_multi_connect(mac2, mac1)
        ).pop().payload)

    # ---- GaiaCodecChecks：时间同步真机抓包 ----

    def test_time_request_and_reply_gatt(self):
        req = vp.parse_gatt_frame(hx("00 1b 85 09 00"))
        self.assertEqual(vp.PEER_TIME_REQUEST, req.command)
        self.assertIsNotNone(vp.parse_peer_time_request(req))

        reply = vp.parse_gatt_frame(hx("00 1b 05 09 14 1a 08 06 0b 0c 1d"))
        self.assertEqual(vp.HOST_TIME_RESPONSE, reply.command)
        self.assertEqual([20, 26, 8, 6, 11, 12, 29], list(reply.payload))

        dt = __import__("datetime").datetime(2026, 8, 6, 11, 12, 29)
        built = vp.encode_gatt_frame(
            vp.VIVO_VENDOR, vp.HOST_TIME_RESPONSE, vp.encode_host_time_payload(dt)
        )
        self.assertEqual(hx("00 1b 05 09 14 1a 08 06 0b 0c 1d"), built)

    def test_multi_connect_report_short_parse(self):
        fr = vp.parse_gatt_frame(hx("00 1b 82 49 00 03 fc b2"))
        self.assertEqual(vp.REPORT_MULTI_CONNECT, fr.command)
        self.assertEqual(vp.QUERY_MULTI_CONNECT, fr.command & 0x7FFF)
        self.assertEqual(0, fr.payload[0])
        self.assertEqual(3, fr.payload[1])

    # ---- 代际差异：TWS 5 (v4) 初始化序列不发注册通知链 ----

    def test_initial_commands_v4_omits_register_chain(self):
        seq = vp.initial_commands_v4(vp.FAMILY_DEFAULT_V4)
        cmds = [vp.Decoder().offer(b).pop().command for b in seq]
        self.assertIn(vp.HANDSHAKE, cmds)
        self.assertIn(vp.QUERY_BATTERY, cmds)
        self.assertIn(vp.QUERY_NOISE_MODE, cmds)
        self.assertIn(vp.QUERY_MULTI_CONNECT, cmds)
        # 关键：v4 路径不含注册通知链（0x0202~0x0206）
        self.assertNotIn(0x0202, cmds)
        self.assertNotIn(0x0206, cmds)


class TestFastPair(unittest.TestCase):
    """FastPair BLE 广播解析（移植自 vivopods-mac VivoFastPairAdvertisement）。"""

    def test_tws5_sample(self):
        # 上游实测样本：uuid 0x0837 / bleType 0x08 / V1 / MAC 尾 6 字节
        raw = hx("37 08 08 01 aa bb cc 11 22 33")
        ident = vivo_fastpair.parse(raw)
        self.assertIsNotNone(ident)
        self.assertEqual(vivo_fastpair.UUID_NEW, ident.uuid)
        self.assertEqual(0x08, ident.ble_type)
        self.assertEqual(1, ident.protocol_version)
        self.assertEqual("AA:BB:CC:11:22:33", ident.mac_address)
        self.assertIsNone(ident.model_id)  # 样本仅 10 字节，不足 16

    def test_rejects_non_vivo(self):
        self.assertIsNone(vivo_fastpair.parse(hx("00 00 08 01 aa bb cc 11 22 33")))

    def test_too_short(self):
        self.assertIsNone(vivo_fastpair.parse(hx("37 08")))

    def test_v2_extended_model_id(self):
        # V2：uuid 37 08 / bleType 08 / version 02 / idx15=0xFF 扩展标记 / idx18:19 小端型号 id
        raw = hx("37 08 08 02 aa bb cc 11 22 33 00 00 00 00 00 ff 00 00 40 00")
        ident = vivo_fastpair.parse(raw)
        self.assertIsNotNone(ident)
        self.assertEqual(2, ident.protocol_version)
        self.assertEqual(0x40, ident.model_id)  # 0x0040


class TestBatteryCache(unittest.TestCase):
    """电量缓存：无效值保留旧读数并置灰、断连置灰、换设备清空。"""

    def test_update_and_stale(self):
        c = BatteryCache()
        c.update(BatteryState(80, 70, 60, False, False, False, 4))
        self.assertEqual(80, c.left.level)
        self.assertFalse(c.left.is_stale)
        # 下次上报仅仓电量无效(0xFF)，保留旧值但置灰
        c.update(BatteryState(75, 65, None, False, False, False, 4))
        self.assertEqual(75, c.left.level)
        self.assertEqual(65, c.right.level)
        self.assertEqual(60, c.case.level)  # 保留旧值
        self.assertTrue(c.case.is_stale)    # 但置灰
        self.assertFalse(c.left.is_stale)
        self.assertEqual(65, c.lowest_fresh_level)  # 取 fresh 中最小

    def test_mark_all_stale(self):
        c = BatteryCache()
        c.update(BatteryState(80, 70, 60, False, False, False, 4))
        c.mark_all_stale()
        self.assertTrue(c.left.is_stale)
        self.assertTrue(c.right.is_stale)
        self.assertTrue(c.case.is_stale)
        self.assertEqual(80, c.left.level)  # 数值仍在，只是灰

    def test_reset(self):
        c = BatteryCache()
        c.update(BatteryState(80, 70, 60, False, False, False, 4))
        c.reset()
        self.assertIsNone(c.left.level)
        self.assertIsNone(c.case.level)
        self.assertTrue(c.left.is_stale)


class _StubTransport:
    """记录发送内容、不真正连硬件的桩传输，供 Probe 分发测试。"""

    def __init__(self):
        self.sent = []
        self.connected = True

    def connect(self):
        pass

    def send(self, data):
        self.sent.append(data)

    def recv(self, timeout=None):
        return b""

    def close(self):
        pass


class TestProbeDispatch(unittest.TestCase):
    """Probe.on_frame 纯分发逻辑（无需硬件）。"""

    def _probe(self):
        return vp_probe.Probe(transport=_StubTransport(), profile=FAMILY_DEFAULT_V4)

    def test_battery(self):
        p = self._probe()
        fr = Decoder().offer(frame(version=4, vendor=VIVO_VENDOR, command=REPORT_BATTERY,
                                   payload=bytes([0, 80, 70, 60, 0])))[0]
        p.on_frame(fr)
        self.assertTrue(p.outcome.battery)
        self.assertEqual(1, p.outcome.frame_count)
        self.assertEqual(0, len(p.transport.sent))  # 电量帧不应触发应答

    def test_answers_peer_time(self):
        p = self._probe()
        fr = Decoder().offer(frame(version=4, vendor=GAIA_VENDOR, command=PEER_TIME_REQUEST,
                                   payload=b""))[0]
        p.on_frame(fr)
        self.assertEqual(1, len(p.transport.sent))
        # 应答帧应能被解析为 HOST_TIME_RESPONSE
        ack = Decoder().offer(p.transport.sent[0])[0]
        self.assertEqual(HOST_TIME_RESPONSE, ack.command)

    def test_unknown_command(self):
        p = self._probe()
        fr = Decoder().offer(frame(version=3, vendor=VIVO_VENDOR, command=0x9999,
                                   payload=b"deadbeef"))[0]
        p.on_frame(fr)
        self.assertIn(0x9999, p.outcome.unknown_commands)
        self.assertEqual(1, p.outcome.frame_count)

    def test_multi_connect(self):
        p = self._probe()
        # 最小有效多连接上报：status=0, count=1, 设备 MAC + 3 unknown + state + nameLen
        raw = hx("ff 03 00 0d 00 1b 82 49 00 01 11 22 33 44 55 66 00 00 00 01 00")
        fr = Decoder().offer(raw)[0]
        p.on_frame(fr)
        self.assertTrue(p.outcome.multi_connect)
        self.assertEqual(1, p.outcome.frame_count)


if __name__ == "__main__":
    unittest.main(verbosity=2)
