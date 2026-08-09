#!/usr/bin/env python3
"""vivo TWS 协议探测工具。

移植自 FxRayHughes/vivopods-mac 的 ``VivoProbe/main.swift``。
在写 GUI 之前，先用真机确认哪些命令真的有回包——协议是逆向来的，不同代际
（Air3 Pro / TWS 3e / TWS 5）的命令族与帧格式都不同，必须实测才能当真。

用法::

    python probe.py [选项]
      -t, --seconds N     运行时长（秒，默认 25）
      -n, --name NAME     只连指定名称的设备
      -p, --profile P     wire profile: v4(默认) | air3 | tws3e
          --set-noise M   实测降噪设置: anc | off | transparency
          --raw HEX       额外发送一帧原始 content（如 001B0207），可重复
          --gatt           GATT 裸帧模式（去掉 FF 头；用于 BLE 通道，需 BLE 传输层）
      -v, --verbose       打印原始收发字节
      -s, --simulate      用内置模拟设备离线演示（无需硬件）
      -h, --help          显示帮助

默认通道为 Windows RFCOMM（``WinSockRfcommTransport``，纯 ctypes，无第三方依赖）。
真机要求：耳机已在 Windows 配对（设置 → 蓝牙 → 已配对）。

本模块可被 ``test_vivo.py`` 直接 import，``Probe.on_frame`` 为纯函数式分发，
不依赖硬件，方便回归测试。
"""

from __future__ import annotations

import argparse
import sys
import threading
import time
from typing import List, Optional

from vivo_protocol import (
    AIR3_PRO_CAPTURED,
    FAMILY_DEFAULT_V4,
    HANDSHAKE,
    TWS_3E_V3,
    HOST_TIME_RESPONSE,
    NoiseMode,
    PEER_TIME_REQUEST,
    QUERY_BATTERY,
    QUERY_MULTI_CONNECT,
    QUERY_NOISE_MODE,
    REPORT_MULTI_CONNECT,
    TELEMETRY_REPORT,
    VIVO_VENDOR,
    Decoder,
    Frame,
    NoiseState,
    frame,
    handshake,
    parse_battery_state,
    parse_handshake_state,
    parse_multi_connect_state,
    parse_noise_state,
    parse_telemetry_json,
    query_battery,
    query_multi_connect,
    query_noise_mode,
    respond_peer_time,
    set_noise_mode,
)


class Outcome:
    """记录每类命令是否收到过回包，最后给结论。"""

    def __init__(self) -> None:
        self.handshake = False
        self.battery = False
        self.noise = False
        self.multi_connect = False
        self.frame_count = 0
        self.unknown_commands = set()


class Probe:
    """协议探测器。``on_frame`` 为纯分发逻辑（可测）；``run`` 负责连接与收发。"""

    def __init__(
        self,
        transport,
        profile: Profile,
        verbose: bool = False,
        set_noise: Optional[NoiseMode] = None,
        raw_hex: Optional[List[str]] = None,
        gatt: bool = False,
    ) -> None:
        self.transport = transport
        self.profile = profile
        self.verbose = verbose
        self.set_noise = set_noise
        self.raw_hex = raw_hex or []
        self.gatt = gatt
        self.outcome = Outcome()
        self.decoder = Decoder()
        self._stop = threading.Event()

    # ---- 收到一帧的分发逻辑（纯函数，测试直接调用）----
    def on_frame(self, fr: Frame) -> None:
        self.outcome.frame_count += 1

        # 1) 耳机主动索要手机时间 → 必须应答，否则它可能不继续交互
        if fr.command == PEER_TIME_REQUEST:
            print(f"[probe] ◀ 耳机索要手机时间 (0x8509) → 应答 0x{HOST_TIME_RESPONSE:04X}")
            reply = respond_peer_time()  # 完整 GAIA 帧（含 FF 头）
            if self.gatt:
                # GATT：去掉 FF/ver/flags/len 四字节头，只发 vendor+cmd+payload
                self.transport.send(reply[4:])
            else:
                self.transport.send(reply)
            return

        # 2) 已知结构化状态
        hs = parse_handshake_state(fr)
        if hs is not None:
            self.outcome.handshake = True
            print(f"[probe] ◀ 握手响应：{'接受' if hs.accepted else '拒绝'}  版本 {hs.version}")
            return

        bs = parse_battery_state(fr)
        if bs is not None:
            self.outcome.battery = True
            fmt = lambda v: f"{v}%" if v is not None else "—"
            print(
                f"[probe] ◀ 电量：左 {fmt(bs.left_percent)}{'⚡' if bs.left_charging else ''}  "
                f"右 {fmt(bs.right_percent)}{'⚡' if bs.right_charging else ''}  "
                f"仓 {fmt(bs.case_percent)}{'⚡' if bs.case_charging else ''}"
            )
            return

        ns = parse_noise_state(fr)
        if ns is not None:
            self.outcome.noise = True
            ack = "（设置确认）" if ns.acknowledged else "（状态上报）"
            print(f"[probe] ◀ 降噪：{ns.mode.name}{ack}  effect={ns.noise_effect}")
            return

        # 3) 多连接设备列表：尾部常带 ASCII 设备名
        if fr.command == REPORT_MULTI_CONNECT:
            self.outcome.multi_connect = True
            print(f"[probe] ◀ 多连接设备列表 (0x{REPORT_MULTI_CONNECT:04X}) len={len(fr.payload)}")
            state = parse_multi_connect_state(fr)
            if state is None:
                print(f"          解析失败，原始 hex: {fr.payload.hex(' ')}")
            else:
                for d in state.devices:
                    print(f"           · {d.name}")
                    print(f"             {d.mac.hex(':')}  {d.describe()}  (状态字节 {d.status:02X})")
            return

        # 4) 埋点上报，吸收即可
        if fr.command == TELEMETRY_REPORT:
            j = parse_telemetry_json(fr)
            snippet = ""
            if j is not None:
                snippet = " " + str(j)[:80]
            print(f"[probe] ◀ 耳机埋点上报 (0x{TELEMETRY_REPORT:04X}){snippet}")
            return

        # 5) 未知命令：原样记录，这是继续逆向的线索
        self.outcome.unknown_commands.add(fr.command)
        print(f"[probe] ◀ 未知帧 cmd=0x{fr.command:04X} len={len(fr.payload)}  {fr.payload.hex(' ')}")

    # ---- 连接后按序发探测命令（每条之间留回包时间）----
    def _sender(self) -> None:
        time.sleep(0.3)
        try:
            self._send("握手 (000A 0300)", handshake())
            time.sleep(1.2)
            self._send("查询电量 (001B 0207)", query_battery())
            time.sleep(1.2)
            self._send("查询降噪 (001B 0230)", query_noise_mode(self.profile))
            time.sleep(1.2)
            self._send("查询多连接设备 (001B 0249)", query_multi_connect())
            if self.set_noise is not None:
                time.sleep(1.2)
                self._send(f"设置降噪={self.set_noise.name} (001B 0130)", set_noise_mode(self.set_noise, self.profile))
                time.sleep(1.2)
                self._send("回读降噪 (001B 0230)", query_noise_mode(self.profile))
            for hx in self.raw_hex:
                raw = bytes.fromhex(hx.replace(" ", ""))
                if raw:
                    time.sleep(1.2)
                    self._send("原始帧", raw)
        except Exception as exc:  # pragma: no cover
            print(f"[probe] 发送线程异常：{exc}")
        finally:
            self._stop.set()

    def _send(self, label: str, data: bytes) -> None:
        if self.gatt:
            # GAIA 帧 = FF ver flags len vendor(2) cmd(2) payload；
            # GATT 裸帧 = vendor(2) cmd(2) payload，去掉前 4 字节头即可。
            content = data[4:]
            print(f"[probe] ▶ {label}  (GATT) {content.hex(' ')}")
            self.transport.send(content)
        else:
            print(f"[probe] ▶ {label}  {data.hex(' ')}")
            self.transport.send(data)

    def run(self, seconds: float) -> Outcome:
        print("vivo TWS 协议探测")
        print("══" * 29)
        print(f"通道    : {'BLE GATT (裸 content)' if self.gatt else 'RFCOMM (GAIA FF 头)'}")
        print(f"Profile : {self.profile.label}  —  {self.profile.note}")
        print(f"时长    : {seconds} 秒")
        print("──" * 29)

        self.transport.connect()
        sender = threading.Thread(target=self._sender, daemon=True)
        sender.start()

        deadline = time.time() + seconds
        while time.time() < deadline and not self._stop.is_set():
            try:
                data = self.transport.recv(timeout=0.3)
            except Exception as exc:  # pragma: no cover
                print(f"[probe] 接收异常：{exc}")
                break
            if not data:
                continue
            if self.verbose:
                print(f"[probe]   ←  {data.hex(' ')}")
            for fr in self.decoder.offer(data):
                self.on_frame(fr)

        try:
            self.transport.close()
        except Exception:
            pass

        self._report()
        return self.outcome

    def _report(self) -> None:
        o = self.outcome
        mark = lambda ok: "✓ 有回包" if ok else "✗ 无回包"
        print()
        print("══" * 29)
        print("探测结论")
        print("──" * 29)
        print(f"收到帧总数        : {o.frame_count}")
        print(f"握手 0x{HANDSHAKE:04X}       : {mark(o.handshake)}")
        print(f"电量 0x{QUERY_BATTERY:04X}       : {mark(o.battery)}")
        print(f"降噪 0x{QUERY_NOISE_MODE:04X}       : {mark(o.noise)}")
        print(f"多连接 0x{QUERY_MULTI_CONNECT:04X}     : {mark(o.multi_connect)}")
        if o.unknown_commands:
            lst = ", ".join(f"0x{c:04X}" for c in sorted(o.unknown_commands))
            print(f"未知命令（线索）  : {lst}")
        if o.frame_count == 0:
            print("\n一帧都没收到。可能原因：")
            print("  · 该机型在所选通道上不接受这些命令 → 换 --profile 或 --gatt")
            print("  · 耳机需先与电脑建立蓝牙连接（确认已配对且范围内）")
            print("  · 官方 App 正占用该通道 → 先退出官方 App")


# =====================================================================
# CLI
# =====================================================================

_PROFILES = {
    "v4": FAMILY_DEFAULT_V4,
    "air3": AIR3_PRO_CAPTURED,
    "tws3e": TWS_3E_V3,
}


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="probe.py",
        description="vivo TWS 协议探测工具（确认真机上哪些命令有回包）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-t", "--seconds", type=float, default=25, help="运行时长（秒，默认 25）")
    p.add_argument("-n", "--name", help="只连指定名称的设备")
    p.add_argument("-p", "--profile", choices=sorted(_PROFILES), default="v4", help="wire profile: v4(默认) | air3 | tws3e")
    p.add_argument("--set-noise", choices=["anc", "off", "transparency", "trans"], help="实测降噪设置")
    p.add_argument("--raw", action="append", default=[], help="额外发送一帧原始 content（如 001B0207），可重复")
    p.add_argument("--gatt", action="store_true", help="GATT 裸帧模式（用于 BLE 通道）")
    p.add_argument("-v", "--verbose", action="store_true", help="打印原始收发字节")
    p.add_argument("-s", "--simulate", action="store_true", help="用内置模拟设备离线演示")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    # --set-noise 归一化
    noise_map = {"anc": NoiseMode.ANC, "off": NoiseMode.OFF, "transparency": NoiseMode.TRANSPARENCY, "trans": NoiseMode.TRANSPARENCY}
    set_noise = noise_map.get(args.set_noise) if args.set_noise else None

    profile = _PROFILES[args.profile]

    if args.simulate:
        from transport import SimulatedTransport
        # 模拟一台 TWS 3e 风格设备（profile 影响降噪族），便于离线演示
        transport = SimulatedTransport(device_name="vivo TWS 3e", profile=profile)
        print("[probe] 模拟模式：使用内置 SimulatedTransport，无硬件依赖。")
    else:
        from transport import WinSockRfcommTransport, list_paired_devices
        if args.name:
            transport = WinSockRfcommTransport(address="00:00:00:00:00:00", device_name=args.name, profile=profile)
            print(f"[probe] 将连接名称匹配 '{args.name}' 的设备（请在系统蓝牙中确认已配对）。")
        else:
            devices = list_paired_devices(keywords=("vivo", "tws", "ear", " buds", "buds"))
            if not devices:
                print("[probe] 未枚举到已配对的 vivo 设备。请先配对耳机，或用 --name 指定。", file=sys.stderr)
                return 2
            name, mac = devices[0]
            print(f"[probe] 自动选择已配对设备：{name} ({mac})")
            transport = WinSockRfcommTransport(address=mac, device_name=name, profile=profile)

    probe = Probe(
        transport=transport,
        profile=profile,
        verbose=args.verbose,
        set_noise=set_noise,
        raw_hex=args.raw,
        gatt=args.gatt,
    )
    probe.run(args.seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
