# -*- coding: utf-8 -*-
"""
Xiaomi Pods 看板（仅小米 / Redmi）——Tkinter 实现

信息架构与 vivo / Huawei / Moondrop 版一致：设备会话列表 + 每设备卡片
（识别/通道/认证/状态映射）+ 顶部运行时卡片。

连接能力：
- 「连接模拟设备」：SimulatedTransport，离线即可演示**完整认证管线**——
  随机挑战 → 耳机侧同算法应答 → 逐字节校验（卡片上展示挑战/回包/期望值）。
  「连接模拟设备（认证失败）」演示校验拒绝分支。
- 「列出已配对设备」：读注册表枚举已配对蓝牙（小米耳机为 BLE，亦在册）。
- ⚠️ 真实 BLE GATT 连接暂未实现（WinSock 不支持 GATT，见 PROTOCOL.md），
  枚举列表仅供查看，双击会提示限制。

依赖：仅标准库（tkinter）。
"""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import ttk
from typing import Dict, List, Optional, Tuple

from session import EarbudSession, Stage, STAGE_LABELS
from transport import SimulatedTransport, list_paired_devices
from xiaomi_models import is_family_name


# ---- 深色主题配色（与 IDE 深色主题一致）----
BG = "#1b1b1b"
PANEL = "#242424"
PANEL2 = "#2d2d2d"
FG = "#e6e6e6"
MUTED = "#9a9a9a"
ACCENT = "#4f9dff"
GREEN = "#3fb950"
RED = "#f85149"
PURPLE = "#bc8cff"
CHIP_DONE = "#2ea043"
CHIP_TODO = "#3a3a3a"

STAGE_ORDER = [Stage.IDENTIFIED, Stage.CHANNEL, Stage.PROTOCOL, Stage.PUBLISHED]
STAGE_COLOR = {
    Stage.IDENTIFIED: MUTED,
    Stage.CHANNEL: ACCENT,
    Stage.PROTOCOL: PURPLE,
    Stage.PUBLISHED: GREEN,
    Stage.DISCONNECTED: RED,
}


def _mask(addr: str) -> str:
    parts = addr.split(":")
    if len(parts) == 6:
        return f"{parts[0]}:{parts[1]}:{parts[2]}:**:**:**"
    return addr


class SessionCard(ttk.Frame):
    def __init__(self, master, app, session: EarbudSession, transport, kind: str, **kw):
        super().__init__(master, **kw)
        self.app = app
        self.session = session
        self.transport = transport
        self.kind = kind
        self._build()
        self.refresh()

    def _build(self):
        self.configure(style="Card.TFrame")
        head = ttk.Frame(self, style="Card.TFrame")
        head.pack(fill="x", padx=10, pady=(8, 4))
        ttk.Label(head, text=self.session.display_name, style="Title.TLabel").pack(side="left")
        ttk.Label(head, text=_mask(self.session.address), style="Muted.TLabel").pack(side="right")

        sub = ttk.Frame(self, style="Card.TFrame")
        sub.pack(fill="x", padx=10, pady=(0, 4))
        ttk.Label(sub, text=f"通道：{self.kind}", style="Muted.TLabel").pack(side="left")
        ttk.Button(sub, text="重新认证", width=9, command=lambda: self.app.on_refresh(self.session)).pack(side="right", padx=(0, 6))
        ttk.Button(sub, text="断开", width=6, command=lambda: self.app.on_disconnect(self.session)).pack(side="right")

        chips = ttk.Frame(self, style="Card.TFrame")
        chips.pack(fill="x", padx=10, pady=(0, 6))
        self._chip_labels = {}
        for st in STAGE_ORDER:
            lbl = tk.Label(chips, text=STAGE_LABELS[st], font=("Segoe UI", 9), bg=CHIP_TODO, fg=FG, padx=8, pady=2)
            lbl.pack(side="left", padx=(0, 6))
            self._chip_labels[st] = lbl

        # ---- 认证握手详情（挑战 / 回包 / 期望值 / 结论）----
        detail = ttk.Frame(self, style="Card.TFrame")
        detail.pack(fill="x", padx=10, pady=(0, 8))
        self._auth_state = tk.Label(detail, text="未认证", style="Muted.TLabel")
        self._auth_state.pack(fill="x")
        self._auth_detail = tk.Label(detail, text="", style="Muted.TLabel", wraplength=560, justify="left")
        self._auth_detail.pack(fill="x")

    def refresh(self):
        st = self.session.stage
        for s in STAGE_ORDER:
            lbl = self._chip_labels[s]
            lbl.configure(bg=STAGE_COLOR[s] if (st >= s and st != Stage.DISCONNECTED) else CHIP_TODO)

        auth = self.session.auth
        if auth is None:
            self._auth_state.configure(text="未认证", foreground=MUTED)
            self._auth_detail.configure(text="")
        elif auth.ok:
            self._auth_state.configure(text="认证通过 ✔（后控制协议未逆向）", foreground=GREEN)
            self._auth_detail.configure(
                text=f"挑战  {auth.challenge_hex}\n回包  {auth.response_hex}",
                foreground=FG,
            )
        else:
            self._auth_state.configure(text="认证失败 ✘", foreground=RED)
            self._auth_detail.configure(
                text=f"挑战  {auth.challenge_hex}\n回包  {auth.response_hex}\n期望  {auth.expected_hex}",
                foreground=FG,
            )


class XiaomiPodsApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Xiaomi Pods")
        self.root.geometry("620x600")
        self.style = ttk.Style()
        self.style.theme_use("clam")
        self._configure_style()

        self.sessions: Dict[str, Tuple[EarbudSession, object, str]] = {}
        self.devices: List[Tuple[str, str]] = []

        self._build_ui()
        self.set_status(
            "就绪。「连接模拟设备」离线演示完整认证管线；「列出已配对设备」从系统读取已配对蓝牙地址。"
            "真实 BLE GATT 连接暂未实现（见 PROTOCOL.md）。"
        )

    def _configure_style(self):
        s = self.style
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=PANEL, relief="flat")
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Title.TLabel", background=PANEL, foreground=FG, font=("Segoe UI", 11, "bold"))
        s.configure("Muted.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 9))
        s.configure("TButton", background=PANEL2, foreground=FG, font=("Segoe UI", 9))

    def _build_ui(self):
        top = ttk.Frame(self.root, style="TFrame")
        top.pack(fill="x", padx=10, pady=8)
        self.runtime = tk.Label(top, text="传输：模拟通道（默认）", bg=PANEL, fg=FG, font=("Segoe UI", 10), padx=10, pady=6, anchor="w")
        self.runtime.pack(fill="x")

        bar = ttk.Frame(self.root, style="TFrame")
        bar.pack(fill="x", padx=10, pady=(0, 6))
        ttk.Button(bar, text="列出已配对设备", command=self.on_enumerate).pack(side="left", padx=(0, 6))
        self.xiaomi_only = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="仅小米/Redmi", variable=self.xiaomi_only).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="连接模拟设备", command=lambda: self.on_connect_sim(broken=False)).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="连接模拟设备（认证失败）", command=lambda: self.on_connect_sim(broken=True)).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="断开全部", command=self.on_disconnect_all).pack(side="left")

        self.listbox = tk.Listbox(self.root, bg=PANEL, fg=FG, height=4, font=("Segoe UI", 9))
        self.listbox.pack(fill="x", padx=10, pady=(0, 4))
        self.listbox.bind("<Double-1>", self.on_connect_listed)

        canvas = tk.Canvas(self.root, bg=BG, highlightthickness=0)
        scroll = ttk.Scrollbar(self.root, orient="vertical", command=canvas.yview)
        self.cards = ttk.Frame(canvas, style="TFrame")
        self.cards.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=self.cards, anchor="nw")
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True, padx=10, pady=(0, 6))
        scroll.pack(side="right", fill="y", pady=(0, 6))

        self.status = tk.Label(self.root, text="", bg=PANEL2, fg=MUTED, anchor="w", font=("Segoe UI", 9), padx=10, pady=4)
        self.status.pack(fill="x", side="bottom")

    # ---- actions ----

    def set_status(self, msg: str):
        self.status.configure(text=msg)

    def _register(self, session: EarbudSession, transport, kind: str):
        if session.address in self.sessions:
            return
        card = SessionCard(self.cards, self, session, transport, kind, style="Card.TFrame")
        card.pack(fill="x", pady=(0, 8))
        self.sessions[session.address] = (session, transport, kind)
        self._refresh_runtime()

    def on_connect_sim(self, broken: bool):
        addr, name = "AA:BB:CC:00:33:44", "Xiaomi Buds 5 Pro"
        session = EarbudSession(addr, name)
        transport = SimulatedTransport(address=addr, device_name=name, broken=broken)
        transport.connect()
        session.stage = Stage.CHANNEL
        self._run_auth(session, transport)
        self._register(session, transport, "模拟通道")
        if broken:
            self.set_status("已连接模拟设备（回包被篡改，演示认证失败分支）。")
        else:
            self.set_status("已连接模拟设备（Xiaomi Buds 5 Pro）。认证通过即达成当前逆向边界。")

    def on_connect_listed(self, event=None):
        self.set_status(
            "⚠️ 真实 BLE GATT 连接暂未实现：WinSock 不支持 GATT，零依赖方案不可行"
            "（可选路径见 PROTOCOL.md）。认证协议层（xiaomi_protocol.py）可直接复用。"
        )

    def _run_auth(self, session: EarbudSession, transport):
        for cmd in session.initial_read_commands():
            transport.send(cmd)
            resp = transport.recv()
            if resp:
                session.offer(resp)

    def on_refresh(self, session: EarbudSession):
        _, transport, _ = self.sessions.get(session.address, (None, None, None))
        if transport is None:
            return
        self._run_auth(session, transport)
        for widget in self.cards.winfo_children():
            if isinstance(widget, SessionCard) and widget.session is session:
                widget.refresh()
        verdict = "通过" if (session.auth and session.auth.ok) else "失败"
        self.set_status(f"已重新认证：{session.display_name} → {verdict}（每次使用新随机挑战）")

    def on_disconnect(self, session: EarbudSession):
        _, transport, _ = self.sessions.get(session.address, (None, None, None))
        if transport is not None:
            transport.close()
        session.stage = Stage.DISCONNECTED
        for widget in self.cards.winfo_children():
            if isinstance(widget, SessionCard) and widget.session is session:
                widget.refresh()
                widget.destroy()
        self.sessions.pop(session.address, None)
        self._refresh_runtime()
        self.set_status(f"已断开：{session.display_name}")

    def on_disconnect_all(self):
        for addr, (session, transport, _) in list(self.sessions.items()):
            transport.close()
            session.stage = Stage.DISCONNECTED
            for widget in self.cards.winfo_children():
                if isinstance(widget, SessionCard) and widget.session is session:
                    widget.destroy()
        self.sessions.clear()
        self._refresh_runtime()
        self.set_status("已断开全部会话。")

    def on_enumerate(self):
        self.set_status("正在从系统注册表读取已配对蓝牙设备…")
        self.listbox.delete(0, tk.END)
        threading.Thread(target=self._enum_thread, daemon=True).start()

    def _enum_thread(self):
        all_found = list_paired_devices()
        if self.xiaomi_only.get():
            found = [(n, m) for n, m in all_found if is_family_name(n)]
        else:
            found = all_found
        note = ""
        if self.xiaomi_only.get() and not found and all_found:
            found = all_found
            note = "（型号名未命中小米关键词，已显示全部已配对设备）"
        self.devices = found
        self.root.after(0, self._update_device_list, found, note)

    def _update_device_list(self, found: List[Tuple[str, str]], note: str = ""):
        self.listbox.delete(0, tk.END)
        if not found:
            hint = (
                "未发现任何已配对设备。"
                + ("（取消「仅小米/Redmi」可看全部；或先在 Windows 设置里配对耳机）"
                   if self.xiaomi_only.get() else "（先在 Windows 设置里配对耳机）")
            )
            self.listbox.insert(tk.END, hint)
            self.set_status("枚举完成：未找到已配对的蓝牙设备。仍可用「连接模拟设备」。")
            return
        for name, mac in found:
            self.listbox.insert(tk.END, f"{name}  ·  {mac}")
        msg = f"枚举完成：发现 {len(found)} 台已配对设备（真实 BLE 连接暂未实现，双击查看说明）。"
        if note:
            msg += note
        self.set_status(msg)

    def _refresh_runtime(self):
        n = len(self.sessions)
        real = sum(1 for _, _, k in self.sessions.values() if k != "模拟通道")
        self.runtime.configure(text=f"活动会话：{n}（真实连接：{real}）")


def main():
    root = tk.Tk()
    XiaomiPodsApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
