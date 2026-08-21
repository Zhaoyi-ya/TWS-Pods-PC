# -*- coding: utf-8 -*-
"""
小米（Xiaomi / Redmi）TWS 私有控制通道 —— BLE 认证算法复刻（仅小米）

源：libxm_bluetooth.so (arm64) 逆向，核心函数 ``function_E21`` = JNI
``getEncryptedAuthCheckData``。调用层（挑战-应答流程、0x01 前缀帧格式）来自
第三方开源客户端 MiBudsClient / LineageOS 移植版的 Kotlin 源码整理，
**非小米官方 App**（详见 PROTOCOL.md「来源与可信度」）。

与其他三个品牌不同：小米的私有通道是 **BLE GATT**（非经典蓝牙 RFCOMM/SPP），
且连接后必须先通过一次**挑战-应答认证**才能进入控制通道::

    手机  -> 耳机:  0x01 ‖ random(16B)          # 挑战
    耳机  -> 手机:  0x01 ‖ realCode(16B)        # 应答
    realCode = get_encrypted_auth_check_data(random)

第三方客户端从未调用 ``setLinkKey``，因此算法 CTX 恒等于 .so 内置的默认
linkKey 常量（无密钥协商）。本文件把它原样复刻为纯 Python。

算法三层结构（对 .so 逐指令逆向，Unicorn oracle 36 组真值逐字节验证）：
  function_E21 : OUT 初始化(=CTX 模式) -> sub_1630(密钥扩展) -> sub_176c(轮函数)
  sub_1630     : 16B 挑战(末字节 ^6) 扩展成 17 轮子密钥(272B)
  sub_176c     : 8 轮(MIX 线性层 + T1/T2 代换 + 按 0x9999 位掩码选 ADD/XOR
                 的密钥混合) + 用第 17 子密钥的终混

数据表 SBOX / T1 / T2（各 256B）与默认 linkKey 均从 .so 按 file offset
提取后内嵌于此（0x970 / 0xa70 / 0xb70 / 0x26b0），本文件不依赖 .so 存在。
"""

from __future__ import annotations

import os
from typing import List, Optional, Tuple

# =====================================================================
# 认证帧格式（BLE GATT 写特征上的应用层负载）
# =====================================================================

AUTH_OP_REQUEST = 0x01       # 手机 -> 耳机：挑战
AUTH_OP_RESPONSE = 0x01      # 耳机 -> 手机：应答（同为 0x01，按方向区分）
AUTH_PAYLOAD_LEN = 16        # 挑战 / 应答码均为 16 字节


# =====================================================================
# .so 内嵌数据表（file offset：SBOX=0x970 T1=0xa70 T2=0xb70 linkKey=0x26b0）
# =====================================================================

SBOX_HEX = (
    "64ac285ac9b337c50a10b7a3bab197463d05dc666ef69af80d589567c6aaabec"
    "a0689b96d4ebbf434936e96a89d8c38a946399bc7bbec122bb5c71d51f92575d"
    "8f44411d51e64017fbfd193234b8612aca236fda39f7a2017fd631e7de8004dd"
    "2c5982afa8e00fcda1123e30d11cd03a33722e4f9002130675ce87c2efb2ad7d"
    "3815e1529f7a6c2f27c4e281a9cf8dc0d7dfff6076148c5e5509e408c74220fc"
    "d25091d94c629ee8b9a6f91a00210bfa359c4e4b6948cb0ec8a45bea8407b418"
    "f4ae6bdba7cc3f8b4a0c3c25e5544d4583ed11f0b05393f27426b59d6d7cf32d"
    "f156247e471b86bd708e1e3b731603b6ac285ac9b337c50a10b7a3bab1974688"
)
T1_HEX = (
    "012de293be4515ae780387a4b838cf3f08670994eb26a86bbd18341bbbbf72f7"
    "4035489c512f3b55e3c09fd8d3f38db1ffa73edc8677d7a611fbf4ba92916483"
    "f133efda2cb5b22b88d199cb8c841d14819771ca5fa38b573c82c4525c1ce8a0"
    "04b4854af61354b6df0c1a8edee039fc209b244ea9989eabf260d06ceafac7d9"
    "00d41f6e43bcec5389fe7a5d49c932c2f99af86d16db599644e9cde646428f0a"
    "c1ccb965b0d2c6ac1e4162292e0e7450025ac3257b8a2a5bf0060d476f709d7e"
    "10ce1227d54c4fd679306836757de4ed806a9037a25e76aac57f3dafa5e51961"
    "fd4d7cb70beead4b22f5e7732321c805e166ddb3586963560fa1319517073a28"
)
T2_HEX = (
    "8000b00960efb9fd10129fe469baadf8c038c2654f0694fc19de6a1b5d4ea882"
    "70ede8ec72b315c3ffabb6474401ac25c9fa8e411a21cbd30d6efe2658da320f"
    "20a99d8498059cbb228c63e7c5e173c6af245b876627f757f496b1b75c8bd554"
    "79dfaaf63ea3f111caf5d1177b9383bcbd521eebaeccd63508c88ab4e2cdbfd9"
    "d050593f4d62340a4888b5564c2e6b9ed23d3c0313fb9751754a917123be762a"
    "5ff9d4550bdc37311674d777a7e607dba42f46f3614567e30ca23b1c8518041d"
    "29a08fb25ad8a67eee8d534ba19ac10e7a49a52c81c4c7362b7f439533f26c68"
    "6df00228cedd9bea5e997c1486cfe542b840782d3ae9641f92907d396fe08930"
)
# 默认 linkKey（CTX 常量）：setLinkKey 从未被第三方客户端调用，恒为此值
LINKKEY_DEFAULT_HEX = "06775f87918dd423005df1d8cf0c142b"

SBOX = bytes.fromhex(SBOX_HEX)
T1 = bytes.fromhex(T1_HEX)
T2 = bytes.fromhex(T2_HEX)
LINKKEY_DEFAULT = bytes.fromhex(LINKKEY_DEFAULT_HEX)


# =====================================================================
# 认证帧编解码
# =====================================================================

def hexlify(data: bytes) -> str:
    return " ".join(f"{b:02x}" for b in data)


def build_auth_request(random16: bytes) -> bytes:
    """手机侧：构造挑战帧 ``0x01 ‖ random(16B)``。"""
    if len(random16) != AUTH_PAYLOAD_LEN:
        raise ValueError("challenge must be 16 bytes")
    return bytes([AUTH_OP_REQUEST]) + bytes(random16)


def parse_auth_frame(data: bytes) -> Optional[Tuple[int, bytes]]:
    """解析一帧认证负载，返回 (op, payload)；非认证帧返回 None。"""
    if not data or len(data) != 1 + AUTH_PAYLOAD_LEN:
        return None
    return data[0], bytes(data[1:])


def expected_auth_response(random16: bytes) -> bytes:
    """手机侧：算出耳机**应当**回的应答码 ``0x01 ‖ realCode``。"""
    return bytes([AUTH_OP_RESPONSE]) + get_encrypted_auth_check_data(random16)


def verify_auth_response(random16: bytes, response: bytes) -> bool:
    """校验耳机回包：帧格式合法且 realCode 与本地计算一致。"""
    parsed = parse_auth_frame(response)
    if parsed is None:
        return False
    op, payload = parsed
    if op != AUTH_OP_RESPONSE:
        return False
    return payload == get_encrypted_auth_check_data(random16)


# =====================================================================
# 认证算法（libxm_bluetooth.so function_E21 忠实复刻，mod-256 算术）
# =====================================================================

def _rol8(x: int, n: int) -> int:
    x &= 0xFF
    n &= 7
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _sel(j: int) -> bool:
    """每个字节 j 的 ADD/XOR 选择位：``(1 << j) & 0x9999`` 是否置位。"""
    return ((1 << j) & 0x9999) != 0


def key_schedule(inp16: bytes) -> List[bytes]:
    """sub_1630：16B 输入（挑战末字节已 ^6）扩展成 17 个 16B 子密钥。

    rk[0] = 输入原样；每轮：
      cur = ROL8(cur, 3)；parity = XOR(cur)
      buf[0..15] = ROL8(cur[i], 3)；buf[16] = ROL8(parity, 3)
      rk[r+1][j] = (SBOX[15 + 16r - j] + buf[(r+1+j) mod 17]) mod 256
    """
    rk: List[bytes] = [bytes(inp16)]
    cur = list(inp16)
    buf = [0] * 17
    for r in range(16):
        parity = 0
        for b in cur:
            parity ^= b
        for i in range(16):
            buf[i] = _rol8(cur[i], 3)
        buf[16] = _rol8(parity, 3)
        nxt = bytearray(16)
        for j in range(16):
            sbox_idx = 15 + 16 * r - j          # 恒在 [0, 255]
            buf_idx = (r + 1 + j) % 17
            nxt[j] = (SBOX[sbox_idx] + buf[buf_idx]) & 0xFF
        rk.append(bytes(nxt))
        cur = [_rol8(c, 3) for c in cur]
    return rk


def mix(s: List[int]) -> List[int]:
    """sub_176c 内 MIX 线性层（忠实寄存器流 0x17c8..0x1954，成对 2:1 折叠）。"""
    s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15 = s
    w16 = s0
    w17 = s1
    w3 = s2
    w4 = s3
    w5 = s4
    w7 = (w17 + 2 * w16) & 0xFF            # s1 + 2*s0
    w6 = s5
    w16 = (w17 + w16) & 0xFF                # s1 + s0
    w19 = s6
    w20 = (w4 + 2 * w3) & 0xFF              # s3 + 2*s2
    w17 = s7
    w3 = (w4 + w3) & 0xFF                   # s3 + s2
    w21 = s8
    w22 = (w6 + 2 * w5) & 0xFF              # s5 + 2*s4
    w4 = s9
    w5 = (w6 + w5) & 0xFF                   # s5 + s4
    w23 = s10
    w24 = (w17 + 2 * w19) & 0xFF            # s7 + 2*s6
    w6 = s11
    w17 = (w17 + w19) & 0xFF                # s7 + s6
    w25 = s12
    w26 = (w4 + 2 * w21) & 0xFF             # s9 + 2*s8
    w19 = s13
    w4 = (w4 + w21) & 0xFF                  # s9 + s8
    w27 = s14
    w28 = (w6 + 2 * w23) & 0xFF             # s11 + 2*s10
    w21 = s15
    w6 = (w6 + w23) & 0xFF                  # s11 + s10
    w23 = (w19 + 2 * w25) & 0xFF            # s13 + 2*s12
    w19 = (w19 + w25) & 0xFF                # s13 + s12
    w25 = (w21 + 2 * w27) & 0xFF            # s15 + 2*s14
    w21 = (w21 + w27) & 0xFF                # s15 + s14
    w27 = (w6 + 2 * w26) & 0xFF             # (s11+s10) + 2*(s9+s8)
    w6 = (w6 + w26) & 0xFF                  # (s11+s10) + (s9+s8)
    w26 = (w21 + 2 * w23) & 0xFF            # (s15+s14) + 2*(s13+s12)
    w21 = (w21 + w23) & 0xFF                # (s15+s14) + (s13+s12)
    w23 = (w16 + 2 * w20) & 0xFF            # (s1+s0) + 2*(s3+s2)
    w16 = (w20 + w16) & 0xFF                # (s3+s2) + (s1+s0)
    w20 = (w5 + 2 * w24) & 0xFF             # (s5+s4) + 2*(s7+s6)
    w5 = (w24 + w5) & 0xFF                  # (s7+s6) + (s5+s4)
    w24 = (w4 + 2 * w28) & 0xFF             # (s9+s8) + 2*(s11+s10)
    w4 = (w28 + w4) & 0xFF                  # (s11+s10) + (s9+s8)
    w28 = (w19 + 2 * w25) & 0xFF            # (s13+s12) + 2*(s15+s14)
    w19 = (w25 + w19) & 0xFF                # (s15+s14) + (s13+s12)
    w25 = (w17 + 2 * w7) & 0xFF             # (s7+s6) + 2*(s1+2s0)
    w17 = (w17 + w7) & 0xFF                 # (s7+s6) + (s1+2s0)
    w7 = (w3 + 2 * w22) & 0xFF              # (s3+s2) + 2*(s5+2s4)
    w3 = (w22 + w3) & 0xFF                  # (s5+2s4) + (s3+s2)
    w22 = (w19 + 2 * w24) & 0xFF            # 上半区折叠
    w19 = (w19 + w24) & 0xFF
    w24 = (w3 + 2 * w25) & 0xFF
    w3 = (w25 + w3) & 0xFF
    w25 = (w16 + 2 * w20) & 0xFF
    w16 = (w20 + w16) & 0xFF
    w20 = (w4 + 2 * w28) & 0xFF
    w4 = (w28 + w4) & 0xFF
    w28 = (w17 + 2 * w7) & 0xFF
    w17 = (w17 + w7) & 0xFF
    w30 = (w20 + w17) & 0xFF
    w17 = (w17 + 2 * w20) & 0xFF
    w7 = (w5 + 2 * w27) & 0xFF
    w5 = (w27 + w5) & 0xFF
    w27 = (w21 + 2 * w23) & 0xFF
    w21 = (w21 + w23) & 0xFF
    sp0 = w17
    w17 = (w19 + w24) & 0xFF
    w23 = (w26 + w6) & 0xFF
    w19 = (w19 + 2 * w24) & 0xFF
    w20 = (w21 + w7) & 0xFF
    w7 = (w21 + 2 * w7) & 0xFF
    sp5 = w17
    w17 = (w23 + 2 * w25) & 0xFF
    sp4 = w19
    w19 = (w4 + w28) & 0xFF
    w4 = (w4 + 2 * w28) & 0xFF
    sp2 = w7
    sp6 = w17
    w17 = (w27 + w5) & 0xFF
    w7 = (w23 + w25) & 0xFF
    w5 = (w5 + 2 * w27) & 0xFF
    sp8 = w4
    w4 = (w22 + w16) & 0xFF
    w16 = (w16 + 2 * w22) & 0xFF
    sp11 = w17
    w17 = (w6 + 2 * w26) & 0xFF
    sp1 = w30
    sp13 = w4
    w4 = (w17 + w3) & 0xFF
    sp12 = w16
    w16 = (w3 + 2 * w17) & 0xFF
    sp3 = w20
    sp7 = w7
    sp9 = w19
    sp10 = w5
    sp15 = w4
    sp14 = w16
    return [sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7, sp8, sp9, sp10, sp11, sp12, sp13, sp14, sp15]


# T1 作用于字节 {0,3,4,7,8,11,12,15}；T2 作用于字节 {1,2,5,6,9,10,13,14}
_T1_IDX = frozenset({0, 3, 4, 7, 8, 11, 12, 15})
_T2_IDX = frozenset({1, 2, 5, 6, 9, 10, 13, 14})


def subst(x: List[int]) -> List[int]:
    """代换层（0x19fc..0x1ac0）：奇偶字节分别过 T1 / T2。"""
    out = x[:]
    for i in range(16):
        out[i] = T1[x[i]] if i in _T1_IDX else T2[x[i]]
    return out


def _km_common(x: List[int], key: bytes) -> List[int]:
    """key-mix-1 / 终混：位清 -> ADD，位置 -> XOR（0x9999 掩码）。"""
    out = x[:]
    for j in range(16):
        if _sel(j):
            out[j] ^= key[j]
        else:
            out[j] = (out[j] + key[j]) & 0xFF
    return out


def _km_special(x: List[int], backup: List[int]) -> List[int]:
    """round==2 专用：用原始状态备份做相同 ADD/XOR 选择。"""
    out = x[:]
    for j in range(16):
        if _sel(j):
            out[j] ^= backup[j]
        else:
            out[j] = (out[j] + backup[j]) & 0xFF
    return out


def _km2(x: List[int], key: bytes) -> List[int]:
    """key-mix-2：位清 -> XOR，位置 -> ADD（与 key-mix-1 互补）。"""
    out = x[:]
    for j in range(16):
        if _sel(j):
            out[j] = (out[j] + key[j]) & 0xFF
        else:
            out[j] ^= key[j]
    return out


def round_func(state: List[int], rk: List[bytes]) -> bytes:
    """sub_176c：8 轮 (key-mix-1 [round2 用 special] -> subst -> key-mix-2
    -> mix)，最后用 rk[16] 终混。"""
    x = list(state)
    backup = x[:]                       # x10 = sp，原始状态备份，全程不变
    for r in range(8):
        if r == 2:
            x = _km_special(x, backup)  # round 2 先用原始状态混合
        x = _km_common(x, rk[2 * r])    # key-mix-1：子密钥 A = rk[2r]
        x = subst(x)                    # T1/T2 代换
        x = _km2(x, rk[2 * r + 1])      # key-mix-2：子密钥 B = rk[2r+1]
        x = mix(x)                      # MIX 线性层
    x = _km_common(x, rk[16])           # 终混：第 17 子密钥
    return bytes(x)


def get_encrypted_auth_check_data(inp16: bytes, ctx: Optional[bytes] = None) -> bytes:
    """function_E21 = JNI ``getEncryptedAuthCheckData``。

    ``inp16``：16B 挑战（手机侧 ``getRandomAuthCheckData`` 产物）。
    ``ctx``：16B 链路密钥，默认 .so 内置 linkKey（第三方客户端恒为此值）。
    返回 16B 应答码 realCode。
    """
    if ctx is None:
        ctx = LINKKEY_DEFAULT
    if len(inp16) != 16 or len(ctx) != 16:
        raise ValueError("inp16/ctx must be 16 bytes")
    # OUT 初始化 = CTX[0:6] ++ CTX[0:6] ++ CTX[0:4]
    out = list(ctx[0:6]) + list(ctx[0:6]) + list(ctx[0:4])
    # 密钥扩展输入：挑战末字节 ^6
    ks_inp = bytearray(inp16)
    ks_inp[15] ^= 6
    rk = key_schedule(bytes(ks_inp))
    return round_func(out, rk)


def get_random_auth_check_data() -> bytes:
    """手机侧挑战生成（对应 JNI ``getRandomAuthCheckData``，标准库实现）。"""
    return os.urandom(16)


# ---------------------------------------------------------------- 自检
if __name__ == "__main__":
    gt_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ground_truth.json")
    import json

    with open(gt_path, "r", encoding="utf-8") as f:
        gt = json.load(f)
    ok = 0
    fail = []
    for inp_hex, exp_hex in gt:
        got = get_encrypted_auth_check_data(bytes.fromhex(inp_hex)).hex()
        if got == exp_hex:
            ok += 1
        else:
            fail.append((inp_hex, exp_hex, got))
    print(f"PASS {ok}/{len(gt)}")
    for inp_hex, exp_hex, got in fail:
        print(f"FAIL in={inp_hex} exp={exp_hex} got={got}")
