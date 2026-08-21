# Xiaomi / Redmi TWS —— BLE 认证协议逆向记录

> 对象：小米系 TWS 耳机（Xiaomi Buds / Redmi Buds 系列）连接时的**设备端验证（认证）**过程。
> 密码学核心已完整逆向并**字节级验证**（36/36 向量，双语言互证）。
> 认证之后的控制命令（电量 / 降噪 / 手势）**尚未逆向**，见文末「已知边界」。

## 1. 来源与可信度

| 内容 | 来源 | 可信度 |
|---|---|---|
| 认证算法（`getEncryptedAuthCheckData`） | `libxm_bluetooth.so`（arm64 ELF）静态反汇编 + Unicorn 模拟执行 | **高**：小米自编译的真二进制，复刻与其逐字节一致 |
| 挑战-应答流程、`0x01` 前缀帧格式 | 第三方开源客户端（MiBudsClient / LineageOS 移植版）Kotlin 源码 | 中：是**第三方对调用方式的整理**，非小米官方 App 行为 |
| 数据表 SBOX / T1 / T2 / 默认 linkKey | `.so` 内嵌数据（file offset 0x970 / 0xa70 / 0xb70 / 0x26b0） | **高**：直接从真二进制提取 |

注意：参考仓库里的 Kotlin「SDK」与 app 都是第三方逆向整理的产物；
`libxm_bluetooth.so` 本体才是小米闭源原厂库。本目录复刻的是**这个真二进制**的行为。

## 2. 认证协议（挑战-应答）

小米耳机走 **BLE GATT**（非经典蓝牙 RFCOMM/SPP）。连接后、进入控制通道前，
手机必须先通过一次认证：

```
手机 -> 耳机:  0x01 ‖ random(16B)     # 挑战，random = getRandomAuthCheckData()
耳机 -> 手机:  0x01 ‖ realCode(16B)   # 应答
realCode = getEncryptedAuthCheckData(random)
```

手机侧本地算出期望 `realCode`，与耳机回包逐字节比对；一致即认证通过。

**关键事实**：第三方客户端从未调用 `setLinkKey`，因此算法里的 CTX 恒等于
`.so` 内置的**默认 linkKey 常量**，不存在动态密钥协商——复刻这一个函数即可：

```
默认 linkKey = 06 77 5f 87 91 8d d4 23 00 5d f1 d8 cf 0c 14 2b
```

（隐患：若小米官方 App 实际调用了 `setLinkKey` 下发设备相关密钥，则本复刻
只匹配「第三方客户端流程」。对兼容开源生态的目标而言通常足够，但需知情。）

## 3. 算法结构（function_E21）

自定义 16 字节分组密码，三层：

```
function_E21(CTX=默认linkKey, INP=挑战)
  ├─ OUT 初始化 = CTX[0:6] ‖ CTX[0:6] ‖ CTX[0:4]        # 16B
  ├─ sub_1630(密钥扩展)：挑战末字节 ^6 → 17 个 16B 子密钥
  └─ sub_176c(轮函数)：
       8 轮 {
         key-mix-1  (rk[2r]，round==2 时先与原始状态备份混合)
         subst      (T1/T2 代换，奇偶字节分表)
         key-mix-2  (rk[2r+1])
         mix        (线性层)
       }
       终混 (rk[16])
```

要点：

- **密钥扩展 sub_1630**：`cur = ROL8(cur, 3)` 逐轮旋转，`buf = ROL8(cur,3)` 追加
  `ROL8(XOR奇偶, 3)` 成 17B；`rk[r+1][j] = SBOX[15+16r−j] + buf[(r+1+j) mod 17] (mod 256)`。
  `rk[0]` = 挑战原样（末字节已 ^6）。
- **代换层**：字节 {0,3,4,7,8,11,12,15} 过 T1，{1,2,5,6,9,10,13,14} 过 T2。
- **密钥混合按 `0x9999` 位掩码选算术**：`sel(j) = ((1<<j) & 0x9999) != 0`。
  key-mix-1 / 终混：sel 位 -> XOR，非 sel 位 -> ADD；key-mix-2 恰好互补。
- **MIX 线性层**：成对 2:1 折叠的模 256 线性变换（`w = a + 2b` / `w = a + b` 交叉），
  实现见 `xiaomi_protocol.mix()`（忠实寄存器流 0x17c8..0x1954）。

三张 256B 数据表与 linkKey 已内嵌于 `xiaomi_protocol.py`（从 `.so` 按 file
offset 提取），本目录**不依赖 `.so` 文件存在**。

## 4. 验证方法与结论

方法：两条腿走路，缺一不可。

1. **静态反汇编**（capstone）：`function_E21`(0x14a0) / `sub_1630`(0x1630) /
   `sub_176c`(0x176c) 全量反汇编，**读出**算法结构（上文即来源于此）。
2. **Unicorn oracle**：把真 `.so` 在 Unicorn 里跑起来，喂 36 组输入取输出
   （3 边界 + 3 线性 + 30 随机），存为 `ground_truth.json`。

然后把复刻（Python）与 oracle 逐字节对拍：

```
$ python xiaomi_protocol.py
PASS 36/36

$ python test_xiaomi.py
Ran 21 tests ... OK    # 含全部 36 组真值对拍
```

同算法的 C# 版（`XiaomiAuth.cs`）同样 36/36 通过（.NET 10 实编实跑），
双语言互证排除单语言实现踩坑。首组向量：

```
in  = 00000000000000000000000000000000
out = d7aa553b54d77bb0c9db70fcc959a405
```

## 5. 传输层与已知限制

- **Windows 真实 BLE GATT 未实现**：WinSock（ws2_32）不暴露 BLE GATT 客户端，
  零依赖方案不可行；需 WinRT `BluetoothLEDevice`（Python `winrt` 包或宿主语言）。
  认证协议层（`xiaomi_protocol.py`）与传输无关，接上任意 GATT 通道即可复用。
- `SimulatedTransport` 用**同一套算法**模拟耳机侧应答，可离线演示完整认证
  管线（含认证失败分支）；`list_paired_devices()` 仍可枚举已配对蓝牙（含 BLE）。
- **认证之后的控制协议未逆向**：电量 / 降噪 / 手势命令（走同一 GATT 通道的
  自定义协议）不在本次范围内。会话状态机认证通过即停在 PUBLISHED。
- 同一 `.so` 里还有一对 `getRandomAuthData` / `getEncryptedAuthData`，
  本认证流程未用到，未逆向。

## 6. 文件清单

| 文件 | 说明 |
|---|---|
| `xiaomi_protocol.py` | 认证算法复刻 + 帧编解码（核心交付物，零依赖） |
| `xiaomi_models.py` | 家族 / 型号识别 |
| `transport.py` | 模拟传输（耳机侧同算法应答）+ 注册表枚举 + BLE 占位 |
| `session.py` | 认证状态机 |
| `app.py` | Tkinter 看板（模拟设备完整认证演示） |
| `test_xiaomi.py` | 21 项单测（含 36 组真值对拍） |
| `ground_truth.json` | Unicorn oracle 真值（36 组，对拍基准） |
