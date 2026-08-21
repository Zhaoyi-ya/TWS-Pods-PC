# Xiaomi / Redmi TWS —— MMA 协议逆向记录

> 对象：小米系 TWS 耳机（Xiaomi Buds / Redmi Buds 系列）的私有控制协议 **MMA**。
> 覆盖：传输通道（经典蓝牙 RFCOMM）→ MMA 帧格式 → 认证（挑战-应答，自定义分组密码，
> **36/36 字节级验证**）→ 控制命令（电量查询、配置项读写、降噪模式）。
> 代码实现：`xiaomi_protocol.py`（协议层）+ `transport.py`（真实 RFCOMM）+ `session.py`（状态机）。

## 1. 来源与可信度

| 内容 | 来源 | 可信度 |
|---|---|---|
| 认证算法（`getEncryptedAuthCheckData`） | `libxm_bluetooth.so`（arm64 ELF）静态反汇编 + Unicorn 模拟执行 | **高**：小米自编译的真二进制，复刻与其逐字节一致 |
| MMA 帧格式、操作码、配置项 ID、电量/降噪 data 布局 | LineageOS XiaomiTWS 移植版 `mma/` Kotlin 源码 | 高：由小米手表/耳机配套 App 逆向整理，字节级常量齐全 |
| RFCOMM 端口 6 直连、实测帧（电量请求/低延迟模板） | MiBudsClient（Python/Flet，Redmi Buds 6 Play 实测） | **高**：真机抓包可用的硬编码帧 |
| 数据表 SBOX / T1 / T2 / 默认 linkKey | `.so` 内嵌数据（file offset 0x970 / 0xa70 / 0xb70 / 0x26b0） | **高**：直接从真二进制提取 |

注意：参考仓库里的 Kotlin「SDK」与 MiBudsClient 均为第三方逆向整理的产物；
`libxm_bluetooth.so` 本体才是小米闭源原厂库，认证算法复刻的是**这个真二进制**的行为。

## 2. 传输层：经典蓝牙 RFCOMM（不是 BLE GATT）

小米耳机的控制通道跑在**经典蓝牙 RFCOMM (SPP)** 上：

- 快连服务 UUID：`0000FD2D-0000-1000-8000-00805F9B34FB`
- 小爱服务 UUID：`00001101-0000-1000-8000-008584D01810`
- **实测兜底**：MiBudsClient 在 Redmi Buds 6 Play 上不查 SDP、**直接连 RFCOMM 端口 6** 可用。

Windows 实现走 WinSock2（`ws2_32.dll`）：`AF_BTH=32`、`BTHPROTO_RFCOMM=3`、
`SOCKADDR_BTH` 中 `port=0` 并填 `serviceClassId` 即触发隐式 SDP 解析；失败时
可退回固定 `channel=6`。`transport.py::WinSockRfcommTransport` 已实现
（先 UUID、后通道 6 的自动降级），**待真机验证**。

> 推翻旧结论：此前以为认证走 BLE GATT、Windows 零依赖做不了——实际认证和控制
> 命令全部封装在 RFCOMM 上的 MMA 包里，`ctypes` + `ws2_32` 就能实现。
> （小米官方 iOS App 确实另有 BLE GATT 路径，但 Android 生态 / 第三方客户端
> 走的都是这条 RFCOMM 通道。）

## 3. MMA 帧格式

```
Request（手机 → 耳机，需要回包时 type 含 0x40）:
  FE DC BA [type] [opCode] [lenHi lenLo] [SN] [data...] EF

Response（耳机 → 手机）:
  FE DC BA [00]  [opCode] [lenHi lenLo] [status] [SN] [data...] EF
```

- 帧头 `FE DC BA`，帧尾 `EF`。
- `type` 字节 = 标志位 + 版本低 4 位：`0x80` = Request，`0x40` = needReply。
  MiBudsClient 实测帧用 `0xC4`（Request|needReply|版本 4）；LineageOS 源码写 `0xC0`。
  Response 的 type 字节为 `0x00`。
- `len` 大端 16 位，**不含帧头/帧尾/type/opcode/len 自身**：
  Request 的 len = data 长度 + 1（含 SN）；Response 的 len = data 长度 + 2（含 status+SN）。
- `SN` 单字节序号：随机初值，每发一个 Request 单调递增（mod 256）。
- `status`：`0x00` = OK，`0xFF` = 错误。

### 3.1 操作码

| opCode | 名称 | 用途 |
|---|---|---|
| `0x02` | GET_DEVICE_INFO | 读设备信息（含电量） |
| `0x08` | SET_DEVICE_INFO | 写设备信息 |
| `0x0E` | NOTIFY_DEVICE_INFO | 设备信息变更通知 |
| `0xF2` | SET_DEVICE_CONFIG | 写配置项（含降噪模式） |
| `0xF3` | GET_DEVICE_CONFIG | 读配置项 |
| `0xF4` | NOTIFY_DEVICE_CONFIG | 配置项变更通知 |
| `0x50` | SEND_AUTH | 认证挑战 |
| `0x51` | NOTIFY_AUTH | 认证完成通知 |

## 4. 认证（跑在 MMA 通道内的挑战-应答）

```
手机 -> 耳机:  MMA(0x50, data = 0x01 ‖ random(16B))    # 挑战，random = getRandomAuthCheckData()
耳机 -> 手机:  MMA(0x50 Response, data = 0x01 ‖ realCode(16B))
               realCode = getEncryptedAuthCheckData(random)
手机 -> 耳机:  MMA(0x51, data = 0x01 0x00)             # 认证通过通知
耳机 -> 手机:  MMA(0x51 Response, data = 0x01)          # 确认
```

手机侧本地算出期望 `realCode`，与耳机回包逐字节比对；一致即发 0x51 完成认证。

**关键事实**：第三方客户端从未调用 `setLinkKey`，因此算法里的 CTX 恒等于
`.so` 内置的**默认 linkKey 常量**，不存在动态密钥协商——复刻这一个函数即可：

```
默认 linkKey = 06 77 5f 87 91 8d d4 23 00 5d f1 d8 cf 0c 14 2b
```

（隐患：若小米官方 App 实际调用了 `setLinkKey` 下发设备相关密钥，则本复刻
只匹配「第三方客户端流程」。对兼容开源生态的目标而言通常足够，但需知情。）

### 4.1 算法结构（function_E21）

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

## 5. 控制命令

### 5.1 电量（GET_DEVICE_INFO / 0x02）

请求 data = `00 00 00 80`（bit7 = battery 掩码；MiBudsClient 实测用 `00 00 00 00`
全量掩码 `FF FF FF FF` 亦可）。实测请求帧：

```
FE DC BA C4 02 00 05 0B FF FF FF FF EF      # MiBudsClient Redmi Buds 6 Play
```

Response data = `[04] [07] [LL RR CC]`：

- `LL / RR / CC` = 左耳 / 右耳 / 充电盒电量，**低 7 位为百分比（1..100 有效），
  bit7 = 充电中**，0 或 0x87(=0xFF 去位) 表示无效。
- 回包特征：前四字节 `02 02 04 07`（= opCode 02 / SN / 04 / 07）。

### 5.2 配置项（GET/SET_DEVICE_CONFIG / 0xF3 / 0xF2）

- **GET**：data = `configId(2B 大端)`；Response data = `[len] [configId 2B] [value...]`。
- **SET**：data = `[len(value)+2] [id_hi] [id_lo] [value...]`；回包同 GET 布局回读。
- 不支持的配置项回 value = `FF`。

已知配置项 ID：

| configId | 含义 |
|---|---|
| `0x0002` | 按键（佩戴检测/控制） |
| `0x0004` | 多连接 |
| `0x0007` | 均衡器 |
| `0x0009` | 查找耳机 |
| `0x000B` | **降噪模式** |
| `0x0027` | SN 序列号 |
| `0x002F` | 低延迟模式（MiBudsClient 实测，型号相关） |

### 5.3 降噪模式（configId 0x000B）

value = `[mode, 0x00]`，mode：`0` = 关、`1` = 降噪（ANC）、`2` = 通透。
查询用 GET，设置用 SET，`session.encode_set_noise(mode)` 封装完整往返。

## 6. 验证方法与结论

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
Ran 38 tests ... OK    # 含 36 组真值对拍、MMA 帧已知字节向量、测试桩假设备全往返
```

同算法的 C# 版（`XiaomiAuth.cs`）同样 36/36 通过（.NET 10 实编实跑），
双语言互证排除单语言实现踩坑。首组向量：

```
in  = 00000000000000000000000000000000
out = d7aa553b54d77bb0c9db70fcc959a405
```

MMA 层的测试覆盖：帧编解码已知字节向量（如电量查询帧
`FE DC BA C4 02 00 05 90 00 00 00 80 EF`）、解码器拆包/粘包/坏帧尾、
电量与配置解析、测试桩假设备（`test_xiaomi.py` 内的 `FakeBudsTransport`）
认证→通知→电量→降噪设置/查询全往返、
SN 单调性、真实传输类构造冒烟。

## 7. 已知边界

- **真实 RFCOMM 连接待真机验证**：`WinSockRfcommTransport` 先走 UUID（FD2D）隐式
  SDP、失败自动退回通道 6（MiBudsClient 实测路径）；`connect()` 报 WSA 错误时可
  显式传 `channel=`。
- **型号差异**：低延迟模式（0x002F）与全量信息掩码来自 Redmi Buds 6 Play 实测，
  其他型号的配置项集合可能不同（不支持时回 `FF`）。
- `list_paired_devices()` 枚举已配对蓝牙；管线离线测试由 `test_xiaomi.py` 内的
  `FakeBudsTransport` 测试桩承担（同一套算法模拟耳机侧 MMA 应答，含认证失败分支），
  产品代码不含模拟设备。
- iOS 官方 App 的 BLE GATT 路径是**另一条通道**，本目录未涉及、也不需要。
- 同一 `.so` 里还有一对 `getRandomAuthData` / `getEncryptedAuthData`，
  本认证流程未用到，未逆向。

## 8. 文件清单

| 文件 | 说明 |
|---|---|
| `xiaomi_protocol.py` | 认证算法复刻 + MMA 帧编解码 + 电量/配置/降噪命令（核心交付物，零依赖） |
| `xiaomi_models.py` | 家族 / 型号识别 |
| `transport.py` | 真实 RFCOMM（WinSock2，UUID/通道 6 降级）+ 注册表枚举 |
| `session.py` | MMA 会话状态机（认证 + 电量/降噪事件） |
| `app.py` | Tkinter 看板（双击真实 RFCOMM 连接） |
| `test_xiaomi.py` | 38 项单测（含 36 组真值对拍、MMA 字节向量） |
| `ground_truth.json` | Unicorn oracle 真值（36 组，对拍基准） |
