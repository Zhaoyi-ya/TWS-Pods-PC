# Huawei FreeBuds / HONOR 私有协议逆向记录

> 来源：HuaweiPods-main（Kotlin，FreeBuds for HyperOS / LSPosed 模块）。
> 本目录代码与其 Kotlin 实现逐字节对齐；GPL-3.0-only。

## 1. 通道与连接

- 控制通道是 **Bluetooth Classic RFCOMM (SPP)**，UUID 即标准 SPP：
  `00001101-0000-1000-8000-00805F9B34FB`
  （对应 Kotlin `HuaweiL2capAncController.SPP_UUID`，用 `createRfcommSocketToServiceRecord`
  由系统做 SDP 解析通道——与本项目 `WinSockRfcommTransport` 的 port=0 + serviceClassId 隐式 SDP 等价）。

## 2. 帧格式

```
5A 00 06 00 [group] [command] [p1] [p2] [value] [crc_hi] [crc_lo]
```

- 固定前缀 `5A 00 06 00`，其后 5 字节为命令体，末 2 字节为 **CRC16/XMODEM**。
- CRC16/XMODEM：poly=0x1021，init=0x0000，无反射、无最终 XOR
  （与 Kotlin `crc16Xmodem` 逐位对齐）。

## 3. 命令总表（实机确认）

### 降噪 ANC —— group=0x2B

| 命令 | command | p1 / p2 | value |
|---|---|---|---|
| 开关 | 0x04 | 0x01 / 0x01 | 0x01 开 / 0x00 关 |
| 档位 | 0x08 | 0x01 / 0x01 | 0x00..0x08（0~8 共 9 档，与 Kotlin `HUAWEI_ANC_LEVEL_LAST=8` 对齐） |

### 双击手势 —— group=0x01，command=0x1F

- p1=side（0x01 左 / 0x02 右），p2=0x01，value=action。
- action：0x00 语音助手 / 0x01 播放暂停 / 0x03 降噪 / 0x04 下一首 / 0xFF 无。

## 4. 电量（HFP AT 通道，不是 SPP 帧）

⚠️ 华为 FreeBuds 的**电量**走 **HFP AT 通道**（`+HUAWEIBATTERY=`），
不是上面的 SPP 私有帧。本移植在 SPP 通道上以 `AT+HUAWEIBATTERY?\r\n` 尽力查询
（Windows 上可能无响应，看板显示「电量未知」属预期），并在 SimulatedTransport
中模拟电量用于离线演示。

`+HUAWEIBATTERY=` 载荷格式：第一个数字为「对数 count」，其后是 count 对 (key, value)：

| key | 含义 |
|---|---|
| 2 | 左耳电量 |
| 3 | 左耳充电 |
| 4 | 右耳电量 |
| 5 | 右耳充电 |
| 6 | 充电盒电量 |
| 7 | 充电盒充电 |

## 5. 已实测型号与限制

- 已实测型号：**FreeBuds 3**（参考项目实机验证）。
- RFCOMM 握手待配对后实测（`connect()` 报 WSA 错误时可显式指定 `channel=` 兜底）。
- 电量走 HFP，SPP 上通常无回包 → 看板显示「电量未知」属预期。
