# Moondrop（水月雨）私有协议逆向记录

> 来源：Pods-Protocol-Reverse-Engineering（Star-ZER0）/
> handmade/MOONDROP-Protocol.txt（纯手工逆向，可信度高）。
> 本目录代码与该文档逐字节对齐；GPL-3.0-only。

## 1. 通道与连接

- 控制通道是 **Bluetooth Classic RFCOMM (SPP)**，UUID 即标准 SPP：
  `00001101-0000-1000-8000-00805F9B34FB`
  （与华为相同；vivo 用的是私有 UUID `00000837-…`）。

## 2. 帧格式（标准 GAIA，与 vivo 同构）

```
FF [version] [flags] [payloadLen] [vendor_hi] [vendor_lo] [cmd_hi] [cmd_lo] [payload...]
```

- 以 `FF` 开头的 **Compact GAIA** 帧，与 vivo 的 `frame()` / `Decoder` 逐字节等价，
  区别仅在厂商 ID 与命令号：
  - 握手用 GAIA 通用 vendor `0x000A`；
  - 其余设备命令用 Moondrop 私有 vendor `0x001D`。

## 3. 命令总表

| 命令 | 帧示例 | 说明 |
|---|---|---|
| 握手 `0x0300` | `ff 01 00 00 00 0a 03 00` | version=1，GAIA vendor；回包 `0x8300`，payload[0]==0 为接受 |
| 查询降噪 `0x1003` | `ff 04 00 00 00 1d 10 03` | 回包 `0x1103` |
| 设置降噪 `0x1004` | `ff 04 00 01 00 1d 10 04 [mode]` | **设置无 ACK**（fire-and-forget） |
| 查询电量 `0x1A01` | `ff 04 00 00 00 1d 1a 01` | 回包 `0x1B01` |

## 4. 降噪双字节（查询/设置两套编码，与 vivo 不同）

| 模式 | 查询回包 payload[0] | 设置包 payload |
|---|---|---|
| 关 | 0 | 1 |
| 降噪 | 1 | 2 |
| 通透 | 2 | 4 |

## 5. 电量

- 回包 payload 末 4 字节为 `01 LL 02 RR`（marker 0x01=左、0x02=右）。
- **仅左 / 右耳电量，无充电盒、无充电位**。

## 6. 已知限制

- RFCOMM 握手待配对后实测（`connect()` 报 WSA 错误时可显式指定 `channel=` 兜底）。
- 设置命令真机无 ACK（fire-and-forget），UI 做乐观更新，下次查询校正。
