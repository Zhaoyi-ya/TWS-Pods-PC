# TWS-Pods-PC（仅用来测试，并非最终版本）

Windows 桌面端的 TWS 真无线耳机控制台：用**纯 Python、零第三方依赖**把各家私有耳机控制通道
（降噪 / 电量 / 手势）搬到 PC 上。目前支持 **vivo、Huawei、Moondrop（水月雨）、Xiaomi（小米认证）**。

- **真实连接**：`ctypes` 直接调 `ws2_32.dll` 的 Bluetooth Classic RFCOMM。
- **设备枚举**：读注册表 `BTHPORT\Parameters\Devices`。
- **小米**：MMA 私有协议（RFCOMM 传输 + 挑战-应答认证 + 电量/降噪控制）完整逆向，
  认证算法字节级验证（36/36），真实 RFCOMM 通道已实现（UUID SDP / 通道 6 自动降级）。

## 支持的品牌

| 子目录 | 品牌 | 控制帧 | 连接入口 | 协议文档 |
|---|---|---|---|---|
| `vivo/` | vivo / iQOO | 标准 GAIA | 私有 SPP UUID `00000837-…` | [`vivo/PROTOCOL.md`](vivo/PROTOCOL.md) |
| `huawei/` | Huawei / HONOR | 华为 `0x5A` 私有帧 + CRC16 | 标准 SPP UUID `00001101-…` | [`huawei/PROTOCOL.md`](huawei/PROTOCOL.md) |
| `moondrop/` | Moondrop 水月雨 | 标准 GAIA（vendor `0x001D`） | 标准 SPP UUID `00001101-…` | [`moondrop/PROTOCOL.md`](moondrop/PROTOCOL.md) |
| `xiaomi/` | Xiaomi / Redmi | 小米 MMA 私有帧（认证 + 电量/配置/降噪） | 快连 SPP UUID `0000FD2D-…`（可退通道 6） | [`xiaomi/PROTOCOL.md`](xiaomi/PROTOCOL.md) |

各品牌的协议细节（帧格式、命令总表、payload 结构、踩坑与已证伪项）**全部在对应子目录的
`PROTOCOL.md` 里**，本 README 只做总览。

## 目录结构

四个子目录结构一致、彼此**不共享代码**：

```
<brand>/
├── <brand>_protocol.py   # 帧编解码 + 命令/解析（逐字节对齐逆向文档）
├── <brand>_models.py     # 型号识别
├── PROTOCOL.md           # 本品牌协议逆向记录（帧格式 / 命令表 / 踩坑）
├── transport.py           # 真实 RFCOMM / 注册表枚举
├── session.py             # 会话状态机
├── app.py                 # 主程序
└── test_<brand>.py        # 单元测试
```

品牌专属的额外文件：

- `vivo/vivo_features.py` —— 41 个型号的能力矩阵（来自官方 App 的 `tws_config.json`）。
- `xiaomi/ground_truth.json` —— 36 组 Unicorn oracle 真值向量（复刻对拍基准）。

## 快速开始

```bash
cd vivo            # 或 huawei / moondrop / xiaomi
python app.py      # 看板：点「列出已配对设备」→ 双击真实连接
python test_vivo.py  # 跑测试（其余对应 test_huawei.py / test_moondrop.py / test_xiaomi.py）
```

- **真实连接**：先在 Windows 设置里配对耳机，看板点「列出已配对设备」，双击列表项走
  Windows 原生 RFCOMM 真实连接。

## 环境与依赖

- **Windows**；**Python 3.9+**，仅需标准库（`tkinter`、`ctypes`、`winreg`、`socket`）。
- **零第三方依赖**：不装 `winrt`、不装 `pybluez`。
- Linux / Raspberry Pi：可用 `PyBluezRfcommTransport`（需 `pip install pybluez` + `libbluetooth-dev`）。

## 已知限制

- **真机验证进度不均**：vivo 已在 TWS 3e 上完成抓包与命令验证；Huawei / Moondrop 的
  RFCOMM 握手仍待配对后实测（`connect()` 报 WSA 错误时可显式指定 `channel=` 兜底）。
- 小米协议层（MMA 帧 / 认证 / 电量 / 降噪）已完成并全部通过单测（38 项）；
  真实 RFCOMM 连接已实现（UUID SDP 失败自动退回通道 6），**待真机实测**，
  详见 [`xiaomi/PROTOCOL.md`](xiaomi/PROTOCOL.md) §7。
- 各品牌的具体坑（无 ACK、电量走 HFP 等）见对应 `PROTOCOL.md`。

## 致谢

本项目参考了以下逆向工程与开源项目：

- **HyperEars** —— vivo / iQOO TWS 的 GAIA 帧结构、私有 SPP UUID、电量编码与三套 wire Profile
- **HuaweiPods** —— HUAWEI FreeBuds 控制协议（0x5A 私有帧 + CRC16/XMODEM、降噪/手势命令组）
- **Pods-Protocol-Reverse-Engineering**（Star-ZER0）—— Moondrop 手工逆向记录（GAIA 帧、降噪双字节映射、电量编码）
- **MiBudsClient / LineageOS Xiaomi TWS 移植版** —— 小米 MMA 协议（帧格式 / 操作码 /
  配置项 / RFCOMM 通道）与认证调用层参考；认证算法本体逆向自 `libxm_bluetooth.so`
  真二进制（详见 `xiaomi/PROTOCOL.md`）

## License

GNU GPL-3.0-only
