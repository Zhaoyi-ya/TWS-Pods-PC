# TWS-Pods-PC（仅用来测试，并非最终版本）

Windows 桌面端的 TWS 真无线耳机控制台：用**纯 Python、零第三方依赖**把各家私有耳机控制通道
（降噪 / 电量 / 手势）搬到 PC 上。目前支持 **vivo、Huawei、Moondrop（水月雨）**。

- **真实连接**：`ctypes` 直接调 `ws2_32.dll` 的 Bluetooth Classic RFCOMM。
- **设备枚举**：读注册表 `BTHPORT\Parameters\Devices`。

## 支持的品牌

| 子目录 | 品牌 | 控制帧 | 连接入口 | 要点 |
|---|---|---|---|---|
| `vivo/` | vivo / iQOO | 标准 GAIA | 私有 SPP UUID `00000837-…` | TWS 3e 实测；电量含充电盒；见 `vivo/PROTOCOL.md` |
| `huawei/` | Huawei / HONOR | 华为 `0x5A` 私有帧 + CRC16 | 标准 SPP UUID `00001101-…` | 电量走 HFP；SPP 常无回包 |
| `moondrop/` | Moondrop 水月雨 | 标准 GAIA（vendor `0x001D`） | 标准 SPP UUID `00001101-…` | 降噪双字节；设置无 ACK |

## 目录结构

三个子目录结构一致、彼此**不共享代码**：

```
<brand>/
├── <brand>_protocol.py   # 帧编解码 + 命令/解析（逐字节对齐逆向文档）
├── <brand>_models.py     # 型号识别
├── transport.py           # 模拟 / 真实 RFCOMM / 注册表枚举
├── session.py             # 会话状态机
├── app.py                 # 主程序
└── test_<brand>.py        # 单元测试
```

vivo 另有两个文件：

- `vivo/PROTOCOL.md` —— 真机抓包逆向记录（命令总表、payload 结构、踩坑与已证伪项）
- `vivo/vivo_features.py` —— 41 个型号的能力矩阵（来自官方 App 的 `tws_config.json`）


## 快速开始

```bash
cd vivo            # 或 huawei / moondrop
python app.py      # 看板：点「列出已配对设备」→ 双击连接；「连接模拟设备」离线演示
python test_vivo.py  # 跑测试（其余对应 test_huawei.py / test_moondrop.py）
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
- 华为电量走 HFP，SPP 上通常无回包 → 看板显示「电量未知」属预期。
- 设置命令真机无 ACK（fire-and-forget），UI 做乐观更新，下次查询校正。

## 各品牌协议要点

### vivo / iQOO

已在 **vivo TWS 3e**（固件 2.5.9）上用官方 App 抓 HCI 逐条验证，完整记录见
[`vivo/PROTOCOL.md`](vivo/PROTOCOL.md)。要点：

- 控制帧：标准 GAIA（`FF` 开头）；连接用私有 SPP UUID `00000837-d102-11e1-9b23-00025b00a5a5`。
- **版本分层**：握手 `0x0300` 与注册通知链 `0x0202`~`0x0206` 用 v4，其余控制帧一律 v3。
  版本用错不报错，耳机直接不回包，很容易误判成"不支持"。
- **必须先发注册通知链**（5 条空载荷帧），耳机才会主动推送电量 / 佩戴等状态。
- 电量（左 / 右 / 充电盒）：`LL RR MM CC` 字节，`CC` 的 bit0/1/2 = 左 / 右 / 充电盒充电位。
- **降噪：当前模式切换用 `0x0130` 族**（`set_noise_mode`，官方 App APK 逆向 + TWS 3e 真机复核的
  权威命令；payload `[mode, reduceModel]`，模式字节全型号统一 `0=降噪 / 1=关闭 / 2=通透`）。
  `0x0131` 实为长按/三击命令（`set_long_press`/`set_triple_press`，APK logical 305）——官方 App 把
  「长按=切换噪声控制」的循环集合编码在 payload 里，曾误读为独立的噪声命令族，**不要拿它切模式**；
  `0x010C` 只改配置项也不切模式（详见 `vivo/PROTOCOL.md` §4.2）。
- **佩戴有两套帧别混**：`0x8203` 是"佩戴检测"功能总开关（仅连接/改设置时推一次），
  `0x820D` 才是随取放推送的实时状态；后者 flags 为每耳 2 位（右 `0x01` 在盒 / `0x02` 佩戴，
  左 `0x04` 在盒 / `0x08` 佩戴）。
- 固件版本空闲态不推送，须主动查 `0x021C`；回包是紧凑二进制（`00 01 02 03 04 05 09 0C` → 2.5.9）。
- TWS 3e 的双设备连接是**硬件常开、无开关**（`0x014C` / `0x0249` 均超时），
  这类功能应按型号直接隐藏控件，不要发查询。

另：GitHub issue #1（FxRayHughes，基于本仓库写了 macOS 版 [vivopods-mac](https://github.com/FxRayHughes/vivopods-mac)，
在 **vivo TWS 5** 固件 2.11.1 上实机）回馈并补完了以下内容，已并入 `vivo_protocol.py` 与 `vivo/PROTOCOL.md`：

- **BLE GATT 通道**：官方 iOS App 走 GATT，与 Android 的 RFCOMM 共用命令空间，但帧是「裸 content」
  （`vendor(2) cmd(2) payload`，无 `FF` 头）。写特征 `properties=0x04` 是 **writeWithoutResponse**，
  用带响应写会报 `Writing is not permitted` —— 典型移植坑。用 `encode_gatt_frame()` / `parse_gatt_frame()`。
- **多连接管理（TWS 5 实测）**：`0x8249` 列表结构、`0x014A` 全量下发、`0x014C` / `0x014D` 真实 payload
  布局，命令号与官方 APK 反编译一致（`W4/a.java`）。
- **耳机主动请求**：`0x8509` 要时间 → 回 `0x0509`（7 字节纯二进制、非 BCD，`14 1a 08 06 0b 0c 1d` →
  2026-08-06 11:12:29）；`0x8224` 埋点 JSON 的 `"C":"85_94"` 可交叉验证 `0x8207` 电量解析。
- **反证两层设计**：TWS 5 命中 `FAMILY_DEFAULT_V4`（即 `0x30` 噪声族 + v4 控制帧）实测跑通，
  说明 `0x30` 族**不是伪协议**，只是属于不同代际，正好印证「两层并存」正确。
- **代际差异**：TWS 5 / v4 路径（GATT）**不发注册通知链**（0x0202~0x0206），直接走
  `握手→查电量→查降噪(0x0230)→查多连接(0x0249)`；而 TWS 3e 必须先发注册链才有主动推送。
  初始化序列按所选 `Profile` 决定（`initial_commands_measured()` vs `initial_commands_v4()`）。
- **BLE 广播解析 `vivo_fastpair.py`**：从 BLE 扫描的厂商数据段直接读出型号 id 与 MAC（无需先配对），
  对应 `vivo_models.model_id_label` 反查型号名。布局：`37 08 08 01 aa bb cc 11 22 33`（V1 样本）。
- **电量缓存 `BatteryCache`**：帧里 `0xFF` 表示该项无效，策略为「保留旧读数但置灰、断连整体置灰、
  换设备清空」（`vivo_protocol.BatteryCache`，移植自 vivopods-mac 的 `BatteryCache.swift`）。
- **协议探测工具 `probe.py`**：移植自 vivopods-mac 的 `VivoProbe`，先用真机确认哪些命令有回包再写 UI；
  `python probe.py -s` 可离线模拟演示，`python probe.py -n "vivo TWS 3e"` 连已配对真机。
- **交叉验证**：已逐行核对对方 `vivopods-mac` 源码（`Sources/VivoPodsKit/**`），本仓库 `vivo/` 实为
  其上游——其 `VivoModelCatalog` 注明移植自 `vivo_models.py`，`GaiaCodecChecks` 注明「逐字节移植自
  `vivo/test_vivo.py`」。其 Swift 实机抓包向量已搬入 `test_vivo.py` 的 `TestCrossRepoSwiftSelfTest`，
  确保两个实现字节级一致（当前 56 个测试全绿）。

### Huawei FreeBuds / HONOR
- 控制帧：华为自研 `0x5A` 私有帧 + CRC16/XMODEM；降噪 `group=0x2B`、手势 `group=0x01`。
- 连接用标准 SPP UUID `00001101-…`；电量走 HFP（`+HUAWEIBATTERY=`），SPP 上常无回包。
- 已实测型号：**FreeBuds 3**（参考项目实机验证）。

### Moondrop 水月雨
- 控制帧：标准 GAIA（vendor `0x001D`）；连接用标准 SPP UUID `00001101-…`。
- 降噪双字节：查询 `0=关 / 1=降噪 / 2=通透`，设置 `1=关 / 2=降噪 / 4=通透`；设置无 ACK。
- 电量（仅左 / 右）：末 4 字节 `01 LL 02 RR`，无充电盒。

## 致谢

本项目参考了以下逆向工程与开源项目：

- **HyperEars** —— vivo / iQOO TWS 的 GAIA 帧结构、私有 SPP UUID、电量编码与三套 wire Profile
  （其 `0x0130` 噪声族已由官方 App APK 逆向 + TWS 3e 真机复核确认为**权威当前模式切换命令**；
  实测层 `0x0131` 帧经 APK 实锤为长按/三击命令，语义已更正，详见 `vivo/PROTOCOL.md`）
- **HuaweiPods** —— HUAWEI FreeBuds 控制协议（0x5A 私有帧 + CRC16/XMODEM、降噪/手势命令组）
- **Pods-Protocol-Reverse-Engineering**（Star-ZER0）—— Moondrop 手工逆向记录（GAIA 帧、降噪双字节映射、电量编码）

## License

GNU GPL-3.0-only
