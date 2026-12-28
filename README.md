# SynoConnect (BtProximity)

![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Android-0078D4)
![Release](https://img.shields.io/badge/Release-v0.7.00%20%2F%20Android%20v3.37-16A34A)
![Tests](https://img.shields.io/badge/.NET%20Tests-208%2F208%20Passing-22C55E)
![License](https://img.shields.io/badge/License-MITNC--1.1-blue)

跨平台近场感知与设备互联套件：支持 **Windows 10/11 PC ↔ Android 手机** 的靠近自动解锁、离座自动锁屏、手机投屏反控、文件互传、双向剪贴板、通知镜像与远程控制。

> 最新版本：桌面端安装器 `v0.7.00`（`SynoConnect-0.7.00-zh-CN.msi` / `en-US.msi`） · Android 端 `v3.37`（`versionCode: 55`） · 完整更新记录见 [CHANGELOG.md](CHANGELOG.md) · 前往 [Releases](../../releases) 下载安装包与 APK。

---

## 核心功能

### 1. 近场自动锁屏 / 解锁（Core + Service + Credential Provider）
- **混合链路检测**：支持 `BLE 挑战应答`、`P2P + BLE 混合`、`仅 Wi-Fi Direct / P2P TCP`、`经典蓝牙` 多种检测源，支持指数平滑 RSSI 滤波与迟滞防抖。
- **零信任加密鉴权**：
  - `v1`：HMAC-SHA256 一次性挑战应答（5 秒有效期 + 手机锁屏状态校验）。
  - `v2`：基于 Android Keystore 硬件不可导出 ECDSA 公私钥的非对称挑战应答。
  - 所有配对密钥（`pairing.bin` / `pairing_v2.pub`）、IPC 密钥与凭据均使用 DPAPI 机器范围加密 + `SYSTEM/Administrators` 专属 ACL。
- **自动解锁与安全锁屏**：
  - 原生 C++ `BtProximityCP.dll`（Credential Provider v2）通过加密命名管道接收 `DEVICE_NEAR` / `DEVICE_AWAY` 脉冲，在 `LogonUI.exe` 锁屏界面实现毫秒级自动解锁。
  - 后台 Windows 服务（`BtProximity.Service`）配合 `LockHelper` 在用户会话执行锁屏、媒体暂停/恢复及解锁后自定义脚本触发。
  - 支持手机端远程一键锁屏 / 解锁 / 15 分钟临时保持，以及低电量自动暂停断联锁屏保护。

### 2. 跨设备互联（DesktopApp + Android）
- **手机投屏与触控反控**：PC 端支持 Windows Media Foundation H.264 解码（`MirrorDecoder.dll`）与 JPEG 降级双模式、横竖屏自适应、截图保存及鼠标/键盘触控回传；Android 端支持 Root 守护采集（`RootMirrorDaemon`）。
- **文件互传与悬浮投送**：支持双向文件传输、桌面右下角长按拖拽自动唤起悬浮投送区、独立传输进度弹窗（支持取消、完成后打开文件/文件夹及自定义自动关闭时长），并内置 LocalSend 协议兼容接收服务。
- **双向剪贴板同步**：AES-256-GCM 局域网实时双向同步，支持托盘剪贴板历史抽屉一键复制原文。
- **通知镜像与协同**：Android 通知（含应用图标）实时同步至 Windows Toast；点击通知可自动拉起手机投屏并跳转对应应用页面；支持查找手机响铃、低电量提醒、离家/公司多台电脑无感自动切换与解绑提醒（`BTP1-UNBD`）。
- **系统托盘、多语言与应用内更新**：
  - 三独立托盘图标（状态与电量 / 剪贴板历史 / 快捷控制面板）与可选任务栏悬浮电量小组件。
  - 支持 **简体中文 / English** 纯单语安装向导与应用内实时热切换。
  - 支持在 PC 端与 Android 端直接检查 GitHub Release 最新版本，下载后校验 SHA256 哈希并启动更新。

---

## 项目结构

| 目录 | 说明 |
| --- | --- |
| `src/Core` | 近场状态机、RSSI 滤波、配置模型、OTP 提取、日志回放 |
| `src/Protocol` | 挑战应答（v1/v2）、远程遥控（47822）、剪贴板同步（47823）、互联流（47824）、LocalSend（53317）、命名管道 IPC、DPAPI/LSA 存储 |
| `src/Service` | `BtProximity.Service` Windows 后台服务与 `LockHelper` 会话辅助进程 |
| `src/DesktopApp/BtProximity.App` | WinUI 3（Windows App SDK 1.6）桌面管理端（总览、配对、规则、安全、日志、剪贴板、互联、设备管理 8 大模块） |
| `src/BleMonitor` | Windows WinRT BLE GATT 挑战客户端与探针 |
| `src/ConfigTool/BtpCli` | `btp` 命令行管理工具（`pair / show / qr / unpair / status / probe / v2 / cred`） |
| `src/CredentialProvider` | 原生 C++ `BtProximityCP.dll` Windows 登录/解锁凭据提供程序 |
| `src/Installer` | WiX v4 双语 MSI + `.mst` 转换与 `SetupLauncher.exe` 单语引导安装器 |
| `android/` | Android Kotlin + Jetpack Compose + Material 3 客户端 |
| `tests/` | `Core.Tests`（54 项单测）与 `Protocol.Tests`（154 项单测） |
| `tools/` | 自动化构建打包脚本（`build-msi.ps1`、`build-android.ps1`） |

---

## 构建与测试

### 运行 .NET 单元测试
```powershell
dotnet test BtProximity.sln -c Release
```

### 构建 Android Release APK 与单测
```powershell
cd android
.\gradlew.bat assembleRelease testDebugUnitTest
```

### 一键打包 Windows 安装器（`SynoConnect-Setup-*.exe`）
> 自动编译桌面端、后台服务、CLI（共用同一套 .NET 8 运行时）、嵌入最新 `SynoConnect-*.apk`，并生成中/英双语 `.mst` 与单语引导 `.exe`。
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\build-msi.ps1
```

---

## 隐私与安全说明

- **纯本地局域网/蓝牙通信**：配对密钥、解锁凭据、剪贴板文本、通知内容、传输文件及投屏画面**仅在你的 PC 与已配对 Android 设备之间点对点加密传输**，本项目不设任何中转或收集服务器，不上传用户数据。
- **外网访问范围**：仅当用户主动点击「检查更新」时，应用才会向 GitHub Releases API 发起只读请求以查询并下载公开版本安装包（下载后自动校验 SHA256）。
- **权限说明**：Android 端所需的蓝牙、定位（Android 蓝牙扫描系统要求）、通知使用权、`QUERY_ALL_PACKAGES`（用于同步通知来源应用图标）及可选 Root 权限仅用于实现对应本地互联功能。

## 免责声明与商标说明

- **按现状提供（MITNC-1.1 / MIT + No Capture License）**：本项目按 [MITNC-1.1 许可证](LICENSE)（MIT + No Capture / No Claude 源码可用协议）提供，不附带任何明示或暗示担保；第三方开源组件声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。启用 Windows Credential Provider 自动解锁或 Android Root 投屏涉及系统登录与高权限操作，仅限在本人拥有合法权限的自有设备上使用，请先在虚拟机或备用设备充分测试并自行承担相关配置与安全风险。
- **非关联声明**：本项目为独立开源工具，**与小米（Xiaomi / HyperOS / MIUI）、Microsoft 或任何第三方硬件/软件厂商无任何隶属、授权或合作关系**。文档中提及的第三方系统或品牌名称仅用于客观说明兼容性。

## 相关文档
- [docs/plan.md](docs/plan.md)：开发计划与实测记录
- [docs/protocol.md](docs/protocol.md)：跨端协议规格
- [docs/xiaomi-keepalive.md](docs/xiaomi-keepalive.md)：Android / HyperOS / MIUI 后台保活指南
- [docs/cp-guide.md](docs/cp-guide.md)：Credential Provider 开发与测试指南
