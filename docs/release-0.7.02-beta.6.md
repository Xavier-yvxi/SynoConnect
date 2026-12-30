# SynoConnect v0.7.02 Beta 6 / Android v3.39 Build 63

## 升级方式

- Windows Beta 5 及已支持 Beta 通道的旧版，可在「关于」选择 Beta 后检查更新；中英文 MSI 内部版本由 `0.7.205` 升至 `0.7.206`（应用内部版本 `0.7.02.6`），支持覆盖升级。
- Android 可从升级后的配对电脑直接接收 Build 63 APK，或手动覆盖安装；手机端在线检查仍仅检查正式版。

## 本次更新

- **断连前提前锁屏与锁屏回执**：满足提前锁屏条件时，连续两次 BLE 信号达到远距阈值会请求锁屏。服务检测到 Windows 实际进入锁定状态后生成回执，由正在运行的桌面应用通过收件箱交给手机；保留 `Win+L` 手动锁屏保护与独立在场判断。
- **Syno互传（跨用户附近文件互传）**：同一局域网内任意安装 SynoConnect 的 Windows / Android 设备均可互相发现并传文件（TCP/UDP 47826），接收前需手动确认并校验 SHA-256。
- **三档互传可见性**：支持 **仅配对互传（默认，关闭 Syno互传的附近发现）**、**所有人可见（10 分钟后自动恢复仅配对互传）**、**关闭**。
- **状态栏快捷开关与菜单栏自定义**：
  - Windows 托盘快捷控制面板与 Android 状态栏快捷设置磁贴新增「互传可见性」一键切换。
  - Windows 左侧菜单栏与 Android 底部悬浮导航栏均支持自定义按钮排序与显示/隐藏。
- **传输回退与触控板**：保留 `已建立的 Wi-Fi Direct → 局域网 → 普通 BLE` 遥控回退（蓝牙 6.0 与 NAN 为预留项）及无线触控板 UDP 低延迟移动通道。

## 下载

- `SynoConnect-0.7.02-beta.6-zh-CN.msi`、`SynoConnect-0.7.02-beta.6-en-US.msi`（均内置 Android Build 63）
- `SynoConnect-3.39.apk`（正式签名版，`versionCode 63`）、`android-update.json`、`SHA256SUMS.txt`
