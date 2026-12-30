# SynoConnect v0.7.02 Beta 5 / Android v3.39 Build 62

## 升级方式

- Windows Beta 4 及已支持 Beta 通道的旧版，可在「关于」选择 Beta 后检查更新。中英文 MSI 的内部版本从 0.7.204 升至 0.7.205，可按较新构建执行覆盖升级。
- 只查询 GitHub Latest 的早期 Windows Beta 需手动覆盖安装一次。本版通过预发布渠道分发。
- Android 可从升级后的配对电脑获取 Build 62，也可覆盖安装正式签名 APK。手机端在线检查只查正式版。本次 Windows 安装器修正沿用原 Build 62 APK。

## 本次更新

- 手机遥控依次尝试 **已建立的 Wi-Fi Direct → 局域网 → 普通 BLE**。普通 BLE 仅用于其支持的指令。蓝牙 6.0 专用遥控和 Wi-Fi Aware（NAN）仍是预留项，目前没有可用的双端链路。
- 自动检测源使用 BLE 挑战应答判断在场。通信择路独立运行，保留双端验证及 Win+L 手动锁屏保护。
- 无线触控板新增 UDP 移动通道，手机端合并鼠标增量以减少握手开销。点击、滚轮和快捷宏仍走 TCP。实际延迟与丢包行为取决于网络。

## 下载

- `SynoConnect-0.7.02-beta.5-zh-CN.msi`、`SynoConnect-0.7.02-beta.5-en-US.msi`。两份 MSI 均内置 Android Build 62。
- `SynoConnect-3.39.apk`、`android-update.json`、`SHA256SUMS.txt`。Android APK 为正式签名版，Windows MSI 未签名。
