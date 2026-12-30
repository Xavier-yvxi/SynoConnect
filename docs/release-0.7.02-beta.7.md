# SynoConnect v0.7.02 Beta 7 / Android v3.39 Build 64

## 如何升级

- Windows Beta 6 的 MSI 内部版本为 0.7.206。Beta 7 的中英文 MSI 内部版本为 0.7.207，沿用同一升级系列，可覆盖对应语言的旧版。应用仍显示 v0.7.02。
- Windows 已有 Beta 通道的用户可以在「关于」选择 Beta 后检查更新。只查询 GitHub Latest 的早期版本需手动覆盖安装一次。
- Android 显示版本仍为 v3.39，内部构建号升到 64。电脑更新后，手机可通过已配对电脑获取 Build 64，也可手动覆盖安装正式签名 APK。

## 本次更新

- 提前锁屏只计入不同的、经过认证的新 BLE 信号样本。提前锁屏请求失败时，持续离开仍会触发正常锁屏。重新解锁后需要重新采样。
- Windows 服务使用会话锁定事件记录回执。在服务运行期间保留最近 16 条回执，便于桌面应用轮询时补发。回执仍通过运行中的桌面应用交给手机。
- Syno互传双端每次只接收一份请求，避免同时到达的请求覆盖确认弹窗。Android 按当前请求确认，保存失败时清理残留下载记录，旧系统遇到同名文件时使用新文件名。
- 保留双端验证、Win+L 保护和Syno互传文件 SHA-256 校验。

## 下载

- `SynoConnect-0.7.02-beta.7-zh-CN.msi` 和 `SynoConnect-0.7.02-beta.7-en-US.msi`，均内置 Android Build 64。
- `SynoConnect-3.39.apk`、`android-update.json` 和 `SHA256SUMS.txt`。APK 为正式签名，Windows MSI 未签名。
