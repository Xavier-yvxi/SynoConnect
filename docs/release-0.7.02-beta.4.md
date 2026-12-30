# SynoConnect v0.7.02 Beta 4 / Android v3.39 Build 61

## 如何升级

- **已有 Beta 更新通道的 Windows 用户**可以在「关于」选择 Beta，再检查更新。
- **没有 Beta 通道的早期 Windows 用户**需先下载对应语言的 MSI 覆盖安装一次。旧客户端查询 GitHub Latest，Beta 4 继续通过预发布渠道分发。
- **Android 用户**可在电脑升级后保持配对连接，在手机端开启「接收配对电脑提供的 Beta 更新」再检查更新。也可覆盖安装正式签名 APK。Android 在线渠道继续提供正式版更新。
- Windows 显示版本为 v0.7.02，Beta 构建号为 4，MSI 内部版本为 0.7.204。Android 显示版本为 v3.39，内部构建号为 61。

## 锁屏、解锁与连接

- 已确认手机在场后，如果先遇到认证异常，随后持续检测到手机离开，电脑会按离开规则锁屏。
- 已发现手机但 GATT 认证失败、或信号强度读数缺失时，暂缓判断离开。手机关蓝牙、停止广播与走出蓝牙范围仍可能产生相同的扫描结果。
- 登录组件管道在授权投递时断开，服务可在原有效期内重试，登录组件对重复授权去重。Windows 服务收到会话变化通知后，撤销前一会话的待发授权。
- 保留 Win+L 保护、双端身份验证及手机主动解锁。升级保留现有检测源，想用近场认证判断离开，可在 Windows「规则」选择「自动」。

## 更新提示与附件

- 在线发现更新但安装包无法通过校验时，更新器会提示检查失败。另一个渠道有可验证的新包时仍可使用。
- `SynoConnect-0.7.02-beta.4-zh-CN.msi` 和 `SynoConnect-0.7.02-beta.4-en-US.msi` 内置 Android Build 61。Windows MSI 未签名。
- `SynoConnect-3.39.apk` 为 Android 正式签名版。随附 `android-update.json` 和 `SHA256SUMS.txt`。
