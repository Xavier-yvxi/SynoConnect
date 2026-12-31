# SynoConnect v0.7.03 / Android v3.40

Windows **v0.7.03**（MSI `0.7.300`），Android **v3.40**（Build `76`）。正式发布标签为 `v0.7.03`。

## 版本升级与核心更新

- 正式主版本号升级至 **Windows v0.7.03 / Android v3.40**，支持从 `v0.7.02.x`（MSI `0.7.2xx`）及 `v3.39`（Build ≤ 75）直接在线检测并覆盖升级。
- **手机解绑送达与记录**：手机解绑会依次尝试目标电脑的可用直连地址、重新发现地址与已知地址，沿用同一事件 ID 去重；Windows「设备互联」页新增独立解绑记录区，保留最近 30 条历史。
- **多电脑同步与回执补发**：BLE 锁屏状态按认证电脑身份独立更新；Windows 服务将锁屏事件写入本地记录，重启桌面应用后也能从最近 32 条记录按独立游标补发。
- **推荐型号与更新弹窗**：非活跃电脑换 IP 后自动重发现刷新型号；首页顶部与重命名弹窗支持一键填入推荐型号；Android 更新弹窗按实际来源（GitHub / Gitee / 配对电脑 P2P）一致显示文案。
- **无线直连与 Syno互传**：已配对手机与电脑支持「互联」页一键免扫码发起 Wi-Fi Direct；Android ↔ Android/平板「Syno互传」新增 Wi-Fi Aware (NAN) 近场直连通道；Windows「Syno互传」设备列表优化卡片边框与间距。

## 升级与下载

- **Windows**：直接覆盖安装与旧版相同语言的 MSI（保留已有配对与配置）。
- **Android**：可在应用内检查正式更新，或覆盖安装同签名的 APK（两份 MSI 均内置 `v3.40` Build `76`）。
- 发布附件包括 `SynoConnect-0.7.03-zh-CN.msi`、`SynoConnect-0.7.03-en-US.msi`、`SynoConnect-3.40.apk`、`android-update.json` 和 `SHA256SUMS.txt`。
- APK 为正式签名版，Windows MSI 未数字签名；安装前可用随附的 `SHA256SUMS.txt` 核对文件完整性。
