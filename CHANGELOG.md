# Changelog

All notable changes to **SynoConnect (BtProximity)** are documented in this file.

---

## SynoConnect v0.7.02 / Android v3.39

### Beta 2 · Windows 内部构建 2 / Android Build 59

- 测试版默认检查 Beta 更新。可在 Windows 更新通道或 Android 设置中关闭。双端比较 GitHub 和 Gitee 的候选构建，忽略草稿和不匹配的安装包。
- Windows 新增「自动」检测源。自动模式通过 BLE 挑战应答判断在场，局域网连通不等于靠近。保留手动锁屏保护与原有双端验证。蓝牙能力仅供参考，未启用 Channel Sounding 或 Wi-Fi Aware。
- 修复首次设置结束后遗漏总览教程的问题。高亮卡片按可用空间调整位置。未配对时提示先绑定电脑。
- Windows 安装包包含正式签名的 Android Build 59，可通过已配对电脑提供手机端更新。

- 手机重新靠近时，BLE 连续三次协议错误后自动重新扫描并订阅。固定 P2P 地址连续两次失败后尝试经认证发现新地址，仍须通过原有挑战验证，不改写设置。
- Windows 分别显示 BLE、P2P 和自动解锁状态。Android 分开显示两条链路的最近应答时间。手动锁屏后，重连或拒绝认证本身不会触发自动解锁。

- LocalSend 支持动态多网卡发现、HTTP 与 HTTPS 接收、稳定证书指纹和限流注册。公用及未识别网络默认关闭，Wi-Fi Direct 网卡默认开启。接收文件仍需确认。
- 点击投屏画面后可键盘直通，右键返回、中键回桌面。F11 切换全屏，Esc 退出全屏，双击系统标题栏最大化或还原。窗口记住尺寸和位置，状态栏显示帧率及往返延迟。
- 英文、数字和常用标点通过按键事件发送。中文请从底部输入框提交，整段发送和 Ctrl+V 会使用手机剪贴板，单次上限 64 KiB。JPEG 画质随拥塞调整。
- 实验性手机熄屏仅适用于兼容的 Root 机型。关闭物理显示不会锁定手机。再次点击或断开连接时尝试恢复，异常时可按手机电源键。投屏新功能需要同时更新双端。

- Windows 分步教程全程拦截底层点击，支持上一步、下一步和跳过。页面布局变化时重新定位高光。移除「规则」页重复保存按钮，「关于」页可打开完整教程。
- Windows 支持修改 LocalSend 对外设备名，保存后无需重启接收服务。
- Android 主界面改为 `singleTask` 防止重复任务卡片，教程按钮移至标题右侧并升级为 4 页 18 步聚光灯交互式教程；UDP 自动发现启动失败时显示提示，TCP 服务仍可使用。
- Windows「关于」页新增更新通道切换（正式版 / Beta），支持同版本 Beta 更新至正式版、正式版仅更新至更高版本 Beta；双端更新器新增国内优先 Gitee 镜像 / 海外优先 GitHub 自动选源与互备回退。
- 通知、文件回执、响铃、低电量和解绑提醒支持展示手机型号名称（优先读取请求携带的 `deviceName`，未携带时按来源 IP 回退匹配在线设备型号）。
- 诊断摘要仅复制规则参数和日志统计，日志页显示复制结果；替换已有配对密钥前需确认。
- 修复安装完成页的复选框灰底阴影与成功页冲突，升级确认页移除重复的更新摘要。
- Windows 更新弹窗按标题和列表展示日志，提供 GitHub 原文入口；双端更新强制校验 SHA-256（Android 在普通安装与 Root 静默安装前核对包名、签名与版本）；发布目录自动生成 `SHA256SUMS.txt`。

### 需双端同步升级才支持的功能

| 功能 | 最低双端版本要求 | 说明 |
|---|---|---|
| 通知/回执/解绑等请求独立携带手机型号名 | Windows `v0.7.02` + Android `v3.39` (`57`) | 双端升级后每条请求均携带设备型号；旧版 Android 在局域网在线时，Windows `v0.7.02` 会按 IP 回退匹配已识别型号 |
| 应用内更新 SHA-256 强制校验与 `android-update.json` 局域网分发 | Windows `v0.7.02` + Android `v3.39` (`57`) | 缺失或校验不匹配时直接拒绝安装 |
| 蓝牙备用遥控（锁屏/单次解锁/保持在场/状态查询）与强身份验证解锁 | Windows `v0.7.01` + Android `v3.38` (`56`) | 需双端开启蓝牙、手机运行在场服务并支持并行 BLE 广播 |
| 剪贴板会话代次防倒退、文件保存回执与多手机广播隔离 | Windows `v0.7.00` + Android `v3.37` (`55`) | 旧版仅支持基础文本同步与单向收件 |

## SynoConnect v0.7.01 / Android v3.38

### 锁屏与解锁

- 按 Win+L 后，手机留在附近时电脑会保持锁定。系统确认手机离开并重新靠近后，才会再次自动解锁。也可以直接在手机上验证身份并发送解锁指令。
- 解锁授权仅生效一次。登录界面重连、短暂掉线和临时保持在场不会单独触发解锁。若服务启动时电脑已锁定，也需要一次新的离开和靠近记录。
- 新版 Android 每次手动解锁前都会请求手机系统身份验证。双端验证配对身份，电脑检查一次性挑战，手机核验指令回执。

### 蓝牙备用遥控

- 手机未获取到电脑 IP 或局域网连接建立失败时，会尝试通过附近蓝牙查询状态、锁屏、单次解锁、保持在场 15 分钟及同步低电量保护状态。
- 手机总览新增「查询状态」，回执显示本次使用的通道。网络连接建立后即使回执丢失，也不会自动通过蓝牙重复发送指令。
- 双端需升级并开启蓝牙，手机需运行在场服务并支持并行 BLE 广播。文件互传、剪贴板、触控板和媒体控制仍需局域网。

### 连接和使用体验

- 手机解绑前会尝试通知电脑，并显示是否收到确认。电脑解绑后的蓝牙提醒不再受检测模式限制。对端离线时可能收不到提醒。
- 无线触控板按顺序发送输入，合并待发送的移动量，减少光标跳动和操作积压。
- 修复保存规则后总览仍显示旧秒数的问题。保存失败时保留上一次的策略。
- Windows 和 Android 新增分区教程，支持跳过和重看，可在「关于」查看完整教程。
- Windows 升级时沿用已接受的许可协议。首次安装、协议变更或无法读取旧协议时仍需确认。

### 新安装默认设置

Windows 默认使用 P2P + BLE 混合检测，离开 15 秒锁屏，靠近 1 秒判定在场。BLE 每 5 秒轮询一次，扫描超时 4 秒。默认启用自动锁屏、关闭演练模式，双端默认关闭「仅当手机已解锁时才响应挑战」。升级保留已有设置。

---

## [v0.7.00] / Android v3.37 (2026-12-28)

### Highlights & Reliability Hardening
- **自动发现与远程控制诊断增强**：优化局域网/蓝牙 IP 发现与错误提示（连接失败时明确展示实际连接的 `IP:端口` 便于排障）。
- **LocalSend 防火墙与校验加固**：Windows 安装器自动为 LocalSend 默认端口 `53317` 配置限本地子网（`localsubnet`，专用/域网络）入站防火墙规则并在卸载时清理；接收端强化大小与取消校验。
- **剪贴板会话代次与全链路并发修复**：桌面端采用「39 位会话代次 + 24 位会话内序号」免疫重启与时钟回拨，引入单消费者串行队列、`Pending` 待确认状态与实时有效队尾去重；Android 端统一三处同步入口，支持本机写入 `PENDING` 状态收敛与操作 ID 去重。
- **文件互传回执、多手机广播与配对代次隔离**：Android 按 `(pcId, epoch, fileId)` 持久化已保存文件记录与待发回执（支持耗尽后手动补发），新增 `pairingEpoch` 绑定网络请求与原子游标提交；广播文件保留 60 分钟，收件列表淘汰保护未领取文件。
- **结构化更新清单与独立打包**：打包脚本支持独立输出目录与生成 `android-update.json`（含 `versionCode: 55`、`versionName: "3.37"` 与 `sha256`），Android 端 API 与网页回退共用同一结构化清单。

---

## [v0.6.99] / Android v3.36 (2026-12-27)

### Bug Fixes & Hardening
- **双向剪贴板同步可靠性修复**：Windows 端写入剪贴板传入有效主窗口句柄 `HWND` 并在占用时重试（统一普通同步、托盘快捷复制与预览复制路径）；桌面端与 Android 端均在真实写入剪贴板成功后再确认回包、更新同步序号与去重状态，并修复 `A → B → A` 误判重复及错误状态码误报成功的问题。
- **文件互传队列与完整性校验**：PC 待发文件队列上限提升至 50；Android 下载 PC 文件时校验 `eof` 标记与最终字节数，并区分过期/已清除文件（`STATUS_NO_DATA`）与临时网络失败，避免单个失效文件阻塞后续收件箱任务。
- **安全性与稳定性加固**：`SystemBridge.ClearUnlockCredential` 在 LSA Secrets 删除失败时如实返回失败状态；`LocalSendProtocol.Dispose` 先取消令牌再释放引用；`GitHubUpdateService` 强制要求存在 SHA-256 摘要才允许下载安装；`MirrorPipeline` 在 H.264 队列拥堵时整批清理积压并请求关键帧，避免花屏。
- **构建签名门禁**：Android Release 构建支持 `BTP_REQUIRE_RELEASE_SIGNING=1`，缺失正式签名密钥库时直接阻断发布包生成。

---

## [v0.6.98] / Android v3.35 (2026-12-27)

### Bug Fixes & Hardening
- **安全与解绑完整清理**：桌面端清除解锁凭据时同步删除 DPAPI 与 LSA Secrets（`LsaCredentialStore.Delete`）；`btp unpair` 同步删除 v2 硬件公钥（`PairingV2Store.Delete`）。
- **Android 正式 Release 签名**：支持通过独立 keystore 签发 Release APK，不再依赖调试签名导致跨构建机无法覆盖安装。
- **更新器限流兜底增强 SHA256 校验**：Windows 端在 GitHub API 限流兜底路径中自动解析 `expanded_assets` 的 `sha256` 摘要，保持强制完整性校验；更新弹窗支持内置进度条与取消下载。
- **文件互传与多设备剪贴板可靠性**：扩大 PC 待发文件队列上限至 20 并增加末块 1 分钟重试宽限；Android 仅在文件下载并保存成功后推进 `lastPcInboxSeq`；手机写入 PC 剪贴板后同步递增 `_pcClipboardSeq` 以广播给其余已配对手机；`MirrorPipeline` 为 H.264 兜底队列增加 60 帧上限。
- **界面与打包完善**：新增 PC/Android「关于」页面与高清应用图标；切回纯中文/纯英文原生 `.msi` 安装包；`build-msi.ps1` 支持自动通过 CMake 编译缺失的 `BtProximityCP.dll`。

---

## [v0.6.97] / Android v3.34 (2026-12-27)

### Highlights
- **合规与开源准备**：彻底移除未完成的手表直装模块（`wear-vela`、`WatchInstaller`、`watch/*`）及相关逆向协议文档与内部审计日志，消除潜在第三方开源协议与商标冲突。
- **更新器 SHA256 哈希校验**：桌面端（`GitHubUpdateService`）与 Android 端（`InterconnectClient.downloadGitHubApk`）下载 Release 安装包后自动校验 GitHub API 返回的 `sha256` 摘要，校验失败立即删除并中止安装。
- **完善 README 隐私与免责声明**：新增本地点对点隐私说明、权限说明、安全免责声明及与第三方厂商非关联声明。

---

## [v0.6.96] / Android v3.33 (2026-12-27)

### Highlights
- **GitHub 应用内自动检查与拉取更新**：
  - **PC 桌面端**（总览页「检查更新」按钮）：自动请求 GitHub Releases API 对比版本号，展示更新日志并一键下载新版 `SynoConnect-Setup-*.exe` 启动安装；
  - **Android 端**（「检查更新（P2P / GitHub）」）：优先尝试 P2P 直传检查，离线或未连接电脑时自动回退到 GitHub Release 拉取最新 `SynoConnect-*.apk` 并调起系统安装器。
- **开源合规与仓库整理**：新增 MIT [LICENSE](LICENSE)，移除托盘菜单中第三方商标字样，清理 Git 历史中的本地编译缓存。

---

## [v0.6.95] / Android v3.32 (2026-12-27)

### Highlights
- **真·单语切换安装引导器 (`SynoConnect-Setup-0.6.95.exe`)**：启动时选择「简体中文」或「English」，借助双语言 WiX MSI 与 `.mst` 转换使整个安装向导全程纯单语显示，并自动将默认语言同步至桌面端。
- **安装包体积精简约 35%**：合并 `BtProximity.App`、`BtProximity.Service`、`LockHelper` 与 `btp` 共用同一套 `.NET 8` 运行时，剔除 `.pdb` 符号与非中/英文语言包，包体从 ~92.6 MB 降至 **~60.2 MB**（保留 WinAppSDK 离线自包含能力）。
- **桌面端实时中英文切换**：新增 `AppLoc` 本地化引擎，可在「规则与参数」页面即时切换 `简体中文 / English`，覆盖主界面、托盘快捷面板与托盘菜单/提示。

### Bug Fixes & Reliability
- **远程锁屏 / 解锁指令修复**：安装时自动配置 Windows 防火墙入站规则（TCP `47822–47825`、UDP `47822, 47824`）放行后台服务 `BtProximity.Service.exe`；演练模式（`DryRun`）改为仅限制自动离座锁屏，不再拦截手机手动发送的远程锁屏指令。
- **托盘与任务栏交互修复**：
  - 拆分三托盘图标单击职责：状态+电量（主界面）/ 剪贴板（剪贴板历史）/ 控制中心（快捷面板）；
  - 补齐 `NIF_SHOWTIP` 修复 `NOTIFYICON_VERSION_4` 悬停提示空白问题；
  - 修复剪贴板抽屉复制带时间戳日志前缀而非原文的问题；
  - 修复手机断开连接后状态点仍常亮绿灯的问题；
  - 启用任务栏悬浮小组件时自动隐藏重复的托盘状态图标；
  - 将 `TaskbarWidgetService` 窗口过程改为静态委托 + `GWLP_USERDATA` 路由，避免生命周期重建风险；
  - 修复 JPEG 降级投屏模式下「存图」无响应问题，以及管理员模式下解锁脚本选择器静默失败问题。
- **Protocol / BLE / CLI / Installer 加固**：
  - 修复 `LocalSendReceiverServer.Dispose()` 与并发连接释放信号量的竞态，增加请求头超时保护；
  - 修复 `RemoteControlHost` UDP 初始化异常时的句柄泄漏；
  - 修复 `BleChallengeClient` 未释放 `GattDeviceService` 与 `ScanAsync` 启动异常路径；
  - `btp probe` 新增 v2 硬件公钥验证支持；
  - 安装前校验阶段（`Before="InstallValidate"`）自动关闭运行中应用，卸载时完整清理防火墙规则、注册表及 Credential Provider 注册项。
- **Android 端 (`v3.32` / `versionCode: 50`)**：
  - 为 `RootMirrorClient` 引入会话递增 token，防止旧会话退出误杀新投屏；
  - 切换/配对电脑时重置 `lastSeenPcClipSeq` 与 `lastPcInboxSeq`，解决多电脑切换后剪贴板与收件箱同步被跳过的问题；
  - 为 `syncClipboardOnce` 增加串行同步锁，修复并发读写竞态；
  - 完善 `stopBle()` 状态清理、`onStartCommand` 早退 `stopSelf()`、`ClipboardRelayActivity` 离线拉取写回，以及多电脑解绑时保留后台服务。

---

## Earlier Milestones
- **v0.6.89 – v0.6.94 / Android v3.31**：新增多电脑绑定管理与近场无感切换、解绑通知帧（`BTP1-UNBD`）、应用新手引导、通知镜像应用图标同步与点击直达投屏、独立文件传输进度弹窗、LocalSend 接收兼容与 Native 托盘三图标。
- **Core / Protocol / CP v2**：实现 BLE + P2P 混合链路、HMAC-SHA256 (v1) 与硬件 ECDSA (v2) 挑战应答、`BtProximityCP.dll` 锁屏界面自动解锁及双向 AES-256-GCM 剪贴板同步。
