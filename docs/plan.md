# BtProximity 开发计划

目标:手机靠近电脑自动解锁,离开自动锁屏。

交付三档:MVP-A 自动锁屏 → MVP-B Android App 挑战应答 → 完整版 Credential Provider 自动解锁。

```
阶段0 验证 → 1 检测原型 → 2 状态机 → 3 Windows服务(MVP-A) → 4 Android App(MVP-B)
→ 5 IPC与凭据安全 → 6 Credential Provider → 7 集成测试 → 8 打包发布
```

> 警告:自动解锁是以便利换安全。默认只启用自动锁屏,自动解锁为需明确确认风险的可选功能。

## 里程碑
| 里程碑 | 交付物 | 累计时间 |
|---|---|---|
| M1 | 连接状态检测原型 | 约 1.5 周 |
| M2 | 状态机与测试 | 约 2.5 周 |
| M-A | 自动锁屏服务(可自用) | 约 4 周 |
| M-B | Android App + 挑战应答 | 约 6 周 |
| M-C | CP 端到端自动解锁(VM) | 约 9 周 |
| M6 | 测试完成并发布 | 约 11–12 周 |

## 阶段 0:环境与可行性验证(2–3 天)
- [ ] 安装 VS 2022(C++ 桌面、.NET)、Windows SDK、Android Studio
- [ ] 搭建 VM(Hyper-V/VMware)并快照,用于 CP 调试
- [ ] 确认 Windows 账户类型(本地/微软)、是否启用 PIN/Hello;建议本地账户或保留密码登录
- [ ] 手机与电脑配对,三个实验:
  - [ ] Windows 是否稳定显示"已连接"(息屏、锁屏、省电模式后)
  - [ ] 离开多远/几堵墙断开,断开延迟
  - [ ] 手机蓝牙 MAC 是否稳定
- [x] 验证 Session 0 服务能否使用蓝牙 API(影响架构,尽早做)
- [ ] 新增:手机息屏+锁屏+口袋 1 小时,统计广播丢失率
- [x] 决策:连接状态稳定 → 经典蓝牙+状态主路线;不稳定 → 直接 BLE GATT 路线(小米上很可能走此路) — **已确认走 BLE GATT + App 路线**(实测 Windows 在 ~2 秒后断开手机经典蓝牙)

## 阶段 1:检测原型(C# 控制台,约 1 周)
- [x] `BluetoothDevice.FromIdAsync` 监听 `ConnectionStatusChanged`
- [x] 轮询 `ConnectionStatus` 兜底
- [x] 记录连接/断开/重连时间戳日志
- [ ] (可选)经典蓝牙 RSSI:Win32 `DeviceIoControl` 或 HCI
- [ ] 采集不同距离、遮挡、口袋/桌面数据,输出报告
- [x] 评估离开→断开、靠近→连接的延迟(耳机正常,手机经典 BT ~2 秒即断)

## 阶段 2:状态机与策略库(约 1 周)
- [x] 独立类库 `Core`,不依赖 Windows API
- [x] 状态:Present / Away / Unknown
- [x] 断开持续 N 秒(10–30,BLE 建议 10–15)→ 离开;连接持续 M 秒(2–5)→ 靠近;防抖
- [x] 有 RSSI 时:滑动平均/指数平滑 + 迟滞区间
- [ ] 边界:适配器禁用、睡眠唤醒、手机关蓝牙/关机
- [x] 参数 JSON 配置化
- [x] 单元测试与录制数据回放

## 阶段 3:Windows 后台服务(MVP-A,约 1–1.5 周)
- [x] .NET Worker Service,SYSTEM 运行
- [x] Session 0 无法访问蓝牙则改为"用户会话采集代理 + 服务"两进程,IPC 通信(已确认 Session 0 可直接访问 BT,保持单服务进程)
- [x] 锁屏:`WTSQueryUserToken` + `CreateProcessAsUser` 调用 `LockWorkStation`
- [ ] 监听会话变化(锁定、解锁、登录、注销、远程桌面)
- [x] 日志(不含敏感信息)、安装卸载、故障自动重启、配置热加载
- [ ] (可选)托盘/配置界面

**M-A**:走开自动锁屏,可日常自用。

## 阶段 4:Android App(MVP-B,约 2 周)
- [ ] 通信:BLE GATT Peripheral(固定 Service UUID,PC 为 Central 读 RSSI),或 RFCOMM 挑战应答
- [ ] 前台服务 + 常驻通知
- [ ] 保活引导(见 [xiaomi-keepalive.md](xiaomi-keepalive.md))
- [ ] 挑战应答:配对时交换密钥(Android Keystore),PC 发 nonce,手机 HMAC/签名返回
- [ ] 可选:仅手机解锁状态(`KeyguardManager.isDeviceLocked`)才响应
- [ ] 配对界面:二维码或 PIN
- [ ] PC 端 BLE Central 模块,复用 Core 状态机

**M-B**:有距离感知与安全认证的锁屏。

## 阶段 5:IPC 与凭据安全(约 1 周)
- [ ] 命名管道协议:版本、类型、载荷、序列号、HMAC
- [ ] 消息:DEVICE_NEAR、DEVICE_AWAY、STATUS、HEARTBEAT
- [ ] 管道 ACL:仅 SYSTEM 与必要身份
- [ ] 凭据存储:DPAPI(机器范围)或 LSA Secrets;文件 ACL 仅 SYSTEM/Administrators
- [ ] 防重放:nonce + 时间戳,5 秒有效
- [ ] 内存密码 `SecureZeroMemory` 清零
- [ ] 配置工具:首次输入密码并加密保存

## 阶段 6:Credential Provider(约 2–3 周,最难,全程 VM + 快照)
- [ ] 编译微软官方 V2 示例,不改直接运行
- [ ] 理解 `ICredentialProvider`、`ICredentialProviderCredential`、`ICredentialProviderEvents` 及使用场景
- [ ] 注册/卸载脚本
- [ ] 救援方案:保留管理员账号、安全模式、WinRE 启动盘
- [ ] 磁贴 UI("等待手机靠近");管道异步监听,收到 DEVICE_NEAR 触发 `CredentialsChanged` 并自动提交
- [ ] `GetSerialization` 返回 `KERB_INTERACTIVE_UNLOCK_LOGON`;保留手动密码路径
- [ ] 稳健性:入口 try/catch、异步读管道、等待均有超时、不泄漏句柄内存
- [ ] WinDbg 分析 `LogonUI.exe` 崩溃转储

**M-C**:VM 中端到端自动解锁。

## 阶段 7:集成测试(1–1.5 周)
- 功能:靠近→解锁→离开→锁屏;睡眠/唤醒/休眠、快速用户切换、远程桌面、多显示器;蓝牙关闭/拔出,手机关机/没电/关蓝牙/飞行模式;Windows 更新兼容性
- 稳定性:72 小时+连续运行;内存与句柄泄漏;误锁率、误解锁率
- 降级:服务崩溃时 CP 回退手动密码;管道断开自动重连
- 安全:重放、伪造管道、伪造广播

## 阶段 8:打包发布(约 1 周)
- [ ] 安装程序(WiX/Inno Setup):服务、CP DLL、配置工具
- [ ] 代码签名;完整卸载与回滚
- [ ] APK 打包签名
- [ ] 文档:安装、配对、故障排除、救援

## 威胁模型
| 威胁 | 缓解 |
|---|---|
| 蓝牙地址伪造 | 挑战应答,不只看地址/连接状态 |
| 中继攻击 | 手机要求已解锁;可选 PIN 二次确认 |
| 管道伪造 | ACL + 对端进程校验 |
| 凭据窃取 | LSA Secrets、最小权限、内存清零 |
| 手机被盗 | 手机锁屏联动,可吊销密钥 |
| 电脑被盗 | BitLocker |

# 测试环境档案

- 手机:Android 14+ / HyperOS 测试机
- 电脑:Windows,微软账户

## 微软账户的影响
- 解锁时 `KERB_INTERACTIVE_UNLOGON` 需提交微软账户密码,不能提交 PIN。
- 微软账户默认强制 Windows Hello PIN,登录页默认显示 PIN 磁贴。需在"设置 → 账户 → 登录选项"关闭"仅允许 Windows Hello 登录",CP 才能与密码磁贴并存。
- 若账户启用了 PIN,CP 只能提交密码,不能提交 PIN。
- 密码修改后,需同步更新 CP 里保存的凭据。
- MVP-A(只锁屏)不受影响。
- 备选:另建一个本地账户专门测试 CP。

## 阶段 0 实测结果

### Session 0 蓝牙可用性(2026-12-11)
- 环境:服务以 SYSTEM 运行,sessionId=0,Windows NT 10.0.26300。
- 枚举已配对经典蓝牙设备:成功(3 个耳机),`FromIdAsync` 和 `ConnectionStatus` 可读。
- BLE 广播扫描 8 秒:成功,收到 309 个广播,watcher 正常停止(Success)。
- 结论:Session 0 服务可直接使用蓝牙 WinRT API,不需要"用户会话采集代理"。MVP-A 保持单服务进程。
- 注意:此测试是在用户已登录时做的。锁屏界面、无人登录(开机后未登录)、睡眠唤醒后是否仍可用,需另测。
- 探针日志是 UTF-8,PowerShell 5 的 `Get-Content` 默认按 GBK 读会乱码,读取时加 `-Encoding UTF8`。

### 锁屏链路(2026-12-11)
- SYSTEM 服务(Session 0)经 `WTSQueryUserToken` + `CreateProcessAsUser` 在用户会话启动 `LockHelper.exe`,调用成功,日志无错误。
- 代码:`src/Service/LockProbe/UserSessionLauncher.cs`,后续并入正式服务。
- 待确认:屏幕确实被锁定(用户确认)。未测:多会话/远程桌面/已锁屏时再次调用。

## Android 工程(2026-12-12)
- 工具链:JDK 17+、Android SDK(platform 35、build-tools 35.0.0)、Gradle 8.10.2。
- 构建脚本:`tools/build-android.ps1`。项目路径含中文时,AGP 需 `android.overridePathCheck=true`,且单元测试可通过 ASCII 目录链接运行。
- Gradle wrapper 需要联网下载,当前网络 TLS 不稳定,脚本直接使用本地 Gradle。
- 已完成:挑战应答(与 C# 端固定向量一致)、Keystore 密钥导入、前台服务 + BLE GATT 外设、简易界面(配对串粘贴、权限、电池优化、小米自启动)。APK 编译通过,单元测试通过。
- 未做/未测:二维码扫描配对、真机运行、息屏后广播稳定性、PC 端 BLE Central 客户端。

## VM 扩容与自动化验证(2026-12-13)
- 虚拟机:`Windows 10 x64`(Win10 22H2 `10.0.19045.0`),原 20 GB 磁盘已合并快照并扩容至 60 GB,C 盘 58.89 GB(可用 ~41 GB),末尾重建 `1023 MB` 恢复分区并重新启用 WinRE(`reagentc /enable` 成功),已打新基线快照 `clean-60g`。
- 自动化工具:`tools/vm-test.ps1`(通过 `vmrun` 执行上传、管理员脚本执行、日志回收)。
- 实测通过(无蓝牙适配器环境):
  - `btp.exe` 全流程:`status` → `pair`(生成 71 字符 `btp1:` 配对串)→ `status` → `show` → `unpair` → `status`,全部 `exit=0`。
  - `pairing.bin` ACL:`protected=True`,仅 `NT AUTHORITY\SYSTEM:FullControl` 与 `BUILTIN\Administrators:FullControl`。
  - `BtProximity.Service`:安装自启(`Running`/`Automatic`),默认 `classic` → 热重载 `ble`(日志记录 `检测源切换: classic -> ble` 与 `BLE: 蓝牙无线电已关闭`,不刷屏不崩溃)→ 热重载回 `classic` → 卸载干净。
- 阶段 6 CP C++ IPC:`src/CredentialProvider/IpcClient.{h,cpp}` + `ipc_cp_selftest.cpp` 已实现 DPAPI `ipc.bin` 读取、CNG HMAC-SHA256、常量时间比较、`±5s` 窗口与严格递增序号校验。
- 阶段 6 VM 编译验证(2026-12-13):已在 VM 内安装 **VS 2022 Build Tools(v17.14.46,C++ 桌面 + Windows 10 SDK 19041)**,剩余 C 盘 35.6 GB。
  - `BtProximityCP.dll`(`/W4 /LD /std:c++17`):编译链接成功,0 错误(仅 `BtProximityCP.h` UTF-8 无 BOM 提示 `C4819`)。
  - `ipc_cp_selftest.exe`:编译 0 警告 0 错误,运行 **`passed=12 failed=0`**(帧解码、篡改/错密钥/版本错误/截断拒绝、序号防重放/回退/过期/未来时间窗口全部通过)。
- 阶段 4 真机 BLE 挑战应答首次通过(2026-12-13,Android / HyperOS 测试机):
  - `btp.exe probe`(`requireUnlocked=True`):`结果: 通过  verify=Ok  RSSI=-46  耗时=3594ms`。
  - 证实 PC(C# WinRT BLE Central)与 Android(Kotlin + Keystore HMAC-SHA256 + GATT Peripheral)跨端协议完全打通。
  - 锁屏拒绝验证通过:锁屏时 `btp.exe probe` 失败(`写入挑战失败: ProtocolError`)。
  - Session 0 服务 BLE 模式实测通过:`Unknown -> Present`(16:46:06)→ 关蓝牙 → `Present -> Away` → `离开,DryRun:不锁屏`(16:50:44)。
  - 发现并修复真实 Bug:关蓝牙恰好撞上 GATT 握手时 WinRT `WriteValueWithResultAsync` 卡死 **`79,895ms`**,已为 `BleChallengeClient` 全部 WinRT 调用加上 5 秒硬超时(`WithTimeoutAsync` + `op.Cancel()` + 未观察异常捕获)并修复 `ProximityWorker` 的 `UtcNow` 采样时机。
- `adb` 真机排查与持久长连接优化(2026-12-13,Android 测试机 / Magisk root):
  - 系统级发现:`dumpsys bluetooth_manager` 显示 `isSupportBluetoothHalfOn: true`,且 `com.miui.powerkeeper` 曾主动请求关闭蓝牙(`APPLICATION_REQUEST`)。
  - 架构升级:新增持久长连接 `BleChallengeSession`(传入 `BluetoothAddressType`,单次 `GetCharacteristicsAsync`,复用特征与 Notify 订阅,超时后后台顺序释放 `svc`→`dev`,重新配对时自动 `Reset`)。
  - 实测对比:
    - 旧方案(每 5 秒重扫+重连):`2,373–10,359ms`,且 4/10 次 6 秒内漏扫。
    - 新方案(`BleChallengeSession`):首连 `4.8–9.4s`,稳态 **`47–130ms`(10/10 连续通过 + 重连 5/5 通过,提速 ~50–100×,0 丢包)**。
  - Android `ProximityService.kt`:`STATE_ON` 后延迟 `500ms` 再恢复 GATT 与广播(`onDestroy` 与 `STATE_OFF` 时取消待执行任务)。
  - 15 次连续持久连接压测(Android 测试机):`ok=15/15`,稳态 `min=46ms / avg=87ms / max=120ms`。
- 阶段 5 & 6 完成(2026-12-13):
  - `CredentialStore`(`credentials.bin`,DPAPI + SYSTEM/Admin ACL + 内存清零)与 `btp cred <set|status|clear>`。
  - `IpcPipe.cs`:强化 `LogonUI.exe` 校验为完整系统路径 `%SystemRoot%\System32\LogonUI.exe`。
  - `IpcBroadcaster`:已接入 `BtProximity.Service`,随 `IpcEnabled` 热加载推送 `DEVICE_NEAR`/`DEVICE_AWAY`/`HEARTBEAT`。
  - `BtProximityCP.dll`(143 KB):实现 `ICredentialProvider` + `ICredentialProviderSetUserArray` + `ICredentialProviderCredential2` + 后台命名管道线程 + `KERB_INTERACTIVE_UNLOCK_LOGON` + `SecureZeroMemory`,VM 内 `/utf-8 /W4 /std:c++17` 编译 **0 警告 0 错误**。
  - `ipc_cp_selftest.exe`:**19/19 通过**;跨语言 **C# `IpcPipeServer` ↔ C++ `IpcClient` 命名管道联调 3/3 通过**。
  - `Protocol.Tests`:**35/35 通过**;`Core.Tests`:**17/17 通过**。
  - **VM 端到端 COM + IPC + `GetSerialization` 实测(2026-12-13)**:在 Win10 22H2 VM 内把 `BtProximityCP.dll` 注册到 `System32` + CLSID/Credential Providers,用 C# `IpcPipeServer` + DPAPI `ipc.bin` + `credentials.bin` 配合 C++ 模拟 `LogonUI.exe` 宿主实测通过。
  - **里程碑 M-C 达成 — 真实 `LogonUI.exe` 端到端自动解锁实测通过(2026-12-13,Win10 22H2 VM)**:
    - `20:24:15.589` `LogonUI.exe`(PID 6044)成功加载 `BtProximityCP.dll` 并连上命名管道(通过完整系统路径校验 `%SystemRoot%\System32\LogonUI.exe`)。
    - `20:24:18.621` `cp_live_ipc` 发送 HMAC 签名的 `DEVICE_NEAR`。
    - `20:24:18.667`(**46 ms 后**) `LogonUI.exe` 响应 `CredentialsChanged` 并重新调用 `GetCredentialCount=1 (hasUserSid)` + `GetSerialization`。
    - **`LogonUI_count=0`**:桌面已自动解锁!
  - **二维码扫码配对完成(2026-12-13)**:`BtpCli` 集成 `QRCoder`(标准白底黑码终端输出),Android App 集成 `zxing-android-embedded` + `androidx.core:core:1.13.1`(竖屏 + `MIXED_SCAN`),在 HyperOS 真机上实测扫码配对成功。
  - 剩余可选发布项:移除 `BtProximityCP.cpp` 临时诊断日志 `TraceCP`、主力机日常 72h 稳定性测试、WiX/Inno Setup 安装包与代码签名。

## 阶段 0/1 实测补充（经典蓝牙耳机与手机，2026-12-12）
- 报告 `report-20261212-185358`（Windows 11 build 22631）：
  - 蓝牙耳机设备连接/断开事件检测干净准确。
  - `BtProximity.Service` 状态机按预期流转：`Unknown -> Present -> Away -> DryRun`（未实际锁屏，DryRun 路径验证通过）。
- **手机经典蓝牙结论**：用户实测确认，手机在没有活跃音频/通话 Profile（A2DP/HFP）时，Windows 会在约 **2 秒**后主动断开经典蓝牙连接。
- **架构决策确认**：按阶段 0 决策点，放弃以经典蓝牙连接状态作为手机主检测源，**切换为 BLE GATT + Android App 挑战应答路线**（服务侧保留 `classic` 兼容，支持 `ble` 切换）。

## 离线完成进展（2026-12-13）
- **解决方案**：根目录新增 `BtProximity.sln`，统一引用全部 11 个 .NET 项目（`Core`、`Protocol`、`BleClient`、`Probe`、`BtpCli`、`BtProximity.Service`、`LockHelper`、`LockProbe`、`SessionProbe`、`Core.Tests`、`Protocol.Tests`）。
- **阶段 2（`Core`）**：已完成 `PresenceStateMachine`、`RssiFilter`、防抖与回放测试（`Core.Tests`）。
- **协议库（`src/Protocol`）**：已完成 `btp1:` 配对编解码、挑战应答 HMAC-SHA256、IPC 帧编解码与防重放（`Protocol.Tests`）。命名管道与独立 IPC 密钥存储（`ipc.bin`）按 `docs/protocol.md` §4 并行补齐中。
- **配置工具（`src/ConfigTool/BtpCli`）**：已完成基础命令行配置/配对工具骨架。
- **Android 骨架（`android/`）**：已完成 BLE GATT Peripheral、Keystore 密钥导入、前台服务与单元测试，APK 可编译（真机/息屏稳定性待测）。
- **探针状态**：
  - `SessionProbe`（Session 0 蓝牙）：已实测通过（经典枚举 + BLE 扫描均可用）。
  - `LockProbe` / `LockHelper`：已验证 `WTSQueryUserToken` + `CreateProcessAsUser` 启动链路成功，待最终确认多会话/锁屏边界。
- **阶段 6 准备（Credential Provider）**：
  - 已补充 `docs/cp-guide.md`（微软账户注意事项、COM 注册结构、救援流程、IPC 集成）。
  - 已创建 `src/CredentialProvider/` V2 C++ 骨架（待 VM + VS/Windows SDK 编译并对接微软官方 `SampleCredentialProvider` v2）。
  - 已新增 `tools/register-cp.ps1` 与 `tools/unregister-cp.ps1`（含管理员检查与 VM 安全确认，仅做语法校验，未在本机执行）。

