# Phase 6: Credential Provider 开发与虚拟机测试指南

> **警告**：Credential Provider (CP) 直接加载进系统的 `LogonUI.exe`（`SYSTEM` 权限）。若 DLL 崩溃、挂起或注册错误，可能导致无法登录桌面。**全程必须在虚拟机（VM）中进行，且每次注册前先打快照。**

---

## 1. 前置条件

1. **开发工具**：
   - Visual Studio 2022（或更新版本）并勾选 **“使用 C++ 的桌面开发”** 工作负载。
   - **Windows 10/11 SDK**（含 `credentialprovider.h`、`windows.h`、`bcrypt.h`、`wincrypt.h` 等头文件与 `secur32.lib`、`credui.lib` 等库）。编译 CP 前请确保已通过 Visual Studio Installer 安装 Windows SDK。
2. **官方参考代码**：
   - 下载微软官方 [Windows-classic-samples / SampleV2CredentialProvider](https://github.com/microsoft/Windows-classic-samples/tree/main/Samples/Win7Samples/security/credentialproviders/samplev2credentialprovider)。
   - 先**不修改任何代码**，编译出官方示例 DLL 并在 VM 中验证注册/登录/卸载闭环。
3. **测试虚拟机**：
   - Hyper-V 或 VMware Workstation，安装与宿主机同代版本的 Windows 11。
   - 提前打好干净快照（例如 `clean-before-cp`）。

---

## 2. 微软账户（Microsoft Account）特别注意事项

根据本机环境档案（宿主机为微软账户），开发与测试 CP 时必须注意以下限制：

1. **只能提交密码，不能提交 Windows Hello PIN**：
   - `GetSerialization` 构造的 `KERB_INTERACTIVE_UNLOCK_LOGON` 需要明文账户密码（由系统凭据存储加密保存，用完立即 `SecureZeroMemory` 清零），不支持 Windows Hello PIN。
2. **必须关闭“仅允许 Windows Hello 登录”**：
   - 微软账户默认开启此项，登录页只显示 PIN 磁贴。
   - 路径：**设置 → 账户 → 登录选项 → 其他设置 → 关闭“为了提高安全性，仅允许此设备上的 Microsoft 账户使用 Windows Hello 登录”**。
   - 关闭后，CP 才能与密码磁贴并存并在需要时回退到手动密码登录。
3. **密码变更需同步**：
   - 若修改了微软账户密码，必须同步更新服务/CP 侧加密保存的凭据，否则自动解锁会因密码错误失败（连续失败可能触发账户锁定策略）。
4. **强烈建议的测试顺序**：
   - **第一步**：在 VM 中先使用**本地账户**测试 CP 完整流程。
   - **第二步**：确认无崩溃、无句柄泄漏且手动回退正常后，再在 VM 中用微软账户验证 `KERB_INTERACTIVE_UNLOCK_LOGON` 路径。

---

## 3. COM / CLSID 注册结构

CP 本质上是一个进程内 COM DLL，通过注册表向 `LogonUI.exe` 暴露。本项目骨架使用的**占位 CLSID**（生产/正式集成前请用 `guidgen` / `[guid]::NewGuid()` 生成新值并同步修改 C++ 代码与脚本）：

```text
{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}
```

需要写入的注册表项：

1. **注册 Credential Provider**：
   ```text
   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CLSID}
       (Default) = REG_SZ "BtProximity Credential Provider"
   ```
2. **注册 COM 类（InprocServer32）**：
   ```text
   HKCR\CLSID\{CLSID}
       (Default) = REG_SZ "BtProximity Credential Provider"

   HKCR\CLSID\{CLSID}\InprocServer32
       (Default)      = REG_SZ "C:\Windows\System32\BtProximityCP.dll"
       ThreadingModel = REG_SZ "Apartment"
   ```
   > `HKCR\CLSID\...` 实际映射自 `HKLM\SOFTWARE\Classes\CLSID\...`。脚本 `tools\register-cp.ps1` 会直接写入这两个 `HKLM` 路径（更明确，避免合并视图混淆）。
   > DLL 必须放到系统可信目录（如 `C:\Windows\System32\`），且架构必须与系统一致（x64 Windows 必须用 x64 DLL）。

3. **相关脚本**：
   - 注册：`tools\register-cp.ps1`（需管理员权限，含 VM 安全确认提示）
   - 卸载：`tools\unregister-cp.ps1`（需管理员权限，删除注册表项；可选清理 DLL）

---

## 4. 救援方案（无法登录时）

在虚拟机中，**优先直接回滚快照**。若在无快照环境出现登录界面异常或黑屏/循环崩溃：

1. **内置管理员账户**（提前准备）：
   - 测试前可在 VM 中临时启用内置 `Administrator` 并设密码（测试完毕后再禁用），确保有备用登录路径。
2. **进入安全模式**：
   - 登录界面按住 `Shift` 点击 **电源 → 重启** → 疑难解答 → 高级选项 → 启动设置 → 重启 → 按 `4` 进入安全模式（或 `6` 带命令提示符）。
   - 管理员命令行执行：
     ```cmd
     reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CLSID}" /f
     reg delete "HKLM\SOFTWARE\Classes\CLSID\{CLSID}" /f
     del C:\Windows\System32\BtProximityCP.dll
     ```
3. **WinRE / 安装盘恢复**：
   - 从 Windows 安装镜像启动 → 修复计算机 → 疑难解答 → 命令提示符。
   - 加载离线注册表配置单元 `SOFTWARE` 后删除上述两个键：
     ```cmd
     reg load HKLM\OFFLINE_SW C:\Windows\System32\config\SOFTWARE
     reg delete "HKLM\OFFLINE_SW\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CLSID}" /f
     reg delete "HKLM\OFFLINE_SW\Classes\CLSID\{CLSID}" /f
     reg unload HKLM\OFFLINE_SW
     ```
   - 删去 `C:\Windows\System32\BtProximityCP.dll`，重启即可恢复系统默认登录。

---

## 5. 与服务 Named Pipe IPC 集成（`docs/protocol.md` §4）

CP 运行在 `LogonUI.exe`（`SYSTEM`）进程中，作为 **Named Pipe 客户端**连接后台服务 `BtProximity.Service` 提供的服务端管道。

### 5.1 帧格式与安全校验

每条消息采用 **4 字节大端长度前缀 + 协议帧**：

```text
[frameLen(4, BE)] [ver(1)=1 | type(1) | seq(4) | ts(8, Unix ms) | len(2) | payload(len) | mac(32)]
mac = HMAC-SHA256(ipcKey, frame[0 .. 16+len])
```

- **消息类型**：
  | type | 名称 | 方向 | CP 行为 |
  |---|---|---|---|
  | `1` | `DEVICE_NEAR` | 服务 → CP | 校验通过后保存状态，触发 `ICredentialProviderEvents::CredentialsChanged` 并在安全条件满足时自动提交序列化凭据 |
  | `2` | `DEVICE_AWAY` | 服务 → CP | 取消自动解锁待提交状态，UI 回退为“等待手机靠近 / 手动输入密码” |
  | `3` | `STATUS` | 双向 | 可选，用于同步当前状态/错误码 |
  | `4` | `HEARTBEAT` | 双向 | 维持连接活性；超时无心跳视为服务离线，CP 自动降级 |

- **密钥与隔离**：
  - 使用独立于 BLE 配对密钥（`pairing.bin`）的 **`ipc.bin`**（DPAPI `LocalMachine` 加密，ACL 仅 `SYSTEM` 与 `Administrators`）。
  - CP 通过 CNG（`BCryptOpenAlgorithmProvider` / `BCryptCreateHash`）或 CryptoAPI 实现 HMAC-SHA256，**常量时间比较** MAC。
  - **严禁**将 `ipcKey`、密码或任何密钥写入日志。

- **防重放规则**：
  - `ts` 与本机时间差 ≤ **5 秒**。
  - `seq` 必须严格大于本次管道连接中上一条已接受的 `seq`。
  - `payload` 长度 ≤ **1024 字节**。
  - 任一失败：静默丢弃并继续监听（或按需重连），**绝不崩溃**。

- **管道权限与对端校验**：
  - 管道 ACL 仅授予 `SYSTEM` 和 `Administrators` 完全控制。
  - 服务端（`BtProximity.Service`）可通过 `GetNamedPipeClientProcessId` 校验连接方是否为 `LogonUI.exe`。

### 5.2 CP 生命周期与稳健性要求

- **异步监听**：在后台线程读管道，不要阻塞 `LogonUI.exe` 的 UI 线程。
- **超时与重连**：所有等待（`WaitNamedPipe`、`ReadFile`、线程退出）都必须带超时和取消事件（`HANDLE _stopEvent`）。
- **优雅降级**：若服务未启动、管道连接失败、解密 `ipc.bin` 失败或收到异常数据，CP 必须正常展示“服务不可用，请手动输入密码”磁贴，绝不影响常规登录。
- **异常与内存安全**：
  - COM 入口方法（`GetCredentialCount`、`GetCredentialAt`、`SetUsageScenario`、`GetSerialization` 等）包裹错误检查，禁止未捕获 C++ 异常跨越 COM ABI。
  - 密码缓冲区在 `GetSerialization` 结束后立即用 `SecureZeroMemory` 清零。
  - 严格管理 `HANDLE`、`HMODULE`、`BCRYPT_HANDLE` 释放，防止每次锁屏/解锁泄漏。

---

## 6. 调试建议

- 在 VM 中开启 `LogonUI.exe` 崩溃转储（`HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\LogonUI.exe`）。
- 调试时优先使用 `OutputDebugStringW` 配合 DebugView 或 WinDbg 远程调试，注意日志中**绝不输出密码、密钥或完整帧载荷**。
- 先在 **锁屏（`CPUS_UNLOCK_WORKSTATION`）** 场景验证，再扩展到 **开机登录（`CPUS_LOGON`）**。
