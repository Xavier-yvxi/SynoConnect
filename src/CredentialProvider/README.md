# BtProximity Credential Provider (Skeleton)

> **状态说明**：本目录当前为 **Phase 6 V2 Credential Provider 架构骨架**，用于明确 COM 接口边界、DLL 导出、IPC 协议对接点与安全约束。**尚未在 VM 中编译或对接微软官方 `SampleV2CredentialProvider` v2，请勿注册到日常使用的物理机。**

完整开发、微软账户注意事项、注册/卸载与救援流程见 [docs/cp-guide.md](../../docs/cp-guide.md)。

## 文件清单

| 文件 | 说明 |
|---|---|
| `BtProximityCP.h` | V2 CP 占位 CLSID、IPC 常量（对齐 `docs/protocol.md` §4）、`BtProximityProvider` 与 `BtProximityCredential` 类声明骨架 |
| `BtProximityCP.cpp` | 方法实现骨架与关键 `TODO`（对接 `ICredentialProvider`、`ICredentialProviderCredential2`、`KERB_INTERACTIVE_UNLOCK_LOGON`、命名管道异步监听与 HMAC 校验） |
| `dllmain.cpp` | `DllMain`、`DllCanUnloadNow`、`DllGetClassObject` 导出存根 |
| `BtProximityCP.def` | COM DLL 导出表定义 |
| `CMakeLists.txt` | Windows x64 共享库构建配置（亦可在 VM 中直接基于微软官方 `.vcxproj` 改造） |

## 在 VM 中的推荐集成步骤

1. 在打好快照的 Windows 11 VM 中安装 Visual Studio 2022+（“使用 C++ 的桌面开发” + Windows 10/11 SDK）。
2. 先原样编译并测试微软官方 `SampleV2CredentialProvider`。
3. 使用新生成的 CLSID 替换占位值 `{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}`（同时更新 `tools/register-cp.ps1` 与 `tools/unregister-cp.ps1`）。
4. 将本骨架中的 IPC 客户端逻辑（`docs/protocol.md` §4：4 字节大端长度前缀 + 帧 + HMAC-SHA256 + `ipc.bin` + ±5s/递增 `seq`）整合进官方 V2 示例。
5. 如使用 `.vcxproj`：创建 Win32 Dynamic Library（x64），启用 C++17，链接 `secur32.lib`、`credui.lib`、`bcrypt.lib`、`crypt32.lib`、`shlwapi.lib`，并设置模块定义文件为 `BtProximityCP.def`。
6. 如使用 CMake（在 x64 Native Tools Command Prompt 中）：
   ```cmd
   cmake -B build -A x64
   cmake --build build --config Release
   ```
7. 仅在 VM 快照保护下通过 `tools/register-cp.ps1` 注册测试；异常时按 `docs/cp-guide.md` §4 回滚或进入安全模式删除注册表项。
