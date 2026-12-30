using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using BtProximity.Protocol;
using Microsoft.Win32;
using QRCoder;
using Windows.Devices.Bluetooth;
using Windows.Devices.Radios;

namespace BtProximity.App;

public sealed class AppServiceConfig
{
    public AppServiceConfig CopyForEdit() => (AppServiceConfig)MemberwiseClone();
    public string? DeviceName { get; set; }
    public string? DeviceAddress { get; set; }
    public double AwayAfterSeconds { get; set; } = 15;
    public double PresentAfterSeconds { get; set; } = 1;
    public bool LockEnabled { get; set; } = true;
    public bool DryRun { get; set; } = false;
    public string Source { get; set; } = "auto";
    public string? P2pHost { get; set; }
    public int P2pPort { get; set; } = 47821;
    public double P2pPollSeconds { get; set; } = 1.5;
    public double P2pTimeoutSeconds { get; set; } = 2.0;
    public double BlePollSeconds { get; set; } = 5;
    public double BleScanTimeoutSeconds { get; set; } = 4;
    public bool BleRequireUnlocked { get; set; } = false;
    public bool UseRssiFilter { get; set; } = false;
    public double RssiAlpha { get; set; } = 0.3;
    public double RssiNearThreshold { get; set; } = -65;
    public double RssiFarThreshold { get; set; } = -80;
    public bool IpcEnabled { get; set; } = false;
    public string IpcPipeName { get; set; } = "BtProximity.Ipc.v1";
    public string? IpcRequireProcessName { get; set; } = "LogonUI.exe";
    public bool RemoteControlEnabled { get; set; } = true;
    public int RemoteControlPort { get; set; } = 47822;
    public bool HybridRequireNearBle { get; set; } = false;
    public bool PauseMediaOnAwayLock { get; set; } = false;
    public bool ResumeMediaOnPresentUnlock { get; set; } = false;
    public bool AutoCopyOtpToClipboard { get; set; } = true;
    public bool ClipboardSyncEnabled { get; set; } = true;
    public int ClipboardSyncPort { get; set; } = ClipboardSyncProtocol.DefaultPort;
    public bool InterconnectEnabled { get; set; } = true;
    public int InterconnectPort { get; set; } = InterconnectProtocol.DefaultPort;
    public bool DuckAudioOnPhoneCall { get; set; } = true;
    public bool AutoSyncPhoneScreenshots { get; set; } = true;
    public string? TrustedWifiSsids { get; set; }
    public string? OnPresentUnlockCommand { get; set; }
    public int TransferPopupAutoCloseSeconds { get; set; } = 5;
    public bool LocalSendEnabled { get; set; } = false;
    public int LocalSendPort { get; set; } = LocalSendConstants.DefaultPort;
    public bool LocalSendPublic { get; set; }
    public bool LocalSendDirect { get; set; } = true;
    public string? LocalSendAlias { get; set; }
    public bool TaskbarWidgetEnabled { get; set; } = false;
    public int? TaskbarWidgetCustomX { get; set; }
    public bool OnboardingCompleted { get; set; } = false;
    public List<string> SeenPageGuides { get; set; } = [];
    public string Language { get; set; } = "zh-CN";
    public bool IncludeBetaUpdates { get; set; } = GitHubUpdateService.IsCurrentPreRelease;
}

public sealed record DiagnosticCheckItem(string Name, string Status, string Detail);

public sealed record LogSummary(
    string LinkText,
    string StateText,
    string LastAuthText,
    string RssiText,
    string LatencyText,
    long LastLockReceiptUtcMs = 0,
    string? LastLockReceiptReason = null,
    long[]? LockReceiptTimes = null);

public static partial class SystemBridge
{
    [GeneratedRegex(@"链路\([^)]+\):\s*(\w+)")]
    private static partial Regex LinkLogRegex();

    [GeneratedRegex(@"状态:\s*\w+\s*->\s*(\w+)")]
    private static partial Regex StateLogRegex();

    [GeneratedRegex(@"rssi=(-?\d+)")]
    private static partial Regex RssiLogRegex();

    [GeneratedRegex(@"\((\d+)ms\)")]
    private static partial Regex LatencyLogRegex();
    public const string ServiceName = "BtProximity";
    public const string CpClsid = "{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}";
    public static readonly string DataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BtProximity");
    public static readonly string ConfigPath = Path.Combine(DataDir, "config.json");
    public static readonly string LogPath = Path.Combine(DataDir, "service.log");

    static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static bool IsAdministrator()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    public static string GetServiceStatus()
    {
        try
        {
            using var sc = new ServiceController(ServiceName);
            return sc.Status switch
            {
                ServiceControllerStatus.Running => "运行中",
                ServiceControllerStatus.Stopped => "已停止",
                ServiceControllerStatus.StartPending => "正在启动…",
                ServiceControllerStatus.StopPending => "正在停止…",
                _ => sc.Status.ToString()
            };
        }
        catch (InvalidOperationException) { return "未安装"; }
        catch { return "未知"; }
    }

    public static bool IsServiceRunning()
    {
        try
        {
            using var sc = new ServiceController(ServiceName);
            return sc.Status == ServiceControllerStatus.Running;
        }
        catch { return false; }
    }

    public static (bool Ok, string Message) ControlService(string action)
    {
        try
        {
            using var sc = new ServiceController(ServiceName);
            if (action == "start")
            {
                if (sc.Status != ServiceControllerStatus.Running) sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
                return (true, "服务已启动");
            }
            if (action == "stop")
            {
                if (sc.Status != ServiceControllerStatus.Stopped) sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10));
                return (true, "服务已停止");
            }
            if (action == "restart")
            {
                if (sc.Status != ServiceControllerStatus.Stopped)
                {
                    sc.Stop();
                    sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10));
                }
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
                return (true, "服务已重启");
            }
            return (false, "未知操作");
        }
        catch (Exception e)
        {
            return (false, $"操作失败（需要管理员权限）: {e.Message}");
        }
    }

    public static AppServiceConfig LoadConfig()
    {
        if (!File.Exists(ConfigPath))
            return new AppServiceConfig();

        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if ((File.GetAttributes(ConfigPath) & FileAttributes.ReparsePoint) != 0)
                    return new AppServiceConfig();
                using var fs = new FileStream(ConfigPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs, Encoding.UTF8);
                var json = sr.ReadToEnd();
                return JsonSerializer.Deserialize<AppServiceConfig>(json, JsonOpts) ?? new AppServiceConfig();
            }
            catch (IOException) when (attempt < 2)
            {
                Thread.Sleep(50);
            }
            catch
            {
                return new AppServiceConfig();
            }
        }
        return new AppServiceConfig();
    }

    public static (bool Ok, string Message) SaveConfig(AppServiceConfig cfg)
    {
        try
        {
            var jsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(cfg, JsonOpts));
            ProtectedFileStorage.WriteAllBytes(ConfigPath, jsonBytes, restrictAcl: false);
            return (true, "配置已保存，运行中的服务将自动加载");
        }
        catch (Exception e)
        {
            return (false, $"保存失败（请以管理员身份运行）: {e.Message}");
        }
    }

    public static string[] ReadLogTail(int maxLines = 80)
    {
        try
        {
            if (!File.Exists(LogPath)) return ["(暂无日志)"];
            using var fs = new FileStream(LogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length > 65536)
            {
                fs.Seek(-65536, SeekOrigin.End);
            }
            using var sr = new StreamReader(fs);
            if (fs.Position > 0) sr.ReadLine(); // drop partial first line
            var lines = new List<string>();
            while (sr.ReadLine() is { } line) lines.Add(line);
            if (lines.Count <= maxLines) return [.. lines];
            return [.. lines.Skip(lines.Count - maxLines)];
        }
        catch (Exception e)
        {
            return [$"读取日志失败: {e.Message}"];
        }
    }

    public static LogSummary ParseSummary(string[] lines)
    {
        var link = "未知";
        var state = "未知";
        var lastAuth = "暂无";
        var rssi = "—";
        var latency = "—";

        foreach (var l in lines)
        {
            var mLink = LinkLogRegex().Match(l);
            if (mLink.Success) link = mLink.Groups[1].Value;

            var mState = StateLogRegex().Match(l);
            if (mState.Success) state = mState.Groups[1].Value;

            if (l.Contains("BLE 认证通过") || l.Contains("P2P 认证通过"))
            {
                lastAuth = l.Contains("P2P 认证通过") ? "P2P 通过" : "BLE 通过";
                var mr = RssiLogRegex().Match(l);
                if (mr.Success) rssi = mr.Groups[1].Value + " dBm";
                var mm = LatencyLogRegex().Match(l);
                if (mm.Success) latency = mm.Groups[1].Value + " ms";
            }
            else if (l.Contains("BLE 认证未通过") || l.Contains("P2P 认证未通过"))
            {
                lastAuth = "未通过";
                rssi = "—";
                latency = "—";
            }
        }
        if (lastAuth is "BLE 通过" or "P2P 通过")
        {
            if (link == "未知") link = "Connected";
            if (state == "未知") state = "Present";
        }
        var stateZh = state switch
        {
            "Present" => "在场",
            "Away" => "离开",
            "Unknown" => "未知",
            _ => state
        };
        var linkZh = link switch
        {
            "Connected" => "已连接",
            "Disconnected" => "已断开",
            "Unavailable" => "不可用",
            _ => link
        };
        return new LogSummary(linkZh, stateZh, lastAuth, rssi, latency);
    }

    public static async Task<LogSummary?> TryReadLiveSummaryAsync(CancellationToken ct = default)
    {
        var snap = await StatusPipeClient.TryReadAsync(TimeSpan.FromMilliseconds(250), ct).ConfigureAwait(false);
        if (snap is null) return null;

        var stateZh = snap.State switch
        {
            "Present" => "在场",
            "Away" => "离开",
            "Unknown" => "未知",
            _ => snap.State
        };
        var linkZh = snap.LinkStatus switch
        {
            "Connected" => "已连接",
            "Disconnected" => "已断开",
            "Unavailable" => "不可用",
            _ => snap.LinkStatus
        };
        var lastAuth = string.IsNullOrWhiteSpace(snap.LastAuthText) ? "暂无" : snap.LastAuthText;
        if (snap.UnlockDiagnostic != null)
            lastAuth += $"\nBLE：{snap.BleDiagnostic}  ·  P2P：{snap.P2pDiagnostic}\n自动解锁：{snap.UnlockDiagnostic}";
        var rssi = snap.Rssi is int r ? $"{r} dBm" : "—";
        if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - snap.UpdatedAtUtcMs > 30000)
            return new LogSummary("状态过期", "等待刷新", "服务状态超过 30 秒未刷新", "—", "—");
        var latency = snap.LatencyMs is long ms ? $"{ms} ms" : "—";
        return new LogSummary(linkZh, stateZh, lastAuth, rssi, latency, snap.LastLockReceiptUtcMs, snap.LastLockReceiptReason, snap.LockReceiptTimes);
    }

    public static bool IsCredentialProviderRegistered()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CpClsid}");
            return k is not null;
        }
        catch { return false; }
    }

    public static string? GetCredentialProviderDllPath()
    {
        var candidates = new List<string>();
        try
        {
            var parent = Directory.GetParent(AppContext.BaseDirectory.TrimEnd('\\', '/'))?.FullName;
            if (!string.IsNullOrEmpty(parent))
                candidates.Add(Path.Combine(parent, "cp", "BtProximityCP.dll"));
        }
        catch { }
        candidates.Add(@"C:\Program Files\BtProximity\cp\BtProximityCP.dll");
        return candidates.FirstOrDefault(File.Exists);
    }

    public static (bool Ok, string Message) RegisterCredentialProvider()
    {
        if (!IsAdministrator()) return (false, "需要管理员权限才能注册系统解锁组件");
        var dllPath = GetCredentialProviderDllPath();
        if (string.IsNullOrEmpty(dllPath))
            return (false, "未找到 BtProximityCP.dll，请通过 MSI 安装包重新安装");
        try
        {
            using (var cpKey = Registry.LocalMachine.CreateSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CpClsid}"))
            {
                cpKey?.SetValue("", "BtProximityCP");
            }
            using (var clsidKey = Registry.LocalMachine.CreateSubKey($@"SOFTWARE\Classes\CLSID\{CpClsid}"))
            {
                clsidKey?.SetValue("", "BtProximityCP");
            }
            using (var inprocKey = Registry.LocalMachine.CreateSubKey($@"SOFTWARE\Classes\CLSID\{CpClsid}\InprocServer32"))
            {
                inprocKey?.SetValue("", dllPath);
                inprocKey?.SetValue("ThreadingModel", "Apartment");
            }
            return (true, $"已注册自动解锁组件（{dllPath}）");
        }
        catch (Exception ex)
        {
            return (false, $"注册失败：{ex.Message}");
        }
    }

    public static (bool Ok, string Message) UnregisterCredentialProvider()
    {
        if (!IsAdministrator()) return (false, "需要管理员权限才能卸载系统解锁组件");
        try
        {
            Registry.LocalMachine.DeleteSubKeyTree($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{CpClsid}", throwOnMissingSubKey: false);
            Registry.LocalMachine.DeleteSubKeyTree($@"SOFTWARE\Classes\CLSID\{CpClsid}", throwOnMissingSubKey: false);
            return (true, "已卸载自动解锁组件（系统登录界面已恢复默认）");
        }
        catch (Exception ex)
        {
            return (false, $"卸载失败：{ex.Message}");
        }
    }

    public enum UnlockCredentialStatus { Saved, NotSaved, Unconfirmed }

    public static UnlockCredentialStatus GetUnlockCredentialStatus()
    {
        bool lsaChecked;
        try
        {
            lsaChecked = LsaCredentialStore.TryExists(out var lsaExists, out _);
            if (lsaChecked && lsaExists) return UnlockCredentialStatus.Saved;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            lsaChecked = false;
        }

        try
        {
            // Check readability without decrypting or reading the credential file.
            using var file = File.Open(new CredentialStore().Path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            return UnlockCredentialStatus.Saved;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return lsaChecked ? UnlockCredentialStatus.NotSaved : UnlockCredentialStatus.Unconfirmed;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return UnlockCredentialStatus.Unconfirmed;
        }
    }

    public static (bool Ok, string Message) SaveUnlockCredentials(string? domain, string username, string password)
    {
        if (!IsAdministrator()) return (false, "需要管理员权限才能保存解锁凭据");
        var cleanUser = username?.Trim() ?? "";
        if (string.IsNullOrEmpty(cleanUser)) return (false, "Windows 用户名不能为空");
        if (string.IsNullOrEmpty(password)) return (false, "登录密码不能为空");
        var cleanDomain = string.IsNullOrWhiteSpace(domain) ? "." : domain.Trim();
        try
        {
            new CredentialStore().Save(cleanDomain, cleanUser, password);
            return (true, $"已使用本机 DPAPI 加密保存账户「{cleanDomain}\\{cleanUser}」的解锁凭据");
        }
        catch (Exception ex)
        {
            return (false, $"保存凭据失败：{ex.Message}");
        }
    }

    public static (bool Ok, string Message) DeleteUnlockCredentials()
    {
        if (!IsAdministrator()) return (false, "需要管理员权限才能清除解锁凭据");
        try
        {
            new CredentialStore().Delete();
            var (lsaOk, lsaMsg) = LsaCredentialStore.Delete();
            if (!lsaOk)
                return (false, $"已删除本地凭据文件，但清除 LSA Secrets 失败：{lsaMsg}");
            return (true, "已彻底清除本机保存的自动解锁凭据（DPAPI 与 LSA）");
        }
        catch (Exception ex)
        {
            return (false, $"清除失败：{ex.Message}");
        }
    }

    static void RecordCurrentPcIdRevoked()
    {
        if (TryLoadPairingKeys(out var oldPcId, out var oldKey))
        {
            CryptographicOperations.ZeroMemory(oldKey);
            RevokedPcIdStore.RecordRevoked(oldPcId, Environment.MachineName);
        }
    }

    static string AddComputerModelToPairingCode(string code) => GetComputerModel() is { } model
        ? code + "\npc-model: " + model
        : code;

    internal static string? GetComputerModel()
    {
        try
        {
            const string biosKey = @"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS";
            if (Microsoft.Win32.Registry.GetValue(biosKey, "SystemProductName", null) is not string raw)
                return null;
            var model = raw.Trim();
            if (model.Length is 0 or > 80 || model.Any(char.IsControl) ||
                model.Equals("System Product Name", StringComparison.OrdinalIgnoreCase) ||
                model.Equals("Default string", StringComparison.OrdinalIgnoreCase) ||
                model.Equals("To Be Filled By O.E.M.", StringComparison.OrdinalIgnoreCase))
                return null;

            return model;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return null;
        }
    }

    public static (bool Ok, string Code, string Message) GenerateNewPairing()
    {
        byte[]? key = null;
        try
        {
            RecordCurrentPcIdRevoked();
            var store = new PairingStore();
            var id = RandomNumberGenerator.GetBytes(16);
            key = RandomNumberGenerator.GetBytes(32);
            store.Save(id, key);
            RevokedPcIdStore.ClearIfMatches(id);
            // 同步清除旧设备的 v2 公钥，避免 BLE/P2P 继续认可已吊销的旧手机
            new PairingV2Store().Delete();
            var code = AddComputerModelToPairingCode(PairingCode.Encode(id, key));
            return (true, code, "已生成新配对密钥（旧手机已失效，下次靠近将收到提醒）");
        }
        catch (Exception e)
        {
            return (false, "", $"生成失败（需要管理员权限）: {e.Message}");
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    public static (bool Ok, string Code, string Message) LoadCurrentPairing()
    {
        var store = new PairingStore();
        if (!store.Exists) return (false, "", "尚未配对");
        if (!store.TryLoad(out var id, out var key))
            return (false, "", "无权读取配对密钥（请以管理员身份运行）");
        try
        {
            var code = AddComputerModelToPairingCode(PairingCode.Encode(id, key));
            return (true, code, "已读取当前配对二维码");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static bool TryLoadPairingKeys(out byte[] pcId, out byte[] key)
    {
        pcId = [];
        key = [];
        var store = new PairingStore();
        return store.Exists && store.TryLoad(out pcId, out key);
    }

    public static (bool Ok, string Message) DeletePairing()
    {
        try
        {
            RecordCurrentPcIdRevoked();
            new PairingStore().Delete();
            new PairingV2Store().Delete();
            return (true, "已取消配对并删除密钥（旧手机下次靠近将收到解绑提醒）");
        }
        catch (Exception e)
        {
            return (false, $"操作失败: {e.Message}");
        }
    }

    public static byte[] RenderQrPng(string content, int pixelsPerModule = 10)
    {
        using var gen = new QRCodeGenerator();
        using var data = gen.CreateQrCode(content, QRCodeGenerator.ECCLevel.M);
        var qr = new PngByteQRCode(data);
        return qr.GetGraphic(pixelsPerModule, new byte[] { 0, 0, 0 }, new byte[] { 255, 255, 255 }, true);
    }

    public static bool HasV2PublicKey() => new PairingV2Store().Exists;

    public static string GetReceivedFilesDir()
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Downloads",
            "SynoConnect");
        Directory.CreateDirectory(dir);
        return dir;
    }

    static readonly HashSet<string> WindowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static string SanitizeReceivedFileName(string? rawFileName)
    {
        var safeName = Path.GetFileName(rawFileName?.Trim() ?? "");
        foreach (var ch in Path.GetInvalidFileNameChars())
        {
            safeName = safeName.Replace(ch, '_');
        }
        safeName = safeName.Trim().TrimEnd('.', ' ');
        if (string.IsNullOrWhiteSpace(safeName) || safeName is "." or "..")
            safeName = "file.bin";

        var stem = Path.GetFileNameWithoutExtension(safeName);
        if (WindowsReservedNames.Contains(stem))
            safeName = "_" + safeName;

        return safeName;
    }

    public static string SaveReceivedFile(string rawFileName, byte[] data)
    {
        var safeName = SanitizeReceivedFileName(rawFileName);
        var dir = GetReceivedFilesDir();
        var stem = Path.GetFileNameWithoutExtension(safeName);
        var ext = Path.GetExtension(safeName);
        var stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");

        for (int attempt = 0; attempt < 1000; attempt++)
        {
            var candidateName = attempt switch
            {
                0 => safeName,
                1 => $"{stem}_{stamp}{ext}",
                _ => $"{stem}_{stamp}_{attempt - 1}{ext}"
            };
            var target = Path.Combine(dir, candidateName);
            try
            {
                using var fs = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                fs.Write(data, 0, data.Length);
                fs.Flush();
                return target;
            }
            catch (IOException) when (File.Exists(target))
            {
            }
        }

        var fallback = Path.Combine(dir, $"{stem}_{Guid.NewGuid():N}{ext}");
        using (var fs = new FileStream(fallback, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            fs.Write(data, 0, data.Length);
            fs.Flush();
        }
        return fallback;
    }

    public static bool TryOpenSafeHttpUrl(string? rawUrl, out string error)
    {
        error = "";
        if (string.IsNullOrWhiteSpace(rawUrl) ||
            !Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            error = "仅允许打开 http:// 或 https:// 链接";
            return false;
        }
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(uri.AbsoluteUri)
            {
                UseShellExecute = true
            });
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static void ExecuteMediaAction(MediaAction action)
    {
        ushort vk = action switch
        {
            MediaAction.PlayPause => 0xB3,
            MediaAction.Next => 0xB0,
            MediaAction.Previous => 0xB1,
            MediaAction.VolumeUp => 0xAF,
            MediaAction.VolumeDown => 0xAE,
            MediaAction.VolumeMute => 0xAD,
            _ => 0
        };
        if (vk != 0) RemoteInputExecutor.SendKeyCombo(vk);
    }

    public sealed record DeviceProfileRecord(
        string Id,
        string Name,
        string PcIdBase64,
        string KeyBase64,
        DateTimeOffset AddedAt);

    static readonly string DevicesStorePath = Path.Combine(DataDir, "devices.bin");
    static readonly byte[] DevicesEntropy = System.Text.Encoding.UTF8.GetBytes("SynoConnect.Devices.v1");

    public static List<DeviceProfileRecord> LoadDeviceProfiles()
    {
        try
        {
            if (!File.Exists(DevicesStorePath)) return [];
            if ((File.GetAttributes(DevicesStorePath) & FileAttributes.ReparsePoint) != 0) return [];
            var enc = File.ReadAllBytes(DevicesStorePath);
            var plain = ProtectedData.Unprotect(enc, DevicesEntropy, DataProtectionScope.LocalMachine);
            try
            {
                return JsonSerializer.Deserialize<List<DeviceProfileRecord>>(plain, JsonOpts) ?? [];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch { return []; }
    }

    public static (bool Ok, string Message) SaveCurrentPairingAsDevice(string name)
    {
        if (!TryLoadPairingKeys(out var pcId, out var key))
            return (false, "当前未配对或无管理员权限");
        try
        {
            var list = LoadDeviceProfiles();
            var pcIdB64 = Convert.ToBase64String(pcId);
            var keyB64 = Convert.ToBase64String(key);
            var cleanName = string.IsNullOrWhiteSpace(name) ? $"设备 {list.Count + 1}" : name.Trim();
            list.RemoveAll(d => string.Equals(d.PcIdBase64, pcIdB64, StringComparison.Ordinal));
            list.Insert(0, new DeviceProfileRecord(Guid.NewGuid().ToString("N")[..8], cleanName, pcIdB64, keyB64, DateTimeOffset.UtcNow));
            SaveDeviceProfiles(list);
            return (true, $"已保存设备「{cleanName}」");
        }
        catch (Exception ex)
        {
            return (false, $"保存失败: {ex.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static (bool Ok, string Message) SwitchActiveDevice(string id)
    {
        var list = LoadDeviceProfiles();
        var item = list.FirstOrDefault(d => d.Id == id);
        if (item is null) return (false, "未找到设备");
        byte[]? key = null;
        try
        {
            var pcId = Convert.FromBase64String(item.PcIdBase64);
            key = Convert.FromBase64String(item.KeyBase64);
            new PairingStore().Save(pcId, key);
            RevokedPcIdStore.ClearIfMatches(pcId);
            // 切换活动设备时清除旧设备的 v2 公钥，避免 BLE/P2P 继续验证前一台设备
            new PairingV2Store().Delete();
            return (true, $"已切换到设备「{item.Name}」");
        }
        catch (Exception ex)
        {
            return (false, $"切换失败: {ex.Message}");
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    public static void RemoveDeviceProfile(string id)
    {
        var list = LoadDeviceProfiles();
        list.RemoveAll(d => d.Id == id);
        SaveDeviceProfiles(list);
    }

    public static (bool Ok, string Message) RenameDeviceProfile(string id, string newName)
    {
        var clean = newName?.Trim();
        if (string.IsNullOrEmpty(clean)) return (false, "设备名称不能为空");
        var list = LoadDeviceProfiles();
        var idx = list.FindIndex(d => d.Id == id);
        if (idx < 0) return (false, "未找到该设备");
        list[idx] = list[idx] with { Name = clean };
        SaveDeviceProfiles(list);
        return (true, $"已重命名为「{clean}」");
    }

    public static (bool Ok, string Message) UnbindActivePairing()
    {
        try
        {
            RecordCurrentPcIdRevoked();
            new PairingStore().Delete();
            new PairingV2Store().Delete();
            return (true, "已解除当前设备绑定并吊销本地配对密钥（手机下次靠近将自动收到解绑提醒）");
        }
        catch (Exception ex)
        {
            return (false, $"解除绑定失败: {ex.Message}");
        }
    }

    static void SaveDeviceProfiles(List<DeviceProfileRecord> list)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(list, JsonOpts);
        try
        {
            var enc = ProtectedData.Protect(plain, DevicesEntropy, DataProtectionScope.LocalMachine);
            ProtectedFileStorage.WriteAllBytes(DevicesStorePath, enc, restrictAcl: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public sealed record AndroidApkUpdateInfo(
        int VersionCode,
        string VersionName,
        string ApkPath,
        long FileSize,
        string Sha256Hex,
        bool IsSyntheticCode = false);

    sealed class ApkManifestJson
    {
        public int VersionCode { get; set; }
        public string? VersionName { get; set; }
        public string? ApkFile { get; set; }
    }

    readonly record struct ApkCacheKey(string FullPath, long Length, DateTime LastWriteTimeUtc, int VersionCode, string VersionName, bool IsSyntheticCode);
    static readonly ConcurrentDictionary<ApkCacheKey, AndroidApkUpdateInfo> ApkInfoCache = new();
    const int MaxTransferableApkBytes = InterconnectProtocol.MaxPayloadBytes - 1024;

    static bool IsReparsePoint(string path)
    {
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
        catch { return true; }
    }

    public static AndroidApkUpdateInfo? FindLatestAndroidApkUpdate()
    {
        try
        {
            var dirs = new[]
            {
                Path.Combine(AppContext.BaseDirectory, "apk"),
                Path.Combine(DataDir, "apk"),
            };

            AndroidApkUpdateInfo? best = null;
            foreach (var dir in dirs)
            {
                if (!Directory.Exists(dir) || IsReparsePoint(dir)) continue;

                AndroidApkUpdateInfo? candidate = null;
                var manifestPath = Path.Combine(dir, "update.json");
                if (File.Exists(manifestPath) && !IsReparsePoint(manifestPath))
                {
                    var m = JsonSerializer.Deserialize<ApkManifestJson>(File.ReadAllText(manifestPath), JsonOpts);
                    if (m is not null && !string.IsNullOrWhiteSpace(m.ApkFile))
                    {
                        var apkPath = Path.Combine(dir, Path.GetFileName(m.ApkFile));
                        if (File.Exists(apkPath) && !IsReparsePoint(apkPath))
                        {
                            candidate = TryBuildApkInfo(m.VersionCode, m.VersionName ?? "0.0", apkPath);
                        }
                    }
                }

                if (candidate is null)
                {
                    // 回退：扫描 SynoConnect-*.apk（按解析后的数字版本号倒序，避免 3.9 > 3.10 字典序缺陷）
                    var apks = Directory.GetFiles(dir, "SynoConnect-*.apk")
                        .Where(p => !IsReparsePoint(p))
                        .Select(p => (Path: p, Ver: ExtractApkVersionName(p)))
                        .OrderByDescending(x => ParseVersionTuple(x.Ver))
                        .ThenByDescending(x => x.Path, StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    foreach (var item in apks)
                    {
                        var parts = item.Ver.Split('.');
                        int code = 0;
                        if (parts.Length >= 2 && int.TryParse(parts[0], out var maj) && int.TryParse(parts[1], out var min))
                        {
                            code = maj * 100 + min;
                        }
                        candidate = TryBuildApkInfo(code, item.Ver, item.Path, isSyntheticCode: true);
                        if (candidate is not null) break;
                    }
                }

                if (candidate is not null && (best is null || CompareApkVersion(candidate, best) > 0))
                {
                    best = candidate;
                }
            }
            return best;
        }
        catch { }
        return null;
    }

    static string ExtractApkVersionName(string apkPath)
    {
        var name = Path.GetFileNameWithoutExtension(apkPath);
        return name.StartsWith("SynoConnect-", StringComparison.OrdinalIgnoreCase)
            ? name["SynoConnect-".Length..]
            : "1.0";
    }

    public static int CompareVersionNames(string? a, string? b)
    {
        var va = ParseVersionTuple(a);
        var vb = ParseVersionTuple(b);
        int cmp = va.Major.CompareTo(vb.Major);
        if (cmp != 0) return cmp;
        cmp = va.Minor.CompareTo(vb.Minor);
        if (cmp != 0) return cmp;
        return va.Patch.CompareTo(vb.Patch);
    }

    static int CompareApkVersion(AndroidApkUpdateInfo a, AndroidApkUpdateInfo b)
    {
        int cmp = CompareVersionNames(a.VersionName, b.VersionName);
        if (cmp != 0) return cmp;
        if (a.IsSyntheticCode != b.IsSyntheticCode) return a.IsSyntheticCode ? -1 : 1;
        return a.VersionCode.CompareTo(b.VersionCode);
    }

    static (int Major, int Minor, int Patch) ParseVersionTuple(string? ver)
    {
        if (string.IsNullOrWhiteSpace(ver)) return (0, 0, 0);
        var parts = ver.Trim().Split('.');
        int maj = parts.Length > 0 && int.TryParse(parts[0], out var p0) ? p0 : 0;
        int min = parts.Length > 1 && int.TryParse(parts[1], out var p1) ? p1 : 0;
        int pat = parts.Length > 2 && int.TryParse(parts[2], out var p2) ? p2 : 0;
        return (maj, min, pat);
    }

    static AndroidApkUpdateInfo? TryBuildApkInfo(int versionCode, string versionName, string apkPath, bool isSyntheticCode = false)
    {
        var fi = new FileInfo(apkPath);
        if (!fi.Exists || fi.Length <= 0 || fi.Length > MaxTransferableApkBytes)
            return null;

        var cacheKey = new ApkCacheKey(fi.FullName, fi.Length, fi.LastWriteTimeUtc, versionCode, versionName, isSyntheticCode);
        if (ApkInfoCache.TryGetValue(cacheKey, out var cached))
            return cached;

        var shaHex = SynoRustCore.ComputeFileSha256Hex(apkPath);
        var info = new AndroidApkUpdateInfo(versionCode, versionName, apkPath, fi.Length, shaHex, isSyntheticCode);
        if (ApkInfoCache.Count > 16) ApkInfoCache.Clear();
        ApkInfoCache[cacheKey] = info;
        return info;
    }

    public static (bool Ok, string Message) ImportV2PublicKey(string code)
    {
        if (!PublicKeyCode.TryDecode(code, out var pcId, out var spki))
            return (false, "公钥格式无效（应以 btp2pub: 开头）");
        try
        {
            new PairingV2Store().Save(pcId, spki);
            return (true, "已导入手机 TEE/StrongBox P-256 硬件公钥");
        }
        catch (Exception e)
        {
            return (false, $"导入失败: {e.Message}");
        }
    }

    public static (bool Ok, string Message) DeleteV2PublicKey()
    {
        try
        {
            new PairingV2Store().Delete();
            return (true, "已删除 v2 硬件公钥");
        }
        catch (Exception e)
        {
            return (false, $"删除失败: {e.Message}");
        }
    }

    public static async Task<List<DiagnosticCheckItem>> RunDiagnosticsAsync(AppServiceConfig cfg)
    {
        var items = new List<DiagnosticCheckItem>();

        // 1. Windows 后台服务状态
        var svcStatus = GetServiceStatus();
        items.Add(new DiagnosticCheckItem(
            "Windows 守护服务",
            svcStatus == "运行中" ? "正常" : (svcStatus == "未安装" ? "异常" : "警告"),
            $"BtProximity 服务状态：{svcStatus}"));

        // 2. 配对密钥状态 (v1 / v2)
        bool hasV1 = new PairingStore().Exists;
        bool hasV2 = HasV2PublicKey();
        bool canReadV1 = TryLoadPairingKeys(out _, out var diagnosticKey);
        CryptographicOperations.ZeroMemory(diagnosticKey);
        if (hasV1 || hasV2)
        {
            var modes = new List<string>();
            if (hasV1) modes.Add(canReadV1 ? "v1 可读取" : "v1 文件存在但无法读取");
            if (hasV2) modes.Add("v2 (pairing_v2.pub)");
            if (!hasV1) modes.Add("遥控、剪贴板和互联需要 v1 密钥");
            items.Add(new DiagnosticCheckItem("设备配对密钥", canReadV1 ? "正常" : "警告", string.Join("；", modes)));
        }
        else
        {
            items.Add(new DiagnosticCheckItem("设备配对密钥", "异常", "未找到 pairing.bin 或 pairing_v2.pub，请先扫码配对"));
        }

        // 3. 蓝牙适配器与无线电状态
        try
        {
            var adapter = await BluetoothAdapter.GetDefaultAsync();
            if (adapter is null)
            {
                items.Add(new DiagnosticCheckItem("蓝牙适配器", "异常", "未检测到默认蓝牙适配器"));
            }
            else
            {
                var radio = await adapter.GetRadioAsync();
                var radioState = radio?.State.ToString() ?? "未知";
                var status = radio?.State == RadioState.On ? "正常" : "警告";
                items.Add(new DiagnosticCheckItem(
                    "蓝牙适配器",
                    status,
                    $"无线电状态：{radioState}，LowEnergy={adapter.IsLowEnergySupported}，Central={adapter.IsCentralRoleSupported}"));
            }
        }
        catch (Exception e)
        {
            items.Add(new DiagnosticCheckItem("蓝牙适配器", "警告", $"无法读取蓝牙状态：{e.Message}"));
        }

        // 4. 端口监听检查 (47821-47824)
        try
        {
            var ipProps = IPGlobalProperties.GetIPGlobalProperties();
            var tcpPorts = ipProps.GetActiveTcpListeners().Select(ep => ep.Port).ToHashSet();
            var udpPorts = ipProps.GetActiveUdpListeners().Select(ep => ep.Port).ToHashSet();

            var rcPort = cfg.RemoteControlPort is >= 1 and <= 65535 ? cfg.RemoteControlPort : RemoteControlProtocol.DefaultPort;
            var clipPort = cfg.ClipboardSyncPort is >= 1 and <= 65535 ? cfg.ClipboardSyncPort : ClipboardSyncProtocol.DefaultPort;
            var xconPort = cfg.InterconnectPort is >= 1 and <= 65535 ? cfg.InterconnectPort : InterconnectProtocol.DefaultPort;

            var parts = new List<string>
            {
                $"P2P({cfg.P2pPort}) 出站连接",
                $"遥控({rcPort}): TCP={(tcpPorts.Contains(rcPort) ? "监听中" : "未监听")}/UDP={(udpPorts.Contains(rcPort) ? "监听中" : "未监听")}",
                $"剪贴板({clipPort}): {(tcpPorts.Contains(clipPort) ? "监听中" : "未监听")}",
                $"互联({xconPort}): {(tcpPorts.Contains(xconPort) ? "监听中" : "未监听")}"
            };

            bool okPorts = (!cfg.RemoteControlEnabled || (tcpPorts.Contains(rcPort) && udpPorts.Contains(rcPort)))
                && (!cfg.ClipboardSyncEnabled || tcpPorts.Contains(clipPort))
                && (!cfg.InterconnectEnabled || tcpPorts.Contains(xconPort));

            items.Add(new DiagnosticCheckItem("服务端口监听 (47821-47824)", okPorts ? "正常" : "警告", string.Join("；", parts)));
        }
        catch (Exception e)
        {
            items.Add(new DiagnosticCheckItem("服务端口监听 (47821-47824)", "警告", $"检测失败：{e.Message}"));
        }

        // 5. 物理局域网 IPv4
        try
        {
            var bestIp = IpSyncProtocol.GetBestLanIPv4();
            var allIps = new List<string>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var b = uni.Address.GetAddressBytes();
                    if (b[0] == 127 || (b[0] == 169 && b[1] == 254) || (b[0] == 198 && (b[1] == 18 || b[1] == 19))) continue;
                    allIps.Add($"{uni.Address} ({nic.Name})");
                }
            }

            if (bestIp is not null)
            {
                items.Add(new DiagnosticCheckItem("局域网 IPv4 地址", "正常", $"首选 {bestIp}；全部可用：{string.Join(", ", allIps.Take(4))}"));
            }
            else
            {
                items.Add(new DiagnosticCheckItem("局域网 IPv4 地址", "警告", "未找到有效物理局域网 IPv4 地址"));
            }
        }
        catch (Exception e)
        {
            items.Add(new DiagnosticCheckItem("局域网 IPv4 地址", "警告", $"检测失败：{e.Message}"));
        }

        // 6. 数据目录权限与可写性
        try
        {
            if (!Directory.Exists(DataDir))
            {
                items.Add(new DiagnosticCheckItem("数据目录权限", "警告", $"目录不存在：{DataDir}"));
            }
            else if (IsReparsePoint(DataDir))
            {
                items.Add(new DiagnosticCheckItem("数据目录权限", "异常", $"目录为重解析点/符号链接，已拒绝：{DataDir}"));
            }
            else
            {
                var probe = Path.Combine(DataDir, $".diag_{Guid.NewGuid():N}.tmp");
                File.WriteAllText(probe, "ok");
                File.Delete(probe);
                items.Add(new DiagnosticCheckItem("数据目录权限", "正常", $"目录可写且非符号链接：{DataDir}"));
            }
        }
        catch (Exception e)
        {
            items.Add(new DiagnosticCheckItem("数据目录权限", "异常", $"写入探测失败（请以管理员身份运行）：{e.Message}"));
        }

        return items;
    }

    /// <summary>枚举本机当前连接及历史保存过的 Wi-Fi SSID 列表，供规则页「选择已连 Wi-Fi」使用。</summary>
    public static List<string> GetSavedWifiSsids()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();

        // 1) 优先添加当前正在连接的 Wi-Fi SSID
        try
        {
            foreach (var profile in Windows.Networking.Connectivity.NetworkInformation.GetConnectionProfiles())
            {
                if (profile?.IsWlanConnectionProfile != true) continue;
                var ssid = profile.WlanConnectionProfileDetails?.GetConnectedSsid()?.Trim();
                if (!string.IsNullOrEmpty(ssid) && seen.Add(ssid))
                    list.Add(ssid);
            }
        }
        catch { }

        // 2) 通过 netsh wlan show profiles 读取所有历史连接过的 Wi-Fi 配置
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = "wlan show profiles",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true,
            };
            using var p = System.Diagnostics.Process.Start(psi);
            if (p is not null)
            {
                var output = p.StandardOutput.ReadToEnd();
                p.WaitForExit(3000);
                foreach (var rawLine in output.Split('\n'))
                {
                    var line = rawLine.Trim();
                    if (!line.Contains("Profile", StringComparison.OrdinalIgnoreCase) && !line.Contains("配置文件", StringComparison.Ordinal))
                        continue;
                    var colonIdx = line.IndexOf(':');
                    if (colonIdx < 0) colonIdx = line.IndexOf('：');
                    if (colonIdx < 0 || colonIdx + 1 >= line.Length) continue;
                    var ssid = line[(colonIdx + 1)..].Trim();
                    if (!string.IsNullOrEmpty(ssid) && seen.Add(ssid))
                        list.Add(ssid);
                }
            }
        }
        catch { }

        return list;
    }
}
