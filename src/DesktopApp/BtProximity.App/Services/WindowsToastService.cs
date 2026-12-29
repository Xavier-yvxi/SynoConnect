using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace BtProximity.App;

/// <summary>
/// Windows 11/10 原生桌面通知服务：
/// - 解决管理员提权（requireAdministrator）未打包 WinUI3 应用无法使用 Windows App SDK AppNotificationManager 的问题；
/// - 统一注册显式 AUMID（SynoConnect.Desktop）、HKCU/HKLM AppUserModelId 元数据、PNG 图标以及带 PKEY_AppUserModel_ID 的开始菜单快捷方式；
/// - 优先使用系统原生 WinRT ToastNotificationManager（支持通知中心持久留存、点击激活与 Failed/Setting 诊断），失败时自动回退到 AppNotificationManager（非提权）及系统托盘气泡。
/// </summary>
public sealed class WindowsToastService : IDisposable
{
    public const string Aumid = "SynoConnect.Desktop";
    public const string AppDisplayName = "SynoConnect";

    static readonly Guid PkeyAppUserModelFmtId = new("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
    const uint PkeyAppUserModelIdPid = 5;

    readonly object _gate = new();
    readonly Queue<ToastNotification> _recentToasts = new();
    Action<string>? _onActivate;
    Action? _onStatusChanged;

    bool _initialized;
    bool _disposed;
    bool _aumidRegOk;
    bool _shortcutOk;
    bool _appSdkSupported;
    bool _appSdkRegistered;
    string? _iconPath;
    string? _initError;
    int _toastSeq;

    public string LastToastStatus { get; private set; } = "暂无通知发送记录";
    public bool? LastToastSucceeded { get; private set; }
    public string? RegistrationError => _initError;
    public bool IsAumidRegistered => _aumidRegOk;
    public bool IsShortcutReady => _shortcutOk;

    [DllImport("shell32.dll", SetLastError = true)]
    static extern int SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string appId);

    [DllImport("shell32.dll")]
    static extern int SHQueryUserNotificationState(out int pquns);

    [DllImport("ole32.dll")]
    static extern int PropVariantClear(ref PROPVARIANT pvar);

    public static void EnsureProcessAumid()
    {
        try
        {
            SetCurrentProcessExplicitAppUserModelID(Aumid);
        }
        catch { }
    }

    public void Initialize(Action<string>? onActivate, Action? onStatusChanged)
    {
        if (_disposed) return;
        _onActivate = onActivate;
        _onStatusChanged = onStatusChanged;

        EnsureProcessAumid();

        try
        {
            _appSdkSupported = Microsoft.Windows.AppNotifications.AppNotificationManager.IsSupported();
        }
        catch
        {
            _appSdkSupported = false;
        }

        _iconPath = PrepareNotificationIcon();

        var errors = new List<string>();
        _aumidRegOk = RegisterAumidMetadata(_iconPath, out var regErr);
        if (!_aumidRegOk && !string.IsNullOrWhiteSpace(regErr))
            errors.Add($"AUMID注册: {regErr}");

        _shortcutOk = EnsureStartMenuShortcuts(_iconPath, out var scErr);
        if (!_shortcutOk && !string.IsNullOrWhiteSpace(scErr))
            errors.Add($"快捷方式: {scErr}");

        _initError = errors.Count > 0 ? string.Join("；", errors) : null;
        _initialized = true;
    }

    public (bool Ok, string Channel, string Detail) ShowToast(
        string appLabel,
        string title,
        string text,
        TrayIconService? trayFallback,
        bool isTest = false,
        string? overrideIconPath = null,
        string? launchArgs = null,
        string? sourceDeviceName = null)
    {
        if (_disposed)
            return (false, "已关闭", "窗口已关闭");

        if (!_initialized)
            Initialize(_onActivate, _onStatusChanged);

        var safeApp = string.IsNullOrWhiteSpace(appLabel) ? AppDisplayName : appLabel.Trim();
        var header = string.IsNullOrWhiteSpace(title)
            ? (isTest ? safeApp : $"手机通知 · {safeApp}")
            : (isTest ? title.Trim() : $"{safeApp} · {title.Trim()}");
        var body = string.IsNullOrWhiteSpace(text) ? "(无正文内容)" : text.Trim();
        var fallbackHeader = isTest || string.IsNullOrWhiteSpace(sourceDeviceName)
            ? header : $"{sourceDeviceName.Trim()} · {header}";

        var nowStr = DateTime.Now.ToString("HH:mm:ss");
        var effectiveLaunch = string.IsNullOrWhiteSpace(launchArgs) ? "synoconnect://open" : launchArgs;
        var isProtocol = effectiveLaunch.StartsWith("synoconnect://", StringComparison.OrdinalIgnoreCase);

        // 1. 优先：系统原生 WinRT ToastNotificationManager（支持管理员提权进程 + 通知中心留存 + 协议激活）
        try
        {
            var notifier = ToastNotificationManager.CreateToastNotifier(Aumid);
            var attribution = isTest
                ? "本地通知测试 · SynoConnect"
                : (string.IsNullOrWhiteSpace(sourceDeviceName)
                    ? "来自手机 · SynoConnect"
                    : $"来自 {sourceDeviceName.Trim()} · SynoConnect");
            var xml = BuildToastXml(header, body, attribution, overrideIconPath, effectiveLaunch, isProtocol);
            var doc = new XmlDocument();
            doc.LoadXml(xml);

            var seq = Interlocked.Increment(ref _toastSeq);
            var toast = new ToastNotification(doc)
            {
                Tag = $"n{seq & 0xFFFF:X4}",
                Group = isTest ? "test" : "phone",
                ExpirationTime = DateTimeOffset.Now.AddDays(1),
            };

            toast.Activated += (_, args) =>
            {
                try
                {
                    var actArg = (args as ToastActivatedEventArgs)?.Arguments;
                    _onActivate?.Invoke(string.IsNullOrWhiteSpace(actArg) ? effectiveLaunch : actArg);
                }
                catch { }
            };

            toast.Failed += (_, args) =>
            {
                var hr = args.ErrorCode?.HResult ?? 0;
                var errMsg = args.ErrorCode?.Message ?? "未知错误";
                var fallbackMsg = TryBalloonFallback(trayFallback, fallbackHeader, body);
                var status = $"[{DateTime.Now:HH:mm:ss}] WinRT 通知投递失败 (0x{hr:X8}: {errMsg}){fallbackMsg}";
                UpdateLastResult(false, status);
            };

            lock (_gate)
            {
                _recentToasts.Enqueue(toast);
                while (_recentToasts.Count > 16) _recentToasts.Dequeue();
            }

            notifier.Show(toast);

            var setting = TryReadNotifierSetting(notifier);
            var envWarn = BuildSuppressionHint(setting);
            if (setting is NotificationSetting.DisabledForApplication
                or NotificationSetting.DisabledForUser
                or NotificationSetting.DisabledByGroupPolicy
                or NotificationSetting.DisabledByManifest)
            {
                var detail = $"已提交 WinRT 通知，但被系统设置拦截（{DescribeSetting(setting)}），请点击「系统通知设置」开启";
                UpdateLastResult(false, $"[{nowStr}] {detail}");
                return (false, "WinRT Toast", detail);
            }

            var okDetail = string.IsNullOrEmpty(envWarn)
                ? $"已推送到 Windows 通知中心（WinRT Toast · {safeApp}）"
                : $"已推送到 Windows 通知中心（WinRT Toast · {safeApp}；注意：{envWarn}）";
            UpdateLastResult(true, $"[{nowStr}] {okDetail}");
            return (true, "WinRT Toast", okDetail);
        }
        catch (Exception winrtEx)
        {
            var winrtErr = $"WinRT Toast 异常 0x{winrtEx.HResult:X8}: {winrtEx.Message}";

            // 2. 次选：非提权环境下尝试 Windows App SDK AppNotificationManager
            if (_appSdkSupported)
            {
                try
                {
                    EnsureAppSdkRegistered();
                    var notif = new Microsoft.Windows.AppNotifications.Builder.AppNotificationBuilder()
                        .AddText(TruncateSafe(fallbackHeader, 120))
                        .AddText(TruncateSafe(body, 280))
                        .BuildNotification();
                    Microsoft.Windows.AppNotifications.AppNotificationManager.Default.Show(notif);
                    var detail = $"已通过 Windows App SDK 发送（WinRT 回退，原错误: 0x{winrtEx.HResult:X8}）";
                    UpdateLastResult(true, $"[{nowStr}] {detail}");
                    return (true, "WindowsAppSDK", detail);
                }
                catch (Exception sdkEx)
                {
                    winrtErr += $"；WinAppSDK 失败 0x{sdkEx.HResult:X8}";
                }
            }

            // 3. 兜底：系统托盘气泡通知
            if (trayFallback is not null)
            {
                var (ok, win32Err) = trayFallback.ShowBalloon(fallbackHeader, body);
                if (ok)
                {
                    var detail = $"已回退到托盘气泡（{winrtErr}）";
                    UpdateLastResult(true, $"[{nowStr}] {detail}");
                    return (true, "托盘气泡", detail);
                }
                var failDetail = $"{winrtErr}；托盘气泡亦失败 (Win32={win32Err})";
                UpdateLastResult(false, $"[{nowStr}] {failDetail}");
                return (false, "失败", failDetail);
            }

            UpdateLastResult(false, $"[{nowStr}] {winrtErr}");
            return (false, "失败", winrtErr);
        }
    }

    public string GetDiagnosticSummary(bool interconnectListening, string? interconnectHint, bool isAdmin)
    {
        var listenPart = interconnectListening
            ? "互联监听：正常"
            : $"互联监听：{interconnectHint ?? "未监听"}";

        var modePart = isAdmin
            ? "WinRT Toast（管理员模式，绕过 WinAppSDK 提权限制）"
            : (_appSdkSupported ? "WinRT Toast + WinAppSDK" : "WinRT Toast");

        var regPart = _aumidRegOk
            ? (_shortcutOk ? "AUMID 与开始菜单快捷方式就绪" : "AUMID 已注册（快捷方式未就绪）")
            : $"AUMID 注册异常（{_initError ?? "未知"}）";

        var setting = TryQueryCurrentNotifierSetting();
        var permPart = DescribeSystemNotificationState(setting);

        return $"{listenPart}  |  通道：{modePart}\n" +
               $"注册：{regPart}  |  系统状态：{permPart}\n" +
               $"最近通知：{LastToastStatus}";
    }

    void EnsureAppSdkRegistered()
    {
        if (_appSdkRegistered) return;
        var mgr = Microsoft.Windows.AppNotifications.AppNotificationManager.Default;
        mgr.NotificationInvoked += (_, args) =>
        {
            try { _onActivate?.Invoke(string.IsNullOrWhiteSpace(args.Argument) ? "action=open" : args.Argument); } catch { }
        };
        mgr.Register();
        _appSdkRegistered = true;
    }

    string TryBalloonFallback(TrayIconService? trayFallback, string header, string body)
    {
        if (trayFallback is null) return "";
        try
        {
            var (ok, err) = trayFallback.ShowBalloon(header, body);
            return ok ? " -> 已回退托盘气泡" : $" -> 托盘气泡失败(Win32={err})";
        }
        catch
        {
            return "";
        }
    }

    void UpdateLastResult(bool ok, string status)
    {
        LastToastSucceeded = ok;
        LastToastStatus = status;
        try { _onStatusChanged?.Invoke(); } catch { }
    }

    string BuildToastXml(string header, string body, string attribution, string? overrideIconPath = null, string? launchArgs = null, bool isProtocol = false)
    {
        var escHeader = EscapeXml(TruncateSafe(header, 140));
        var escBody = EscapeXml(TruncateSafe(body, 360));
        var escAttr = EscapeXml(TruncateSafe(attribution, 80));
        var escLaunch = EscapeXml(string.IsNullOrWhiteSpace(launchArgs) ? "synoconnect://open" : launchArgs);
        var actAttr = isProtocol ? " activationType=\"protocol\"" : "";

        var chosenIcon = !string.IsNullOrWhiteSpace(overrideIconPath) && File.Exists(overrideIconPath)
            ? overrideIconPath
            : _iconPath;

        var iconElement = "";
        if (!string.IsNullOrWhiteSpace(chosenIcon) && File.Exists(chosenIcon))
        {
            try
            {
                var fileUri = new Uri(chosenIcon).AbsoluteUri;
                iconElement = $"<image placement=\"appLogoOverride\" src=\"{EscapeXml(fileUri)}\" />";
            }
            catch { }
        }

        return $"<toast launch=\"{escLaunch}\"{actAttr}>" +
               "<visual><binding template=\"ToastGeneric\">" +
               iconElement +
               $"<text>{escHeader}</text>" +
               $"<text>{escBody}</text>" +
               $"<text placement=\"attribution\">{escAttr}</text>" +
               "</binding></visual></toast>";
    }

    static string EscapeXml(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < raw.Length && char.IsLowSurrogate(raw[i + 1]))
                {
                    sb.Append(c);
                    sb.Append(raw[++i]);
                }
                continue;
            }
            if (char.IsLowSurrogate(c)) continue;
            if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0xFFFE || c == 0xFFFF)
                continue;
            sb.Append(c);
        }
        return SecurityElement.Escape(sb.ToString()) ?? "";
    }

    static string TruncateSafe(string s, int maxLen)
    {
        if (string.IsNullOrEmpty(s) || s.Length <= maxLen) return s;
        int len = maxLen;
        if (char.IsHighSurrogate(s[len - 1])) len--;
        return s[..len] + "…";
    }

    static NotificationSetting? TryReadNotifierSetting(ToastNotifier notifier)
    {
        try { return notifier.Setting; }
        catch { return null; }
    }

    static NotificationSetting? TryQueryCurrentNotifierSetting()
    {
        try
        {
            var notifier = ToastNotificationManager.CreateToastNotifier(Aumid);
            return notifier.Setting;
        }
        catch
        {
            return null;
        }
    }

    static string DescribeSetting(NotificationSetting? setting) => setting switch
    {
        NotificationSetting.Enabled => "已启用",
        NotificationSetting.DisabledForApplication => "应用通知已关闭",
        NotificationSetting.DisabledForUser => "系统全局通知已关闭",
        NotificationSetting.DisabledByGroupPolicy => "组策略已禁用通知",
        NotificationSetting.DisabledByManifest => "清单已禁用通知",
        null => "待首次通知激活",
        _ => setting.ToString() ?? "未知"
    };

    static string BuildSuppressionHint(NotificationSetting? setting)
    {
        var hints = new List<string>();
        if (IsGlobalToastDisabledInRegistry())
            hints.Add("Windows 通知总开关已关闭");
        if (IsAppToastDisabledInRegistry())
            hints.Add("SynoConnect 通知开关已关闭");
        var quns = QueryUserNotificationStateText();
        if (!string.IsNullOrEmpty(quns))
            hints.Add(quns);
        return string.Join("，", hints);
    }

    static string DescribeSystemNotificationState(NotificationSetting? setting)
    {
        if (IsGlobalToastDisabledInRegistry())
            return "Windows 全局通知总开关已关闭";
        if (IsAppToastDisabledInRegistry())
            return "SynoConnect 应用通知已关闭";
        var baseText = DescribeSetting(setting);
        var quns = QueryUserNotificationStateText();
        return string.IsNullOrEmpty(quns) ? baseText : $"{baseText}（{quns}）";
    }

    static bool IsGlobalToastDisabledInRegistry()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\PushNotifications");
            var v = k?.GetValue("ToastEnabled");
            return v is int i && i == 0;
        }
        catch { return false; }
    }

    static bool IsAppToastDisabledInRegistry()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\{Aumid}");
            var v = k?.GetValue("Enabled");
            return v is int i && i == 0;
        }
        catch { return false; }
    }

    static string? QueryUserNotificationStateText()
    {
        try
        {
            if (SHQueryUserNotificationState(out int state) != 0) return null;
            return state switch
            {
                3 => "全屏独占模式（横幅可能暂存通知中心）",
                4 => "演示模式（免打扰）",
                6 => "专注助手/免打扰时段（横幅可能静音进入通知中心）",
                _ => null
            };
        }
        catch { return null; }
    }

    static string? PrepareNotificationIcon()
    {
        var icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico");
        if (!File.Exists(icoPath)) return null;

        try
        {
            var pngBytes = ExtractLargestPngFromIco(icoPath);
            if (pngBytes is not null && pngBytes.Length > 0)
            {
                var dir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "SynoConnect");
                Directory.CreateDirectory(dir);
                var pngPath = Path.Combine(dir, "AppIcon.png");
                if (!File.Exists(pngPath) || new FileInfo(pngPath).Length != pngBytes.Length)
                {
                    File.WriteAllBytes(pngPath, pngBytes);
                }
                return pngPath;
            }
        }
        catch { }

        return icoPath;
    }

    static byte[]? ExtractLargestPngFromIco(string icoPath)
    {
        var data = File.ReadAllBytes(icoPath);
        if (data.Length < 6) return null;
        ushort type = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(2, 2));
        ushort count = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(4, 2));
        if (type != 1 || count == 0 || 6 + count * 16 > data.Length) return null;

        byte[]? best = null;
        int bestDim = -1;
        ReadOnlySpan<byte> pngSig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

        for (int i = 0; i < count; i++)
        {
            int entryOff = 6 + i * 16;
            int w = data[entryOff] == 0 ? 256 : data[entryOff];
            int h = data[entryOff + 1] == 0 ? 256 : data[entryOff + 1];
            int size = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(entryOff + 8, 4));
            int imgOff = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(entryOff + 12, 4));
            if (size <= 8 || imgOff < 0 || imgOff + size > data.Length) continue;
            if (!data.AsSpan(imgOff, 8).SequenceEqual(pngSig)) continue;
            int dim = Math.Max(w, h);
            if (dim > bestDim)
            {
                bestDim = dim;
                best = data.AsSpan(imgOff, size).ToArray();
            }
        }
        return best;
    }

    static bool RegisterAumidMetadata(string? iconPath, out string? error)
    {
        error = null;
        bool hkcuOk = false;
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{Aumid}");
            k.SetValue("DisplayName", AppDisplayName, RegistryValueKind.String);
            k.SetValue("ShowInSettings", 1, RegistryValueKind.DWord);
            if (!string.IsNullOrWhiteSpace(iconPath) && File.Exists(iconPath))
            {
                k.SetValue("IconUri", iconPath, RegistryValueKind.String);
            }
            hkcuOk = true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
        }

        // 提权运行时同步写入 HKLM，避免不同完整性上下文解析不到应用名称与图标
        if (SystemBridge.IsAdministrator())
        {
            try
            {
                using var k = Registry.LocalMachine.CreateSubKey($@"SOFTWARE\Classes\AppUserModelId\{Aumid}");
                k.SetValue("DisplayName", AppDisplayName, RegistryValueKind.String);
                k.SetValue("ShowInSettings", 1, RegistryValueKind.DWord);
                if (!string.IsNullOrWhiteSpace(iconPath) && File.Exists(iconPath))
                {
                    k.SetValue("IconUri", iconPath, RegistryValueKind.String);
                }
            }
            catch { }
        }

        RegisterProtocolHandler();
        return hkcuOk;
    }

    static void RegisterProtocolHandler()
    {
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return;
        var cmd = $"\"{exePath}\" --toast-uri \"%1\"";

        void WriteToRoot(RegistryKey root, string prefix)
        {
            try
            {
                using var proto = root.CreateSubKey($@"{prefix}synoconnect");
                proto.SetValue("", "URL:SynoConnect Protocol", RegistryValueKind.String);
                proto.SetValue("URL Protocol", "", RegistryValueKind.String);
                using var openCmd = root.CreateSubKey($@"{prefix}synoconnect\shell\open\command");
                openCmd.SetValue("", cmd, RegistryValueKind.String);
            }
            catch { }
        }

        WriteToRoot(Registry.CurrentUser, @"Software\Classes\");
        if (SystemBridge.IsAdministrator())
        {
            WriteToRoot(Registry.LocalMachine, @"SOFTWARE\Classes\");
        }
    }

    static bool EnsureStartMenuShortcuts(string? iconPath, out string? error)
    {
        error = null;
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            error = "无法定位可执行文件路径";
            return false;
        }
        var workDir = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory;
        var icoForShortcut = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico");
        if (!File.Exists(icoForShortcut)) icoForShortcut = exePath;

        bool anyOk = false;
        try
        {
            var userPrograms = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
            if (!string.IsNullOrWhiteSpace(userPrograms))
            {
                Directory.CreateDirectory(userPrograms);
                var userLnk = Path.Combine(userPrograms, "SynoConnect.lnk");
                EnsureShortcutFile(userLnk, exePath, workDir, icoForShortcut, Aumid);
                anyOk = true;
            }
        }
        catch (Exception ex)
        {
            error = ex.Message;
        }

        if (SystemBridge.IsAdministrator())
        {
            try
            {
                var commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
                if (!string.IsNullOrWhiteSpace(commonPrograms))
                {
                    Directory.CreateDirectory(commonPrograms);
                    var commonLnk = Path.Combine(commonPrograms, "SynoConnect.lnk");
                    EnsureShortcutFile(commonLnk, exePath, workDir, icoForShortcut, Aumid);
                    anyOk = true;
                }
            }
            catch (Exception ex)
            {
                error ??= ex.Message;
            }
        }

        return anyOk;
    }

    static void EnsureShortcutFile(string lnkPath, string exePath, string workDir, string iconPath, string aumid)
    {
        if (File.Exists(lnkPath) && ShortcutMatches(lnkPath, exePath, aumid))
            return;

        var link = (IShellLinkW)new CShellLink();
        try
        {
            link.SetPath(exePath);
            link.SetWorkingDirectory(workDir);
            link.SetDescription("SynoConnect 桌面管理与跨设备互联");
            link.SetIconLocation(iconPath, 0);

            var store = (IPropertyStore)link;
            var key = new PROPERTYKEY(PkeyAppUserModelFmtId, PkeyAppUserModelIdPid);
            var pv = PROPVARIANT.FromString(aumid);
            try
            {
                store.SetValue(ref key, ref pv);
                store.Commit();
            }
            finally
            {
                PropVariantClear(ref pv);
            }

            ((IPersistFile)link).Save(lnkPath, true);
        }
        finally
        {
            Marshal.FinalReleaseComObject(link);
        }
    }

    static bool ShortcutMatches(string lnkPath, string expectedExe, string expectedAumid)
    {
        var link = (IShellLinkW)new CShellLink();
        try
        {
            ((IPersistFile)link).Load(lnkPath, 0);
            var sb = new StringBuilder(1024);
            link.GetPath(sb, sb.Capacity, IntPtr.Zero, 0);
            if (!string.Equals(sb.ToString(), expectedExe, StringComparison.OrdinalIgnoreCase))
                return false;

            var store = (IPropertyStore)link;
            var key = new PROPERTYKEY(PkeyAppUserModelFmtId, PkeyAppUserModelIdPid);
            store.GetValue(ref key, out var pv);
            try
            {
                if (pv.vt != 31 || pv.pwszVal == IntPtr.Zero) return false;
                var cur = Marshal.PtrToStringUni(pv.pwszVal);
                return string.Equals(cur, expectedAumid, StringComparison.Ordinal);
            }
            finally
            {
                PropVariantClear(ref pv);
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            Marshal.FinalReleaseComObject(link);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        lock (_gate)
        {
            _recentToasts.Clear();
        }
        if (_appSdkRegistered)
        {
            _appSdkRegistered = false;
            try { Microsoft.Windows.AppNotifications.AppNotificationManager.Default.Unregister(); } catch { }
        }
    }

    [ComImport, Guid("00021401-0000-0000-C000-000000000046"), ClassInterface(ClassInterfaceType.None)]
    class CShellLink { }

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out ushort pwHotkey);
        void SetHotkey(ushort wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport, Guid("0000010b-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPersistFile
    {
        void GetClassID(out Guid pClassID);
        [PreserveSig] int IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    struct PROPERTYKEY
    {
        public Guid fmtid;
        public uint pid;
        public PROPERTYKEY(Guid fmtid, uint pid) { this.fmtid = fmtid; this.pid = pid; }
    }

    [StructLayout(LayoutKind.Explicit)]
    struct PROPVARIANT
    {
        [FieldOffset(0)] public ushort vt;
        [FieldOffset(8)] public IntPtr pwszVal;
        [FieldOffset(16)] public ulong pad;

        public static PROPVARIANT FromString(string s) => new()
        {
            vt = 31, // VT_LPWSTR
            pwszVal = Marshal.StringToCoTaskMemUni(s)
        };
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore
    {
        void GetCount(out uint cProps);
        void GetAt(uint iProp, out PROPERTYKEY pkey);
        void GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
        void SetValue(ref PROPERTYKEY key, ref PROPVARIANT pv);
        void Commit();
    }
}
