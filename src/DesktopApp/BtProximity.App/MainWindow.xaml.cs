using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using System.Text.Json;
using BtProximity.Core;
using BtProximity.Protocol;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;
using Windows.Storage.Pickers;
using Windows.Storage.Streams;
using WinRT.Interop;

namespace BtProximity.App;

public sealed partial class MainWindow : Window
{
    readonly DispatcherTimer _timer;
    readonly CancellationTokenSource _windowCts = new();
    AppServiceConfig _config = new();
    bool _isAdmin;
    long _nextDesktopListenerRetry;
    bool _closed;
    bool _clipboardSyncUiReady;
    readonly object _clipboardGate = new();
    ClipboardSyncServer? _clipboardServer;
    string? _pcClipboardText;
    long _pcClipboardSeq;
    string? _lastAppliedFromPhoneText;
    string? _lastQueuedFromPhoneText;
    int _pendingPhoneClipApplies;
    byte[]? _suppressedClipboardHash;
    readonly List<string> _clipboardHistory = [];
    readonly List<string> _clipboardRawItems = [];
    bool _interconnectUiReady;
    readonly object _interconnectGate = new();
    InterconnectServer? _interconnectServer;
    long _pcInboxSeq = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    readonly List<PcInboxItem> _pcInbox = [];
    sealed record PendingPcFileEntry(
        string FileName,
        string? FilePath,
        byte[]? Data,
        long FileSize,
        DateTimeOffset AddedAt,
        string? TargetIp,
        string? TempCleanupPath = null,
        string? SourcePath = null,
        DateTime SourceWriteTimeUtc = default);
    readonly Dictionary<string, PendingPcFileEntry> _pendingPcFiles = new();
    readonly HashSet<string> _tempQueuedZipFiles = new(StringComparer.OrdinalIgnoreCase);
    sealed class IncomingStreamState
    {
        public required string FileName { get; init; }
        public required string PartPath { get; init; }
        public required long ExpectedSize { get; init; }
        public long BytesWritten { get; set; }
        public required FileStream Stream { get; init; }
        public DateTimeOffset LastActive { get; set; }
        public long LastUiProgressTick { get; set; }
        public TransferPopupWindow? Popup { get; set; }
        public bool Cancelled { get; set; }
    }
    readonly Dictionary<string, IncomingStreamState> _incomingStreams = new();
    readonly Dictionary<string, (string? Sha256, TaskCompletionSource<string?> Completion)> _finishingIncomingStreams = new();
    readonly Dictionary<string, (string? Sha256, string Response, DateTimeOffset CompletedAt)> _completedIncomingStreams = new();
    LocalSendServer? _localSendServer;
    readonly List<string> _interconnectFeed = [];
    List<SystemBridge.DeviceProfileRecord> _savedDevices = [];
    readonly Dictionary<string, (string DeviceName, DateTimeOffset LastSeen)> _onlinePhones = new();
    readonly List<string?> _interconnectTargetIps = [null];
    PhoneMirrorWindow? _mirrorWindow;
    string? _mirrorTargetIp;
    TrayIconService? _trayIcon;
    bool _forceExit;
    bool _dialogOpen;
    int _refreshingStatus;
    long _lastRecentLogPollTick;
    long _lastSeenLockReceiptUtcMs;
    int _pollingLockReceipts;
    LogSummary? _lastLiveSummary;
    bool _usedLogFallbackForOverview;
    SolidColorBrush? _heroGreenBrush;
    SolidColorBrush? _heroGrayBrush;
    SolidColorBrush? _btnStartGreenBrush;
    SolidColorBrush? _btnStopRedBrush;
    bool _serviceRunning;
    string[] _rawLogLines = [];
    sealed record RecentFileItem(string Direction, string FileName, long FileSize, string FullPath, DateTimeOffset Time);
    readonly List<RecentFileItem> _recentInterconnectFiles = [];

    public MainWindow()
    {
        InitializeComponent();

        TrySetWindowSize(1020, 720);
        try
        {
            if (Microsoft.UI.Composition.SystemBackdrops.MicaController.IsSupported())
                SystemBackdrop = new MicaBackdrop();
        }
        catch { }
        try
        {
            ExtendsContentIntoTitleBar = true;
            SetTitleBar(AppTitleBar);
        }
        catch { }
        ApplyTitleBarTheme();
        if (Content is FrameworkElement fe)
        {
            fe.ActualThemeChanged += (_, _) => ApplyTitleBarTheme();
        }

        _isAdmin = SystemBridge.IsAdministrator();
        AdminBadge.Visibility = _isAdmin ? Visibility.Collapsed : Visibility.Visible;
        OverviewAdminBar.IsOpen = !_isAdmin;

        NavView.SelectedItem = NavView.MenuItems[0];
        LoadConfigIntoUi();
        var initLang = AppLoc.LoadInitialLanguage(_config.Language);
        _config.Language = initLang;
        _languageUiReady = false;
        CmbLanguage.SelectedIndex = AppLoc.IsEnglish ? 1 : 0;
        _languageUiReady = true;
        RefreshStatusAndLogs();
        InitClipboardSync();
        InitInterconnect();
        RefreshInterconnectTargets();
        InitTrayIcon();
        InitSynoShareAndNav();
        InitWindowsNotifications();
        ApplyLanguage();
        if (!_config.OnboardingCompleted && !App.LaunchedMinimized)
        {
            ShowOnboarding(0);
        }
        _pageGuidesReady = true;
        if (!App.LaunchedMinimized && OnboardingOverlay.Visibility != Visibility.Visible)
            TryShowPageGuideOnce("overview");

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) =>
        {
            if (_closed) return;
            if (AppWindow.IsVisible)
            {
                RefreshStatusAndLogs();
                UpdateSynoShareUi();
            }
            else
            {
                _ = PollLockReceiptsInBackgroundAsync();
                if (_synoShareHost is not null)
                {
                    var (vis, _) = _synoShareHost.GetVisibility();
                    if (vis == ShareVisibility.Everyone10Min)
                        _trayFlyout?.UpdateShareVisibility(GetShareVisibilityShortText());
                }
            }
            var now = Environment.TickCount64;
            if (now >= _nextDesktopListenerRetry)
            {
                _nextDesktopListenerRetry = now + 10_000;
                if (_config.ClipboardSyncEnabled && _clipboardServer is null) SyncClipboardServerState();
                if (_config.InterconnectEnabled && _interconnectServer is null) SyncInterconnectServerState();
            }
            _ = PollLocalClipboardAsync();
        };
        _timer.Start();

        Activated += (_, _) =>
        {
            if (!_closed && AppWindow.IsVisible)
            {
                RefreshStatusAndLogs();
                ProcessPendingCliSends();
            }
        };

        Closed += (_, _) =>
        {
            _closed = true;
            _timer.Stop();
            var dz = _dropZoneWindow;
            _dropZoneWindow = null;
            try { dz?.Close(); } catch { }
            var mw = _mirrorWindow;
            _mirrorWindow = null;
            try { mw?.Close(); } catch { }
            var tf = _trayFlyout;
            _trayFlyout = null;
            try { tf?.Close(); } catch { }
            DisposeSynoShare();
            _taskbarWidget?.Dispose();
            _taskbarWidget = null;
            _toastService?.Dispose();
            _toastService = null;
            _trayIcon?.Dispose();
            _trayIcon = null;
            StopClipboardServer();
            StopInterconnectServer();
            StopDirect();
            StopLocalSendServer();
            CloseAllIncomingStreams();
            try { _windowCts.Cancel(); } catch { }
            try { _windowCts.Dispose(); } catch { }
        };
    }

    DropZoneWindow? _dropZoneWindow;
    TrayFlyoutWindow? _trayFlyout;
    TaskbarWidgetService? _taskbarWidget;
    bool _rulesUiReady;
    bool _languageUiReady;
    string? _latestPhoneStatusSummary;
    int? _latestPhoneBatteryPct;
    bool _latestPhoneCharging;
    int? _latestObservedRssi;
    DateTimeOffset _lastLowBatteryToastAt = DateTimeOffset.MinValue;

    WindowsToastService? _toastService;

    void InitWindowsNotifications()
    {
        try
        {
            _toastService = new WindowsToastService();
            _toastService.Initialize(
                onActivate: arg => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    HandleToastActivationUri(arg);
                }),
                onStatusChanged: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (!_closed) RefreshToastDiagStatus();
                }));
        }
        catch { }
        RefreshToastDiagStatus();
    }

    void RefreshToastDiagStatus()
    {
        if (_closed) return;
        try
        {
            TxtToastDiagStatus.Text = _toastService?.GetDiagnosticSummary(
                _interconnectServer is not null,
                TxtInterconnectStatus.Text,
                _isAdmin) ?? "通知服务未初始化";
        }
        catch { }
    }

    (bool Ok, string Channel, string Detail) ShowWindowsToast(
        string appLabel,
        string title,
        string text,
        bool isTest = false,
        string? overrideIconPath = null,
        string? launchArgs = null,
        string? sourceDeviceName = null)
    {
        (bool Ok, string Channel, string Detail) result = _toastService is not null
            ? _toastService.ShowToast(appLabel, title, text, _trayIcon, isTest, overrideIconPath, launchArgs, sourceDeviceName)
            : (false, "未初始化", "桌面通知服务未初始化");
        RefreshToastDiagStatus();
        if (!result.Ok)
        {
            AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] [系统通知提醒] {result.Detail}");
        }
        return result;
    }

    void InitTrayIcon()
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            var icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico");
            var pngIconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.png");
            var aboutIconPath = File.Exists(pngIconPath) ? pngIconPath : icoPath;
            if (File.Exists(aboutIconPath))
            {
                try { TitleAppIcon.Source = ImgAboutAppIcon.Source = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage(new Uri(aboutIconPath)); } catch { }
            }
            _trayFlyout = new TrayFlyoutWindow(
                onOpenMain: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    AppWindow.Show();
                    Activate();
                    RefreshStatusAndLogs();
                }),
                onMirror: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    BtnPhoneMirror_Click(this, new RoutedEventArgs());
                }),
                onSendFile: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    BtnSendFileToPhone_Click(this, new RoutedEventArgs());
                }),
                onToggleDropZone: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    BtnToggleDropZone_Click(this, new RoutedEventArgs());
                }),
                onRingPhone: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    BtnRingPhone_Click(this, new RoutedEventArgs());
                }),
                onSyncClipboard: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    _ = PollLocalClipboardAsync();
                }),
                onOpenReceivedDir: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    BtnOpenReceivedDir_Click(this, new RoutedEventArgs());
                }),
                getClipboardHistory: () =>
                {
                    lock (_clipboardGate) return _clipboardRawItems.ToList();
                },
                onCopyClipboardItem: text =>
                {
                    TrySetWin32ClipboardText(text, hwnd, out _);
                },
                getShareVisibilityText: GetShareVisibilityShortText,
                onCycleShareVisibility: CycleShareVisibilityFromFlyout);

            _trayIcon = new TrayIconService(
                hwnd,
                icoPath,
                "SynoConnect",
                onShow: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    AppWindow.Show();
                    Activate();
                    RefreshStatusAndLogs();
                }),
                onMirror: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    BtnPhoneMirror_Click(this, new RoutedEventArgs());
                }),
                onExit: () => DispatcherQueue.TryEnqueue(() =>
                {
                    _forceExit = true;
                    Close();
                }),
                onToggleFlyout: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (!_closed)
                    {
                        _trayFlyout?.ToggleFlyout(openClipboardDirectly: false);
                        _taskbarWidget?.BringToFront();
                    }
                }),
                onToggleClipboardFlyout: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (!_closed)
                    {
                        _trayFlyout?.ToggleFlyout(openClipboardDirectly: true);
                        _taskbarWidget?.BringToFront();
                    }
                }));

            _taskbarWidget = new TaskbarWidgetService(
                onClick: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (!_closed)
                    {
                        _trayFlyout?.ToggleFlyout(openClipboardDirectly: false, anchorCenterX: _taskbarWidget?.AnchorCenterX);
                        _taskbarWidget?.BringToFront();
                    }
                }),
                customX: _config.TaskbarWidgetCustomX,
                onCustomXChanged: x =>
                {
                    _config.TaskbarWidgetCustomX = x;
                    if (_isAdmin)
                    {
                        try { SystemBridge.SaveConfig(_config); } catch { }
                    }
                },
                onRightClick: () => DispatcherQueue.TryEnqueue(() =>
                {
                    if (!_closed) _trayIcon?.ShowContextMenu();
                }));
            _taskbarWidget.SetEnabled(_config.TaskbarWidgetEnabled);
            _trayIcon?.SetAllIconsVisible(!_config.TaskbarWidgetEnabled);

            AppWindow.Closing += (_, args) =>
            {
                if (!_forceExit)
                {
                    args.Cancel = true;
                    AppWindow.Hide();
                }
            };
        }
        catch { }
    }

    void TrySetWindowSize(int logicalWidth, int logicalHeight)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            var id = Win32Interop.GetWindowIdFromWindow(hwnd);
            var scale = GetDpiScale(hwnd);
            var appWnd = AppWindow.GetFromWindowId(id);
            appWnd?.Resize(new SizeInt32(
                (int)Math.Round(logicalWidth * scale),
                (int)Math.Round(logicalHeight * scale)));
            var ico = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico");
            if (File.Exists(ico)) appWnd?.SetIcon(ico);
        }
        catch { }
    }

    static double GetDpiScale(IntPtr hwnd)
    {
        try
        {
            var dpi = GetDpiForWindow(hwnd);
            return dpi > 0 ? dpi / 96.0 : 1.0;
        }
        catch { return 1.0; }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern uint GetDpiForWindow(IntPtr hwnd);

    void ApplyTitleBarTheme()
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            var id = Win32Interop.GetWindowIdFromWindow(hwnd);
            var tb = AppWindow.GetFromWindowId(id)?.TitleBar;
            if (tb is null) return;

            var isDark = (Content as FrameworkElement)?.ActualTheme == ElementTheme.Dark;
            tb.ButtonBackgroundColor = Colors.Transparent;
            tb.ButtonInactiveBackgroundColor = Colors.Transparent;
            tb.ButtonForegroundColor = isDark ? Colors.White : ColorHelper.FromArgb(255, 24, 24, 24);
            tb.ButtonInactiveForegroundColor = isDark
                ? ColorHelper.FromArgb(255, 160, 160, 160)
                : ColorHelper.FromArgb(255, 120, 120, 120);
            tb.ButtonHoverForegroundColor = isDark ? Colors.White : Colors.Black;
            tb.ButtonHoverBackgroundColor = isDark
                ? ColorHelper.FromArgb(30, 255, 255, 255)
                : ColorHelper.FromArgb(20, 0, 0, 0);
        }
        catch { }
    }

    void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItemContainer?.Tag is not string tag) return;
        if (_activePageGuideTag != null)
        {
            if (tag == _activePageGuideTag) return;
            LeaveGuide(GuideExit.Paused);
        }

        PageOverview.Visibility = tag == "overview" ? Visibility.Visible : Visibility.Collapsed;
        PagePair.Visibility = tag == "pair" ? Visibility.Visible : Visibility.Collapsed;
        PageRules.Visibility = tag == "rules" ? Visibility.Visible : Visibility.Collapsed;
        PageSecurity.Visibility = tag == "security" ? Visibility.Visible : Visibility.Collapsed;
        PageLogs.Visibility = tag == "logs" ? Visibility.Visible : Visibility.Collapsed;
        PageClipboard.Visibility = tag == "clipboard" ? Visibility.Visible : Visibility.Collapsed;
        PageInterconnect.Visibility = tag == "interconnect" ? Visibility.Visible : Visibility.Collapsed;
        PageDevices.Visibility = tag == "devices" ? Visibility.Visible : Visibility.Collapsed;
        PageAbout.Visibility = tag == "about" ? Visibility.Visible : Visibility.Collapsed;

        if (tag == "overview") RefreshStatusAndLogs();
        if (tag == "pair") TryAutoLoadQr();
        if (tag == "security") RefreshSecurityStatus();
        if (tag == "logs") RefreshStatusAndLogs(forceLogRead: true);
        if (tag == "clipboard") _ = PollLocalClipboardAsync();
        if (tag == "interconnect") { RefreshSavedDevicesUi(); RefreshInterconnectTargets(); RefreshToastDiagStatus(); }
        if (tag == "devices") RefreshDevicesPage();

        if (_pageGuidesReady && OnboardingOverlay.Visibility != Visibility.Visible)
        {
            TryShowPageGuideOnce(tag);
        }
    }

    string _lastPolicyAuth = "暂无";

    void RenderPolicy()
    {
        var source = _config.Source;
        var dryRun = _config.DryRun;
        var lockEnabled = _config.LockEnabled;
        var awaySec = _config.AwayAfterSeconds;
        var presentSec = _config.PresentAfterSeconds;
        var modeText = source.ToLowerInvariant() switch
        {
            "ble" => "仅 BLE 挑战应答（独立在场）",
            "hybrid" => "混合（Wi-Fi Direct / 局域网 + BLE）",
            "auto" => "自动（BLE 在场认证）",
            "p2p" => "仅局域网 / Wi-Fi Direct TCP",
            _ => "经典蓝牙连接状态"
        };
        var dryText = dryRun ? "演练模式（不锁屏）" : (lockEnabled ? "自动锁屏已开启" : "自动锁屏已关闭");
        OverviewSummaryText.Text =
            $"检测源：{modeText}\n离开锁屏：断开 {awaySec:0.###} 秒后触发\n靠近判定：{presentSec:0.###} 秒\n锁屏模式：{dryText}\n最近认证：{_lastPolicyAuth}";
    }

    void ProcessLockReceipts()
    {
        lock (_interconnectGate)
        {
            if (_serviceLockReceiptPath is not { } path || !File.Exists(path)) return;
            try
            {
                var times = System.Text.Json.JsonSerializer.Deserialize<long[]>(File.ReadAllText(path)) ?? [];
                foreach (var receiptTime in times.Order())
                {
                    if (receiptTime <= _lastSeenLockReceiptUtcMs) continue;
                    EnqueuePcInbox("lock_receipt", url: "电脑已锁屏",
                        fileId: receiptTime.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    _lastSeenLockReceiptUtcMs = receiptTime;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                System.Diagnostics.Debug.WriteLine($"Service lock receipts could not be read: {ex.GetType().Name}");
            }
        }
    }

    async Task PollLockReceiptsInBackgroundAsync()
    {
        if (_closed) return;
        if (Interlocked.CompareExchange(ref _pollingLockReceipts, 1, 0) != 0) return;
        try
        {
            await Task.Run(ProcessLockReceipts, _windowCts.Token).ConfigureAwait(false);
        }
        catch { }
        finally
        {
            Interlocked.Exchange(ref _pollingLockReceipts, 0);
        }
    }

    void RefreshStatusAndLogs(bool forceLogRead = false)
    {
        if (_closed) return;
        if (Interlocked.CompareExchange(ref _refreshingStatus, 1, 0) != 0) return;

        var ipcEnabled = _config.IpcEnabled;
        var isAdmin = _isAdmin;
        var overviewVisible = PageOverview.Visibility == Visibility.Visible;
        var logsVisible = PageLogs.Visibility == Visibility.Visible;
        var ct = _windowCts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                var svc = SystemBridge.GetServiceStatus();
                var running = svc == "运行中";

                LogSummary? liveSummary = running
                    ? await SystemBridge.TryReadLiveSummaryAsync(ct).ConfigureAwait(false)
                    : null;

                bool summaryChanged = false;
                if (liveSummary is not null)
                {
                    _usedLogFallbackForOverview = false;
                    ProcessLockReceipts();
                    if (!Equals(liveSummary, _lastLiveSummary))
                    {
                        _lastLiveSummary = liveSummary;
                        summaryChanged = true;
                    }
                }
                else if (!running)
                {
                    _usedLogFallbackForOverview = false;
                }

                string[]? reversedLines = null;
                string? newRecentText = null;
                LogSummary summary;

                bool needFullLogs = forceLogRead || logsVisible;
                bool needFallbackSummary = running && liveSummary is null && !_usedLogFallbackForOverview;

                if (needFullLogs || needFallbackSummary)
                {
                    var lines = SystemBridge.ReadLogTail(needFallbackSummary ? 1000 : 200);
                    if (needFallbackSummary) _usedLogFallbackForOverview = true;
                    if (liveSummary is not null)
                    {
                        summary = liveSummary;
                    }
                    else
                    {
                        var historical = SystemBridge.ParseSummary(lines);
                        summary = historical with { RssiText = "—", LastAuthText = $"历史记录：{historical.LastAuthText}（实时状态不可用）" };
                        _lastLiveSummary = summary;
                    }

                    if (needFullLogs)
                    {
                        var logSlice = lines.Length > 200 ? lines[^200..] : lines;
                        reversedLines = logSlice.Reverse().ToArray();
                    }

                    if (overviewVisible)
                    {
                        var recentLines = lines.Length > 10 ? lines[^10..] : lines;
                        newRecentText = string.Join(Environment.NewLine, recentLines.Reverse());
                        _lastRecentLogPollTick = Environment.TickCount64;
                    }
                }
                else
                {
                    summary = liveSummary ?? _lastLiveSummary ?? new LogSummary("未知", "未知", "暂无", "—", "—");
                    if (overviewVisible)
                    {
                        long nowTick = Environment.TickCount64;
                        if (summaryChanged || nowTick - _lastRecentLogPollTick >= 5000)
                        {
                            _lastRecentLogPollTick = nowTick;
                            var tail10 = SystemBridge.ReadLogTail(10);
                            newRecentText = string.Join(Environment.NewLine, tail10.Reverse());
                        }
                    }
                }

                if (!running)
                    summary = new LogSummary("未连接", "未知", "守护服务未运行", "—", "—");
                var pairingFile = Path.Combine(SystemBridge.DataDir, "pairing.bin");
                var hasV1 = File.Exists(pairingFile);
                var hasV2 = SystemBridge.HasV2PublicKey();
                var cpReg = SystemBridge.IsCredentialProviderRegistered();
                var lanIpText = GetLocalLanIpSummary();

                DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    HeroTitle.Text = running ? AppLoc.T("服务运行中", "Service Running") : AppLoc.T($"服务状态：{svc}", $"Service: {svc}");
                    HeroSubtitle.Text = running
                        ? AppLoc.T("SynoConnect 正在后台守护你的电脑", "SynoConnect is protecting your PC in the background")
                        : AppLoc.T("SynoConnect 服务当前未处于运行状态", "SynoConnect background service is not running");

                    _heroGreenBrush ??= new SolidColorBrush(ColorHelper.FromArgb(255, 16, 124, 65));
                    _heroGrayBrush ??= new SolidColorBrush(ColorHelper.FromArgb(255, 120, 120, 120));
                    HeroIconBg.Background = running ? _heroGreenBrush : _heroGrayBrush;

                    _serviceRunning = running;
                    _btnStartGreenBrush ??= new SolidColorBrush(ColorHelper.FromArgb(255, 22, 163, 74));
                    _btnStopRedBrush ??= new SolidColorBrush(ColorHelper.FromArgb(255, 220, 38, 38));
                    BtnToggleService.Content = running ? AppLoc.T("停止", "Stop") : AppLoc.T("启动", "Start");
                    BtnToggleService.Background = running ? _btnStopRedBrush : _btnStartGreenBrush;

                    MetricState.Text = summary.StateText;
                    MetricLink.Text = summary.LinkText;
                    MetricRssi.Text = summary.RssiText;
                    if (!string.IsNullOrWhiteSpace(summary.RssiText) &&
                        summary.RssiText.EndsWith("dBm", StringComparison.OrdinalIgnoreCase) &&
                        int.TryParse(summary.RssiText.Replace("dBm", "", StringComparison.OrdinalIgnoreCase).Trim(), out var parsedRssi))
                    {
                        _latestObservedRssi = parsedRssi;
                        TxtLiveRssiHint.Text = $"当前实时 RSSI：{parsedRssi} dBm（建议靠近 {Math.Clamp(parsedRssi - 8, -90, -30)} / 离开 {Math.Clamp(parsedRssi - 22, -100, -45)} dBm）";
                    }
                    else
                    {
                        _latestObservedRssi = null;
                        TxtLiveRssiHint.Text = "暂无新鲜 RSSI 读数，请等待下一次蓝牙扫描";
                    }
                    MetricLatency.Text = summary.LatencyText;

                    var manualHost = _config.P2pHost?.Trim();
                    if (!string.IsNullOrWhiteSpace(manualHost) &&
                        !string.Equals(manualHost, "auto", StringComparison.OrdinalIgnoreCase))
                    {
                        List<string> activeIps;
                        lock (_interconnectGate)
                        {
                            var cutoff = DateTimeOffset.Now.AddMinutes(-30);
                            activeIps = _onlinePhones.Where(x => x.Value.LastSeen >= cutoff).Select(x => x.Key).ToList();
                        }
                        if (activeIps.Count > 0 && !activeIps.Contains(manualHost, StringComparer.OrdinalIgnoreCase))
                        {
                            P2pHostMismatchBar.Message = $"当前手动填入了 {manualHost}，但在线手机 IP 为 {string.Join(" / ", activeIps)}，固定地址连续失败后将尝试认证发现，留空可直接自动发现。";
                            P2pHostMismatchBar.IsOpen = true;
                        }
                        else
                        {
                            P2pHostMismatchBar.IsOpen = false;
                        }
                    }
                    else
                    {
                        P2pHostMismatchBar.IsOpen = false;
                    }

                    _lastPolicyAuth = summary.LastAuthText;
                    RenderPolicy();

                    var pairStatus = (hasV1, hasV2) switch
                    {
                        (true, true) => "已配对（DPAPI 加密 + v2 硬件公钥）",
                        (true, false) => "已配对（DPAPI 加密）",
                        (false, true) => "已配对（v2 硬件公钥）",
                        _ => "尚未配对"
                    };
                    var cpStatus = cpReg ? "已注册" : "未注册（推荐先在 VM 测试）";
                    var ipcStatus = ipcEnabled ? "已启用" : "未启用";
                    var adminStatus = isAdmin ? "管理员（可修改）" : "非管理员（只读）";
                    OverviewSecurityText.Text =
                        $"配对密钥：{pairStatus}\nIPC 广播：{ipcStatus}\n自动解锁组件：{cpStatus}\n当前权限：{adminStatus}\n本机局域网 IP：{lanIpText}" +
                        (string.IsNullOrWhiteSpace(_latestPhoneStatusSummary) ? "" : $"\n手机状态：{_latestPhoneStatusSummary}");
                    PairLocalIpText.Text = $"本机局域网 IP：{lanIpText}（手机端无法自动发现时可手动填入）";
                    UpdateBottomPhoneStatusUi(summary.LinkText, summary.RssiText, running && summary.LinkText == "已连接");

                    if (reversedLines is not null)
                    {
                        _rawLogLines = reversedLines;
                        RenderFilteredLogs();
                    }
                    if (newRecentText is not null && !string.Equals(OverviewRecentLogsBox.Text, newRecentText, StringComparison.Ordinal))
                    {
                        OverviewRecentLogsBox.Text = newRecentText;
                    }
                });
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _refreshingStatus, 0);
            }
        });
    }

    static Border CreateGreenStatusBadge(string text)
    {
        var badge = new Border
        {
            Background = new SolidColorBrush(ColorHelper.FromArgb(255, 16, 124, 65)),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 2, 8, 2),
            VerticalAlignment = VerticalAlignment.Center
        };
        badge.Child = new TextBlock
        {
            Text = text,
            FontSize = 11,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Microsoft.UI.Colors.White)
        };
        return badge;
    }

    static string GetLocalLanIpSummary()
    {
        try
        {
            var ips = new List<(int Priority, string Ip)>();
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Tunnel)
                    continue;

                var desc = $"{ni.Name} {ni.Description}";
                bool looksVirtual = desc.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
                    || desc.Contains("vEthernet", StringComparison.OrdinalIgnoreCase)
                    || desc.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
                    || desc.Contains("VMware", StringComparison.OrdinalIgnoreCase)
                    || desc.Contains("Loopback", StringComparison.OrdinalIgnoreCase)
                    || desc.Contains("Clash", StringComparison.OrdinalIgnoreCase)
                    || desc.Contains("Mihomo", StringComparison.OrdinalIgnoreCase)
                    || desc.Contains("WSL", StringComparison.OrdinalIgnoreCase);

                int prio = looksVirtual ? 2
                    : (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211 ||
                       ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Ethernet ? 0 : 1);

                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                    var ip = ua.Address.ToString();
                    if (ip.StartsWith("169.254.", StringComparison.Ordinal) || ip == "127.0.0.1") continue;
                    ips.Add((prio, ip));
                }
            }

            var distinct = ips
                .OrderBy(x => x.Priority)
                .Select(x => x.Ip)
                .Distinct(StringComparer.Ordinal)
                .Take(3)
                .ToList();

            return distinct.Count > 0 ? string.Join(" / ", distinct) : "未检测到有效局域网 IP";
        }
        catch
        {
            return "获取失败";
        }
    }

    void BtnGoRules_Click(object sender, RoutedEventArgs e) => NavView.SelectedItem = NavView.MenuItems[2];
    void BtnGoPair_Click(object sender, RoutedEventArgs e) => NavView.SelectedItem = NavView.MenuItems[1];
    void BtnGoLogs_Click(object sender, RoutedEventArgs e) => NavView.SelectedItem = NavView.MenuItems[4];

    void LoadConfigIntoUi()
    {
        _config = SystemBridge.LoadConfig();
        RenderPolicy();

        CmbSource.SelectedIndex = _config.Source.ToLowerInvariant() switch
        {
            "hybrid" => 1,
            "p2p" => 2,
            "auto" => 3,
            "classic" => 4,
            _ => 0
        };
        TxtP2pHost.Text = _config.P2pHost ?? string.Empty;
        NumP2pPort.Value = _config.P2pPort;
        NumP2pTimeout.Value = _config.P2pTimeoutSeconds;
        NumAwaySeconds.Value = _config.AwayAfterSeconds;
        NumPresentSeconds.Value = _config.PresentAfterSeconds;
        NumBlePoll.Value = _config.BlePollSeconds;
        NumBleTimeout.Value = _config.BleScanTimeoutSeconds;
        SwLockEnabled.IsOn = _config.LockEnabled;
        SwDryRun.IsOn = _config.DryRun;
        SwRequireUnlocked.IsOn = _config.BleRequireUnlocked;
        _rulesUiReady = false;
        SwPauseMediaOnLock.IsOn = _config.PauseMediaOnAwayLock;
        SwResumeMediaOnUnlock.IsOn = _config.ResumeMediaOnPresentUnlock;
        if (CmbUpdateChannel is not null)
        {
            try
            {
                if (Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\SynoConnect", "BetaUpdates", null) is int saved)
                    _config.IncludeBetaUpdates = saved != 0;
            }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine(ex.Message); }
            CmbUpdateChannel.SelectedIndex = _config.IncludeBetaUpdates ? 1 : 0;
        }
        _rulesUiReady = true;
        TxtTrustedWifiSsids.Text = _config.TrustedWifiSsids ?? "";
        TxtOnPresentUnlockCmd.Text = _config.OnPresentUnlockCommand ?? "";
        SwHybridRequireNearBle.IsOn = _config.HybridRequireNearBle;
        SwRssiFilter.IsOn = _config.UseRssiFilter;
        NumRssiAlpha.Value = _config.RssiAlpha;
        NumRssiNear.Value = _config.RssiNearThreshold;
        NumRssiFar.Value = _config.RssiFarThreshold;

        SwIpcEnabled.IsOn = _config.IpcEnabled;
        TxtIpcPipeName.Text = _config.IpcPipeName;
    }

    void RefreshSecurityStatus()
    {
        var registered = SystemBridge.IsCredentialProviderRegistered();
        var credentialStatus = SystemBridge.GetUnlockCredentialStatus();
        SecCpStatus.Text = registered ? "已注册（生效中）" : "未注册";
        SecCredStatus.Text = credentialStatus switch
        {
            SystemBridge.UnlockCredentialStatus.Saved => AppLoc.T("已保存（Windows 本机保护）", "Saved (protected by Windows)"),
            SystemBridge.UnlockCredentialStatus.NotSaved => AppLoc.T("未保存", "Not saved"),
            _ => AppLoc.T("无法确认（权限不足或存储不可读）", "Unable to verify (insufficient access or unreadable storage)")
        };
        SecProcName.Text = string.IsNullOrWhiteSpace(_config.IpcRequireProcessName) ? "未限制" : _config.IpcRequireProcessName;
        BtnRegisterCp.IsEnabled = _isAdmin && !registered;
        BtnUnregisterCp.IsEnabled = _isAdmin && registered;
        if (string.IsNullOrWhiteSpace(TxtCredUser.Text))
        {
            TxtCredUser.Text = Environment.UserName;
        }
    }

    void RefreshV2KeyStatusText()
    {
        if (_closed) return;
        V2KeyStatusText.Text = SystemBridge.HasV2PublicKey()
            ? "状态：已导入 ECDSA P-256 硬件公钥（pairing_v2.pub）"
            : "状态：尚未导入 v2 硬件公钥";
    }

    async void TryAutoLoadQr()
    {
        if (_closed) return;
        try
        {
            RefreshV2KeyStatusText();
            var (ok, code, msg) = SystemBridge.LoadCurrentPairing();
            if (ok)
            {
                await ShowQrAsync(code);
                if (_closed) return;
                QrHintText.Text = "使用手机端 SynoConnect 扫码即可完成配对";
            }
            else
            {
                QrImage.Source = null;
                PairCodeBox.Text = string.Empty;
                QrHintText.Text = msg;
            }
        }
        catch (Exception ex)
        {
            if (!_closed) QrHintText.Text = $"加载二维码失败: {ex.Message}";
        }
    }

    async Task ShowQrAsync(string code)
    {
        var pngBytes = SystemBridge.RenderQrPng(code, 10);
        using var stream = new InMemoryRandomAccessStream();
        await stream.WriteAsync(pngBytes.AsBuffer());
        stream.Seek(0);
        var bmp = new BitmapImage();
        await bmp.SetSourceAsync(stream);
        if (_closed) return;
        QrImage.Source = bmp;
        PairCodeBox.Text = code;
    }

    void ShowInfoBar(InfoBar bar, bool ok, string message)
    {
        bar.Severity = ok ? InfoBarSeverity.Success : InfoBarSeverity.Error;
        bar.Title = ok ? "操作成功" : "操作失败";
        bar.Message = message;
        bar.IsOpen = true;
    }

    async void RunServiceAction(string action)
    {
        if (_closed) return;
        BtnToggleService.IsEnabled = false;
        BtnRestartService.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => SystemBridge.ControlService(action));
            if (_closed) return;
            ShowInfoBar(OverviewMessageBar, ok, msg);
            RefreshStatusAndLogs();
        }
        catch (Exception ex)
        {
            if (!_closed) ShowInfoBar(OverviewMessageBar, false, $"服务操作异常: {ex.Message}");
        }
        finally
        {
            if (!_closed)
            {
                BtnToggleService.IsEnabled = true;
                BtnRestartService.IsEnabled = true;
            }
        }
    }

    async void BtnToggleService_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _dialogOpen) return;
        if (!_serviceRunning) { RunServiceAction("start"); return; }
        _dialogOpen = true;
        try
        {
            var dialog = new ContentDialog
            {
                XamlRoot = Content.XamlRoot,
                Title = AppLoc.T("停止守护服务？", "Stop the background service?"),
                Content = AppLoc.T("停止后，靠近检测、自动锁屏和手机遥控将暂停，直到重新启动服务。",
                    "Proximity detection, automatic locking and phone remote control will pause until you restart the service."),
                PrimaryButtonText = AppLoc.T("停止服务", "Stop service"),
                CloseButtonText = AppLoc.T("取消", "Cancel"),
                DefaultButton = ContentDialogButton.Close
            };
            if (await dialog.ShowAsync() == ContentDialogResult.Primary && !_closed && _serviceRunning)
                RunServiceAction("stop");
        }
        finally { _dialogOpen = false; }
    }
    void BtnRestartService_Click(object sender, RoutedEventArgs e) => RunServiceAction("restart");

    async void BtnLoadPair_Click(object sender, RoutedEventArgs e)
    {
        if (_closed) return;
        try
        {
            RefreshV2KeyStatusText();
            var (ok, code, msg) = SystemBridge.LoadCurrentPairing();
            if (ok)
            {
                await ShowQrAsync(code);
                if (_closed) return;
                QrHintText.Text = "使用手机端 SynoConnect 扫码即可完成配对";
            }
            if (!_closed) ShowInfoBar(PairStatusBar, ok, msg);
        }
        catch (Exception ex)
        {
            if (!_closed) ShowInfoBar(PairStatusBar, false, $"读取配对信息失败: {ex.Message}");
        }
    }

    async Task<bool> ConfirmPairReplacementAsync()
    {
        if (_closed || _dialogOpen) return false;
        if (!File.Exists(Path.Combine(SystemBridge.DataDir, "pairing.bin")) && !SystemBridge.HasV2PublicKey()) return true;
        _dialogOpen = true;
        try
        {
            var dialog = new ContentDialog
            {
                XamlRoot = Content.XamlRoot,
                Title = AppLoc.T("替换当前配对密钥？", "Replace the current pairing key?"),
                Content = AppLoc.T("当前绑定将失效，手机需要重新扫码。只想查看二维码时，请取消并选择「读取当前二维码」。",
                    "Existing phones will need to pair again. To reuse the current QR code, cancel and load it instead."),
                PrimaryButtonText = AppLoc.T("替换密钥", "Replace key"),
                CloseButtonText = AppLoc.T("取消", "Cancel"),
                DefaultButton = ContentDialogButton.Close
            };
            return await dialog.ShowAsync() == ContentDialogResult.Primary && !_closed;
        }
        finally { _dialogOpen = false; }
    }

    async void BtnNewPair_Click(object sender, RoutedEventArgs e)
    {
        if (_closed) return;
        try
        {
            if (!await ConfirmPairReplacementAsync()) return;
            var (ok, code, msg) = SystemBridge.GenerateNewPairing();
            if (ok)
            {
                RefreshV2KeyStatusText();
                SyncClipboardServerState();
                SyncInterconnectServerState();
                await ShowQrAsync(code);
                if (_closed) return;
                QrHintText.Text = "新密钥已生成，请使用手机扫码重新配对";
            }
            if (!_closed) ShowInfoBar(PairStatusBar, ok, msg);
        }
        catch (Exception ex)
        {
            if (!_closed) ShowInfoBar(PairStatusBar, false, $"生成密钥失败: {ex.Message}");
        }
    }

    void BtnDeletePair_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.DeletePairing();
        if (ok)
        {
            RefreshV2KeyStatusText();
            SyncClipboardServerState();
            SyncInterconnectServerState();
            QrImage.Source = null;
            PairCodeBox.Text = string.Empty;
            QrHintText.Text = "尚未配对";
        }
        ShowInfoBar(PairStatusBar, ok, msg);
    }

    void BtnCopyPairCode_Click(object sender, RoutedEventArgs e)
    {
        var code = PairCodeBox.Text;
        if (string.IsNullOrEmpty(code)) return;
        try
        {
            lock (_clipboardGate)
            {
                _suppressedClipboardHash = ComputeClipboardHash(code);
            }
            var dp = new DataPackage();
            dp.SetText(code);
            var opts = new ClipboardContentOptions
            {
                IsAllowedInHistory = false,
                IsRoamable = false
            };
            var ok = Clipboard.SetContentWithOptions(dp, opts);
            ShowInfoBar(PairStatusBar, ok, ok ? "已复制备用配对串（已禁止写入剪贴板历史与局域网同步，注意保密）" : "复制到剪贴板失败");
        }
        catch (Exception ex)
        {
            ShowInfoBar(PairStatusBar, false, $"复制到剪贴板失败: {ex.Message}");
        }
    }

    void BtnImportV2Key_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.ImportV2PublicKey(TxtV2PubKey.Text);
        ShowInfoBar(PairStatusBar, ok, msg);
        if (ok)
        {
            TxtV2PubKey.Text = string.Empty;
            V2KeyStatusText.Text = "状态：已导入 ECDSA P-256 硬件公钥（pairing_v2.pub）";
        }
    }

    void BtnDeleteV2Key_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.DeleteV2PublicKey();
        ShowInfoBar(PairStatusBar, ok, msg);
        if (ok) V2KeyStatusText.Text = "状态：尚未导入 v2 硬件公钥";
    }

    void BtnSaveRules_Click(object sender, RoutedEventArgs e)
    {
        var selectedTag = (CmbSource.SelectedItem as ComboBoxItem)?.Tag as string ?? "hybrid";
        if (double.IsNaN(NumAwaySeconds.Value) || double.IsNaN(NumPresentSeconds.Value) ||
            double.IsNaN(NumBlePoll.Value) || double.IsNaN(NumBleTimeout.Value) ||
            double.IsNaN(NumP2pPort.Value) || double.IsNaN(NumP2pTimeout.Value) ||
            double.IsNaN(NumRssiAlpha.Value) || double.IsNaN(NumRssiNear.Value) || double.IsNaN(NumRssiFar.Value))
        {
            ShowInfoBar(RulesStatusBar, false, "请输入有效的数值");
            return;
        }
        if (NumRssiNear.Value <= NumRssiFar.Value)
        {
            ShowInfoBar(RulesStatusBar, false, "靠近阈值必须高于离开阈值（例如 -65 > -80）");
            return;
        }

        var draft = _config.CopyForEdit();
        draft.Source = selectedTag;
        draft.P2pHost = string.IsNullOrWhiteSpace(TxtP2pHost.Text) ? null : TxtP2pHost.Text.Trim();
        draft.P2pPort = (int)Math.Round(NumP2pPort.Value);
        draft.P2pTimeoutSeconds = NumP2pTimeout.Value;
        draft.AwayAfterSeconds = NumAwaySeconds.Value;
        draft.PresentAfterSeconds = NumPresentSeconds.Value;
        draft.BlePollSeconds = NumBlePoll.Value;
        draft.BleScanTimeoutSeconds = NumBleTimeout.Value;
        draft.LockEnabled = SwLockEnabled.IsOn;
        draft.DryRun = SwDryRun.IsOn;
        draft.BleRequireUnlocked = SwRequireUnlocked.IsOn;
        draft.PauseMediaOnAwayLock = SwPauseMediaOnLock.IsOn;
        draft.ResumeMediaOnPresentUnlock = SwResumeMediaOnUnlock.IsOn;
        draft.TrustedWifiSsids = string.IsNullOrWhiteSpace(TxtTrustedWifiSsids.Text) ? null : TxtTrustedWifiSsids.Text.Trim();
        draft.OnPresentUnlockCommand = string.IsNullOrWhiteSpace(TxtOnPresentUnlockCmd.Text) ? null : TxtOnPresentUnlockCmd.Text.Trim();
        draft.HybridRequireNearBle = SwHybridRequireNearBle.IsOn;
        draft.UseRssiFilter = SwRssiFilter.IsOn;
        draft.RssiAlpha = NumRssiAlpha.Value;
        draft.RssiNearThreshold = NumRssiNear.Value;
        draft.RssiFarThreshold = NumRssiFar.Value;

        var (ok, msg) = SystemBridge.SaveConfig(draft);
        if (ok)
        {
            _config = draft;
            RenderPolicy();
            msg = $"规则已保存，离开 {_config.AwayAfterSeconds:0.###} 秒，靠近 {_config.PresentAfterSeconds:0.###} 秒。运行中的服务将自动加载。";
        }
        ShowInfoBar(RulesStatusBar, ok, msg);
        RefreshStatusAndLogs();
    }

    void BtnReloadRules_Click(object sender, RoutedEventArgs e)
    {
        LoadConfigIntoUi();
        ShowInfoBar(RulesStatusBar, true, "已从磁盘重新加载配置");
    }

    void BtnResetP2pAuto_Click(object sender, RoutedEventArgs e)
    {
        if (!_isAdmin)
        {
            ShowInfoBar(RulesStatusBar, false, "需要管理员权限才能保存规则");
            return;
        }
        TxtP2pHost.Text = "";
        _config.P2pHost = null;
        var (ok, msg) = SystemBridge.SaveConfig(_config);
        if (ok) P2pHostMismatchBar.IsOpen = false;
        ShowInfoBar(RulesStatusBar, ok, ok ? "已清除过期手动 IP 并恢复自动发现" : msg);
        RefreshStatusAndLogs();
    }

    void BtnCalibrateRssi_Click(object sender, RoutedEventArgs e)
    {
        if (_latestObservedRssi is not int cur)
        {
            ShowInfoBar(RulesStatusBar, false, "尚未采集到实时 RSSI，请先确保手机与电脑保持 BLE 认证连通");
            return;
        }
        var nearVal = Math.Clamp(cur - 8, -90, -30);
        var farVal = Math.Clamp(cur - 22, -100, -45);
        if (farVal >= nearVal) farVal = nearVal - 10;
        NumRssiNear.Value = nearVal;
        NumRssiFar.Value = farVal;
        ShowInfoBar(RulesStatusBar, true, $"已按当前信号 {cur} dBm 校准（靠近 {nearVal} / 离开 {farVal} dBm），请点击「保存规则」生效");
    }

    void BtnSaveSecurity_Click(object sender, RoutedEventArgs e)
    {
        var pipeName = TxtIpcPipeName.Text.Trim();
        if (string.IsNullOrWhiteSpace(pipeName))
        {
            ShowInfoBar(SecurityStatusBar, false, "命名管道名称不能为空");
            return;
        }
        _config.IpcEnabled = SwIpcEnabled.IsOn;
        _config.IpcPipeName = pipeName;
        var (ok, msg) = SystemBridge.SaveConfig(_config);
        ShowInfoBar(SecurityStatusBar, ok, msg);
    }

    async void BtnRegisterCp_Click(object sender, RoutedEventArgs e)
    {
        if (!_isAdmin)
        {
            ShowInfoBar(SecurityStatusBar, false, "需要管理员权限才能注册解锁组件");
            return;
        }
        if (_dialogOpen) return;
        _dialogOpen = true;
        try
        {
            var dlg = new ContentDialog
            {
                Title = "确认注册自动解锁组件？",
                Content = "即将注册 BtProximityCP.dll 到 Windows Credential Providers（不会禁用您原有的 PIN / 密码登录方式）。\n\n建议同时配置好下方解锁凭据并开启 IPC 广播。确认继续吗？",
                PrimaryButtonText = "确认注册",
                CloseButtonText = "取消",
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = Content.XamlRoot
            };
            if (await dlg.ShowAsync() != ContentDialogResult.Primary) return;

            var (ok, msg) = SystemBridge.RegisterCredentialProvider();
            ShowInfoBar(SecurityStatusBar, ok, msg);
            RefreshSecurityStatus();
            RefreshStatusAndLogs();
        }
        finally
        {
            _dialogOpen = false;
        }
    }

    void BtnUnregisterCp_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.UnregisterCredentialProvider();
        ShowInfoBar(SecurityStatusBar, ok, msg);
        RefreshSecurityStatus();
        RefreshStatusAndLogs();
    }

    void BtnSaveCred_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.SaveUnlockCredentials(TxtCredDomain.Text, TxtCredUser.Text, PwdCredPassword.Password);
        if (ok) PwdCredPassword.Password = "";
        ShowInfoBar(SecurityStatusBar, ok, msg);
        RefreshSecurityStatus();
    }

    void BtnClearCred_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.DeleteUnlockCredentials();
        ShowInfoBar(SecurityStatusBar, ok, msg);
        RefreshSecurityStatus();
    }

    void BtnRefreshLogs_Click(object sender, RoutedEventArgs e) => RefreshStatusAndLogs(forceLogRead: true);

    void CmbLogFilter_SelectionChanged(object sender, SelectionChangedEventArgs e) => RenderFilteredLogs();

    void TxtLogSearch_TextChanged(object sender, TextChangedEventArgs e) => RenderFilteredLogs();

    void RenderFilteredLogs()
    {
        if (_closed || LogTextBox is null) return;
        var mode = (CmbLogFilter?.SelectedItem as ComboBoxItem)?.Tag as string ?? "all";
        var query = TxtLogSearch?.Text?.Trim();

        IEnumerable<string> seq = _rawLogLines;
        if (mode == "state")
        {
            seq = seq.Where(l =>
                l.Contains("状态:", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("锁屏", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("解锁", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("Present", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("Away", StringComparison.OrdinalIgnoreCase));
        }
        else if (mode == "error")
        {
            seq = seq.Where(l =>
                l.Contains("ERR", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("WRN", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("失败", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("异常", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("超时", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("未通过", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("Error", StringComparison.OrdinalIgnoreCase) ||
                l.Contains("Exception", StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrEmpty(query))
        {
            seq = seq.Where(l => l.Contains(query, StringComparison.OrdinalIgnoreCase));
        }

        var filteredText = string.Join(Environment.NewLine, seq);
        if (!string.Equals(LogTextBox.Text, filteredText, StringComparison.Ordinal))
        {
            LogTextBox.Text = filteredText;
        }
    }

    void BtnCopyLogs_Click(object sender, RoutedEventArgs e)
    {
        var text = LogTextBox.Text;
        if (string.IsNullOrEmpty(text)) return;
        TrySetWin32ClipboardText(text, WindowNative.GetWindowHandle(this), out _);
    }

    void BtnCopyDiagLogs_Click(object sender, RoutedEventArgs e)
    {
        var report = new System.Text.StringBuilder()
            .AppendLine($"SynoConnect v{GitHubUpdateService.CurrentVersion}")
            .AppendLine($"Source={DiagnosticSummary.Source(_config.Source)}, ManualHost={!string.IsNullOrWhiteSpace(_config.P2pHost)}, Timeout={_config.P2pTimeoutSeconds}s")
            .AppendLine($"HybridRequireNearBle={_config.HybridRequireNearBle}, UseRssiFilter={_config.UseRssiFilter}")
            .AppendLine($"AwayAfter={_config.AwayAfterSeconds}s, PresentAfter={_config.PresentAfterSeconds}s, LockEnabled={_config.LockEnabled}, DryRun={_config.DryRun}")
            .AppendLine(DiagnosticSummary.RecentEvents(_rawLogLines));
        var copied = TrySetWin32ClipboardText(report.ToString(), WindowNative.GetWindowHandle(this), out _);
        ShowInfoBar(LogsStatusBar, copied, copied
            ? AppLoc.T("已复制脱敏摘要，仅含规则参数和日志统计。", "Copied settings and log counts without personal details.")
            : AppLoc.T("剪贴板写入失败，请重试。", "Could not write to the clipboard. Try again."));
        LogsStatusBar.StartBringIntoView();
    }

    async void BtnRunDiagnostics_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _dialogOpen || Content?.XamlRoot is null) return;
        _dialogOpen = true;
        BtnRunDiagnostics.IsEnabled = false;
        try
        {
            var items = await SystemBridge.RunDiagnosticsAsync(_config);
            if (_closed || Content?.XamlRoot is null) return;

            var panel = new StackPanel { Spacing = 10 };
            foreach (var item in items)
            {
                var row = new Border
                {
                    Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"],
                    CornerRadius = new CornerRadius(6),
                    Padding = new Thickness(12, 8, 12, 8)
                };
                var grid = new Grid { ColumnSpacing = 10 };
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var textStack = new StackPanel { Spacing = 2 };
                textStack.Children.Add(new TextBlock
                {
                    Text = item.Name,
                    FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
                });
                textStack.Children.Add(new TextBlock
                {
                    Text = item.Detail,
                    FontSize = 12,
                    TextWrapping = TextWrapping.Wrap,
                    Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"]
                });
                Grid.SetColumn(textStack, 0);
                grid.Children.Add(textStack);

                var badgeColor = item.Status switch
                {
                    "正常" => ColorHelper.FromArgb(255, 16, 124, 65),
                    "警告" => ColorHelper.FromArgb(255, 180, 110, 0),
                    _ => ColorHelper.FromArgb(255, 196, 43, 28)
                };
                var badge = new Border
                {
                    Background = new SolidColorBrush(badgeColor),
                    CornerRadius = new CornerRadius(4),
                    Padding = new Thickness(8, 2, 8, 2),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = item.Status,
                        FontSize = 11,
                        FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                        Foreground = new SolidColorBrush(Microsoft.UI.Colors.White)
                    }
                };
                Grid.SetColumn(badge, 1);
                grid.Children.Add(badge);

                row.Child = grid;
                panel.Children.Add(row);
            }

            var dlg = new ContentDialog
            {
                Title = "连接与环境诊断",
                Content = new ScrollViewer
                {
                    MaxHeight = 420,
                    Content = panel
                },
                CloseButtonText = "关闭",
                XamlRoot = Content.XamlRoot
            };
            await dlg.ShowAsync();
        }
        catch (Exception ex)
        {
            if (!_closed) ShowInfoBar(OverviewMessageBar, false, $"连接诊断失败: {ex.Message}");
        }
        finally
        {
            _dialogOpen = false;
            if (!_closed) BtnRunDiagnostics.IsEnabled = true;
        }
    }

    async void BtnPickSavedWifi_Click(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen) return;
        _dialogOpen = true;
        try
        {
            var ssids = await Task.Run(SystemBridge.GetSavedWifiSsids);
            var existing = new HashSet<string>(
                (TxtTrustedWifiSsids.Text ?? "")
                    .Split([',', ';', '，', '；'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                StringComparer.OrdinalIgnoreCase);

            var panel = new StackPanel { Spacing = 8, MinWidth = 340 };
            var checkBoxes = new List<CheckBox>();
            if (ssids.Count == 0)
            {
                panel.Children.Add(new TextBlock
                {
                    Text = "未检测到本机保存的 Wi-Fi 配置（可能为纯有线台式机或未开启 WLAN 服务）。您仍可直接在输入框中手动填写手机连接的 Wi-Fi 名称。",
                    TextWrapping = TextWrapping.Wrap,
                    Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"]
                });
            }
            else
            {
                panel.Children.Add(new TextBlock
                {
                    Text = "勾选允许自动解锁的安全 Wi-Fi（可多选）：",
                    FontSize = 12,
                    Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"]
                });
                foreach (var ssid in ssids)
                {
                    var cb = new CheckBox { Content = ssid, IsChecked = existing.Contains(ssid) };
                    checkBoxes.Add(cb);
                    panel.Children.Add(cb);
                }
            }

            var dlg = new ContentDialog
            {
                Title = "选择本机已连接过的 Wi-Fi",
                Content = new ScrollViewer { MaxHeight = 360, Content = panel },
                PrimaryButtonText = ssids.Count > 0 ? "应用选择" : null,
                CloseButtonText = "取消",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = Content.XamlRoot
            };
            var res = await dlg.ShowAsync();
            if (res == ContentDialogResult.Primary && checkBoxes.Count > 0)
            {
                var selected = checkBoxes
                    .Where(cb => cb.IsChecked == true && cb.Content is string)
                    .Select(cb => (string)cb.Content!)
                    .ToList();
                TxtTrustedWifiSsids.Text = string.Join(", ", selected);
            }
        }
        catch { }
        finally
        {
            _dialogOpen = false;
        }
    }

    async void BtnBrowseUnlockScript_Click(object sender, RoutedEventArgs e)
    {
        var path = await PickFilePathAsync(
            "*",
            "Scripts & Executables (*.bat;*.cmd;*.exe;*.ps1;*.vbs)\0*.bat;*.cmd;*.exe;*.ps1;*.vbs\0All Files (*.*)\0*.*\0\0",
            AppLoc.T("选择解锁后自动执行的脚本或程序", "Select Script or Program to Run on Unlock"),
            "bat");
        if (!string.IsNullOrWhiteSpace(path))
        {
            TxtOnPresentUnlockCmd.Text = path;
        }
    }

    async Task<string?> PickFilePathAsync(string winRtExtensionFilter, string win32Filter, string title, string? defExt = null)
    {
        var hwnd = WindowNative.GetWindowHandle(this);
        if (_isAdmin)
            return PickFileWithWin32Dialog(hwnd, win32Filter, title, defExt);

        try
        {
            var picker = new FileOpenPicker
            {
                SuggestedStartLocation = PickerLocationId.Downloads,
                ViewMode = PickerViewMode.List
            };
            picker.FileTypeFilter.Add(winRtExtensionFilter);
            InitializeWithWindow.Initialize(picker, hwnd);

            var file = await picker.PickSingleFileAsync();
            return file?.Path;
        }
        catch (Exception ex) when (ex is COMException or UnauthorizedAccessException)
        {
            if (_closed) return null;
            return PickFileWithWin32Dialog(hwnd, win32Filter, title, defExt);
        }
    }

    static string? PickFileWithWin32Dialog(IntPtr hwndOwner, string filter, string title, string? defExt)
    {
        const int maxChars = 32768;
        const uint OFN_HIDEREADONLY = 0x00000004;
        const uint OFN_NOCHANGEDIR = 0x00000008;
        const uint OFN_PATHMUSTEXIST = 0x00000800;
        const uint OFN_FILEMUSTEXIST = 0x00001000;
        const uint OFN_EXPLORER = 0x00080000;

        var fileBuf = Marshal.AllocHGlobal(maxChars * sizeof(char));
        var filterBuf = Marshal.StringToHGlobalUni(filter);
        try
        {
            Marshal.WriteInt16(fileBuf, 0);
            var ofn = new OPENFILENAMEW
            {
                lStructSize = Marshal.SizeOf<OPENFILENAMEW>(),
                hwndOwner = hwndOwner,
                lpstrFilter = filterBuf,
                nFilterIndex = 1,
                lpstrFile = fileBuf,
                nMaxFile = maxChars,
                lpstrTitle = title,
                lpstrDefExt = defExt,
                Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY
            };

            return GetOpenFileNameW(ref ofn) ? Marshal.PtrToStringUni(fileBuf) : null;
        }
        finally
        {
            Marshal.FreeHGlobal(filterBuf);
            Marshal.FreeHGlobal(fileBuf);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct OPENFILENAMEW
    {
        public int lStructSize;
        public IntPtr hwndOwner;
        public IntPtr hInstance;
        public IntPtr lpstrFilter;
        public IntPtr lpstrCustomFilter;
        public int nMaxCustFilter;
        public int nFilterIndex;
        public IntPtr lpstrFile;
        public int nMaxFile;
        public IntPtr lpstrFileTitle;
        public int nMaxFileTitle;
        public string? lpstrInitialDir;
        public string? lpstrTitle;
        public uint Flags;
        public ushort nFileOffset;
        public ushort nFileExtension;
        public string? lpstrDefExt;
        public IntPtr lCustData;
        public IntPtr lpfnHook;
        public string? lpTemplateName;
        public IntPtr pvReserved;
        public int dwReserved;
        public uint FlagsEx;
    }

    [DllImport("comdlg32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetOpenFileNameW(ref OPENFILENAMEW lpofn);

    void UpdateBottomPhoneStatusUi(string? linkText = null, string? rssiText = null, bool connected = false)
    {
        try
        {
            var rssiPart = !string.IsNullOrWhiteSpace(rssiText) && rssiText != "n/a" ? $" · 信号 {rssiText}" : "";
            bool online = connected;
            var statusSummary = online
                ? _latestPhoneStatusSummary
                : (string.IsNullOrWhiteSpace(_latestPhoneStatusSummary) ? null : $"已断开（上次：{_latestPhoneStatusSummary}）");
            _trayFlyout?.UpdateStatus(statusSummary, $"链路：{linkText ?? "待连接"}{rssiPart}", online);
            _trayIcon?.UpdatePhoneStatusIcon(online, _latestPhoneBatteryPct, _latestPhoneCharging, statusSummary);
            _taskbarWidget?.UpdatePhoneState(online, _latestPhoneBatteryPct, _latestPhoneCharging);
        }
        catch { }
    }

    void CmbLanguage_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_languageUiReady || _closed) return;
        if (CmbLanguage.SelectedItem is ComboBoxItem item && item.Tag is string lang)
        {
            AppLoc.SetLanguage(lang);
            _config.Language = AppLoc.CurrentLanguage;
            if (_isAdmin)
            {
                try { SystemBridge.SaveConfig(_config); } catch { }
            }
            ApplyLanguage();
        }
    }

    void ApplyLanguage()
    {
        try
        {
            AppLoc.ApplyTree(Content);
            _trayFlyout?.ApplyLanguage();
            _trayIcon?.RefreshLanguage();
            RefreshStatusAndLogs();
        }
        catch { }
    }

    void SwTaskbarWidget_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        _taskbarWidget?.SetEnabled(SwTaskbarWidget.IsOn);
        _trayIcon?.SetAllIconsVisible(!SwTaskbarWidget.IsOn);
        _config.TaskbarWidgetEnabled = SwTaskbarWidget.IsOn;
        if (_isAdmin)
        {
            try { SystemBridge.SaveConfig(_config); } catch { }
        }
    }

    void SwRuleQuickToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_rulesUiReady || _closed || !_isAdmin) return;
        _config.PauseMediaOnAwayLock = SwPauseMediaOnLock.IsOn;
        _config.ResumeMediaOnPresentUnlock = SwResumeMediaOnUnlock.IsOn;
        try { SystemBridge.SaveConfig(_config); } catch { }
    }

    void BtnOpenDataDir_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(SystemBridge.DataDir);
            Process.Start(new ProcessStartInfo
            {
                FileName = SystemBridge.DataDir,
                UseShellExecute = true
            });
        }
        catch { }
    }

    // ─── 交互式核心新手向导（3 步实操）+ 次要页面首次进入情境弹窗 ───

    static readonly (string Glyph, string Title, string Body)[] OnboardingSteps =
    {
        ("\uE702", "第 1 步：确认后台服务已启动",
            "后台服务负责近场检测与遥控。确认本页显示后台服务正在运行；若没启动，可点击下方按钮。桌面程序打开后，还可以接收文件、剪贴板和手机通知。"),
        ("\uED14", "第 2 步：手机扫码绑定这台电脑",
            "打开手机端「配对」扫描下方二维码，再确认两端连同一 Wi-Fi。手机找不到电脑时，可从 Windows 总览的连接诊断找到 WLAN IP。重新生成二维码会替换旧密钥。"),
        ("\uE72E", "第 3 步：启用靠近自动解锁（推荐）",
            "在「规则」先用演练模式测试离开检测。要使用靠近解锁，先到「安全与解锁」注册组件并保存 Windows 凭据，再手动锁屏验证。其他功能可以在「关于」打开完整教程。"),
    };

    int _onboardingStep;
    bool _pageGuidesReady;
    string? _activePageGuideTag;
    Microsoft.UI.Xaml.Media.Animation.Storyboard? _onboardingAnim;

    void ShowOnboarding(int step = 0)
    {
        LeaveGuide(GuideExit.Paused);
        _onboardingStep = Math.Clamp(step, 0, OnboardingSteps.Length - 1);
        RenderOnboardingStep(direction: 0);
        OnboardingOverlay.Opacity = 0;
        OnboardingOverlay.Visibility = Visibility.Visible;
        var sb = new Microsoft.UI.Xaml.Media.Animation.Storyboard();
        var fade = new Microsoft.UI.Xaml.Media.Animation.DoubleAnimation
        {
            From = 0,
            To = 1,
            Duration = new Duration(TimeSpan.FromMilliseconds(200)),
            EasingFunction = new Microsoft.UI.Xaml.Media.Animation.CubicEase { EasingMode = Microsoft.UI.Xaml.Media.Animation.EasingMode.EaseOut }
        };
        Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTarget(fade, OnboardingOverlay);
        Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTargetProperty(fade, "Opacity");
        sb.Children.Add(fade);
        sb.Begin();
    }

    async void RenderOnboardingStep(int direction = 0)
    {
        var (glyph, title, body) = OnboardingSteps[_onboardingStep];
        TxtOnboardingStepBadge.Text = $"初次设置引导 · {_onboardingStep + 1} / {OnboardingSteps.Length}";
        OnboardingStepIcon.Glyph = glyph;
        TxtOnboardingTitle.Text = title;
        TxtOnboardingBody.Text = body;

        OnboardingQrBorder.Visibility = Visibility.Collapsed;
        BtnOnboardingAction.Visibility = Visibility.Collapsed;
        BtnOnboardingAction.IsEnabled = true;

        bool hasPrev = _onboardingStep > 0;
        BtnOnboardingPrev.Visibility = hasPrev ? Visibility.Visible : Visibility.Collapsed;
        Grid.SetColumn(BtnOnboardingNext, hasPrev ? 1 : 0);
        Grid.SetColumnSpan(BtnOnboardingNext, hasPrev ? 1 : 2);
        BtnOnboardingNext.Content = _onboardingStep < OnboardingSteps.Length - 1 ? "下一步" : "完成并开始使用";

        OnboardingDotsPanel.Children.Clear();
        var activeBrush = Application.Current.Resources.TryGetValue("AccentFillColorDefaultBrush", out var ab) && ab is Brush b1
            ? b1
            : new SolidColorBrush(Microsoft.UI.Colors.DodgerBlue);
        var inactiveBrush = Application.Current.Resources.TryGetValue("ControlStrokeColorDefaultBrush", out var ib) && ib is Brush b2
            ? b2
            : new SolidColorBrush(Microsoft.UI.Colors.Gray);
        for (int i = 0; i < OnboardingSteps.Length; i++)
        {
            bool active = i == _onboardingStep;
            OnboardingDotsPanel.Children.Add(new Border
            {
                Width = active ? 22 : 8,
                Height = 8,
                CornerRadius = new CornerRadius(4),
                Background = active ? activeBrush : inactiveBrush,
            });
        }

        if (direction != 0)
        {
            PlayOnboardingTransition(direction);
        }

        await RefreshOnboardingLiveStepAsync();
    }

    async Task RefreshOnboardingLiveStepAsync()
    {
        if (_closed) return;
        if (_onboardingStep == 0)
        {
            var status = SystemBridge.GetServiceStatus();
            bool running = status == "运行中";
            TxtOnboardingLiveStatus.Text = running
                ? "✓ 后台守护服务已运行，可以直接点击「下一步」"
                : $"当前服务状态：{status}，请先点击下方按钮启动";
            BtnOnboardingAction.Content = "立即启动后台服务";
            BtnOnboardingAction.Visibility = running ? Visibility.Collapsed : Visibility.Visible;
        }
        else if (_onboardingStep == 1)
        {
            var cur = SystemBridge.LoadCurrentPairing();
            if (cur.Ok && !string.IsNullOrWhiteSpace(cur.Code))
            {
                TxtOnboardingLiveStatus.Text = "✓ 已就绪 · 请打开手机端 SynoConnect 扫描下方二维码";
                await RenderOnboardingQrAsync(cur.Code);
                BtnOnboardingAction.Content = "重新生成新二维码";
                BtnOnboardingAction.Visibility = Visibility.Visible;
            }
            else
            {
                TxtOnboardingLiveStatus.Text = "尚未生成配对密钥，请点击下方按钮生成二维码";
                OnboardingQrBorder.Visibility = Visibility.Collapsed;
                BtnOnboardingAction.Content = "立即生成配对二维码";
                BtnOnboardingAction.Visibility = Visibility.Visible;
            }
        }
        else
        {
            var cpRegistered = SystemBridge.IsCredentialProviderRegistered();
            TxtOnboardingLiveStatus.Text = cpRegistered
                ? "✓ Windows 自动解锁组件已启用"
                : "提示：尚未配置 Windows 自动解锁（可随时在「安全与解锁」开启）";
            BtnOnboardingAction.Content = "前往「安全与解锁」配置自动解锁";
            BtnOnboardingAction.Visibility = Visibility.Visible;
        }
    }

    async Task RenderOnboardingQrAsync(string code)
    {
        try
        {
            var png = SystemBridge.RenderQrPng(code, 8);
            var bmp = new BitmapImage();
            using var ras = new InMemoryRandomAccessStream();
            await ras.WriteAsync(png.AsBuffer());
            ras.Seek(0);
            await bmp.SetSourceAsync(ras);
            if (!_closed && _onboardingStep == 1)
            {
                OnboardingQrImage.Source = bmp;
                OnboardingQrBorder.Visibility = Visibility.Visible;
            }
        }
        catch { }
    }

    async void BtnOnboardingAction_Click(object sender, RoutedEventArgs e)
    {
        BtnOnboardingAction.IsEnabled = false;
        try
        {
            if (_onboardingStep == 0)
            {
                TxtOnboardingLiveStatus.Text = "正在启动后台服务…";
                var (ok, msg) = await Task.Run(() => SystemBridge.ControlService("start"));
                TxtOnboardingLiveStatus.Text = ok ? "✓ 后台守护服务已启动！" : $"启动失败：{msg}";
                RefreshStatusAndLogs();
                await RefreshOnboardingLiveStepAsync();
            }
            else if (_onboardingStep == 1)
            {
                if (!await ConfirmPairReplacementAsync()) return;
                TxtOnboardingLiveStatus.Text = "正在生成加密配对二维码…";
                var (ok, code, msg) = await Task.Run(() => SystemBridge.GenerateNewPairing());
                if (ok && !string.IsNullOrWhiteSpace(code))
                {
                    TxtOnboardingLiveStatus.Text = "✓ 已生成配对二维码，请用手机端 SynoConnect 扫码绑定";
                    await RenderOnboardingQrAsync(code);
                    TryAutoLoadQr();
                }
                else
                {
                    TxtOnboardingLiveStatus.Text = $"生成失败：{msg}";
                }
            }
            else
            {
                FinishOnboarding();
                SelectNavPage("security");
            }
        }
        finally
        {
            if (!_closed) BtnOnboardingAction.IsEnabled = true;
        }
    }

    void SelectNavPage(string tag)
    {
        foreach (var item in NavView.MenuItems)
        {
            if (item is NavigationViewItem nvi && string.Equals(nvi.Tag as string, tag, StringComparison.OrdinalIgnoreCase))
            {
                NavView.SelectedItem = nvi;
                break;
            }
        }
    }

    enum GuideExit { Paused, Skipped, Completed }
    const string GuideProgressPath = @"Software\SynoConnect\PageGuides";
    readonly Dictionary<string, int> _guideProgress = new(StringComparer.OrdinalIgnoreCase);

    void StoreGuideProgress(string tag, int value)
    {
        _guideProgress[tag] = value;
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(GuideProgressPath);
            key.SetValue(tag, value, Microsoft.Win32.RegistryValueKind.DWord);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException) { }
    }

    void TryShowPageGuideOnce(string tag)
    {
        if (_activePageGuideTag != null || !PageGuideDefinitions.ContainsKey(tag)) return;
        if (!_guideProgress.TryGetValue(tag, out var step))
        {
            step = _config.SeenPageGuides?.Contains(tag, StringComparer.OrdinalIgnoreCase) == true ? -1 : 0;
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(GuideProgressPath);
                if (key?.GetValue(tag) is int saved) step = saved;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException) { }
        }
        if (step >= 0) ShowPageGuide(tag, step);
    }

    void ShowPageGuide(string tag, int index = 0)
    {
        if (_activePageGuideTag != null || !PageGuideDefinitions.TryGetValue(tag, out var guide)) return;
        _activePageGuideTag = tag;
        _activePageGuideStepIndex = Math.Clamp(index, 0, guide.Steps.Length - 1);
        GuideTransitionShield.Visibility = Visibility.Visible;
        PageGuideOverlay.Visibility = Visibility.Visible;
        PageGuideOverlay.LayoutUpdated += GuideLayoutUpdated;
        RenderPageGuideStep(guide, animateCard: false);
    }

    void LeaveGuide(GuideExit reason)
    {
        if (_activePageGuideTag is not { } tag) return;
        ++_guideRevision;
        _activePageGuideTag = null;
        PageGuideOverlay.LayoutUpdated -= GuideLayoutUpdated;
        _guideScrolling = _guideLayoutPending = false;
        StopGuideTransition();
        PageGuideOverlay.Visibility = Visibility.Collapsed;
        StoreGuideProgress(tag, reason switch
        {
            GuideExit.Completed => -2,
            GuideExit.Skipped => -1,
            _ => _activePageGuideStepIndex
        });
    }

    void BtnPageGuideClose_Click(object sender, RoutedEventArgs e) => LeaveGuide(GuideExit.Skipped);

    void PlayOnboardingTransition(int direction)
    {
        try
        {
            _onboardingAnim?.Stop();
            var ease = new Microsoft.UI.Xaml.Media.Animation.CubicEase { EasingMode = Microsoft.UI.Xaml.Media.Animation.EasingMode.EaseOut };
            var dur = new Duration(TimeSpan.FromMilliseconds(240));
            var sb = new Microsoft.UI.Xaml.Media.Animation.Storyboard();

            var slide = new Microsoft.UI.Xaml.Media.Animation.DoubleAnimation
            {
                From = direction > 0 ? 38 : -38,
                To = 0,
                Duration = dur,
                EasingFunction = ease
            };
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTarget(slide, OnboardingContentTranslate);
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTargetProperty(slide, "X");
            sb.Children.Add(slide);

            var fade = new Microsoft.UI.Xaml.Media.Animation.DoubleAnimation
            {
                From = 0.0,
                To = 1.0,
                Duration = dur,
                EasingFunction = ease
            };
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTarget(fade, OnboardingContentHost);
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTargetProperty(fade, "Opacity");
            sb.Children.Add(fade);

            var popX = new Microsoft.UI.Xaml.Media.Animation.DoubleAnimation
            {
                From = 0.84,
                To = 1.0,
                Duration = dur,
                EasingFunction = ease
            };
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTarget(popX, OnboardingIconScale);
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTargetProperty(popX, "ScaleX");
            sb.Children.Add(popX);

            var popY = new Microsoft.UI.Xaml.Media.Animation.DoubleAnimation
            {
                From = 0.84,
                To = 1.0,
                Duration = dur,
                EasingFunction = ease
            };
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTarget(popY, OnboardingIconScale);
            Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTargetProperty(popY, "ScaleY");
            sb.Children.Add(popY);

            _onboardingAnim = sb;
            sb.Begin();
        }
        catch { }
    }

    void FinishOnboarding()
    {
        OnboardingOverlay.Visibility = Visibility.Collapsed;
        if (PageOverview.Visibility == Visibility.Visible && _guideProgress.ContainsKey("overview")) TryShowPageGuideOnce("overview");
        if (!_config.OnboardingCompleted)
        {
            _config.OnboardingCompleted = true;
            if (_isAdmin)
            {
                try { SystemBridge.SaveConfig(_config); } catch { }
            }
        }
    }

    void BtnShowOnboarding_Click(object sender, RoutedEventArgs e)
    {
        ShowOnboarding(0);
    }

    void BtnAboutOpenGitHub_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("https://github.com/Xavier-yvxi/SynoConnect")
            {
                UseShellExecute = true
            });
        }
        catch { }
    }

    void CmbUpdateChannel_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_rulesUiReady || _closed || CmbUpdateChannel.SelectedIndex < 0) return;
        _config.IncludeBetaUpdates = CmbUpdateChannel.SelectedIndex == 1;
        try
        {
            Microsoft.Win32.Registry.SetValue(@"HKEY_CURRENT_USER\Software\SynoConnect", "BetaUpdates", _config.IncludeBetaUpdates ? 1 : 0);
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine(ex.Message); }
    }

    async void BtnCheckUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_dialogOpen || _closed) return;
        var activeBar = PageAbout.Visibility == Visibility.Visible ? AboutMessageBar : OverviewMessageBar;
        BtnCheckUpdate.IsEnabled = false;
        BtnAboutCheckUpdate.IsEnabled = false;
        ShowInfoBar(activeBar, true, AppLoc.T("正在检查最新版本…", "Checking for updates…"));
        try
        {
            var info = await GitHubUpdateService.CheckForUpdateAsync(CmbUpdateChannel.SelectedIndex == 1, _windowCts.Token);
            if (_closed) return;
            if (!info.Ok)
            {
                ShowInfoBar(activeBar, false, AppLoc.T($"检查更新失败：{info.Error}", $"Update check failed: {info.Error}"));
                return;
            }
            if (!info.HasUpdate)
            {
                ShowInfoBar(activeBar, true, AppLoc.T(
                    $"当前已是最新版本（v{info.CurrentVersion}）",
                    $"You are on the latest version (v{info.CurrentVersion})"));
                return;
            }

            _dialogOpen = true;
            using var dlCts = CancellationTokenSource.CreateLinkedTokenSource(_windowCts.Token);
            try
            {
                var notes = new StackPanel { Spacing = 6 };
                foreach (var (heading, text) in ReleaseNotes.Blocks(info.Notes))
                {
                    var block = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
                    if (heading)
                    {
                        block.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
                        block.FontSize = 16;
                        block.Margin = new Thickness(0, 6, 0, 0);
                    }
                    notes.Children.Add(block);
                }
                if (notes.Children.Count == 0)
                    notes.Children.Add(new TextBlock { Text = AppLoc.T("暂时无法获取更新日志。", "Release notes are currently unavailable.") });

                var lblSummary = new TextBlock
                {
                    Text = AppLoc.T(
                        $"当前版本：v{GitHubUpdateService.DisplayVersion}    最新版本：v{info.LatestVersion}",
                        $"Current: v{GitHubUpdateService.DisplayVersion}    Latest: v{info.LatestVersion}"),
                    FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                    TextWrapping = TextWrapping.Wrap
                };
                var notesBox = new ScrollViewer
                {
                    MaxHeight = 220,
                    Content = notes
                };
                var progressBar = new ProgressBar
                {
                    Minimum = 0,
                    Maximum = 100,
                    Value = 0,
                    Visibility = Visibility.Collapsed
                };
                var lblProgress = new TextBlock
                {
                    Text = "",
                    FontSize = 12,
                    Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
                    Visibility = Visibility.Collapsed,
                    TextWrapping = TextWrapping.Wrap
                };
                var bodyPanel = new StackPanel { Spacing = 12, MinWidth = 400 };
                bodyPanel.Children.Add(lblSummary);
                bodyPanel.Children.Add(notesBox);
                bodyPanel.Children.Add(new HyperlinkButton
                {
                    Content = AppLoc.T("在 GitHub 查看完整更新日志", "View full release notes on GitHub"),
                    NavigateUri = Uri.TryCreate(info.HtmlUrl, UriKind.Absolute, out var releaseUri) &&
                                  releaseUri.Scheme == Uri.UriSchemeHttps &&
                                  (releaseUri.Host == "github.com" || releaseUri.Host == "gitee.com")
                        ? releaseUri : new Uri("https://github.com/Xavier-yvxi/SynoConnect/releases")
                });
                bodyPanel.Children.Add(progressBar);
                bodyPanel.Children.Add(lblProgress);

                var dlg = new ContentDialog
                {
                    XamlRoot = Content.XamlRoot,
                    Title = AppLoc.T($"发现新版本 v{info.LatestVersion}", $"New Version Available: v{info.LatestVersion}"),
                    Content = bodyPanel,
                    PrimaryButtonText = AppLoc.T("下载更新", "Download Update"),
                    CloseButtonText = AppLoc.T("取消", "Cancel"),
                    DefaultButton = ContentDialogButton.Primary
                };

                bool downloading = false;
                dlg.PrimaryButtonClick += async (_, args) =>
                {
                    if (downloading)
                    {
                        args.Cancel = true;
                        return;
                    }
                    if (string.IsNullOrWhiteSpace(info.DownloadUrl) || string.IsNullOrWhiteSpace(info.AssetName))
                    {
                        ShowInfoBar(activeBar, false, AppLoc.T("未找到可用的安装包附件", "No installer asset found."));
                        return;
                    }

                    args.Cancel = true;
                    downloading = true;
                    dlg.IsPrimaryButtonEnabled = false;
                    progressBar.Visibility = Visibility.Visible;
                    progressBar.IsIndeterminate = true;
                    lblProgress.Visibility = Visibility.Visible;
                    lblProgress.Text = AppLoc.T($"正在连接并下载 {info.AssetName}…", $"Downloading {info.AssetName}…");

                    try
                    {
                        var progress = new Progress<double>(p => DispatcherQueue.TryEnqueue(() =>
                        {
                            progressBar.IsIndeterminate = false;
                            var pct = Math.Clamp(p * 100.0, 0, 100);
                            progressBar.Value = pct;
                            lblProgress.Text = AppLoc.T(
                                $"正在下载 {info.AssetName}… {pct:0}%",
                                $"Downloading {info.AssetName}… {pct:0}%");
                        }));
                        var path = await GitHubUpdateService.DownloadInstallerAsync(
                            info.DownloadUrl, info.AssetName, info.ExpectedSha256, progress, dlCts.Token);
                        if (_closed) return;
                        progressBar.IsIndeterminate = false;
                        progressBar.Value = 100;
                        lblProgress.Text = AppLoc.T("校验通过，正在启动安装程序…", "Verified. Launching installer…");
                        GitHubUpdateService.LaunchInstaller(path);
                        dlg.Hide();
                        _forceExit = true;
                        Close();
                    }
                    catch (OperationCanceledException)
                    {
                        lblProgress.Text = AppLoc.T("已取消下载", "Download cancelled");
                    }
                    catch (Exception dlEx)
                    {
                        downloading = false;
                        dlg.IsPrimaryButtonEnabled = true;
                        progressBar.Visibility = Visibility.Collapsed;
                        lblProgress.Text = AppLoc.T($"下载失败：{dlEx.Message}", $"Download failed: {dlEx.Message}");
                    }
                };
                dlg.CloseButtonClick += (_, _) =>
                {
                    if (downloading)
                    {
                        try { dlCts.Cancel(); } catch { }
                    }
                };

                await dlg.ShowAsync();
            }
            finally
            {
                _dialogOpen = false;
            }
        }
        catch (Exception ex)
        {
            if (!_closed)
                ShowInfoBar(activeBar, false, AppLoc.T($"更新失败：{ex.Message}", $"Update failed: {ex.Message}"));
        }
        finally
        {
            BtnCheckUpdate.IsEnabled = true;
            BtnAboutCheckUpdate.IsEnabled = true;
        }
    }

    void BtnOnboardingSkip_Click(object sender, RoutedEventArgs e) => FinishOnboarding();

    void BtnOnboardingPrev_Click(object sender, RoutedEventArgs e)
    {
        if (_onboardingStep > 0)
        {
            _onboardingStep--;
            RenderOnboardingStep(direction: -1);
        }
    }

    void BtnOnboardingNext_Click(object sender, RoutedEventArgs e)
    {
        if (_onboardingStep < OnboardingSteps.Length - 1)
        {
            _onboardingStep++;
            RenderOnboardingStep(direction: 1);
        }
        else
        {
            FinishOnboarding();
        }
    }

}
