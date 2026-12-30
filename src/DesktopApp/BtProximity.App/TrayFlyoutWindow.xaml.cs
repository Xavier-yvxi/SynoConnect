using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;

namespace BtProximity.App;

public sealed partial class TrayFlyoutWindow : Window
{
    [DllImport("user32.dll")]
    static extern uint GetDpiForWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern bool LockWorkStation();

    readonly AppWindow _appWindow;
    readonly IntPtr _hwnd;
    readonly double _scale;
    readonly int _width;
    readonly int _height;
    readonly Action _onOpenMain;
    readonly Action _onMirror;
    readonly Action _onSendFile;
    readonly Action _onToggleDropZone;
    readonly Action _onRingPhone;
    readonly Action _onSyncClipboard;
    readonly Action _onOpenReceivedDir;
    readonly Func<IReadOnlyList<string>> _getClipboardHistory;
    readonly Action<string> _onCopyClipboardItem;
    readonly Func<string>? _getShareVisibilityText;
    readonly Func<string>? _onCycleShareVisibility;
    long _shownAtTick;
    long _autoHiddenAtTick;
    bool _wasClipBeforeAutoHide;

    public TrayFlyoutWindow(
        Action onOpenMain,
        Action onMirror,
        Action onSendFile,
        Action onToggleDropZone,
        Action onRingPhone,
        Action onSyncClipboard,
        Action onOpenReceivedDir,
        Func<IReadOnlyList<string>> getClipboardHistory,
        Action<string> onCopyClipboardItem,
        Func<string>? getShareVisibilityText = null,
        Func<string>? onCycleShareVisibility = null)
    {
        _onOpenMain = onOpenMain;
        _onMirror = onMirror;
        _onSendFile = onSendFile;
        _onToggleDropZone = onToggleDropZone;
        _onRingPhone = onRingPhone;
        _onSyncClipboard = onSyncClipboard;
        _onOpenReceivedDir = onOpenReceivedDir;
        _getClipboardHistory = getClipboardHistory;
        _onCopyClipboardItem = onCopyClipboardItem;
        _getShareVisibilityText = getShareVisibilityText;
        _onCycleShareVisibility = onCycleShareVisibility;

        InitializeComponent();

        _hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        var dpi = GetDpiForWindow(_hwnd);
        _scale = dpi > 0 ? dpi / 96.0 : 1.0;
        var winId = Win32Interop.GetWindowIdFromWindow(_hwnd);
        _appWindow = AppWindow.GetFromWindowId(winId);
        _width = (int)Math.Round(340 * _scale);
        _height = (int)Math.Round(438 * _scale);
        _appWindow.Resize(new SizeInt32(_width, _height));

        if (_appWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsAlwaysOnTop = true;
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.SetBorderAndTitleBar(true, false);
        }
        DropZoneWindow.ApplyFluentWindowChrome(_hwnd);
        _appWindow.IsShownInSwitchers = false;

        PositionAboveTaskbar();
        _appWindow.Hide();

        Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
            {
                if (Environment.TickCount64 - _shownAtTick < 320) return;
                if (_appWindow.IsVisible)
                {
                    _wasClipBeforeAutoHide = ClipboardPanel.Visibility == Visibility.Visible;
                    _autoHiddenAtTick = Environment.TickCount64;
                    try { _appWindow.Hide(); } catch { }
                }
            }
        };
    }

    public void UpdateShareVisibility(string text)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            TxtFlyoutShareVis.Text = text;
        });
    }

    void BtnFlyoutShareVis_Click(object sender, RoutedEventArgs e)
    {
        if (_onCycleShareVisibility is not null)
            TxtFlyoutShareVis.Text = _onCycleShareVisibility();
    }

    public void ApplyLanguage()
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            AppLoc.ApplyTree(Content);
            TxtClipHint.Text = AppLoc.T("点击任意记录即可立即复制到剪贴板", "Click any item to copy to clipboard");
        });
    }

    public void UpdateStatus(string? phoneStatusSummary, string? linkDetail, bool connected)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            TxtPhoneStatus.Text = string.IsNullOrWhiteSpace(phoneStatusSummary)
                ? AppLoc.T("等待手机状态同步…", "Waiting for phone status…")
                : phoneStatusSummary;
            TxtLinkDetail.Text = string.IsNullOrWhiteSpace(linkDetail)
                ? (connected ? AppLoc.T("已与手机建立近场连接", "Connected to phone") : AppLoc.T("蓝牙与局域网待命", "Bluetooth & LAN standby"))
                : linkDetail;
            LinkDot.Fill = new SolidColorBrush(connected ? Colors.LimeGreen : ColorHelper.FromArgb(255, 130, 140, 155));
        });
    }

    public void ToggleFlyout(bool openClipboardDirectly = false, int? anchorCenterX = null)
    {
        if (_appWindow.IsVisible)
        {
            bool showingClip = ClipboardPanel.Visibility == Visibility.Visible;
            if (showingClip == openClipboardDirectly)
            {
                _appWindow.Hide();
                return;
            }
        }
        else if (Environment.TickCount64 - _autoHiddenAtTick < 450 && _wasClipBeforeAutoHide == openClipboardDirectly)
        {
            // 用户第二次点击同一托盘按钮时，鼠标按下先触发了 Deactivated 隐藏，
            // 紧随其后的点击抬起事件直接收尾不重开，实现「点一下开、再点一下关」。
            _autoHiddenAtTick = 0;
            return;
        }
        if (openClipboardDirectly)
        {
            MainPanel.Visibility = Visibility.Collapsed;
            ClipboardPanel.Visibility = Visibility.Visible;
            TxtClipHint.Text = AppLoc.T("点击任意记录即可立即复制到剪贴板", "Click any item to copy to clipboard");
            RenderClipboardHistory();
        }
        else
        {
            MainPanel.Visibility = Visibility.Visible;
            ClipboardPanel.Visibility = Visibility.Collapsed;
        }
        PositionAboveTaskbar(anchorCenterX);
        _shownAtTick = Environment.TickCount64;
        _appWindow.Show();
        SetForegroundWindow(_hwnd);
        Activate();
    }

    void PositionAboveTaskbar(int? anchorCenterX = null)
    {
        try
        {
            var area = DisplayArea.GetFromWindowId(_appWindow.Id, DisplayAreaFallback.Primary).WorkArea;
            var margin = (int)Math.Round(12 * _scale);
            int minX = area.X + margin;
            int maxX = Math.Max(minX, area.X + area.Width - _width - margin);
            int x = anchorCenterX is int cx
                ? Math.Clamp(cx - _width / 2, minX, maxX)
                : maxX;
            _appWindow.Move(new PointInt32(x, area.Y + area.Height - _height - margin));
        }
        catch { }
    }

    void HideFlyout()
    {
        try { _appWindow.Hide(); } catch { }
    }

    void BtnOpenMain_Click(object sender, RoutedEventArgs e)
    {
        HideFlyout();
        _onOpenMain();
    }

    void BtnMirror_Click(object sender, RoutedEventArgs e)
    {
        HideFlyout();
        _onMirror();
    }

    void BtnSendFile_Click(object sender, RoutedEventArgs e)
    {
        HideFlyout();
        _onSendFile();
    }

    void BtnToggleDropZone_Click(object sender, RoutedEventArgs e)
    {
        HideFlyout();
        _onToggleDropZone();
    }

    void BtnRingPhone_Click(object sender, RoutedEventArgs e)
    {
        HideFlyout();
        _onRingPhone();
    }

    void BtnSyncClipboard_Click(object sender, RoutedEventArgs e)
    {
        _onSyncClipboard();
        TxtClipHint.Text = AppLoc.T("已读取本机剪贴板，等待手机同步", "Local clipboard read, waiting for phone sync");
        if (ClipboardPanel.Visibility == Visibility.Visible)
        {
            RenderClipboardHistory();
        }
    }

    void BtnOpenReceivedDir_Click(object sender, RoutedEventArgs e)
    {
        HideFlyout();
        _onOpenReceivedDir();
    }

    void BtnLockPc_Click(object sender, RoutedEventArgs e)
    {
        HideFlyout();
        try { LockWorkStation(); } catch { }
    }

    void BtnClipboardView_Click(object sender, RoutedEventArgs e)
    {
        MainPanel.Visibility = Visibility.Collapsed;
        ClipboardPanel.Visibility = Visibility.Visible;
        TxtClipHint.Text = "点击任意记录即可立即复制到剪贴板";
        RenderClipboardHistory();
    }

    void BtnBackToMain_Click(object sender, RoutedEventArgs e)
    {
        ClipboardPanel.Visibility = Visibility.Collapsed;
        MainPanel.Visibility = Visibility.Visible;
    }

    void RenderClipboardHistory()
    {
        ClipboardItemsHost.Children.Clear();
        var items = _getClipboardHistory();
        if (items.Count == 0)
        {
            ClipboardItemsHost.Children.Add(new TextBlock
            {
                Text = "暂无剪贴板历史记录",
                FontSize = 12.5,
                Foreground = new SolidColorBrush(ColorHelper.FromArgb(255, 160, 172, 190)),
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 32, 0, 0)
            });
            return;
        }

        foreach (var item in items.Take(20))
        {
            var captured = item;
            var btn = new Button
            {
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left,
                Padding = new Thickness(12, 10, 12, 10),
                CornerRadius = new CornerRadius(12),
                Background = new SolidColorBrush(ColorHelper.FromArgb(30, 255, 255, 255)),
                BorderThickness = new Thickness(0),
                Content = new TextBlock
                {
                    Text = captured.Replace("\r", " ").Replace("\n", " "),
                    FontSize = 12.5,
                    Foreground = new SolidColorBrush(Colors.White),
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    MaxLines = 2,
                    TextWrapping = TextWrapping.Wrap
                }
            };
            btn.Click += (_, _) =>
            {
                _onCopyClipboardItem(captured);
                TxtClipHint.Text = "✓ 已复制到剪贴板";
            };
            ClipboardItemsHost.Children.Add(btn);
        }
    }
}
