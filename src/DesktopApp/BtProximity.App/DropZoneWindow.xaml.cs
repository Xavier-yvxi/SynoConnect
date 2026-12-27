using System.Runtime.InteropServices;
using System.Text;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;
using Windows.Storage;

namespace BtProximity.App;

public sealed partial class DropZoneWindow : Window
{
    const int VK_LBUTTON = 0x01;
    const uint SWP_NOSIZE = 0x0001;
    const uint SWP_NOMOVE = 0x0002;
    const uint SWP_NOACTIVATE = 0x0010;
    const uint SWP_SHOWWINDOW = 0x0040;
    const int GWLP_WNDPROC = -4;
    const uint WM_DROPFILES = 0x0233;
    const uint WM_COPYDATA = 0x004A;
    const uint WM_COPYGLOBALDATA = 0x0049;
    const uint MSGFLT_ALLOW = 1;
    static readonly IntPtr HWND_TOPMOST = new(-1);

    delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    struct POINT { public int X; public int Y; }

    [DllImport("user32.dll")]
    static extern uint GetDpiForWindow(IntPtr hWnd);

    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref uint attrValue, int attrSize);

    [DllImport("user32.dll")]
    static extern short GetAsyncKeyState(int vKey);

    [DllImport("user32.dll")]
    static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    static extern IntPtr WindowFromPoint(POINT point);

    [DllImport("user32.dll")]
    static extern IntPtr GetAncestor(IntPtr hwnd, uint gaFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindow(string? lpClassName, string? lpWindowName);

    [DllImport("user32.dll")]
    static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool ChangeWindowMessageFilterEx(IntPtr hWnd, uint msg, uint action, IntPtr pChangeFilterStruct);

    [DllImport("shell32.dll")]
    static extern void DragAcceptFiles(IntPtr hWnd, [MarshalAs(UnmanagedType.Bool)] bool fAccept);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern uint DragQueryFile(IntPtr hDrop, uint iFile, StringBuilder? lpszFile, uint cch);

    [DllImport("shell32.dll")]
    static extern void DragFinish(IntPtr hDrop);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
    static extern IntPtr SetWindowLongPtr(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

    [DllImport("user32.dll", EntryPoint = "CallWindowProcW")]
    static extern IntPtr CallWindowProc(IntPtr lpPrevWndFunc, IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    readonly Action<IReadOnlyList<string>> _onFilesDropped;
    readonly IntPtr _hwnd;
    readonly AppWindow _appWindow;
    readonly DispatcherTimer _dragTimer;
    readonly WndProcDelegate _wndProcDelegate;
    readonly IntPtr _prevWndProc;
    int _winWidth;
    int _winHeight;
    double _scale = 1.0;

    bool _isShown;
    bool _pinnedManual;
    bool _wasLButtonDown;
    bool _dragEligible;
    POINT _pressPt;
    DateTimeOffset _hideAfterUtc = DateTimeOffset.MinValue;

    public bool AutoPopupEnabled { get; set; } = true;

    public DropZoneWindow(Action<IReadOnlyList<string>> onFilesDropped)
    {
        _onFilesDropped = onFilesDropped;
        InitializeComponent();

        _hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        var dpi = GetDpiForWindow(_hwnd);
        _scale = dpi > 0 ? dpi / 96.0 : 1.0;
        var winId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(_hwnd);
        _appWindow = AppWindow.GetFromWindowId(winId);
        _winWidth = (int)Math.Round(280 * _scale);
        _winHeight = (int)Math.Round(150 * _scale);
        _appWindow.Resize(new SizeInt32(_winWidth, _winHeight));
        if (_appWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsAlwaysOnTop = true;
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.SetBorderAndTitleBar(true, false);
        }
        ApplyFluentWindowChrome(_hwnd);

        // 放行 UIPI（允许普通权限资源管理器向管理员权限应用拖入文件）+ 注册 WM_DROPFILES
        ChangeWindowMessageFilterEx(_hwnd, WM_DROPFILES, MSGFLT_ALLOW, IntPtr.Zero);
        ChangeWindowMessageFilterEx(_hwnd, WM_COPYDATA, MSGFLT_ALLOW, IntPtr.Zero);
        ChangeWindowMessageFilterEx(_hwnd, WM_COPYGLOBALDATA, MSGFLT_ALLOW, IntPtr.Zero);
        DragAcceptFiles(_hwnd, true);
        _wndProcDelegate = SubclassWndProc;
        _prevWndProc = SetWindowLongPtr(_hwnd, GWLP_WNDPROC, Marshal.GetFunctionPointerForDelegate(_wndProcDelegate));

        PositionBottomRight();
        _appWindow.Hide();

        _dragTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
        _dragTimer.Tick += DragTimer_Tick;
        _dragTimer.Start();

        Closed += (_, _) =>
        {
            _dragTimer.Stop();
            if (_prevWndProc != IntPtr.Zero)
                SetWindowLongPtr(_hwnd, GWLP_WNDPROC, _prevWndProc);
        };
    }

    internal static void ApplyFluentWindowChrome(IntPtr hwnd)
    {
        try
        {
            int dark = 1;
            DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int)); // DWMWA_USE_IMMERSIVE_DARK_MODE
            int corner = 2; // DWMWCP_ROUND (8px hardware-antialiased rounded corners + native shadow)
            DwmSetWindowAttribute(hwnd, 33, ref corner, sizeof(int));
            uint borderColor = 0x00755A3E; // subtle steel-blue border (#3E5A75 in BGR)
            DwmSetWindowAttribute(hwnd, 34, ref borderColor, sizeof(uint));
        }
        catch { }
    }

    IntPtr SubclassWndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (msg == WM_DROPFILES)
        {
            try
            {
                uint count = DragQueryFile(wParam, 0xFFFFFFFF, null, 0);
                var paths = new List<string>((int)count);
                for (uint i = 0; i < count; i++)
                {
                    uint len = DragQueryFile(wParam, i, null, 0);
                    if (len == 0) continue;
                    var sb = new StringBuilder((int)len + 2);
                    if (DragQueryFile(wParam, i, sb, (uint)sb.Capacity) > 0)
                    {
                        var p = sb.ToString();
                        if (File.Exists(p) || Directory.Exists(p)) paths.Add(p);
                    }
                }
                if (paths.Count > 0)
                {
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        StatusText.Text = $"已加入 {paths.Count} 个文件";
                        if (!_pinnedManual)
                            _hideAfterUtc = DateTimeOffset.UtcNow.AddMilliseconds(1400);
                        _onFilesDropped(paths);
                    });
                }
            }
            catch { }
            finally
            {
                DragFinish(wParam);
            }
            return IntPtr.Zero;
        }
        return CallWindowProc(_prevWndProc, hWnd, msg, wParam, lParam);
    }

    public void ShowManual()
    {
        _pinnedManual = true;
        _hideAfterUtc = DateTimeOffset.MaxValue;
        ShowBottomRightNoActivate();
    }

    public void HideWindow()
    {
        _pinnedManual = false;
        _hideAfterUtc = DateTimeOffset.MinValue;
        if (_isShown)
        {
            _isShown = false;
            _appWindow.Hide();
        }
    }

    public void ToggleManual()
    {
        if (_isShown && _pinnedManual) HideWindow();
        else ShowManual();
    }

    public void SetStatus(string text)
    {
        DispatcherQueue.TryEnqueue(() => StatusText.Text = text);
    }

    void PositionBottomRight()
    {
        try
        {
            var area = DisplayArea.GetFromWindowId(_appWindow.Id, DisplayAreaFallback.Primary).WorkArea;
            var margin = (int)Math.Round(16 * _scale);
            var x = area.X + area.Width - _winWidth - margin;
            var y = area.Y + area.Height - _winHeight - margin;
            _appWindow.Move(new PointInt32(x, y));
        }
        catch { }
    }

    void ShowBottomRightNoActivate()
    {
        PositionBottomRight();
        if (!_isShown)
        {
            _isShown = true;
            SetWindowPos(_hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
        }
    }

    static bool IsExplorerOrDesktopAt(POINT pt)
    {
        try
        {
            if (FindWindow("SysDragImage", null) != IntPtr.Zero) return true;
            var w = WindowFromPoint(pt);
            if (w == IntPtr.Zero) return false;
            var root = GetAncestor(w, 2 /* GA_ROOT */);
            var sb = new StringBuilder(64);
            GetClassName(root != IntPtr.Zero ? root : w, sb, sb.Capacity);
            var cls = sb.ToString();
            return cls is "CabinetWClass" or "ExploreWClass" or "Progman" or "WorkerW";
        }
        catch
        {
            return false;
        }
    }

    void DragTimer_Tick(object? sender, object e)
    {
        if (_pinnedManual) return;

        bool lDown = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
        if (!GetCursorPos(out var pt)) return;

        if (lDown)
        {
            if (!_wasLButtonDown)
            {
                _wasLButtonDown = true;
                _pressPt = pt;
                _dragEligible = AutoPopupEnabled && IsExplorerOrDesktopAt(pt);
            }
            else if (AutoPopupEnabled && !_isShown)
            {
                var moved = Math.Abs(pt.X - _pressPt.X) + Math.Abs(pt.Y - _pressPt.Y);
                if (moved >= (int)(18 * _scale) &&
                    (_dragEligible || FindWindow("SysDragImage", null) != IntPtr.Zero))
                {
                    StatusText.Text = "松手发送到手机";
                    ShowBottomRightNoActivate();
                }
            }
            _hideAfterUtc = DateTimeOffset.MinValue;
        }
        else
        {
            _wasLButtonDown = false;
            _dragEligible = false;
            if (_isShown)
            {
                if (_hideAfterUtc == DateTimeOffset.MinValue)
                    _hideAfterUtc = DateTimeOffset.UtcNow.AddMilliseconds(450);
                else if (DateTimeOffset.UtcNow >= _hideAfterUtc)
                    HideWindow();
            }
        }
    }

    void DropRoot_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = "发送到手机";
            e.DragUIOverride.IsCaptionVisible = true;
            _hideAfterUtc = DateTimeOffset.UtcNow.AddSeconds(2);
        }
    }

    async void DropRoot_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems)) return;
        var items = await e.DataView.GetStorageItemsAsync();
        var paths = items
            .Where(i => i is StorageFile or StorageFolder)
            .Select(i => i.Path)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .ToList();
        if (paths.Count == 0) return;
        StatusText.Text = $"已加入 {paths.Count} 项";
        if (!_pinnedManual)
            _hideAfterUtc = DateTimeOffset.UtcNow.AddMilliseconds(1400);
        _onFilesDropped(paths);
    }
}
