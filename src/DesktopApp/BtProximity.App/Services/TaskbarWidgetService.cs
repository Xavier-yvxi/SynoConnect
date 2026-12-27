using System.Runtime.InteropServices;

namespace BtProximity.App;

/// <summary>
/// Windows 任务栏空白区嵌入式手机状态悬浮小组件：
/// - 紧贴任务栏右下角 ^ 托盘区左侧显示：连接状态圆点 + 手机电量（含充电标识）
/// - 纯 Win32 UpdateLayeredWindow + GDI+ 每像素透明渲染，自动适配深色/浅色任务栏
/// - 全屏视频/游戏时自动隐藏，不遮挡画面；单击小组件直接弹出快捷控制面板
/// </summary>
public sealed class TaskbarWidgetService : IDisposable
{
    const uint WS_POPUP = 0x80000000;
    const uint WS_VISIBLE = 0x10000000;
    const uint WS_EX_LAYERED = 0x00080000;
    const uint WS_EX_TOOLWINDOW = 0x00000080;
    const uint WS_EX_TOPMOST = 0x00000008;
    const uint WS_EX_NOACTIVATE = 0x08000000;
    const uint SWP_NOACTIVATE = 0x0010;
    const uint SWP_NOMOVE = 0x0002;
    const uint SWP_NOSIZE = 0x0001;
    const uint SWP_SHOWWINDOW = 0x0040;
    const uint SWP_HIDEWINDOW = 0x0080;
    const uint WM_LBUTTONDOWN = 0x0201;
    const uint WM_MOUSEMOVE = 0x0200;
    const uint WM_LBUTTONUP = 0x0202;
    const uint WM_RBUTTONUP = 0x0205;
    const uint WM_TIMER = 0x0113;
    const uint ULW_ALPHA = 0x00000002;
    const byte AC_SRC_OVER = 0x00;
    const byte AC_SRC_ALPHA = 0x01;
    const int QUNS_RUNNING_D3D_FULL_SCREEN = 3;
    const int QUNS_PRESENTATION_MODE = 4;
    static readonly IntPtr HWND_TOPMOST = new(-1);

    delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct RECT { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    struct POINT { public int X, Y; }

    [StructLayout(LayoutKind.Sequential)]
    struct SIZE { public int cx, cy; }

    [StructLayout(LayoutKind.Sequential)]
    struct BLENDFUNCTION
    {
        public byte BlendOp;
        public byte BlendFlags;
        public byte SourceConstantAlpha;
        public byte AlphaFormat;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct GdiplusStartupInput
    {
        public uint GdiplusVersion;
        public IntPtr DebugEventCallback;
        public int SuppressBackgroundThread;
        public int SuppressExternalCodecs;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct RectF { public float X, Y, Width, Height; }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern ushort RegisterClassExW(ref WNDCLASSEXW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateWindowExW(
        uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
        int x, int y, int nWidth, int nHeight,
        IntPtr hWndParent, IntPtr hMenu, IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll")]
    static extern bool DestroyWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    static extern IntPtr SetWindowLongPtr(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    static extern IntPtr GetWindowLongPtr(IntPtr hWnd, int nIndex);

    const int GWLP_USERDATA = -21;
    const uint WM_NCCREATE = 0x0081;

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindowW(string? lpClassName, string? lpWindowName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindowExW(IntPtr hWndParent, IntPtr hWndChildAfter, string? lpszClass, string? lpszWindow);

    [DllImport("user32.dll")]
    static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    static extern uint GetDpiForWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    static extern UIntPtr SetTimer(IntPtr hWnd, UIntPtr nIDEvent, uint uElapse, IntPtr lpTimerFunc);

    [DllImport("user32.dll")]
    static extern bool KillTimer(IntPtr hWnd, UIntPtr uIDEvent);

    [DllImport("user32.dll")]
    static extern bool UpdateLayeredWindow(
        IntPtr hWnd, IntPtr hdcDst, ref POINT pptDst, ref SIZE psize,
        IntPtr hdcSrc, ref POINT pptSrc, uint crKey, ref BLENDFUNCTION pblend, uint dwFlags);

    [DllImport("user32.dll")]
    static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("user32.dll")]
    static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    static extern IntPtr SetCapture(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    static extern IntPtr LoadCursorW(IntPtr hInstance, IntPtr lpCursorName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr GetModuleHandleW(string? lpModuleName);

    [DllImport("gdi32.dll")]
    static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    static extern IntPtr SelectObject(IntPtr hdc, IntPtr h);

    [DllImport("gdi32.dll")]
    static extern bool DeleteObject(IntPtr ho);

    [DllImport("gdi32.dll")]
    static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFOHEADER pbmi, uint usage, out IntPtr ppvBits, IntPtr hSection, uint offset);

    [DllImport("shell32.dll")]
    static extern int SHQueryUserNotificationState(out int pquns);

    [DllImport("gdiplus.dll")]
    static extern int GdiplusStartup(out IntPtr token, ref GdiplusStartupInput input, IntPtr output);

    [DllImport("gdiplus.dll")]
    static extern void GdiplusShutdown(IntPtr token);

    [DllImport("gdiplus.dll")]
    static extern int GdipCreateFromHDC(IntPtr hdc, out IntPtr graphics);

    [DllImport("gdiplus.dll")]
    static extern int GdipDeleteGraphics(IntPtr graphics);

    [DllImport("gdiplus.dll")]
    static extern int GdipSetSmoothingMode(IntPtr graphics, int smoothingMode);

    [DllImport("gdiplus.dll")]
    static extern int GdipSetTextRenderingHint(IntPtr graphics, int hint);

    [DllImport("gdiplus.dll")]
    static extern int GdipCreateSolidFill(uint color, out IntPtr brush);

    [DllImport("gdiplus.dll")]
    static extern int GdipDeleteBrush(IntPtr brush);

    [DllImport("gdiplus.dll")]
    static extern int GdipCreatePen1(uint color, float width, int unit, out IntPtr pen);

    [DllImport("gdiplus.dll")]
    static extern int GdipDeletePen(IntPtr pen);

    [DllImport("gdiplus.dll")]
    static extern int GdipFillEllipse(IntPtr graphics, IntPtr brush, float x, float y, float width, float height);

    [DllImport("gdiplus.dll")]
    static extern int GdipFillRectangle(IntPtr graphics, IntPtr brush, float x, float y, float width, float height);

    [DllImport("gdiplus.dll")]
    static extern int GdipDrawRectangle(IntPtr graphics, IntPtr pen, float x, float y, float width, float height);

    [DllImport("gdiplus.dll", CharSet = CharSet.Unicode)]
    static extern int GdipCreateFontFamilyFromName(string name, IntPtr fontCollection, out IntPtr fontFamily);

    [DllImport("gdiplus.dll")]
    static extern int GdipDeleteFontFamily(IntPtr fontFamily);

    [DllImport("gdiplus.dll")]
    static extern int GdipCreateFont(IntPtr fontFamily, float emSize, int style, int unit, out IntPtr font);

    [DllImport("gdiplus.dll")]
    static extern int GdipDeleteFont(IntPtr font);

    [DllImport("gdiplus.dll", CharSet = CharSet.Unicode)]
    static extern int GdipDrawString(
        IntPtr graphics, string str, int length, IntPtr font, ref RectF layoutRect, IntPtr stringFormat, IntPtr brush);

    readonly Action _onClick;
    readonly Action? _onRightClick;
    readonly Action<int>? _onCustomXChanged;
    readonly IntPtr _gdipToken;
    GCHandle _selfHandle;
    IntPtr _hwnd;
    bool _enabled = true;
    bool _disposed;

    bool _connected;
    int? _batteryPct;
    bool _charging;
    int _width = 72;
    int _height = 38;
    int _curX;
    int _curY;
    int? _customX;
    bool _mouseDown;
    bool _dragging;
    POINT _dragStartCursor;
    int _dragStartX;
    double _scale = 1.0;

    static bool _classRegistered;
    static readonly WndProcDelegate StaticWndProcDelegate = StaticWndProc;
    const string ClassName = "SynoConnectTaskbarWidgetClass";

    public int AnchorCenterX => _curX + _width / 2;

    public TaskbarWidgetService(Action onClick, int? customX = null, Action<int>? onCustomXChanged = null, Action? onRightClick = null)
    {
        _onClick = onClick;
        _onRightClick = onRightClick;
        _customX = customX;
        _onCustomXChanged = onCustomXChanged;
        _selfHandle = GCHandle.Alloc(this);

        var gdipIn = new GdiplusStartupInput { GdiplusVersion = 1 };
        GdiplusStartup(out _gdipToken, ref gdipIn, IntPtr.Zero);

        var hInst = GetModuleHandleW(null);
        if (!_classRegistered)
        {
            var wc = new WNDCLASSEXW
            {
                cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
                lpfnWndProc = Marshal.GetFunctionPointerForDelegate(StaticWndProcDelegate),
                hInstance = hInst,
                hCursor = LoadCursorW(IntPtr.Zero, (IntPtr)32649), // IDC_HAND
                lpszClassName = ClassName,
            };
            RegisterClassExW(ref wc);
            _classRegistered = true;
        }

        _hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
            ClassName,
            "SynoConnectTaskbarWidget",
            WS_POPUP | WS_VISIBLE,
            0, 0, _width, _height,
            IntPtr.Zero, IntPtr.Zero, hInst, GCHandle.ToIntPtr(_selfHandle));

        if (_hwnd != IntPtr.Zero)
        {
            SetTimer(_hwnd, (UIntPtr)1, 800, IntPtr.Zero);
            RepositionAndRender();
        }
        else if (_selfHandle.IsAllocated)
        {
            _selfHandle.Free();
        }
    }

    static IntPtr StaticWndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (msg == WM_NCCREATE)
        {
            var createStruct = Marshal.ReadIntPtr(lParam);
            SetWindowLongPtr(hWnd, GWLP_USERDATA, createStruct);
            return DefWindowProcW(hWnd, msg, wParam, lParam);
        }
        var ptr = GetWindowLongPtr(hWnd, GWLP_USERDATA);
        if (ptr != IntPtr.Zero)
        {
            var handle = GCHandle.FromIntPtr(ptr);
            if (handle.Target is TaskbarWidgetService svc)
                return svc.WndProc(hWnd, msg, wParam, lParam);
        }
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    public void BringToFront()
    {
        if (_disposed || _hwnd == IntPtr.Zero || !_enabled || IsFullscreenActive()) return;
        SetWindowPos(_hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }

    public void SetEnabled(bool enabled)
    {
        _enabled = enabled;
        if (_disposed || _hwnd == IntPtr.Zero) return;
        if (!enabled)
        {
            ShowWindow(_hwnd, 0); // SW_HIDE
        }
        else
        {
            RepositionAndRender();
        }
    }

    public void UpdatePhoneState(bool connected, int? batteryPct, bool charging)
    {
        if (_disposed) return;
        bool changed = _connected != connected || _batteryPct != batteryPct || _charging != charging;
        _connected = connected;
        _batteryPct = batteryPct;
        _charging = charging;
        if (changed && _enabled && _hwnd != IntPtr.Zero)
        {
            RepositionAndRender();
        }
    }

    IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (msg == WM_TIMER)
            {
                if (_enabled && !_disposed && !_dragging) RepositionAndRender();
                return IntPtr.Zero;
            }
            if (msg == WM_LBUTTONDOWN)
            {
                if (GetCursorPos(out _dragStartCursor))
                {
                    _mouseDown = true;
                    _dragging = false;
                    _dragStartX = _curX;
                    SetCapture(hWnd);
                }
                return IntPtr.Zero;
            }
            if (msg == WM_MOUSEMOVE && _mouseDown)
            {
                if (GetCursorPos(out var cur))
                {
                    int dx = cur.X - _dragStartCursor.X;
                    if (_dragging || Math.Abs(dx) >= 5)
                    {
                        _dragging = true;
                        var shellTray = FindWindowW("Shell_TrayWnd", null);
                        if (shellTray != IntPtr.Zero && GetWindowRect(shellTray, out var barRect))
                        {
                            _curX = Math.Clamp(_dragStartX + dx, barRect.Left + 4, barRect.Right - _width - 4);
                            _customX = _curX;
                            SetWindowPos(_hwnd, HWND_TOPMOST, _curX, _curY, _width, _height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
                        }
                    }
                }
                return IntPtr.Zero;
            }
            if (msg == WM_LBUTTONUP)
            {
                bool wasDragging = _dragging;
                _mouseDown = false;
                _dragging = false;
                ReleaseCapture();
                if (wasDragging && _customX is int savedX)
                {
                    _onCustomXChanged?.Invoke(savedX);
                }
                else
                {
                    _onClick();
                }
                return IntPtr.Zero;
            }
            if (msg == WM_RBUTTONUP)
            {
                _onRightClick?.Invoke();
                return IntPtr.Zero;
            }
        }
        catch { }
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    static bool IsTaskbarLightTheme()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            if (key?.GetValue("SystemUsesLightTheme") is int v) return v != 0;
        }
        catch { }
        return false;
    }

    static bool IsFullscreenActive()
    {
        try
        {
            if (SHQueryUserNotificationState(out int state) == 0)
            {
                // 仅在真正独占全屏游戏或演示模式下隐藏；切不可对非 5 状态一律隐藏，否则弹窗/焦点切换会导致闪烁消失
                return state is QUNS_RUNNING_D3D_FULL_SCREEN or QUNS_PRESENTATION_MODE;
            }
        }
        catch { }
        return false;
    }

    void RepositionAndRender()
    {
        if (_disposed || _hwnd == IntPtr.Zero || !_enabled) return;

        var shellTray = FindWindowW("Shell_TrayWnd", null);
        if (shellTray == IntPtr.Zero || IsFullscreenActive())
        {
            ShowWindow(_hwnd, 0);
            return;
        }

        if (!GetWindowRect(shellTray, out var barRect)) return;
        int barH = barRect.Bottom - barRect.Top;
        if (barH <= 10 || barRect.Right - barRect.Left <= 200)
        {
            ShowWindow(_hwnd, 0);
            return;
        }

        // 始终以任务栏实际物理高度作为缩放基准（Win11 标准任务栏高度 = 48 DIP）
        double u = Math.Clamp(barH / 48.0, 0.75, 2.5);
        _scale = u;
        _width = (int)Math.Round(72 * u);
        _height = Math.Max(24, barH - (int)Math.Round(6 * u));

        int x;
        if (_customX is int cx)
        {
            x = Math.Clamp(cx, barRect.Left + 4, barRect.Right - _width - 4);
        }
        else
        {
            // 默认放在任务栏左下角空白区（居中任务栏时左下角完全空白，不会和右侧应用图标重叠）；
            // 若是左对齐任务栏导致左下角被占，再回退到右侧托盘区左侧。
            var trayNotify = FindWindowExW(shellTray, IntPtr.Zero, "TrayNotifyWnd", null);
            var startBtn = FindWindowExW(shellTray, IntPtr.Zero, "Start", null);

            RECT trayRect = default, startRect = default;
            bool hasTray = trayNotify != IntPtr.Zero && GetWindowRect(trayNotify, out trayRect);
            bool hasStart = startBtn != IntPtr.Zero && GetWindowRect(startBtn, out startRect);

            bool hasLeftSpace = hasStart && (startRect.Left - barRect.Left) >= _width + (int)Math.Round(16 * u);
            if (hasLeftSpace)
            {
                x = barRect.Left + (int)Math.Round(12 * u);
            }
            else if (hasTray && trayRect.Left > barRect.Left + _width + 8)
            {
                x = trayRect.Left - _width - (int)Math.Round(6 * u);
            }
            else
            {
                x = barRect.Right - _width - (int)Math.Round(180 * u);
            }
        }
        int y = barRect.Top + (barH - _height) / 2;
        _curX = x;
        _curY = y;

        RenderLayered(x, y);
        SetWindowPos(_hwnd, HWND_TOPMOST, x, y, _width, _height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }

    void RenderLayered(int x, int y)
    {
        var screenDc = GetDC(IntPtr.Zero);
        var memDc = CreateCompatibleDC(screenDc);
        var bmi = new BITMAPINFOHEADER
        {
            biSize = (uint)Marshal.SizeOf<BITMAPINFOHEADER>(),
            biWidth = _width,
            biHeight = -_height, // top-down DIB
            biPlanes = 1,
            biBitCount = 32,
            biCompression = 0, // BI_RGB
        };
        var hBmp = CreateDIBSection(memDc, ref bmi, 0, out _, IntPtr.Zero, 0);
        if (hBmp == IntPtr.Zero)
        {
            DeleteDC(memDc);
            ReleaseDC(IntPtr.Zero, screenDc);
            return;
        }

        var oldBmp = SelectObject(memDc, hBmp);
        try
        {
            if (GdipCreateFromHDC(memDc, out var g) == 0 && g != IntPtr.Zero)
            {
                try
                {
                    GdipSetSmoothingMode(g, 4); // AntiAlias
                    GdipSetTextRenderingHint(g, 4); // AntiAliasGridFit

                    bool light = IsTaskbarLightTheme();
                    uint textColor = light ? 0xFF1A1A1Au : 0xFFF3F6FAu;
                    uint subColor = light ? 0xDD38404Au : 0xDDD0D8E4u;
                    uint dotColor = _connected ? 0xFF22C55Eu : 0xFF8B95A5u;
                    uint batColor = _batteryPct is <= 20
                        ? 0xFFEF4444u
                        : (_charging ? 0xFF22C55Eu : textColor);

                    float s = (float)_scale;
                    float row1Y = 3.5f * s;
                    float row2Y = _height * 0.52f;

                    // 第一行：绿色/灰色状态点 + 已连/未连（紧凑排版，绝不挤占左侧居中任务栏图标）
                    if (GdipCreateSolidFill(dotColor, out var dotBrush) == 0)
                    {
                        GdipFillEllipse(g, dotBrush, 5f * s, row1Y + 4.0f * s, 6.5f * s, 6.5f * s);
                        GdipDeleteBrush(dotBrush);
                    }

                    IntPtr fam = IntPtr.Zero;
                    if (GdipCreateFontFamilyFromName("Microsoft YaHei UI", IntPtr.Zero, out fam) != 0)
                        GdipCreateFontFamilyFromName("Segoe UI", IntPtr.Zero, out fam);

                    if (fam != IntPtr.Zero)
                    {
                        if (GdipCreateFont(fam, 10.5f * s, 0, 2 /* UnitPixel */, out var font) == 0)
                        {
                            if (GdipCreateSolidFill(textColor, out var txtBrush) == 0)
                            {
                                var line1 = _connected ? "已连接" : "未连接";
                                var r1 = new RectF { X = 15f * s, Y = row1Y, Width = _width - 16f * s, Height = 16f * s };
                                GdipDrawString(g, line1, line1.Length, font, ref r1, IntPtr.Zero, txtBrush);
                                GdipDeleteBrush(txtBrush);
                            }

                            // 第二行：精简电池图标 + 电量百分比
                            float bx = 4.5f * s, by = row2Y + 3.0f * s, bw = 12.5f * s, bh = 7.5f * s;
                            if (GdipCreatePen1(batColor, Math.Max(1.0f, 1.2f * s), 2, out var pen) == 0)
                            {
                                GdipDrawRectangle(g, pen, bx, by, bw, bh);
                                GdipDeletePen(pen);
                            }
                            if (GdipCreateSolidFill(batColor, out var batBrush) == 0)
                            {
                                // 电池正极凸起
                                GdipFillRectangle(g, batBrush, bx + bw + 0.5f * s, by + 2.0f * s, 1.5f * s, 3.5f * s);
                                // 电量填充条
                                if (_batteryPct is int pct)
                                {
                                    float fillW = Math.Clamp(pct / 100f, 0.08f, 1f) * (bw - 2.6f * s);
                                    GdipFillRectangle(g, batBrush, bx + 1.3f * s, by + 1.3f * s, fillW, bh - 2.6f * s);
                                }
                                GdipDeleteBrush(batBrush);
                            }

                            if (GdipCreateSolidFill(subColor, out var subBrush) == 0)
                            {
                                var line2 = _batteryPct is int p
                                    ? (_charging ? $"{p}%⚡" : $"{p}%")
                                    : "--%";
                                var r2 = new RectF { X = 21f * s, Y = row2Y, Width = _width - 22f * s, Height = 16f * s };
                                GdipDrawString(g, line2, line2.Length, font, ref r2, IntPtr.Zero, subBrush);
                                GdipDeleteBrush(subBrush);
                            }
                            GdipDeleteFont(font);
                        }
                        GdipDeleteFontFamily(fam);
                    }
                }
                finally
                {
                    GdipDeleteGraphics(g);
                }
            }

            var ptDst = new POINT { X = x, Y = y };
            var ptSrc = new POINT { X = 0, Y = 0 };
            var sz = new SIZE { cx = _width, cy = _height };
            var blend = new BLENDFUNCTION
            {
                BlendOp = AC_SRC_OVER,
                BlendFlags = 0,
                SourceConstantAlpha = 255,
                AlphaFormat = AC_SRC_ALPHA,
            };
            UpdateLayeredWindow(_hwnd, screenDc, ref ptDst, ref sz, memDc, ref ptSrc, 0, ref blend, ULW_ALPHA);
        }
        finally
        {
            SelectObject(memDc, oldBmp);
            DeleteObject(hBmp);
            DeleteDC(memDc);
            ReleaseDC(IntPtr.Zero, screenDc);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_hwnd != IntPtr.Zero)
        {
            KillTimer(_hwnd, (UIntPtr)1);
            SetWindowLongPtr(_hwnd, GWLP_USERDATA, IntPtr.Zero);
            DestroyWindow(_hwnd);
            _hwnd = IntPtr.Zero;
        }
        if (_selfHandle.IsAllocated)
        {
            _selfHandle.Free();
        }
        if (_gdipToken != IntPtr.Zero)
        {
            GdiplusShutdown(_gdipToken);
        }
    }
}
