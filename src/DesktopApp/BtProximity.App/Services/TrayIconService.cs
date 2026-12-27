using System.Runtime.InteropServices;

namespace BtProximity.App;

/// <summary>
/// 纯 Win32 Shell_NotifyIcon 系统托盘图标服务（无第三方依赖）：
/// - 在 Windows 任务栏托盘显示 SynoConnect 图标
/// - 左键单击/双击唤起主界面
/// - 右键弹出原生菜单：显示主界面 / 手机投屏与触控 / 退出
/// </summary>
public sealed class TrayIconService : IDisposable
{
    const uint WM_NULL = 0x0000;
    const uint WM_NCDESTROY = 0x0082;
    const uint WM_APP = 0x8000;
    const uint WM_TRAYICON = WM_APP + 101;
    const uint WM_LBUTTONUP = 0x0202;
    const uint WM_LBUTTONDBLCLK = 0x0203;
    const uint WM_RBUTTONUP = 0x0205;
    const uint WM_CONTEXTMENU = 0x007B;
    const uint NIN_SELECT = 0x0400;
    const uint NIN_KEYSELECT = 0x0401;
    static readonly UIntPtr SubclassId = new(0x53594E4F); // 'SYNO'

    const uint NIM_ADD = 0x00000000;
    const uint NIM_MODIFY = 0x00000001;
    const uint NIM_DELETE = 0x00000002;
    const uint NIM_SETVERSION = 0x00000004;
    const uint NOTIFYICON_VERSION_4 = 4;
    const uint NIF_MESSAGE = 0x00000001;
    const uint NIF_ICON = 0x00000002;
    const uint NIF_TIP = 0x00000004;
    const uint NIF_INFO = 0x00000010;
    const uint NIF_SHOWTIP = 0x00000080;
    const uint NIIF_INFO = 0x00000001;

    const uint IMAGE_ICON = 1;
    const uint LR_LOADFROMFILE = 0x00000010;
    const uint LR_DEFAULTSIZE = 0x00000040;

    const uint MF_STRING = 0x00000000;
    const uint MF_SEPARATOR = 0x00000800;
    const uint TPM_RETURNCMD = 0x0100;
    const uint TPM_RIGHTBUTTON = 0x0002;
    const uint TPM_BOTTOMALIGN = 0x0020;

    const int CMD_SHOW = 1001;
    const int CMD_MIRROR = 1002;
    const int CMD_EXIT = 1003;

    delegate IntPtr SubclassProcDelegate(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam, UIntPtr uIdSubclass, UIntPtr dwRefData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct POINT
    {
        public int X;
        public int Y;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr LoadImageW(IntPtr hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll")]
    static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("gdi32.dll")]
    static extern IntPtr CreateBitmap(int nWidth, int nHeight, uint cPlanes, uint cBitsPerPel, IntPtr lpvBits);

    [DllImport("gdi32.dll")]
    static extern bool DeleteObject(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    struct ICONINFO
    {
        public bool fIcon;
        public int xHotspot;
        public int yHotspot;
        public IntPtr hbmMask;
        public IntPtr hbmColor;
    }

    [DllImport("user32.dll", SetLastError = true)]
    static extern IntPtr CreateIconIndirect(ref ICONINFO piconinfo);

    [DllImport("comctl32.dll", SetLastError = true)]
    static extern bool SetWindowSubclass(IntPtr hWnd, SubclassProcDelegate pfnSubclass, UIntPtr uIdSubclass, UIntPtr dwRefData);

    [DllImport("comctl32.dll", SetLastError = true)]
    static extern bool RemoveWindowSubclass(IntPtr hWnd, SubclassProcDelegate pfnSubclass, UIntPtr uIdSubclass);

    [DllImport("comctl32.dll")]
    static extern IntPtr DefSubclassProc(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    static extern bool PostMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, UIntPtr uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll")]
    static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern int TrackPopupMenuEx(IntPtr hMenu, uint uFlags, int x, int y, IntPtr hwnd, IntPtr lptpm);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern uint RegisterWindowMessageW(string lpString);

    readonly object _gate = new();
    readonly IntPtr _hwnd;
    readonly Action _onShow;
    readonly Action _onMirror;
    readonly Action _onExit;
    readonly Action? _onToggleFlyout;
    readonly Action? _onToggleClipboardFlyout;
    readonly SubclassProcDelegate _subclassProc;
    readonly uint _wmTaskbarCreated;
    bool _subclassed;
    IntPtr _hIconControl;
    IntPtr _hIconClipboard;
    IntPtr _hIconStatus;
    bool _lastWidgetConnected;
    int? _lastWidgetPct;
    bool _lastWidgetCharging;
    long _lastClickTick;
    bool _statusIconVisible = true;
    bool _statusIconAdded;
    bool _allIconsVisible = true;
    bool _added;
    bool _disposed;

    public TrayIconService(
        IntPtr hwnd,
        string iconPath,
        string tooltip,
        Action onShow,
        Action onMirror,
        Action onExit,
        Action? onToggleFlyout = null,
        Action? onToggleClipboardFlyout = null)
    {
        _hwnd = hwnd;
        _onShow = onShow;
        _onMirror = onMirror;
        _onExit = onExit;
        _onToggleFlyout = onToggleFlyout;
        _onToggleClipboardFlyout = onToggleClipboardFlyout;
        _wmTaskbarCreated = RegisterWindowMessageW("TaskbarCreated");

        bool lightTaskbar = IsTaskbarLightTheme();
        _hIconControl = CreateControlCenterIcon(lightTaskbar);
        if (_hIconControl == IntPtr.Zero && File.Exists(iconPath))
        {
            _hIconControl = LoadImageW(IntPtr.Zero, iconPath, IMAGE_ICON, 32, 32, LR_LOADFROMFILE | LR_DEFAULTSIZE);
        }
        _hIconClipboard = CreateClipboardIcon(lightTaskbar);
        _hIconStatus = CreatePhoneStatusIcon(lightTaskbar, connected: false, batteryPct: null, charging: false);

        _subclassProc = SubclassProc;
        _subclassed = SetWindowSubclass(_hwnd, _subclassProc, SubclassId, UIntPtr.Zero);

        AddTrayIcon(tooltip);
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

    static IntPtr BuildRgbaIcon(int size, Action<byte[], int> draw)
    {
        var pixels = new byte[size * size * 4];
        draw(pixels, size);
        var maskBytes = new byte[((size + 7) / 8) * size];
        var hColor = IntPtr.Zero;
        var hMask = IntPtr.Zero;
        var gchColor = GCHandle.Alloc(pixels, GCHandleType.Pinned);
        var gchMask = GCHandle.Alloc(maskBytes, GCHandleType.Pinned);
        try
        {
            hColor = CreateBitmap(size, size, 1, 32, gchColor.AddrOfPinnedObject());
            hMask = CreateBitmap(size, size, 1, 1, gchMask.AddrOfPinnedObject());
            var ii = new ICONINFO { fIcon = true, hbmColor = hColor, hbmMask = hMask };
            return CreateIconIndirect(ref ii);
        }
        finally
        {
            if (hColor != IntPtr.Zero) DeleteObject(hColor);
            if (hMask != IntPtr.Zero) DeleteObject(hMask);
            gchColor.Free();
            gchMask.Free();
        }
    }

    static void SetPx(byte[] buf, int size, int x, int y, byte r, byte g, byte b, byte a)
    {
        if (x < 0 || y < 0 || x >= size || y >= size || a == 0) return;
        int idx = (y * size + x) * 4;
        if (a >= buf[idx + 3])
        {
            buf[idx + 0] = b;
            buf[idx + 1] = g;
            buf[idx + 2] = r;
            buf[idx + 3] = a;
        }
    }

    static void DrawRoundedRectOutline(byte[] buf, int size, float x0, float y0, float x1, float y1, float rad, float stroke, byte c)
    {
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                float px = x + 0.5f, py = y + 0.5f;
                float cx = Math.Clamp(px, x0 + rad, x1 - rad);
                float cy = Math.Clamp(py, y0 + rad, y1 - rad);
                float dx = px - cx, dy = py - cy;
                float dist = MathF.Sqrt(dx * dx + dy * dy) - rad;
                float edge = MathF.Abs(dist) - stroke * 0.5f;
                if (edge < 0.8f)
                {
                    float alpha = Math.Clamp(0.8f - edge, 0f, 1f);
                    SetPx(buf, size, x, y, c, c, c, (byte)(alpha * 255));
                }
            }
        }
    }

    static void DrawCircle(byte[] buf, int size, float cx, float cy, float rad, byte c)
    {
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                float dx = x + 0.5f - cx, dy = y + 0.5f - cy;
                float dist = MathF.Sqrt(dx * dx + dy * dy) - rad;
                if (dist < 0.8f)
                {
                    float alpha = Math.Clamp(0.8f - dist, 0f, 1f);
                    SetPx(buf, size, x, y, c, c, c, (byte)(alpha * 255));
                }
            }
        }
    }

    static void DrawHLine(byte[] buf, int size, int x0, int x1, int y, int thickness, byte c)
    {
        for (int dy = 0; dy < thickness; dy++)
            for (int x = x0; x <= x1; x++)
                SetPx(buf, size, x, y + dy, c, c, c, 245);
    }

    /// <summary>双开关快捷控制中心图标。</summary>
    static IntPtr CreateControlCenterIcon(bool lightTaskbar)
    {
        byte c = lightTaskbar ? (byte)32 : (byte)248;
        return BuildRgbaIcon(32, (buf, s) =>
        {
            // 上方胶囊开关（圆点在右）
            DrawRoundedRectOutline(buf, s, 4f, 5f, 28f, 14f, 4.5f, 2.0f, c);
            DrawCircle(buf, s, 23f, 9.5f, 2.6f, c);
            // 下方胶囊开关（圆点在左）
            DrawRoundedRectOutline(buf, s, 4f, 18f, 28f, 27f, 4.5f, 2.0f, c);
            DrawCircle(buf, s, 9f, 22.5f, 2.6f, c);
        });
    }

    static readonly byte[][] Digit5x7 =
    {
        new byte[] { 0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110 }, // 0
        new byte[] { 0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110 }, // 1
        new byte[] { 0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111 }, // 2
        new byte[] { 0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110 }, // 3
        new byte[] { 0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010 }, // 4
        new byte[] { 0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110 }, // 5
        new byte[] { 0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110 }, // 6
        new byte[] { 0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000 }, // 7
        new byte[] { 0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110 }, // 8
        new byte[] { 0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110 }, // 9
        new byte[] { 0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000 }, // 10: '-'
    };

    static void DrawGlyph5x7(byte[] buf, int size, int glyphIdx, int ox, int oy, int scale, byte r, byte g, byte b)
    {
        var rows = Digit5x7[glyphIdx];
        for (int ry = 0; ry < 7; ry++)
        {
            byte row = rows[ry];
            for (int rx = 0; rx < 5; rx++)
            {
                if ((row & (1 << (4 - rx))) == 0) continue;
                for (int sy = 0; sy < scale; sy++)
                    for (int sx = 0; sx < scale; sx++)
                        SetPx(buf, size, ox + rx * scale + sx, oy + ry * scale + sy, r, g, b, 255);
            }
        }
    }

    static void DrawFilledCircleRgb(byte[] buf, int size, float cx, float cy, float rad, byte r, byte g, byte b)
    {
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                float dx = x + 0.5f - cx, dy = y + 0.5f - cy;
                float dist = MathF.Sqrt(dx * dx + dy * dy) - rad;
                if (dist < 0.8f)
                {
                    float alpha = Math.Clamp(0.8f - dist, 0f, 1f);
                    SetPx(buf, size, x, y, r, g, b, (byte)(alpha * 255));
                }
            }
        }
    }

    /// <summary>任务栏系统托盘原生占位图标：上半部分为连接状态点+手机标识，下半部分为清晰电量数字。</summary>
    static IntPtr CreatePhoneStatusIcon(bool lightTaskbar, bool connected, int? batteryPct, bool charging)
    {
        byte tc = lightTaskbar ? (byte)28 : (byte)245;
        byte nr = tc, ng = tc, nb = tc;
        if (batteryPct is <= 20)
        {
            nr = 248; ng = 113; nb = 113;
        }
        else if (charging)
        {
            nr = 74; ng = 222; nb = 128;
        }

        return BuildRgbaIcon(32, (buf, s) =>
        {
            // 上半部分：连接状态圆点 + 电量进度条背景
            if (connected)
                DrawFilledCircleRgb(buf, s, 7f, 7f, 4.2f, 34, 197, 94);
            else
                DrawFilledCircleRgb(buf, s, 7f, 7f, 4.2f, 148, 163, 184);

            // 右上角迷你电池轮廓
            DrawRoundedRectOutline(buf, s, 14f, 4f, 28f, 11f, 1.5f, 1.5f, tc);
            for (int y = 6; y <= 9; y++)
                for (int x = 28; x <= 30; x++)
                    SetPx(buf, s, x, y, tc, tc, tc, 240);
            if (batteryPct is int bp)
            {
                int fillPx = Math.Clamp((int)Math.Round(bp / 100.0 * 10), 1, 10);
                for (int y = 6; y <= 9; y++)
                    for (int x = 16; x < 16 + fillPx; x++)
                        SetPx(buf, s, x, y, nr, ng, nb, 255);
            }

            // 下半部分：清晰大数字（例如 86 / 100 / --）
            string text = batteryPct is int p ? p.ToString() : "--";
            int scale = text.Length >= 3 ? 1 : 2;
            int charW = 5 * scale;
            int gap = text.Length >= 3 ? 1 : 2;
            int totalW = text.Length * charW + (text.Length - 1) * gap;
            int ox = Math.Max(1, (s - totalW) / 2);
            int oy = text.Length >= 3 ? 18 : 15;
            foreach (char ch in text)
            {
                int idx = ch is >= '0' and <= '9' ? ch - '0' : 10;
                DrawGlyph5x7(buf, s, idx, ox, oy, scale, nr, ng, nb);
                ox += charW + gap;
            }
        });
    }

    public void UpdatePhoneStatusIcon(bool connected, int? batteryPct, bool charging, string? summary)
    {
        lock (_gate)
        {
            if (_disposed) return;
            bool changed = _lastWidgetConnected != connected || _lastWidgetPct != batteryPct || _lastWidgetCharging != charging;
            _lastWidgetConnected = connected;
            _lastWidgetPct = batteryPct;
            _lastWidgetCharging = charging;

            string tip = string.IsNullOrWhiteSpace(summary)
                ? (connected ? AppLoc.T("SynoConnect：手机已连接", "SynoConnect: Phone Connected") : AppLoc.T("SynoConnect：手机未连接", "SynoConnect: Phone Disconnected"))
                : $"SynoConnect：{summary}";
            if (tip.Length > 120) tip = tip[..120];

            if (changed)
            {
                var nextIcon = CreatePhoneStatusIcon(IsTaskbarLightTheme(), connected, batteryPct, charging);
                if (nextIcon != IntPtr.Zero)
                {
                    if (_hIconStatus != IntPtr.Zero) DestroyIcon(_hIconStatus);
                    _hIconStatus = nextIcon;
                }
            }

            if (_hIconStatus != IntPtr.Zero && _statusIconVisible && _statusIconAdded)
            {
                var nid = new NOTIFYICONDATAW
                {
                    cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
                    hWnd = _hwnd,
                    uID = 3,
                    uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP,
                    hIcon = _hIconStatus,
                    szTip = tip,
                    szInfo = "",
                    szInfoTitle = "",
                };
                Shell_NotifyIconW(NIM_MODIFY, ref nid);
            }
        }
    }

    public void SetAllIconsVisible(bool visible)
    {
        lock (_gate)
        {
            if (_disposed || _allIconsVisible == visible) return;
            _allIconsVisible = visible;
            _statusIconVisible = visible;
            if (!visible)
            {
                if (_added)
                {
                    DeleteSingleTrayIcon(1);
                    DeleteSingleTrayIcon(2);
                    if (_statusIconAdded)
                    {
                        DeleteSingleTrayIcon(3);
                        _statusIconAdded = false;
                    }
                    _added = false;
                }
            }
            else if (!_added)
            {
                AddTrayIcon("SynoConnect");
            }
        }
    }

    void DeleteSingleTrayIcon(uint id)
    {
        var nid = new NOTIFYICONDATAW
        {
            cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
            hWnd = _hwnd,
            uID = id,
            szTip = "",
            szInfo = "",
            szInfoTitle = "",
        };
        Shell_NotifyIconW(NIM_DELETE, ref nid);
    }

    public void SetStatusIconVisible(bool visible)
    {
        lock (_gate)
        {
            if (_disposed || _statusIconVisible == visible) return;
            _statusIconVisible = visible;
            if (!_added || _hIconStatus == IntPtr.Zero) return;
            if (visible && !_statusIconAdded)
            {
                AddSingleTrayIcon(3, _hIconStatus, _lastWidgetConnected
                    ? AppLoc.T("SynoConnect：手机已连接", "SynoConnect: Phone Connected")
                    : AppLoc.T("SynoConnect：手机未连接", "SynoConnect: Phone Disconnected"));
                _statusIconAdded = true;
            }
            else if (!visible && _statusIconAdded)
            {
                var nid = new NOTIFYICONDATAW
                {
                    cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
                    hWnd = _hwnd,
                    uID = 3,
                    szTip = "",
                    szInfo = "",
                    szInfoTitle = "",
                };
                Shell_NotifyIconW(NIM_DELETE, ref nid);
                _statusIconAdded = false;
            }
        }
    }

    /// <summary>剪贴板历史图标（双层重叠卡片 + 文本横线）。</summary>
    static IntPtr CreateClipboardIcon(bool lightTaskbar)
    {
        byte c = lightTaskbar ? (byte)32 : (byte)248;
        return BuildRgbaIcon(32, (buf, s) =>
        {
            // 后层卡片（左上露边）
            DrawRoundedRectOutline(buf, s, 4f, 4f, 21f, 22f, 3.0f, 1.9f, c);
            // 清空前层区域再画前层卡片，保证叠加层次清晰
            for (int y = 9; y <= 28; y++)
                for (int x = 10; x <= 28; x++)
                {
                    int idx = (y * s + x) * 4;
                    buf[idx] = buf[idx + 1] = buf[idx + 2] = buf[idx + 3] = 0;
                }
            DrawRoundedRectOutline(buf, s, 10f, 9f, 28f, 28f, 3.2f, 2.0f, c);
            DrawHLine(buf, s, 14, 24, 15, 2, c);
            DrawHLine(buf, s, 14, 22, 20, 2, c);
        });
    }

    void AddSingleTrayIcon(uint id, IntPtr hIcon, string tooltip)
    {
        var nid = new NOTIFYICONDATAW
        {
            cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
            hWnd = _hwnd,
            uID = id,
            uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
            uCallbackMessage = WM_TRAYICON,
            hIcon = hIcon,
            szTip = tooltip,
            szInfo = "",
            szInfoTitle = "",
        };
        if (Shell_NotifyIconW(NIM_ADD, ref nid))
        {
            _added = true;
            var ver = new NOTIFYICONDATAW
            {
                cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
                hWnd = _hwnd,
                uID = id,
                uTimeoutOrVersion = NOTIFYICON_VERSION_4,
                szTip = "",
                szInfo = "",
                szInfoTitle = "",
            };
            Shell_NotifyIconW(NIM_SETVERSION, ref ver);
        }
    }

    void AddTrayIcon(string tooltip)
    {
        lock (_gate)
        {
            if (_disposed || !_allIconsVisible) return;
            AddSingleTrayIcon(1, _hIconControl, AppLoc.T("SynoConnect 快捷控制", "SynoConnect Quick Control"));
            if (_hIconClipboard != IntPtr.Zero)
            {
                AddSingleTrayIcon(2, _hIconClipboard, AppLoc.T("SynoConnect 剪贴板历史", "SynoConnect Clipboard History"));
            }
            if (_hIconStatus != IntPtr.Zero && _statusIconVisible)
            {
                AddSingleTrayIcon(3, _hIconStatus, AppLoc.T("SynoConnect：手机状态与电量", "SynoConnect: Phone Status & Battery"));
                _statusIconAdded = true;
            }
        }
    }

    public void RefreshLanguage()
    {
        lock (_gate)
        {
            if (_disposed || !_added) return;
            UpdateTip(1, _hIconControl, AppLoc.T("SynoConnect 快捷控制", "SynoConnect Quick Control"));
            if (_hIconClipboard != IntPtr.Zero)
                UpdateTip(2, _hIconClipboard, AppLoc.T("SynoConnect 剪贴板历史", "SynoConnect Clipboard History"));
            if (_hIconStatus != IntPtr.Zero && _statusIconVisible && _statusIconAdded)
                UpdateTip(3, _hIconStatus, _lastWidgetConnected
                    ? AppLoc.T("SynoConnect：手机已连接", "SynoConnect: Phone Connected")
                    : AppLoc.T("SynoConnect：手机未连接", "SynoConnect: Phone Disconnected"));
        }
    }

    void UpdateTip(uint id, IntPtr hIcon, string tip)
    {
        var nid = new NOTIFYICONDATAW
        {
            cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
            hWnd = _hwnd,
            uID = id,
            uFlags = NIF_TIP | NIF_SHOWTIP | (hIcon != IntPtr.Zero ? NIF_ICON : 0u),
            hIcon = hIcon,
            szTip = tip,
            szInfo = "",
            szInfoTitle = "",
        };
        Shell_NotifyIconW(NIM_MODIFY, ref nid);
    }

    IntPtr SubclassProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, UIntPtr uIdSubclass, UIntPtr dwRefData)
    {
        try
        {
            if (msg == WM_TRAYICON)
            {
                uint lp = (uint)lParam.ToInt64();
                uint mouseMsg = lp & 0xFFFF;
                uint iconId = (lp >> 16) & 0xFFFF;
                if (mouseMsg == WM_LBUTTONDBLCLK)
                {
                    _lastClickTick = Environment.TickCount64;
                    _onShow();
                }
                else if (mouseMsg == NIN_SELECT || mouseMsg == NIN_KEYSELECT)
                {
                    long now = Environment.TickCount64;
                    if (now - _lastClickTick >= 220)
                    {
                        _lastClickTick = now;
                        if (iconId == 3) _onShow();
                        else if (iconId == 2 && _onToggleClipboardFlyout is not null) _onToggleClipboardFlyout();
                        else if (_onToggleFlyout is not null) _onToggleFlyout();
                        else _onShow();
                    }
                }
                else if (mouseMsg == WM_RBUTTONUP || mouseMsg == WM_CONTEXTMENU)
                {
                    ShowContextMenu();
                }
                return IntPtr.Zero;
            }
            if (_wmTaskbarCreated != 0 && msg == _wmTaskbarCreated)
            {
                AddTrayIcon("SynoConnect");
            }
            if (msg == WM_NCDESTROY && _subclassed)
            {
                _subclassed = false;
                RemoveWindowSubclass(hWnd, _subclassProc, SubclassId);
            }
        }
        catch
        {
            // 禁止托管异常跨原生 WndProc 边界导致 CLR Fail-Fast 崩溃
        }
        return DefSubclassProc(hWnd, msg, wParam, lParam);
    }

    public void ShowContextMenu()
    {
        var hMenu = CreatePopupMenu();
        if (hMenu == IntPtr.Zero) return;
        try
        {
            AppendMenuW(hMenu, MF_STRING, (UIntPtr)CMD_SHOW, AppLoc.T("显示 SynoConnect 主界面", "Show SynoConnect"));
            AppendMenuW(hMenu, MF_STRING, (UIntPtr)CMD_MIRROR, AppLoc.T("手机投屏与触控", "Phone Mirror & Control"));
            AppendMenuW(hMenu, MF_SEPARATOR, UIntPtr.Zero, null);
            AppendMenuW(hMenu, MF_STRING, (UIntPtr)CMD_EXIT, AppLoc.T("退出 SynoConnect", "Exit SynoConnect"));

            GetCursorPos(out var pt);
            SetForegroundWindow(_hwnd);
            int cmd = TrackPopupMenuEx(hMenu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.X, pt.Y, _hwnd, IntPtr.Zero);
            PostMessageW(_hwnd, WM_NULL, IntPtr.Zero, IntPtr.Zero);
            switch (cmd)
            {
                case CMD_SHOW:
                    _onShow();
                    break;
                case CMD_MIRROR:
                    _onMirror();
                    break;
                case CMD_EXIT:
                    _onExit();
                    break;
            }
        }
        finally
        {
            DestroyMenu(hMenu);
        }
    }

    public (bool Ok, int Win32Error) ShowBalloon(string? title, string? text)
    {
        lock (_gate)
        {
            if (_disposed) return (false, 0);
            if (!_added) AddTrayIcon("SynoConnect");
            if (!_added) return (false, Marshal.GetLastWin32Error());

            var rawTitle = title ?? "";
            var rawText = text ?? "";
            var safeTitle = rawTitle.Length > 60 ? rawTitle[..60] : rawTitle;
            var safeText = rawText.Length > 240 ? rawText[..240] : rawText;
            var flags = NIF_INFO | NIF_TIP | NIF_SHOWTIP | (_hIconControl != IntPtr.Zero ? NIF_ICON : 0u);
            var nid = new NOTIFYICONDATAW
            {
                cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
                hWnd = _hwnd,
                uID = 1,
                uFlags = flags,
                hIcon = _hIconControl,
                szTip = "SynoConnect 快捷控制",
                szInfoTitle = safeTitle,
                szInfo = safeText,
                uTimeoutOrVersion = 10000,
                dwInfoFlags = NIIF_INFO,
            };
            bool ok = Shell_NotifyIconW(NIM_MODIFY, ref nid);
            return (ok, ok ? 0 : Marshal.GetLastWin32Error());
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_added)
            {
                foreach (uint id in new uint[] { 1, 2, 3 })
                {
                    var nid = new NOTIFYICONDATAW
                    {
                        cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
                        hWnd = _hwnd,
                        uID = id,
                        szTip = "",
                        szInfo = "",
                        szInfoTitle = "",
                    };
                    Shell_NotifyIconW(NIM_DELETE, ref nid);
                }
                _added = false;
            }
            if (_subclassed)
            {
                _subclassed = false;
                try { RemoveWindowSubclass(_hwnd, _subclassProc, SubclassId); } catch { }
            }
            if (_hIconControl != IntPtr.Zero)
            {
                DestroyIcon(_hIconControl);
                _hIconControl = IntPtr.Zero;
            }
            if (_hIconClipboard != IntPtr.Zero)
            {
                DestroyIcon(_hIconClipboard);
                _hIconClipboard = IntPtr.Zero;
            }
            if (_hIconStatus != IntPtr.Zero)
            {
                DestroyIcon(_hIconStatus);
                _hIconStatus = IntPtr.Zero;
            }
        }
    }
}
