#include <windows.h>
#include <dwmapi.h>
#include <gdiplus.h>
#include <shellapi.h>
#include <shlobj.h>
#include <strsafe.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='amd64' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace
{
    int g_choice = 0; // 1 = zh-CN, 2 = en-US, 0 = cancel
    bool g_darkMode = true;
    int g_hoverId = 0; // 1 = zh, 2 = en, 3 = cancel
    int g_downId = 0;
    bool g_trackingMouse = false;
    UINT g_dpi = 96;
    HICON g_appIcon = nullptr;

    RECT g_rcZh{};
    RECT g_rcEn{};
    RECT g_rcCancel{};

    int ScaleDpi(int val, UINT dpi) noexcept
    {
        return MulDiv(val, static_cast<int>(dpi), 96);
    }

    bool IsAppsDarkMode() noexcept
    {
        DWORD val = 1;
        DWORD size = sizeof(val);
        if (RegGetValueW(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &val, &size) == ERROR_SUCCESS)
        {
            return val == 0;
        }
        return false;
    }

    void AddRoundRectPath(Gdiplus::GraphicsPath& path, Gdiplus::RectF r, float radius)
    {
        float d = radius * 2.0f;
        path.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
        path.AddArc(r.X + r.Width - d, r.Y, d, d, 270.0f, 90.0f);
        path.AddArc(r.X + r.Width - d, r.Y + r.Height - d, d, d, 0.0f, 90.0f);
        path.AddArc(r.X, r.Y + r.Height - d, d, d, 90.0f, 90.0f);
        path.CloseFigure();
    }

    void FillRoundRect(Gdiplus::Graphics& g, Gdiplus::RectF r, float radius, const Gdiplus::Brush& brush)
    {
        Gdiplus::GraphicsPath path;
        AddRoundRectPath(path, r, radius);
        g.FillPath(&brush, &path);
    }

    void DrawRoundRect(Gdiplus::Graphics& g, Gdiplus::RectF r, float radius, const Gdiplus::Pen& pen)
    {
        Gdiplus::GraphicsPath path;
        AddRoundRectPath(path, r, radius);
        g.DrawPath(&pen, &path);
    }

    Gdiplus::RectF ToRectF(const RECT& rc) noexcept
    {
        return Gdiplus::RectF(
            static_cast<float>(rc.left),
            static_cast<float>(rc.top),
            static_cast<float>(rc.right - rc.left),
            static_cast<float>(rc.bottom - rc.top));
    }

    void UpdateLayout(int clientW, int clientH, UINT dpi) noexcept
    {
        int padX = ScaleDpi(28, dpi);
        int gap = ScaleDpi(14, dpi);
        int cardW = (clientW - padX * 2 - gap) / 2;
        int cardY = ScaleDpi(136, dpi);
        int cardH = ScaleDpi(108, dpi);

        g_rcZh = { padX, cardY, padX + cardW, cardY + cardH };
        g_rcEn = { padX + cardW + gap, cardY, padX + cardW * 2 + gap, cardY + cardH };

        int cancelW = ScaleDpi(124, dpi);
        int cancelH = ScaleDpi(32, dpi);
        int cancelY = clientH - ScaleDpi(48, dpi);
        g_rcCancel = { (clientW - cancelW) / 2, cancelY, (clientW + cancelW) / 2, cancelY + cancelH };
    }

    int HitTest(POINT pt) noexcept
    {
        if (PtInRect(&g_rcZh, pt)) return 1;
        if (PtInRect(&g_rcEn, pt)) return 2;
        if (PtInRect(&g_rcCancel, pt)) return 3;
        return 0;
    }

    void DrawLanguageCard(
        Gdiplus::Graphics& g,
        const RECT& rc,
        const wchar_t* title,
        const wchar_t* subtitle,
        const wchar_t* badgeText,
        bool hovered,
        bool pressed,
        bool dark,
        UINT dpi)
    {
        Gdiplus::RectF rf = ToRectF(rc);
        float rad = static_cast<float>(ScaleDpi(12, dpi));

        Gdiplus::Color fillCol = dark
            ? (pressed ? Gdiplus::Color(255, 42, 54, 74)
                : hovered ? Gdiplus::Color(255, 36, 44, 58)
                : Gdiplus::Color(255, 29, 34, 44))
            : (pressed ? Gdiplus::Color(255, 229, 239, 255)
                : hovered ? Gdiplus::Color(255, 240, 246, 255)
                : Gdiplus::Color(255, 255, 255, 255));

        Gdiplus::Color borderCol = hovered
            ? Gdiplus::Color(255, 59, 130, 246)
            : (dark ? Gdiplus::Color(90, 255, 255, 255) : Gdiplus::Color(255, 222, 228, 238));

        Gdiplus::SolidBrush fillBrush(fillCol);
        FillRoundRect(g, rf, rad, fillBrush);

        Gdiplus::Pen borderPen(borderCol, hovered ? 2.0f : 1.0f);
        DrawRoundRect(g, rf, rad, borderPen);

        Gdiplus::FontFamily ff(L"Microsoft YaHei UI");
        Gdiplus::Font fontTitle(&ff, static_cast<float>(ScaleDpi(17, dpi)), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
        Gdiplus::Font fontSub(&ff, static_cast<float>(ScaleDpi(12, dpi)), Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
        Gdiplus::Font fontBadge(&ff, static_cast<float>(ScaleDpi(11, dpi)), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);

        Gdiplus::SolidBrush textBrush(dark ? Gdiplus::Color(255, 243, 246, 252) : Gdiplus::Color(255, 22, 27, 36));
        Gdiplus::SolidBrush subBrush(dark ? Gdiplus::Color(255, 158, 170, 190) : Gdiplus::Color(255, 100, 112, 132));

        Gdiplus::StringFormat sf;
        sf.SetAlignment(Gdiplus::StringAlignmentCenter);
        sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

        if (badgeText && badgeText[0] != L'\0')
        {
            Gdiplus::RectF badgeRc(
                rf.X + rf.Width - ScaleDpi(54, dpi),
                rf.Y + ScaleDpi(10, dpi),
                static_cast<float>(ScaleDpi(44, dpi)),
                static_cast<float>(ScaleDpi(20, dpi)));
            Gdiplus::SolidBrush badgeBg(Gdiplus::Color(38, 59, 130, 246));
            FillRoundRect(g, badgeRc, static_cast<float>(ScaleDpi(6, dpi)), badgeBg);
            Gdiplus::SolidBrush badgeFg(Gdiplus::Color(255, 96, 165, 250));
            g.DrawString(badgeText, -1, &fontBadge, badgeRc, &sf, &badgeFg);
        }

        Gdiplus::RectF titleRc(rf.X + 8.0f, rf.Y + ScaleDpi(26, dpi), rf.Width - 16.0f, static_cast<float>(ScaleDpi(30, dpi)));
        g.DrawString(title, -1, &fontTitle, titleRc, &sf, &textBrush);

        Gdiplus::RectF subRc(rf.X + 8.0f, rf.Y + ScaleDpi(58, dpi), rf.Width - 16.0f, static_cast<float>(ScaleDpi(22, dpi)));
        g.DrawString(subtitle, -1, &fontSub, subRc, &sf, &subBrush);
    }

    void PaintLauncher(HWND hwnd, HDC hdc, int w, int h)
    {
        HDC memDc = CreateCompatibleDC(hdc);
        HBITMAP memBmp = CreateCompatibleBitmap(hdc, w, h);
        HGDIOBJ oldBmp = SelectObject(memDc, memBmp);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            Gdiplus::Color bgTop = g_darkMode ? Gdiplus::Color(255, 22, 26, 34) : Gdiplus::Color(255, 246, 248, 252);
            Gdiplus::Color bgBot = g_darkMode ? Gdiplus::Color(255, 17, 20, 27) : Gdiplus::Color(255, 238, 242, 249);
            Gdiplus::LinearGradientBrush bgBrush(Gdiplus::Point(0, 0), Gdiplus::Point(0, h), bgTop, bgBot);
            g.FillRectangle(&bgBrush, 0, 0, w, h);

            // Top accent glow line
            Gdiplus::SolidBrush accentLine(Gdiplus::Color(255, 59, 130, 246));
            g.FillRectangle(&accentLine, 0, 0, w, ScaleDpi(3, g_dpi));

            // App icon badge (centered at top)
            int iconBox = ScaleDpi(46, g_dpi);
            int iconX = (w - iconBox) / 2;
            int iconY = ScaleDpi(22, g_dpi);
            Gdiplus::RectF iconBgRc(static_cast<float>(iconX), static_cast<float>(iconY), static_cast<float>(iconBox), static_cast<float>(iconBox));
            Gdiplus::SolidBrush iconBg(g_darkMode ? Gdiplus::Color(40, 59, 130, 246) : Gdiplus::Color(28, 59, 130, 246));
            FillRoundRect(g, iconBgRc, static_cast<float>(ScaleDpi(12, g_dpi)), iconBg);

            if (g_appIcon)
            {
                int icoSize = ScaleDpi(30, g_dpi);
                DrawIconEx(memDc, iconX + (iconBox - icoSize) / 2, iconY + (iconBox - icoSize) / 2,
                    g_appIcon, icoSize, icoSize, 0, nullptr, DI_NORMAL);
            }

            Gdiplus::FontFamily ff(L"Microsoft YaHei UI");
            Gdiplus::Font fontHead(&ff, static_cast<float>(ScaleDpi(20, g_dpi)), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
            Gdiplus::Font fontDesc(&ff, static_cast<float>(ScaleDpi(12, g_dpi)), Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
            Gdiplus::Font fontCancel(&ff, static_cast<float>(ScaleDpi(12, g_dpi)), Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);

            Gdiplus::SolidBrush headBrush(g_darkMode ? Gdiplus::Color(255, 245, 248, 255) : Gdiplus::Color(255, 20, 25, 34));
            Gdiplus::SolidBrush descBrush(g_darkMode ? Gdiplus::Color(255, 160, 172, 192) : Gdiplus::Color(255, 95, 108, 128));

            Gdiplus::StringFormat sf;
            sf.SetAlignment(Gdiplus::StringAlignmentCenter);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

            Gdiplus::RectF headRc(0.0f, static_cast<float>(ScaleDpi(74, g_dpi)), static_cast<float>(w), static_cast<float>(ScaleDpi(28, g_dpi)));
            g.DrawString(L"SynoConnect 安装向导", -1, &fontHead, headRc, &sf, &headBrush);

            Gdiplus::RectF descRc(0.0f, static_cast<float>(ScaleDpi(102, g_dpi)), static_cast<float>(w), static_cast<float>(ScaleDpi(22, g_dpi)));
            g.DrawString(L"请选择安装语言 · Choose Setup Language", -1, &fontDesc, descRc, &sf, &descBrush);

            DrawLanguageCard(g, g_rcZh, L"简体中文", L"全程中文向导界面", L"推荐",
                g_hoverId == 1, g_downId == 1, g_darkMode, g_dpi);
            DrawLanguageCard(g, g_rcEn, L"English", L"English Setup Wizard", nullptr,
                g_hoverId == 2, g_downId == 2, g_darkMode, g_dpi);

            // Cancel button
            Gdiplus::RectF cancelRf = ToRectF(g_rcCancel);
            if (g_hoverId == 3)
            {
                Gdiplus::SolidBrush cBg(g_darkMode ? Gdiplus::Color(30, 255, 255, 255) : Gdiplus::Color(20, 0, 0, 0));
                FillRoundRect(g, cancelRf, static_cast<float>(ScaleDpi(8, g_dpi)), cBg);
            }
            Gdiplus::SolidBrush cFg(g_darkMode ? Gdiplus::Color(255, 152, 164, 184) : Gdiplus::Color(255, 96, 108, 128));
            g.DrawString(L"取消 / Cancel", -1, &fontCancel, cancelRf, &sf, &cFg);
        }

        BitBlt(hdc, 0, 0, w, h, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(memBmp);
        DeleteDC(memDc);
    }

    LRESULT CALLBACK LangWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
    {
        switch (msg)
        {
        case WM_CREATE:
        {
            g_dpi = GetDpiForWindow(hwnd);
            if (g_dpi == 0) g_dpi = 96;
            RECT rc{};
            GetClientRect(hwnd, &rc);
            UpdateLayout(rc.right - rc.left, rc.bottom - rc.top, g_dpi);
            return 0;
        }
        case WM_SIZE:
        {
            UpdateLayout(LOWORD(lParam), HIWORD(lParam), g_dpi);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
        {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            PaintLauncher(hwnd, hdc, rc.right - rc.left, rc.bottom - rc.top);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_SETCURSOR:
        {
            if (LOWORD(lParam) == HTCLIENT && g_hoverId != 0)
            {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        }
        case WM_MOUSEMOVE:
        {
            if (!g_trackingMouse)
            {
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
                TrackMouseEvent(&tme);
                g_trackingMouse = true;
            }
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            int hit = HitTest(pt);
            if (hit != g_hoverId)
            {
                g_hoverId = hit;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_MOUSELEAVE:
        {
            g_trackingMouse = false;
            if (g_hoverId != 0 || g_downId != 0)
            {
                g_hoverId = 0;
                g_downId = 0;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_LBUTTONDOWN:
        {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            g_downId = HitTest(pt);
            if (g_downId != 0)
            {
                SetCapture(hwnd);
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_LBUTTONUP:
        {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            int upHit = HitTest(pt);
            int down = g_downId;
            g_downId = 0;
            ReleaseCapture();
            InvalidateRect(hwnd, nullptr, FALSE);
            if (down != 0 && down == upHit)
            {
                if (down == 1) { g_choice = 1; DestroyWindow(hwnd); }
                else if (down == 2) { g_choice = 2; DestroyWindow(hwnd); }
                else if (down == 3) { g_choice = 0; DestroyWindow(hwnd); }
            }
            return 0;
        }
        case WM_KEYDOWN:
        {
            if (wParam == VK_ESCAPE) { g_choice = 0; DestroyWindow(hwnd); return 0; }
            if (wParam == VK_RETURN) { g_choice = 1; DestroyWindow(hwnd); return 0; }
            break;
        }
        case WM_CLOSE:
            g_choice = 0;
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    int ShowLanguageDialog(HINSTANCE hInst) noexcept
    {
        g_darkMode = IsAppsDarkMode();
        g_appIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));

        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = LangWndProc;
        wc.hInstance = hInst;
        wc.hIcon = g_appIcon;
        wc.hIconSm = g_appIcon;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = L"SynoConnectSetupLangClass";
        RegisterClassExW(&wc);

        int screenW = GetSystemMetrics(SM_CXSCREEN);
        int screenH = GetSystemMetrics(SM_CYSCREEN);
        UINT dpi = GetDpiForSystem();
        if (dpi == 0) dpi = 96;

        DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        DWORD exStyle = WS_EX_APPWINDOW;
        RECT rc{ 0, 0, ScaleDpi(456, dpi), ScaleDpi(306, dpi) };
        AdjustWindowRectExForDpi(&rc, style, FALSE, exStyle, dpi);
        int winW = rc.right - rc.left;
        int winH = rc.bottom - rc.top;
        int x = (screenW - winW) / 2;
        int y = (screenH - winH) / 2;

        HWND hwnd = CreateWindowExW(
            exStyle,
            wc.lpszClassName,
            L"SynoConnect Setup",
            style,
            x, y, winW, winH,
            nullptr, nullptr, hInst, nullptr);

        if (!hwnd) return 0;
        if (g_darkMode)
        {
            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark)); // DWMWA_USE_IMMERSIVE_DARK_MODE
        }
        DWORD cornerPref = 2; // DWMWCP_ROUND
        DwmSetWindowAttribute(hwnd, 33, &cornerPref, sizeof(cornerPref));

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0)
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        return g_choice;
    }

    bool ExtractResourceToFile(HINSTANCE hInst, int resId, const wchar_t* outPath) noexcept
    {
        HRSRC hRes = FindResourceW(hInst, MAKEINTRESOURCEW(resId), RT_RCDATA);
        if (!hRes) return false;
        HGLOBAL hMem = LoadResource(hInst, hRes);
        if (!hMem) return false;
        DWORD size = SizeofResource(hInst, hRes);
        const void* ptr = LockResource(hMem);
        if (!ptr || size == 0) return false;

        HANDLE hFile = CreateFileW(outPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0;
        bool ok = WriteFile(hFile, ptr, size, &written, nullptr) && written == size;
        CloseHandle(hFile);
        return ok;
    }

    bool TryMakeTempWorkDir(wchar_t* outDir, size_t cchOut) noexcept
    {
        auto tryBase = [&](const wchar_t* base) -> bool
        {
            if (!base || base[0] == L'\0') return false;
            size_t len = wcslen(base);
            const wchar_t* sep = (base[len - 1] == L'\\' || base[len - 1] == L'/') ? L"" : L"\\";
            if (FAILED(StringCchPrintfW(outDir, cchOut, L"%s%sSynoConnectSetup_%lu", base, sep, GetCurrentProcessId())))
                return false;
            int res = SHCreateDirectoryExW(nullptr, outDir, nullptr);
            return res == ERROR_SUCCESS || res == ERROR_ALREADY_EXISTS;
        };

        wchar_t buf[MAX_PATH]{};
        DWORD tlen = GetTempPathW(_countof(buf), buf);
        if (tlen > 0 && tlen < _countof(buf) && tryBase(buf)) return true;

        PWSTR localAppData = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData)
        {
            wchar_t localTemp[MAX_PATH]{};
            bool ok = SUCCEEDED(StringCchPrintfW(localTemp, _countof(localTemp), L"%s\\Temp", localAppData)) && tryBase(localTemp);
            CoTaskMemFree(localAppData);
            if (ok) return true;
        }

        PWSTR progData = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &progData)) && progData)
        {
            bool ok = tryBase(progData);
            CoTaskMemFree(progData);
            if (ok) return true;
        }

        return false;
    }

    void DeleteDirRecursive(const wchar_t* dir) noexcept
    {
        wchar_t pattern[MAX_PATH]{};
        StringCchPrintfW(pattern, _countof(pattern), L"%s\\*", dir);
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = FindFirstFileW(pattern, &fd);
        if (hFind != INVALID_HANDLE_VALUE)
        {
            do
            {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                wchar_t sub[MAX_PATH]{};
                StringCchPrintfW(sub, _countof(sub), L"%s\\%s", dir, fd.cFileName);
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) DeleteDirRecursive(sub);
                else DeleteFileW(sub);
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
        RemoveDirectoryW(dir);
    }
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int)
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    Gdiplus::GdiplusStartupInput gdipInput;
    ULONG_PTR gdipToken = 0;
    Gdiplus::GdiplusStartup(&gdipToken, &gdipInput, nullptr);

    int lang = ShowLanguageDialog(hInst);
    if (lang == 0)
    {
        if (gdipToken) Gdiplus::GdiplusShutdown(gdipToken);
        return 0;
    }

    wchar_t workDir[MAX_PATH]{};
    if (!TryMakeTempWorkDir(workDir, _countof(workDir)))
    {
        DWORD err = GetLastError();
        wchar_t msg[256]{};
        StringCchPrintfW(msg, _countof(msg), L"无法创建临时安装目录 / Failed to create temporary setup directory (code=%lu).", err);
        MessageBoxW(nullptr, msg, L"SynoConnect Setup", MB_ICONERROR);
        if (gdipToken) Gdiplus::GdiplusShutdown(gdipToken);
        return 1;
    }

    wchar_t msiPath[MAX_PATH]{};
    if (FAILED(StringCchPrintfW(msiPath, _countof(msiPath), L"%s\\SynoConnect.msi", workDir)) ||
        !ExtractResourceToFile(hInst, 101, msiPath))
    {
        DeleteDirRecursive(workDir);
        MessageBoxW(nullptr, L"解压安装包失败 / Failed to extract installer package.", L"SynoConnect Setup", MB_ICONERROR);
        if (gdipToken) Gdiplus::GdiplusShutdown(gdipToken);
        return 1;
    }

    wchar_t args[MAX_PATH * 3]{};
    if (lang == 2)
    {
        wchar_t mstPath[MAX_PATH]{};
        StringCchPrintfW(mstPath, _countof(mstPath), L"%s\\en-US.mst", workDir);
        if (!ExtractResourceToFile(hInst, 102, mstPath))
        {
            DeleteDirRecursive(workDir);
            MessageBoxW(nullptr, L"解压英文语言包失败 / Failed to extract English language transform.", L"SynoConnect Setup", MB_ICONERROR);
            if (gdipToken) Gdiplus::GdiplusShutdown(gdipToken);
            return 1;
        }
        StringCchPrintfW(args, _countof(args), L"/i \"%s\" TRANSFORMS=\"%s\" APP_LANG=en-US", msiPath, mstPath);
    }
    else
    {
        StringCchPrintfW(args, _countof(args), L"/i \"%s\" APP_LANG=zh-CN", msiPath);
    }

    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, _countof(sysDir));
    wchar_t msiexec[MAX_PATH]{};
    StringCchPrintfW(msiexec, _countof(msiexec), L"%s\\msiexec.exe", sysDir);

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"open";
    sei.lpFile = msiexec;
    sei.lpParameters = args;
    sei.nShow = SW_SHOWNORMAL;

    DWORD exitCode = 1;
    if (ShellExecuteExW(&sei) && sei.hProcess)
    {
        WaitForSingleObject(sei.hProcess, INFINITE);
        GetExitCodeProcess(sei.hProcess, &exitCode);
        CloseHandle(sei.hProcess);
    }

    DeleteDirRecursive(workDir);
    if (gdipToken) Gdiplus::GdiplusShutdown(gdipToken);
    return static_cast<int>(exitCode);
}
