#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <strsafe.h>
#include <msi.h>
#include <msiquery.h>
#include <string>
#include <vector>

#pragma comment(lib, "msi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

namespace
{
    std::wstring ReadLicenseText(MSIHANDLE database)
    {
        PMSIHANDLE view;
        if (MsiDatabaseOpenViewW(database,
                L"SELECT `Text` FROM `Control` WHERE `Dialog_`='WelcomeEulaDlg' AND `Control`='LicenseText'",
                &view) != ERROR_SUCCESS ||
            MsiViewExecute(view, 0) != ERROR_SUCCESS)
            return {};

        PMSIHANDLE record;
        if (MsiViewFetch(view, &record) != ERROR_SUCCESS) return {};
        DWORD length = 0;
        wchar_t empty = L'\0';
        if (MsiRecordGetStringW(record, 1, &empty, &length) != ERROR_MORE_DATA) return {};
        std::vector<wchar_t> buffer(length + 1);
        DWORD capacity = static_cast<DWORD>(buffer.size());
        if (MsiRecordGetStringW(record, 1, buffer.data(), &capacity) != ERROR_SUCCESS) return {};
        return std::wstring(buffer.data(), capacity);
    }

    bool IsTargetRunning() noexcept
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        bool found = false;
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                if (_wcsicmp(pe.szExeFile, L"BtProximity.App.exe") == 0)
                {
                    found = true;
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return found;
    }

    bool TryBuildSystemTaskkillPath(wchar_t* outPath, size_t cchOut) noexcept
    {
        wchar_t sysDir[MAX_PATH]{};
        UINT n = GetSystemDirectoryW(sysDir, static_cast<UINT>(_countof(sysDir)));
        if (n == 0 || n >= _countof(sysDir))
            return false;
        const wchar_t* sep = (sysDir[n - 1] == L'\\') ? L"" : L"\\";
        return SUCCEEDED(StringCchPrintfW(outPath, cchOut, L"%s%staskkill.exe", sysDir, sep));
    }

    void TerminateTargetsDirect() noexcept
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                if (_wcsicmp(pe.szExeFile, L"BtProximity.App.exe") == 0)
                {
                    HANDLE hProc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                    if (hProc)
                    {
                        TerminateProcess(hProc, 0);
                        WaitForSingleObject(hProc, 3000);
                        CloseHandle(hProc);
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    void KillTargetViaTaskkill(bool elevate) noexcept
    {
        wchar_t taskkillPath[MAX_PATH + 32]{};
        if (!TryBuildSystemTaskkillPath(taskkillPath, _countof(taskkillPath)))
            return;

        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = elevate ? L"runas" : L"open";
        sei.lpFile = taskkillPath;
        sei.lpParameters = L"/F /IM BtProximity.App.exe";
        sei.nShow = SW_HIDE;
        if (ShellExecuteExW(&sei) && sei.hProcess)
        {
            WaitForSingleObject(sei.hProcess, 5000);
            CloseHandle(sei.hProcess);
        }
    }
}

extern "C" __declspec(dllexport) UINT __stdcall CheckPreviousLicense(MSIHANDLE install)
{
    MsiSetPropertyW(install, L"SynoPreviousLicenseMatches", L"");
    try
    {
        PMSIHANDLE database = MsiGetActiveDatabase(install);
        const auto license = ReadLicenseText(database);
        if (license.empty()) return ERROR_SUCCESS;

        // FindRelatedProducts supplies installed products that this package can upgrade.
        DWORD length = 0;
        wchar_t empty = L'\0';
        if (MsiGetPropertyW(install, L"WIX_UPGRADE_DETECTED", &empty, &length) != ERROR_MORE_DATA)
            return ERROR_SUCCESS;
        std::vector<wchar_t> products(length + 1);
        DWORD capacity = static_cast<DWORD>(products.size());
        if (MsiGetPropertyW(install, L"WIX_UPGRADE_DETECTED", products.data(), &capacity) != ERROR_SUCCESS)
            return ERROR_SUCCESS;

        const std::wstring related(products.data(), capacity);
        for (size_t offset = 0; offset < related.size();)
        {
            const auto end = related.find(L';', offset);
            const auto product = related.substr(offset, end - offset);
            if (MsiQueryProductStateW(product.c_str()) == INSTALLSTATE_DEFAULT)
            {
                wchar_t cachedPackage[MAX_PATH]{};
                DWORD pathLength = _countof(cachedPackage);
                PMSIHANDLE previous;
                if (MsiGetProductInfoW(product.c_str(), INSTALLPROPERTY_LOCALPACKAGE,
                        cachedPackage, &pathLength) == ERROR_SUCCESS &&
                    MsiOpenDatabaseW(cachedPackage, MSIDBOPEN_READONLY, &previous) == ERROR_SUCCESS &&
                    ReadLicenseText(previous) == license)
                {
                    MsiSetPropertyW(install, L"SynoPreviousLicenseMatches", L"1");
                    break;
                }
            }
            if (end == std::wstring::npos) break;
            offset = end + 1;
        }
    }
    catch (...) {} // On any error, show the agreement normally.
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall CheckAndClose(MSIHANDLE hInstall)
{
    if (!IsTargetRunning())
        return ERROR_SUCCESS;

    wchar_t langBuf[32]{};
    DWORD langLen = static_cast<DWORD>(_countof(langBuf));
    bool isEn = (MsiGetPropertyW(hInstall, L"APP_LANG", langBuf, &langLen) == ERROR_SUCCESS &&
                 (_wcsicmp(langBuf, L"en-US") == 0 || _wcsicmp(langBuf, L"en") == 0));

    HWND owner = FindWindowW(L"MsiDialogCloseClass", nullptr);
    if (!owner) owner = GetForegroundWindow();
    if (owner) SetForegroundWindow(owner);

    int ans = MessageBoxW(
        owner,
        isEn
            ? L"SynoConnect (BtProximity.App) is currently running.\n\n"
              L"Click Yes to close it automatically and continue installation;\n"
              L"Click No to cancel installation."
            : L"检测到 SynoConnect (BtProximity.App) 正在运行。\n\n"
              L"点击「是」将自动关闭该应用并继续安装；\n"
              L"点击「否」将取消本次安装，稍后再更新。",
        isEn ? L"SynoConnect Setup" : L"SynoConnect 安装程序",
        MB_YESNO | MB_ICONQUESTION | MB_SYSTEMMODAL | MB_TOPMOST | MB_SETFOREGROUND);

    if (ans != IDYES)
        return ERROR_INSTALL_USEREXIT;

    // 先尝试直接结束（若安装包本身已提权可直接结束）；若仍有残留再走 UAC 提权结束。
    for (int i = 0; i < 2; ++i)
    {
        TerminateTargetsDirect();
        if (!IsTargetRunning()) break;
        if (i == 0) KillTargetViaTaskkill(/*elevate=*/true);
    }

    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall CloseRunningAppSilent(MSIHANDLE /*hInstall*/)
{
    if (!IsTargetRunning())
        return ERROR_SUCCESS;

    // 延迟系统权限动作（无弹窗），覆盖静默安装(/qn /qb)、主版本升级与卸载场景
    for (int i = 0; i < 2; ++i)
    {
        TerminateTargetsDirect();
        if (!IsTargetRunning()) break;
        if (i == 0) KillTargetViaTaskkill(/*elevate=*/false);
    }

    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall ConfigureServiceRecovery(MSIHANDLE hInstall)
{
    wchar_t langBuf[32]{};
    DWORD langLen = static_cast<DWORD>(_countof(langBuf));
    if (MsiGetPropertyW(hInstall, L"CustomActionData", langBuf, &langLen) == ERROR_SUCCESS && langLen > 0)
    {
        HKEY hKey = nullptr;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\BtProximity", 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr) == ERROR_SUCCESS)
        {
            RegSetValueExW(hKey, L"Language", 0, REG_SZ, reinterpret_cast<const BYTE*>(langBuf), static_cast<DWORD>((wcslen(langBuf) + 1) * sizeof(wchar_t)));
            RegCloseKey(hKey);
        }
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return ERROR_SUCCESS;

    SC_HANDLE svc = OpenServiceW(scm, L"BtProximity", SERVICE_CHANGE_CONFIG | SERVICE_START);
    if (svc)
    {
        SC_ACTION actions[3]{};
        actions[0].Type = SC_ACTION_RESTART;
        actions[0].Delay = 5000;
        actions[1].Type = SC_ACTION_RESTART;
        actions[1].Delay = 5000;
        actions[2].Type = SC_ACTION_RESTART;
        actions[2].Delay = 10000;

        SERVICE_FAILURE_ACTIONSW sfa{};
        sfa.dwResetPeriod = 86400;
        sfa.cActions = _countof(actions);
        sfa.lpsaActions = actions;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

        SERVICE_FAILURE_ACTIONS_FLAG flag{};
        flag.fFailureActionsOnNonCrashFailures = TRUE;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);

        CloseServiceHandle(svc);
    }

    CloseServiceHandle(scm);

    // 为后台服务 (47822) 与桌面互联 (47823-47825) 添加 Windows 防火墙入站放行规则
    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, static_cast<UINT>(_countof(sysDir)));
    if (n > 0 && n < _countof(sysDir))
    {
        wchar_t netshPath[MAX_PATH + 32]{};
        const wchar_t* sep = (sysDir[n - 1] == L'\\') ? L"" : L"\\";
        if (SUCCEEDED(StringCchPrintfW(netshPath, _countof(netshPath), L"%s%snetsh.exe", sysDir, sep)))
        {
            const wchar_t* cmds[] = {
                L"advfirewall firewall delete rule name=\"SynoConnect Inbound\"",
                L"advfirewall firewall add rule name=\"SynoConnect Inbound\" dir=in action=allow protocol=TCP localport=47822,47823,47824,47825 profile=any",
                L"advfirewall firewall delete rule name=\"SynoConnect Inbound UDP\"",
                L"advfirewall firewall add rule name=\"SynoConnect Inbound UDP\" dir=in action=allow protocol=UDP localport=47822,47824 profile=any",
                L"advfirewall firewall delete rule name=\"SynoConnect LocalSend TCP\"",
                L"advfirewall firewall add rule name=\"SynoConnect LocalSend TCP\" dir=in action=allow protocol=TCP localport=53317 remoteip=localsubnet profile=private,domain",
                L"advfirewall firewall delete rule name=\"SynoConnect LocalSend UDP\"",
                L"advfirewall firewall add rule name=\"SynoConnect LocalSend UDP\" dir=in action=allow protocol=UDP localport=53317 remoteip=localsubnet profile=private,domain",
            };
            for (int i = 0; i < _countof(cmds); ++i)
            {
                SHELLEXECUTEINFOW sei{};
                sei.cbSize = sizeof(sei);
                sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                sei.lpVerb = L"open";
                sei.lpFile = netshPath;
                sei.lpParameters = cmds[i];
                sei.nShow = SW_HIDE;
                DWORD exitCode = ERROR_GEN_FAILURE;
                if (ShellExecuteExW(&sei) && sei.hProcess)
                {
                    if (WaitForSingleObject(sei.hProcess, 5000) == WAIT_OBJECT_0)
                        GetExitCodeProcess(sei.hProcess, &exitCode);
                    CloseHandle(sei.hProcess);
                }
                if (wcsstr(cmds[i], L" add rule ") && exitCode != ERROR_SUCCESS)
                {
                    PMSIHANDLE record = MsiCreateRecord(1);
                    MsiRecordSetStringW(record, 0, L"SynoConnect: firewall rule creation failed (exit [1]).");
                    MsiRecordSetInteger(record, 1, static_cast<int>(exitCode));
                    MsiProcessMessage(hInstall, INSTALLMESSAGE_WARNING, record);
                }
            }
        }
    }
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall CleanupUserRegistrations(MSIHANDLE /*hInstall*/)
{
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\*\\shell\\SynoConnectSend");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Directory\\shell\\SynoConnectSend");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\AppUserModelId\\SynoConnect.Desktop");
    HKEY hRun = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &hRun) == ERROR_SUCCESS)
    {
        RegDeleteValueW(hRun, L"SynoConnect");
        RegCloseKey(hRun);
    }
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall CleanupMachineRegistrations(MSIHANDLE /*hInstall*/)
{
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\AppUserModelId\\SynoConnect.Desktop");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\BtProximity");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\CLSID\\{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}");

    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, static_cast<UINT>(_countof(sysDir)));
    if (n > 0 && n < _countof(sysDir))
    {
        wchar_t schtasksPath[MAX_PATH + 32]{};
        const wchar_t* sep = (sysDir[n - 1] == L'\\') ? L"" : L"\\";
        if (SUCCEEDED(StringCchPrintfW(schtasksPath, _countof(schtasksPath), L"%s%sschtasks.exe", sysDir, sep)))
        {
            SHELLEXECUTEINFOW sei{};
            sei.cbSize = sizeof(sei);
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
            sei.lpVerb = L"open";
            sei.lpFile = schtasksPath;
            sei.lpParameters = L"/Delete /TN \"SynoConnect-AutoStart\" /F";
            sei.nShow = SW_HIDE;
            if (ShellExecuteExW(&sei) && sei.hProcess)
            {
                WaitForSingleObject(sei.hProcess, 5000);
                CloseHandle(sei.hProcess);
            }
        }

        wchar_t netshPath[MAX_PATH + 32]{};
        if (SUCCEEDED(StringCchPrintfW(netshPath, _countof(netshPath), L"%s%snetsh.exe", sysDir, sep)))
        {
            const wchar_t* fwCmds[] = {
                L"advfirewall firewall delete rule name=\"SynoConnect Inbound\"",
                L"advfirewall firewall delete rule name=\"SynoConnect Inbound UDP\"",
                L"advfirewall firewall delete rule name=\"SynoConnect LocalSend TCP\"",
                L"advfirewall firewall delete rule name=\"SynoConnect LocalSend UDP\"",
            };
            for (const wchar_t* cmd : fwCmds)
            {
                SHELLEXECUTEINFOW sei{};
                sei.cbSize = sizeof(sei);
                sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                sei.lpVerb = L"open";
                sei.lpFile = netshPath;
                sei.lpParameters = cmd;
                sei.nShow = SW_HIDE;
                if (ShellExecuteExW(&sei) && sei.hProcess)
                {
                    WaitForSingleObject(sei.hProcess, 5000);
                    CloseHandle(sei.hProcess);
                }
            }
        }
    }
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall LaunchApp(MSIHANDLE hInstall)
{
    wchar_t appDir[MAX_PATH * 2]{};
    DWORD len = static_cast<DWORD>(_countof(appDir));
    if (MsiGetPropertyW(hInstall, L"AppFolder", appDir, &len) != ERROR_SUCCESS || len == 0 || len >= _countof(appDir))
    {
        wchar_t pf[MAX_PATH]{};
        DWORD pfLen = static_cast<DWORD>(_countof(pf));
        if (GetEnvironmentVariableW(L"ProgramW6432", pf, pfLen) > 0 || GetEnvironmentVariableW(L"ProgramFiles", pf, pfLen) > 0)
        {
            StringCchPrintfW(appDir, _countof(appDir), L"%s\\BtProximity\\app\\", pf);
            len = static_cast<DWORD>(wcslen(appDir));
        }
        else
        {
            return ERROR_SUCCESS;
        }
    }
    const wchar_t* sep = (appDir[len - 1] == L'\\') ? L"" : L"\\";
    wchar_t exePath[MAX_PATH * 2 + 32]{};
    if (SUCCEEDED(StringCchPrintfW(exePath, _countof(exePath), L"%s%sBtProximity.App.exe", appDir, sep)))
    {
        ShellExecuteW(nullptr, L"open", exePath, nullptr, appDir, SW_SHOWNORMAL);
    }
    return ERROR_SUCCESS;
}
