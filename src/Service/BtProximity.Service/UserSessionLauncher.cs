using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace BtProximity.Service;

/// <summary>从 Session 0 的 SYSTEM 服务,在活动控制台用户会话里启动进程。</summary>
public static class UserSessionLauncher
{
    public const uint NoSession = 0xFFFFFFFF;

    /// <summary>在当前活动控制台会话启动 exe。成功返回 true;无活动会话返回 false;API 失败抛 Win32Exception。</summary>
    public static bool Launch(string exePath, string? args = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);
        var fullExePath = Path.GetFullPath(exePath);

        uint session = WTSGetActiveConsoleSessionId();
        if (session == NoSession) return false;

        if (!WTSQueryUserToken(session, out var token))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "WTSQueryUserToken 失败(需要 SYSTEM / SeTcbPrivilege,且会话中需有已登录用户)");
        IntPtr env = IntPtr.Zero;
        try
        {
            if (!CreateEnvironmentBlock(out env, token, false))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateEnvironmentBlock 失败");

            var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = @"winsta0\default" };
            var cmd = new StringBuilder(string.IsNullOrEmpty(args) ? $"\"{fullExePath}\"" : $"\"{fullExePath}\" {args}");
            const uint flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
            if (!CreateProcessAsUserW(token, fullExePath, cmd, IntPtr.Zero, IntPtr.Zero, false, flags, env,
                    Path.GetDirectoryName(fullExePath), ref si, out var pi))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessAsUser 失败");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return true;
        }
        finally
        {
            if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
            CloseHandle(token);
        }
    }

    const uint CREATE_UNICODE_ENVIRONMENT = 0x400, CREATE_NO_WINDOW = 0x08000000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);
    [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
    [DllImport("userenv.dll", SetLastError = true)] static extern bool DestroyEnvironmentBlock(IntPtr env);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessAsUserW(IntPtr token, string? app, StringBuilder? cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string? cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
}
