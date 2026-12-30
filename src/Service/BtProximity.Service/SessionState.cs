using System.Runtime.InteropServices;

namespace BtProximity.Service;

public enum ConsoleSessionState { NoUser, Unlocked, Locked, Unknown }

/// <summary>查询活动控制台会话是否有用户、是否已锁屏(WTSSessionInfoEx)。</summary>
public static class SessionState
{
    const int WTSSessionInfoEx = 25;
    const int WTS_CONNECTSTATE_Active = 0;
    const int WTS_SESSIONSTATE_LOCK = 0;
    const int WTS_SESSIONSTATE_UNLOCK = 1;
    const int WTS_SESSIONSTATE_UNKNOWN = -1;

    public static uint ActiveConsoleId => WTSGetActiveConsoleSessionId();

    public static ConsoleSessionState QueryConsole()
    {
        uint id = WTSGetActiveConsoleSessionId();
        if (id == 0xFFFFFFFF) return ConsoleSessionState.NoUser;
        if (!WTSQuerySessionInformationW(IntPtr.Zero, id, WTSSessionInfoEx, out var buf, out var len) || buf == IntPtr.Zero)
            return ConsoleSessionState.Unknown;
        try
        {
            if (len < 20 || Marshal.ReadInt32(buf, 0) != 1) return ConsoleSessionState.Unknown; // Level 必须为 1
            // WTSINFOEX: Level(4)+填充(4) | Level1: SessionId(4) SessionState(4) SessionFlags(4)
            int state = Marshal.ReadInt32(buf, 12);
            int flags = Marshal.ReadInt32(buf, 16);
            if (state != WTS_CONNECTSTATE_Active) return ConsoleSessionState.NoUser; // 断开/无人
            // Win8+: 0=锁定, 1=未锁定, -1(0xFFFFFFFF)=未知
            return flags switch
            {
                WTS_SESSIONSTATE_LOCK => ConsoleSessionState.Locked,
                WTS_SESSIONSTATE_UNLOCK => ConsoleSessionState.Unlocked,
                WTS_SESSIONSTATE_UNKNOWN => ConsoleSessionState.Unknown,
                _ => ConsoleSessionState.Unknown
            };
        }
        finally { WTSFreeMemory(buf); }
    }

    [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", SetLastError = true)]
    static extern bool WTSQuerySessionInformationW(IntPtr server, uint session, int infoClass, out IntPtr buffer, out uint bytes);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
}
