using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Windows.Media.Control;

if (args.Length > 0)
{
    if (string.Equals(args[0], "--pause-media", StringComparison.OrdinalIgnoreCase))
        return await ControlMediaAsync(pause: true);
    if (string.Equals(args[0], "--resume-media", StringComparison.OrdinalIgnoreCase))
        return await ControlMediaAsync(pause: false);
    if (string.Equals(args[0], "--run-cmd", StringComparison.OrdinalIgnoreCase) && args.Length > 1)
        return RunUserCommand(args[1]);
}

// 在用户会话里被服务拉起,调用 LockWorkStation 锁定当前会话。无窗口。
return LockWorkStation() ? 0 : Marshal.GetLastWin32Error();

static int RunUserCommand(string base64Cmd)
{
    try
    {
        var cmd = Environment.ExpandEnvironmentVariables(
            Encoding.UTF8.GetString(Convert.FromBase64String(base64Cmd)).Trim());
        if (string.IsNullOrEmpty(cmd)) return 0;

        if (File.Exists(cmd) || Directory.Exists(cmd) ||
            (Uri.TryCreate(cmd, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps)))
        {
            Process.Start(new ProcessStartInfo(cmd) { UseShellExecute = true });
            return 0;
        }

        string file, argStr;
        if (cmd.StartsWith('"'))
        {
            int end = cmd.IndexOf('"', 1);
            file = end > 1 ? cmd[1..end] : cmd.Trim('"');
            argStr = end > 1 ? cmd[(end + 1)..].Trim() : "";
        }
        else
        {
            int sp = cmd.IndexOf(' ');
            file = sp > 0 ? cmd[..sp] : cmd;
            argStr = sp > 0 ? cmd[(sp + 1)..].Trim() : "";
        }

        try
        {
            Process.Start(new ProcessStartInfo(file, argStr) { UseShellExecute = true });
        }
        catch
        {
            Process.Start(new ProcessStartInfo("cmd.exe", $"/c {cmd}") { CreateNoWindow = true, UseShellExecute = false });
        }
        return 0;
    }
    catch
    {
        return 1;
    }
}

static async Task<int> ControlMediaAsync(bool pause)
{
    try
    {
        var mgr = await GlobalSystemMediaTransportControlsSessionManager.RequestAsync();
        var sessions = mgr.GetSessions();
        if (sessions is null || sessions.Count == 0) return 0;

        foreach (var s in sessions)
        {
            try
            {
                var info = s.GetPlaybackInfo();
                if (pause && info.PlaybackStatus == GlobalSystemMediaTransportControlsSessionPlaybackStatus.Playing)
                {
                    await s.TryPauseAsync();
                }
                else if (!pause && info.PlaybackStatus == GlobalSystemMediaTransportControlsSessionPlaybackStatus.Paused)
                {
                    await s.TryPlayAsync();
                }
            }
            catch { }
        }
        return 0;
    }
    catch
    {
        return 1;
    }
}

[DllImport("user32.dll", SetLastError = true)]
static extern bool LockWorkStation();
