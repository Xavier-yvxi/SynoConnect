using BtProximity.Service;

// 阶段3 锁屏探针:服务启动 15 秒后,在活动用户会话里拉起 LockHelper.exe 锁屏一次。
// 日志: C:\ProgramData\BtProximity\lock-probe.log
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "BtLockProbe");
builder.Services.AddHostedService<LockWorker>();
builder.Build().Run();

sealed class LockWorker : BackgroundService
{
    static readonly string LogPath = @"C:\ProgramData\BtProximity\lock-probe.log";
    static void Log(string s)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
        File.AppendAllText(LogPath, $"{DateTime.Now:HH:mm:ss.fff} {s}{Environment.NewLine}");
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        Log($"=== 启动 sessionId={System.Diagnostics.Process.GetCurrentProcess().SessionId} ===");
        try { await Task.Delay(15000, ct); } catch (OperationCanceledException) { return; }
        var helper = Path.Combine(AppContext.BaseDirectory, "LockHelper.exe");
        try
        {
            bool ok = UserSessionLauncher.Launch(helper);
            Log(ok ? "已在用户会话启动 LockHelper(应已锁屏)" : "没有活动控制台会话,未执行");
        }
        catch (Exception e) { Log($"失败: {e.GetType().Name} {e.Message}"); }
        await Task.Delay(Timeout.Infinite, ct).ContinueWith(_ => { });
    }
}
