using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Enumeration;

// 阶段0 Session 0 探针:作为 Windows 服务运行,检查服务进程能否使用蓝牙 WinRT API。
// 结果写入 C:\ProgramData\BtProximity\session-probe.log
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "BtSessionProbe");
builder.Services.AddHostedService<ProbeWorker>();
builder.Build().Run();

sealed class ProbeWorker : BackgroundService
{
    static readonly string LogPath = @"C:\ProgramData\BtProximity\session-probe.log";

    static void Log(string s)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
        File.AppendAllText(LogPath, $"{DateTime.Now:HH:mm:ss.fff} {s}{Environment.NewLine}");
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        Log($"=== 启动 user={Environment.UserName} sessionId={System.Diagnostics.Process.GetCurrentProcess().SessionId} ===");
        // 测试1:枚举已配对经典蓝牙设备
        try
        {
            var infos = await DeviceInformation.FindAllAsync(BluetoothDevice.GetDeviceSelectorFromPairingState(true));
            Log($"[1] 枚举已配对设备: 成功, {infos.Count} 个");
            foreach (var i in infos)
            {
                try
                {
                    using var dev = await BluetoothDevice.FromIdAsync(i.Id);
                    Log($"    {i.Name}: {(dev is null ? "FromIdAsync 返回 null" : dev.ConnectionStatus.ToString())}");
                }
                catch (Exception e) { Log($"    {i.Name}: 异常 {e.GetType().Name} {e.Message}"); }
            }
        }
        catch (Exception e) { Log($"[1] 枚举失败: {e.GetType().Name} 0x{e.HResult:X8} {e.Message}"); }

        // 测试2:BLE 广播监听(PC 作为 Central 扫描)
        try
        {
            int count = 0;
            var w = new BluetoothLEAdvertisementWatcher { ScanningMode = BluetoothLEScanningMode.Active };
            w.Received += (_, _) => Interlocked.Increment(ref count);
            w.Stopped += (_, a) => Log($"    watcher stopped: {a.Error}");
            w.Start();
            await Task.Delay(8000, ct);
            w.Stop();
            Log($"[2] BLE 扫描 8 秒: status={w.Status}, 收到广播 {count} 个");
        }
        catch (Exception e) { Log($"[2] BLE 扫描失败: {e.GetType().Name} 0x{e.HResult:X8} {e.Message}"); }

        Log("=== 探测完成 ===");
        await Task.Delay(Timeout.Infinite, ct).ContinueWith(_ => { });
    }
}
