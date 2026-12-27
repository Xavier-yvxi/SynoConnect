using Windows.Devices.Bluetooth;
using Windows.Devices.Enumeration;

// 阶段0/1 探针:枚举已配对经典蓝牙设备,监听连接状态变化 + 轮询兜底,写日志。
// 用法: Probe            列出已配对设备
//       Probe <序号>     监控该设备(Ctrl+C 退出)
var selector = BluetoothDevice.GetDeviceSelectorFromPairingState(true);
var infos = (await DeviceInformation.FindAllAsync(selector)).ToList();
if (infos.Count == 0) { Console.WriteLine("没有已配对的经典蓝牙设备"); return; }

for (int i = 0; i < infos.Count; i++)
{
    using var dev = await BluetoothDevice.FromIdAsync(infos[i].Id);
    Console.WriteLine($"[{i}] {infos[i].Name}  addr={dev?.BluetoothAddress:X12}  status={dev?.ConnectionStatus}");
}
if (args.Length == 0 || !int.TryParse(args[0], out var idx) || idx < 0 || idx >= infos.Count) return;

using var device = await BluetoothDevice.FromIdAsync(infos[idx].Id);
if (device is null) { Console.WriteLine("打开设备失败"); return; }
var logPath = Path.Combine(AppContext.BaseDirectory, $"probe-{DateTime.Now:yyyyMMdd-HHmmss}.log");
void Log(string s)
{
    var line = $"{DateTime.Now:HH:mm:ss.fff} {s}";
    Console.WriteLine(line);
    File.AppendAllText(logPath, line + Environment.NewLine);
}
Log($"监控 {device.Name},初始状态 {device.ConnectionStatus}");
var last = device.ConnectionStatus;
device.ConnectionStatusChanged += (d, _) => Log($"EVENT  {d.ConnectionStatus}");
using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
try
{
    while (!cts.IsCancellationRequested)
    {
        await Task.Delay(2000, cts.Token);
        var cur = device.ConnectionStatus;
        if (cur != last) { Log($"POLL   {cur}(轮询发现变化)"); last = cur; }
    }
}
catch (TaskCanceledException) { }
Log("退出,日志: " + logPath);
