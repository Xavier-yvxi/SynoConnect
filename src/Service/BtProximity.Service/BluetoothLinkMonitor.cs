using BtProximity.Core;
using Windows.Devices.Bluetooth;
using Windows.Devices.Enumeration;
using Windows.Devices.Radios;

namespace BtProximity.Service;

/// <summary>
/// 监控一个已配对经典蓝牙设备的连接状态:事件 + 轮询兜底。
/// 蓝牙无线电关闭、设备找不到时返回 Unavailable。
/// </summary>
public sealed class BluetoothLinkMonitor : IDisposable
{
    BluetoothDevice? _device;
    string? _key;                       // 当前设备的配置标识,配置变化时重新查找
    long _nextFindTick;
    long _nextRadioTick;
    bool _radioOn = true;

    public async Task<LinkStatus> ReadAsync(ServiceConfig cfg, DateTimeOffset now, CancellationToken ct = default)
    {
        var nowTick = Environment.TickCount64;
        if (nowTick >= _nextRadioTick)
        {
            _radioOn = await IsBluetoothRadioOnAsync(ct);
            _nextRadioTick = Environment.TickCount64 + 5000;
        }
        if (!_radioOn) { Release(); return LinkStatus.Unavailable; }

        var addrNorm = cfg.DeviceAddress?.Trim();
        var nameNorm = cfg.DeviceName?.Trim();
        var key = $"{addrNorm}|{nameNorm}";
        if (key != _key) { Release(); _key = key; _nextFindTick = 0; }

        var dev = Volatile.Read(ref _device);
        nowTick = Environment.TickCount64;
        if (dev is null && nowTick >= _nextFindTick)
        {
            dev = await FindAsync(addrNorm, nameNorm, ct);
            _nextFindTick = Environment.TickCount64 + 10000;
            if (dev is not null)
            {
                Volatile.Write(ref _device, dev);
                dev.ConnectionStatusChanged += OnChanged;
                FileLog.Write($"已找到设备 {dev.Name}");
            }
        }
        if (dev is null) return LinkStatus.Unavailable;

        try
        {
            return dev.ConnectionStatus == BluetoothConnectionStatus.Connected
                ? LinkStatus.Connected : LinkStatus.Disconnected;
        }
        catch (Exception e)
        {
            FileLog.Write($"读取连接状态失败: {e.GetType().Name}");
            Release();
            return LinkStatus.Unavailable;
        }
    }

    public void ResetState()
    {
        Release();
        _key = null;
        _nextFindTick = 0;
        _nextRadioTick = 0;
        _radioOn = true;
    }

    void OnChanged(BluetoothDevice d, object _)
    {
        try
        {
            if (!ReferenceEquals(d, Volatile.Read(ref _device))) return;
            FileLog.Write($"事件: 连接状态 -> {d.ConnectionStatus}");
        }
        catch (ObjectDisposedException)
        {
            // 与 Release() 并发释放时忽略
        }
        catch (Exception e)
        {
            FileLog.Write($"连接状态事件处理异常: {e.GetType().Name}");
        }
    }

    internal static async Task<bool> IsBluetoothRadioOnAsync(CancellationToken ct = default)
    {
        try
        {
            if (await Radio.RequestAccessAsync().AsTask(ct) != RadioAccessStatus.Allowed) return true; // Session 0 下可能无法获取权限,按可用处理
            var radios = (await Radio.GetRadiosAsync().AsTask(ct)).Where(r => r.Kind == RadioKind.Bluetooth).ToList();
            return radios.Count > 0 && radios.Any(r => r.State == RadioState.On);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return true; }
    }

    static async Task<BluetoothDevice?> FindAsync(string? deviceAddress, string? deviceName, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(deviceAddress) && string.IsNullOrWhiteSpace(deviceName)) return null;
        try
        {
            if (!string.IsNullOrWhiteSpace(deviceAddress))
            {
                var addr = Convert.ToUInt64(deviceAddress.Replace(":", "").Replace("-", ""), 16);
                return await BluetoothDevice.FromBluetoothAddressAsync(addr).AsTask(ct);
            }
            var infos = await DeviceInformation.FindAllAsync(BluetoothDevice.GetDeviceSelectorFromPairingState(true)).AsTask(ct);
            var hit = infos.FirstOrDefault(i => string.Equals(i.Name, deviceName, StringComparison.OrdinalIgnoreCase));
            return hit is null ? null : await BluetoothDevice.FromIdAsync(hit.Id).AsTask(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            FileLog.Write($"查找设备失败: {e.GetType().Name}");
            return null;
        }
    }

    public static async Task<List<string>> ListPairedAsync(CancellationToken ct = default)
    {
        var infos = await DeviceInformation.FindAllAsync(BluetoothDevice.GetDeviceSelectorFromPairingState(true)).AsTask(ct);
        var list = new List<string>();
        foreach (var i in infos)
        {
            ct.ThrowIfCancellationRequested();
            using var d = await BluetoothDevice.FromIdAsync(i.Id).AsTask(ct);
            list.Add($"{i.Name} ({d?.BluetoothAddress:X12})");
        }
        return list;
    }

    void Release()
    {
        var dev = Interlocked.Exchange(ref _device, null);
        if (dev is null) return;
        try { dev.ConnectionStatusChanged -= OnChanged; } catch { }
        try { dev.Dispose(); } catch { }
    }

    public void Dispose() => Release();
}
