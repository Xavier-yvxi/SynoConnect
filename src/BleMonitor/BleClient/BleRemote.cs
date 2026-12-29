using BtProximity.Protocol;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Storage.Streams;
using static BtProximity.BleClient.BleChallengeClient;

namespace BtProximity.BleClient;

public static class BleRemote
{
    static readonly Guid Pending = new("69ee849a-9120-4a16-a640-3bfdec28f4b8");
    static readonly TimeSpan Limit = TimeSpan.FromSeconds(3);

    public static async Task RunAsync(Func<RemoteControlHost?> current, CancellationToken ct)
    {
        var skipped = new HashSet<ulong>();
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (current() is null) { await Task.Delay(1500, ct); continue; }
                var device = await ScanAsync(TimeSpan.FromSeconds(skipped.Count == 0 ? 15 : 1), ct,
                    excludedAddresses: skipped, advertisedService: Pending);
                if (device is null) { skipped.Clear(); await Task.Delay(200, ct); continue; }
                var (address, type, _) = device.Value;
                skipped.Add(address);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(10));
                if (current() is { } host) await ServeAsync(address, type, host, timeout.Token);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception) { await Task.Delay(500); } // Bluetooth disabled or peer left range
        }
    }

    static async Task ServeAsync(ulong address, BluetoothAddressType type, RemoteControlHost host, CancellationToken ct)
    {
        using var dev = await WithTimeoutAsync(BluetoothLEDevice.FromBluetoothAddressAsync(address, type), Limit, ct);
        if (dev is null) return;
        var services = await WithTimeoutAsync(dev.GetGattServicesForUuidAsync(ServiceUuid, BluetoothCacheMode.Uncached), Limit, ct);
        try
        {
            if (services.Status != GattCommunicationStatus.Success || services.Services.Count == 0) return;
            var chars = await WithTimeoutAsync(services.Services[0].GetCharacteristicsForUuidAsync(Pending, BluetoothCacheMode.Uncached), Limit, ct);
            if (chars.Status != GattCommunicationStatus.Success || chars.Characteristics.Count == 0) return;
            var ch = chars.Characteristics[0];

            // 20-byte ATT payload at MTU 23. Header = kind | final flag, big-endian byte offset.
            async Task WriteAsync(int kind, byte[] frame)
            {
                for (int offset = 0; offset < frame.Length; offset += 17)
                {
                    int n = Math.Min(17, frame.Length - offset);
                    using var writer = new DataWriter { ByteOrder = ByteOrder.BigEndian };
                    writer.WriteByte((byte)(kind | (offset + n == frame.Length ? 128 : 0)));
                    writer.WriteUInt16((ushort)offset);
                    writer.WriteBytes(frame[offset..(offset + n)]);
                    var result = await WithTimeoutAsync(ch.WriteValueWithResultAsync(writer.DetachBuffer(),
                        GattWriteOption.WriteWithResponse), Limit, ct);
                    if (result.Status != GattCommunicationStatus.Success) throw new IOException("BLE write failed");
                }
            }

            var response = await host.ExchangeBleAsync(async hello =>
            {
                await WriteAsync(1, hello);
                var result = await WithTimeoutAsync(ch.ReadValueAsync(BluetoothCacheMode.Uncached), Limit, ct);
                if (result.Status != GattCommunicationStatus.Success || result.Value?.Length != RemoteControlProtocol.RequestLen)
                    return Array.Empty<byte>();
                using var reader = DataReader.FromBuffer(result.Value);
                var request = new byte[RemoteControlProtocol.RequestLen];
                reader.ReadBytes(request);
                return request;
            }, ct);
            if (response != null) await WriteAsync(2, response);
        }
        finally { foreach (var svc in services.Services) svc.Dispose(); }
    }
}
