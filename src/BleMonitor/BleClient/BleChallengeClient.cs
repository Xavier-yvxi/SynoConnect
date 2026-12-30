using System.Net;
using BtProximity.Protocol;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Storage.Streams;

namespace BtProximity.BleClient;

public sealed record BleAuthResult(bool Authenticated, VerifyResult? Verify, int? Rssi, string? Error, long ElapsedMs, string? PhoneIp = null, bool ProtocolRejected = false, bool AdvertisementMissing = false);

/// <summary>
/// PC 端持久 BLE 会话:连上后复用 GATT 连接与特征句柄,每次轮询只发 25 字节挑战并等待 34 字节应答。
/// 断线/超时后自动释放并在下次轮询重扫重连,大幅降低耗时(从数秒压到百毫秒级)与 GATT 抖动。
/// 线程不安全,调用方需串行化。
/// </summary>
public sealed class BleChallengeSession : IDisposable
{
    static readonly TimeSpan GattTimeout = TimeSpan.FromSeconds(6);
    static readonly TimeSpan ChallengeWriteTimeout = TimeSpan.FromSeconds(2.5);
    static readonly TimeSpan ResponseTimeout = TimeSpan.FromSeconds(2.5);
    static readonly TimeSpan RssiRefreshTimeout = TimeSpan.FromMilliseconds(1500);
    static readonly TimeSpan IpSyncTimeout = TimeSpan.FromSeconds(2);
    const long IpSyncIntervalMs = 30_000;
    const long BadAddressCooldownMs = 15_000;
    const int MaxBadAddresses = 32;

    volatile BluetoothLEDevice? _dev;
    GattDeviceService? _svc;
    GattCharacteristic? _chChar;
    volatile GattCharacteristic? _rpChar;
    GattCharacteristic? _ipSyncChar;
    int _protocolErrors;
    int? _lastRssi;
    long? _lastRssiTickMs;
    public long? LastRssiSampleTick => _lastRssiTickMs;
    long _lastIpSyncTickMs;
    string? _lastSyncedPcIp;
    byte? _lastSyncedPcState;
    readonly Dictionary<ulong, long> _badAddrUntilTick = new();
    volatile TaskCompletionSource<byte[]>? _pendingResp;
    volatile bool _dropped;

    public bool IsConnected => _dev is not null && _chChar is not null && _rpChar is not null && !_dropped;

    void OnConnectionStatusChanged(BluetoothLEDevice sender, object _)
    {
        if (!ReferenceEquals(sender, _dev)) return;
        if (sender.ConnectionStatus == BluetoothConnectionStatus.Disconnected)
        {
            _dropped = true;
            _pendingResp?.TrySetCanceled();
        }
    }

    void OnValueChanged(GattCharacteristic sender, GattValueChangedEventArgs a)
    {
        if (!ReferenceEquals(sender, _rpChar)) return;
        var pending = _pendingResp;
        if (pending is null) return;
        using var r = DataReader.FromBuffer(a.CharacteristicValue);
        var bytes = new byte[r.UnconsumedBufferLength];
        r.ReadBytes(bytes);
        pending.TrySetResult(bytes);
    }

    public Task<BleAuthResult> AuthenticateAsync(
        ChallengeVerifier verifier, bool requireUnlocked, TimeSpan scanTimeout, CancellationToken ct) =>
        AuthenticateAsync((IChallengeVerifier)verifier, requireUnlocked, scanTimeout, ct, rssiMaxAge: null);

    public async Task<BleAuthResult> AuthenticateAsync(
        IChallengeVerifier verifier,
        bool requireUnlocked,
        TimeSpan scanTimeout,
        CancellationToken ct,
        TimeSpan? rssiMaxAge = null,
        byte[]? ipSyncPcId = null,
        byte[]? ipSyncHmacKey = null,
        bool? pcLocked = null)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        if (rssiMaxAge is { } age && age < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(rssiMaxAge), "rssiMaxAge 不能为负");

        var sw = System.Diagnostics.Stopwatch.StartNew();
        BleAuthResult Fail(string e, int? rssi = null) => new(false, null, rssi ?? _lastRssi, e, sw.ElapsedMilliseconds);

        bool justConnected = false;
        if (!IsConnected)
        {
            Reset(asyncDispose: true);
            var (ok, err, rssi) = await ConnectAsync(scanTimeout, ct);
            // Every failed GATT operation after discovery carries the scan RSSI.
            if (!ok) return Fail(err ?? "连接失败", rssi) with { AdvertisementMissing = rssi is null };
            justConnected = true;
        }

        if (rssiMaxAge == null && _lastRssiTickMs is long sample && Environment.TickCount64 - sample >= 10000)
        {
            _lastRssi = null;
            _lastRssiTickMs = null;
        }
        if (!justConnected && rssiMaxAge is { } maxAge)
        {
            var nowTick = Environment.TickCount64;
            var maxAgeMs = (long)Math.Min(maxAge.TotalMilliseconds, long.MaxValue / 2);
            var needRefresh = _lastRssi is null || _lastRssiTickMs is null
                || (nowTick - _lastRssiTickMs.Value) >= maxAgeMs;
            if (needRefresh)
            {
                var devAddr = _dev?.BluetoothAddress;
                if (devAddr is null)
                {
                    _lastRssi = null;
                    _lastRssiTickMs = null;
                }
                else
                {
                    var refreshTimeout = scanTimeout > TimeSpan.Zero && scanTimeout < RssiRefreshTimeout
                        ? scanTimeout
                        : RssiRefreshTimeout;
                    var refreshed = await BleChallengeClient.ScanAsync(refreshTimeout, ct, requiredAddress: devAddr);
                    if (refreshed is not null)
                    {
                        _lastRssi = refreshed.Value.Rssi;
                        _lastRssiTickMs = Environment.TickCount64;
                    }
                    else
                    {
                        _lastRssi = null;
                        _lastRssiTickMs = null;
                    }
                }
            }
        }

        if (justConnected &&
            _ipSyncChar is { } preSyncChar &&
            ipSyncPcId is { Length: ChallengeProtocol.PcIdLen } &&
            ipSyncHmacKey is { Length: ChallengeProtocol.KeyLen })
        {
            // 首次建连即发送带 pcId+HMAC 的状态包，让一机多电脑场景下的手机端在首个挑战前即自动识别并切换本机密钥
            await TrySyncPcStateAsync(preSyncChar, ipSyncPcId, ipSyncHmacKey, pcLocked, forceSync: true, ct).ConfigureAwait(false);
        }

        // 若复用连接写入或等待应答失败,说明连接可能失效:释放当前会话(不立刻误报重扫,由下次轮询重建)
        bool timedOut = false;
        try
        {
            var chChar = _chChar!;
            var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingResp = tcs;

            var challenge = verifier.Issue(DateTimeOffset.UtcNow);
            IBuffer challengeBuf;
            using (var wr = new DataWriter())
            {
                wr.WriteBytes(challenge.Bytes);
                challengeBuf = wr.DetachBuffer();
            }

            GattWriteResult write;
            try
            {
                write = await BleChallengeClient.WithTimeoutAsync(
                    chChar.WriteValueWithResultAsync(challengeBuf, GattWriteOption.WriteWithResponse),
                    ChallengeWriteTimeout, ct);
            }
            catch (TimeoutException)
            {
                timedOut = true;
                Reset(asyncDispose: true);
                return Fail("写入挑战超时(连接已断开)");
            }

            if (write.Status != GattCommunicationStatus.Success)
            {
                if (write.Status == GattCommunicationStatus.ProtocolError)
                {
                    _lastRssi = null;
                    _lastRssiTickMs = null;
                    int count = ++_protocolErrors;
                    string detail = write.ProtocolError is byte att ? $"ATT=0x{att:X2}" : "ATT 未提供";
                    if (count >= 3)
                    {
                        Reset(asyncDispose: true);
                        return Fail($"ProtocolError ({detail}) 连续 {count} 次，已释放 GATT，下次重扫并重新订阅") with { ProtocolRejected = true };
                    }
                    return Fail($"ProtocolError ({detail}) 写入挑战失败 {count}/3，请查看手机 BLE 最近应答") with { ProtocolRejected = true };
                }
                Reset(asyncDispose: true);
                return Fail($"写入挑战失败: {write.Status}");
            }

            _protocolErrors = 0;
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(ResponseTimeout);
            using var _ = cts.Token.Register(() => tcs.TrySetCanceled());
            byte[] resp;
            try { resp = await tcs.Task; }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                bool dropped = _dropped;
                Reset(asyncDispose: true);
                return Fail(dropped ? "等待应答期间连接断开" : "等待应答超时");
            }

            var vr = verifier.Verify(challenge, resp, DateTimeOffset.UtcNow, requireUnlocked);
            var rssi = _lastRssi;
            if (vr is VerifyResult.BadMac or VerifyResult.BadFormat)
            {
                if (_dev is { } badDev)
                    MarkBadAddress(badDev.BluetoothAddress);
                Reset(asyncDispose: true);
                return new BleAuthResult(false, vr, rssi, null, sw.ElapsedMilliseconds);
            }

            string? phoneIp = null;
            if (vr == VerifyResult.Ok &&
                _ipSyncChar is { } ipSyncChar &&
                ipSyncPcId is { Length: ChallengeProtocol.PcIdLen } &&
                ipSyncHmacKey is { Length: ChallengeProtocol.KeyLen })
            {
                phoneIp = await TrySyncIpsAsync(ipSyncChar, ipSyncPcId, ipSyncHmacKey, justConnected, ct).ConfigureAwait(false);
                await TrySyncPcStateAsync(ipSyncChar, ipSyncPcId, ipSyncHmacKey, pcLocked, forceSync: false, ct).ConfigureAwait(false);
            }

            return new BleAuthResult(vr == VerifyResult.Ok, vr, rssi, null, sw.ElapsedMilliseconds, phoneIp);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            Reset(asyncDispose: true);
            throw;
        }
        catch (ObjectDisposedException)
        {
            Reset(asyncDispose: true);
            return Fail("连接已断开(设备已关闭)");
        }
        catch (Exception e)
        {
            Reset(asyncDispose: timedOut);
            return Fail($"BLE 会话异常: {e.GetType().Name} {e.Message}");
        }
        finally
        {
            _pendingResp = null;
        }
    }

    void MarkBadAddress(ulong address)
    {
        var nowTick = Environment.TickCount64;
        PruneExpiredBadAddresses(nowTick);
        if (_badAddrUntilTick.Count >= MaxBadAddresses && !_badAddrUntilTick.ContainsKey(address))
        {
            ulong oldestAddr = 0;
            long oldestTick = long.MaxValue;
            foreach (var kv in _badAddrUntilTick)
            {
                if (kv.Value < oldestTick)
                {
                    oldestTick = kv.Value;
                    oldestAddr = kv.Key;
                }
            }
            if (oldestTick < long.MaxValue)
                _badAddrUntilTick.Remove(oldestAddr);
        }
        _badAddrUntilTick[address] = nowTick + BadAddressCooldownMs;
    }

    void PruneExpiredBadAddresses(long nowTick)
    {
        if (_badAddrUntilTick.Count == 0) return;
        List<ulong>? expired = null;
        foreach (var kv in _badAddrUntilTick)
        {
            if (nowTick >= kv.Value)
                (expired ??= new List<ulong>()).Add(kv.Key);
        }
        if (expired is not null)
        {
            foreach (var addr in expired)
                _badAddrUntilTick.Remove(addr);
        }
    }

    async Task<(bool Ok, string? Error, int? Rssi)> ConnectAsync(TimeSpan scanTimeout, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        PruneExpiredBadAddresses(Environment.TickCount64);
        IReadOnlyCollection<ulong>? excluded = _badAddrUntilTick.Count > 0 ? _badAddrUntilTick.Keys.ToArray() : null;
        var found = await BleChallengeClient.ScanAsync(scanTimeout, ct, excludedAddresses: excluded);
        if (found is null) return (false, "未扫描到手机广播(手机端服务未运行、蓝牙关闭或距离太远)", null);
        var (addr, addrType, rssi) = found.Value;
        var scanMs = sw.ElapsedMilliseconds;

        BluetoothLEDevice? dev = null;
        GattDeviceService? svc = null;
        GattCharacteristic? rpChar = null;
        bool timedOut = false;

        try
        {
            try
            {
                dev = await BleChallengeClient.WithTimeoutAsync(
                    BluetoothLEDevice.FromBluetoothAddressAsync(addr, addrType), GattTimeout, ct);
            }
            catch (TimeoutException) { timedOut = true; return (false, $"打开 BLE 设备超时(scan={scanMs}ms)", rssi); }
            if (dev is null) return (false, "无法创建 BLE 设备对象", rssi);

            GattDeviceServicesResult svcs;
            try
            {
                svcs = await BleChallengeClient.WithTimeoutAsync(
                    dev.GetGattServicesForUuidAsync(BleChallengeClient.ServiceUuid, BluetoothCacheMode.Uncached),
                    GattTimeout, ct);
            }
            catch (TimeoutException) { timedOut = true; return (false, $"获取 GATT 服务超时(scan={scanMs}ms)", rssi); }
            if (svcs.Status != GattCommunicationStatus.Success || svcs.Services.Count == 0)
            {
                DisposeServices(svcs.Services, startIndex: 0);
                return (false, $"获取 GATT 服务失败: status={svcs.Status} count={svcs.Services.Count} (scan={scanMs}ms)", rssi);
            }
            svc = svcs.Services[0];
            DisposeServices(svcs.Services, startIndex: 1);

            GattCharacteristicsResult allChars;
            try
            {
                allChars = await BleChallengeClient.WithTimeoutAsync(
                    svc.GetCharacteristicsAsync(BluetoothCacheMode.Uncached), GattTimeout, ct);
            }
            catch (TimeoutException) { timedOut = true; return (false, $"读取 GATT 特征超时(scan={scanMs}ms)", rssi); }
            if (allChars.Status != GattCommunicationStatus.Success)
                return (false, $"读取 GATT 特征失败: {allChars.Status} (scan={scanMs}ms)", rssi);

            var chChar = allChars.Characteristics.FirstOrDefault(c => c.Uuid == BleChallengeClient.ChallengeUuid);
            rpChar = allChars.Characteristics.FirstOrDefault(c => c.Uuid == BleChallengeClient.ResponseUuid);
            var ipSyncChar = allChars.Characteristics.FirstOrDefault(c => c.Uuid == BleChallengeClient.IpSyncUuid);
            if (chChar is null || rpChar is null) return (false, "缺少挑战/应答特征", rssi);

            rpChar.ValueChanged += OnValueChanged;
            GattCommunicationStatus sub;
            try
            {
                sub = await BleChallengeClient.WithTimeoutAsync(
                    rpChar.WriteClientCharacteristicConfigurationDescriptorAsync(
                        GattClientCharacteristicConfigurationDescriptorValue.Notify),
                    GattTimeout, ct);
            }
            catch (TimeoutException) { timedOut = true; return (false, $"订阅应答特征超时(scan={scanMs}ms)", rssi); }
            if (sub != GattCommunicationStatus.Success)
                return (false, $"订阅应答特征失败: {sub} (scan={scanMs}ms)", rssi);

            _dev = dev;
            _svc = svc;
            _chChar = chChar;
            _rpChar = rpChar;
            _ipSyncChar = ipSyncChar;
            _lastIpSyncTickMs = 0;
            _lastSyncedPcIp = null;
            _lastSyncedPcState = null;
            _lastRssi = rssi;
            _lastRssiTickMs = Environment.TickCount64;
            _dropped = false;
            _dev.ConnectionStatusChanged += OnConnectionStatusChanged;
            // 移交所有权,避免 finally 释放
            dev = null; svc = null; rpChar = null;
            return (true, null, rssi);
        }
        finally
        {
            if (rpChar is not null) { try { rpChar.ValueChanged -= OnValueChanged; } catch { } }
            DisposePair(svc, dev, timedOut || ct.IsCancellationRequested);
        }
    }

    static void DisposeServices(IReadOnlyList<GattDeviceService>? services, int startIndex)
    {
        if (services is null) return;
        for (int i = startIndex; i < services.Count; i++)
        {
            try { services[i]?.Dispose(); } catch { }
        }
    }

    async Task<string?> TrySyncIpsAsync(
        GattCharacteristic ipSyncChar,
        byte[] pcId,
        byte[] hmacKey,
        bool forceSync,
        CancellationToken ct)
    {
        var nowTick = Environment.TickCount64;
        var pcIp = IpSyncProtocol.GetBestLanIPv4();
        var pcIpStr = pcIp?.ToString();
        bool due = forceSync
            || _lastIpSyncTickMs == 0
            || (nowTick - _lastIpSyncTickMs) >= IpSyncIntervalMs
            || (pcIpStr is not null && !string.Equals(pcIpStr, _lastSyncedPcIp, StringComparison.Ordinal));
        if (!due) return null;

        _lastIpSyncTickMs = nowTick;

        try
        {
            if (pcIp is not null)
            {
                var pkt = IpSyncProtocol.BuildPcIpPacket(hmacKey, pcId, pcIp);
                IBuffer buf;
                using (var wr = new DataWriter())
                {
                    wr.WriteBytes(pkt);
                    buf = wr.DetachBuffer();
                }
                var writeRes = await BleChallengeClient.WithTimeoutAsync(
                    ipSyncChar.WriteValueWithResultAsync(buf, GattWriteOption.WriteWithResponse),
                    IpSyncTimeout, ct).ConfigureAwait(false);
                if (writeRes.Status == GattCommunicationStatus.Success)
                    _lastSyncedPcIp = pcIpStr;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // 旧版手机端或瞬时 GATT 错误不影响主认证流程
        }

        try
        {
            var readRes = await BleChallengeClient.WithTimeoutAsync(
                ipSyncChar.ReadValueAsync(BluetoothCacheMode.Uncached),
                IpSyncTimeout, ct).ConfigureAwait(false);
            if (readRes.Status == GattCommunicationStatus.Success && readRes.Value is { Length: > 0 } val)
            {
                using var r = DataReader.FromBuffer(val);
                var bytes = new byte[r.UnconsumedBufferLength];
                r.ReadBytes(bytes);
                if (IpSyncProtocol.TryParsePhoneIpPacket(bytes, hmacKey, pcId, out var phoneIp) && phoneIp is not null)
                    return phoneIp.ToString();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
        }

        return null;
    }

    async Task TrySyncPcStateAsync(
        GattCharacteristic ipSyncChar,
        byte[] pcId,
        byte[] hmacKey,
        bool? pcLocked,
        bool forceSync,
        CancellationToken ct)
    {
        byte pcState = pcLocked switch
        {
            true => IpSyncProtocol.PcStateLocked,
            false => IpSyncProtocol.PcStateUnlocked,
            null => IpSyncProtocol.PcStateUnknown
        };

        if (!forceSync && _lastSyncedPcState == pcState)
            return;

        try
        {
            var pkt = IpSyncProtocol.BuildPcState(hmacKey, pcId, pcState);
            IBuffer buf;
            using (var wr = new DataWriter())
            {
                wr.WriteBytes(pkt);
                buf = wr.DetachBuffer();
            }
            var writeRes = await BleChallengeClient.WithTimeoutAsync(
                ipSyncChar.WriteValueWithResultAsync(buf, GattWriteOption.WriteWithResponse),
                IpSyncTimeout, ct).ConfigureAwait(false);
            if (writeRes.Status == GattCommunicationStatus.Success)
                _lastSyncedPcState = pcState;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // 旧版手机端或瞬时 GATT 错误不影响主认证流程
        }
    }

    public void Reset(bool asyncDispose = false, bool clearBlocklist = false)
    {
        var dev = _dev; var svc = _svc; var rp = _rpChar;
        var pending = _pendingResp;
        _protocolErrors = 0;
        _dev = null; _svc = null; _chChar = null; _rpChar = null; _ipSyncChar = null;
        _pendingResp = null;
        _lastRssi = null;
        _lastRssiTickMs = null;
        _lastIpSyncTickMs = 0;
        _lastSyncedPcIp = null;
        _lastSyncedPcState = null;
        _dropped = false;
        if (clearBlocklist) _badAddrUntilTick.Clear();
        pending?.TrySetCanceled();
        if (dev is not null) { try { dev.ConnectionStatusChanged -= OnConnectionStatusChanged; } catch { } }
        if (rp is not null) { try { rp.ValueChanged -= OnValueChanged; } catch { } }
        DisposePair(svc, dev, asyncDispose);
    }

    static void DisposePair(GattDeviceService? svc, BluetoothLEDevice? dev, bool asyncDispose)
    {
        if (svc is null && dev is null) return;
        if (!asyncDispose)
        {
            try { svc?.Dispose(); } catch { }
            try { dev?.Dispose(); } catch { }
            return;
        }
        // WinRT GATT/Device Dispose 在超时取消后可能同步阻塞 20-35 秒,顺序放到后台释放。
        _ = Task.Run(() =>
        {
            try { svc?.Dispose(); } catch { }
            try { dev?.Dispose(); } catch { }
        });
    }

    public void Dispose() => Reset(asyncDispose: false, clearBlocklist: true);
}

/// <summary>
/// PC 端 BLE Central 静态入口:扫描手机广播 + 一次性挑战应答。
/// 协议见 docs/protocol.md §2-§3。
/// </summary>
public static class BleChallengeClient
{
    public static readonly Guid ServiceUuid = Guid.Parse("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c6d");
    public static readonly Guid ChallengeUuid = Guid.Parse("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c6e");

    /// <summary>向附近正在广播的旧手机发送解绑通知帧 (BTP1-UNBD)，让手机下次靠近时主动弹窗提醒。</summary>
    public static async Task<bool> TryBroadcastUnbindNoticesAsync(
        IReadOnlyList<(byte[] PcId, string MachineName)> notices,
        TimeSpan scanTimeout,
        CancellationToken ct)
    {
        if (notices.Count == 0) return false;
        var found = await ScanAsync(scanTimeout, ct).ConfigureAwait(false);
        if (found is null) return false;
        var (addr, addrType, _) = found.Value;

        BluetoothLEDevice? dev = null;
        GattDeviceService? svc = null;
        try
        {
            dev = await WithTimeoutAsync(BluetoothLEDevice.FromBluetoothAddressAsync(addr, addrType), TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
            if (dev is null) return false;
            var svcs = await WithTimeoutAsync(dev.GetGattServicesForUuidAsync(ServiceUuid, BluetoothCacheMode.Uncached), TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
            if (svcs.Status != GattCommunicationStatus.Success || svcs.Services.Count == 0)
            {
                for (int i = 0; i < svcs.Services.Count; i++) { try { svcs.Services[i]?.Dispose(); } catch { } }
                return false;
            }
            svc = svcs.Services[0];
            for (int i = 1; i < svcs.Services.Count; i++) { try { svcs.Services[i]?.Dispose(); } catch { } }

            var chars = await WithTimeoutAsync(svc.GetCharacteristicsForUuidAsync(IpSyncUuid, BluetoothCacheMode.Uncached), TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
            if (chars.Status != GattCommunicationStatus.Success || chars.Characteristics.Count == 0) return false;
            var ch = chars.Characteristics[0];

            bool anySent = false;
            foreach (var (pcId, name) in notices)
            {
                if (pcId.Length != ChallengeProtocol.PcIdLen) continue;
                var pkt = IpSyncProtocol.BuildUnbindNotice(pcId, name);
                IBuffer buf;
                using (var wr = new DataWriter())
                {
                    wr.WriteBytes(pkt);
                    buf = wr.DetachBuffer();
                }
                var wrRes = await WithTimeoutAsync(ch.WriteValueWithResultAsync(buf, GattWriteOption.WriteWithResponse), TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                if (wrRes.Status == GattCommunicationStatus.Success) anySent = true;
            }
            return anySent;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return false; }
        finally
        {
            try { svc?.Dispose(); } catch { }
            try { dev?.Dispose(); } catch { }
        }
    }
    public static readonly Guid ResponseUuid = Guid.Parse("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c6f");
    public static readonly Guid IpSyncUuid = IpSyncProtocol.IpSyncUuid;

    /// <summary>仅扫描,返回首个匹配手机的 (地址, 地址类型, RSSI)。超时返回 null。</summary>
    public static Task<(ulong Address, BluetoothAddressType AddressType, int Rssi)?> ScanAsync(TimeSpan timeout, CancellationToken ct) =>
        ScanAsync(timeout, ct, requiredAddress: null, excludedAddresses: null);

    /// <summary>仅扫描,支持按 requiredAddress 精确匹配目标设备或按 excludedAddresses 跳过近期认证失败的伪造广播源。超时返回 null。</summary>
    public static async Task<(ulong Address, BluetoothAddressType AddressType, int Rssi)?> ScanAsync(
        TimeSpan timeout,
        CancellationToken ct,
        ulong? requiredAddress = null,
        IReadOnlyCollection<ulong>? excludedAddresses = null,
        Guid? advertisedService = null)
    {
        var tcs = new TaskCompletionSource<(ulong, BluetoothAddressType, int)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var w = new BluetoothLEAdvertisementWatcher { ScanningMode = BluetoothLEScanningMode.Active };
        w.AdvertisementFilter.Advertisement.ServiceUuids.Add(advertisedService ?? ServiceUuid);
        Windows.Foundation.TypedEventHandler<BluetoothLEAdvertisementWatcher, BluetoothLEAdvertisementReceivedEventArgs> onReceived =
            (_, a) =>
            {
                if (requiredAddress is { } reqAddr && a.BluetoothAddress != reqAddr)
                    return;
                if (excludedAddresses is { Count: > 0 } excluded && excluded.Contains(a.BluetoothAddress))
                    return;
                tcs.TrySetResult((a.BluetoothAddress, a.BluetoothAddressType, a.RawSignalStrengthInDBm));
            };
        Windows.Foundation.TypedEventHandler<BluetoothLEAdvertisementWatcher, BluetoothLEAdvertisementWatcherStoppedEventArgs> onStopped =
            (_, _) => tcs.TrySetCanceled();
        w.Received += onReceived;
        w.Stopped += onStopped;
        try
        {
            w.Start();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            using var _ = cts.Token.Register(() => tcs.TrySetCanceled());
            return await tcs.Task;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        finally
        {
            try { w.Stop(); } catch { }
            w.Received -= onReceived;
            w.Stopped -= onStopped;
        }
    }

    internal static async Task<T> WithTimeoutAsync<T>(Windows.Foundation.IAsyncOperation<T> op, TimeSpan timeout, CancellationToken ct)
    {
        var task = op.AsTask(ct);
        try
        {
            return await task.WaitAsync(timeout, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            try { op.Cancel(); } catch { }
            _ = task.ContinueWith(static t =>
            {
                if (t.IsFaulted) { _ = t.Exception; return; }
                if (!t.IsCompletedSuccessfully) return;
                var res = t.Result;
                if (res is IDisposable d)
                {
                    try { d.Dispose(); } catch { }
                }
                else if (res is GattDeviceServicesResult gsr)
                {
                    foreach (var s in gsr.Services)
                    {
                        try { s?.Dispose(); } catch { }
                    }
                }
            }, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            throw;
        }
    }

    public static Task<BleAuthResult> AuthenticateAsync(
        ChallengeVerifier verifier, bool requireUnlocked, TimeSpan scanTimeout, CancellationToken ct) =>
        AuthenticateAsync((IChallengeVerifier)verifier, requireUnlocked, scanTimeout, ct, rssiMaxAge: null);

    public static async Task<BleAuthResult> AuthenticateAsync(
        IChallengeVerifier verifier, bool requireUnlocked, TimeSpan scanTimeout, CancellationToken ct, TimeSpan? rssiMaxAge = null)
    {
        using var session = new BleChallengeSession();
        return await session.AuthenticateAsync(verifier, requireUnlocked, scanTimeout, ct, rssiMaxAge);
    }
}
