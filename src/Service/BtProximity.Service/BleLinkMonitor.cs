using System.Security.Cryptography;
using BtProximity.BleClient;
using BtProximity.Core;
using BtProximity.Protocol;

namespace BtProximity.Service;

/// <summary>
/// 监控手机端的 BLE 挑战应答状态。
/// 优先使用协议 v2 (pairing_v2.pub / ECDSA P-256)，不存在或无效时回退 v1 (pairing.bin / HMAC)。
/// 蓝牙无线电关闭或未配对时返回 Unavailable。
/// </summary>
public sealed class BleLinkMonitor : IDisposable
{
    readonly PairingV2Store _v2Store = new();
    readonly PairingStore _v1Store = new();
    readonly BleChallengeSession _session = new();
    IChallengeVerifier? _verifier;
    byte _verifierVersion;
    DateTime _v2MtimeUtc = DateTime.MinValue;
    bool _v2LoadFailed;
    DateTime _v1MtimeUtc = DateTime.MinValue;
    DateTime _v1IpSyncMtimeUtc = DateTime.MinValue;
    byte[]? _v1IpSyncPcId;
    byte[]? _v1IpSyncKey;
    long _nextRadioTick;
    long _nextPollTick;
    bool _radioOn = true;
    LinkStatus _lastStatus = LinkStatus.Unavailable;
    int _lastRssiRaw = int.MinValue;
    long _rssiExpires;
    public bool Rejected { get; private set; }
    int _consecutiveMissingRssi;
    string? _lastIssue;

    public long? LastLatencyMs { get; private set; }
    public string? LastAuthText { get; private set; }

    public long? AuthenticatedRssiSampleTick { get; private set; }

    public int? LastRssi
    {
        get
        {
            var v = Volatile.Read(ref _lastRssiRaw);
            return v == int.MinValue || Environment.TickCount64 >= Volatile.Read(ref _rssiExpires) ? null : v;
        }
    }

    RssiFilter? _rssiFilter;
    (bool Use, double Alpha, double Near, double Far)? _rssiKey;
    string? _lastRssiError;

    static double SanitizeSeconds(double value, double fallback, double min, double max) =>
        double.IsFinite(value) ? Math.Clamp(value, min, max) : fallback;

    static DateTime? TryGetMtimeUtc(string path)
    {
        if (!File.Exists(path)) return null;
        try { return File.GetLastWriteTimeUtc(path); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return DateTime.MinValue; }
    }

    public async Task<LinkStatus> ReadAsync(
        ServiceConfig cfg,
        DateTimeOffset now,
        CancellationToken ct,
        bool fastUnlock = false,
        Action<string>? onPhoneIpSeen = null,
        bool? pcLocked = null)
    {
        var nowTick = Environment.TickCount64;
        if (nowTick >= _nextRadioTick)
        {
            try
            {
                _radioOn = await BluetoothLinkMonitor.IsBluetoothRadioOnAsync(ct);
                _nextRadioTick = Environment.TickCount64 + 5000;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return _lastStatus;
            }
        }
        if (!_radioOn)
        {
            ResetState();
            LastAuthText = "蓝牙关闭";
            LogIssueOnce("radio-off", "BLE: 蓝牙无线电已关闭");
            return LinkStatus.Unavailable;
        }

        if (!EnsureVerifier())
        {
            ResetState();
            LastAuthText = "未配对";
            LogIssueOnce("no-pairing", $"BLE: 未找到有效配对数据({_v2Store.Path} 或 {_v1Store.Path}),请先完成配对");
            return LinkStatus.Unavailable;
        }

        _lastIssue = null;
        var filter = EnsureRssiFilter(cfg);

        nowTick = Environment.TickCount64;
        if (fastUnlock && _nextPollTick > nowTick && (_nextPollTick - nowTick) > 1500)
            _nextPollTick = 0;
        if (nowTick < _nextPollTick) return _lastStatus;

        var pollSeconds = SanitizeSeconds(cfg.BlePollSeconds, 5.0, 1.0, 300.0);
        var scanTimeoutSec = SanitizeSeconds(cfg.BleScanTimeoutSeconds, 4.0, 1.0, 30.0);
        if (fastUnlock)
        {
            pollSeconds = Math.Min(pollSeconds, 1.2);
            scanTimeoutSec = Math.Min(scanTimeoutSec, 2.5);
        }
        var scanTimeout = TimeSpan.FromSeconds(scanTimeoutSec);
        TimeSpan? rssiMaxAge = filter is not null || cfg.PreDisconnectLockEnabled ? TimeSpan.FromSeconds(Math.Clamp(pollSeconds, 2.0, 10.0)) : TimeSpan.FromSeconds(10);

        try
        {
            var res = await _session.AuthenticateAsync(
                _verifier!,
                cfg.BleRequireUnlocked,
                scanTimeout,
                ct,
                rssiMaxAge,
                _v1IpSyncPcId,
                _v1IpSyncKey,
                pcLocked);
            _nextPollTick = Environment.TickCount64 + (long)(pollSeconds * 1000.0);
            Volatile.Write(ref _rssiExpires, Environment.TickCount64 + 10000);
            Volatile.Write(ref _lastRssiRaw, res.Rssi ?? int.MinValue);
            AuthenticatedRssiSampleTick = res.Authenticated && res.Rssi.HasValue ? _session.LastRssiSampleTick : null;
            Rejected = !res.Authenticated && (res.Verify != null || res.ProtocolRejected);
            if (!res.Authenticated)
            {
                LastLatencyMs = null;
                filter?.Reset();
                _consecutiveMissingRssi = 0;
                LastAuthText = res.Verify == VerifyResult.PhoneLocked ? "要求手机解锁" :
                    res.Verify != null ? "验证未通过" : Rejected ?
                    (_session.IsConnected ? "GATT 写入失败" : "正在重建 GATT") : "未连接";
                if (res.ProtocolRejected)
                    _nextPollTick = Math.Min(_nextPollTick, Environment.TickCount64 + (_session.IsConnected ? 1500 : 500));
                var reason = res.Verify is not null ? $"verify={res.Verify}" : (res.Error ?? "失败");
                _lastStatus = res.AdvertisementMissing && !Rejected ? LinkStatus.Disconnected : LinkStatus.Unavailable;
                FileLog.Write($"BLE 认证未通过: v{_verifierVersion} {reason} rssi={res.Rssi?.ToString() ?? "n/a"} ({res.ElapsedMs}ms)");
                if (res.Verify == VerifyResult.BadMac)
                    await TryNotifyUnboundPhonesAsync(ct);
                return _lastStatus;
            }

            LastLatencyMs = res.ElapsedMs;
            LastAuthText = "通过";

            if (res.PhoneIp is { } phoneIp)
            {
                try { onPhoneIpSeen?.Invoke(phoneIp); } catch { }
            }

            if (filter is not null)
            {
                if (res.Rssi is int rssi)
                {
                    _consecutiveMissingRssi = 0;
                    var zone = filter.Add(rssi);
                    var next = zone switch
                    {
                        ProximityZone.Near => LinkStatus.Connected,
                        ProximityZone.Far => LinkStatus.Disconnected,
                        // 初始迟滞带(Unknown, 尚未达到 NearThreshold)保持 Disconnected，防止远距离误解锁
                        _ => LinkStatus.Disconnected
                    };
                    _lastStatus = next;
                    if (next != LinkStatus.Connected) LastAuthText = "信号未达靠近阈值";
                    FileLog.Write($"BLE 认证通过: v{_verifierVersion} rssi={rssi} ema={filter.Smoothed:F1} zone={zone} -> {next} ({res.ElapsedMs}ms)");
                    return _lastStatus;
                }

                // 已启用 RSSI 过滤但无 RSSI 读数：单次丢包容错，连续 2 次缺失则 fail-closed 避免永久卡在 Near
                LastAuthText = "缺少信号读数";
                _consecutiveMissingRssi++;
                if (_consecutiveMissingRssi >= 2)
                {
                    filter.Reset();
                    _lastStatus = LinkStatus.Unavailable;
                    FileLog.Write($"BLE 认证通过(连续 {_consecutiveMissingRssi} 次无 RSSI 读数，安全回退 Unavailable): v{_verifierVersion} ({res.ElapsedMs}ms)");
                }
                else
                {
                    _lastStatus = LinkStatus.Unavailable;
                    FileLog.Write($"BLE 认证通过(无 RSSI 读数): v{_verifierVersion} zone={filter.Zone} -> {_lastStatus} ({res.ElapsedMs}ms)");
                }
                return _lastStatus;
            }

            _consecutiveMissingRssi = 0;
            _lastStatus = LinkStatus.Connected;
            FileLog.Write($"BLE 认证通过: v{_verifierVersion} rssi={res.Rssi?.ToString() ?? "n/a"} ({res.ElapsedMs}ms)");
            return _lastStatus;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return _lastStatus;
        }
        catch (Exception e)
        {
            _nextPollTick = Environment.TickCount64 + (long)(pollSeconds * 1000.0);
            LastAuthText = "检测异常";
            LastLatencyMs = null;
            Rejected = false;
            FileLog.Write($"BLE 检测异常: {e.GetType().Name} {e.Message}");
            filter?.Reset();
            _consecutiveMissingRssi = 0;
            Volatile.Write(ref _lastRssiRaw, int.MinValue);
            _lastStatus = LinkStatus.Unavailable;
            return _lastStatus;
        }
    }

    void ReplaceVerifier(IChallengeVerifier? next, byte version)
    {
        var prev = _verifier;
        _verifier = next;
        _verifierVersion = next is null ? (byte)0 : version;
        prev?.Dispose();
    }

    void ClearIpSyncCredentials()
    {
        if (_v1IpSyncKey is not null)
        {
            CryptographicOperations.ZeroMemory(_v1IpSyncKey);
            _v1IpSyncKey = null;
        }
        _v1IpSyncPcId = null;
        _v1IpSyncMtimeUtc = DateTime.MinValue;
    }

    void RefreshIpSyncCredentials(DateTime? v1Mtime)
    {
        if (v1Mtime is null || v1Mtime == DateTime.MinValue)
        {
            ClearIpSyncCredentials();
            return;
        }
        if (_v1IpSyncKey is not null && v1Mtime == _v1IpSyncMtimeUtc)
            return;

        ClearIpSyncCredentials();
        if (_v1Store.TryLoad(out var pcId, out var key))
        {
            _v1IpSyncPcId = pcId;
            _v1IpSyncKey = key;
            _v1IpSyncMtimeUtc = v1Mtime.Value;
        }
    }

    bool EnsureVerifier()
    {
        var v1MtimeForSync = TryGetMtimeUtc(_v1Store.Path);
        RefreshIpSyncCredentials(v1MtimeForSync);

        // 1) 优先使用协议 v2 (pairing_v2.pub -> AsymmetricChallengeVerifier)
        var v2Mtime = TryGetMtimeUtc(_v2Store.Path);
        if (v2Mtime is { } v2Time && v2Time != DateTime.MinValue)
        {
            if (_verifier is not null && _verifierVersion == 2 && v2Time == _v2MtimeUtc)
                return true;

            if (!_v2LoadFailed || v2Time != _v2MtimeUtc)
            {
                if (_v2Store.TryLoad(out var v2PcId, out var spkiDer))
                {
                    try
                    {
                        ReplaceVerifier(new AsymmetricChallengeVerifier(spkiDer, v2PcId), version: 2);
                        _v2MtimeUtc = v2Time;
                        _v2LoadFailed = false;
                        _v1MtimeUtc = DateTime.MinValue;
                        _nextPollTick = 0;
                        _consecutiveMissingRssi = 0;
                        _session.Reset(asyncDispose: true, clearBlocklist: true);
                        FileLog.Write("BLE: 已加载配对公钥 (BTP2 / ECDSA P-256)");
                        return true;
                    }
                    catch
                    {
                        // 构造失败则标记此 mtime 加载失败并尝试回退 v1
                    }
                }

                if (_verifierVersion == 2) ReplaceVerifier(null, 0);
                _v2MtimeUtc = v2Time;
                _v2LoadFailed = true;
                FileLog.Write("BLE: pairing_v2.pub 无效，尝试回退 v1 配对");
            }
        }
        else
        {
            if (_verifierVersion == 2) ReplaceVerifier(null, 0);
            _v2MtimeUtc = DateTime.MinValue;
            _v2LoadFailed = false;
        }

        // 2) 回退协议 v1 (pairing.bin -> ChallengeVerifier)
        var v1Mtime = TryGetMtimeUtc(_v1Store.Path);
        if (v1Mtime is null || v1Mtime == DateTime.MinValue)
        {
            ReplaceVerifier(null, 0);
            _v1MtimeUtc = DateTime.MinValue;
            return false;
        }

        if (_verifier is not null && _verifierVersion == 1 && v1Mtime == _v1MtimeUtc)
            return true;

        if (!_v1Store.TryLoad(out var pcId, out var key))
        {
            ReplaceVerifier(null, 0);
            _v1MtimeUtc = DateTime.MinValue;
            return false;
        }

        try
        {
            // ChallengeVerifier 构造时会克隆 key/pcId 并拥有其生命周期，此处构造后立即清零临时 key 缓冲
            ReplaceVerifier(new ChallengeVerifier(key, pcId), version: 1);
        }
        catch
        {
            ReplaceVerifier(null, 0);
            _v1MtimeUtc = DateTime.MinValue;
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        _v1MtimeUtc = v1Mtime.Value;
        _nextPollTick = 0;
        _consecutiveMissingRssi = 0;
        _session.Reset(asyncDispose: true, clearBlocklist: true);
        FileLog.Write("BLE: 已加载配对密钥 (BTP1 / HMAC)");
        return true;
    }

    RssiFilter? EnsureRssiFilter(ServiceConfig cfg)
    {
        var key = (cfg.UseRssiFilter, cfg.RssiAlpha, cfg.RssiNearThreshold, cfg.RssiFarThreshold);
        if (key == _rssiKey) return _rssiFilter;
        _rssiKey = key;

        if (!cfg.UseRssiFilter)
        {
            _rssiFilter = null;
            _lastRssiError = null;
            return null;
        }

        try
        {
            var opts = new RssiOptions
            {
                Alpha = cfg.RssiAlpha,
                NearThreshold = cfg.RssiNearThreshold,
                FarThreshold = cfg.RssiFarThreshold
            };
            _rssiFilter = new RssiFilter(opts);
            _lastRssiError = null;
            return _rssiFilter;
        }
        catch (ArgumentException e)
        {
            _rssiFilter = null;
            if (_lastRssiError != e.Message)
            {
                _lastRssiError = e.Message;
                FileLog.Write($"BLE RSSI 配置无效,已忽略过滤: {e.Message}");
            }
            return null;
        }
    }

    public void ResetState()
    {
        _lastStatus = LinkStatus.Unavailable;
        AuthenticatedRssiSampleTick = null;
        Rejected = false;
        Volatile.Write(ref _lastRssiRaw, int.MinValue);
        LastLatencyMs = null;
        LastAuthText = null;
        _consecutiveMissingRssi = 0;
        _rssiFilter?.Reset();
        _nextPollTick = 0;
        _session.Reset(asyncDispose: true);
    }

    public async Task RunUnbindNoticeLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await TryNotifyUnboundPhonesAsync(ct);
                await Task.Delay(TimeSpan.FromSeconds(12), ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    static async Task TryNotifyUnboundPhonesAsync(CancellationToken ct)
    {
        var revoked = RevokedPcIdStore.LoadRecent();
        if (revoked.Count == 0) return;

        var list = new List<(byte[] PcId, string MachineName)>();
        foreach (var r in revoked)
        {
            try
            {
                var id = Convert.FromBase64String(r.PcIdBase64);
                if (id.Length == ChallengeProtocol.PcIdLen)
                    list.Add((id, r.MachineName));
            }
            catch { }
        }
        if (list.Count == 0) return;

        try
        {
            var sent = await BleChallengeClient.TryBroadcastUnbindNoticesAsync(list, TimeSpan.FromSeconds(2.5), ct);
            if (sent) FileLog.Write("BLE: 已向附近旧手机推送解绑提醒");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch { }
    }

    void LogIssueOnce(string code, string message)
    {
        if (_lastIssue == code) return;
        _lastIssue = code;
        FileLog.Write(message);
    }

    public void Dispose()
    {
        _session.Dispose();
        ReplaceVerifier(null, 0);
        ClearIpSyncCredentials();
        _rssiFilter = null;
    }
}
