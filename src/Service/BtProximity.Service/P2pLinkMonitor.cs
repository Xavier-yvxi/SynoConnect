using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BtProximity.Core;
using BtProximity.Protocol;

namespace BtProximity.Service;

/// <summary>
/// 点对点 TCP (Wi-Fi Direct / P2P) 挑战应答链路检测器。
/// 优先使用协议 v2 (pairing_v2.pub / ECDSA P-256)，不存在或无效时回退 v1 (pairing.bin / HMAC)，支持热重载。
/// 当 P2pHost 留空或为 "auto" 时，自动通过经 HMAC 认证的局域网 UDP 广播发现手机 IP。
/// </summary>
public sealed class P2pLinkMonitor : IDisposable
{
    const long DiscoveryIntervalMs = 5000;
    const long FastDiscoveryIntervalMs = 1500;
    static readonly TimeSpan DiscoveryTimeout = TimeSpan.FromMilliseconds(500);

    readonly PairingV2Store _v2Store = new();
    readonly PairingStore _v1Store = new();
    IChallengeVerifier? _verifier;
    byte _verifierVersion;
    DateTime _v2MtimeUtc = DateTime.MinValue;
    bool _v2LoadFailed;
    DateTime _v1MtimeUtc = DateTime.MinValue;
    long _nextPollTick;
    long _nextDiscoveryTick;
    string? _discoveredHost;
    int _discoveredPort;
    string? _notifiedPeerIp;
    readonly ReturnRecovery _recovery = new();
    string? _configuredHost;
    int _configuredPort;
    long _nextFailureLog;
    public bool Rejected { get; private set; }

    void ReportFailure(string reason)
    {
        var tick = Environment.TickCount64;
        if (tick < _nextFailureLog) return;
        _nextFailureLog = tick + 30000;
        FileLog.Write($"P2P 认证未通过: v{_verifierVersion} {reason}");
    }
    LinkStatus _lastStatus = LinkStatus.Unavailable;
    bool _lastLoggedMissingKey;
    bool _loggedV2AutoDiscoveryWarning;

    public LinkStatus LastStatus => _lastStatus;
    public long? LastLatencyMs { get; private set; }
    public string? LastAuthText { get; private set; }

    /// <summary>接收来自 BLE 双向 IP 同步或 RemoteControlHost 47822 的已认证手机 IPv4，自动发现模式下立即刷新目标地址。</summary>
    public void NotifyDiscoveredPeer(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return;
        if (!IPAddress.TryParse(ip.Trim(), out var addr)) return;
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
        if (addr.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(addr)) return;
        Interlocked.Exchange(ref _notifiedPeerIp, addr.ToString());
    }

    static double SanitizeSeconds(double value, double fallback, double min, double max) =>
        double.IsFinite(value) ? Math.Clamp(value, min, max) : fallback;

    static DateTime? TryGetMtimeUtc(string path)
    {
        if (!File.Exists(path)) return null;
        try { return File.GetLastWriteTimeUtc(path); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return DateTime.MinValue; }
    }

    public void ResetState()
    {
        _nextPollTick = 0;
        _nextDiscoveryTick = 0;
        _nextFailureLog = 0;
        _recovery.Reset();
        Rejected = false;
        _discoveredHost = null;
        _discoveredPort = 0;
        Interlocked.Exchange(ref _notifiedPeerIp, null);
        LastLatencyMs = null;
        LastAuthText = null;
        _lastStatus = LinkStatus.Unavailable;
    }

    void ReplaceVerifier(IChallengeVerifier? next, byte version)
    {
        ResetState();
        var prev = _verifier;
        _verifier = next;
        _verifierVersion = next is null ? (byte)0 : version;
        _discoveredHost = null;
        _discoveredPort = 0;
        _nextDiscoveryTick = 0;
        _loggedV2AutoDiscoveryWarning = false;
        prev?.Dispose();
    }

    bool EnsureVerifier()
    {
        // 1) 优先使用协议 v2 (pairing_v2.pub -> AsymmetricChallengeVerifier)
        var v2Mtime = TryGetMtimeUtc(_v2Store.Path);
        if (v2Mtime is { } v2Time && v2Time != DateTime.MinValue)
        {
            if (_verifier is not null && _verifierVersion == 2 && v2Time == _v2MtimeUtc)
            {
                _lastLoggedMissingKey = false;
                return true;
            }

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
                        _lastLoggedMissingKey = false;
                        FileLog.Write("P2P: 已加载配对公钥 (BTP2 / ECDSA P-256)");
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
                FileLog.Write("P2P: pairing_v2.pub 无效，尝试回退 v1 配对");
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
            if (v1Mtime is null && v2Mtime is null && !_lastLoggedMissingKey)
            {
                FileLog.Write("P2P: 尚未配对(缺少 pairing_v2.pub 与 pairing.bin)");
                _lastLoggedMissingKey = true;
            }
            ReplaceVerifier(null, 0);
            _v1MtimeUtc = DateTime.MinValue;
            return false;
        }

        _lastLoggedMissingKey = false;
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
        FileLog.Write("P2P: 已加载配对密钥 (BTP1 / HMAC)");
        return true;
    }

    async Task<string?> TryDiscoverAsync(int port, CancellationToken ct)
    {
        if (!_v1Store.TryLoad(out var pcId, out var key))
        {
            if (_verifierVersion == 2 && !_loggedV2AutoDiscoveryWarning)
            {
                _loggedV2AutoDiscoveryWarning = true;
                FileLog.Write("P2P: 自动发现依赖 pairing.bin (BTP1 HMAC)，当前仅存在 pairing_v2.pub，请手动配置 P2pHost 或保留 pairing.bin");
            }
            return null;
        }
        _loggedV2AutoDiscoveryWarning = false;

        try
        {
            return await P2pDiscovery.DiscoverAsync(pcId, key, port, DiscoveryTimeout, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception e)
        {
            FileLog.Write($"P2P 自动发现异常: {e.GetType().Name} {e.Message}");
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public async Task<LinkStatus> ReadAsync(ServiceConfig cfg, DateTimeOffset now, CancellationToken ct, bool fastUnlock = false)
    {
        if (cfg.P2pPort is < 1 or > 65535)
        {
            ResetState();
            LastAuthText = "端口无效";
            _lastStatus = LinkStatus.Unavailable;
            return _lastStatus;
        }

        if (!EnsureVerifier() || _verifier is null)
        {
            ResetState();
            LastAuthText = "无可用配对密钥";
            _lastStatus = LinkStatus.Unavailable;
            return _lastStatus;
        }

        var trimmedHost = cfg.P2pHost?.Trim();
        var autoMode = string.IsNullOrEmpty(trimmedHost)
            || string.Equals(trimmedHost, "auto", StringComparison.OrdinalIgnoreCase);

        if (_configuredHost != trimmedHost || _configuredPort != cfg.P2pPort)
        {
            if (_configuredPort != 0) ResetState();
            _configuredHost = trimmedHost;
            _configuredPort = cfg.P2pPort;
        }
        var nowTick = Environment.TickCount64;
        if (fastUnlock && _nextPollTick > nowTick && (_nextPollTick - nowTick) > 1000)
            _nextPollTick = 0;

        string targetHost;
        if (!autoMode && !_recovery.NeedsDiscovery)
        {
            targetHost = trimmedHost!;
            if (nowTick < _nextPollTick) return _lastStatus;
        }
        else
        {
            if ((_discoveredHost == null || _lastStatus != LinkStatus.Connected) &&
                Interlocked.Exchange(ref _notifiedPeerIp, null) is { } notifiedIp &&
                (autoMode || !string.Equals(notifiedIp, trimmedHost, StringComparison.OrdinalIgnoreCase)) &&
                !string.Equals(_discoveredHost, notifiedIp, StringComparison.Ordinal))
            {
                _discoveredHost = notifiedIp;
                _discoveredPort = cfg.P2pPort;
                _nextPollTick = 0;
                FileLog.Write($"P2P 收到双向 IP 同步，更新手机地址: {notifiedIp}:{cfg.P2pPort}");
            }

            if (_discoveredHost is not null && _discoveredPort != cfg.P2pPort)
            {
                _discoveredHost = null;
                _discoveredPort = 0;
                _nextDiscoveryTick = 0;
            }

            if (_discoveredHost is not null)
            {
                if (nowTick < _nextPollTick) return _lastStatus;
                targetHost = _discoveredHost;
            }
            else
            {
                var discoveryIntervalMs = fastUnlock ? FastDiscoveryIntervalMs : DiscoveryIntervalMs;
                if (fastUnlock && _nextDiscoveryTick > nowTick && (_nextDiscoveryTick - nowTick) > discoveryIntervalMs)
                    _nextDiscoveryTick = 0;

                // 单调时钟节流自动发现(最多每 5 秒一次，快速解锁模式 1.5 秒一次)，不受 NTP 时钟回拨影响
                if (nowTick < _nextPollTick) return _lastStatus;
                var canDiscover = nowTick >= _nextDiscoveryTick;
                if (!canDiscover && autoMode) return _lastStatus;
                var found = canDiscover ? await TryDiscoverAsync(cfg.P2pPort, ct).ConfigureAwait(false) : null;
                if (ct.IsCancellationRequested) return _lastStatus;
                if (canDiscover) _nextDiscoveryTick = Environment.TickCount64 + discoveryIntervalMs;

                if (string.IsNullOrWhiteSpace(found))
                {
                    if (autoMode)
                    {
                        Rejected = false;
                        LastLatencyMs = null;
                        LastAuthText = "未发现";
                        ReportFailure("未发现已配对手机");
                        if (_lastStatus == LinkStatus.Connected) _lastStatus = LinkStatus.Disconnected;
                        return _lastStatus;
                    }
                    // Discovery unavailable: keep trying the configured endpoint.
                    targetHost = trimmedHost!;
                }

                else
                {
                    _discoveredHost = found;
                    _discoveredPort = cfg.P2pPort;
                    targetHost = found;
                    FileLog.Write("P2P 已通过认证发现候选手机，等待挑战验证");
                }
            }
        }

        var timeoutSec = SanitizeSeconds(cfg.P2pTimeoutSeconds, 2.0, 0.5, 15.0);
        var pollSec = SanitizeSeconds(cfg.P2pPollSeconds, 1.5, 0.5, 60.0);
        if (fastUnlock)
        {
            timeoutSec = Math.Min(timeoutSec, 0.8);
            pollSec = Math.Min(pollSec, 0.5);
        }

        TcpChallengeResult res;
        try
        {
            res = await TcpChallengeClient.AuthenticateAsync(
                targetHost,
                cfg.P2pPort,
                _verifier,
                cfg.BleRequireUnlocked,
                TimeSpan.FromSeconds(timeoutSec),
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return _lastStatus;
        }

        _nextPollTick = Environment.TickCount64 + (long)(pollSec * 1000.0);

        Rejected = !res.Ok && res.Verify != null;
        if (res.Ok)
        {
            _nextFailureLog = 0;
            if (!autoMode && targetHost == trimmedHost)
            {
                _recovery.Reset();
                _discoveredHost = null;
            }
            LastLatencyMs = res.ElapsedMs;
            LastAuthText = !autoMode && _recovery.NeedsDiscovery ? "新地址认证通过" : "通过";
            if (_lastStatus != LinkStatus.Connected)
            {
                FileLog.Write($"P2P 认证通过: v{_verifierVersion} host={targetHost}:{cfg.P2pPort} ({res.ElapsedMs}ms)");
            }
            _lastStatus = LinkStatus.Connected;
        }
        else
        {
            LastLatencyMs = null;
            LastAuthText = res.Verify == VerifyResult.PhoneLocked ? "要求手机解锁" :
                res.Verify != null ? "验证未通过" : "连接失败";
            ReportFailure($"{res.Error} ({res.ElapsedMs}ms)");
            if (!autoMode)
            {
                var recovering = _recovery.NeedsDiscovery;
                _recovery.Failed();
                if (!recovering && _recovery.NeedsDiscovery)
                {
                    _nextPollTick = _nextDiscoveryTick = 0;
                    FileLog.Write("P2P 固定地址连续失败，尝试已认证的新地址，不修改配置");
                }
            }
            if (_discoveredHost is not null)
            {
                // 自动发现的 IP 认证失败时清空缓存，下一轮自动重新发现(兼容 DHCP/IP 变更)
                _discoveredHost = null;
                _discoveredPort = 0;
                _nextDiscoveryTick = Math.Min(_nextDiscoveryTick, Environment.TickCount64 + 1500);
            }
            _lastStatus = LinkStatus.Disconnected;
        }

        return _lastStatus;
    }

    public void Dispose()
    {
        ReplaceVerifier(null, 0);
    }
}
