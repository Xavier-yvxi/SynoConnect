using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BtProximity.Protocol;

public enum ShareVisibility
{
    SelfOnly = 0,
    Everyone10Min = 1,
    Off = 2,
}

public sealed record SynoSharePeer(
    string DeviceId,
    string DeviceName,
    string Platform,
    string Ip,
    int Port,
    long SeenAtUtcMs,
    bool IsOwnDevice = false,
    string? MatchedOwnerToken = null);

public sealed record SynoShareOffer(
    string SenderId,
    string SenderName,
    string SenderPlatform,
    string FileName,
    long FileSize,
    string Sha256,
    string RemoteIp,
    string? OwnerProof = null);

public sealed record SynoShareOfferReply(bool Accepted, string? Reason = null);
public sealed record SynoShareFinishReply(bool Saved, string? Message = null);

/// <summary>
/// Syno互传（跨用户附近文件互传，类似小米互传）：
/// - 可见性：SelfOnly（仅自己设备，默认）/ Everyone10Min（所有人可见 10 分钟，到期自动恢复 SelfOnly）/ Off（关闭）
/// - UDP 47826 局域网发现 + TCP 47826 接收确认与 SHA-256 校验传输。
/// </summary>
public sealed class SynoShareHost : IDisposable
{
    public const int DefaultPort = 47826;
    public const long EveryoneDurationMs = 10 * 60 * 1000L;
    public const long MaxFileBytes = 2L * 1024 * 1024 * 1024;
    static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    readonly string _deviceId;
    readonly Func<string> _getDeviceName;
    readonly Func<string> _getDownloadDir;
    readonly Func<SynoShareOffer, Task<bool>> _confirmReceiveAsync;
    readonly Action<string>? _onFileSaved;
    readonly Action<string>? _onLog;
    readonly object _gate = new();
    readonly SemaphoreSlim _receiveSlot = new(1);
    readonly CancellationTokenSource _cts = new();

    ShareVisibility _visibility = ShareVisibility.SelfOnly;
    long _everyoneUntilUtcMs;
    readonly List<string> _ownerTokens = new();
    TcpListener? _tcp;
    UdpClient? _udp;
    Task? _tcpTask;
    Task? _udpTask;
    bool _disposed;

    public int Port => _tcp?.LocalEndpoint is IPEndPoint ep && ep.Port != 0 ? ep.Port : DefaultPort;
    public event Action? VisibilityChanged;

    public SynoShareHost(
        string deviceId,
        Func<string> getDeviceName,
        Func<string> getDownloadDir,
        Func<SynoShareOffer, Task<bool>> confirmReceiveAsync,
        Action<string>? onFileSaved = null,
        Action<string>? onLog = null)
    {
        _deviceId = deviceId;
        _getDeviceName = getDeviceName;
        _getDownloadDir = getDownloadDir;
        _confirmReceiveAsync = confirmReceiveAsync;
        _onFileSaved = onFileSaved;
        _onLog = onLog;
    }

    public (ShareVisibility Mode, int RemainingSeconds) GetVisibility(long? nowUtcMs = null)
    {
        var now = nowUtcMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        bool expired = false;
        ShareVisibility mode;
        int remSec = 0;
        lock (_gate)
        {
            if (_visibility == ShareVisibility.Everyone10Min)
            {
                var remMs = _everyoneUntilUtcMs - now;
                if (remMs <= 0)
                {
                    _visibility = ShareVisibility.SelfOnly;
                    _everyoneUntilUtcMs = 0;
                    expired = true;
                }
                else
                {
                    remSec = (int)Math.Ceiling(remMs / 1000.0);
                }
            }
            mode = _visibility;
        }
        if (expired) VisibilityChanged?.Invoke();
        return (mode, remSec);
    }

    public void SetVisibility(ShareVisibility mode, long? nowUtcMs = null)
    {
        var now = nowUtcMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_gate)
        {
            _visibility = mode;
            _everyoneUntilUtcMs = mode == ShareVisibility.Everyone10Min ? now + EveryoneDurationMs : 0;
        }
        VisibilityChanged?.Invoke();
    }

    public void SetOwnerTokens(IEnumerable<string> tokens)
    {
        lock (_gate)
        {
            _ownerTokens.Clear();
            foreach (var tok in tokens)
            {
                var clean = tok?.Trim();
                if (clean is { Length: 64 } && clean.All(Uri.IsHexDigit) && !_ownerTokens.Contains(clean, StringComparer.OrdinalIgnoreCase))
                    _ownerTokens.Add(clean.ToLowerInvariant());
            }
        }
    }

    static string ComputeOwnerProof(string ownerToken, string scope, string id, string nonceOrSha)
    {
        var key = Encoding.UTF8.GetBytes(ownerToken.ToLowerInvariant());
        var msg = Encoding.UTF8.GetBytes($"SYNO_SHARE_OWN|{scope}|{id}|{nonceOrSha}");
        return Convert.ToHexString(HMACSHA256.HashData(key, msg)).ToLowerInvariant();
    }

    string? MatchOwnerProof(string scope, string id, string nonceOrSha, IEnumerable<string> proofs)
    {
        List<string> snapshot;
        lock (_gate)
        {
            if (_ownerTokens.Count == 0) return null;
            snapshot = new List<string>(_ownerTokens);
        }
        foreach (var tok in snapshot)
        {
            var expected = ComputeOwnerProof(tok, scope, id, nonceOrSha);
            var expectedBytes = Encoding.ASCII.GetBytes(expected);
            foreach (var candidate in proofs)
            {
                if (string.IsNullOrWhiteSpace(candidate) || candidate.Length != expected.Length) continue;
                var candBytes = Encoding.ASCII.GetBytes(candidate.ToLowerInvariant());
                if (CryptographicOperations.FixedTimeEquals(expectedBytes, candBytes))
                    return tok;
            }
        }
        return null;
    }

    public ShareVisibility CycleVisibility()
    {
        var (cur, _) = GetVisibility();
        var next = cur switch
        {
            ShareVisibility.SelfOnly => ShareVisibility.Everyone10Min,
            ShareVisibility.Everyone10Min => ShareVisibility.Off,
            _ => ShareVisibility.SelfOnly,
        };
        SetVisibility(next);
        return next;
    }

    public void Start(int port = DefaultPort)
    {
        lock (_gate)
        {
            if (_disposed || _tcp is not null) return;
            _tcp = new TcpListener(IPAddress.Any, port);
            _tcp.Start(16);
            _tcpTask = Task.Run(AcceptLoopAsync);

            try
            {
                _udp = new UdpClient(new IPEndPoint(IPAddress.Any, port));
                _udp.EnableBroadcast = true;
                _udpTask = Task.Run(UdpLoopAsync);
            }
            catch (Exception ex)
            {
                _onLog?.Invoke($"Syno互传 UDP 发现启动失败: {ex.Message}");
            }
        }
    }

    async Task UdpLoopAsync()
    {
        var udp = _udp;
        if (udp is null) return;
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult pkt;
            try { pkt = await udp.ReceiveAsync(_cts.Token).ConfigureAwait(false); }
            catch { break; }

            try
            {
                using var doc = JsonDocument.Parse(pkt.Buffer);
                var root = doc.RootElement;
                if (!root.TryGetProperty("type", out var tEl) || tEl.GetString() != "SYNO_SHARE_DISC") continue;
                var senderId = root.TryGetProperty("senderId", out var sidEl) ? sidEl.GetString() : null;
                if (string.Equals(senderId, _deviceId, StringComparison.Ordinal)) continue;

                var (vis, _) = GetVisibility();
                if (vis == ShareVisibility.Off) continue;

                string? matchedTok = null;
                var nonce = root.TryGetProperty("nonce", out var nEl) ? nEl.GetString() : null;
                if (!string.IsNullOrWhiteSpace(senderId) && !string.IsNullOrWhiteSpace(nonce) &&
                    root.TryGetProperty("ownerProofs", out var opEl) && opEl.ValueKind == JsonValueKind.Array)
                {
                    var proofs = new List<string>();
                    foreach (var p in opEl.EnumerateArray())
                    {
                        if (p.ValueKind == JsonValueKind.String && p.GetString() is { } s)
                            proofs.Add(s);
                    }
                    matchedTok = MatchOwnerProof("DISC", senderId, nonce, proofs);
                }

                if (vis == ShareVisibility.SelfOnly && matchedTok is null) continue;

                var ownerReply = matchedTok is not null && !string.IsNullOrWhiteSpace(nonce)
                    ? ComputeOwnerProof(matchedTok, "HERE", _deviceId, nonce)
                    : null;

                var replyJson = JsonSerializer.Serialize(new
                {
                    type = "SYNO_SHARE_HERE",
                    deviceId = _deviceId,
                    deviceName = _getDeviceName(),
                    platform = "Windows",
                    port = Port,
                    ownDevice = matchedTok is not null,
                    ownerReply,
                }, JsonOpts);
                var bytes = Encoding.UTF8.GetBytes(replyJson);
                await udp.SendAsync(bytes, bytes.Length, pkt.RemoteEndPoint).ConfigureAwait(false);
            }
            catch { }
        }
    }

    async Task AcceptLoopAsync()
    {
        var tcp = _tcp;
        if (tcp is null) return;
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await tcp.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
            catch { break; }
            if (!_receiveSlot.Wait(0))
            {
                client.Dispose();
                continue;
            }
            _ = Task.Run(async () =>
            {
                try { await HandleClientAsync(client).ConfigureAwait(false); }
                finally { _receiveSlot.Release(); }
            });
        }
    }

    async Task HandleClientAsync(TcpClient client)
    {
        using (client)
        {
            client.NoDelay = true;
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            linked.CancelAfter(TimeSpan.FromMinutes(10));
            var ct = linked.Token;
            try
            {
                using var stream = client.GetStream();
                using var headerDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                headerDeadline.CancelAfter(TimeSpan.FromSeconds(10));
                var offerJson = await ReadFrameStringAsync(stream, 64 * 1024, headerDeadline.Token).ConfigureAwait(false);
                var offerRaw = JsonSerializer.Deserialize<SynoShareOffer>(offerJson, JsonOpts);
                if (offerRaw is null || string.IsNullOrWhiteSpace(offerRaw.FileName) || offerRaw.FileSize < 0 || offerRaw.FileSize > MaxFileBytes ||
                    offerRaw.Sha256 is not { Length: 64 } || !offerRaw.Sha256.All(Uri.IsHexDigit))
                {
                    await WriteFrameJsonAsync(stream, new SynoShareOfferReply(false, "无效文件请求"), ct).ConfigureAwait(false);
                    return;
                }

                var (vis, _) = GetVisibility();
                if (vis == ShareVisibility.Off)
                {
                    await WriteFrameJsonAsync(stream, new SynoShareOfferReply(false, "对方已关闭 Syno互传"), ct).ConfigureAwait(false);
                    return;
                }
                if (vis == ShareVisibility.SelfOnly)
                {
                    var matched = !string.IsNullOrWhiteSpace(offerRaw.OwnerProof)
                        ? MatchOwnerProof("OFFER", offerRaw.SenderId ?? "", offerRaw.Sha256, [offerRaw.OwnerProof])
                        : null;
                    if (matched is null)
                    {
                        await WriteFrameJsonAsync(stream, new SynoShareOfferReply(false, "对方未开启对所有人可见"), ct).ConfigureAwait(false);
                        return;
                    }
                }

                var remoteIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address is { } addr
                    ? (addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4().ToString() : addr.ToString())
                    : "unknown";
                var offer = offerRaw with { RemoteIp = remoteIp };
                bool accepted = await _confirmReceiveAsync(offer).ConfigureAwait(false);
                if (!accepted)
                {
                    await WriteFrameJsonAsync(stream, new SynoShareOfferReply(false, "对方已拒绝接收"), ct).ConfigureAwait(false);
                    return;
                }

                await WriteFrameJsonAsync(stream, new SynoShareOfferReply(true), ct).ConfigureAwait(false);

                var dir = _getDownloadDir();
                Directory.CreateDirectory(dir);
                var safeName = SanitizeFileName(offer.FileName);
                var destPath = UniqueDestPath(dir, safeName);
                var partPath = destPath + ".syno_part";

                long remaining = offer.FileSize;
                var buf = new byte[64 * 1024];
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                try
                {
                    await using (var fs = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 64 * 1024, useAsync: true))
                    {
                        while (remaining > 0)
                        {
                            int toRead = (int)Math.Min(buf.Length, remaining);
                            int n = await stream.ReadAsync(buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                            if (n <= 0) throw new EndOfStreamException("文件传输中断");
                            await fs.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                            sha.AppendData(buf, 0, n);
                            remaining -= n;
                        }
                    }

                    var actualSha = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
                    if (!string.Equals(actualSha, offer.Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        TryDelete(partPath);
                        await WriteFrameJsonAsync(stream, new SynoShareFinishReply(false, "文件 SHA-256 校验失败"), ct).ConfigureAwait(false);
                        return;
                    }

                    File.Move(partPath, destPath, overwrite: false);
                    await WriteFrameJsonAsync(stream, new SynoShareFinishReply(true, "已保存"), ct).ConfigureAwait(false);
                    _onFileSaved?.Invoke(destPath);
                }
                catch
                {
                    TryDelete(partPath);
                    throw;
                }
            }
            catch (Exception ex)
            {
                _onLog?.Invoke($"Syno互传接收异常: {ex.Message}");
            }
        }
    }

    public static async Task<IReadOnlyList<SynoSharePeer>> DiscoverPeersAsync(
        string selfId,
        string selfName,
        int port = DefaultPort,
        int timeoutMs = 1500,
        CancellationToken ct = default,
        IReadOnlyList<string>? ownerTokens = null)
    {
        var peers = new Dictionary<string, SynoSharePeer>(StringComparer.Ordinal);
        using var udp = new UdpClient(0) { EnableBroadcast = true };
        var validTokens = ownerTokens?
            .Where(t => t is { Length: 64 } && t.All(Uri.IsHexDigit))
            .Select(t => t.ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToList() ?? [];
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var proofs = validTokens.Select(t => ComputeOwnerProof(t, "DISC", selfId, nonce)).ToList();
        var payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            type = "SYNO_SHARE_DISC",
            senderId = selfId,
            senderName = selfName,
            platform = "Windows",
            port,
            nonce,
            ownerProofs = proofs,
        }, JsonOpts));

        var targets = new HashSet<IPAddress> { IPAddress.Broadcast };
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask is null) continue;
                    var ipBytes = ua.Address.GetAddressBytes();
                    var maskBytes = ua.IPv4Mask.GetAddressBytes();
                    var bcast = new byte[4];
                    for (int i = 0; i < 4; i++) bcast[i] = (byte)(ipBytes[i] | ~maskBytes[i]);
                    targets.Add(new IPAddress(bcast));
                }
            }
        }
        catch { }

        foreach (var target in targets)
        {
            try { await udp.SendAsync(payload, payload.Length, new IPEndPoint(target, port)).ConfigureAwait(false); }
            catch { }
        }

        var deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline && !ct.IsCancellationRequested)
        {
            var rem = (int)Math.Max(50, deadline - Environment.TickCount64);
            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            waitCts.CancelAfter(rem);
            try
            {
                var pkt = await udp.ReceiveAsync(waitCts.Token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(pkt.Buffer);
                var root = doc.RootElement;
                if (!root.TryGetProperty("type", out var tEl) || tEl.GetString() != "SYNO_SHARE_HERE") continue;
                var id = root.TryGetProperty("deviceId", out var idEl) ? idEl.GetString() : null;
                var name = root.TryGetProperty("deviceName", out var nEl) ? nEl.GetString() : null;
                var plat = root.TryGetProperty("platform", out var pEl) ? pEl.GetString() : "SynoConnect";
                int peerPort = root.TryGetProperty("port", out var portEl) ? portEl.GetInt32() : DefaultPort;
                if (string.IsNullOrWhiteSpace(id) || id == selfId) continue;
                var ownerReply = root.TryGetProperty("ownerReply", out var orEl) ? orEl.GetString() : null;
                string? matchedTok = null;
                if (!string.IsNullOrWhiteSpace(ownerReply))
                {
                    foreach (var tok in validTokens)
                    {
                        var expected = ComputeOwnerProof(tok, "HERE", id, nonce);
                        if (CryptographicOperations.FixedTimeEquals(
                                Encoding.ASCII.GetBytes(expected),
                                Encoding.ASCII.GetBytes(ownerReply.ToLowerInvariant())))
                        {
                            matchedTok = tok;
                            break;
                        }
                    }
                }
                var ip = pkt.RemoteEndPoint.Address.IsIPv4MappedToIPv6
                    ? pkt.RemoteEndPoint.Address.MapToIPv4().ToString()
                    : pkt.RemoteEndPoint.Address.ToString();
                peers[id] = new SynoSharePeer(
                    id, name ?? ip, plat ?? "SynoConnect", ip, peerPort,
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                    IsOwnDevice: matchedTok is not null,
                    MatchedOwnerToken: matchedTok);
            }
            catch { break; }
        }
        return peers.Values.ToList();
    }

    public static async Task<(bool Ok, string Message)> SendFileAsync(
        string targetIp,
        int targetPort,
        string senderId,
        string senderName,
        string filePath,
        CancellationToken ct = default,
        string? ownerToken = null)
    {
        var fi = new FileInfo(filePath);
        if (!fi.Exists) return (false, "文件不存在");
        string sha256;
        await using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, useAsync: true))
        {
            sha256 = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false)).ToLowerInvariant();
        }

        using var client = new TcpClient { NoDelay = true };
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(TimeSpan.FromSeconds(5));
        await client.ConnectAsync(targetIp, targetPort, connectCts.Token).ConfigureAwait(false);
        using var stream = client.GetStream();

        var ownerProof = !string.IsNullOrWhiteSpace(ownerToken)
            ? ComputeOwnerProof(ownerToken, "OFFER", senderId, sha256)
            : null;
        var offer = new SynoShareOffer(senderId, senderName, "Windows", fi.Name, fi.Length, sha256, "", ownerProof);
        await WriteFrameJsonAsync(stream, offer, ct).ConfigureAwait(false);

        using var confirmCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        confirmCts.CancelAfter(TimeSpan.FromSeconds(35));
        var replyJson = await ReadFrameStringAsync(stream, 16 * 1024, confirmCts.Token).ConfigureAwait(false);
        var reply = JsonSerializer.Deserialize<SynoShareOfferReply>(replyJson, JsonOpts);
        if (reply is null || !reply.Accepted)
            return (false, reply?.Reason ?? "对方未接受文件");

        var buf = new byte[64 * 1024];
        await using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, useAsync: true))
        {
            while (true)
            {
                int n = await fs.ReadAsync(buf, ct).ConfigureAwait(false);
                if (n <= 0) break;
                await stream.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
            }
        }
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var finJson = await ReadFrameStringAsync(stream, 16 * 1024, ct).ConfigureAwait(false);
        var fin = JsonSerializer.Deserialize<SynoShareFinishReply>(finJson, JsonOpts);
        return fin is { Saved: true }
            ? (true, $"已发送 {fi.Name}")
            : (false, fin?.Message ?? "对方保存失败");
    }

    static async Task<string> ReadFrameStringAsync(NetworkStream stream, int maxLen, CancellationToken ct)
    {
        var lenBuf = new byte[4];
        await ReadExactAsync(stream, lenBuf, ct).ConfigureAwait(false);
        int len = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
        if (len <= 0 || len > maxLen) throw new InvalidDataException($"帧长度非法: {len}");
        var data = new byte[len];
        await ReadExactAsync(stream, data, ct).ConfigureAwait(false);
        return Encoding.UTF8.GetString(data);
    }

    static async Task WriteFrameJsonAsync<T>(NetworkStream stream, T obj, CancellationToken ct)
    {
        var json = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj, JsonOpts));
        var frame = new byte[4 + json.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(0, 4), json.Length);
        json.CopyTo(frame, 4);
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    static async Task ReadExactAsync(NetworkStream stream, byte[] buf, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buf.Length)
        {
            int n = await stream.ReadAsync(buf.AsMemory(offset, buf.Length - offset), ct).ConfigureAwait(false);
            if (n <= 0) throw new EndOfStreamException("连接已断开");
            offset += n;
        }
    }

    static string SanitizeFileName(string name)
    {
        var baseName = Path.GetFileName(name);
        foreach (var ch in Path.GetInvalidFileNameChars())
            baseName = baseName.Replace(ch, '_');
        return string.IsNullOrWhiteSpace(baseName) ? "shared_file.bin" : baseName;
    }

    static string UniqueDestPath(string dir, string fileName)
    {
        var candidate = Path.Combine(dir, fileName);
        if (!File.Exists(candidate)) return candidate;
        var stem = Path.GetFileNameWithoutExtension(fileName);
        var ext = Path.GetExtension(fileName);
        for (int i = 1; i < 1000; i++)
        {
            var next = Path.Combine(dir, $"{stem} ({i}){ext}");
            if (!File.Exists(next)) return next;
        }
        return Path.Combine(dir, $"{stem}_{Guid.NewGuid():N}{ext}");
    }

    static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
        }
        try { _cts.Cancel(); } catch { }
        try { _tcp?.Stop(); } catch { }
        try { _udp?.Dispose(); } catch { }
        try { _tcpTask?.Wait(300); } catch { }
        try { _udpTask?.Wait(300); } catch { }
        _cts.Dispose();
    }
}
