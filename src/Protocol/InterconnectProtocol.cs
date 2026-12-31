using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BtProximity.Protocol;

public enum InterconnectOp : byte
{
    SendFile = 1,
    PushNotification = 2,
    MediaControl = 3,
    OpenUrl = 4,
    PollPcInbox = 5,
    DownloadPcFile = 6,
    CheckAppUpdate = 7,
    DownloadAppUpdate = 8,
    MirrorStream = 9,
    SendFileStart = 10,
    SendFileChunk = 11,
    SendFileFinish = 12,
    CallState = 13,
    FindPc = 14,
    DeviceStatus = 15,
    ClipboardImage = 16,
    RemoteInput = 17,
    AckPcFileSaved = 18,
    PhoneUnbound = 19,
    RequestWifiDirect = 20,
}

public enum InterconnectStatus : byte
{
    Ok = 0,
    NoData = 1,
    Rejected = 2,
}

public enum MediaAction : byte
{
    PlayPause = 1,
    Next = 2,
    Previous = 3,
    VolumeUp = 4,
    VolumeDown = 5,
    VolumeMute = 6,
}

public sealed record PhoneNotificationItem(
    string PackageName,
    string AppName,
    string Title,
    string Text,
    long TimestampMs,
    string? NotifKey = null,
    string? DeviceName = null);

public sealed record PcInboxItem(
    long Seq,
    string Kind, // "url" | "ring" | "file"
    string? Url,
    string? FileId,
    string? FileName,
    long FileSize,
    string? TargetIp = null);

public sealed record InterconnectRequest(
    InterconnectOp Op,
    string? JsonMeta,
    byte[]? BinaryPayload,
    string? RemoteIp = null);

public sealed record InterconnectResponse(
    InterconnectStatus Status,
    string? JsonMeta,
    byte[]? BinaryPayload);

public sealed record StreamFileStartMeta(
    string FileId,
    string FileName,
    long FileSize);

public sealed record StreamFileChunkMeta(
    string FileId,
    long Offset);

public sealed record StreamFileFinishMeta(
    string FileId,
    string? Sha256);

public sealed record AckPcFileSavedMeta(
    string FileId,
    bool Ok,
    string? SavedName = null,
    string? Error = null,
    string? DeviceName = null);

public sealed record DownloadFileChunkMeta(
    string FileId,
    long Offset = 0,
    int MaxBytes = InterconnectProtocol.MaxChunkBytes);

public sealed record DownloadFileChunkResponseMeta(
    string FileName,
    long FileSize,
    long Offset,
    bool Eof);

public sealed record CallStateMeta(
    string State, // "ringing" | "offhook" | "idle"
    string? Caller = null);

public sealed record DeviceStatusMeta(
    int BatteryPct,
    bool IsCharging,
    string? WifiSsid = null,
    string? DeviceName = null,
    bool? Bluetooth6Supported = null,
    bool? WifiAwareSupported = null,
    string? BluetoothVersion = null,
    string? ShareOwnerToken = null);

public sealed record ClipboardImageMeta(
    string? FileName = null,
    int Width = 0,
    int Height = 0);

public sealed record RemoteInputMeta(
    string Kind, // "move" | "click" | "scroll" | "action"
    int Dx = 0,
    int Dy = 0,
    int Delta = 0,
    string? Button = null, // "left" | "right" | "middle"
    string? Action = null); // "vol_up" | "vol_down" | "vol_mute" | "play_pause" | "next" | "prev" | "lock" | "screenshot" | "task_mgr"

/// <summary>
/// SynoConnect 设备互联加密协议（TCP 47824）：
/// 复用配对密钥通过 HMAC-SHA256 派生一次性 AES-256-GCM 会话密钥，
/// 支持手机 ↔ 电脑文件互传、手机通知镜像、跨设备网页秒开、媒体音量控制与查找手机。
/// </summary>
public static class InterconnectProtocol
{
    public const int DefaultPort = 47824;
    public const byte Version = 1;
    public const int ChallengeLen = ChallengeProtocol.ChallengeLen; // 25
    public const int MacLen = 32;
    public const int ServerHelloLen = ChallengeLen + MacLen; // 57
    public const int IvLen = 12;
    public const int TagLen = 16;
    public const int MaxPayloadBytes = 32 * 1024 * 1024; // 单次非流式传输上限 32 MB
    public const int MaxChunkBytes = 1024 * 1024; // 流式分片大小 1 MiB
    public const long MaxStreamFileBytes = 2L * 1024 * 1024 * 1024; // 流式大文件上限 2 GiB

    static readonly byte[] ServerLabel = Encoding.ASCII.GetBytes("BTP1-XCON-SRV");
    static readonly byte[] EncLabel = Encoding.ASCII.GetBytes("BTP1-XCON-ENC");
    static readonly byte[] ReqMacLabel = Encoding.ASCII.GetBytes("BTP1-XCON-MAC");
    static readonly byte[] RspMacLabel = Encoding.ASCII.GetBytes("BTP1-XCON-RSP");
    static readonly byte[] UdpEncLabel = Encoding.ASCII.GetBytes("BTP1-UDP-ENC");
    static readonly byte[] UdpMagic = Encoding.ASCII.GetBytes("BTPU");
    public const int UdpMovePacketLen = 4 + ChallengeProtocol.PcIdLen + IvLen + 9 + TagLen; // 57

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static byte[] ComputeServerHelloMac(byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge)
    {
        ValidateKeyAndIds(key, pcId, challenge);
        var msg = new byte[ServerLabel.Length + ChallengeProtocol.PcIdLen + ChallengeLen];
        ServerLabel.CopyTo(msg, 0);
        pcId.CopyTo(msg, ServerLabel.Length);
        challenge.CopyTo(msg.AsSpan(ServerLabel.Length + ChallengeProtocol.PcIdLen, ChallengeLen));
        return HMACSHA256.HashData(key, msg);
    }

    public static byte[] DeriveSessionKey(byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge)
    {
        ValidateKeyAndIds(key, pcId, challenge);
        var msg = new byte[EncLabel.Length + ChallengeProtocol.PcIdLen + ChallengeLen];
        EncLabel.CopyTo(msg, 0);
        pcId.CopyTo(msg, EncLabel.Length);
        challenge.CopyTo(msg.AsSpan(EncLabel.Length + ChallengeProtocol.PcIdLen, ChallengeLen));
        return HMACSHA256.HashData(key, msg);
    }

    public static byte[] ComputeFrameMac(
        byte[] label,
        byte[] key,
        byte[] pcId,
        ReadOnlySpan<byte> challenge,
        byte code,
        ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> cipherAndTag)
    {
        ValidateKeyAndIds(key, pcId, challenge);
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        hmac.AppendData(label);
        hmac.AppendData(pcId);
        hmac.AppendData(challenge);
        Span<byte> hdr = stackalloc byte[1 + IvLen + 4];
        hdr[0] = code;
        iv.CopyTo(hdr.Slice(1, IvLen));
        BinaryPrimitives.WriteInt32BigEndian(hdr.Slice(1 + IvLen, 4), cipherAndTag.Length);
        hmac.AppendData(hdr);
        hmac.AppendData(cipherAndTag);
        return hmac.GetHashAndReset();
    }

    public static byte[] ComputeRequestMac(
        byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge, byte op, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> cipherAndTag) =>
        ComputeFrameMac(ReqMacLabel, key, pcId, challenge, op, iv, cipherAndTag);

    public static byte[] ComputeResponseMac(
        byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge, byte status, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> cipherAndTag) =>
        ComputeFrameMac(RspMacLabel, key, pcId, challenge, status, iv, cipherAndTag);

    public static byte[] DeriveUdpKey(byte[] key, byte[] pcId)
    {
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        var msg = new byte[UdpEncLabel.Length + ChallengeProtocol.PcIdLen];
        UdpEncLabel.CopyTo(msg, 0);
        pcId.CopyTo(msg, UdpEncLabel.Length);
        return HMACSHA256.HashData(key, msg);
    }

    public static byte[] EncryptUdpRemoteMove(byte[] key, byte[] pcId, uint sessionId, long seq, int dx, int dy)
    {
        var udpKey = DeriveUdpKey(key, pcId);
        try
        {
            var packet = new byte[UdpMovePacketLen];
            UdpMagic.CopyTo(packet, 0);
            pcId.CopyTo(packet, 4);
            var ivSpan = packet.AsSpan(4 + ChallengeProtocol.PcIdLen, IvLen);
            BinaryPrimitives.WriteUInt32BigEndian(ivSpan.Slice(0, 4), sessionId);
            BinaryPrimitives.WriteInt64BigEndian(ivSpan.Slice(4, 8), seq);

            Span<byte> plain = stackalloc byte[9];
            plain[0] = (byte)InterconnectOp.RemoteInput;
            BinaryPrimitives.WriteInt32BigEndian(plain.Slice(1, 4), dx);
            BinaryPrimitives.WriteInt32BigEndian(plain.Slice(5, 4), dy);

            var cipherOffset = 4 + ChallengeProtocol.PcIdLen + IvLen;
            var aad = packet.AsSpan(0, cipherOffset);
            using var aes = new AesGcm(udpKey, TagLen);
            aes.Encrypt(ivSpan, plain, packet.AsSpan(cipherOffset, 9), packet.AsSpan(cipherOffset + 9, TagLen), aad);
            return packet;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(udpKey);
        }
    }

    public static bool TryDecryptUdpRemoteMoveWithDerivedKey(
        byte[] udpKey,
        byte[] pcId,
        ReadOnlySpan<byte> datagram,
        out uint sessionId,
        out long seq,
        out int dx,
        out int dy)
    {
        sessionId = 0;
        seq = 0;
        dx = 0;
        dy = 0;
        if (datagram.Length != UdpMovePacketLen) return false;
        if (!datagram.Slice(0, 4).SequenceEqual(UdpMagic)) return false;
        if (!CryptographicOperations.FixedTimeEquals(datagram.Slice(4, ChallengeProtocol.PcIdLen), pcId)) return false;

        var ivSpan = datagram.Slice(4 + ChallengeProtocol.PcIdLen, IvLen);
        var cipherOffset = 4 + ChallengeProtocol.PcIdLen + IvLen;
        var aad = datagram.Slice(0, cipherOffset);
        try
        {
            Span<byte> plain = stackalloc byte[9];
            using var aes = new AesGcm(udpKey, TagLen);
            aes.Decrypt(ivSpan, datagram.Slice(cipherOffset, 9), datagram.Slice(cipherOffset + 9, TagLen), plain, aad);
            if (plain[0] != (byte)InterconnectOp.RemoteInput) return false;
            sessionId = BinaryPrimitives.ReadUInt32BigEndian(ivSpan.Slice(0, 4));
            seq = BinaryPrimitives.ReadInt64BigEndian(ivSpan.Slice(4, 8));
            dx = BinaryPrimitives.ReadInt32BigEndian(plain.Slice(1, 4));
            dy = BinaryPrimitives.ReadInt32BigEndian(plain.Slice(5, 4));
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static bool TryDecryptUdpRemoteMove(
        byte[] key,
        byte[] pcId,
        ReadOnlySpan<byte> datagram,
        out uint sessionId,
        out long seq,
        out int dx,
        out int dy)
    {
        var udpKey = DeriveUdpKey(key, pcId);
        try
        {
            return TryDecryptUdpRemoteMoveWithDerivedKey(udpKey, pcId, datagram, out sessionId, out seq, out dx, out dy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(udpKey);
        }
    }

    /// <summary>打包明文帧: metaLen(4B BE) | metaUtf8 | binaryPayload</summary>
    public static (byte[] Iv, byte[] CipherAndTag) EncryptEnvelope(byte[] sessionKey, string? jsonMeta, byte[]? binaryPayload)
    {
        var metaBytes = string.IsNullOrEmpty(jsonMeta) ? [] : Encoding.UTF8.GetBytes(jsonMeta);
        var binLen = binaryPayload?.Length ?? 0;
        long totalPlainLong = 4L + metaBytes.Length + binLen;
        if (totalPlainLong > MaxPayloadBytes)
            throw new ArgumentException($"传输数据过大({totalPlainLong} > {MaxPayloadBytes})");
        var totalPlain = (int)totalPlainLong;

        var plain = new byte[totalPlain];
        try
        {
            BinaryPrimitives.WriteInt32BigEndian(plain.AsSpan(0, 4), metaBytes.Length);
            metaBytes.CopyTo(plain.AsSpan(4));
            if (binLen > 0) binaryPayload!.CopyTo(plain.AsSpan(4 + metaBytes.Length));

            var iv = RandomNumberGenerator.GetBytes(IvLen);
            var cipherAndTag = new byte[totalPlain + TagLen];
            using var aes = new AesGcm(sessionKey, TagLen);
            aes.Encrypt(iv, plain, cipherAndTag.AsSpan(0, totalPlain), cipherAndTag.AsSpan(totalPlain, TagLen));
            return (iv, cipherAndTag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            if (metaBytes.Length > 0) CryptographicOperations.ZeroMemory(metaBytes);
        }
    }

    public static (string? JsonMeta, byte[]? BinaryPayload) DecryptEnvelope(
        byte[] sessionKey, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> cipherAndTag)
    {
        if (cipherAndTag.Length < TagLen + 4)
            throw new CryptographicException("密文长度不足");
        var plainLen = cipherAndTag.Length - TagLen;
        if (plainLen > MaxPayloadBytes)
            throw new CryptographicException("密文超过最大长度");

        var plain = new byte[plainLen];
        try
        {
            using var aes = new AesGcm(sessionKey, TagLen);
            aes.Decrypt(iv, cipherAndTag[..plainLen], cipherAndTag[plainLen..], plain);

            var metaLen = BinaryPrimitives.ReadInt32BigEndian(plain.AsSpan(0, 4));
            if (metaLen < 0 || metaLen > plainLen - 4)
                throw new CryptographicException("元数据长度非法");

            string? meta = metaLen > 0 ? Encoding.UTF8.GetString(plain, 4, metaLen) : null;
            var binLen = plainLen - 4 - metaLen;
            byte[]? bin = binLen > 0 ? plain.AsSpan(4 + metaLen, binLen).ToArray() : null;
            return (meta, bin);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    static void ValidateKeyAndIds(byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (challenge.Length != ChallengeLen)
            throw new ArgumentException($"challenge 必须为 {ChallengeLen} 字节", nameof(challenge));
    }
}

public sealed class InterconnectServer : IDisposable
{
    const int MaxConcurrentConnections = 6;
    const int MaxSmallOpPayloadBytes = 64 * 1024;
    const int LargePayloadThresholdBytes = 64 * 1024;
    static readonly TimeSpan SmallRequestTimeout = TimeSpan.FromSeconds(8);
    static readonly TimeSpan FileUploadTimeout = TimeSpan.FromSeconds(30);
    static readonly TimeSpan ChunkIdleTimeout = TimeSpan.FromSeconds(5);

    readonly byte[] _key;
    readonly byte[] _pcId;
    readonly Func<InterconnectRequest, InterconnectResponse> _handler;
    readonly Func<NetworkStream, byte[], CancellationToken, Task>? _mirrorHandler;
    readonly Action<int, int>? _onUdpMove;
    readonly Action<string>? _onLog;
    readonly byte[] _udpKey;
    readonly TcpListener _listener;
    readonly int _configuredPort;
    readonly object _gate = new();
    readonly CancellationTokenSource _cts = new();
    readonly SemaphoreSlim _permits = new(MaxConcurrentConnections, MaxConcurrentConnections);
    readonly SemaphoreSlim _largePayloadPermit = new(1, 1);
    readonly SemaphoreSlim _mirrorPermit = new(2, 2);
    readonly object _udpSeqGate = new();
    readonly Dictionary<uint, long> _udpLastSeq = new();
    UdpClient? _udpListener;
    Task? _acceptTask;
    Task? _udpTask;
    bool _started;
    bool _disposed;
    int _activeRefs = 1; // 1 = 实例自身持有; Dispose 与活动连接全部退出后释放同步原语

    public int Port => _listener.LocalEndpoint is IPEndPoint ep && ep.Port != 0 ? ep.Port : _configuredPort;

    public InterconnectServer(
        byte[] key,
        byte[] pcId,
        Func<InterconnectRequest, InterconnectResponse> handler,
        int port = InterconnectProtocol.DefaultPort,
        Action<string>? onLog = null,
        Func<NetworkStream, byte[], CancellationToken, Task>? mirrorHandler = null,
        Action<int, int>? onUdpMove = null)
    {
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));

        _key = (byte[])key.Clone();
        _pcId = (byte[])pcId.Clone();
        _udpKey = InterconnectProtocol.DeriveUdpKey(_key, _pcId);
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _mirrorHandler = mirrorHandler;
        _onUdpMove = onUdpMove;
        _onLog = onLog;
        _configuredPort = port;
        _listener = new TcpListener(IPAddress.Any, port);
    }

    public void Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_started) return;
            _listener.Start(backlog: MaxConcurrentConnections * 2);
            _started = true;
            _acceptTask = Task.Run(AcceptLoopAsync);
            try
            {
                _udpListener = new UdpClient(Port);
                _udpTask = Task.Run(UdpLoopAsync);
            }
            catch (Exception e)
            {
                _onLog?.Invoke($"设备互联 UDP 触摸板通道启动失败(将使用 TCP 回退): {e.Message}");
            }
        }
    }

    bool TryEnterRef()
    {
        while (true)
        {
            int cur = Volatile.Read(ref _activeRefs);
            if (cur == 0) return false;
            if (Interlocked.CompareExchange(ref _activeRefs, cur + 1, cur) == cur)
                return true;
        }
    }

    void ExitRef()
    {
        if (Interlocked.Decrement(ref _activeRefs) == 0)
        {
            _cts.Dispose();
            _permits.Dispose();
            _largePayloadPermit.Dispose();
            _mirrorPermit.Dispose();
        }
    }

    bool TryCopyKey(out byte[]? keyCopy)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                keyCopy = null;
                return false;
            }
            keyCopy = (byte[])_key.Clone();
            return true;
        }
    }

    async Task UdpLoopAsync()
    {
        var udp = _udpListener;
        if (udp is null) return;
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult pkt;
            try
            {
                pkt = await udp.ReceiveAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                continue;
            }

            if (_disposed) continue;
            bool valid = InterconnectProtocol.TryDecryptUdpRemoteMoveWithDerivedKey(_udpKey, _pcId, pkt.Buffer, out var sessionId, out var seq, out var dx, out var dy);
            if (!valid || seq <= 0) continue;

            lock (_udpSeqGate)
            {
                if (_udpLastSeq.TryGetValue(sessionId, out var prev) && seq <= prev)
                    continue;
                if (_udpLastSeq.Count >= 16 && !_udpLastSeq.ContainsKey(sessionId))
                    _udpLastSeq.Clear();
                _udpLastSeq[sessionId] = seq;
            }

            try
            {
                if (_onUdpMove is not null)
                {
                    _onUdpMove(dx, dy);
                }
                else
                {
                    var remoteIp = pkt.RemoteEndPoint.Address.IsIPv4MappedToIPv6
                        ? pkt.RemoteEndPoint.Address.MapToIPv4().ToString()
                        : pkt.RemoteEndPoint.Address.ToString();
                    var meta = JsonSerializer.Serialize(new RemoteInputMeta("move", dx, dy, 0, null, null), InterconnectProtocol.JsonOptions);
                    _handler(new InterconnectRequest(InterconnectOp.RemoteInput, meta, null, remoteIp));
                }
            }
            catch { }
        }
    }

    async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (_cts.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                _onLog?.Invoke($"设备互联监听异常: {e.Message}");
                try { await Task.Delay(300, _cts.Token).ConfigureAwait(false); } catch { break; }
                continue;
            }

            if (!TryEnterRef())
            {
                try { client.Dispose(); } catch { }
                break;
            }

            if (!_permits.Wait(0))
            {
                try { client.Dispose(); } catch { }
                ExitRef();
                continue;
            }

            _ = Task.Run(() => HandleClientAsync(client));
        }
    }

    static async Task<byte[]> ReadPayloadChunkedAsync(NetworkStream stream, int length, TimeSpan chunkIdleTimeout, CancellationToken ct)
    {
        if (length == 0) return [];
        var chunkSize = Math.Min(length, 16 * 1024);
        using var ms = new MemoryStream(chunkSize);
        var buf = ArrayPool<byte>.Shared.Rent(chunkSize);
        try
        {
            int remaining = length;
            while (remaining > 0)
            {
                using var chunkCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                chunkCts.CancelAfter(chunkIdleTimeout);
                int toRead = Math.Min(buf.Length, remaining);
                int n;
                try
                {
                    n = await stream.ReadAsync(buf.AsMemory(0, toRead), chunkCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new TimeoutException("读取请求体分块超时");
                }
                if (n == 0)
                    throw new EndOfStreamException($"对端提前关闭连接(已读 {length - remaining}/{length} 字节)");
                ms.Write(buf, 0, n);
                remaining -= n;
            }
            return ms.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf, clearArray: true);
        }
    }

    async Task HandleClientAsync(TcpClient client)
    {
        bool permitReleased = false;
        bool largePermitHeld = false;
        bool mirrorPermitHeld = false;
        byte[]? sessionKey = null;
        var outerCt = _cts.Token;
        try
        {
            using (client)
            {
                client.NoDelay = true;
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
                linked.CancelAfter(SmallRequestTimeout);
                var ct = linked.Token;

                try
                {
                    using var stream = client.GetStream();
                    var issuedAt = DateTimeOffset.UtcNow;
                    var challengeBytes = new byte[InterconnectProtocol.ChallengeLen];
                    challengeBytes[0] = InterconnectProtocol.Version;
                    RandomNumberGenerator.Fill(challengeBytes.AsSpan(1, ChallengeProtocol.NonceLen));
                    BinaryPrimitives.WriteInt64BigEndian(challengeBytes.AsSpan(17, 8), issuedAt.ToUnixTimeMilliseconds());

                    byte[] serverMac;
                    if (!TryCopyKey(out var helloKey) || helloKey is null) return;
                    try
                    {
                        serverMac = InterconnectProtocol.ComputeServerHelloMac(helloKey, _pcId, challengeBytes);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(helloKey);
                    }

                    var hello = new byte[InterconnectProtocol.ServerHelloLen];
                    challengeBytes.CopyTo(hello, 0);
                    serverMac.CopyTo(hello, InterconnectProtocol.ChallengeLen);
                    await stream.WriteAsync(hello, ct).ConfigureAwait(false);
                    await stream.FlushAsync(ct).ConfigureAwait(false);

                    // op(1) | iv(12) | cipherLen(4)
                    var reqHdr = new byte[1 + InterconnectProtocol.IvLen + 4];
                    await TcpChallengeProtocol.ReadExactlyAsync(stream, reqHdr, ct).ConfigureAwait(false);

                    var opByte = reqHdr[0];
                    if (!Enum.IsDefined(typeof(InterconnectOp), opByte))
                    {
                        _onLog?.Invoke($"设备互联拒绝非法指令: {opByte}");
                        return;
                    }
                    var op = (InterconnectOp)opByte;
                    var iv = reqHdr.AsSpan(1, InterconnectProtocol.IvLen).ToArray();
                    var cipherLen = BinaryPrimitives.ReadInt32BigEndian(reqHdr.AsSpan(1 + InterconnectProtocol.IvLen, 4));

                    int maxCipherLen = op switch
                    {
                        InterconnectOp.SendFile => InterconnectProtocol.MaxPayloadBytes + InterconnectProtocol.TagLen,
                        InterconnectOp.ClipboardImage => 16 * 1024 * 1024 + InterconnectProtocol.TagLen,
                        InterconnectOp.SendFileChunk => InterconnectProtocol.MaxChunkBytes + MaxSmallOpPayloadBytes + InterconnectProtocol.TagLen,
                        InterconnectOp.PushNotification => 128 * 1024 + InterconnectProtocol.TagLen,
                        _ => MaxSmallOpPayloadBytes + InterconnectProtocol.TagLen
                    };
                    if (cipherLen < 0 || cipherLen > maxCipherLen)
                    {
                        _onLog?.Invoke($"设备互联密文长度非法({op}): {cipherLen}");
                        return;
                    }

                    if (op is InterconnectOp.SendFile or InterconnectOp.ClipboardImage)
                    {
                        linked.CancelAfter(FileUploadTimeout);
                        if (cipherLen > LargePayloadThresholdBytes)
                        {
                            if (!_largePayloadPermit.Wait(0))
                            {
                                _onLog?.Invoke("设备互联拒绝并发大载荷传输（已有大载荷传输进行中）");
                                return;
                            }
                            largePermitHeld = true;
                        }
                    }
                    else if (op == InterconnectOp.SendFileChunk)
                    {
                        linked.CancelAfter(FileUploadTimeout);
                    }

                    var cipherAndTag = await ReadPayloadChunkedAsync(stream, cipherLen, ChunkIdleTimeout, ct).ConfigureAwait(false);
                    var reqMac = new byte[InterconnectProtocol.MacLen];
                    await TcpChallengeProtocol.ReadExactlyAsync(stream, reqMac, ct).ConfigureAwait(false);

                    if (Math.Abs((DateTimeOffset.UtcNow - issuedAt).TotalSeconds) > 30)
                    {
                        _onLog?.Invoke("设备互联挑战超时");
                        return;
                    }

                    if (!TryCopyKey(out var authKey) || authKey is null) return;
                    try
                    {
                        var expectedReqMac = InterconnectProtocol.ComputeRequestMac(authKey, _pcId, challengeBytes, opByte, iv, cipherAndTag);
                        if (!CryptographicOperations.FixedTimeEquals(expectedReqMac, reqMac))
                        {
                            _onLog?.Invoke("设备互联请求签名校验失败");
                            return;
                        }
                        sessionKey = InterconnectProtocol.DeriveSessionKey(authKey, _pcId, challengeBytes);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(authKey);
                    }

                    string? jsonMeta = null;
                    byte[]? binPayload = null;
                    if (cipherLen > 0)
                    {
                        (jsonMeta, binPayload) = InterconnectProtocol.DecryptEnvelope(sessionKey, iv, cipherAndTag);
                    }

                    var remoteIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address is { } addr
                        ? (addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4().ToString() : addr.ToString())
                        : null;

                    InterconnectResponse respObj;
                    if (op == InterconnectOp.MirrorStream)
                    {
                        if (_mirrorHandler is not null && _mirrorPermit.Wait(0))
                        {
                            mirrorPermitHeld = true;
                            respObj = new InterconnectResponse(InterconnectStatus.Ok, null, null);
                        }
                        else
                        {
                            respObj = new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                        }
                    }
                    else
                    {
                        if (op is InterconnectOp.DownloadPcFile or InterconnectOp.DownloadAppUpdate)
                            linked.CancelAfter(FileUploadTimeout);
                        respObj = _handler(new InterconnectRequest(op, jsonMeta, binPayload, remoteIp));
                    }

                    byte[] rspIv = new byte[InterconnectProtocol.IvLen];
                    byte[] rspCipher = [];
                    if (respObj.Status == InterconnectStatus.Ok &&
                        (!string.IsNullOrEmpty(respObj.JsonMeta) || (respObj.BinaryPayload?.Length ?? 0) > 0))
                    {
                        (rspIv, rspCipher) = InterconnectProtocol.EncryptEnvelope(sessionKey, respObj.JsonMeta, respObj.BinaryPayload);
                    }

                    byte[] rspMac;
                    if (!TryCopyKey(out var rspKey) || rspKey is null) return;
                    try
                    {
                        rspMac = InterconnectProtocol.ComputeResponseMac(
                            rspKey, _pcId, challengeBytes, (byte)respObj.Status, rspIv, rspCipher);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(rspKey);
                    }

                    var rsp = new byte[1 + InterconnectProtocol.IvLen + 4 + rspCipher.Length + InterconnectProtocol.MacLen];
                    var pos = 0;
                    rsp[pos++] = (byte)respObj.Status;
                    rspIv.CopyTo(rsp, pos); pos += InterconnectProtocol.IvLen;
                    BinaryPrimitives.WriteInt32BigEndian(rsp.AsSpan(pos, 4), rspCipher.Length); pos += 4;
                    rspCipher.CopyTo(rsp, pos); pos += rspCipher.Length;
                    rspMac.CopyTo(rsp, pos);

                    await stream.WriteAsync(rsp, ct).ConfigureAwait(false);
                    await stream.FlushAsync(ct).ConfigureAwait(false);

                    if (op == InterconnectOp.MirrorStream && respObj.Status == InterconnectStatus.Ok && _mirrorHandler is not null)
                    {
                        // 长连接投屏释放普通请求并发名额，避免挤占通知/剪贴板/文件请求；保留 _activeRefs 确保 Dispose 安全
                        _permits.Release();
                        permitReleased = true;
                        await _mirrorHandler(stream, sessionKey, outerCt).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (!outerCt.IsCancellationRequested)
                {
                    _onLog?.Invoke("设备互联客户端超时");
                }
                catch (TimeoutException)
                {
                    _onLog?.Invoke("设备互联客户端分块读取超时");
                }
                catch (OperationCanceledException) when (outerCt.IsCancellationRequested)
                {
                }
                catch (Exception e)
                {
                    _onLog?.Invoke($"设备互联处理异常: {e.GetType().Name}: {e.Message}");
                }
            }
        }
        finally
        {
            if (sessionKey is not null) CryptographicOperations.ZeroMemory(sessionKey);
            if (largePermitHeld) _largePayloadPermit.Release();
            if (mirrorPermitHeld) _mirrorPermit.Release();
            if (!permitReleased) _permits.Release();
            ExitRef();
        }
    }

    public void Dispose()
    {
        Task? loop;
        Task? udpLoop;
        UdpClient? udp;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_key);
            CryptographicOperations.ZeroMemory(_udpKey);
            loop = _acceptTask;
            udpLoop = _udpTask;
            udp = _udpListener;
            _udpListener = null;
        }
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        try { udp?.Dispose(); } catch { }
        try { loop?.Wait(TimeSpan.FromSeconds(1)); } catch { }
        try { udpLoop?.Wait(TimeSpan.FromMilliseconds(500)); } catch { }
        ExitRef();
    }
}
