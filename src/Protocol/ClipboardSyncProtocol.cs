using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace BtProximity.Protocol;

public enum ClipboardSyncOp : byte
{
    /// <summary>手机推送文本到电脑，并同时拉取电脑端最新剪贴板（若比手机已见序列号更新）。</summary>
    PushAndPull = 1,
    /// <summary>仅从电脑拉取最新剪贴板（用于手机后台无法读取本机剪贴板时）。</summary>
    PullOnly = 2,
}

public enum ClipboardSyncStatus : byte
{
    Ok = 0,
    NoChange = 1,
    Rejected = 2,
    Error = 3,
    Pending = 4,
}

public sealed record ClipboardSyncResult(
    bool Ok,
    bool HasRemoteText,
    string? RemoteText,
    long PcSeq,
    string? Error);

/// <summary>
/// 双向加密局域网剪贴板同步协议（默认 TCP 47823）：
/// 1. 服务端发送 57B ServerHello: challenge(25B) | serverMac(32B)
/// 2. 双方用 HMAC-SHA256(key, "BTP1-CLIP-ENC" | pcId(16) | challenge(25)) 派生一次性 AES-256-GCM 会话密钥
///    （无需从 Android Keystore 导出原始密钥）。
/// 3. 客户端发送 op(1) | lastSeenPcSeq(8 BE) | iv(12) | cipherLen(4 BE) | cipher+tag | reqMac(32)
/// 4. 服务端返回 status(1) | pcSeq(8 BE) | iv(12) | cipherLen(4 BE) | cipher+tag | respMac(32)
/// </summary>
public static class ClipboardSyncProtocol
{
    public const int DefaultPort = 47823;
    public const byte Version = 1;
    public const int ChallengeLen = ChallengeProtocol.ChallengeLen; // 25
    public const int MacLen = 32;
    public const int ServerHelloLen = ChallengeLen + MacLen; // 57
    public const int IvLen = 12;
    public const int TagLen = 16;
    public const int MaxTextBytes = 256 * 1024; // 256 KB UTF-8

    static readonly byte[] ServerLabel = Encoding.ASCII.GetBytes("BTP1-CLIP-SRV");
    static readonly byte[] EncLabel = Encoding.ASCII.GetBytes("BTP1-CLIP-ENC");
    static readonly byte[] ReqMacLabel = Encoding.ASCII.GetBytes("BTP1-CLIP-MAC");
    static readonly byte[] RspMacLabel = Encoding.ASCII.GetBytes("BTP1-CLIP-RSP");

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

    public static byte[] ComputeRequestMac(
        byte[] key,
        byte[] pcId,
        ReadOnlySpan<byte> challenge,
        byte op,
        long lastSeenPcSeq,
        ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> cipherAndTag)
    {
        ValidateKeyAndIds(key, pcId, challenge);
        var msg = new byte[ReqMacLabel.Length + ChallengeProtocol.PcIdLen + ChallengeLen + 1 + 8 + IvLen + 4 + cipherAndTag.Length];
        var pos = 0;
        ReqMacLabel.CopyTo(msg, pos); pos += ReqMacLabel.Length;
        pcId.CopyTo(msg, pos); pos += ChallengeProtocol.PcIdLen;
        challenge.CopyTo(msg.AsSpan(pos, ChallengeLen)); pos += ChallengeLen;
        msg[pos++] = op;
        BinaryPrimitives.WriteInt64BigEndian(msg.AsSpan(pos, 8), lastSeenPcSeq); pos += 8;
        iv.CopyTo(msg.AsSpan(pos, IvLen)); pos += IvLen;
        BinaryPrimitives.WriteInt32BigEndian(msg.AsSpan(pos, 4), cipherAndTag.Length); pos += 4;
        cipherAndTag.CopyTo(msg.AsSpan(pos));
        return HMACSHA256.HashData(key, msg);
    }

    public static byte[] ComputeResponseMac(
        byte[] key,
        byte[] pcId,
        ReadOnlySpan<byte> challenge,
        byte status,
        long pcSeq,
        ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> cipherAndTag)
    {
        ValidateKeyAndIds(key, pcId, challenge);
        var msg = new byte[RspMacLabel.Length + ChallengeProtocol.PcIdLen + ChallengeLen + 1 + 8 + IvLen + 4 + cipherAndTag.Length];
        var pos = 0;
        RspMacLabel.CopyTo(msg, pos); pos += RspMacLabel.Length;
        pcId.CopyTo(msg, pos); pos += ChallengeProtocol.PcIdLen;
        challenge.CopyTo(msg.AsSpan(pos, ChallengeLen)); pos += ChallengeLen;
        msg[pos++] = status;
        BinaryPrimitives.WriteInt64BigEndian(msg.AsSpan(pos, 8), pcSeq); pos += 8;
        iv.CopyTo(msg.AsSpan(pos, IvLen)); pos += IvLen;
        BinaryPrimitives.WriteInt32BigEndian(msg.AsSpan(pos, 4), cipherAndTag.Length); pos += 4;
        cipherAndTag.CopyTo(msg.AsSpan(pos));
        return HMACSHA256.HashData(key, msg);
    }

    public static (byte[] Iv, byte[] CipherAndTag) EncryptUtf8(byte[] sessionKey, string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (Encoding.UTF8.GetByteCount(text) > MaxTextBytes)
            throw new ArgumentException($"剪贴板文本过大(> {MaxTextBytes})");

        var plain = Encoding.UTF8.GetBytes(text);
        try
        {
            var iv = RandomNumberGenerator.GetBytes(IvLen);
            var cipherAndTag = new byte[plain.Length + TagLen];
            using var aes = new AesGcm(sessionKey, TagLen);
            aes.Encrypt(
                iv,
                plain,
                cipherAndTag.AsSpan(0, plain.Length),
                cipherAndTag.AsSpan(plain.Length, TagLen));
            return (iv, cipherAndTag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static string DecryptUtf8(byte[] sessionKey, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> cipherAndTag)
    {
        if (cipherAndTag.Length < TagLen)
            throw new CryptographicException("密文长度不足");
        var plainLen = cipherAndTag.Length - TagLen;
        if (plainLen > MaxTextBytes)
            throw new CryptographicException("密文超过最大长度");
        var plain = new byte[plainLen];
        try
        {
            using var aes = new AesGcm(sessionKey, TagLen);
            aes.Decrypt(
                iv,
                cipherAndTag[..plainLen],
                cipherAndTag[plainLen..],
                plain);
            return Encoding.UTF8.GetString(plain);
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

public sealed class ClipboardSyncServer : IDisposable
{
    const int MaxConcurrentConnections = 6;
    static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(5);

    readonly byte[] _key;
    readonly byte[] _pcId;
    readonly Func<ClipboardSyncOp, string?, long, (ClipboardSyncStatus Status, long PcSeq, string? TextToSend)> _handler;
    readonly Action<string>? _onLog;
    readonly TcpListener _listener;
    readonly int _configuredPort;
    readonly object _gate = new();
    readonly CancellationTokenSource _cts = new();
    readonly SemaphoreSlim _permits = new(MaxConcurrentConnections, MaxConcurrentConnections);
    Task? _acceptTask;
    bool _started;
    bool _disposed;
    int _activeRefs = 1; // 1 = 实例自身持有; Dispose 与活动连接全部退出后释放同步原语

    public int Port => _listener.LocalEndpoint is IPEndPoint ep && ep.Port != 0 ? ep.Port : _configuredPort;

    public ClipboardSyncServer(
        byte[] key,
        byte[] pcId,
        Func<ClipboardSyncOp, string?, long, (ClipboardSyncStatus Status, long PcSeq, string? TextToSend)> handler,
        int port = ClipboardSyncProtocol.DefaultPort,
        Action<string>? onLog = null)
    {
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));

        _key = (byte[])key.Clone();
        _pcId = (byte[])pcId.Clone();
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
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
                _onLog?.Invoke($"剪贴板同步监听异常: {e.Message}");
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

    static async Task<byte[]> ReadPayloadChunkedAsync(NetworkStream stream, int length, CancellationToken ct)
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
                int toRead = Math.Min(buf.Length, remaining);
                int n = await stream.ReadAsync(buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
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
        byte[]? sessionKey = null;
        var outerCt = _cts.Token;
        try
        {
            using (client)
            {
                client.NoDelay = true;
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
                linked.CancelAfter(RequestTimeout);
                var ct = linked.Token;

                try
                {
                    using var stream = client.GetStream();
                    var issuedAt = DateTimeOffset.UtcNow;
                    var challengeBytes = new byte[ClipboardSyncProtocol.ChallengeLen];
                    challengeBytes[0] = ClipboardSyncProtocol.Version;
                    RandomNumberGenerator.Fill(challengeBytes.AsSpan(1, ChallengeProtocol.NonceLen));
                    BinaryPrimitives.WriteInt64BigEndian(challengeBytes.AsSpan(17, 8), issuedAt.ToUnixTimeMilliseconds());

                    byte[] serverMac;
                    if (!TryCopyKey(out var helloKey) || helloKey is null) return;
                    try
                    {
                        serverMac = ClipboardSyncProtocol.ComputeServerHelloMac(helloKey, _pcId, challengeBytes);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(helloKey);
                    }

                    var hello = new byte[ClipboardSyncProtocol.ServerHelloLen];
                    challengeBytes.CopyTo(hello, 0);
                    serverMac.CopyTo(hello, ClipboardSyncProtocol.ChallengeLen);
                    await stream.WriteAsync(hello, ct).ConfigureAwait(false);
                    await stream.FlushAsync(ct).ConfigureAwait(false);

                    // 读取 op(1) | lastSeenPcSeq(8) | iv(12) | cipherLen(4)
                    var reqHdr = new byte[1 + 8 + ClipboardSyncProtocol.IvLen + 4];
                    await TcpChallengeProtocol.ReadExactlyAsync(stream, reqHdr, ct).ConfigureAwait(false);

                    var opByte = reqHdr[0];
                    if (!Enum.IsDefined(typeof(ClipboardSyncOp), opByte))
                    {
                        _onLog?.Invoke($"剪贴板同步拒绝非法指令: {opByte}");
                        return;
                    }
                    var op = (ClipboardSyncOp)opByte;
                    var lastSeenPcSeq = BinaryPrimitives.ReadInt64BigEndian(reqHdr.AsSpan(1, 8));
                    var iv = reqHdr.AsSpan(9, ClipboardSyncProtocol.IvLen).ToArray();
                    var cipherLen = BinaryPrimitives.ReadInt32BigEndian(reqHdr.AsSpan(9 + ClipboardSyncProtocol.IvLen, 4));
                    if (cipherLen < 0 || cipherLen > ClipboardSyncProtocol.MaxTextBytes + ClipboardSyncProtocol.TagLen)
                    {
                        _onLog?.Invoke($"剪贴板同步密文长度非法: {cipherLen}");
                        return;
                    }

                    var cipherAndTag = await ReadPayloadChunkedAsync(stream, cipherLen, ct).ConfigureAwait(false);
                    var reqMac = new byte[ClipboardSyncProtocol.MacLen];
                    await TcpChallengeProtocol.ReadExactlyAsync(stream, reqMac, ct).ConfigureAwait(false);

                    // 校验挑战时间窗口与 HMAC（单连接一次性 challenge，不可跨连接重放）
                    if (Math.Abs((DateTimeOffset.UtcNow - issuedAt).TotalSeconds) > 10)
                    {
                        _onLog?.Invoke("剪贴板同步挑战已过期");
                        return;
                    }

                    if (!TryCopyKey(out var authKey) || authKey is null) return;
                    try
                    {
                        var expectedReqMac = ClipboardSyncProtocol.ComputeRequestMac(
                            authKey, _pcId, challengeBytes, opByte, lastSeenPcSeq, iv, cipherAndTag);
                        if (!CryptographicOperations.FixedTimeEquals(expectedReqMac, reqMac))
                        {
                            _onLog?.Invoke("剪贴板同步请求签名校验失败");
                            return;
                        }
                        sessionKey = ClipboardSyncProtocol.DeriveSessionKey(authKey, _pcId, challengeBytes);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(authKey);
                    }

                    string? incomingText = null;
                    if (op == ClipboardSyncOp.PushAndPull && cipherLen > 0)
                    {
                        incomingText = ClipboardSyncProtocol.DecryptUtf8(sessionKey, iv, cipherAndTag);
                    }

                    var (status, pcSeq, textToSend) = _handler(op, incomingText, lastSeenPcSeq);

                    byte[] respIv = new byte[ClipboardSyncProtocol.IvLen];
                    byte[] respCipher = [];
                    if (status == ClipboardSyncStatus.Ok && textToSend is not null)
                    {
                        if (Encoding.UTF8.GetByteCount(textToSend) > ClipboardSyncProtocol.MaxTextBytes)
                        {
                            _onLog?.Invoke($"剪贴板待发送文本超过上限({ClipboardSyncProtocol.MaxTextBytes}B)，跳过本次下发");
                            status = ClipboardSyncStatus.NoChange;
                        }
                        else
                        {
                            (respIv, respCipher) = ClipboardSyncProtocol.EncryptUtf8(sessionKey, textToSend);
                        }
                    }

                    byte[] respMac;
                    if (!TryCopyKey(out var rspKey) || rspKey is null) return;
                    try
                    {
                        respMac = ClipboardSyncProtocol.ComputeResponseMac(
                            rspKey, _pcId, challengeBytes, (byte)status, pcSeq, respIv, respCipher);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(rspKey);
                    }

                    var resp = new byte[1 + 8 + ClipboardSyncProtocol.IvLen + 4 + respCipher.Length + ClipboardSyncProtocol.MacLen];
                    var pos = 0;
                    resp[pos++] = (byte)status;
                    BinaryPrimitives.WriteInt64BigEndian(resp.AsSpan(pos, 8), pcSeq); pos += 8;
                    respIv.CopyTo(resp, pos); pos += ClipboardSyncProtocol.IvLen;
                    BinaryPrimitives.WriteInt32BigEndian(resp.AsSpan(pos, 4), respCipher.Length); pos += 4;
                    respCipher.CopyTo(resp, pos); pos += respCipher.Length;
                    respMac.CopyTo(resp, pos);

                    await stream.WriteAsync(resp, ct).ConfigureAwait(false);
                    await stream.FlushAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!outerCt.IsCancellationRequested)
                {
                    _onLog?.Invoke("剪贴板同步客户端超时");
                }
                catch (OperationCanceledException) when (outerCt.IsCancellationRequested)
                {
                }
                catch (Exception e)
                {
                    _onLog?.Invoke($"剪贴板同步处理异常: {e.GetType().Name}: {e.Message}");
                }
            }
        }
        finally
        {
            if (sessionKey is not null) CryptographicOperations.ZeroMemory(sessionKey);
            _permits.Release();
            ExitRef();
        }
    }

    public void Dispose()
    {
        Task? loop;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_key);
            loop = _acceptTask;
        }
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        try { loop?.Wait(TimeSpan.FromSeconds(1)); } catch { }
        ExitRef();
    }
}
