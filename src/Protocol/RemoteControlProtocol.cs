using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BtProximity.Protocol;

public enum RemoteCommand : byte
{
    Status = 1,
    LockNow = 2,
    KeepAlive15m = 3,
    UnlockOnce = 4,
    LowBatteryPause = 5,
    LowBatteryResume = 6,
    RequestWifiDirect = 7
}

public sealed record RemoteStatusSnapshot(
    string State,
    bool Locked,
    string Source,
    int? Rssi,
    int KeepAliveSeconds,
    bool Ok,
    string? Message,
    bool LowBatteryPaused = false);

/// <summary>
/// 双向 HMAC-SHA256 认证的 PC 远程控制协议(默认 TCP 端口 47822):
///   1. 服务端发送 57B Hello: challenge(25B: ver=1 | nonce(16) | ts(8 BE)) | serverMac(32B)
///      serverMac = HMAC-SHA256(key, "BTP1-SRV"(8) | pcId(16) | challenge(25))
///   2. 客户端先用常量时间验证 serverMac,通过后再发送 33B 指令: cmd(1) | cmdMac(32B)
///      cmdMac    = HMAC-SHA256(key, "BTP1-CMD"(8) | cmd(1) | pcId(16) | challenge(25))
///   3. 服务端校验一次性 nonce / 5s 窗口 / 合法 cmd / 常量时间 cmdMac,执行后回复:
///      jsonLen(4B BE, 1..4096) | jsonBytes(UTF-8) | respMac(32B)
///      respMac   = HMAC-SHA256(key, "BTP1-SRVR"(9) | pcId(16) | challenge(25) | cmd(1) | jsonLen(4 BE) | jsonBytes)
///      客户端用常量时间验证 respMac 后才解析并返回状态 JSON。
/// </summary>
public static class RemoteControlProtocol
{
    public const int DefaultPort = 47822;
    public const byte Version = 1;
    public const int ChallengeLen = ChallengeProtocol.ChallengeLen; // 25
    public const int MacLen = 32;
    public const int ServerHelloLen = ChallengeLen + MacLen;        // 57
    public const int RequestLen = 1 + MacLen;                       // 33
    public const int LengthPrefixLen = 4;
    public const int MaxResponseBytes = 4096;

    static readonly byte[] ServerLabel = Encoding.ASCII.GetBytes("BTP1-SRV");
    static readonly byte[] CommandLabel = Encoding.ASCII.GetBytes("BTP1-CMD");
    static readonly byte[] ResponseLabel = Encoding.ASCII.GetBytes("BTP1-SRVR");

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static byte[] ComputeServerHelloMac(byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (challenge.Length != ChallengeLen)
            throw new ArgumentException($"challenge 必须为 {ChallengeLen} 字节", nameof(challenge));

        var msg = new byte[ServerLabel.Length + ChallengeProtocol.PcIdLen + ChallengeLen];
        ServerLabel.CopyTo(msg, 0);
        pcId.CopyTo(msg, ServerLabel.Length);
        challenge.CopyTo(msg.AsSpan(ServerLabel.Length + ChallengeProtocol.PcIdLen, ChallengeLen));
        return HMACSHA256.HashData(key, msg);
    }

    public static byte[] BuildServerHello(byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge)
    {
        var hello = new byte[ServerHelloLen];
        challenge.CopyTo(hello.AsSpan(0, ChallengeLen));
        ComputeServerHelloMac(key, pcId, challenge).CopyTo(hello, ChallengeLen);
        return hello;
    }

    public static byte[] ComputeCommandMac(byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge, RemoteCommand command)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (challenge.Length != ChallengeLen)
            throw new ArgumentException($"challenge 必须为 {ChallengeLen} 字节", nameof(challenge));
        if (!Enum.IsDefined(command))
            throw new ArgumentException($"无效的远程指令: {(byte)command}", nameof(command));

        var msg = new byte[CommandLabel.Length + 1 + ChallengeProtocol.PcIdLen + ChallengeLen];
        CommandLabel.CopyTo(msg, 0);
        msg[CommandLabel.Length] = (byte)command;
        pcId.CopyTo(msg, CommandLabel.Length + 1);
        challenge.CopyTo(msg.AsSpan(CommandLabel.Length + 1 + ChallengeProtocol.PcIdLen, ChallengeLen));
        return HMACSHA256.HashData(key, msg);
    }

    public static byte[] BuildCommandRequest(byte[] key, byte[] pcId, ReadOnlySpan<byte> challenge, RemoteCommand command)
    {
        var req = new byte[RequestLen];
        req[0] = (byte)command;
        ComputeCommandMac(key, pcId, challenge, command).CopyTo(req, 1);
        return req;
    }

    public static byte[] ComputeResponseMac(
        byte[] key,
        byte[] pcId,
        ReadOnlySpan<byte> challenge,
        RemoteCommand command,
        ReadOnlySpan<byte> jsonBytes)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (challenge.Length != ChallengeLen)
            throw new ArgumentException($"challenge 必须为 {ChallengeLen} 字节", nameof(challenge));
        if (!Enum.IsDefined(command))
            throw new ArgumentException($"无效的远程指令: {(byte)command}", nameof(command));
        if (jsonBytes.Length is 0 or > MaxResponseBytes)
            throw new ArgumentException($"响应 JSON 长度必须为 1..{MaxResponseBytes} 字节", nameof(jsonBytes));

        var msg = new byte[ResponseLabel.Length + ChallengeProtocol.PcIdLen + ChallengeLen + 1 + LengthPrefixLen + jsonBytes.Length];
        int off = 0;
        ResponseLabel.CopyTo(msg, off); off += ResponseLabel.Length;
        pcId.CopyTo(msg, off); off += ChallengeProtocol.PcIdLen;
        challenge.CopyTo(msg.AsSpan(off, ChallengeLen)); off += ChallengeLen;
        msg[off++] = (byte)command;
        BinaryPrimitives.WriteUInt32BigEndian(msg.AsSpan(off, LengthPrefixLen), (uint)jsonBytes.Length); off += LengthPrefixLen;
        jsonBytes.CopyTo(msg.AsSpan(off));
        return HMACSHA256.HashData(key, msg);
    }

    public static byte[] BuildResponseFrame(
        byte[] key,
        byte[] pcId,
        ReadOnlySpan<byte> challenge,
        RemoteCommand command,
        ReadOnlySpan<byte> jsonBytes)
    {
        var mac = ComputeResponseMac(key, pcId, challenge, command, jsonBytes);
        var frame = new byte[LengthPrefixLen + jsonBytes.Length + MacLen];
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(0, LengthPrefixLen), (uint)jsonBytes.Length);
        jsonBytes.CopyTo(frame.AsSpan(LengthPrefixLen));
        mac.CopyTo(frame, LengthPrefixLen + jsonBytes.Length);
        return frame;
    }
}

/// <summary>PC 远程控制客户端(双向认证: 先验证 serverMac 再签发指令, 验证 respMac 后再解析 JSON)。</summary>
public static class RemoteControlClient
{
    public static async Task<RemoteStatusSnapshot> ExecuteAsync(
        string host,
        int port,
        byte[] key,
        byte[] pcId,
        RemoteCommand command,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (!Enum.IsDefined(command))
            throw new ArgumentException($"无效的远程指令: {(byte)command}", nameof(command));

        if (string.IsNullOrWhiteSpace(host))
            return Fail("未配置目标地址");
        if (port is <= 0 or > 65535)
            return Fail($"无效端口: {port}");

        var effectiveTimeout = timeout ?? TimeSpan.FromSeconds(3);
        if (effectiveTimeout <= TimeSpan.Zero)
            return Fail($"无效超时时间: {effectiveTimeout}");

        var keyCopy = (byte[])key.Clone();
        var pcIdCopy = (byte[])pcId.Clone();
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(effectiveTimeout);

            using var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(host.Trim(), port, linked.Token).ConfigureAwait(false);
            using var stream = client.GetStream();

            // Step 1: 读取 57B ServerHello 并先验证 serverMac,防止恶意服务端诱导客户端签名
            var hello = new byte[RemoteControlProtocol.ServerHelloLen];
            await TcpChallengeProtocol.ReadExactlyAsync(stream, hello, linked.Token).ConfigureAwait(false);
            if (hello[0] != RemoteControlProtocol.Version)
                return Fail($"不支持的挑战版本: {hello[0]}");

            var challenge = hello[..RemoteControlProtocol.ChallengeLen];
            var expectedServerMac = RemoteControlProtocol.ComputeServerHelloMac(keyCopy, pcIdCopy, challenge);
            if (!CryptographicOperations.FixedTimeEquals(expectedServerMac, hello.AsSpan(RemoteControlProtocol.ChallengeLen, RemoteControlProtocol.MacLen)))
                return Fail("服务端身份认证失败(serverMac 不匹配)");

            // Step 2: 服务端已认证通过,再签名发送 33B 指令
            var req = RemoteControlProtocol.BuildCommandRequest(keyCopy, pcIdCopy, challenge, command);
            await stream.WriteAsync(req, linked.Token).ConfigureAwait(false);
            await stream.FlushAsync(linked.Token).ConfigureAwait(false);

            // Step 3: 读取 4B BE jsonLen | jsonBytes | 32B respMac,验证 respMac 后才解析 JSON
            var lenBuf = new byte[RemoteControlProtocol.LengthPrefixLen];
            await TcpChallengeProtocol.ReadExactlyAsync(stream, lenBuf, linked.Token).ConfigureAwait(false);
            uint jsonLen = BinaryPrimitives.ReadUInt32BigEndian(lenBuf);
            if (jsonLen == 0 || jsonLen > RemoteControlProtocol.MaxResponseBytes)
                return Fail($"响应长度非法: {jsonLen}");

            var bodyAndMac = new byte[(int)jsonLen + RemoteControlProtocol.MacLen];
            await TcpChallengeProtocol.ReadExactlyAsync(stream, bodyAndMac, linked.Token).ConfigureAwait(false);

            var expectedRespMac = RemoteControlProtocol.ComputeResponseMac(keyCopy, pcIdCopy, challenge, command, bodyAndMac.AsSpan(0, (int)jsonLen));
            CryptographicOperations.ZeroMemory(keyCopy);
            if (!CryptographicOperations.FixedTimeEquals(expectedRespMac, bodyAndMac.AsSpan((int)jsonLen, RemoteControlProtocol.MacLen)))
                return Fail("服务端响应签名校验失败(respMac 不匹配)");

            var snapshot = JsonSerializer.Deserialize<RemoteStatusSnapshot>(bodyAndMac.AsSpan(0, (int)jsonLen), RemoteControlProtocol.JsonOptions);
            return snapshot ?? Fail("响应 JSON 为空");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return Fail($"远程指令超时({effectiveTimeout.TotalSeconds:0.#}s)");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception e)
        {
            return Fail($"{e.GetType().Name}: {e.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    static RemoteStatusSnapshot Fail(string message) =>
        new("Unknown", false, "", null, 0, Ok: false, Message: message);
}

/// <summary>
/// PC 端双向认证远程控制 TCP 服务端:
/// 克隆并管理 HMAC 密钥生命周期(Dispose 清零), 并发上限 4, 单连接 3s 截止时间, 一次性挑战防重放。
/// </summary>
public sealed class RemoteControlHost : IDisposable
{
    const int MaxConcurrentConnections = 4;
    const int MaxOutstanding = 1024;
    static readonly TimeSpan ConnectionDeadline = TimeSpan.FromSeconds(3);

    readonly TcpListener _listener;
    readonly IPAddress _bindAddress;
    readonly byte[] _key;
    readonly byte[] _pcId;
    readonly Func<RemoteCommand, RemoteStatusSnapshot> _handler;
    readonly Action<string>? _onPeerIpSeen;
    readonly TimeSpan _validity;
    readonly Dictionary<string, Challenge> _outstanding = new();
    readonly object _gate = new();
    readonly CancellationTokenSource _cts = new();
    readonly SemaphoreSlim _permits = new(MaxConcurrentConnections, MaxConcurrentConnections);
    UdpClient? _udpListener;
    Task? _loop;
    Task? _udpLoop;
    bool _started;
    bool _disposed;
    int _activeRefs = 1; // 1 = 实例自身持有; Dispose 与所有活动连接退出后释放同步原语

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public RemoteControlHost(
        int port,
        byte[] key,
        byte[] pcId,
        Func<RemoteCommand, RemoteStatusSnapshot> handler,
        TimeSpan? challengeValidity = null,
        Action<string>? onPeerIpSeen = null)
        : this(IPAddress.Any, port, key, pcId, handler, challengeValidity, onPeerIpSeen)
    {
    }

    public RemoteControlHost(
        IPAddress bindAddress,
        int port,
        byte[] key,
        byte[] pcId,
        Func<RemoteCommand, RemoteStatusSnapshot> handler,
        TimeSpan? challengeValidity = null,
        Action<string>? onPeerIpSeen = null)
    {
        ArgumentNullException.ThrowIfNull(bindAddress);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        ArgumentNullException.ThrowIfNull(handler);
        if (port is < 0 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), $"无效端口: {port}");
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        var v = challengeValidity ?? TimeSpan.FromSeconds(5);
        if (v <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(challengeValidity), "challengeValidity 必须大于 0");

        _bindAddress = bindAddress;
        _key = (byte[])key.Clone();
        _pcId = (byte[])pcId.Clone();
        _handler = handler;
        _onPeerIpSeen = onPeerIpSeen;
        _validity = v;
        _listener = new TcpListener(bindAddress, port);
    }

    public void Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_started)
            {
                _listener.Start(backlog: MaxConcurrentConnections * 2);
                _started = true;
                _loop = Task.Run(AcceptLoopAsync);
            }
            if (_udpListener is not null) return;

            UdpClient? udp = null;
            try
            {
                var udpPort = Port;
                udp = new UdpClient(new IPEndPoint(_bindAddress, udpPort));
                if (_bindAddress.AddressFamily == AddressFamily.InterNetwork)
                    udp.EnableBroadcast = true;
                if (OperatingSystem.IsWindows())
                {
                    const int SioUdpConnReset = -1744830452; // IOC_IN | IOC_VENDOR | 12
                    try { udp.Client.IOControl(SioUdpConnReset, [0], null); } catch { }
                }
                _udpListener = udp;
                _udpLoop = Task.Run(() => UdpAcceptLoopAsync(udp));
                DiscoveryError = null;
            }
            catch (SocketException ex)
            {
                // UDP 发现监听绑定失败时不影响 TCP 遥控主服务
                try { udp?.Dispose(); } catch { }
                _udpListener?.Dispose();
                _udpListener = null;
                DiscoveryError = ex.Message;
            }
        }
    }

    public string? DiscoveryError { get; private set; }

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

    bool TryIssueServerHello(DateTimeOffset now, out Challenge? challenge, out byte[]? hello)
    {
        challenge = null;
        hello = null;
        var bytes = new byte[RemoteControlProtocol.ChallengeLen];
        bytes[0] = RemoteControlProtocol.Version;
        RandomNumberGenerator.Fill(bytes.AsSpan(1, ChallengeProtocol.NonceLen));
        Wire.WriteU64(bytes.AsSpan(17, 8), unchecked((ulong)Wire.UnixMs(now)));
        var stored = new Challenge((byte[])bytes.Clone(), now);
        var keyHex = Convert.ToHexString(stored.Nonce);
        lock (_gate)
        {
            if (_disposed) return false;
            foreach (var k in _outstanding
                .Where(kv => now - kv.Value.IssuedAt > _validity || now < kv.Value.IssuedAt)
                .Select(kv => kv.Key)
                .ToList())
            {
                _outstanding.Remove(k);
            }
            if (_outstanding.Count >= MaxOutstanding)
            {
                string? oldestKey = null;
                var oldestTime = DateTimeOffset.MaxValue;
                foreach (var kv in _outstanding)
                {
                    if (kv.Value.IssuedAt < oldestTime)
                    {
                        oldestTime = kv.Value.IssuedAt;
                        oldestKey = kv.Key;
                    }
                }
                if (oldestKey is not null) _outstanding.Remove(oldestKey);
            }
            _outstanding[keyHex] = stored;
            hello = RemoteControlProtocol.BuildServerHello(_key, _pcId, stored.Bytes);
        }
        challenge = new Challenge(bytes, now);
        return true;
    }

    bool TryVerifyRequest(Challenge issued, byte[] req, DateTimeOffset now, out RemoteCommand command)
    {
        command = default;
        if (req.Length != RemoteControlProtocol.RequestLen) return false;

        var nonceHex = Convert.ToHexString(issued.Nonce);
        lock (_gate)
        {
            if (_disposed) return false;
            if (!_outstanding.Remove(nonceHex, out var stored)) return false;
            if (now - stored.IssuedAt > _validity || now < stored.IssuedAt) return false;

            var cmd = (RemoteCommand)req[0];
            if (!Enum.IsDefined(cmd)) return false;

            var expectedMac = RemoteControlProtocol.ComputeCommandMac(_key, _pcId, stored.Bytes, cmd);
            if (!CryptographicOperations.FixedTimeEquals(expectedMac, req.AsSpan(1, RemoteControlProtocol.MacLen)))
                return false;

            command = cmd;
            return true;
        }
    }

    bool TryBuildSignedResponse(Challenge issued, RemoteCommand command, ReadOnlySpan<byte> payload, out byte[]? frame)
    {
        frame = null;
        lock (_gate)
        {
            if (_disposed) return false;
            frame = RemoteControlProtocol.BuildResponseFrame(_key, _pcId, issued.Bytes, command, payload);
            return true;
        }
    }

    bool TryBuildPcDiscoveryResponse(ReadOnlySpan<byte> request, out byte[]? response)
    {
        response = null;
        lock (_gate)
        {
            if (_disposed) return false;
            if (!P2pDiscovery.TryParseAndVerifyPcRequest(request, _pcId, _key, out var nonce))
                return false;
            response = P2pDiscovery.BuildPcResponse(_key, _pcId, nonce, (ushort)Port);
            return true;
        }
    }

    void NotifyPeerIp(IPAddress? addr)
    {
        if (_onPeerIpSeen is null || addr is null) return;
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
        if (addr.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(addr)) return;
        try { _onPeerIpSeen(addr.ToString()); } catch { }
    }

    async Task UdpAcceptLoopAsync(UdpClient udp)
    {
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult rx;
            try
            {
                rx = await udp.ReceiveAsync(_cts.Token).ConfigureAwait(false);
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
                try { await Task.Delay(250, _cts.Token).ConfigureAwait(false); } catch { break; }
                continue;
            }

            if (TryBuildPcDiscoveryResponse(rx.Buffer, out var resp) && resp is not null)
            {
                try
                {
                    await udp.SendAsync(resp, rx.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                }
                catch { }
                NotifyPeerIp(rx.RemoteEndPoint.Address);
            }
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
            catch
            {
                try { await Task.Delay(250, _cts.Token).ConfigureAwait(false); } catch { break; }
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

    // A transport exchanges a single hello/request pair. Only authenticated commands reach the handler.
    public async Task<byte[]?> ExchangeBleAsync(Func<byte[], Task<byte[]>> exchange, CancellationToken ct)
    {
        if (!TryIssueServerHello(DateTimeOffset.UtcNow, out var challenge, out var hello) ||
            challenge is null || hello is null) return null;
        try
        {
            var req = await exchange(hello).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (!TryVerifyRequest(challenge, req, DateTimeOffset.UtcNow, out var cmd)) return null;
            return ExecuteSigned(challenge, cmd);
        }
        finally
        {
            lock (_gate) _outstanding.Remove(Convert.ToHexString(challenge.Nonce));
        }
    }

    byte[]? ExecuteSigned(Challenge challenge, RemoteCommand cmd)
    {
        RemoteStatusSnapshot snapshot;
        try { snapshot = _handler(cmd); }
        catch { snapshot = new RemoteStatusSnapshot("Unknown", false, "", null, 0, Ok: false, Message: "执行远程指令失败"); }
        return TryBuildSignedResponse(challenge, cmd, SerializeBounded(snapshot), out var frame) ? frame : null;
    }

    async Task HandleClientAsync(TcpClient client)
    {
        try
        {
            using (client)
            {
                try
                {
                    client.NoDelay = true;
                    using var perConn = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    perConn.CancelAfter(ConnectionDeadline);
                    using var stream = client.GetStream();

                    if (!TryIssueServerHello(DateTimeOffset.UtcNow, out var challenge, out var hello) || challenge is null || hello is null)
                        return;

                    await stream.WriteAsync(hello, perConn.Token).ConfigureAwait(false);
                    await stream.FlushAsync(perConn.Token).ConfigureAwait(false);

                    var req = new byte[RemoteControlProtocol.RequestLen];
                    await TcpChallengeProtocol.ReadExactlyAsync(stream, req, perConn.Token).ConfigureAwait(false);

                    if (!TryVerifyRequest(challenge, req, DateTimeOffset.UtcNow, out var cmd))
                        return;

                    NotifyPeerIp((client.Client.RemoteEndPoint as IPEndPoint)?.Address);

                    var frame = ExecuteSigned(challenge, cmd);
                    if (frame is null) return;

                    await stream.WriteAsync(frame, perConn.Token).ConfigureAwait(false);
                    await stream.FlushAsync(perConn.Token).ConfigureAwait(false);
                }
                catch { /* 忽略单个异常或超时连接 */ }
            }
        }
        finally
        {
            _permits.Release();
            ExitRef();
        }
    }

    static byte[] SerializeBounded(RemoteStatusSnapshot snapshot)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(snapshot, RemoteControlProtocol.JsonOptions);
        if (json.Length <= RemoteControlProtocol.MaxResponseBytes) return json;

        var trimmed = snapshot with { Message = "响应过长已截断" };
        json = JsonSerializer.SerializeToUtf8Bytes(trimmed, RemoteControlProtocol.JsonOptions);
        if (json.Length <= RemoteControlProtocol.MaxResponseBytes) return json;

        var fallback = new RemoteStatusSnapshot("Unknown", snapshot.Locked, "", snapshot.Rssi, snapshot.KeepAliveSeconds, snapshot.Ok, "响应过长");
        return JsonSerializer.SerializeToUtf8Bytes(fallback, RemoteControlProtocol.JsonOptions);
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
            _outstanding.Clear();
            CryptographicOperations.ZeroMemory(_key);
            loop = _loop;
            udpLoop = _udpLoop;
            udp = _udpListener;
            _udpListener = null;
        }
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        try { udp?.Dispose(); } catch { }
        try { loop?.Wait(TimeSpan.FromSeconds(1)); } catch { }
        try { udpLoop?.Wait(TimeSpan.FromSeconds(1)); } catch { }
        ExitRef();
    }
}
