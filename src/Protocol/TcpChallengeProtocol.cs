using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace BtProximity.Protocol;

public sealed record TcpChallengeResult(bool Ok, VerifyResult? Verify, long ElapsedMs, string? Error);

/// <summary>
/// Wi-Fi Direct / P2P 点对点 TCP 挑战应答通道。
/// 支持 v1 (HMAC-SHA256, 固定 34B 应答) 与 v2 (ECDSA P-256 DER, 3..80B 变长应答):
/// 客户端发送 25B 挑战, 服务端返回对应协议应答。
/// </summary>
public static class TcpChallengeProtocol
{
    public const int DefaultPort = 47821;
    public const int MinResponseLen = 3;
    public const int MaxResponseLen = 80;

    public static Task ReadExactlyAsync(NetworkStream stream, byte[] buffer, CancellationToken ct) =>
        ReadExactlyAsync(stream, buffer.AsMemory(), ct);

    public static async Task ReadExactlyAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.Slice(offset), ct).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException($"对端提前关闭连接(已读 {offset}/{buffer.Length} 字节)");
            offset += n;
        }
    }
}

public static class TcpChallengeClient
{
    public static async Task<TcpChallengeResult> AuthenticateAsync(
        string host,
        int port,
        IChallengeVerifier verifier,
        bool requireUnlocked,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(verifier);

        var sw = Stopwatch.StartNew();
        if (string.IsNullOrWhiteSpace(host))
            return new TcpChallengeResult(false, null, 0, "未配置 P2P 目标地址");
        if (port is <= 0 or > 65535)
            return new TcpChallengeResult(false, null, 0, $"无效端口: {port}");
        if (timeout <= TimeSpan.Zero)
            return new TcpChallengeResult(false, null, 0, $"无效超时时间: {timeout}");

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);

        try
        {
            using var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(host.Trim(), port, linked.Token).ConfigureAwait(false);
            using var stream = client.GetStream();

            var challenge = verifier.Issue(DateTimeOffset.UtcNow);
            await stream.WriteAsync(challenge.Bytes, linked.Token).ConfigureAwait(false);
            await stream.FlushAsync(linked.Token).ConfigureAwait(false);

            var response = await ReadResponseAsync(stream, linked.Token).ConfigureAwait(false);

            var vr = verifier.Verify(challenge, response, DateTimeOffset.UtcNow, requireUnlocked);
            sw.Stop();
            return vr == VerifyResult.Ok
                ? new TcpChallengeResult(true, vr, sw.ElapsedMilliseconds, null)
                : new TcpChallengeResult(false, vr, sw.ElapsedMilliseconds, $"挑战验证未通过: {vr}");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            sw.Stop();
            return new TcpChallengeResult(false, null, sw.ElapsedMilliseconds, $"TCP 挑战超时({timeout.TotalSeconds:0.#}s)");
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            throw;
        }
        catch (Exception e)
        {
            sw.Stop();
            return new TcpChallengeResult(false, null, sw.ElapsedMilliseconds, $"{e.GetType().Name}: {e.Message}");
        }
    }

    static async Task<byte[]> ReadResponseAsync(NetworkStream stream, CancellationToken ct)
    {
        var header = new byte[TcpChallengeProtocol.MinResponseLen];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, header, ct).ConfigureAwait(false);

        int totalLen;
        if (header[0] == ChallengeProtocol.Version)
        {
            totalLen = ChallengeProtocol.ResponseLen;
        }
        else if (header[0] == AsymmetricChallengeProtocol.Version)
        {
            int sigLen = header[2];
            totalLen = TcpChallengeProtocol.MinResponseLen + sigLen;
            if (totalLen > TcpChallengeProtocol.MaxResponseLen)
                return header; // 交给 verifier 返回 BadFormat
        }
        else
        {
            return header; // 未知版本,交给 verifier 返回 BadFormat
        }

        if (totalLen == header.Length)
            return header;

        var response = new byte[totalLen];
        header.CopyTo(response, 0);
        await TcpChallengeProtocol.ReadExactlyAsync(stream, response.AsMemory(header.Length), ct).ConfigureAwait(false);
        return response;
    }
}

/// <summary>用于自动化测试与本地联调的 TCP 挑战应答服务端(与 Android P2pChallengeServer 协议一致,支持 v1/v2)。</summary>
public sealed class TcpChallengeServer : IDisposable
{
    const int MaxConcurrentConnections = 8;

    readonly TcpListener _listener;
    readonly Func<byte[], byte[]?> _respond;
    readonly CancellationTokenSource _cts = new();
    readonly SemaphoreSlim _permits = new(MaxConcurrentConnections, MaxConcurrentConnections);
    readonly object _lifecycleLock = new();
    Task? _loop;
    bool _started;
    bool _disposed;
    int _activeRefs = 1; // 1 = 实例自身持有; Dispose 与活动连接退出后释放同步原语

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public TcpChallengeServer(IPAddress bindAddress, int port, Func<byte[], byte[]?> respond)
    {
        ArgumentNullException.ThrowIfNull(bindAddress);
        _respond = respond ?? throw new ArgumentNullException(nameof(respond));
        _listener = new TcpListener(bindAddress, port);
    }

    public void Start()
    {
        lock (_lifecycleLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_started) return;
            _listener.Start(backlog: MaxConcurrentConnections * 2);
            _started = true;
            _loop = Task.Run(AcceptLoopAsync);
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
                // 瞬时 Socket 异常不永久终止监听循环，退避 250ms 避免故障套接字 100% CPU 空转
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
                    perConn.CancelAfter(TimeSpan.FromSeconds(3));
                    using var stream = client.GetStream();
                    var req = new byte[ChallengeProtocol.ChallengeLen];
                    await TcpChallengeProtocol.ReadExactlyAsync(stream, req, perConn.Token).ConfigureAwait(false);
                    var resp = _respond(req);
                    if (resp is { Length: >= TcpChallengeProtocol.MinResponseLen and <= TcpChallengeProtocol.MaxResponseLen })
                    {
                        await stream.WriteAsync(resp, perConn.Token).ConfigureAwait(false);
                        await stream.FlushAsync(perConn.Token).ConfigureAwait(false);
                    }
                }
                catch { /* 忽略单个异常连接 */ }
            }
        }
        finally
        {
            _permits.Release();
            ExitRef();
        }
    }

    public void Dispose()
    {
        Task? loop;
        lock (_lifecycleLock)
        {
            if (_disposed) return;
            _disposed = true;
            loop = _loop;
        }
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        try { loop?.Wait(TimeSpan.FromSeconds(1)); } catch { }
        ExitRef();
    }
}
