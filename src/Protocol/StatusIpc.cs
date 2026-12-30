using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace BtProximity.Protocol;

public static class StatusIpcConstants
{
    public const string PipeName = "BtProximity.Status.v1";
}

public sealed record ServiceStatusSnapshot(
    string State,
    string LinkStatus,
    string Source,
    int? Rssi,
    long? LatencyMs,
    string LastAuthText,
    long UpdatedAtUtcMs,
    string? BleDiagnostic = null,
    string? P2pDiagnostic = null,
    string? UnlockDiagnostic = null,
    long LastLockReceiptUtcMs = 0,
    string? LastLockReceiptReason = null,
    long[]? LockReceiptTimes = null);

/// <summary>
/// 零磁盘 I/O 状态快照命名管道服务端（运行于 BtProximity.Service）：
/// 仅允许 SYSTEM / Administrators 全控及 AuthenticatedUsers 只读连接，收到连接后立即推送最新 JSON 行并断开。
/// </summary>
public sealed class StatusPipeServer : IDisposable
{
    static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    readonly string _pipeName;
    readonly bool _restrictAcl;
    readonly object _gate = new();
    readonly CancellationTokenSource _cts = new();
    byte[] _latestPayload;
    Task? _loop;
    bool _started;
    bool _disposed;

    public StatusPipeServer(string pipeName = StatusIpcConstants.PipeName, bool restrictAcl = true)
    {
        if (string.IsNullOrWhiteSpace(pipeName))
            throw new ArgumentException("管道名称不能为空", nameof(pipeName));
        _pipeName = pipeName;
        _restrictAcl = restrictAcl;
        _latestPayload = SerializeLine(new ServiceStatusSnapshot(
            "Unknown", "Unavailable", "ble", null, null, "暂无", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
    }

    public void Update(ServiceStatusSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Volatile.Write(ref _latestPayload, SerializeLine(snapshot));
    }

    public void Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_started) return;
            var firstServer = CreateServerStream();
            _started = true;
            _loop = Task.Run(() => RunLoopAsync(firstServer, _cts.Token));
        }
    }

    static byte[] SerializeLine(ServiceStatusSnapshot snapshot) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(snapshot, JsonOpts) + "\n");

    NamedPipeServerStream CreateServerStream()
    {
        const PipeOptions options = PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance;
        if (_restrictAcl && OperatingSystem.IsWindows())
        {
            var sec = new PipeSecurity();
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadData | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize,
                AccessControlType.Allow));

            return NamedPipeServerStreamAcl.Create(
                _pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                options,
                inBufferSize: 2048,
                outBufferSize: 2048,
                sec);
        }

        return new NamedPipeServerStream(
            _pipeName,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 2048,
            outBufferSize: 2048);
    }

    async Task RunLoopAsync(NamedPipeServerStream? initialServer, CancellationToken ct)
    {
        var pendingServer = initialServer;
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = pendingServer;
            pendingServer = null;
            try
            {
                server ??= CreateServerStream();
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);

                var payload = Volatile.Read(ref _latestPayload);
                using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                writeCts.CancelAfter(500);
                await server.WriteAsync(payload, writeCts.Token).ConfigureAwait(false);
                await server.FlushAsync(writeCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                if (!ct.IsCancellationRequested)
                {
                    try { await Task.Delay(100, ct).ConfigureAwait(false); } catch { break; }
                }
            }
            finally
            {
                if (server is not null)
                {
                    try { server.Dispose(); } catch { }
                }
            }
        }
        if (pendingServer is not null)
        {
            try { pendingServer.Dispose(); } catch { }
        }
    }

    public void Dispose()
    {
        Task? loop;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            loop = _loop;
        }
        try { _cts.Cancel(); } catch { }
        try { loop?.Wait(TimeSpan.FromSeconds(1)); } catch { }
        _cts.Dispose();
    }
}

public static class StatusPipeClient
{
    static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static async Task<ServiceStatusSnapshot?> TryReadAsync(
        TimeSpan timeout,
        CancellationToken ct = default,
        string pipeName = StatusIpcConstants.PipeName)
    {
        if (timeout <= TimeSpan.Zero || string.IsNullOrWhiteSpace(pipeName))
            return null;

        var timeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 1, 5000);
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeoutMs);

            using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.In, PipeOptions.Asynchronous);
            await client.ConnectAsync(timeoutMs, linked.Token).ConfigureAwait(false);

            using var sr = new StreamReader(client, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: true);
            var line = await sr.ReadLineAsync(linked.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line))
                return null;

            return JsonSerializer.Deserialize<ServiceStatusSnapshot>(line, JsonOpts);
        }
        catch
        {
            return null;
        }
    }
}
