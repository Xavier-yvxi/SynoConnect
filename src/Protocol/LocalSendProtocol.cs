using System.Buffers;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BtProximity.Protocol;

public static class LocalSendConstants
{
    public const int DefaultPort = 53317;
    public const string MulticastIp = "224.0.0.167";
    public const string Version = "2.1";
    public const long MaxFileBytes = 2L * 1024 * 1024 * 1024; // 2 GiB
}

public sealed record LocalSendAnnouncement(
    string Alias,
    string Version,
    string DeviceModel,
    string DeviceType,
    string Fingerprint,
    int Port,
    string Protocol,
    bool Download,
    bool Announce);

public sealed record LocalSendInfoDto(
    string Alias,
    string Version,
    string DeviceModel,
    string DeviceType,
    string Fingerprint,
    int Port,
    string Protocol,
    bool Download);

public sealed class LocalSendPrepareUploadRequest
{
    [JsonPropertyName("info")]
    public LocalSendInfoDto? Info { get; set; }

    [JsonPropertyName("files")]
    public Dictionary<string, LocalSendFileMetaDto>? Files { get; set; }
}

public sealed class LocalSendFileMetaDto
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("fileName")]
    public string? FileName { get; set; }

    [JsonPropertyName("size")]
    public long Size { get; set; }

    [JsonPropertyName("fileType")]
    public string? FileType { get; set; }

    [JsonPropertyName("sha256")]
    public string? Sha256 { get; set; }
}

public sealed record LocalSendPrepareUploadResponse(
    string SessionId,
    Dictionary<string, string> Files);

/// <summary>
/// Clean-room LocalSend v2 HTTP + UDP multicast receiver.
/// Streams incoming uploads directly to .part files on disk and atomically renames on completion.
/// </summary>
public sealed class LocalSendReceiverServer : IDisposable
{
    static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    static readonly HashSet<string> ReservedDosNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    sealed class UploadSession
    {
        public string SessionId { get; }
        public string PeerAlias { get; }
        public string? PrepareKey { get; init; }
        public IPAddress? PeerAddress { get; init; }
        public ConcurrentDictionary<string, UploadFileEntry> Files { get; } = new();
        public long CreatedTickMs { get; } = Environment.TickCount64;

        public UploadSession(string sessionId, string peerAlias)
        {
            SessionId = sessionId;
            PeerAlias = peerAlias;
        }
    }

    sealed class UploadFileEntry
    {
        public string FileId { get; init; } = "";
        public string FileName { get; init; } = "";
        public long ExpectedSize { get; init; }
        public string? ExpectedSha256 { get; init; }
        public string Token { get; init; } = "";
        public string? PartPath { get; set; }
        public int State; // 0=pending, 1=uploading, 2=done, 3=canceled
    }

    readonly string _saveDir;
    readonly int _configuredPort;
    volatile string _alias;
    public void UpdateAlias(string alias)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(alias);
        _alias = alias.Trim();
    }
    readonly Func<string, string, long, Task<bool>>? _onPrepareUpload;
    readonly Action<long, long>? _onProgress;
    readonly Action<string, long>? _onFileReceived;
    readonly Action<string>? _onLog;
    readonly bool _enableMulticast;
    readonly object _gate = new();
    readonly ConcurrentDictionary<string, UploadSession> _sessions = new();
    readonly SemaphoreSlim _connPermits = new(8, 8);
    readonly ConcurrentDictionary<string, CancellationTokenSource> _activeUploads = new();
    int _activeRefs;
    readonly TaskCompletionSource _allRefsDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
    readonly X509Certificate2 _tlsCert;

    TcpListener? _tcp;
    UdpClient? _udp;
    CancellationTokenSource? _cts;
    Task? _acceptTask;
    Task? _udpRxTask;
    Task? _udpAnnounceTask;
    bool _disposed;

    public string Fingerprint { get; }
    public int Port { get; private set; }
    public bool IsRunning { get; private set; }
    public string? LastError { get; private set; }

    public LocalSendReceiverServer(
        string saveDir,
        int port = LocalSendConstants.DefaultPort,
        string? alias = null,
        Func<string, string, long, Task<bool>>? onPrepareUpload = null,
        Action<string, long>? onFileReceived = null,
        Action<string>? onLog = null,
        bool enableMulticast = true,
        Action<long, long>? onProgress = null,
        X509Certificate2? identity = null,
        Func<NetworkInterface, bool>? interfaceAllowed = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(saveDir);
        _saveDir = Path.GetFullPath(saveDir);
        _configuredPort = port;
        _alias = string.IsNullOrWhiteSpace(alias) ? Environment.MachineName : alias.Trim();
        _onPrepareUpload = onPrepareUpload;
        _onProgress = onProgress;
        _onFileReceived = onFileReceived;
        _onLog = onLog;
        _enableMulticast = enableMulticast;
        _interfaceAllowed = interfaceAllowed;
        _tlsCert = identity == null ? CreateSelfSignedTlsCert() : new X509Certificate2(identity);
        Fingerprint = _tlsCert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
    }

    public static X509Certificate2 CreateSelfSignedTlsCert()
    {
        var fingerprint = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN=SynoConnect-{fingerprint[..8]}", ecdsa, HashAlgorithmName.SHA256);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        var pfx = cert.Export(X509ContentType.Pfx);
        try { return new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    public void CancelCurrentUpload()
    {
        foreach (var kv in _activeUploads)
        {
            try { kv.Value.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    public bool Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (IsRunning) return true;

            try
            {
                Directory.CreateDirectory(_saveDir);
                var tcp = new TcpListener(IPAddress.Any, _configuredPort);
                tcp.Start(backlog: 16);
                _tcp = tcp;
                Port = ((IPEndPoint)tcp.LocalEndpoint).Port;
                _cts = new CancellationTokenSource();
                IsRunning = true;
                LastError = null;
                var token = _cts.Token;
                _acceptTask = Task.Run(() => AcceptLoopAsync(tcp, token));
            }
            catch (Exception e)
            {
                LastError = $"端口 {_configuredPort} 监听失败: {e.Message}";
                _onLog?.Invoke($"LocalSend 启动失败: {LastError}");
                StopInternalLocked();
                return false;
            }

            if (_enableMulticast)
            {
                StartMulticastLocked(_cts!.Token);
            }

            return true;
        }
    }

    void StartMulticastLocked(CancellationToken ct)
    {
        UdpClient? udp = null;
        try
        {
            udp = new UdpClient();
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, LocalSendConstants.DefaultPort));
            udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
            if (OperatingSystem.IsWindows())
            {
                const int SioUdpConnReset = -1744830452;
                try { udp.Client.IOControl(SioUdpConnReset, [0], null); } catch { }
            }
            _udp = udp;
            _udpRxTask = Task.Run(() => UdpReceiveLoopAsync(udp, ct));
            _udpAnnounceTask = Task.Run(() => UdpAnnounceLoopAsync(udp, ct));
        }
        catch (Exception e)
        {
            // UDP 组播被占用时仍保留 HTTP/HTTPS 接收能力
            _onLog?.Invoke($"LocalSend UDP 组播({LocalSendConstants.MulticastIp}:{LocalSendConstants.DefaultPort})未启用: {e.Message}");
            try { udp?.Dispose(); } catch { }
            _udp = null;
        }
    }

    readonly Func<NetworkInterface, bool>? _interfaceAllowed;
    readonly Dictionary<IPAddress,int> _joined = new();
    volatile Dictionary<IPAddress,int> _allowed = new();

    Dictionary<IPAddress,int> EnumerateAddresses()
    {
        var result = new Dictionary<IPAddress,int>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    !ni.Supports(NetworkInterfaceComponent.IPv4) || _interfaceAllowed?.Invoke(ni) == false) continue;
                var properties = ni.GetIPProperties();
                int index = properties.GetIPv4Properties().Index;
                foreach (var entry in properties.UnicastAddresses)
                    if (entry.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(entry.Address))
                        result[entry.Address] = index;
            }
            catch { }
        }
        return result;
    }

    void RefreshMemberships(UdpClient udp)
    {
        var group = IPAddress.Parse(LocalSendConstants.MulticastIp);
        var current = EnumerateAddresses();
        _allowed = current;
        foreach (var old in _joined.ToArray())
        {
            if (current.TryGetValue(old.Key, out var index) && index == old.Value) continue;
            try { udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.DropMembership, new MulticastOption(group, old.Key)); }
            catch (SocketException) { }
            _joined.Remove(old.Key);
        }
        foreach (var pair in current)
        {
            if (_joined.ContainsKey(pair.Key)) continue;
            try { udp.JoinMulticastGroup(group, pair.Key); _joined[pair.Key] = pair.Value; }
            catch (SocketException) { }
        }
    }

    async Task SendMulticastAllInterfacesAsync(byte[] payload, IPEndPoint multicastEp, CancellationToken ct)
    {
        foreach (var ip in _allowed.Keys)
        {
            try
            {
                using var tx = new UdpClient(new IPEndPoint(ip, 0));
                tx.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, ip.GetAddressBytes());
                tx.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 1);
                await tx.SendAsync(payload, multicastEp, ct).ConfigureAwait(false);
            }
            catch { }
        }
    }

    readonly SemaphoreSlim _registrationSlots = new(4);
    readonly Dictionary<(IPAddress Address, string Identity), long> _recentPeers = new();
    static readonly HttpRequestOptionsKey<string> PeerFingerprint = new("LocalSendFingerprint");
    static readonly HttpClient RegistrationClient = new(new HttpClientHandler {
        UseProxy = false, AllowAutoRedirect = false, UseCookies = false,
        ServerCertificateCustomValidationCallback = (request, cert, _, _) =>
            cert != null && request.Options.TryGetValue(PeerFingerprint, out var expected) &&
            string.Equals(cert.GetCertHashString(HashAlgorithmName.SHA256), expected, StringComparison.OrdinalIgnoreCase)
    }) { Timeout = TimeSpan.FromSeconds(3) };

    async Task RegisterWithPeerAsync(IPAddress peerIp, int peerPort, string peerProtocol, string fingerprint, CancellationToken ct)
    {
        try
        {
            var scheme = string.Equals(peerProtocol, "http", StringComparison.OrdinalIgnoreCase) ? "http" : "https";
            using var request = new HttpRequestMessage(HttpMethod.Post, $"{scheme}://{peerIp}:{peerPort}/api/localsend/v2/register");
            request.Options.Set(PeerFingerprint, fingerprint);
            request.Headers.ConnectionClose = true;
            request.Content = new StringContent(JsonSerializer.Serialize(BuildInfo(), JsonOpts), Encoding.UTF8, "application/json");
            using var response = await RegistrationClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }
        catch (Exception) { if (!ct.IsCancellationRequested) _onLog?.Invoke("LocalSend 注册未完成"); }
        finally { _registrationSlots.Release(); }
    }

    LocalSendInfoDto BuildInfo() => new(
        Alias: _alias,
        Version: LocalSendConstants.Version,
        DeviceModel: "Windows PC",
        DeviceType: "desktop",
        Fingerprint: Fingerprint,
        Port: Port,
        Protocol: "https",
        Download: false);

    byte[] BuildAnnouncementBytes(bool announce) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new LocalSendAnnouncement(
            Alias: _alias,
            Version: LocalSendConstants.Version,
            DeviceModel: "Windows PC",
            DeviceType: "desktop",
            Fingerprint: Fingerprint,
            Port: Port,
            Protocol: "https",
            Download: false,
            Announce: announce), JsonOpts));

    async Task UdpAnnounceLoopAsync(UdpClient udp, CancellationToken ct)
    {
        var ep = new IPEndPoint(IPAddress.Parse(LocalSendConstants.MulticastIp), LocalSendConstants.DefaultPort);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                RefreshMemberships(udp);
                await SendMulticastAllInterfacesAsync(BuildAnnouncementBytes(announce: true), ep, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch { }

            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    async Task UdpReceiveLoopAsync(UdpClient udp, CancellationToken ct)
    {
        var multicastEp = new IPEndPoint(IPAddress.Parse(LocalSendConstants.MulticastIp), LocalSendConstants.DefaultPort);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var data = new byte[4097];
                var rx = await udp.Client.ReceiveMessageFromAsync(data.AsMemory(), SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), ct).ConfigureAwait(false);
                if (rx.ReceivedBytes is <= 0 or > 4096 || !_allowed.ContainsValue(rx.PacketInformation.Interface)) continue;
                using var doc = JsonDocument.Parse(data.AsMemory(0, rx.ReceivedBytes));
                var root = doc.RootElement;
                if (!root.TryGetProperty("fingerprint", out var fpEl) || fpEl.ValueKind != JsonValueKind.String ||
                    fpEl.GetString() is not { Length: > 0 and <= 256 } fp ||
                    string.Equals(fp, Fingerprint, StringComparison.OrdinalIgnoreCase)) continue;
                var peer = ((IPEndPoint)rx.RemoteEndPoint).Address;
                if (root.TryGetProperty("announce", out var annEl) && annEl.ValueKind == JsonValueKind.True)
                {
                    var peerPort = root.TryGetProperty("port", out var pEl) && pEl.TryGetInt32(out var pp) && pp is >= 1 and <= 65535
                        ? pp : LocalSendConstants.DefaultPort;
                    var peerProto = root.TryGetProperty("protocol", out var prEl) && prEl.ValueKind == JsonValueKind.String
                        ? prEl.GetString() ?? "https" : "https";
                    long now = Environment.TickCount64;
                    var peerKey = (peer, fp);
                    if (_recentPeers.TryGetValue(peerKey, out var last) && now - last < 4500) continue;
                    if (_recentPeers.Count >= 256)
                    {
                        foreach (var expired in _recentPeers.Where(p => now - p.Value >= 4500).ToArray()) _recentPeers.Remove(expired.Key);
                        if (_recentPeers.Count >= 256) continue;
                    }
                    _recentPeers[peerKey] = now;
                    var reply = BuildAnnouncementBytes(announce: false);
                    try { await SendMulticastAllInterfacesAsync(reply, multicastEp, ct).ConfigureAwait(false); } catch { }
                    if (_registrationSlots.Wait(0)) _ = RegisterWithPeerAsync(peer, peerPort, peerProto, fp, ct);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch { }
        }
    }

    async Task AcceptLoopAsync(TcpListener tcp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await tcp.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                try { await Task.Delay(200, ct).ConfigureAwait(false); } catch { break; }
                continue;
            }

            if (!_connPermits.Wait(0))
            {
                try { client.Dispose(); } catch { }
                continue;
            }
            if (!TryEnterRef())
            {
                _connPermits.Release();
                try { client.Dispose(); } catch { }
                break;
            }

            _ = Task.Run(() => HandleHttpClientAsync(client, ct));
        }
    }

    bool TryEnterRef()
    {
        while (true)
        {
            int cur = Volatile.Read(ref _activeRefs);
            if (cur < 0) return false;
            if (Interlocked.CompareExchange(ref _activeRefs, cur + 1, cur) == cur) return true;
        }
    }

    void ExitRef()
    {
        int next = Interlocked.Decrement(ref _activeRefs);
        if (next == int.MinValue) _allRefsDone.TrySetResult();
    }

    async Task HandleHttpClientAsync(TcpClient client, CancellationToken ct)
    {
        try
        {
            using (client)
            {
                if (_interfaceAllowed != null && client.Client.LocalEndPoint is IPEndPoint local &&
                    !IPAddress.IsLoopback(local.Address) && !EnumerateAddresses().ContainsKey(local.Address)) return;
                client.NoDelay = true;
                var peerAddress = (client.Client.RemoteEndPoint as IPEndPoint)?.Address;
                using var netStream = client.GetStream();
                using var hdrCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                hdrCts.CancelAfter(TimeSpan.FromSeconds(15));

                var peekBuf = new byte[1];
                int peeked = await client.Client.ReceiveAsync(peekBuf, SocketFlags.Peek, hdrCts.Token).ConfigureAwait(false);
                if (peeked == 0) return;

                Stream stream = netStream;
                SslStream? sslStream = null;
                if (peekBuf[0] == 0x16)
                {
                    sslStream = new SslStream(netStream, leaveInnerStreamOpen: true);
                    await sslStream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _tlsCert,
                        ClientCertificateRequired = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    }, hdrCts.Token).ConfigureAwait(false);
                    stream = sslStream;
                }
                using var _sslScope = sslStream;

                var headerBytes = await ReadHttpHeadersAsync(stream, hdrCts.Token).ConfigureAwait(false);
                if (headerBytes is null) return;

                var headerText = Encoding.ASCII.GetString(headerBytes);
                var lines = headerText.Split("\r\n", StringSplitOptions.None);
                if (lines.Length == 0) return;

                var reqParts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (reqParts.Length < 2)
                {
                    await WriteJsonResponseAsync(stream, 400, "Bad Request", new { error = "bad request" }, ct).ConfigureAwait(false);
                    return;
                }

                var method = reqParts[0].ToUpperInvariant();
                var rawTarget = reqParts[1];
                var qIdx = rawTarget.IndexOf('?');
                var path = qIdx >= 0 ? rawTarget[..qIdx] : rawTarget;
                var query = ParseQueryString(qIdx >= 0 ? rawTarget[(qIdx + 1)..] : "");

                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 1; i < lines.Length; i++)
                {
                    if (string.IsNullOrEmpty(lines[i])) break;
                    var colon = lines[i].IndexOf(':');
                    if (colon > 0)
                        headers[lines[i][..colon].Trim()] = lines[i][(colon + 1)..].Trim();
                }

                if (headers.TryGetValue("Expect", out var expect) &&
                    expect.Contains("100-continue", StringComparison.OrdinalIgnoreCase))
                {
                    var cont = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
                    await stream.WriteAsync(cont, ct).ConfigureAwait(false);
                    await stream.FlushAsync(ct).ConfigureAwait(false);
                }

                switch (method, path)
                {
                    case ("GET", "/api/localsend/v2/info"):
                        await WriteJsonResponseAsync(stream, 200, "OK", BuildInfo(), ct).ConfigureAwait(false);
                        break;

                    case ("POST", "/api/localsend/v2/register"):
                        await DrainSmallBodyAsync(stream, headers, ct).ConfigureAwait(false);
                        await WriteJsonResponseAsync(stream, 200, "OK", BuildInfo(), ct).ConfigureAwait(false);
                        break;

                    case ("POST", "/api/localsend/v2/prepare-upload"):
                        await HandlePrepareUploadAsync(stream, headers, peerAddress, ct).ConfigureAwait(false);
                        break;

                    case ("POST", "/api/localsend/v2/upload"):
                        await HandleUploadAsync(stream, headers, query, peerAddress, ct).ConfigureAwait(false);
                        break;

                    case ("POST", "/api/localsend/v2/cancel"):
                        await DrainSmallBodyAsync(stream, headers, ct).ConfigureAwait(false);
                        if (query.TryGetValue("sessionId", out var cancelSid) &&
                            _sessions.TryGetValue(cancelSid, out var cancelSession) &&
                            Equals(cancelSession.PeerAddress, peerAddress))
                            CancelSession(cancelSid);
                        await WriteJsonResponseAsync(stream, 200, "OK", new { ok = true }, ct).ConfigureAwait(false);
                        break;

                    default:
                        await WriteJsonResponseAsync(stream, 404, "Not Found", new { error = "not found" }, ct).ConfigureAwait(false);
                        break;
                }
            }
        }
        catch { }
        finally
        {
            _connPermits.Release();
            ExitRef();
        }
    }

    async Task HandlePrepareUploadAsync(Stream stream, Dictionary<string, string> headers, IPAddress? peerAddress, CancellationToken ct)
    {
        var bodyBytes = await ReadSmallBodyAsync(stream, headers, 512 * 1024, ct).ConfigureAwait(false);
        if (bodyBytes is null)
        {
            await WriteJsonResponseAsync(stream, 413, "Payload Too Large", new { error = "body too large" }, ct).ConfigureAwait(false);
            return;
        }

        LocalSendPrepareUploadRequest? req;
        try
        {
            req = JsonSerializer.Deserialize<LocalSendPrepareUploadRequest>(bodyBytes, JsonOpts);
        }
        catch
        {
            await WriteJsonResponseAsync(stream, 400, "Bad Request", new { error = "invalid json" }, ct).ConfigureAwait(false);
            return;
        }

        if (req?.Files is null || req.Files.Count == 0)
        {
            await WriteJsonResponseAsync(stream, 400, "Bad Request", new { error = "no files" }, ct).ConfigureAwait(false);
            return;
        }

        PruneExpiredSessions();
        var peerAlias = string.IsNullOrWhiteSpace(req.Info?.Alias) ? "LocalSend 设备" : req.Info!.Alias.Trim();

        long totalSize = 0;
        foreach (var kv in req.Files)
        {
            if (kv.Value is null || kv.Value.Size < 0 || kv.Value.Size > LocalSendConstants.MaxFileBytes)
            {
                await WriteJsonResponseAsync(stream, 403, "Forbidden", new { error = "file too large" }, ct).ConfigureAwait(false);
                return;
            }
            totalSize += kv.Value.Size;
        }

        var fingerprint = req.Info?.Fingerprint;
        var prepareKey = peerAddress is not null && !string.IsNullOrWhiteSpace(fingerprint)
            ? JsonSerializer.Serialize(new
            {
                peerAddress = peerAddress.ToString(),
                fingerprint,
                files = req.Files.OrderBy(x => x.Key, StringComparer.Ordinal)
                    .Select(x => new { x.Key, x.Value.Id, x.Value.FileName, x.Value.Size, x.Value.Sha256 })
            })
            : null;
        var prior = FindRecentPrepare(prepareKey);
        if (prior is not null)
        {
            await WritePrepareResponseAsync(stream, prior, ct).ConfigureAwait(false);
            return;
        }

        if (_onPrepareUpload is not null)
        {
            var firstName = req.Files.Values.FirstOrDefault()?.FileName ?? "file.bin";
            var summaryName = req.Files.Count == 1 ? firstName : $"{firstName} 等 {req.Files.Count} 个文件";
            bool accepted = false;
            try { accepted = await _onPrepareUpload(peerAlias, summaryName, totalSize).ConfigureAwait(false); }
            catch { accepted = false; }
            if (!accepted)
            {
                await WriteJsonResponseAsync(stream, 403, "Forbidden", new { error = "rejected" }, ct).ConfigureAwait(false);
                return;
            }
        }

        var sessionId = Guid.NewGuid().ToString("N")[..16];
        var session = new UploadSession(sessionId, peerAlias) { PrepareKey = prepareKey, PeerAddress = peerAddress };
        foreach (var kv in req.Files)
        {
            var fileId = string.IsNullOrWhiteSpace(kv.Key) ? (kv.Value.Id ?? Guid.NewGuid().ToString("N")[..8]) : kv.Key;
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            var safeName = SanitizeFileName(kv.Value.FileName);
            session.Files[fileId] = new UploadFileEntry
            {
                FileId = fileId,
                FileName = safeName,
                ExpectedSize = kv.Value.Size,
                ExpectedSha256 = kv.Value.Sha256,
                Token = token
            };
        }

        lock (_gate)
        {
            ct.ThrowIfCancellationRequested();
            prior = FindRecentPrepare(prepareKey);
            if (prior is null) _sessions[sessionId] = session;
        }
        await WritePrepareResponseAsync(stream, prior ?? session, ct).ConfigureAwait(false);
    }

    UploadSession? FindRecentPrepare(string? key) =>
        key is null ? null : _sessions.Values.FirstOrDefault(session =>
            session.PrepareKey == key && Environment.TickCount64 - session.CreatedTickMs <= 60_000 &&
            session.Files.Values.All(file => Volatile.Read(ref file.State) != 3));

    static Task WritePrepareResponseAsync(Stream stream, UploadSession session, CancellationToken ct) =>
        WriteJsonResponseAsync(stream, 200, "OK", new LocalSendPrepareUploadResponse(
            session.SessionId, session.Files.ToDictionary(x => x.Key, x => x.Value.Token)), ct);

    async Task HandleUploadAsync(
        Stream stream,
        Dictionary<string, string> headers,
        Dictionary<string, string> query,
        IPAddress? peerAddress,
        CancellationToken ct)
    {
        if (!query.TryGetValue("sessionId", out var sessionId) ||
            !query.TryGetValue("fileId", out var fileId) ||
            !query.TryGetValue("token", out var token) ||
            !_sessions.TryGetValue(sessionId, out var session) ||
            !Equals(session.PeerAddress, peerAddress) ||
            !session.Files.TryGetValue(fileId, out var entry) ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(entry.Token), Encoding.UTF8.GetBytes(token)))
        {
            await WriteJsonResponseAsync(stream, 403, "Forbidden", new { error = "invalid session or token" }, ct).ConfigureAwait(false);
            return;
        }

        var previousState = Interlocked.CompareExchange(ref entry.State, 1, 0);
        if (previousState == 2)
        {
            if (headers.TryGetValue("Transfer-Encoding", out var retryEncoding) &&
                retryEncoding.Contains("chunked", StringComparison.OrdinalIgnoreCase))
            {
                await StreamChunkedBodyToStreamAsync(stream, Stream.Null, LocalSendConstants.MaxFileBytes, ct).ConfigureAwait(false);
            }
            else if (headers.TryGetValue("Content-Length", out var retryLength) &&
                     long.TryParse(retryLength, out var length) && length >= 0 && length <= LocalSendConstants.MaxFileBytes)
            {
                await StreamFixedBodyToStreamAsync(stream, Stream.Null, length, null, ct).ConfigureAwait(false);
            }
            await WriteJsonResponseAsync(stream, 200, "OK", new { ok = true }, ct).ConfigureAwait(false);
            return;
        }
        if (previousState != 0)
        {
            await WriteJsonResponseAsync(stream, 409, "Conflict", new { error = "duplicate upload" }, ct).ConfigureAwait(false);
            return;
        }

        var partPath = Path.Combine(_saveDir, $".localsend_{sessionId}_{Guid.NewGuid():N}.part");
        entry.PartPath = partPath;
        long bytesWritten = 0;

        var uploadKey = $"{sessionId}:{fileId}";
        using var uploadCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _activeUploads[uploadKey] = uploadCts;
        try
        {
            await using (var fs = new FileStream(partPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, useAsync: true))
            {
                if (headers.TryGetValue("Transfer-Encoding", out var te) &&
                    te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                {
                    bytesWritten = await StreamChunkedBodyToStreamAsync(stream, fs, LocalSendConstants.MaxFileBytes, uploadCts.Token, 0, _onProgress).ConfigureAwait(false);
                }
                else if (headers.TryGetValue("Content-Length", out var clStr) &&
                    long.TryParse(clStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var contentLen) &&
                    contentLen >= 0 &&
                    contentLen <= LocalSendConstants.MaxFileBytes)
                {
                    bytesWritten = await StreamFixedBodyToStreamAsync(stream, fs, contentLen, _onProgress, uploadCts.Token).ConfigureAwait(false);
                }
                else
                {
                    throw new InvalidDataException("Missing or invalid Content-Length");
                }
                await fs.FlushAsync(uploadCts.Token).ConfigureAwait(false);
            }

            if (entry.ExpectedSize >= 0 && bytesWritten != entry.ExpectedSize)
            {
                throw new InvalidDataException($"Size mismatch: expected {entry.ExpectedSize}, got {bytesWritten}");
            }

            if (!string.IsNullOrWhiteSpace(entry.ExpectedSha256))
            {
                await using var received = File.OpenRead(partPath);
                var hash = await SHA256.HashDataAsync(received, uploadCts.Token).ConfigureAwait(false);
                if (!string.Equals(Convert.ToHexString(hash), entry.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    received.Close();
                    TryDeleteFile(partPath);
                    entry.PartPath = null;
                    Volatile.Write(ref entry.State, 3);
                    await WriteJsonResponseAsync(stream, 422, "Unprocessable Content", new { error = "checksum mismatch" }, ct).ConfigureAwait(false);
                    return;
                }
            }

            if (Volatile.Read(ref entry.State) == 3 || ct.IsCancellationRequested || uploadCts.IsCancellationRequested)
            {
                TryDeleteFile(partPath);
                await WriteJsonResponseAsync(stream, 499, "Canceled", new { error = "canceled" }, ct).ConfigureAwait(false);
                return;
            }

            var finalPath = MovePartToUniqueTarget(partPath, entry.FileName);
            entry.PartPath = null;
            Volatile.Write(ref entry.State, 2);

            try { _onFileReceived?.Invoke(finalPath, bytesWritten); } catch { }
            await WriteJsonResponseAsync(stream, 200, "OK", new { ok = true }, ct).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            if (Volatile.Read(ref entry.State) == 2)
            {
                _onLog?.Invoke($"LocalSend 文件已保存，但发送确认失败({entry.FileName}): {e.Message}");
                return;
            }
            TryDeleteFile(partPath);
            entry.PartPath = null;
            Volatile.Write(ref entry.State, 3);
            _onLog?.Invoke($"LocalSend 接收文件失败({entry.FileName}): {e.Message}");
            try { await WriteJsonResponseAsync(stream, 500, "Internal Server Error", new { error = "upload failed" }, ct).ConfigureAwait(false); } catch { }
        }
        finally
        {
            _activeUploads.TryRemove(uploadKey, out _);
        }
    }

    string MovePartToUniqueTarget(string partPath, string safeName)
    {
        var stem = Path.GetFileNameWithoutExtension(safeName);
        var ext = Path.GetExtension(safeName);
        var stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");

        for (int attempt = 0; attempt < 1000; attempt++)
        {
            var candidateName = attempt switch
            {
                0 => safeName,
                1 => $"{stem}_{stamp}{ext}",
                _ => $"{stem}_{stamp}_{attempt - 1}{ext}"
            };
            var target = Path.Combine(_saveDir, candidateName);
            try
            {
                // 仅当目标不存在时原子创建占位，避免覆盖同名文件
                using (new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
                try
                {
                    File.Move(partPath, target, overwrite: true);
                    return target;
                }
                catch
                {
                    TryDeleteFile(target);
                    throw;
                }
            }
            catch (IOException) when (File.Exists(target))
            {
            }
        }

        var fallback = Path.Combine(_saveDir, $"{stem}_{Guid.NewGuid():N}{ext}");
        File.Move(partPath, fallback, overwrite: false);
        return fallback;
    }

    void CancelSession(string sessionId)
    {
        if (_sessions.TryRemove(sessionId, out var session))
        {
            foreach (var entry in session.Files.Values)
            {
                Volatile.Write(ref entry.State, 3);
                if (entry.PartPath is { } p) TryDeleteFile(p);
            }
        }
    }

    void PruneExpiredSessions()
    {
        var now = Environment.TickCount64;
        foreach (var kv in _sessions)
        {
            if (now - kv.Value.CreatedTickMs > 30 * 60 * 1000L &&
                !kv.Value.Files.Values.Any(entry => Volatile.Read(ref entry.State) == 1))
                CancelSession(kv.Key);
        }
    }

    static string SanitizeFileName(string? rawName)
    {
        var safe = Path.GetFileName(rawName?.Trim() ?? "");
        foreach (var ch in Path.GetInvalidFileNameChars())
            safe = safe.Replace(ch, '_');
        safe = safe.Trim().TrimEnd('.', ' ');
        if (string.IsNullOrWhiteSpace(safe) || safe is "." or "..")
            safe = "file.bin";
        var stem = Path.GetFileNameWithoutExtension(safe);
        if (ReservedDosNames.Contains(stem))
            safe = "_" + safe;
        return safe;
    }

    static void TryDeleteFile(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    static async Task<byte[]?> ReadHttpHeadersAsync(Stream stream, CancellationToken ct)
    {
        const int maxHeaderBytes = 32 * 1024;
        var buf = new byte[4096];
        using var ms = new MemoryStream();
        while (ms.Length < maxHeaderBytes)
        {
            int b = await ReadSingleByteAsync(stream, buf, ct).ConfigureAwait(false);
            if (b < 0) return null;
            ms.WriteByte((byte)b);
            if (ms.Length >= 4)
            {
                var arr = ms.GetBuffer();
                var len = (int)ms.Length;
                if (arr[len - 4] == '\r' && arr[len - 3] == '\n' && arr[len - 2] == '\r' && arr[len - 1] == '\n')
                    return ms.ToArray();
            }
        }
        return null;
    }

    static async Task<int> ReadSingleByteAsync(Stream stream, byte[] oneByteBuf, CancellationToken ct)
    {
        int n = await stream.ReadAsync(oneByteBuf.AsMemory(0, 1), ct).ConfigureAwait(false);
        return n == 0 ? -1 : oneByteBuf[0];
    }

    static async Task<byte[]?> ReadSmallBodyAsync(Stream stream, Dictionary<string, string> headers, int maxBytes, CancellationToken ct)
    {
        if (headers.TryGetValue("Transfer-Encoding", out var te) &&
            te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
        {
            using var ms = new MemoryStream();
            await StreamChunkedBodyToStreamAsync(stream, ms, maxBytes, ct).ConfigureAwait(false);
            return ms.ToArray();
        }
        if (!headers.TryGetValue("Content-Length", out var clStr) ||
            !int.TryParse(clStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var len) ||
            len < 0)
        {
            return [];
        }
        if (len > maxBytes) return null;
        var body = new byte[len];
        await stream.ReadExactlyAsync(body, ct).ConfigureAwait(false);
        return body;
    }

    static async Task DrainSmallBodyAsync(Stream stream, Dictionary<string, string> headers, CancellationToken ct)
    {
        _ = await ReadSmallBodyAsync(stream, headers, 64 * 1024, ct).ConfigureAwait(false);
    }

    static async Task<long> StreamFixedBodyToStreamAsync(Stream stream, Stream destination, long contentLen, Action<long, long>? onProgress, CancellationToken ct)
    {
        var buf = ArrayPool<byte>.Shared.Rent(64 * 1024);
        long remaining = contentLen;
        long total = 0;
        long lastTick = 0;
        try
        {
            while (remaining > 0)
            {
                int toRead = (int)Math.Min(buf.Length, remaining);
                int n = await stream.ReadAsync(buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n == 0) throw new EndOfStreamException("上传连接提前断开");
                await destination.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                remaining -= n;
                total += n;
                var now = Environment.TickCount64;
                if (now - lastTick >= 80)
                {
                    lastTick = now;
                    try { onProgress?.Invoke(total, contentLen); } catch { }
                }
            }
            try { onProgress?.Invoke(total, contentLen); } catch { }
            return total;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    static async Task<long> StreamChunkedBodyToStreamAsync(Stream stream, Stream dst, long maxBytes, CancellationToken ct, long expectedTotal = 0, Action<long, long>? onProgress = null)
    {
        var one = new byte[1];
        var buf = ArrayPool<byte>.Shared.Rent(64 * 1024);
        long total = 0;
        long lastTick = 0;
        try
        {
            while (true)
            {
                var line = await ReadAsciiLineAsync(stream, one, ct).ConfigureAwait(false);
                var semi = line.IndexOf(';');
                if (semi >= 0) line = line[..semi];
                if (!int.TryParse(line.Trim(), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var chunkSize) || chunkSize < 0)
                    throw new InvalidDataException("无效 chunked 长度");
                if (chunkSize == 0)
                {
                    // consume trailing CRLF
                    _ = await ReadAsciiLineAsync(stream, one, ct).ConfigureAwait(false);
                    break;
                }
                if (total + chunkSize > maxBytes)
                    throw new InvalidDataException("文件超过大小上限");

                int rem = chunkSize;
                while (rem > 0)
                {
                    int toRead = Math.Min(buf.Length, rem);
                    int n = await stream.ReadAsync(buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                    if (n == 0) throw new EndOfStreamException("chunked 流提前断开");
                    await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                    rem -= n;
                    total += n;
                    var now = Environment.TickCount64;
                    if (now - lastTick >= 80)
                    {
                        lastTick = now;
                        try { onProgress?.Invoke(total, expectedTotal); } catch { }
                    }
                }
                _ = await ReadAsciiLineAsync(stream, one, ct).ConfigureAwait(false);
            }
            try { onProgress?.Invoke(total, expectedTotal > 0 ? expectedTotal : total); } catch { }
            return total;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    static async Task<string> ReadAsciiLineAsync(Stream stream, byte[] one, CancellationToken ct)
    {
        using var ms = new MemoryStream(64);
        while (ms.Length < 4096)
        {
            int b = await ReadSingleByteAsync(stream, one, ct).ConfigureAwait(false);
            if (b < 0) throw new EndOfStreamException();
            if (b == '\n') break;
            if (b != '\r') ms.WriteByte((byte)b);
        }
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    static Dictionary<string, string> ParseQueryString(string query)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(query)) return dict;
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq > 0)
            {
                var k = Uri.UnescapeDataString(pair[..eq]);
                var v = Uri.UnescapeDataString(pair[(eq + 1)..]);
                dict[k] = v;
            }
        }
        return dict;
    }

    static async Task WriteJsonResponseAsync(Stream stream, int code, string reason, object payload, CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOpts);
        var hdr = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {code} {reason}\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Connection: close\r\n\r\n");
        await stream.WriteAsync(hdr, ct).ConfigureAwait(false);
        await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    void StopInternalLocked()
    {
        IsRunning = false;
        try { _cts?.Cancel(); } catch { }
        try { _tcp?.Stop(); } catch { }
        try { _udp?.Dispose(); } catch { }
        _tcp = null;
        _udp = null;
    }

    public void Dispose()
    {
        Task? t1, t2, t3;
        CancellationTokenSource? cts;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            t1 = _acceptTask;
            t2 = _udpRxTask;
            t3 = _udpAnnounceTask;
            StopInternalLocked();
            cts = _cts;
            _cts = null;
        }
        foreach (var sid in _sessions.Keys.ToArray())
            CancelSession(sid);
        try { Task.WaitAll(new[] { t1, t2, t3 }.Where(t => t is not null).ToArray()!, 1000); } catch { }
        if (Interlocked.Add(ref _activeRefs, int.MinValue) > int.MinValue)
        {
            try { _allRefsDone.Task.Wait(1500); } catch { }
        }
        cts?.Dispose();
        _connPermits.Dispose();
        try { _tlsCert.Dispose(); } catch { }
    }
}
