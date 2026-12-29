using BtProximity.Protocol;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net.NetworkInformation;
using System.IO;

namespace BtProximity.App;

/// <summary>
/// 桌面端 LocalSend v2 接收服务封装（默认端口 53317，直接流式写入 Downloads\SynoConnect）。
/// </summary>
public sealed class LocalSendServer : IDisposable
{
    readonly LocalSendReceiverServer _inner;

    public int Port => _inner.Port;
    public bool IsRunning => _inner.IsRunning;
    public string? LastError => _inner.LastError;

    static readonly object IdentityGate = new();
    static X509Certificate2 LoadIdentity()
    {
        lock (IdentityGate)
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SynoConnect");
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, "localsend-identity.dpapi");
            if (File.Exists(path))
            {
                var bytes = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
                try
                {
                    var cert = new X509Certificate2(bytes, (string?)null, X509KeyStorageFlags.UserKeySet);
                    if (cert.HasPrivateKey && cert.NotAfter > DateTime.Now.AddDays(7)) return cert;
                    cert.Dispose();
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            using var identity = LocalSendReceiverServer.CreateSelfSignedTlsCert();
            var raw = identity.Export(X509ContentType.Pfx);
            try
            {
                var tmp = path + "." + Guid.NewGuid().ToString("N");
                File.WriteAllBytes(tmp, ProtectedData.Protect(raw, null, DataProtectionScope.CurrentUser));
                File.Move(tmp, path, true);
                return new X509Certificate2(identity);
            }
            finally { CryptographicOperations.ZeroMemory(raw); }
        }
    }

    volatile bool _allowPublic;
    volatile bool _allowDirect;
    public void SetNetworks(bool allowPublic, bool allowDirect) =>
        (_allowPublic, _allowDirect) = (allowPublic, allowDirect);

    readonly object _profilesGate = new();
    HashSet<int> _privateIndexes = new();
    long _refreshAfter;
    bool Allowed(NetworkInterface ni)
    {
        if (ni.Description.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase)) return _allowDirect;
        if (_allowPublic) return true;
        lock (_profilesGate)
        {
            if (Environment.TickCount64 >= _refreshAfter)
            {
                _privateIndexes = new();
                try
                {
                    dynamic locator = Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator")!)!;
                    dynamic svc = locator.ConnectServer(".", @"root\StandardCimv2");
                    foreach (dynamic profile in svc.ExecQuery("SELECT InterfaceIndex,NetworkCategory FROM MSFT_NetConnectionProfile"))
                    {
                        int category = Convert.ToInt32(profile.Properties_.Item("NetworkCategory").Value);
                        if (category is 1 or 2)
                            _privateIndexes.Add(Convert.ToInt32(profile.Properties_.Item("InterfaceIndex").Value));
                    }
                }
                catch { _privateIndexes.Clear(); }
                _refreshAfter = Environment.TickCount64 + 1500;
            }
            return _privateIndexes.Contains(ni.GetIPProperties().GetIPv4Properties().Index);
        }
    }

    public LocalSendServer(
        int port = LocalSendConstants.DefaultPort,
        string? alias = null,
        Func<string, string, long, Task<bool>>? onPrepareUpload = null,
        Action<string, long>? onFileReceived = null,
        Action<string>? onLog = null,
        Action<long, long>? onProgress = null,
        bool allowPublic = false, bool allowDirect = true)
    {
        var effectiveAlias = string.IsNullOrWhiteSpace(alias)
            ? $"SynoConnect ({Environment.MachineName})"
            : alias.Trim();
        SetNetworks(allowPublic, allowDirect);
        using var identity = LoadIdentity();
        _inner = new LocalSendReceiverServer(
            identity: identity, interfaceAllowed: Allowed,
            saveDir: SystemBridge.GetReceivedFilesDir(),
            port: port,
            alias: effectiveAlias,
            onPrepareUpload: onPrepareUpload,
            onFileReceived: onFileReceived,
            onLog: onLog,
            enableMulticast: true,
            onProgress: onProgress);
    }

    public bool Start() => _inner.Start();
    public void UpdateAlias(string alias) => _inner.UpdateAlias(alias);

    public void CancelCurrentUpload() => _inner.CancelCurrentUpload();

    public void Dispose() => _inner.Dispose();
}
