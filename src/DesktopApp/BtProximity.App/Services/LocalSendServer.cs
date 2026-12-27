using BtProximity.Protocol;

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

    public LocalSendServer(
        int port = LocalSendConstants.DefaultPort,
        Func<string, string, long, Task<bool>>? onPrepareUpload = null,
        Action<string, long>? onFileReceived = null,
        Action<string>? onLog = null,
        Action<long, long>? onProgress = null)
    {
        _inner = new LocalSendReceiverServer(
            saveDir: SystemBridge.GetReceivedFilesDir(),
            port: port,
            alias: $"SynoConnect ({Environment.MachineName})",
            onPrepareUpload: onPrepareUpload,
            onFileReceived: onFileReceived,
            onLog: onLog,
            enableMulticast: true,
            onProgress: onProgress);
    }

    public bool Start() => _inner.Start();

    public void CancelCurrentUpload() => _inner.CancelCurrentUpload();

    public void Dispose() => _inner.Dispose();
}
