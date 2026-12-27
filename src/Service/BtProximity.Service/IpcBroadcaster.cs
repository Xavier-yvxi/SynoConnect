using System.Security.Cryptography;
using BtProximity.Core;
using BtProximity.Protocol;

namespace BtProximity.Service;

/// <summary>
/// 后台命名管道广播器:向 Credential Provider(LogonUI.exe)推送 DEVICE_NEAR / DEVICE_AWAY / HEARTBEAT。
/// 协议见 docs/protocol.md §4。绝不记录 IPC 密钥或载荷。
/// </summary>
public sealed class IpcBroadcaster : IDisposable
{
    readonly IpcKeyStore _keyStore = new();
    // 仅串行化 Configure/Dispose 生命周期变更；RunLoopAsync 与 UpdateState 绝不获取此锁，杜绝死锁。
    readonly object _lifecycleGate = new();
    int _lastState = (int)PresenceState.Unknown;
    int _unlockOncePending;
    long _unlockPulseUntilTickMs;
    CancellationTokenSource? _cts;
    Task? _loop;
    Task? _stoppingLoop;
    bool _reconfiguring;
    bool _disposed;
    string _pipeName = IpcPipeFraming.DefaultPipeName;
    string? _requireProc = "LogonUI.exe";
    string? _lastInvalidPipe;
    volatile bool _enabled;

    public bool IsEnabled => _enabled;

    /// <summary>校验管道名：拒绝路径遍历('..')、分隔符('\'、'/')、冒号、空白及控制字符。</summary>
    internal static bool IsValidPipeName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 128) return false;
        if (name.Contains("..", StringComparison.Ordinal)) return false;
        foreach (var ch in name)
        {
            if (ch is '\\' or '/' or ':' or '\0' || char.IsControl(ch) || char.IsWhiteSpace(ch))
                return false;
            if (!((ch is >= 'a' and <= 'z') || (ch is >= 'A' and <= 'Z') || (ch is >= '0' and <= '9') || ch is '.' or '_' or '-'))
                return false;
        }
        return true;
    }

    public void Configure(bool enabled, string? pipeName, string? requireProcessName)
    {
        string nextPipe;
        bool invalidPipe = false;
        string? invalidValue = null;

        if (string.IsNullOrWhiteSpace(pipeName))
        {
            nextPipe = IpcPipeFraming.DefaultPipeName;
        }
        else
        {
            var trimmed = pipeName.Trim();
            if (!IsValidPipeName(trimmed))
            {
                invalidPipe = true;
                invalidValue = trimmed;
                enabled = false;
                nextPipe = IpcPipeFraming.DefaultPipeName;
            }
            else
            {
                nextPipe = trimmed;
            }
        }

        var nextProc = string.IsNullOrWhiteSpace(requireProcessName) ? null : requireProcessName.Trim();

        CancellationTokenSource? oldCts;
        Task? oldLoop;
        lock (_lifecycleGate)
        {
            if (_disposed || _reconfiguring) return;
            if (invalidPipe)
            {
                if (_lastInvalidPipe != invalidValue)
                {
                    _lastInvalidPipe = invalidValue;
                    FileLog.Write("IPC: 管道名无效(禁止包含 '..'、'\\' 或非法字符)，已拒绝启用 IPC");
                }
            }
            else
            {
                _lastInvalidPipe = null;
            }

            if (_stoppingLoop is not null)
            {
                if (!_stoppingLoop.IsCompleted) return;
                _stoppingLoop = null;
            }

            if (_enabled == enabled && _pipeName == nextPipe && _requireProc == nextProc) return;
            (oldCts, oldLoop) = DetachLocked();
            if (oldLoop is not null) _stoppingLoop = oldLoop;
            _reconfiguring = true;
        }

        try
        {
            if (oldCts is not null)
            {
                var finished = StopAndDisposeCts(oldCts, oldLoop);
                if (!finished)
                {
                    FileLog.Write("IPC: 旧后台循环未在超时内退出，稍后重试应用新配置");
                    return;
                }
            }

            lock (_lifecycleGate)
            {
                if (ReferenceEquals(_stoppingLoop, oldLoop)) _stoppingLoop = null;
                if (_disposed) return;

                _enabled = enabled;
                _pipeName = nextPipe;
                _requireProc = nextProc;
                if (_enabled)
                {
                    _cts = new CancellationTokenSource();
                    var token = _cts.Token;
                    _loop = Task.Run(() => RunLoopAsync(nextPipe, nextProc, token), token);
                    FileLog.Write($"IPC: 已启用命名管道 {nextPipe} (requireProc={nextProc ?? "(any)"})");
                }
                else
                {
                    FileLog.Write("IPC: 已关闭");
                }
            }
        }
        finally
        {
            lock (_lifecycleGate) { _reconfiguring = false; }
        }
    }

    public void UpdateState(PresenceState state)
    {
        Volatile.Write(ref _lastState, (int)state);
    }

    /// <summary>触发一次远程解锁脉冲(向 CP 立即发送一次 DeviceNear，并在短窗口内避免被 Away 立即覆盖)。</summary>
    public bool TriggerUnlockOnce(TimeSpan? pulseDuration = null)
    {
        if (!_enabled) return false;
        var dur = pulseDuration ?? TimeSpan.FromSeconds(10);
        if (dur < TimeSpan.FromSeconds(1)) dur = TimeSpan.FromSeconds(1);
        Volatile.Write(ref _unlockPulseUntilTickMs, Environment.TickCount64 + (long)dur.TotalMilliseconds);
        Volatile.Write(ref _unlockOncePending, 1);
        return true;
    }

    /// <summary>取消尚未结束的远程解锁脉冲(例如收到立即锁屏指令时)。</summary>
    public void CancelUnlockPulse()
    {
        Volatile.Write(ref _unlockPulseUntilTickMs, 0);
        Volatile.Write(ref _unlockOncePending, 0);
    }

    DateTime TryGetKeyMtimeUtc()
    {
        try { return File.Exists(_keyStore.Path) ? File.GetLastWriteTimeUtc(_keyStore.Path) : DateTime.MinValue; }
        catch { return DateTime.MinValue; }
    }

    async Task RunLoopAsync(string pipeName, string? requireProc, CancellationToken ct)
    {
        IpcPipeServer? server = null;
        var keyMtimeUtc = DateTime.MinValue;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var curMtime = TryGetKeyMtimeUtc();
                if (server is null || (curMtime != DateTime.MinValue && curMtime != keyMtimeUtc))
                {
                    byte[]? key = null;
                    try
                    {
                        key = _keyStore.LoadOrCreate();
                        var nextServer = new IpcPipeServer(
                            pipeName,
                            key,
                            restrictAcl: true,
                            requireProcessName: requireProc,
                            onError: err => FileLog.Write($"IPC 收到非法帧: {err}"));
                        server?.Dispose();
                        server = nextServer;
                        keyMtimeUtc = TryGetKeyMtimeUtc();
                    }
                    finally
                    {
                        if (key is not null) CryptographicOperations.ZeroMemory(key);
                    }
                }

                try
                {
                    await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    FileLog.Write("IPC: 客户端已连接");
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (UnauthorizedAccessException e)
                {
                    FileLog.Write($"IPC 拒绝非法客户端: {e.Message}");
                    await SafeDelay(500, ct);
                    continue;
                }
                catch (Exception e)
                {
                    FileLog.Write($"IPC 等待连接异常: {e.GetType().Name} {e.Message}");
                    await SafeDelay(1000, ct);
                    continue;
                }

                // 将 PresenceState 映射为 CP 所需的靠近布尔态：Present=true，Away/Unknown=false
                // 从而确保 Present -> Unknown(如禁用蓝牙/撤销配对/BLE异常)立即发送 DeviceAway
                bool? sentNear = null;
                long nextHeartbeatTickMs = 0;
                while (server.IsConnected && !ct.IsCancellationRequested)
                {
                    var nowTick = Environment.TickCount64;
                    var pulseActive = nowTick < Volatile.Read(ref _unlockPulseUntilTickMs);
                    var forceNear = Interlocked.Exchange(ref _unlockOncePending, 0) == 1;
                    var cur = (PresenceState)Volatile.Read(ref _lastState);
                    var isNear = cur == PresenceState.Present || pulseActive || forceNear;

                    try
                    {
                        if (forceNear || sentNear != isNear)
                        {
                            var type = isNear ? IpcType.DeviceNear : IpcType.DeviceAway;
                            await server.SendAsync(type, ReadOnlyMemory<byte>.Empty, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);
                            sentNear = isNear;
                            nextHeartbeatTickMs = Environment.TickCount64 + 2000;
                        }
                        else if (nowTick >= nextHeartbeatTickMs)
                        {
                            await server.SendAsync(IpcType.Heartbeat, ReadOnlyMemory<byte>.Empty, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);
                            nextHeartbeatTickMs = Environment.TickCount64 + 2000;
                        }
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception e)
                    {
                        FileLog.Write($"IPC 发送失败,等待重连: {e.GetType().Name}");
                        break;
                    }

                    await SafeDelay(250, ct);
                }

                server.Disconnect();
                FileLog.Write("IPC: 客户端已断开");
            }
        }
        catch (Exception e)
        {
            FileLog.Write($"IPC 后台循环异常退出: {e.GetType().Name} {e.Message}");
        }
        finally
        {
            server?.Dispose();
        }
    }

    static async Task SafeDelay(int ms, CancellationToken ct)
    {
        try { await Task.Delay(ms, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
    }

    (CancellationTokenSource? Cts, Task? Loop) DetachLocked()
    {
        _enabled = false;
        var cts = _cts;
        var loop = _loop;
        _cts = null;
        _loop = null;
        return (cts, loop);
    }

    /// <summary>在锁外取消并等待后台循环结束；若超时未结束，推迟释放 CTS 避免 use-after-dispose。</summary>
    static bool StopAndDisposeCts(CancellationTokenSource cts, Task? loop)
    {
        try { cts.Cancel(); } catch { }
        bool finished;
        try
        {
            finished = loop is null || loop.Wait(TimeSpan.FromSeconds(3));
        }
        catch
        {
            finished = loop?.IsCompleted ?? true;
        }

        if (finished)
        {
            try { cts.Dispose(); } catch { }
        }
        else if (loop is not null)
        {
            _ = loop.ContinueWith(
                _ => { try { cts.Dispose(); } catch { } },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
        return finished;
    }

    public void Dispose()
    {
        CancellationTokenSource? oldCts;
        Task? oldLoop;
        lock (_lifecycleGate)
        {
            if (_disposed) return;
            _disposed = true;
            (oldCts, oldLoop) = DetachLocked();
        }
        if (oldCts is not null)
            StopAndDisposeCts(oldCts, oldLoop);
    }
}
