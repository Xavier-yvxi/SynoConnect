using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace BtProximity.Protocol;

/// <summary>IPC 命名管道长度前缀帧工具:4 字节大端长度 + IpcCodec 帧。</summary>
public static class IpcPipeFraming
{
    public const string DefaultPipeName = "BtProximity.Ipc.v1";
    public const int LengthPrefixLen = 4;
    public const int MaxFrameLen = IpcCodec.HeaderLen + IpcCodec.MaxPayload + IpcCodec.MacLen;

    public static async Task WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> frame, CancellationToken ct = default)
    {
        if (frame.Length > MaxFrameLen) throw new ArgumentException($"IPC 帧过大: {frame.Length} > {MaxFrameLen}", nameof(frame));
        var buf = new byte[LengthPrefixLen + frame.Length];
        BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)frame.Length);
        frame.Span.CopyTo(buf.AsSpan(LengthPrefixLen));
        await stream.WriteAsync(buf, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>读取一帧。EOF 返回 (None, null); 超长返回 (TooLarge, null); 非法长度返回 (BadLength, null)。</summary>
    public static Task<(IpcError Error, byte[]? Frame)> ReadFrameAsync(Stream stream, CancellationToken ct = default) =>
        ReadFrameCoreAsync(stream, onPartialCancel: null, ct);

    internal static async Task<(IpcError Error, byte[]? Frame)> ReadFrameCoreAsync(Stream stream, Action? onPartialCancel, CancellationToken ct)
    {
        var header = new byte[LengthPrefixLen];
        if (!await ReadExactAsync(stream, header, alreadyMidFrame: false, onPartialCancel, ct).ConfigureAwait(false))
            return (IpcError.None, null);

        uint len = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (len > MaxFrameLen)
            return (IpcError.TooLarge, null);
        if (len < IpcCodec.HeaderLen + IpcCodec.MacLen)
            return (IpcError.BadLength, null);

        var frame = new byte[len];
        if (!await ReadExactAsync(stream, frame, alreadyMidFrame: true, onPartialCancel, ct).ConfigureAwait(false))
            return (IpcError.None, null);

        return (IpcError.None, frame);
    }

    static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, bool alreadyMidFrame, Action? onPartialCancel, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n;
            try
            {
                n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                if (alreadyMidFrame || offset > 0)
                    onPartialCancel?.Invoke();
                throw;
            }
            if (n == 0) return false;
            offset += n;
        }
        return true;
    }
}

/// <summary>IPC 命名管道收发公共基类,内置 IpcCodec 校验与 IpcReplayGuard 防重放。</summary>
public abstract class IpcPipeEndpoint : IDisposable
{
    readonly byte[] _key;
    readonly TimeSpan? _replayWindow;
    readonly Action<IpcError>? _onError;
    readonly SemaphoreSlim _writeLock = new(1, 1);
    readonly CancellationTokenSource _disposeCts = new();
    protected readonly object StateLock = new();
    IpcReplayGuard _replayGuard;
    uint _txSeq;
    volatile bool _disposed;
    int _resourceRefs = 1; // 1 = 实例自身持有; Dispose() 与所有活动异步操作退出后释放同步原语

    protected PipeStream? Pipe { get; set; }
    protected bool IsDisposed => _disposed;

    public string PipeName { get; }
    public bool IsConnected
    {
        get
        {
            lock (StateLock)
                return !_disposed && Pipe?.IsConnected == true;
        }
    }

    protected IpcPipeEndpoint(string pipeName, byte[] key, TimeSpan? replayWindow, Action<IpcError>? onError)
    {
        if (string.IsNullOrWhiteSpace(pipeName)) throw new ArgumentException("管道名不能为空", nameof(pipeName));
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != IpcKeyStore.KeyLen) throw new ArgumentException($"IPC 密钥长度必须为 {IpcKeyStore.KeyLen} 字节", nameof(key));
        PipeName = pipeName;
        _key = (byte[])key.Clone();
        _replayWindow = replayWindow;
        _onError = onError;
        _replayGuard = new IpcReplayGuard(_replayWindow);
    }

    protected bool TryEnterOp()
    {
        while (true)
        {
            int cur = Volatile.Read(ref _resourceRefs);
            if (cur == 0) return false;
            if (Interlocked.CompareExchange(ref _resourceRefs, cur + 1, cur) == cur)
                return true;
        }
    }

    protected void ExitOp()
    {
        if (Interlocked.Decrement(ref _resourceRefs) == 0)
        {
            _writeLock.Dispose();
            _disposeCts.Dispose();
        }
    }

    protected CancellationTokenSource CreateDisposeLinkedCts(CancellationToken ct) =>
        CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);

    protected void ResetSession()
    {
        lock (StateLock)
        {
            ResetSessionLocked();
        }
    }

    protected void ResetSessionLocked()
    {
        _replayGuard = new IpcReplayGuard(_replayWindow);
        _txSeq = 0;
    }

    protected bool TryAttachPipe(PipeStream newPipe)
    {
        PipeStream? oldPipe;
        lock (StateLock)
        {
            if (_disposed) return false;
            oldPipe = Pipe;
            Pipe = newPipe;
            ResetSessionLocked();
        }
        if (oldPipe is not null && !ReferenceEquals(oldPipe, newPipe))
        {
            try { oldPipe.Dispose(); } catch { }
        }
        return true;
    }

    protected void DisconnectIfCurrent(PipeStream expected)
    {
        bool match;
        lock (StateLock)
        {
            match = ReferenceEquals(Pipe, expected);
        }
        if (match) Disconnect();
    }

    public Task SendAsync(IpcType type, ReadOnlyMemory<byte> payload, CancellationToken ct = default) =>
        SendAsync(type, payload, DateTimeOffset.UtcNow, ct);

    public async Task SendAsync(IpcType type, ReadOnlyMemory<byte> payload, DateTimeOffset timestamp, CancellationToken ct = default)
    {
        if (!TryEnterOp()) throw new ObjectDisposedException(GetType().Name);
        try
        {
            using var linked = CreateDisposeLinkedCts(ct);
            try
            {
                await _writeLock.WaitAsync(linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested && IsDisposed)
            {
                throw new ObjectDisposedException(GetType().Name);
            }

            try
            {
                PipeStream pipe;
                byte[] frame;
                lock (StateLock)
                {
                    ObjectDisposedException.ThrowIf(_disposed, this);
                    pipe = Pipe ?? throw new InvalidOperationException("管道未连接");
                    var seq = unchecked(++_txSeq);
                    if (seq == 0) throw new InvalidOperationException("IPC 序列号已耗尽,请重连");
                    frame = IpcCodec.Encode(_key, type, seq, timestamp, payload.Span);
                }

                try
                {
                    await IpcPipeFraming.WriteFrameAsync(pipe, frame, linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested && IsDisposed)
                {
                    DisconnectIfCurrent(pipe);
                    throw new ObjectDisposedException(GetType().Name);
                }
                catch (Exception e) when (e is OperationCanceledException or IOException)
                {
                    DisconnectIfCurrent(pipe);
                    throw;
                }
            }
            finally { _writeLock.Release(); }
        }
        finally { ExitOp(); }
    }

    public async Task SendFrameAsync(ReadOnlyMemory<byte> frame, CancellationToken ct = default)
    {
        if (!TryEnterOp()) throw new ObjectDisposedException(GetType().Name);
        try
        {
            using var linked = CreateDisposeLinkedCts(ct);
            try
            {
                await _writeLock.WaitAsync(linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested && IsDisposed)
            {
                throw new ObjectDisposedException(GetType().Name);
            }

            try
            {
                PipeStream pipe;
                lock (StateLock)
                {
                    ObjectDisposedException.ThrowIf(_disposed, this);
                    pipe = Pipe ?? throw new InvalidOperationException("管道未连接");
                }

                try
                {
                    await IpcPipeFraming.WriteFrameAsync(pipe, frame, linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested && IsDisposed)
                {
                    DisconnectIfCurrent(pipe);
                    throw new ObjectDisposedException(GetType().Name);
                }
                catch (Exception e) when (e is OperationCanceledException or IOException)
                {
                    DisconnectIfCurrent(pipe);
                    throw;
                }
            }
            finally { _writeLock.Release(); }
        }
        finally { ExitOp(); }
    }

    /// <summary>接收下一条合法消息;非法帧丢弃并回调 onError;对端断开或帧长度头非法时断开并返回 null。</summary>
    public async Task<IpcMessage?> ReceiveAsync(CancellationToken ct = default)
    {
        if (!TryEnterOp()) throw new ObjectDisposedException(GetType().Name);
        try
        {
            using var linked = CreateDisposeLinkedCts(ct);
            while (true)
            {
                PipeStream? pipe;
                lock (StateLock)
                {
                    if (_disposed) return null;
                    pipe = Pipe;
                }
                if (pipe is null || !pipe.IsConnected) return null;

                (IpcError readErr, byte[]? frame) result;
                try
                {
                    result = await IpcPipeFraming.ReadFrameCoreAsync(pipe, () => DisconnectIfCurrent(pipe), linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested && IsDisposed)
                {
                    return null;
                }
                catch (IOException)
                {
                    DisconnectIfCurrent(pipe);
                    return null;
                }
                catch (ObjectDisposedException)
                {
                    return null;
                }

                if (result.readErr != IpcError.None)
                {
                    _onError?.Invoke(result.readErr);
                    DisconnectIfCurrent(pipe);
                    return null;
                }

                if (result.frame is null)
                {
                    DisconnectIfCurrent(pipe);
                    return null;
                }

                IpcError err;
                IpcMessage? msg;
                lock (StateLock)
                {
                    if (_disposed || !ReferenceEquals(Pipe, pipe)) return null;
                    err = IpcCodec.Decode(_key, result.frame, out msg);
                    if (err == IpcError.None)
                    {
                        err = msg is null ? IpcError.BadLength : _replayGuard.Check(msg, DateTimeOffset.UtcNow);
                    }
                }

                if (err != IpcError.None || msg is null)
                {
                    _onError?.Invoke(err == IpcError.None ? IpcError.BadLength : err);
                    continue;
                }

                return msg;
            }
        }
        finally { ExitOp(); }
    }

    public virtual void Disconnect()
    {
        PipeStream? pipe;
        lock (StateLock)
        {
            pipe = Pipe;
            Pipe = null;
        }
        if (pipe is not null)
        {
            try { pipe.Dispose(); } catch { /* 忽略关闭时的异常 */ }
        }
    }

    protected virtual void DisposeExtraPipes(PipeStream? alreadyDisposed) { }

    public void Dispose()
    {
        PipeStream? pipe;
        lock (StateLock)
        {
            if (_disposed) return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_key);
            pipe = Pipe;
            Pipe = null;
        }
        try { _disposeCts.Cancel(); } catch { }
        DisposeExtraPipes(pipe);
        if (pipe is not null)
        {
            try { pipe.Dispose(); } catch { }
        }
        ExitOp();
        GC.SuppressFinalize(this);
    }
}

/// <summary>IPC 命名管道服务端:ACL 仅 SYSTEM/Administrators(可关用于测试),可选校验对端进程名。</summary>
public sealed class IpcPipeServer : IpcPipeEndpoint
{
    const uint ProcessQueryLimitedInformation = 0x1000;
    const int ErrorInsufficientBuffer = 122;

    readonly bool _restrictAcl;
    readonly string? _requireProcessName;
    NamedPipeServerStream? _listenerPipe;
    bool _pipeNeedsDisconnect;

    public IpcPipeServer(
        string pipeName,
        byte[] key,
        bool restrictAcl = true,
        string? requireProcessName = null,
        TimeSpan? replayWindow = null,
        Action<IpcError>? onError = null)
        : base(pipeName, key, replayWindow, onError)
    {
        _restrictAcl = restrictAcl;
        _requireProcessName = requireProcessName;
    }

    public async Task WaitForConnectionAsync(CancellationToken ct = default)
    {
        if (!TryEnterOp()) throw new ObjectDisposedException(nameof(IpcPipeServer));
        try
        {
            Disconnect();

            NamedPipeServerStream server;
            lock (StateLock)
            {
                ObjectDisposedException.ThrowIf(IsDisposed, this);
                ResetSessionLocked();
                server = _listenerPipe ??= CreateServerStream(PipeName, _restrictAcl);
            }

            using var linked = CreateDisposeLinkedCts(ct);
            try
            {
                await server.WaitForConnectionAsync(linked.Token).ConfigureAwait(false);
            }
            catch (Exception e) when ((e is OperationCanceledException or IOException or ObjectDisposedException) && !ct.IsCancellationRequested && IsDisposed)
            {
                throw new ObjectDisposedException(nameof(IpcPipeServer));
            }
            catch
            {
                DropListenerPipe(server);
                throw;
            }

            if (_requireProcessName is not null && !VerifyClientProcess(server, _requireProcessName))
            {
                try { server.Disconnect(); } catch { }
                throw new UnauthorizedAccessException($"IPC 对端进程不是 {_requireProcessName}");
            }

            bool attached;
            lock (StateLock)
            {
                if (IsDisposed || !ReferenceEquals(_listenerPipe, server))
                {
                    attached = false;
                }
                else
                {
                    Pipe = server;
                    _pipeNeedsDisconnect = true;
                    ResetSessionLocked();
                    attached = true;
                }
            }

            if (!attached)
            {
                try { server.Disconnect(); } catch { }
                try { server.Dispose(); } catch { }
                throw new ObjectDisposedException(nameof(IpcPipeServer));
            }
        }
        finally
        {
            ExitOp();
        }
    }

    public override void Disconnect()
    {
        NamedPipeServerStream? listener = null;
        bool shouldDisconnect = false;
        lock (StateLock)
        {
            if (Pipe is NamedPipeServerStream active)
            {
                Pipe = null;
                listener = active;
                shouldDisconnect = _pipeNeedsDisconnect;
                _pipeNeedsDisconnect = false;
            }
            else if (_listenerPipe is not null && _pipeNeedsDisconnect)
            {
                listener = _listenerPipe;
                shouldDisconnect = true;
                _pipeNeedsDisconnect = false;
            }
        }
        if (listener is not null && shouldDisconnect)
        {
            try { listener.Disconnect(); }
            catch (Exception e) when (e is InvalidOperationException or IOException or ObjectDisposedException) { }
        }
    }

    void DropListenerPipe(NamedPipeServerStream target)
    {
        bool shouldDispose = false;
        lock (StateLock)
        {
            if (ReferenceEquals(_listenerPipe, target))
            {
                _listenerPipe = null;
                _pipeNeedsDisconnect = false;
                if (ReferenceEquals(Pipe, target)) Pipe = null;
                shouldDispose = true;
            }
        }
        if (shouldDispose)
        {
            try { target.Dispose(); } catch { }
        }
    }

    protected override void DisposeExtraPipes(PipeStream? alreadyDisposed)
    {
        NamedPipeServerStream? listener;
        lock (StateLock)
        {
            listener = _listenerPipe;
            _listenerPipe = null;
            _pipeNeedsDisconnect = false;
        }
        if (listener is not null && !ReferenceEquals(listener, alreadyDisposed))
        {
            try { listener.Dispose(); } catch { }
        }
    }

    static NamedPipeServerStream CreateServerStream(string pipeName, bool restrictAcl)
    {
        const PipeOptions options = PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance;
        const int bufferSize = 4096;
        if (restrictAcl && OperatingSystem.IsWindows())
        {
            var sec = new PipeSecurity();
            sec.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                sec.AddAccessRule(new PipeAccessRule(
                    new SecurityIdentifier(sid, null),
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));
            return NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, options, bufferSize, bufferSize, sec);
        }
        return new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, options, bufferSize, bufferSize);
    }

    static bool VerifyClientProcess(NamedPipeServerStream pipe, string expectedName)
    {
        if (!OperatingSystem.IsWindows()) return false;
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid)) return false;
        var actualPath = TryGetProcessImagePath(pid);
        if (string.IsNullOrEmpty(actualPath)) return false;

        // 若要求的是 LogonUI.exe,校验完整系统路径 %SystemRoot%\System32\LogonUI.exe,防止伪造同名进程。
        if (string.Equals(expectedName, "LogonUI.exe", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(expectedName, "LogonUI", StringComparison.OrdinalIgnoreCase))
        {
            var expectedPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "LogonUI.exe");
            return string.Equals(actualPath, expectedPath, StringComparison.OrdinalIgnoreCase);
        }

        if (Path.IsPathRooted(expectedName))
            return string.Equals(actualPath, expectedName, StringComparison.OrdinalIgnoreCase);

        var expected = expectedName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? expectedName[..^4]
            : expectedName;
        return string.Equals(Path.GetFileNameWithoutExtension(actualPath), expected, StringComparison.OrdinalIgnoreCase);
    }

    static string? TryGetProcessImagePath(uint pid)
    {
        var hProc = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (hProc == IntPtr.Zero) return null;
        try
        {
            uint size = 1024;
            var buf = new char[size];
            if (!QueryFullProcessImageNameW(hProc, 0, buf, ref size))
            {
                if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer) return null;
                size = 32768;
                buf = new char[size];
                if (!QueryFullProcessImageNameW(hProc, 0, buf, ref size)) return null;
            }
            return size == 0 ? null : new string(buf, 0, (int)size);
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle Pipe, out uint ClientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, [Out] char[] lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);
}

/// <summary>IPC 命名管道客户端。</summary>
public sealed class IpcPipeClient : IpcPipeEndpoint
{
    public IpcPipeClient(
        string pipeName,
        byte[] key,
        TimeSpan? replayWindow = null,
        Action<IpcError>? onError = null)
        : base(pipeName, key, replayWindow, onError)
    {
    }

    public async Task ConnectAsync(TimeSpan? timeout = null, CancellationToken ct = default)
    {
        if (timeout.HasValue && timeout.Value < TimeSpan.Zero && timeout.Value != Timeout.InfiniteTimeSpan)
            throw new ArgumentOutOfRangeException(nameof(timeout), "超时时间不能为负");

        if (!TryEnterOp()) throw new ObjectDisposedException(nameof(IpcPipeClient));
        try
        {
            Disconnect();
            ResetSession();

            var client = new NamedPipeClientStream(
                ".",
                PipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Anonymous);
            using var linked = CreateDisposeLinkedCts(ct);
            try
            {
                if (timeout.HasValue && timeout.Value != Timeout.InfiniteTimeSpan)
                {
                    int ms = (int)Math.Min(int.MaxValue, Math.Ceiling(timeout.Value.TotalMilliseconds));
                    await client.ConnectAsync(ms, linked.Token).ConfigureAwait(false);
                }
                else
                {
                    await client.ConnectAsync(linked.Token).ConfigureAwait(false);
                }

                if (!TryAttachPipe(client))
                {
                    client.Dispose();
                    throw new ObjectDisposedException(nameof(IpcPipeClient));
                }
            }
            catch (Exception e) when ((e is OperationCanceledException or IOException or ObjectDisposedException) && !ct.IsCancellationRequested && IsDisposed)
            {
                client.Dispose();
                throw new ObjectDisposedException(nameof(IpcPipeClient));
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }
        finally
        {
            ExitOp();
        }
    }
}
