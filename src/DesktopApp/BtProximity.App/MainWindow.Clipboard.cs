using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BtProximity.Protocol;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace BtProximity.App;

public sealed partial class MainWindow : Window
{
    string? _latestInFlightClipText;
    Task<bool>? _latestInFlightClipTask;
    long _nextPhoneClipOpId;
    long _latestPhoneClipOpId;
    bool _clipboardSeqWriteWarned;

    static string ClipboardSeqFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SynoConnect",
        "clipboard_seq.txt");

    void InitPersistedClipboardSeqLocked()
    {
        try
        {
            if (File.Exists(ClipboardSeqFilePath) &&
                long.TryParse(File.ReadAllText(ClipboardSeqFilePath).Trim(), out var saved) &&
                saved > _pcClipboardSeq)
            {
                _pcClipboardSeq = saved;
            }
        }
        catch { }
    }

    long NextPcClipboardSeqLocked()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        _pcClipboardSeq = now > _pcClipboardSeq ? now : _pcClipboardSeq + 1;
        try
        {
            var dir = Path.GetDirectoryName(ClipboardSeqFilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = ClipboardSeqFilePath + ".tmp";
            File.WriteAllText(tmp, _pcClipboardSeq.ToString());
            File.Move(tmp, ClipboardSeqFilePath, overwrite: true);
        }
        catch (Exception ex)
        {
            if (!_clipboardSeqWriteWarned)
            {
                _clipboardSeqWriteWarned = true;
                AppendClipboardHistory($"[警告] 剪贴板序号持久化失败: {ex.Message}");
            }
        }
        return _pcClipboardSeq;
    }

    void InitClipboardSync()
    {
        lock (_clipboardGate) InitPersistedClipboardSeqLocked();
        SwClipboardSync.IsOn = _config.ClipboardSyncEnabled;
        _clipboardSyncUiReady = true;
        SyncClipboardServerState();
        _ = PollLocalClipboardAsync();
    }

    void SyncClipboardServerState()
    {
        StopClipboardServer();
        if (!_config.ClipboardSyncEnabled)
        {
            TxtClipboardStatus.Text = "剪贴板同步已关闭";
            return;
        }
        if (!SystemBridge.TryLoadPairingKeys(out var pcId, out var key))
        {
            TxtClipboardStatus.Text = _isAdmin ? "未配对：请先在配对页生成密钥" : "需要管理员权限读取配对密钥";
            return;
        }

        try
        {
            var server = new ClipboardSyncServer(
                key,
                pcId,
                HandleClipboardSyncRequest,
                _config.ClipboardSyncPort,
                msg => AppendClipboardHistory($"[服务] {msg}"));
            server.Start();
            _clipboardServer = server;
            TxtClipboardStatus.Text = $"监听中（TCP {_config.ClipboardSyncPort} · AES-256-GCM 双向加密）";
        }
        catch (Exception ex)
        {
            TxtClipboardStatus.Text = $"启动失败: {ex.Message}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    void StopClipboardServer()
    {
        try { _clipboardServer?.Dispose(); } catch { }
        _clipboardServer = null;
    }

    static bool IsSecretClipboardText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        var span = text.AsSpan().TrimStart();
        return span.StartsWith(PairingCode.Prefix, StringComparison.OrdinalIgnoreCase)
            || span.StartsWith(PublicKeyCode.Prefix, StringComparison.OrdinalIgnoreCase);
    }

    static byte[] ComputeClipboardHash(string text) =>
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text));

    (ClipboardSyncStatus Status, long PcSeq, string? TextToSend) HandleClipboardSyncRequest(
        ClipboardSyncOp op,
        string? incomingText,
        long lastSeenPcSeq)
    {
        if (op == ClipboardSyncOp.PushAndPull && !string.IsNullOrEmpty(incomingText) && !IsSecretClipboardText(incomingText))
        {
            bool shouldApply = false;
            Task<bool>? existingInFlight = null;
            TaskCompletionSource<bool>? newTcs = null;
            long opId = 0;
            long prevLatestOpId = 0;
            lock (_clipboardGate)
            {
                if (string.Equals(incomingText, _latestInFlightClipText, StringComparison.Ordinal) &&
                    _latestInFlightClipTask is { IsCompleted: false } activeTask)
                {
                    existingInFlight = activeTask;
                }
                else if (!string.Equals(incomingText, _pcClipboardText, StringComparison.Ordinal) &&
                         !string.Equals(incomingText, _lastQueuedFromPhoneText, StringComparison.Ordinal))
                {
                    _lastQueuedFromPhoneText = incomingText;
                    _pendingPhoneClipApplies++;
                    shouldApply = true;
                    newTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _latestInFlightClipText = incomingText;
                    _latestInFlightClipTask = newTcs.Task;
                    opId = Interlocked.Increment(ref _nextPhoneClipOpId);
                    prevLatestOpId = Volatile.Read(ref _latestPhoneClipOpId);
                }
            }

            if (existingInFlight is not null)
            {
                bool ok = existingInFlight.Wait(5000) && existingInFlight.Result;
                if (!ok) return (ClipboardSyncStatus.Error, 0, null);
                lock (_clipboardGate)
                {
                    return (ClipboardSyncStatus.NoChange, _pcClipboardSeq, null);
                }
            }

            if (shouldApply && newTcs is not null)
            {
                var tcs = newTcs;
                int state = 0; // 0=pending, 1=running, 2=timed out
                int pendingReleased = 0;
                void ReleasePendingOnce()
                {
                    if (Interlocked.Exchange(ref pendingReleased, 1) != 0) return;
                    lock (_clipboardGate)
                    {
                        if (_pendingPhoneClipApplies > 0) _pendingPhoneClipApplies--;
                        if (string.Equals(_lastQueuedFromPhoneText, incomingText, StringComparison.Ordinal))
                            _lastQueuedFromPhoneText = null;
                        if (ReferenceEquals(_latestInFlightClipTask, tcs.Task))
                        {
                            _latestInFlightClipTask = null;
                            _latestInFlightClipText = null;
                        }
                    }
                }

                // 先发布 opId 再入队；若入队失败则立即回滚为之前的 opId，避免作废已排队的旧请求
                Volatile.Write(ref _latestPhoneClipOpId, opId);
                bool enqueued = DispatcherQueue.TryEnqueue(() =>
                {
                    if (Interlocked.CompareExchange(ref state, 1, 0) != 0)
                    {
                        ReleasePendingOnce();
                        tcs.TrySetResult(false);
                        return;
                    }
                    Interlocked.Exchange(ref pendingReleased, 1);
                    try
                    {
                        tcs.TrySetResult(ApplyPhoneTextToWindowsClipboard(incomingText, opId));
                    }
                    catch
                    {
                        tcs.TrySetResult(false);
                    }
                    finally
                    {
                        lock (_clipboardGate)
                        {
                            if (ReferenceEquals(_latestInFlightClipTask, tcs.Task))
                            {
                                _latestInFlightClipTask = null;
                                _latestInFlightClipText = null;
                            }
                        }
                    }
                });
                if (!enqueued)
                {
                    Interlocked.CompareExchange(ref _latestPhoneClipOpId, prevLatestOpId, opId);
                    ReleasePendingOnce();
                    tcs.TrySetResult(false);
                    return (ClipboardSyncStatus.Error, 0, null);
                }

                bool completed = tcs.Task.Wait(900);
                if (!completed)
                {
                    // 若任务尚未开始，置为 timed out 并立即释放一次挂起计数；若已在执行则等待其真实结果（上限 5s）
                    if (Interlocked.CompareExchange(ref state, 2, 0) == 1)
                    {
                        completed = tcs.Task.Wait(5000);
                    }
                    else
                    {
                        Interlocked.CompareExchange(ref _latestPhoneClipOpId, prevLatestOpId, opId);
                        ReleasePendingOnce();
                        tcs.TrySetResult(false);
                    }
                }
                if (!completed || !tcs.Task.Result)
                {
                    return (ClipboardSyncStatus.Error, 0, null);
                }

                // 本次推送已真实写入电脑剪贴板，返回更新后的序号但不把同一条文本回发给发送方
                lock (_clipboardGate)
                {
                    return (ClipboardSyncStatus.NoChange, _pcClipboardSeq, null);
                }
            }
        }

        lock (_clipboardGate)
        {
            if (_pcClipboardSeq > lastSeenPcSeq &&
                !string.IsNullOrEmpty(_pcClipboardText) &&
                !IsSecretClipboardText(_pcClipboardText) &&
                System.Text.Encoding.UTF8.GetByteCount(_pcClipboardText) <= ClipboardSyncProtocol.MaxTextBytes)
            {
                return (ClipboardSyncStatus.Ok, _pcClipboardSeq, _pcClipboardText);
            }
            return (ClipboardSyncStatus.NoChange, _pcClipboardSeq, null);
        }
    }

    bool ApplyPhoneTextToWindowsClipboard(string text, long opId)
    {
        try
        {
            if (_closed || Volatile.Read(ref _latestPhoneClipOpId) != opId)
            {
                lock (_clipboardGate)
                {
                    if (string.Equals(_lastQueuedFromPhoneText, text, StringComparison.Ordinal))
                        _lastQueuedFromPhoneText = null;
                }
                return false;
            }
            var ownerHwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
            if (!TrySetWin32ClipboardText(text, ownerHwnd, out var err))
            {
                lock (_clipboardGate)
                {
                    if (string.Equals(_lastQueuedFromPhoneText, text, StringComparison.Ordinal))
                        _lastQueuedFromPhoneText = null;
                }
                AppendClipboardHistory($"[写入失败] {err}");
                return false;
            }

            lock (_clipboardGate)
            {
                _lastAppliedFromPhoneText = text;
                _pcClipboardText = text;
                NextPcClipboardSeqLocked();
                if (string.Equals(_lastQueuedFromPhoneText, text, StringComparison.Ordinal))
                    _lastQueuedFromPhoneText = null;
            }

            TxtClipboardPreview.Text = text;
            TxtClipboardLastSync.Text = $"最近同步：{DateTime.Now:HH:mm:ss}（手机 → 电脑）";
            RecordRawClipboardItem(text);
            AppendClipboardHistory($"[{DateTime.Now:HH:mm:ss}] 手机 → 电脑: {TrimPreview(text)}");
            return true;
        }
        finally
        {
            lock (_clipboardGate)
            {
                if (_pendingPhoneClipApplies > 0) _pendingPhoneClipApplies--;
            }
        }
    }

    Task PollLocalClipboardAsync()
    {
        if (_closed || !_config.ClipboardSyncEnabled) return Task.CompletedTask;
        try
        {
            lock (_clipboardGate)
            {
                if (_pendingPhoneClipApplies > 0) return Task.CompletedTask;
            }

            var text = TryGetWin32ClipboardText(WinRT.Interop.WindowNative.GetWindowHandle(this), out var clipErr);
            if (string.IsNullOrEmpty(text)) return Task.CompletedTask;

            // 安全防护：绝不读取、记录或同步配对密钥串（btp1: / btp2pub:）及刚由“复制配对串”写入的敏感内容
            if (IsSecretClipboardText(text)) return Task.CompletedTask;
            if (System.Text.Encoding.UTF8.GetByteCount(text) > ClipboardSyncProtocol.MaxTextBytes)
            {
                return Task.CompletedTask;
            }

            byte[]? textHash = null;
            bool isNewLocalCopy = false;
            lock (_clipboardGate)
            {
                if (_pendingPhoneClipApplies > 0) return Task.CompletedTask;
                if (_suppressedClipboardHash is not null)
                {
                    textHash = ComputeClipboardHash(text);
                    if (CryptographicOperations.FixedTimeEquals(textHash, _suppressedClipboardHash))
                    {
                        return Task.CompletedTask;
                    }
                    _suppressedClipboardHash = null;
                }

                if (!string.Equals(text, _pcClipboardText, StringComparison.Ordinal))
                {
                    if (string.Equals(text, _lastAppliedFromPhoneText, StringComparison.Ordinal))
                    {
                        _lastAppliedFromPhoneText = null;
                        _pcClipboardText = text;
                    }
                    else
                    {
                        _pcClipboardText = text;
                        NextPcClipboardSeqLocked();
                        isNewLocalCopy = true;
                    }
                }
            }

            if (isNewLocalCopy && !_closed)
            {
                TxtClipboardPreview.Text = text;
                TxtClipboardLastSync.Text = $"最近更新：{DateTime.Now:HH:mm:ss}（电脑待同步到手机）";
                RecordRawClipboardItem(text);
                AppendClipboardHistory($"[{DateTime.Now:HH:mm:ss}] 电脑已复制: {TrimPreview(text)}");
            }
        }
        catch { }
        return Task.CompletedTask;
    }

    const uint CfUnicodeText = 13;
    const uint GmemMoveable = 0x0002;

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool EmptyClipboard();

    [DllImport("user32.dll")]
    static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll", SetLastError = true)]
    static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("user32.dll", SetLastError = true)]
    static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr GlobalFree(IntPtr hMem);

    static string? TryGetWin32ClipboardText(IntPtr ownerHwnd, out string? error)
    {
        error = null;
        if (!IsClipboardFormatAvailable(CfUnicodeText))
        {
            error = "当前剪贴板不含纯文本";
            return null;
        }

        bool opened = false;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (OpenClipboard(ownerHwnd) || OpenClipboard(IntPtr.Zero))
            {
                opened = true;
                break;
            }
            Thread.Sleep(15);
        }
        if (!opened)
        {
            error = $"OpenClipboard 被占用 ({Marshal.GetLastWin32Error()})";
            return null;
        }
        try
        {
            var hData = GetClipboardData(CfUnicodeText);
            if (hData == IntPtr.Zero) return null;
            var ptr = GlobalLock(hData);
            if (ptr == IntPtr.Zero) return null;
            try
            {
                return Marshal.PtrToStringUni(ptr);
            }
            finally
            {
                GlobalUnlock(hData);
            }
        }
        finally
        {
            CloseClipboard();
        }
    }

    static bool TrySetWin32ClipboardText(string text, IntPtr ownerHwnd, out string error)
    {
        error = "";
        var chars = text.ToCharArray();
        var bytes = (UIntPtr)((chars.Length + 1) * 2);
        var hGlobal = GlobalAlloc(GmemMoveable, bytes);
        if (hGlobal == IntPtr.Zero)
        {
            error = "GlobalAlloc failed";
            return false;
        }
        var ptr = GlobalLock(hGlobal);
        if (ptr == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            error = "GlobalLock failed";
            return false;
        }
        try
        {
            Marshal.Copy(chars, 0, ptr, chars.Length);
            Marshal.WriteInt16(ptr, chars.Length * 2, 0);
        }
        finally
        {
            GlobalUnlock(hGlobal);
        }

        bool opened = false;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            if (ownerHwnd != IntPtr.Zero && OpenClipboard(ownerHwnd))
            {
                opened = true;
                break;
            }
            Thread.Sleep(15);
        }
        if (!opened)
        {
            GlobalFree(hGlobal);
            error = $"OpenClipboard failed ({Marshal.GetLastWin32Error()})";
            return false;
        }
        try
        {
            EmptyClipboard();
            if (SetClipboardData(CfUnicodeText, hGlobal) == IntPtr.Zero)
            {
                GlobalFree(hGlobal);
                error = $"SetClipboardData failed ({Marshal.GetLastWin32Error()})";
                return false;
            }
            return true;
        }
        finally
        {
            CloseClipboard();
        }
    }

    void RecordRawClipboardItem(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || IsSecretClipboardText(text)) return;
        lock (_clipboardGate)
        {
            _clipboardRawItems.RemoveAll(x => string.Equals(x, text, StringComparison.Ordinal));
            _clipboardRawItems.Insert(0, text);
            if (_clipboardRawItems.Count > 20) _clipboardRawItems.RemoveRange(20, _clipboardRawItems.Count - 20);
        }
    }

    void AppendClipboardHistory(string entry)
    {
        if (_closed) return;
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            lock (_clipboardGate)
            {
                _clipboardHistory.Insert(0, entry);
                if (_clipboardHistory.Count > 15) _clipboardHistory.RemoveAt(_clipboardHistory.Count - 1);
                ClipboardHistoryBox.Text = string.Join(Environment.NewLine, _clipboardHistory);
            }
        });
    }

    static string TrimPreview(string text)
    {
        var single = text.Replace("\r", " ").Replace("\n", " ").Trim();
        return single.Length > 60 ? single[..60] + "…" : single;
    }

    void SwClipboardSync_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_clipboardSyncUiReady || _closed) return;
        _config.ClipboardSyncEnabled = SwClipboardSync.IsOn;
        if (_isAdmin)
        {
            try { SystemBridge.SaveConfig(_config); } catch { }
        }
        SyncClipboardServerState();
    }

    void BtnClipboardReadNow_Click(object sender, RoutedEventArgs e)
    {
        var text = TryGetWin32ClipboardText(WinRT.Interop.WindowNative.GetWindowHandle(this), out var err);
        if (string.IsNullOrEmpty(text))
        {
            AppendClipboardHistory($"[{DateTime.Now:HH:mm:ss}] 读取失败: {err ?? "剪贴板为空"}");
            return;
        }
        _ = PollLocalClipboardAsync();
    }

    void BtnClipboardCopy_Click(object sender, RoutedEventArgs e)
    {
        var text = TxtClipboardPreview.Text;
        if (string.IsNullOrEmpty(text)) return;
        TrySetWin32ClipboardText(text, WinRT.Interop.WindowNative.GetWindowHandle(this), out _);
    }

    void BtnClipboardClear_Click(object sender, RoutedEventArgs e)
    {
        lock (_clipboardGate)
        {
            _clipboardHistory.Clear();
            _clipboardRawItems.Clear();
        }
        ClipboardHistoryBox.Text = "";
        TxtClipboardPreview.Text = "";
    }

}
