using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BtProximity.Protocol;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace BtProximity.App;

public sealed partial class MainWindow : Window
{
    sealed class PhoneClipWorkItem
    {
        public required long OpId { get; init; }
        public required string Text { get; init; }
        public required TaskCompletionSource<bool> Tcs { get; init; }
        public int State; // 0=pending, 1=running, 2=cancelled
    }

    readonly Queue<PhoneClipWorkItem> _phoneClipQueue = new();
    bool _phoneClipDraining;
    PhoneClipWorkItem? _executingPhoneClipItem;
    string? _latestQueuedOrAppliedText;
    PhoneClipWorkItem? _latestInFlightClipItem;
    long _nextPhoneClipOpId;
    long _latestAcceptedClipOpId;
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
        try
        {
            using var reg = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\SynoConnect");
            if (reg?.GetValue("ClipboardSeq") is string s &&
                long.TryParse(s, out var regSaved) &&
                regSaved > _pcClipboardSeq)
            {
                _pcClipboardSeq = regSaved;
            }
        }
        catch { }
    }

    long NextPcClipboardSeqLocked()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        _pcClipboardSeq = now > _pcClipboardSeq ? now : _pcClipboardSeq + 1;
        bool anySaved = false;
        try
        {
            var dir = Path.GetDirectoryName(ClipboardSeqFilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = ClipboardSeqFilePath + ".tmp";
            File.WriteAllText(tmp, _pcClipboardSeq.ToString());
            File.Move(tmp, ClipboardSeqFilePath, overwrite: true);
            anySaved = true;
        }
        catch { }
        try
        {
            using var reg = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\SynoConnect");
            reg?.SetValue("ClipboardSeq", _pcClipboardSeq.ToString(), Microsoft.Win32.RegistryValueKind.String);
            anySaved = true;
        }
        catch { }
        if (!anySaved && !_clipboardSeqWriteWarned)
        {
            _clipboardSeqWriteWarned = true;
            AppendClipboardHistory("[警告] 剪贴板序号持久化失败（磁盘与注册表均不可写）");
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
            PhoneClipWorkItem? existingInFlight = null;
            PhoneClipWorkItem? newItem = null;
            bool needScheduleDrain = false;
            bool enqueueRejected = false;
            lock (_clipboardGate)
            {
                var active = _latestInFlightClipItem;
                var exec = _executingPhoneClipItem;
                if (active is not null &&
                    string.Equals(incomingText, active.Text, StringComparison.Ordinal) &&
                    !active.Tcs.Task.IsCompleted &&
                    Volatile.Read(ref active.State) != 2)
                {
                    existingInFlight = active;
                }
                else if (_phoneClipQueue.Count == 0 &&
                         exec is not null &&
                         string.Equals(incomingText, exec.Text, StringComparison.Ordinal) &&
                         !exec.Tcs.Task.IsCompleted &&
                         Volatile.Read(ref exec.State) == 1)
                {
                    existingInFlight = exec;
                }
                else
                {
                    var effectiveLatest = _phoneClipQueue.Count > 0
                        ? (_latestQueuedOrAppliedText ?? _pcClipboardText)
                        : (_executingPhoneClipItem?.Text ?? _pcClipboardText);
                    if (!string.Equals(incomingText, effectiveLatest, StringComparison.Ordinal))
                    {
                        var opId = Interlocked.Increment(ref _nextPhoneClipOpId);
                        newItem = new PhoneClipWorkItem
                        {
                            OpId = opId,
                            Text = incomingText,
                            Tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously),
                        };
                        _phoneClipQueue.Enqueue(newItem);
                        _pendingPhoneClipApplies++;
                        _latestQueuedOrAppliedText = incomingText;
                        _latestInFlightClipItem = newItem;
                        _latestAcceptedClipOpId = opId;
                        if (!_phoneClipDraining)
                        {
                            _phoneClipDraining = true;
                            needScheduleDrain = true;
                        }
                    }
                }
            }

            if (needScheduleDrain && !DispatcherQueue.TryEnqueue(DrainPhoneClipQueueOnUi))
            {
                List<PhoneClipWorkItem> orphaned;
                lock (_clipboardGate)
                {
                    _phoneClipDraining = false;
                    orphaned = _phoneClipQueue.ToList();
                    _phoneClipQueue.Clear();
                    _pendingPhoneClipApplies = Math.Max(0, _pendingPhoneClipApplies - orphaned.Count);
                    _latestInFlightClipItem = null;
                    _latestQueuedOrAppliedText = _pcClipboardText;
                    enqueueRejected = true;
                }
                foreach (var o in orphaned) o.Tcs.TrySetResult(false);
            }

            if (enqueueRejected) return (ClipboardSyncStatus.Error, 0, null);

            var targetItem = existingInFlight ?? newItem;
            if (targetItem is not null)
            {
                bool completed = targetItem.Tcs.Task.Wait(800);
                if (!completed)
                {
                    bool cancelledBeforeStart = false;
                    lock (_clipboardGate)
                    {
                        if (Interlocked.CompareExchange(ref targetItem.State, 2, 0) == 0)
                        {
                            cancelledBeforeStart = true;
                            var lastActiveQueued = _phoneClipQueue.LastOrDefault(x => Volatile.Read(ref x.State) != 2);
                            _latestInFlightClipItem = lastActiveQueued;
                            _latestQueuedOrAppliedText = lastActiveQueued?.Text
                                ?? _executingPhoneClipItem?.Text
                                ?? _pcClipboardText;
                        }
                    }
                    if (cancelledBeforeStart)
                    {
                        targetItem.Tcs.TrySetResult(false);
                        return (ClipboardSyncStatus.Error, 0, null);
                    }
                    // 已开始执行：再短等 400 ms，若仍在执行则返回 Pending（结果待确认），避免误报失败
                    completed = targetItem.Tcs.Task.Wait(400);
                    if (!completed)
                    {
                        lock (_clipboardGate)
                        {
                            return (ClipboardSyncStatus.Pending, _pcClipboardSeq, null);
                        }
                    }
                }
                if (!targetItem.Tcs.Task.Result)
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

    void DrainPhoneClipQueueOnUi()
    {
        while (true)
        {
            PhoneClipWorkItem? item = null;
            bool alreadyCancelled = false;
            lock (_clipboardGate)
            {
                if (_phoneClipQueue.Count == 0)
                {
                    _phoneClipDraining = false;
                    return;
                }
                item = _phoneClipQueue.Dequeue();
                if (Interlocked.CompareExchange(ref item.State, 1, 0) != 0)
                {
                    if (_pendingPhoneClipApplies > 0) _pendingPhoneClipApplies--;
                    alreadyCancelled = true;
                }
                else
                {
                    _executingPhoneClipItem = item;
                }
            }

            if (alreadyCancelled)
            {
                item.Tcs.TrySetResult(false);
                continue;
            }

            bool ok = false;
            try
            {
                ok = ApplyPhoneTextToWindowsClipboard(item.Text, item.OpId);
            }
            catch
            {
                ok = false;
            }
            finally
            {
                lock (_clipboardGate)
                {
                    if (ReferenceEquals(_executingPhoneClipItem, item)) _executingPhoneClipItem = null;
                    if (ReferenceEquals(_latestInFlightClipItem, item))
                    {
                        _latestInFlightClipItem = _phoneClipQueue.Count > 0 ? _phoneClipQueue.Last() : null;
                        if (_latestInFlightClipItem is null)
                            _latestQueuedOrAppliedText = _pcClipboardText;
                    }
                }
                item.Tcs.TrySetResult(ok);
            }
        }
    }

    bool ApplyPhoneTextToWindowsClipboard(string text, long opId)
    {
        try
        {
            if (_closed) return false;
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
                        if (_phoneClipQueue.Count == 0) _latestQueuedOrAppliedText = text;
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
