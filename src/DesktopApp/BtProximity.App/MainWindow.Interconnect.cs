using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using BtProximity.Core;
using BtProximity.Protocol;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;

namespace BtProximity.App;

public sealed partial class MainWindow : Window
{
    // --- 设备互联 (TCP 47824) ---
    void InitInterconnect()
    {
        SwInterconnect.IsOn = _config.InterconnectEnabled;
        SwAutoCopyOtp.IsOn = _config.AutoCopyOtpToClipboard;
        SwDuckAudioOnCall.IsOn = _config.DuckAudioOnPhoneCall;
        SwAutoSyncScreenshots.IsOn = _config.AutoSyncPhoneScreenshots;
        SwLocalSendPublic.IsOn = _config.LocalSendPublic;
        SwLocalSendDirect.IsOn = _config.LocalSendDirect;
        SwLocalSendPublic.IsEnabled = SwLocalSendDirect.IsEnabled = _isAdmin;
        SwLocalSend.IsOn = _config.LocalSendEnabled;
        TxtLocalSendAlias.Text = _config.LocalSendAlias ?? "";
        SwTaskbarWidget.IsOn = _config.TaskbarWidgetEnabled;
        SwExplorerContextMenu.IsOn = ExplorerContextMenuHelper.IsRegistered();
        SwAutoStartMinimized.IsOn = StartupRegistryHelper.IsRegistered();
        NumTransferAutoCloseSec.Value = Math.Clamp(_config.TransferPopupAutoCloseSeconds, 0, 60);
        var rustOk = SynoRustCore.IsNativeAvailable();
        var macs = NetworkMacHelper.GetActivePhysicalMacs();
        TxtPhoneBatteryWifi.Text = $"手机状态：等待同步 · Rust 内核：{(rustOk ? "syno_core.dll 已加载" : "托管回退")} · 本机 MAC：{(macs.Count > 0 ? string.Join(", ", macs) : "无")}";
        EnsureDropZoneInitialized();
        _interconnectUiReady = true;
        RestorePhoneUnbindHistory();
        if (_config.LocalSendEnabled)
        {
            SwLocalSend_Toggled(SwLocalSend, new RoutedEventArgs());
        }
        SyncInterconnectServerState();
        RefreshSavedDevicesUi();
        RefreshRecentFilesUi();
        ProcessPendingCliSends();
    }

    void SyncInterconnectServerState()
    {
        StopInterconnectServer();
        if (!_config.InterconnectEnabled)
        {
            TxtInterconnectStatus.Text = "设备互联通道已关闭";
            RefreshToastDiagStatus();
            return;
        }
        if (!SystemBridge.TryLoadPairingKeys(out var pcId, out var key))
        {
            TxtInterconnectStatus.Text = _isAdmin ? "未配对：请先在配对页生成密钥" : "需要管理员权限读取配对密钥";
            RefreshToastDiagStatus();
            return;
        }
        var port = _config.InterconnectPort is >= 1 and <= 65535
            ? _config.InterconnectPort : InterconnectProtocol.DefaultPort;
        try
        {
            var srv = new InterconnectServer(
                key,
                pcId,
                HandleInterconnectRequest,
                port,
                msg => AppendInterconnectFeed($"[互联] {msg}"),
                HandleMirrorStreamAsync,
                onUdpMove: RemoteInputExecutor.MoveMouse);
            LoadLockReceiptJournal(pcId);
            try { srv.Start(); }
            catch { srv.Dispose(); throw; }
            _interconnectServer = srv;
            TxtInterconnectStatus.Text = $"监听中（TCP {port} · AES-256-GCM 文件/通知/链接/媒体）";
        }
        catch (Exception ex)
        {
            TxtInterconnectStatus.Text = $"启动失败: {ex.Message}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            RefreshToastDiagStatus();
        }
    }

    void StopInterconnectServer()
    {
        try { _interconnectServer?.Dispose(); } catch { }
        _interconnectServer = null;
    }

    sealed record FileMeta(string FileName, long FileSize);
    sealed record UrlMeta(string Url);
    sealed record MediaMeta(byte Action);
    sealed record PollInboxMeta(long AfterSeq, string? DeviceName = null, long? LockReceiptAfter = null);
    sealed record AppUpdateCheckMeta(int VersionCode, string? VersionName);

    void PruneStaleOnlinePhonesLocked(DateTimeOffset now)
    {
        if (_onlinePhones.Count <= 32) return;
        var stale = _onlinePhones
            .Where(kv => (now - kv.Value.LastSeen).TotalHours > 24)
            .Select(kv => kv.Key)
            .ToList();
        foreach (var k in stale) _onlinePhones.Remove(k);
    }

    static string PhoneLabel(string? name)
    {
        var label = new string((name ?? "").Where(c => !char.IsControl(c)).Take(64).ToArray()).Trim();
        return label is "" or "Android 设备" ? "手机" : label;
    }

    string ResolvePhoneLabel(string? name, string? remoteIp)
    {
        var direct = PhoneLabel(name);
        if (direct != "手机") return direct;

        if (!string.IsNullOrWhiteSpace(remoteIp))
        {
            lock (_interconnectGate)
            {
                if (_onlinePhones.TryGetValue(remoteIp, out var online))
                {
                    var fromOnline = PhoneLabel(online.DeviceName);
                    if (fromOnline != "手机") return fromOnline;
                }
            }
        }
        return "手机";
    }

    static string PhoneLabelFromMeta(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return "手机";
        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("deviceName", out var name) && name.ValueKind == JsonValueKind.String
                ? PhoneLabel(name.GetString()) : "手机";
        }
        catch (JsonException) { return "手机"; }
    }

    void CleanupTempZipLocked(string? tempPath)
    {
        if (string.IsNullOrWhiteSpace(tempPath)) return;
        _tempQueuedZipFiles.Remove(tempPath);
        try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
    }

    readonly Dictionary<string, HashSet<string>> _ackedPcFileIps = new(StringComparer.Ordinal);
    readonly HashSet<string> _recentCompletedFileAcks = new(StringComparer.Ordinal);

    void PrunePendingPcFilesLocked(DateTimeOffset now)
    {
        var expired = _pendingPcFiles
            .Where(kv => (now - kv.Value.AddedAt).TotalMinutes > 60)
            .Select(kv => kv.Key)
            .ToList();
        foreach (var k in expired)
        {
            _ackedPcFileIps.Remove(k);
            if (_pendingPcFiles.Remove(k, out var oldFile))
            {
                CleanupTempZipLocked(oldFile.TempCleanupPath);
            }
        }

        var staleStreams = _incomingStreams
            .Where(kv => (now - kv.Value.LastActive).TotalMinutes > 15)
            .Select(kv => kv.Key)
            .ToList();
        foreach (var k in staleStreams)
        {
            if (_incomingStreams.Remove(k, out var st))
            {
                st.Cancelled = true;
                try { st.Stream.Dispose(); } catch { }
                try { if (File.Exists(st.PartPath)) File.Delete(st.PartPath); } catch { }
                var staleState = st;
                DispatcherQueue.TryEnqueue(() => staleState.Popup?.MarkFailedOrCancelled("接收超时已中止"));
            }
        }
    }

    void CancelIncomingStream(string fileId)
    {
        IncomingStreamState? st;
        lock (_interconnectGate)
        {
            if (_incomingStreams.Remove(fileId, out st))
            {
                st.Cancelled = true;
                try { st.Stream.Dispose(); } catch { }
                try { if (File.Exists(st.PartPath)) File.Delete(st.PartPath); } catch { }
            }
        }
        if (st is not null)
        {
            SetTransferProgress(false, 0, "");
            AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已手动取消接收手机文件: {st.FileName}");
        }
    }

    void CloseAllIncomingStreams()
    {
        lock (_interconnectGate)
        {
            foreach (var st in _incomingStreams.Values)
            {
                st.Cancelled = true;
                try { st.Stream.Dispose(); } catch { }
                try { if (File.Exists(st.PartPath)) File.Delete(st.PartPath); } catch { }
                try { st.Popup?.Close(); } catch { }
            }
            _incomingStreams.Clear();
            _completedIncomingStreams.Clear();

            foreach (var entry in _pendingPcFiles.Values)
            {
                CleanupTempZipLocked(entry.TempCleanupPath);
            }
            _pendingPcFiles.Clear();

            foreach (var zp in _tempQueuedZipFiles.ToList())
            {
                try { if (File.Exists(zp)) File.Delete(zp); } catch { }
            }
            _tempQueuedZipFiles.Clear();
        }
    }

    static string MovePartToReceivedFile(string partPath, string rawFileName)
    {
        var safeName = SystemBridge.SanitizeReceivedFileName(rawFileName);
        var dir = SystemBridge.GetReceivedFilesDir();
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
            var target = Path.Combine(dir, candidateName);
            if (!File.Exists(target))
            {
                try
                {
                    File.Move(partPath, target, overwrite: false);
                    return target;
                }
                catch (IOException) when (File.Exists(target))
                {
                }
            }
        }

        var fallback = Path.Combine(dir, $"{stem}_{Guid.NewGuid():N}{ext}");
        File.Move(partPath, fallback, overwrite: false);
        return fallback;
    }

    InterconnectResponse HandleInterconnectRequest(InterconnectRequest req)
    {
        if (!string.IsNullOrWhiteSpace(req.RemoteIp))
        {
            bool added = false;
            var now = DateTimeOffset.Now;
            lock (_interconnectGate)
            {
                PruneStaleOnlinePhonesLocked(now);
                if (!_onlinePhones.TryGetValue(req.RemoteIp, out var existing))
                {
                    _onlinePhones[req.RemoteIp] = ("Android 设备", now);
                    added = true;
                }
                else
                {
                    _onlinePhones[req.RemoteIp] = (existing.DeviceName, now);
                }
            }
            if (added) DispatcherQueue.TryEnqueue(() => { if (!_closed) RefreshInterconnectTargets(); });
        }
        switch (req.Op)
        {
            case InterconnectOp.SendFile:
            {
                if (string.IsNullOrEmpty(req.JsonMeta) || req.BinaryPayload is null)
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var meta = JsonSerializer.Deserialize<FileMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                var fileName = meta?.FileName ?? "received.bin";
                var savedPath = SystemBridge.SaveReceivedFile(fileName, req.BinaryPayload);
                var savedName = Path.GetFileName(savedPath);
                RecordRecentFile("收到", savedName, req.BinaryPayload.Length, savedPath);
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 收到手机文件: {savedName} ({req.BinaryPayload.Length / 1024.0:0.#} KB) -> {savedPath}");
                ShowReceivedFilePopup("SynoConnect · 收到手机文件", savedName, req.BinaryPayload.Length, savedPath);
                return new InterconnectResponse(InterconnectStatus.Ok, JsonSerializer.Serialize(new { saved = savedName }, InterconnectProtocol.JsonOptions), null);
            }
            case InterconnectOp.SendFileStart:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var meta = JsonSerializer.Deserialize<StreamFileStartMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (meta is null ||
                    string.IsNullOrWhiteSpace(meta.FileId) ||
                    meta.FileSize < 0 ||
                    meta.FileSize > InterconnectProtocol.MaxStreamFileBytes)
                {
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }

                var safeName = SystemBridge.SanitizeReceivedFileName(meta.FileName);
                var partPath = Path.Combine(SystemBridge.GetReceivedFilesDir(), $".{Guid.NewGuid():N}_{safeName}.part");
                FileStream? fs = null;
                try
                {
                    fs = new FileStream(partPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536);
                    IncomingStreamState state;
                    lock (_interconnectGate)
                    {
                        var now = DateTimeOffset.UtcNow;
                        PrunePendingPcFilesLocked(now);
                        if (_finishingIncomingStreams.ContainsKey(meta.FileId) ||
                            (_completedIncomingStreams.TryGetValue(meta.FileId, out var completed) &&
                             now - completed.CompletedAt <= TimeSpan.FromMinutes(15)))
                        {
                            fs.Dispose();
                            File.Delete(partPath);
                            return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                        }
                        if (_incomingStreams.TryGetValue(meta.FileId, out var previous))
                        {
                            fs.Dispose();
                            File.Delete(partPath);
                            var status = !previous.Cancelled && previous.FileName == safeName &&
                                previous.ExpectedSize == meta.FileSize ? InterconnectStatus.Ok : InterconnectStatus.Rejected;
                            return new InterconnectResponse(status, null, null);
                        }
                        state = new IncomingStreamState
                        {
                            FileName = safeName,
                            PartPath = partPath,
                            ExpectedSize = meta.FileSize,
                            BytesWritten = 0,
                            Stream = fs,
                            LastActive = now
                        };
                        _incomingStreams[meta.FileId] = state;
                    }
                    var fileIdCopy = meta.FileId;
                    var expectedSize = meta.FileSize;
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (_closed || state.Cancelled) return;
                        try
                        {
                            var popup = new TransferPopupWindow(
                                "正在接收手机文件",
                                safeName,
                                expectedSize,
                                () => CancelIncomingStream(fileIdCopy),
                                _config.TransferPopupAutoCloseSeconds);
                            state.Popup = popup;
                            popup.StartAsTransferring(expectedSize);
                            popup.Activate();
                        }
                        catch { }
                    });
                    SetTransferProgress(true, 0, $"正在接收手机文件: {safeName} ({meta.FileSize / 1024.0 / 1024.0:0.0} MB)");
                    return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                }
                catch
                {
                    try { fs?.Dispose(); } catch { }
                    try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }
            }
            case InterconnectOp.SendFileChunk:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var meta = JsonSerializer.Deserialize<StreamFileChunkMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (meta is null || string.IsNullOrWhiteSpace(meta.FileId) || meta.Offset < 0)
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);

                var chunk = req.BinaryPayload ?? [];
                IncomingStreamState? st;
                long writtenNow;
                long expectedTotal;
                bool shouldUpdatePopup = false;
                lock (_interconnectGate)
                {
                    if (!_incomingStreams.TryGetValue(meta.FileId, out st) || st.Cancelled)
                        return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                    if (meta.Offset < st.BytesWritten && chunk.Length <= st.BytesWritten - meta.Offset)
                    {
                        var existing = new byte[chunk.Length];
                        try
                        {
                            st.Stream.Position = meta.Offset;
                            st.Stream.ReadExactly(existing);
                        }
                        finally
                        {
                            st.Stream.Position = st.BytesWritten;
                        }
                        if (chunk.AsSpan().SequenceEqual(existing))
                        {
                            st.LastActive = DateTimeOffset.UtcNow;
                            return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                        }
                        return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                    }
                    if (meta.Offset != st.BytesWritten || st.BytesWritten + chunk.Length > InterconnectProtocol.MaxStreamFileBytes)
                        return new InterconnectResponse(InterconnectStatus.Rejected, null, null);

                    if (chunk.Length > 0)
                    {
                        st.Stream.Write(chunk, 0, chunk.Length);
                        st.BytesWritten += chunk.Length;
                    }
                    st.LastActive = DateTimeOffset.UtcNow;
                    writtenNow = st.BytesWritten;
                    expectedTotal = st.ExpectedSize;
                    var nowTick = Environment.TickCount64;
                    if (nowTick - st.LastUiProgressTick >= 65 || (expectedTotal > 0 && writtenNow >= expectedTotal))
                    {
                        st.LastUiProgressTick = nowTick;
                        shouldUpdatePopup = true;
                    }
                }

                if (shouldUpdatePopup)
                {
                    var stateRef = st;
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (!_closed && !stateRef.Cancelled)
                            stateRef.Popup?.UpdateProgress(writtenNow, expectedTotal);
                    });
                    double pct = expectedTotal > 0 ? (writtenNow * 100.0) / expectedTotal : 100;
                    SetTransferProgress(true, pct, $"正在接收: {st.FileName} ({writtenNow / 1024.0 / 1024.0:0.0} / {expectedTotal / 1024.0 / 1024.0:0.0} MB)");
                }
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.SendFileFinish:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var meta = JsonSerializer.Deserialize<StreamFileFinishMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (meta is null || string.IsNullOrWhiteSpace(meta.FileId))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);

                IncomingStreamState? st = null;
                TaskCompletionSource<string?> completion;
                bool joiningExistingFinish;
                lock (_interconnectGate)
                {
                    if (_completedIncomingStreams.TryGetValue(meta.FileId, out var completed) &&
                        DateTimeOffset.UtcNow - completed.CompletedAt <= TimeSpan.FromMinutes(15) &&
                        string.Equals(meta.Sha256?.Trim(), completed.Sha256, StringComparison.OrdinalIgnoreCase))
                        return new InterconnectResponse(InterconnectStatus.Ok, completed.Response, null);
                    joiningExistingFinish = _finishingIncomingStreams.TryGetValue(meta.FileId, out var ongoing);
                    if (joiningExistingFinish)
                    {
                        if (!string.Equals(meta.Sha256?.Trim(), ongoing.Sha256, StringComparison.OrdinalIgnoreCase))
                            return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                        completion = ongoing.Completion;
                    }
                    else
                    {
                        if (!_incomingStreams.Remove(meta.FileId, out st))
                            return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                        completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
                        _finishingIncomingStreams.Add(meta.FileId, (meta.Sha256?.Trim(), completion));
                    }
                }

                if (joiningExistingFinish)
                {
                    return completion.Task.Wait(TimeSpan.FromSeconds(5)) && completion.Task.Result is { } priorResponse
                        ? new InterconnectResponse(InterconnectStatus.Ok, priorResponse, null)
                        : new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }
                var stateRef = st!;
                st = stateRef;
                string? completedResponse = null;
                try
                {
                    st.Stream.Flush();
                    if (st.ExpectedSize > 0 && st.BytesWritten != st.ExpectedSize)
                    {
                        st.Stream.Dispose();
                        try { if (File.Exists(st.PartPath)) File.Delete(st.PartPath); } catch { }
                        SetTransferProgress(false, 0, "");
                        DispatcherQueue.TryEnqueue(() => stateRef.Popup?.MarkFailedOrCancelled("文件大小不匹配"));
                        return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                    }

                    if (!string.IsNullOrWhiteSpace(meta.Sha256))
                    {
                        st.Stream.Seek(0, SeekOrigin.Begin);
                        var hashHex = Convert.ToHexString(SHA256.HashData(st.Stream)).ToLowerInvariant();
                        if (!string.Equals(hashHex, meta.Sha256.Trim(), StringComparison.OrdinalIgnoreCase))
                        {
                            st.Stream.Dispose();
                            try { if (File.Exists(st.PartPath)) File.Delete(st.PartPath); } catch { }
                            SetTransferProgress(false, 0, "");
                            AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 手机大文件校验失败: {st.FileName}");
                            DispatcherQueue.TryEnqueue(() => stateRef.Popup?.MarkFailedOrCancelled("文件 SHA-256 校验失败"));
                            return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                        }
                    }

                    long totalBytes = st.BytesWritten;
                    st.Stream.Dispose();

                    var finalPath = MovePartToReceivedFile(st.PartPath, st.FileName);
                    var savedName = Path.GetFileName(finalPath);
                    var response = JsonSerializer.Serialize(new { saved = savedName }, InterconnectProtocol.JsonOptions);
                    completedResponse = response;
                    lock (_interconnectGate)
                    {
                        if (_completedIncomingStreams.Count >= 128)
                        {
                            var oldest = _completedIncomingStreams.MinBy(x => x.Value.CompletedAt).Key;
                            _completedIncomingStreams.Remove(oldest);
                        }
                        _completedIncomingStreams[meta.FileId] = (meta.Sha256?.Trim(), response, DateTimeOffset.UtcNow);
                    }
                    RecordRecentFile("收到", savedName, totalBytes, finalPath);
                    var msg = $"收到手机大文件: {savedName} ({totalBytes / 1024.0 / 1024.0:0.##} MB) -> {finalPath}";
                    AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] {msg}");
                    SetTransferProgress(true, 100, $"接收完成: {savedName}");
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (_closed) return;
                        ShowInfoBar(InterconnectStatusBar, true, $"已接收手机文件: {savedName}");
                        if (stateRef.Popup is not null)
                        {
                            stateRef.Popup.MarkCompleted(finalPath);
                        }
                        else
                        {
                            ShowReceivedFilePopup("SynoConnect · 收到手机文件", savedName, totalBytes, finalPath);
                        }
                    });
                    return new InterconnectResponse(InterconnectStatus.Ok, response, null);
                }
                catch
                {
                    try { st.Stream.Dispose(); } catch { }
                    try { if (File.Exists(st.PartPath)) File.Delete(st.PartPath); } catch { }
                    SetTransferProgress(false, 0, "");
                    DispatcherQueue.TryEnqueue(() => stateRef.Popup?.MarkFailedOrCancelled("接收文件失败"));
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }
                finally
                {
                    completion.TrySetResult(completedResponse);
                    lock (_interconnectGate) _finishingIncomingStreams.Remove(meta.FileId);
                }
            }
            case InterconnectOp.PushNotification:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var n = JsonSerializer.Deserialize<PhoneNotificationItem>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (n is null) return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var appLabel = string.IsNullOrWhiteSpace(n.AppName) ? n.PackageName : n.AppName;
                var iconPath = SaveMirroredAppIcon(n.PackageName, req.BinaryPayload);
                var actionId = RegisterMirroredNotifAction(n.PackageName, n.NotifKey, req.RemoteIp);
                var otp = _config.AutoCopyOtpToClipboard ? OtpExtractor.TryExtractCode(n.Title, n.Text) : null;
                var line = $"[{DateTime.Now:HH:mm:ss}] [手机通知 · {appLabel}] {n.Title}: {n.Text}";
                AppendInterconnectFeed(line);
                DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    var toastText = n.Text ?? "";
                    if (!string.IsNullOrEmpty(otp))
                    {
                        lock (_clipboardGate)
                        {
                            _suppressedClipboardHash = ComputeClipboardHash(otp);
                        }
                        if (TrySetWin32ClipboardText(otp, WinRT.Interop.WindowNative.GetWindowHandle(this), out _))
                        {
                            AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] [验证码] 已自动复制验证码 {otp} 到电脑剪贴板");
                            toastText = string.IsNullOrWhiteSpace(toastText)
                                ? $"[已自动复制验证码: {otp}]"
                                : $"{toastText}\n[已自动复制验证码: {otp}]";
                        }
                    }
                    var phoneName = ResolvePhoneLabel(n.DeviceName, req.RemoteIp);
                    ShowInfoBar(InterconnectStatusBar, true, $"手机通知 · {appLabel}：{n.Title} {toastText}");
                    ShowWindowsToast(
                        appLabel,
                        n.Title,
                        toastText,
                        overrideIconPath: iconPath,
                        launchArgs: $"synoconnect://open_notif?id={actionId}",
                        sourceDeviceName: phoneName);
                });
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.MediaControl:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var m = JsonSerializer.Deserialize<MediaMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (m is null || !Enum.IsDefined(typeof(MediaAction), m.Action))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var act = (MediaAction)m.Action;
                DispatcherQueue.TryEnqueue(() => SystemBridge.ExecuteMediaAction(act));
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 手机媒体控制: {act}");
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.OpenUrl:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var u = JsonSerializer.Deserialize<UrlMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (!SystemBridge.TryOpenSafeHttpUrl(u?.Url, out var err))
                {
                    AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 拒绝打开链接: {err}");
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已在浏览器打开手机推送链接: {u?.Url}");
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.PollPcInbox:
            {
                long afterSeq = 0;
                long? lockReceiptAfter = null;
                string? devName = null;
                if (!string.IsNullOrEmpty(req.JsonMeta))
                {
                    var p = JsonSerializer.Deserialize<PollInboxMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                    afterSeq = p?.AfterSeq ?? 0;
                    lockReceiptAfter = p?.LockReceiptAfter;
                    devName = p?.DeviceName?.Trim();
                }
                bool nameUpdated = false;
                List<PcInboxItem> items;
                lock (_interconnectGate)
                {
                    if (!string.IsNullOrWhiteSpace(req.RemoteIp) && !string.IsNullOrWhiteSpace(devName))
                    {
                        var had = _onlinePhones.TryGetValue(req.RemoteIp, out var old);
                        if (!had || !string.Equals(old.DeviceName, devName, StringComparison.Ordinal))
                            nameUpdated = true;
                        _onlinePhones[req.RemoteIp] = (devName, DateTimeOffset.Now);
                    }
                    if (afterSeq > _pcInboxSeq) afterSeq = 0;
                    items = (lockReceiptAfter.HasValue ? _lockReceiptJournal : _pcInbox.Concat(_lockReceiptJournal)).Where(x =>
                        (lockReceiptAfter is long receiptCursor
                            ? (long.TryParse(x.FileId, out var eventId) ? eventId : x.Seq) > receiptCursor
                            : x.Seq > afterSeq) &&
                        (string.IsNullOrEmpty(x.TargetIp) || string.Equals(x.TargetIp, req.RemoteIp, StringComparison.OrdinalIgnoreCase))
                    ).OrderBy(x => x.Seq).ToList();
                }
                if (nameUpdated)
                {
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (_closed) return;
                        RefreshInterconnectTargets();
                        if (PageDevices.Visibility == Visibility.Visible) RefreshDevicesPage();
                    });
                }
                if (items.Count == 0)
                    return new InterconnectResponse(InterconnectStatus.NoData, null, null);
                var json = JsonSerializer.Serialize(items, InterconnectProtocol.JsonOptions);
                return new InterconnectResponse(InterconnectStatus.Ok, json, null);
            }
            case InterconnectOp.AckPcFileSaved:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var ack = JsonSerializer.Deserialize<AckPcFileSavedMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (string.IsNullOrEmpty(ack?.FileId))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);

                PendingPcFileEntry? entry = null;
                string remoteIp = req.RemoteIp ?? "";
                string ackDedupKey = $"{ack.FileId}|{remoteIp}";
                var peerLabel = ResolvePhoneLabel(ack.DeviceName, remoteIp);
                bool duplicateAck = false;
                bool unknownFile = false;
                lock (_interconnectGate)
                {
                    if (_recentCompletedFileAcks.Contains(ackDedupKey))
                    {
                        duplicateAck = true;
                    }
                    else if (!_pendingPcFiles.TryGetValue(ack.FileId, out entry))
                    {
                        unknownFile = true;
                    }
                    else if (ack.Ok)
                    {
                        _recentCompletedFileAcks.Add(ackDedupKey);
                        if (_recentCompletedFileAcks.Count > 200) _recentCompletedFileAcks.Clear();
                        if (!_ackedPcFileIps.TryGetValue(ack.FileId, out var ackedSet))
                        {
                            ackedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            _ackedPcFileIps[ack.FileId] = ackedSet;
                        }
                        if (!string.IsNullOrWhiteSpace(remoteIp)) ackedSet.Add(remoteIp);

                        // 定向单台设备的文件在收到确认后即可移除；开放给所有手机的文件保留至过期窗口结束
                        if (!string.IsNullOrWhiteSpace(entry.TargetIp) &&
                            _pendingPcFiles.Remove(ack.FileId, out var removed))
                        {
                            _ackedPcFileIps.Remove(ack.FileId);
                            CleanupTempZipLocked(removed.TempCleanupPath);
                        }
                    }
                }
                if (duplicateAck) return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                if (unknownFile) return new InterconnectResponse(InterconnectStatus.NoData, null, null);

                var label = ack.SavedName ?? entry?.FileName ?? ack.FileId;
                if (ack.Ok)
                {
                    var msg = $"传输完成：{peerLabel} 已保存 {label}";
                    SetTransferProgress(false, 100, msg);
                    AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] {msg}");
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (_closed) return;
                        ShowInfoBar(InterconnectStatusBar, true, msg);
                        ShowWindowsToast("SynoConnect", "文件传输完成", $"{peerLabel} 已保存 {label}", sourceDeviceName: peerLabel);
                    });
                }
                else
                {
                    var err = string.IsNullOrWhiteSpace(ack.Error) ? "保存失败" : ack.Error;
                    var msg = $"{peerLabel} 保存 {label} 失败：{err}";
                    SetTransferProgress(false, 0, msg);
                    AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] {msg}");
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (_closed) return;
                        ShowInfoBar(InterconnectStatusBar, false, msg);
                    });
                }
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.DownloadPcFile:
            {
                if (string.IsNullOrEmpty(req.JsonMeta))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var d = JsonSerializer.Deserialize<DownloadFileChunkMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (string.IsNullOrEmpty(d?.FileId))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);

                PendingPcFileEntry? file;
                bool hasOffsetProp = req.JsonMeta.Contains("\"offset\"", StringComparison.OrdinalIgnoreCase);
                lock (_interconnectGate)
                {
                    var now = DateTimeOffset.UtcNow;
                    PrunePendingPcFilesLocked(now);
                    if (!_pendingPcFiles.TryGetValue(d.FileId, out file))
                        return new InterconnectResponse(InterconnectStatus.NoData, null, null);
                }

                bool isLegacySingleShot = !hasOffsetProp && file.Data is not null && d.Offset == 0;
                byte[] outBytes;
                string metaJson;
                bool eof;

                if (isLegacySingleShot)
                {
                    outBytes = file.Data!;
                    eof = true;
                    metaJson = JsonSerializer.Serialize(new FileMeta(file.FileName, file.FileSize), InterconnectProtocol.JsonOptions);
                }
                else
                {
                    long offset = Math.Max(0, d.Offset);
                    int maxBytes = Math.Clamp(d.MaxBytes <= 0 ? InterconnectProtocol.MaxChunkBytes : d.MaxBytes, 1, InterconnectProtocol.MaxChunkBytes);
                    if (offset >= file.FileSize && file.FileSize > 0)
                    {
                        outBytes = [];
                        eof = true;
                    }
                    else if (file.Data is not null)
                    {
                        int count = (int)Math.Min(maxBytes, file.Data.Length - offset);
                        outBytes = file.Data.AsSpan((int)offset, count).ToArray();
                        eof = offset + count >= file.FileSize;
                    }
                    else if (!string.IsNullOrWhiteSpace(file.FilePath) && File.Exists(file.FilePath))
                    {
                        using var fs = new FileStream(file.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
                        long actualLen = fs.Length;
                        int toRead = (int)Math.Min(maxBytes, Math.Max(0, actualLen - offset));
                        outBytes = new byte[toRead];
                        if (toRead > 0)
                        {
                            fs.Seek(offset, SeekOrigin.Begin);
                            int totalRead = 0;
                            while (totalRead < toRead)
                            {
                                int n = fs.Read(outBytes, totalRead, toRead - totalRead);
                                if (n <= 0) break;
                                totalRead += n;
                            }
                            if (totalRead < toRead)
                                outBytes = outBytes[..totalRead];
                        }
                        eof = offset + outBytes.Length >= actualLen;
                    }
                    else
                    {
                        return new InterconnectResponse(InterconnectStatus.NoData, null, null);
                    }

                    metaJson = JsonSerializer.Serialize(
                        new DownloadFileChunkResponseMeta(file.FileName, file.FileSize, offset, eof),
                        InterconnectProtocol.JsonOptions);

                    double pct = file.FileSize > 0 ? ((offset + outBytes.Length) * 100.0) / file.FileSize : 100;
                    SetTransferProgress(true, pct, eof
                        ? $"发送完成: {file.FileName}"
                        : $"正在发送到手机: {file.FileName} ({(offset + outBytes.Length) / 1024.0 / 1024.0:0.0} / {file.FileSize / 1024.0 / 1024.0:0.0} MB)");
                }

                if (eof)
                {
                    lock (_interconnectGate)
                    {
                        var now = DateTimeOffset.UtcNow;
                        if (_pendingPcFiles.ContainsKey(d.FileId))
                        {
                            // 末块发出后仍保留至少 15 分钟宽限窗口（总保留 60 分钟），覆盖网络/权限恢复及多手机领取
                            var minKeepAddedAt = now.AddMinutes(-45);
                            if (file.AddedAt < minKeepAddedAt)
                                _pendingPcFiles[d.FileId] = file with { AddedAt = minKeepAddedAt };
                        }
                    }

                    string peerLabel = "手机";
                    if (!string.IsNullOrWhiteSpace(req.RemoteIp))
                    {
                        string? devName = null;
                        lock (_interconnectGate)
                        {
                            if (_onlinePhones.TryGetValue(req.RemoteIp, out var onlineInfo))
                                devName = onlineInfo.DeviceName;
                        }
                        peerLabel = !string.IsNullOrWhiteSpace(devName) ? $"{devName} ({req.RemoteIp})" : req.RemoteIp;
                    }
                    var doneMsg = $"已发送全部数据至 {peerLabel}：{file.FileName} ({file.FileSize / 1024.0:0.#} KB)，等待手机保存确认";
                    AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] {doneMsg}");
                    SetTransferProgress(true, 100, doneMsg);
                }

                return new InterconnectResponse(InterconnectStatus.Ok, metaJson, outBytes);
            }
            case InterconnectOp.CheckAppUpdate:
            {
                int clientCode = 0;
                string clientVer = "";
                if (!string.IsNullOrEmpty(req.JsonMeta))
                {
                    var c = JsonSerializer.Deserialize<AppUpdateCheckMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                    clientCode = c?.VersionCode ?? 0;
                    clientVer = c?.VersionName ?? "";
                }
                var latest = SystemBridge.FindLatestAndroidApkUpdate();
                if (latest is null)
                {
                    var noMeta = JsonSerializer.Serialize(new { hasUpdate = false, message = "电脑端未找到手机安装包" }, InterconnectProtocol.JsonOptions);
                    return new InterconnectResponse(InterconnectStatus.Ok, noMeta, null);
                }
                if (latest.FileSize > InterconnectProtocol.MaxPayloadBytes - 1024)
                {
                    var bigMeta = JsonSerializer.Serialize(new { hasUpdate = false, message = "电脑端安装包超过 32MB 传输上限" }, InterconnectProtocol.JsonOptions);
                    return new InterconnectResponse(InterconnectStatus.Ok, bigMeta, null);
                }
                var verCmp = SystemBridge.CompareVersionNames(latest.VersionName, clientVer);
                bool hasUpdate = verCmp > 0 ||
                    (verCmp == 0 && !latest.IsSyntheticCode && latest.VersionCode > clientCode);
                var rspMeta = JsonSerializer.Serialize(new
                {
                    hasUpdate,
                    versionCode = latest.VersionCode,
                    versionName = latest.VersionName,
                    fileSize = latest.FileSize,
                    sha256 = latest.Sha256Hex,
                    pcMacs = NetworkMacHelper.GetActivePhysicalMacs()
                }, InterconnectProtocol.JsonOptions);
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 手机检查更新 (当前 v{clientVer}#{clientCode} -> 电脑端 v{latest.VersionName}#{latest.VersionCode})");
                return new InterconnectResponse(InterconnectStatus.Ok, rspMeta, null);
            }
            case InterconnectOp.DownloadAppUpdate:
            {
                var latest = SystemBridge.FindLatestAndroidApkUpdate();
                if (latest is null || latest.FileSize > InterconnectProtocol.MaxPayloadBytes - 1024)
                    return new InterconnectResponse(InterconnectStatus.NoData, null, null);
                var bytes = File.ReadAllBytes(latest.ApkPath);
                var rspMeta = JsonSerializer.Serialize(new
                {
                    versionCode = latest.VersionCode,
                    versionName = latest.VersionName,
                    fileName = Path.GetFileName(latest.ApkPath),
                    sha256 = latest.Sha256Hex
                }, InterconnectProtocol.JsonOptions);
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 正在通过 P2P 推送手机更新 v{latest.VersionName} ({bytes.Length / 1024.0 / 1024.0:0.0} MB)");
                return new InterconnectResponse(InterconnectStatus.Ok, rspMeta, bytes);
            }
            case InterconnectOp.CallState:
            {
                var meta = string.IsNullOrEmpty(req.JsonMeta)
                    ? null
                    : JsonSerializer.Deserialize<CallStateMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                var callState = (meta?.State ?? "idle").Trim().ToLowerInvariant();
                var active = callState is "ringing" or "offhook";
                if (_config.DuckAudioOnPhoneCall)
                    WindowsAudioDucker.SetCallActive(active);
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 手机通话状态：{callState}" +
                    (_config.DuckAudioOnPhoneCall ? (active ? "（已自动压低电脑音量）" : "（已恢复电脑音量）") : ""));
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.FindPc:
            {
                RemoteInputExecutor.PlayFindPcSound();
                DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    ShowWindowsToast("SynoConnect", "查找电脑响铃提示", $"手机正在查找此电脑 ({Environment.MachineName})", sourceDeviceName: ResolvePhoneLabel(PhoneLabelFromMeta(req.JsonMeta), req.RemoteIp));
                    ShowInfoBar(InterconnectStatusBar, true, "手机触发了「查找电脑」响铃提示");
                });
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 手机触发「查找电脑」响铃提示");
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.DeviceStatus:
            {
                var st = string.IsNullOrEmpty(req.JsonMeta)
                    ? null
                    : JsonSerializer.Deserialize<DeviceStatusMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (st is not null)
                {
                    RegisterSynoShareOwnerToken(st.ShareOwnerToken);
                    try
                    {
                        Directory.CreateDirectory(SystemBridge.DataDir);
                        var wifiPath = Path.Combine(SystemBridge.DataDir, "phone_wifi.txt");
                        File.WriteAllText(wifiPath, st.WifiSsid ?? "");
                        // Capability data belongs to this status message, never to a shared device cache.
                    }
                    catch { }

                    var pcCap = WindowsRadioCapability.DetectLocal();
                    var phoneCap = new EndpointCapabilities(
                        BluetoothLmpVersion: st.Bluetooth6Supported == true ? TransportPriority.LmpBluetooth6 : 0,
                        Bluetooth6Supported: st.Bluetooth6Supported == true,
                        WifiAwareSupported: st.WifiAwareSupported == true,
                        BluetoothLabel: string.IsNullOrWhiteSpace(st.BluetoothVersion) ? "未确认" : st.BluetoothVersion);
                    var transportSummary = TransportPriority.DescribeSelection(pcCap, phoneCap, _directPublisher != null);
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (_closed) return;
                        var chg = st.IsCharging ? "充电中" : "未充电";
                        var wifi = string.IsNullOrWhiteSpace(st.WifiSsid) ? "未连接 Wi-Fi" : st.WifiSsid;
                        var dev = ResolvePhoneLabel(st.DeviceName, req.RemoteIp);
                        _latestPhoneBatteryPct = st.BatteryPct;
                        _latestPhoneCharging = st.IsCharging;
                        _latestPhoneStatusSummary = $"{dev} · 电量 {st.BatteryPct}% ({chg}) · Wi-Fi：{wifi}";
                        UpdateBottomPhoneStatusUi(connected: true);
                        TxtPhoneBatteryWifi.Text = $"{dev}：电量 {st.BatteryPct}% ({chg}) · Wi-Fi：{wifi} · {transportSummary}";
                        if (st.BatteryPct is > 0 and < 15 && !st.IsCharging &&
                            (DateTimeOffset.UtcNow - _lastLowBatteryToastAt).TotalMinutes >= 15)
                        {
                            _lastLowBatteryToastAt = DateTimeOffset.UtcNow;
                            ShowWindowsToast("SynoConnect", "手机低电量提醒", $"{dev} 当前电量仅 {st.BatteryPct}%，请及时充电", sourceDeviceName: dev);
                        }
                    });
                }
                var model = SystemBridge.GetComputerModel();
                return new InterconnectResponse(InterconnectStatus.Ok,
                    model is null ? null : JsonSerializer.Serialize(new { computerModel = model }), null);
            }
            case InterconnectOp.ClipboardImage:
            {
                if (!_config.AutoSyncPhoneScreenshots || req.BinaryPayload is null || req.BinaryPayload.Length == 0)
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var bytes = req.BinaryPayload;
                var meta = string.IsNullOrEmpty(req.JsonMeta)
                    ? null
                    : JsonSerializer.Deserialize<ClipboardImageMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                DispatcherQueue.TryEnqueue(async () =>
                {
                    if (_closed) return;
                    try
                    {
                        using var ras = new Windows.Storage.Streams.InMemoryRandomAccessStream();
                        using var writer = new Windows.Storage.Streams.DataWriter(ras.GetOutputStreamAt(0));
                        writer.WriteBytes(bytes);
                        await writer.StoreAsync();
                        await writer.FlushAsync();
                        ras.Seek(0);
                        var dp = new Windows.ApplicationModel.DataTransfer.DataPackage();
                        dp.SetBitmap(Windows.Storage.Streams.RandomAccessStreamReference.CreateFromStream(ras));
                        Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(dp);
                        Windows.ApplicationModel.DataTransfer.Clipboard.Flush();
                        var name = string.IsNullOrWhiteSpace(meta?.FileName) ? "手机截屏" : meta.FileName;
                        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已将 {name} ({bytes.Length / 1024.0:0.#} KB) 写入电脑剪贴板");
                        ShowInfoBar(InterconnectStatusBar, true, $"已同步手机截屏到剪贴板 ({name})，可直接 Ctrl+V 粘贴");
                    }
                    catch (Exception ex)
                    {
                        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 截屏写入剪贴板失败: {ex.Message}");
                    }
                });
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.PhoneUnbound:
            {
                var name = ResolvePhoneLabel(PhoneLabelFromMeta(req.JsonMeta), req.RemoteIp);
                if (!string.IsNullOrWhiteSpace(req.RemoteIp))
                {
                    lock (_interconnectGate)
                    {
                        _onlinePhones.Remove(req.RemoteIp);
                    }
                }
                name = new string(name.Where(ch => !char.IsControl(ch)).Take(80).ToArray());
                var message = $"「{name}」已在手机端解除绑定。如需恢复，请在手机上重新扫码。";
                Guid? eventId = null;
                if (!string.IsNullOrWhiteSpace(req.JsonMeta))
                {
                    using var meta = JsonDocument.Parse(req.JsonMeta);
                    if (meta.RootElement.TryGetProperty("eventId", out var value) &&
                        value.ValueKind == JsonValueKind.String && Guid.TryParse(value.GetString(), out var parsed))
                        eventId = parsed;
                }
                if (!SavePhoneUnbindNotice(eventId, message, out var notice))
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                if (notice is null) return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                AppendInterconnectFeed(FormatPhoneUnbindNotice(notice));
                DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    RefreshInterconnectTargets();
                    if (PageDevices.Visibility == Visibility.Visible) RefreshDevicesPage();
                    ShowInfoBar(InterconnectStatusBar, true, message);
                    RestorePhoneUnbindHistory();
                    var toast = ShowWindowsToast("SynoConnect", "手机已解除绑定", message, sourceDeviceName: name);
                    if (!toast.Ok) ShowInfoBar(InterconnectStatusBar, true, message + " 系统弹窗未送出，可查看下方解绑记录。");
                });
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.RemoteInput:
            {
                var ri = string.IsNullOrEmpty(req.JsonMeta)
                    ? null
                    : JsonSerializer.Deserialize<RemoteInputMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions);
                if (ri is not null)
                {
                    switch (ri.Kind?.ToLowerInvariant())
                    {
                        case "move": RemoteInputExecutor.MoveMouse(ri.Dx, ri.Dy); break;
                        case "click": RemoteInputExecutor.ClickMouse(ri.Button); break;
                        case "scroll": RemoteInputExecutor.ScrollMouse(ri.Delta); break;
                        case "action": RemoteInputExecutor.ExecuteAction(ri.Action); break;
                    }
                }
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            }
            case InterconnectOp.RequestWifiDirect:
            {
                var (ok, val) = EnsureDirectStartedAsync().GetAwaiter().GetResult();
                if (!ok)
                {
                    return new InterconnectResponse(
                        InterconnectStatus.Rejected,
                        JsonSerializer.Serialize(new { error = val }),
                        null);
                }
                return new InterconnectResponse(
                    InterconnectStatus.Ok,
                    JsonSerializer.Serialize(new { code = val, expiresInSec = 1800 }),
                    null);
            }
            default:
                return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
        }
    }

    readonly List<PcInboxItem> _lockReceiptJournal = [];
    string? _lockReceiptJournalPath;
    string? _serviceLockReceiptPath;

    void LoadLockReceiptJournal(byte[] pcId)
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SynoConnect", "LockReceipts");
        var path = Path.Combine(folder, Convert.ToHexString(pcId) + ".json");
        lock (_interconnectGate)
        {
            if (_lockReceiptJournalPath == path) return;
            _lockReceiptJournalPath = path;
            _serviceLockReceiptPath = Path.Combine(SystemBridge.DataDir, "lock-receipts-" + Convert.ToHexString(pcId) + ".json");
            _lastSeenLockReceiptUtcMs = 0;
            _lockReceiptJournal.Clear();
            try
            {
                if (File.Exists(path))
                {
                    var stored = JsonSerializer.Deserialize<PcInboxItem[]>(File.ReadAllText(path));
                    if (stored is not null)
                        _lockReceiptJournal.AddRange(stored.Where(x => x.Kind == "lock_receipt").TakeLast(32));
                }
                if (_lockReceiptJournal.Count != 0)
                    _pcInboxSeq = Math.Max(_pcInboxSeq, _lockReceiptJournal.Max(x => x.Seq));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                System.Diagnostics.Debug.WriteLine($"Lock receipt journal could not be read: {ex.GetType().Name}");
            }
        }
    }

    void PersistLockReceiptJournal()
    {
        if (_lockReceiptJournalPath is not { } path) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(_lockReceiptJournal));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Debug.WriteLine($"Lock receipt journal could not be saved: {ex.GetType().Name}");
        }
    }

    void EnqueuePcInbox(string kind, string? url = null, string? fileId = null, string? fileName = null, long fileSize = 0, string? targetIp = null)
    {
        lock (_interconnectGate)
        {
            if (kind == "lock_receipt" && fileId is not null && _lockReceiptJournal.Any(x => x.FileId == fileId)) return;
            var seq = ++_pcInboxSeq;
            var item = new PcInboxItem(seq, kind, url, fileId, fileName, fileSize, targetIp);
            if (kind == "lock_receipt")
            {
                _lockReceiptJournal.Add(item);
                if (_lockReceiptJournal.Count > 32)
                    _lockReceiptJournal.RemoveAt(0);
                PersistLockReceiptJournal();
                return;
            }
            _pcInbox.Add(item);
            while (_pcInbox.Count > 100)
            {
                int evictIdx = _pcInbox.FindIndex(x =>
                    x.Kind != "file" || string.IsNullOrEmpty(x.FileId) || !_pendingPcFiles.ContainsKey(x.FileId));
                if (evictIdx < 0) break;
                _pcInbox.RemoveAt(evictIdx);
            }
        }
    }

    string? GetSelectedInterconnectTargetIp()
    {
        var idx = CmbInterconnectTarget.SelectedIndex;
        if (idx >= 0 && idx < _interconnectTargetIps.Count)
            return _interconnectTargetIps[idx];
        return null;
    }

    void RefreshInterconnectTargets()
    {
        var prevIp = GetSelectedInterconnectTargetIp();
        List<KeyValuePair<string, (string DeviceName, DateTimeOffset LastSeen)>> list;
        lock (_interconnectGate)
        {
            list = _onlinePhones
                .Where(kv => (DateTimeOffset.Now - kv.Value.LastSeen).TotalMinutes <= 30)
                .OrderByDescending(kv => kv.Value.LastSeen)
                .ToList();
        }
        _interconnectTargetIps.Clear();
        CmbInterconnectTarget.Items.Clear();

        _interconnectTargetIps.Add(null);
        CmbInterconnectTarget.Items.Add("全部已连接设备");

        int selectedIdx = 0;
        foreach (var kv in list)
        {
            _interconnectTargetIps.Add(kv.Key);
            var primaryTag = string.Equals(_config.P2pHost?.Trim(), kv.Key, StringComparison.OrdinalIgnoreCase) ? " [主设备]" : "";
            CmbInterconnectTarget.Items.Add($"{kv.Value.DeviceName} ({kv.Key}){primaryTag}");
            if (prevIp is not null && string.Equals(prevIp, kv.Key, StringComparison.OrdinalIgnoreCase))
            {
                selectedIdx = _interconnectTargetIps.Count - 1;
            }
        }
        if (prevIp is not null && selectedIdx == 0)
        {
            _interconnectTargetIps.Add(prevIp);
            CmbInterconnectTarget.Items.Add($"离线设备 ({prevIp})");
            selectedIdx = _interconnectTargetIps.Count - 1;
        }
        CmbInterconnectTarget.SelectedIndex = selectedIdx;
    }

    sealed record PhoneUnbindNotice(Guid? EventId, DateTimeOffset Time, string Message);

    static string PhoneUnbindHistoryPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SynoConnect", "phone-unbind-history.json");

    static string FormatPhoneUnbindNotice(PhoneUnbindNotice notice) =>
        $"[{notice.Time.ToLocalTime():MM-dd HH:mm:ss}] {notice.Message}";

    static List<PhoneUnbindNotice> ReadPhoneUnbindHistory(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<List<PhoneUnbindNotice>>(File.ReadAllText(path)) ?? [] : [];

    bool SavePhoneUnbindNotice(Guid? eventId, string message, out PhoneUnbindNotice? notice)
    {
        notice = null;
        lock (_interconnectGate)
        {
            var path = PhoneUnbindHistoryPath;
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                var history = ReadPhoneUnbindHistory(path);
                if (eventId.HasValue && history.Any(x => x.EventId == eventId)) return true;
                var record = new PhoneUnbindNotice(eventId, DateTimeOffset.UtcNow, message);
                history.Add(record);
                File.WriteAllText(temp, JsonSerializer.Serialize(history.TakeLast(30)));
                File.Move(temp, path, overwrite: true);
                notice = record;
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                System.Diagnostics.Debug.WriteLine($"Unbind history could not be saved: {ex.GetType().Name}");
                return false;
            }
            finally
            {
                try { File.Delete(temp); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    void RestorePhoneUnbindHistory()
    {
        try
        {
            List<PhoneUnbindNotice> history;
            lock (_interconnectGate)
                history = ReadPhoneUnbindHistory(PhoneUnbindHistoryPath);
            PhoneUnbindHistoryBox.Text = history.Count == 0
                ? AppLoc.T("暂无解绑记录", "No unbinding records")
                : string.Join(Environment.NewLine, history.TakeLast(30).Reverse().Select(FormatPhoneUnbindNotice));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            PhoneUnbindHistoryBox.Text = AppLoc.T("无法读取解绑记录", "Unable to read unbinding history");
            System.Diagnostics.Debug.WriteLine($"Unbind history could not be loaded: {ex.GetType().Name}");
        }
    }

    void AppendInterconnectFeed(string line)
    {
        if (_closed) return;
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            lock (_interconnectGate)
            {
                _interconnectFeed.Insert(0, line);
                if (_interconnectFeed.Count > 30) _interconnectFeed.RemoveAt(_interconnectFeed.Count - 1);
                InterconnectFeedBox.Text = string.Join(Environment.NewLine, _interconnectFeed);
            }
        });
    }

    void SwInterconnect_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        _config.InterconnectEnabled = SwInterconnect.IsOn;
        if (_isAdmin)
        {
            try { SystemBridge.SaveConfig(_config); } catch { }
        }
        SyncInterconnectServerState();
    }

    void SwAutoCopyOtp_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        _config.AutoCopyOtpToClipboard = SwAutoCopyOtp.IsOn;
        if (_isAdmin)
        {
            try { SystemBridge.SaveConfig(_config); } catch { }
        }
    }

    void NumTransferAutoCloseSec_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args)
    {
        if (!_interconnectUiReady || _closed || double.IsNaN(args.NewValue)) return;
        _config.TransferPopupAutoCloseSeconds = Math.Clamp((int)Math.Round(args.NewValue), 0, 60);
        if (_isAdmin)
        {
            try { SystemBridge.SaveConfig(_config); } catch { }
        }
    }

    void SwDuckAudioOnCall_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        _config.DuckAudioOnPhoneCall = SwDuckAudioOnCall.IsOn;
        if (!SwDuckAudioOnCall.IsOn) WindowsAudioDucker.SetCallActive(false);
        if (_isAdmin)
        {
            try { SystemBridge.SaveConfig(_config); } catch { }
        }
    }

    void SwAutoSyncScreenshots_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        _config.AutoSyncPhoneScreenshots = SwAutoSyncScreenshots.IsOn;
        if (_isAdmin)
        {
            try { SystemBridge.SaveConfig(_config); } catch { }
        }
    }

    void SwExplorerContextMenu_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        var ok = ExplorerContextMenuHelper.SetRegistered(SwExplorerContextMenu.IsOn);
        ShowInfoBar(InterconnectStatusBar, ok,
            ok ? (SwExplorerContextMenu.IsOn ? "已添加到 Windows 资源管理器右键菜单（文件与文件夹）" : "已移除 Windows 资源管理器右键菜单")
               : "修改右键菜单注册表失败");
    }

    void SwAutoStartMinimized_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        var ok = StartupRegistryHelper.SetRegistered(SwAutoStartMinimized.IsOn);
        ShowInfoBar(InterconnectStatusBar, ok,
            ok ? (SwAutoStartMinimized.IsOn ? "已开启开机自动后台启动（静默最小化到系统托盘）" : "已关闭开机自动启动")
               : "修改开机自启注册表失败");
    }

    async Task<string?> ZipDirectoryToTempAsync(string dirPath)
    {
        var folderName = Path.GetFileName(dirPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (string.IsNullOrWhiteSpace(folderName)) folderName = "folder";
        foreach (var ch in Path.GetInvalidFileNameChars())
            folderName = folderName.Replace(ch, '_');
        var tempZip = Path.Combine(
            Path.GetTempPath(),
            $"SynoConnect_{folderName}_{DateTime.Now:yyyyMMdd_HHmmss}_{Guid.NewGuid().ToString("N")[..4]}.zip");
        try
        {
            if (File.Exists(tempZip)) File.Delete(tempZip);
            await Task.Run(() => System.IO.Compression.ZipFile.CreateFromDirectory(dirPath, tempZip));
            lock (_interconnectGate)
            {
                _tempQueuedZipFiles.Add(tempZip);
            }
            return tempZip;
        }
        catch
        {
            try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
            return null;
        }
    }

    void ShowReceivedFilePopup(string title, string fileName, long fileSize, string savedPath)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            try
            {
                var popup = new TransferPopupWindow(title, fileName, fileSize, null, _config.TransferPopupAutoCloseSeconds);
                popup.MarkCompleted(savedPath);
                popup.Activate();
            }
            catch { }
        });
    }

    DropZoneWindow EnsureDropZoneInitialized()
    {
        if (_dropZoneWindow is not null) return _dropZoneWindow;
        var dz = new DropZoneWindow(paths =>
        {
            DispatcherQueue.TryEnqueue(async () =>
            {
                if (_closed) return;
                int okCount = 0;
                foreach (var p in paths)
                {
                    string sendPath = p;
                    bool isTempZip = false;
                    if (Directory.Exists(p))
                    {
                        var zipped = await ZipDirectoryToTempAsync(p);
                        if (string.IsNullOrEmpty(zipped)) continue;
                        sendPath = zipped;
                        isTempZip = true;
                    }
                    else if (!File.Exists(p))
                    {
                        continue;
                    }
                    var (ok, _, _) = await QueueFileToPhoneAsync(sendPath, InterconnectStatusBar, isTempZip: isTempZip);
                    if (ok) okCount++;
                }
                _dropZoneWindow?.SetStatus(okCount > 0 ? $"已加入队列 {okCount} 项" : "发送失败");
            });
        });
        dz.Closed += (_, _) => _dropZoneWindow = null;
        _dropZoneWindow = dz;
        return dz;
    }

    void BtnToggleDropZone_Click(object sender, RoutedEventArgs e)
    {
        if (_closed) return;
        EnsureDropZoneInitialized().ToggleManual();
    }

    public void ProcessPendingCliSends()
    {
        if (_closed) return;
        try
        {
            var qPath = App.PendingSendQueuePath;
            List<string> lines = [];
            App.WithSendQueueLock(() =>
            {
                if (!File.Exists(qPath)) return;
                lines = File.ReadAllLines(qPath)
                    .Select(l => l.Trim())
                    .Where(l => !string.IsNullOrEmpty(l) && (File.Exists(l) || Directory.Exists(l)))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                try { File.Delete(qPath); }
                catch
                {
                    // Leave the batch for a future attempt if it could not be claimed.
                    lines.Clear();
                }
            });
            if (lines.Count == 0) return;

            _ = Task.Run(async () =>
            {
                foreach (var itemPath in lines)
                {
                    string sendPath = itemPath;
                    bool isTempZip = false;
                    if (Directory.Exists(itemPath))
                    {
                        var zipped = await ZipDirectoryToTempAsync(itemPath);
                        if (string.IsNullOrEmpty(zipped)) continue;
                        sendPath = zipped;
                        isTempZip = true;
                    }
                    var tcs = new TaskCompletionSource();
                    if (!DispatcherQueue.TryEnqueue(async () =>
                    {
                        try
                        {
                            if (!_closed)
                                await QueueFileToPhoneAsync(sendPath, InterconnectStatusBar, isTempZip: isTempZip);
                            else if (isTempZip)
                            {
                                lock (_interconnectGate) CleanupTempZipLocked(sendPath);
                            }
                        }
                        finally { tcs.TrySetResult(); }
                    }))
                    {
                        if (isTempZip)
                            lock (_interconnectGate) CleanupTempZipLocked(sendPath);
                        break;
                    }
                    await tcs.Task;
                }
            });
        }
        catch { }
    }

    void LocalSendNetworksChanged(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed || !_isAdmin) return;
        var old = (_config.LocalSendPublic, _config.LocalSendDirect);
        _config.LocalSendPublic = SwLocalSendPublic.IsOn;
        _config.LocalSendDirect = SwLocalSendDirect.IsOn;
        var (ok, msg) = SystemBridge.SaveConfig(_config);
        if (!ok)
        {
            _interconnectUiReady = false;
            (_config.LocalSendPublic, _config.LocalSendDirect) = old;
            SwLocalSendPublic.IsOn = old.Item1;
            SwLocalSendDirect.IsOn = old.Item2;
            _interconnectUiReady = true;
            ShowInfoBar(InterconnectStatusBar, false, msg);
            return;
        }
        _localSendServer?.SetNetworks(_config.LocalSendPublic, _config.LocalSendDirect);
    }

    void SwLocalSend_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_interconnectUiReady || _closed) return;
        if (SwLocalSend.IsOn)
        {
            StopLocalSendServer();
            try
            {
                TransferPopupWindow? activePopup = null;
                LocalSendServer? srv = null;
                var localSendAlias = EffectiveLocalSendAlias();
                srv = new LocalSendServer(
                    port: _config.LocalSendPort is >= 1 and <= 65535 ? _config.LocalSendPort : LocalSendConstants.DefaultPort,
                    alias: localSendAlias, allowPublic: _config.LocalSendPublic, allowDirect: _config.LocalSendDirect,
                    onPrepareUpload: async (peerAlias, fileName, fileSize) =>
                    {
                        var tcs = new TaskCompletionSource<bool>();
                        if (!DispatcherQueue.TryEnqueue(async () =>
                        {
                            if (_closed) { tcs.TrySetResult(false); return; }
                            try
                            {
                                var popup = new TransferPopupWindow(
                                    $"LocalSend · 来自 {peerAlias}",
                                    fileName,
                                    fileSize,
                                    () => srv?.CancelCurrentUpload(),
                                    _config.TransferPopupAutoCloseSeconds);
                                activePopup = popup;
                                popup.Activate();
                                var accepted = await popup.ResultTask;
                                if (!accepted && ReferenceEquals(activePopup, popup))
                                    activePopup = null;
                                tcs.TrySetResult(accepted);
                            }
                            catch
                            {
                                tcs.TrySetResult(false);
                            }
                        })) return false;
                        return await tcs.Task;
                    },
                    onProgress: (received, total) => activePopup?.UpdateProgress(received, total),
                    onFileReceived: (savedPath, fileSize) =>
                    {
                        activePopup?.MarkCompleted(savedPath);
                        var fileName = Path.GetFileName(savedPath);
                        RecordRecentFile("收到", fileName, fileSize, savedPath);
                        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] [LocalSend] 收到文件: {fileName} ({fileSize / 1024.0:0.#} KB) -> {savedPath}");
                        DispatcherQueue.TryEnqueue(() =>
                        {
                            if (_closed) return;
                            ShowInfoBar(InterconnectStatusBar, true, $"LocalSend 已接收: {fileName}");
                        });
                    },
                    onLog: msg =>
                    {
                        if (msg.Contains("失败") || msg.Contains("取消"))
                            activePopup?.MarkFailedOrCancelled("接收已取消或失败");
                        AppendInterconnectFeed($"[LocalSend] {msg}");
                    });

                if (srv.Start())
                {
                    _localSendServer = srv;
                    RefreshLocalSendStatus(srv);
                    if (!_config.LocalSendEnabled && _isAdmin)
                    {
                        _config.LocalSendEnabled = true;
                        try { SystemBridge.SaveConfig(_config); } catch { }
                    }
                }
                else
                {
                    var err = srv.LastError ?? "端口 53317 已被占用";
                    srv.Dispose();
                    TxtLocalSendStatus.Text = $"LocalSend 启动失败：{err}";
                    ShowInfoBar(InterconnectStatusBar, false, $"LocalSend 启动失败：{err}");
                    _interconnectUiReady = false;
                    SwLocalSend.IsOn = false;
                    _interconnectUiReady = true;
                }
            }
            catch (Exception ex)
            {
                TxtLocalSendStatus.Text = $"LocalSend 启动异常：{ex.Message}";
                _interconnectUiReady = false;
                SwLocalSend.IsOn = false;
                _interconnectUiReady = true;
            }
        }
        else
        {
            StopLocalSendServer();
            TxtLocalSendStatus.Text = "LocalSend 接收服务未开启";
            if (_config.LocalSendEnabled && _isAdmin)
            {
                _config.LocalSendEnabled = false;
                try { SystemBridge.SaveConfig(_config); } catch { }
            }
        }
    }

    void RefreshLocalSendStatus(LocalSendServer service)
    {
        TxtLocalSendStatus.Text = $"LocalSend 运行中（{EffectiveLocalSendAlias()} · HTTP/HTTPS :{service.Port} · 局域网组播 224.0.0.167）";
    }

    string EffectiveLocalSendAlias() =>
        string.IsNullOrWhiteSpace(_config.LocalSendAlias)
            ? $"SynoConnect ({Environment.MachineName})"
            : _config.LocalSendAlias.Trim();

    void BtnSaveLocalSendAlias_Click(object sender, RoutedEventArgs e)
    {
        if (_closed) return;
        if (!_isAdmin)
        {
            ShowInfoBar(InterconnectStatusBar, false, "请以管理员身份运行后保存 LocalSend 设备名。");
            return;
        }
        var previous = _config.LocalSendAlias;
        var raw = (TxtLocalSendAlias.Text ?? "").Trim();
        _config.LocalSendAlias = string.IsNullOrWhiteSpace(raw) ? null : raw;
        var (ok, message) = SystemBridge.SaveConfig(_config);
        if (!ok)
        {
            _config.LocalSendAlias = previous;
            ShowInfoBar(InterconnectStatusBar, false, message);
            return;
        }
        TxtLocalSendAlias.Text = _config.LocalSendAlias ?? "";
        if (_localSendServer is { IsRunning: true } active)
        {
            active.UpdateAlias(EffectiveLocalSendAlias());
            RefreshLocalSendStatus(active);
        }
        ShowInfoBar(InterconnectStatusBar, true, $"LocalSend 对外设备名已设为：{EffectiveLocalSendAlias()}");
    }

    void StopLocalSendServer()
    {
        try { _localSendServer?.Dispose(); } catch { }
        _localSendServer = null;
    }

    void RootGrid_DragOver(object sender, DragEventArgs e)
    {
        if (_closed) return;
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            if (e.DragUIOverride is not null)
            {
                e.DragUIOverride.Caption = "发送到手机（SynoConnect）";
                e.DragUIOverride.IsCaptionVisible = true;
            }
        }
    }

    async void RootGrid_Drop(object sender, DragEventArgs e)
    {
        if (_closed) return;
        try
        {
            if (!e.DataView.Contains(StandardDataFormats.StorageItems)) return;
            var items = await e.DataView.GetStorageItemsAsync();
            if (_closed || items is null || items.Count == 0) return;

            var itemPaths = items
                .Select(it => it.Path)
                .Where(p => !string.IsNullOrWhiteSpace(p) && (File.Exists(p) || Directory.Exists(p)))
                .ToList();
            if (itemPaths.Count == 0) return;

            var targetIp = GetSelectedInterconnectTargetIp();
            bool useOverride = false;
            if (targetIp is null)
            {
                int onlineCount;
                lock (_interconnectGate)
                {
                    onlineCount = _onlinePhones.Count(kv => (DateTimeOffset.Now - kv.Value.LastSeen).TotalMinutes <= 30);
                }
                if (onlineCount > 1)
                {
                    var (confirmed, chosenIp, _) = await PickInterconnectTargetDialogAsync();
                    if (_closed || !confirmed) return;
                    targetIp = chosenIp;
                    useOverride = true;
                }
            }

            SetTransferProgress(true, 0, $"准备发送 {itemPaths.Count} 项…");
            int sentCount = 0;
            for (int i = 0; i < itemPaths.Count; i++)
            {
                if (_closed) return;
                var rawPath = itemPaths[i];
                var path = rawPath;
                bool isTempZip = false;
                if (Directory.Exists(rawPath))
                {
                    SetTransferProgress(true, (i * 100.0) / itemPaths.Count, $"正在打包文件夹 ({i + 1}/{itemPaths.Count}): {Path.GetFileName(rawPath)}");
                    var zipped = await ZipDirectoryToTempAsync(rawPath);
                    if (string.IsNullOrEmpty(zipped)) continue;
                    path = zipped;
                    isTempZip = true;
                }
                var name = Path.GetFileName(path);
                SetTransferProgress(true, (i * 100.0) / itemPaths.Count, $"正在加入发送队列 ({i + 1}/{itemPaths.Count}): {name}");
                var (ok, _, _) = await QueueFileToPhoneAsync(path, InterconnectStatusBar, useOverride, targetIp, isTempZip);
                if (ok) sentCount++;
                SetTransferProgress(true, ((i + 1) * 100.0) / itemPaths.Count, $"已加入队列 ({i + 1}/{itemPaths.Count}): {name}");
            }
            SetTransferProgress(true, 100, $"已将 {sentCount}/{itemPaths.Count} 项加入待发队列，等待手机接收…");
        }
        catch (Exception ex)
        {
            SetTransferProgress(false, 0, "");
            if (!_closed) ShowInfoBar(InterconnectStatusBar, false, $"拖拽发送失败: {ex.Message}");
        }
    }

    void SetTransferProgress(bool visible, double percent, string status)
    {
        if (_closed) return;
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            InterconnectTransferPanel.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
            InterconnectTransferProgress.Value = Math.Clamp(percent, 0, 100);
            InterconnectTransferStatusText.Text = status;
        });
    }

    void RecordRecentFile(string direction, string fileName, long fileSize, string fullPath)
    {
        if (_closed) return;
        var item = new RecentFileItem(direction, fileName, fileSize, fullPath, DateTimeOffset.Now);
        lock (_interconnectGate)
        {
            _recentInterconnectFiles.Insert(0, item);
            if (_recentInterconnectFiles.Count > 20)
                _recentInterconnectFiles.RemoveAt(_recentInterconnectFiles.Count - 1);
        }
        DispatcherQueue.TryEnqueue(RefreshRecentFilesUi);
    }

    void RefreshRecentFilesUi()
    {
        if (_closed || RecentFilesPanel is null || TxtNoRecentFiles is null) return;
        List<RecentFileItem> snapshot;
        lock (_interconnectGate)
        {
            snapshot = [.. _recentInterconnectFiles];
        }
        RecentFilesPanel.Children.Clear();
        TxtNoRecentFiles.Visibility = snapshot.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        foreach (var item in snapshot)
        {
            var card = new Border
            {
                Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"],
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8)
            };
            var grid = new Grid { ColumnSpacing = 10 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            bool isRecv = item.Direction == "收到";
            var badge = new Border
            {
                Background = new SolidColorBrush(isRecv
                    ? ColorHelper.FromArgb(255, 16, 124, 65)
                    : ColorHelper.FromArgb(255, 0, 103, 192)),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 2, 6, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = item.Direction,
                    FontSize = 11,
                    FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                    Foreground = new SolidColorBrush(Microsoft.UI.Colors.White)
                }
            };
            Grid.SetColumn(badge, 0);
            grid.Children.Add(badge);

            var info = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
            info.Children.Add(new TextBlock
            {
                Text = item.FileName,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            info.Children.Add(new TextBlock
            {
                Text = $"{item.FileSize / 1024.0:0.#} KB · {item.Time:HH:mm:ss}",
                FontSize = 11,
                Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"]
            });
            Grid.SetColumn(info, 1);
            grid.Children.Add(info);

            var btns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
            if (!string.IsNullOrWhiteSpace(item.FullPath) && File.Exists(item.FullPath))
            {
                var btnOpen = new Button { Content = "打开文件" };
                var pathCopy = item.FullPath;
                btnOpen.Click += (_, _) =>
                {
                    try { Process.Start(new ProcessStartInfo(pathCopy) { UseShellExecute = true }); }
                    catch (Exception ex) { ShowInfoBar(InterconnectStatusBar, false, $"打开文件失败: {ex.Message}"); }
                };
                btns.Children.Add(btnOpen);

                var dirCopy = Path.GetDirectoryName(item.FullPath);
                if (!string.IsNullOrWhiteSpace(dirCopy) && Directory.Exists(dirCopy))
                {
                    var btnDir = new Button { Content = "打开目录" };
                    btnDir.Click += (_, _) =>
                    {
                        try { Process.Start(new ProcessStartInfo(dirCopy) { UseShellExecute = true }); }
                        catch { }
                    };
                    btns.Children.Add(btnDir);
                }
            }
            Grid.SetColumn(btns, 2);
            grid.Children.Add(btns);

            card.Child = grid;
            RecentFilesPanel.Children.Add(card);
        }
    }

    async void BtnSendFileToPhone_Click(object sender, RoutedEventArgs e)
    {
        if (_closed) return;
        try
        {
            var filePath = await PickFilePathAsync("*", "所有文件 (*.*)\0*.*\0\0", "选择要发送到手机的文件");
            if (_closed || string.IsNullOrWhiteSpace(filePath)) return;
            await QueueFileToPhoneAsync(filePath, InterconnectStatusBar);
        }
        catch (Exception ex)
        {
            if (!_closed) ShowInfoBar(InterconnectStatusBar, false, $"选择文件失败: {ex.Message}");
        }
    }

    async Task<(bool Ok, string FileName, long ByteLength)> QueueFileToPhoneAsync(
        string filePath,
        InfoBar statusBar,
        bool useOverrideTarget = false,
        string? targetIpOverride = null,
        bool isTempZip = false)
    {
        var fileInfo = new FileInfo(filePath);
        if (fileInfo.Length > InterconnectProtocol.MaxStreamFileBytes)
        {
            if (isTempZip)
            {
                lock (_interconnectGate) CleanupTempZipLocked(filePath);
            }
            ShowInfoBar(statusBar, false, "文件超过 2GB 上限");
            return (false, fileInfo.Name, 0);
        }
        var fileName = fileInfo.Name;
        long fileSize = fileInfo.Length;
        var targetIp = useOverrideTarget ? targetIpOverride : GetSelectedInterconnectTargetIp();
        var sourcePath = isTempZip ? null : fileInfo.FullName;
        var sourceWriteTime = fileInfo.LastWriteTimeUtc;
        bool IsSamePendingFile(PendingPcFileEntry entry) =>
            sourcePath is not null && string.Equals(entry.SourcePath, sourcePath, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(entry.TargetIp, targetIp, StringComparison.OrdinalIgnoreCase) &&
            entry.FileSize == fileSize && entry.SourceWriteTimeUtc == sourceWriteTime;

        lock (_interconnectGate)
        {
            PrunePendingPcFilesLocked(DateTimeOffset.UtcNow);
            if (_pendingPcFiles.Values.Any(IsSamePendingFile))
            {
                ShowInfoBar(statusBar, true, "该文件已在待发队列中");
                return (true, fileName, fileSize);
            }
        }

        byte[]? smallData = null;
        string? stagedPath = isTempZip ? filePath : null;
        if (fileSize <= 2 * 1024 * 1024)
        {
            smallData = await File.ReadAllBytesAsync(filePath);
            if (_closed)
            {
                if (isTempZip)
                {
                    lock (_interconnectGate) CleanupTempZipLocked(filePath);
                }
                return (false, fileName, 0);
            }
            fileSize = smallData.Length;
            if (isTempZip)
            {
                lock (_interconnectGate) CleanupTempZipLocked(filePath);
            }
        }
        else if (!isTempZip)
        {
            stagedPath = Path.Combine(Path.GetTempPath(), $"SynoConnect_{Guid.NewGuid():N}.part");
            try
            {
                await using var source = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, useAsync: true);
                if (source.Length != fileSize || File.GetLastWriteTimeUtc(filePath) != sourceWriteTime)
                    throw new IOException("源文件已更改");
                await using var snapshot = new FileStream(stagedPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, useAsync: true);
                await source.CopyToAsync(snapshot);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                lock (_interconnectGate) CleanupTempZipLocked(stagedPath);
                ShowInfoBar(statusBar, false, $"无法准备文件：{ex.Message}");
                return (false, fileName, 0);
            }
        }

        var fileId = Guid.NewGuid().ToString("N")[..10];
        var now = DateTimeOffset.UtcNow;
        lock (_interconnectGate)
        {
            PrunePendingPcFilesLocked(now);
            if (_closed || _pendingPcFiles.Values.Any(IsSamePendingFile))
            {
                CleanupTempZipLocked(stagedPath);
                return (!_closed, fileName, _closed ? 0 : fileSize);
            }
            if (_pendingPcFiles.Count >= 50)
            {
                CleanupTempZipLocked(stagedPath);
                AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 待发队列已满(50)，未加入: {fileName}");
                SetTransferProgress(false, 0, "待发队列已满（50 项），请等待手机接收后再试");
                ShowInfoBar(statusBar, false, "待发队列已满（50 项），请等待手机接收后再试");
                return (false, fileName, 0);
            }
            _pendingPcFiles[fileId] = new PendingPcFileEntry(
                fileName,
                smallData is null ? stagedPath : null,
                smallData,
                fileSize,
                now,
                targetIp,
                smallData is null ? stagedPath : null,
                sourcePath,
                sourceWriteTime);
        }
        EnqueuePcInbox("file", fileId: fileId, fileName: fileName, fileSize: fileSize, targetIp: targetIp);
        RecordRecentFile("发出", fileName, fileSize, isTempZip ? string.Empty : filePath);
        SetTransferProgress(true, 100, $"已加入待发队列: {fileName} ({fileSize / 1024.0:0.#} KB)");
        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已加入待发文件队列: {fileName} ({fileSize / 1024.0:0.#} KB)，等待手机接收…");
        ShowInfoBar(statusBar, true, $"已准备发送 {fileName} 到手机");
        return (true, fileName, fileSize);
    }

    void BtnOpenReceivedDir_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(SystemBridge.GetReceivedFilesDir()) { UseShellExecute = true });
        }
        catch { }
    }

    void BtnRingPhone_Click(object sender, RoutedEventArgs e)
    {
        EnqueuePcInbox("ring", targetIp: GetSelectedInterconnectTargetIp());
        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已发送「查找手机」响铃请求");
        ShowInfoBar(InterconnectStatusBar, true, "已向手机发送响铃查找信号（手机将在 1-2 秒内响应）");
    }

    readonly Dictionary<string, (string PackageName, string? NotifKey, string? PeerIp, DateTimeOffset AddedAt)> _mirroredNotifActions = new();

    static string? SaveMirroredAppIcon(string? packageName, byte[]? pngBytes)
    {
        if (string.IsNullOrWhiteSpace(packageName)) return null;
        try
        {
            var safePkg = string.Concat(packageName.Trim().Select(c => char.IsLetterOrDigit(c) || c == '.' || c == '_' ? c : '_'));
            if (string.IsNullOrEmpty(safePkg)) return null;
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SynoConnect", "AppIcons");
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, $"{safePkg}.png");
            if (pngBytes is { Length: >= 8 and <= 65536 } &&
                pngBytes[0] == 0x89 && pngBytes[1] == 0x50 && pngBytes[2] == 0x4E && pngBytes[3] == 0x47)
            {
                File.WriteAllBytes(path, pngBytes);
                return path;
            }
            return File.Exists(path) ? path : null;
        }
        catch
        {
            return null;
        }
    }

    string RegisterMirroredNotifAction(string packageName, string? notifKey, string? peerIp)
    {
        var id = Guid.NewGuid().ToString("N")[..8];
        lock (_interconnectGate)
        {
            if (_mirroredNotifActions.Count >= 64)
            {
                var cutoff = DateTimeOffset.UtcNow.AddMinutes(-30);
                foreach (var oldKey in _mirroredNotifActions.Where(kv => kv.Value.AddedAt < cutoff).Select(kv => kv.Key).ToList())
                    _mirroredNotifActions.Remove(oldKey);
                while (_mirroredNotifActions.Count >= 64)
                {
                    var oldest = _mirroredNotifActions.OrderBy(kv => kv.Value.AddedAt).First().Key;
                    _mirroredNotifActions.Remove(oldest);
                }
            }
            _mirroredNotifActions[id] = (packageName, notifKey, peerIp, DateTimeOffset.UtcNow);
        }
        return id;
    }

    string? _lastHandledToastActionId;
    long _lastHandledToastTick;

    public void HandleToastActivationUri(string? uriOrArg)
    {
        if (_closed) return;
        if (string.IsNullOrWhiteSpace(uriOrArg))
        {
            App.BringWindowToFront(this);
            return;
        }
        var raw = uriOrArg.Trim();
        string? actionId = null;
        if (raw.StartsWith("synoconnect://open_notif?id=", StringComparison.OrdinalIgnoreCase))
        {
            actionId = raw["synoconnect://open_notif?id=".Length..].Trim();
        }
        else if (raw.StartsWith("action=open_notif&id=", StringComparison.OrdinalIgnoreCase))
        {
            actionId = raw["action=open_notif&id=".Length..].Trim();
        }

        if (!string.IsNullOrEmpty(actionId))
        {
            long now = Environment.TickCount64;
            if (string.Equals(_lastHandledToastActionId, actionId, StringComparison.Ordinal) && now - _lastHandledToastTick < 3000)
                return;
            _lastHandledToastActionId = actionId;
            _lastHandledToastTick = now;
            HandleMirroredNotificationClick(actionId);
            return;
        }
        App.BringWindowToFront(this);
    }

    void HandleMirroredNotificationClick(string actionId)
    {
        (string PackageName, string? NotifKey, string? PeerIp, DateTimeOffset AddedAt) entry;
        bool found;
        lock (_interconnectGate)
        {
            found = _mirroredNotifActions.TryGetValue(actionId, out entry);
        }
        if (!found)
        {
            App.BringWindowToFront(this);
            return;
        }

        var targetIp = !string.IsNullOrWhiteSpace(entry.PeerIp) ? entry.PeerIp : GetSelectedInterconnectTargetIp();
        _mirrorTargetIp = targetIp;
        var win = EnsureMirrorWindow();
        App.BringWindowToFront(win);
        EnqueuePcInbox("open_notif", url: entry.NotifKey, fileName: entry.PackageName, targetIp: targetIp);
        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已点击通知：自动拉起手机投屏并打开 {entry.PackageName}");
    }

    void BtnPhoneMirror_Click(object sender, RoutedEventArgs e)
    {
        var targetIp = GetSelectedInterconnectTargetIp();
        _mirrorTargetIp = targetIp;
        var win = EnsureMirrorWindow();
        win.Activate();
        EnqueuePcInbox("mirror_start", targetIp: targetIp);
        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已开启手机投屏接收窗口，正在呼叫手机端…");
        ShowInfoBar(InterconnectStatusBar, true, "已打开手机投屏窗口（如手机已 Root 并开启服务，1-2 秒内自动连接）");
    }

    PhoneMirrorWindow EnsureMirrorWindow()
    {
        if (_mirrorWindow is not null) return _mirrorWindow;
        var win = new PhoneMirrorWindow(() =>
        {
            var stopTarget = _mirrorTargetIp;
            _mirrorTargetIp = null;
            _mirrorWindow = null;
            if (!_closed)
            {
                EnqueuePcInbox("mirror_stop", targetIp: stopTarget);
            }
        });
        _mirrorWindow = win;
        return win;
    }

    async Task HandleMirrorStreamAsync(System.Net.Sockets.NetworkStream stream, byte[] sessionKey, CancellationToken ct)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _windowCts.Token);
        var linkedCt = linkedCts.Token;
        var tcs = new TaskCompletionSource<PhoneMirrorWindow>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reg = linkedCt.Register(() => tcs.TrySetCanceled(linkedCt));

        bool enqueued = DispatcherQueue.TryEnqueue(() =>
        {
            try
            {
                if (_closed || linkedCt.IsCancellationRequested)
                {
                    tcs.TrySetCanceled(linkedCt);
                    return;
                }
                var win = EnsureMirrorWindow();
                win.Activate();
                tcs.TrySetResult(win);
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        });
        if (!enqueued)
        {
            tcs.TrySetCanceled(linkedCt);
        }

        var mirrorWin = await tcs.Task.ConfigureAwait(false);
        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 手机已接入 Root 加密投屏与触控通道");
        await mirrorWin.AttachStreamAsync(stream, sessionKey, linkedCt).ConfigureAwait(false);
    }

    void BtnSendUrlToPhone_Click(object sender, RoutedEventArgs e)
    {
        var raw = TxtSendUrlToPhone.Text?.Trim();
        if (string.IsNullOrWhiteSpace(raw) ||
            !Uri.TryCreate(raw, UriKind.Absolute, out var u) ||
            (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps))
        {
            ShowInfoBar(InterconnectStatusBar, false, "请输入有效的 http:// 或 https:// 链接");
            return;
        }
        EnqueuePcInbox("url", url: u.AbsoluteUri, targetIp: GetSelectedInterconnectTargetIp());
        TxtSendUrlToPhone.Text = "";
        AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] 已推送链接到手机: {u.AbsoluteUri}");
        ShowInfoBar(InterconnectStatusBar, true, "已推送链接，手机将在浏览器中打开");
    }

    void BtnSendTestNotif_Click(object sender, RoutedEventArgs e)
    {
        var now = DateTime.Now.ToString("HH:mm:ss");
        var (ok, channel, detail) = ShowWindowsToast(
            "SynoConnect 测试",
            "SynoConnect 桌面通知测试",
            $"若在屏幕右下角或 Windows 通知中心看到本消息，说明通知通道正常（{now}）",
            isTest: true);
        AppendInterconnectFeed($"[{now}] [测试通知 · {channel}] {detail}");
        ShowInfoBar(InterconnectStatusBar, ok, ok ? $"测试通知已发出：{detail}" : $"测试通知异常：{detail}");
    }

    void BtnOpenWinNotifSettings_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo("ms-settings:notifications") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowInfoBar(InterconnectStatusBar, false, $"无法打开系统通知设置: {ex.Message}");
        }
    }

    void BtnClearInterconnectLog_Click(object sender, RoutedEventArgs e)
    {
        lock (_interconnectGate) { _interconnectFeed.Clear(); }
        InterconnectFeedBox.Text = "";
    }

    void RefreshSavedDevicesUi()
    {
        _savedDevices = SystemBridge.LoadDeviceProfiles();
        CmbSavedDevices.Items.Clear();
        foreach (var d in _savedDevices)
        {
            CmbSavedDevices.Items.Add($"{d.Name} ({d.AddedAt.ToLocalTime():MM-dd HH:mm})");
        }
        if (CmbSavedDevices.Items.Count > 0) CmbSavedDevices.SelectedIndex = 0;
    }

    void BtnSaveCurrentDevice_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.SaveCurrentPairingAsDevice(TxtNewDeviceName.Text);
        ShowInfoBar(InterconnectStatusBar, ok, msg);
        if (ok)
        {
            TxtNewDeviceName.Text = "";
            RefreshSavedDevicesUi();
        }
    }

    void ApplyActiveDeviceSwitchedUi()
    {
        if (!string.IsNullOrWhiteSpace(_config.P2pHost))
        {
            _config.P2pHost = null;
            TxtP2pHost.Text = string.Empty;
            if (_isAdmin) { try { SystemBridge.SaveConfig(_config); } catch { } }
        }
        SyncClipboardServerState();
        SyncInterconnectServerState();
        TryAutoLoadQr();
        RefreshInterconnectTargets();
        RefreshSavedDevicesUi();
    }

    void BtnSwitchDevice_Click(object sender, RoutedEventArgs e)
    {
        var idx = CmbSavedDevices.SelectedIndex;
        if (idx < 0 || idx >= _savedDevices.Count)
        {
            ShowInfoBar(InterconnectStatusBar, false, "请先选择一个已保存设备");
            return;
        }
        var (ok, msg) = SystemBridge.SwitchActiveDevice(_savedDevices[idx].Id);
        ShowInfoBar(InterconnectStatusBar, ok, msg);
        if (ok) ApplyActiveDeviceSwitchedUi();
    }

    void BtnRemoveDevice_Click(object sender, RoutedEventArgs e)
    {
        var idx = CmbSavedDevices.SelectedIndex;
        if (idx < 0 || idx >= _savedDevices.Count) return;
        SystemBridge.RemoveDeviceProfile(_savedDevices[idx].Id);
        RefreshSavedDevicesUi();
        RefreshDevicesPage();
        ShowInfoBar(InterconnectStatusBar, true, "已从设备列表移除");
    }

    // --- 设备管理页 ---
    void RefreshDevicesPage()
    {
        var paired = SystemBridge.TryLoadPairingKeys(out var pcId, out var key);
        string? activePcIdB64 = null;
        if (paired)
        {
            activePcIdB64 = Convert.ToBase64String(pcId);
            CryptographicOperations.ZeroMemory(key);
        }

        var v2Exists = new PairingV2Store().Exists;
        var bleName = string.IsNullOrWhiteSpace(_config.DeviceName) ? "未指定" : _config.DeviceName;
        var bleAddr = string.IsNullOrWhiteSpace(_config.DeviceAddress) ? "自动" : _config.DeviceAddress;
        var p2pIp = string.IsNullOrWhiteSpace(_config.P2pHost) ? "自动发现" : _config.P2pHost;

        TxtActiveDeviceSummary.Text = paired && activePcIdB64 is not null
            ? $"状态：已配对  |  PcId：{activePcIdB64[..Math.Min(12, activePcIdB64.Length)]}…  |  v2 硬件公钥：{(v2Exists ? "已绑定" : "未导入")}\n" +
              $"蓝牙筛选：{bleName} ({bleAddr})  |  主设备 IP：{p2pIp}:{_config.P2pPort}"
            : (_isAdmin ? "当前未绑定任何手机（请前往「配对」页生成二维码扫码绑定）" : "需要管理员权限读取配对密钥");

        List<KeyValuePair<string, (string DeviceName, DateTimeOffset LastSeen)>> onlineList;
        lock (_interconnectGate)
        {
            onlineList = _onlinePhones
                .Where(kv => (DateTimeOffset.Now - kv.Value.LastSeen).TotalMinutes <= 30)
                .OrderByDescending(kv => kv.Value.LastSeen)
                .ToList();
        }
        OnlineDevicesPanel.Children.Clear();
        TxtNoOnlineDevices.Visibility = onlineList.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        foreach (var kv in onlineList)
        {
            var ip = kv.Key;
            var devName = kv.Value.DeviceName;
            bool isPrimary = string.Equals(_config.P2pHost?.Trim(), ip, StringComparison.OrdinalIgnoreCase);
            var card = new Border
            {
                Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"],
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(14, 10, 14, 10)
            };
            var grid = new Grid { ColumnSpacing = 10 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var info = new StackPanel { Spacing = 2 };
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            row.Children.Add(new TextBlock
            {
                Text = $"{devName} ({ip})",
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            if (isPrimary)
            {
                row.Children.Add(CreateGreenStatusBadge("当前主设备（负责锁屏/解锁）"));
            }
            info.Children.Add(row);
            info.Children.Add(new TextBlock
            {
                Text = $"最近活跃：{kv.Value.LastSeen:HH:mm:ss}",
                FontSize = 12,
                Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"]
            });
            Grid.SetColumn(info, 0);
            grid.Children.Add(info);

            if (!isPrimary)
            {
                var btnPrimary = new Button { Content = "设为主设备" };
                btnPrimary.Click += (_, _) =>
                {
                    _config.P2pHost = ip;
                    TxtP2pHost.Text = ip;
                    var (ok, msg) = SystemBridge.SaveConfig(_config);
                    RefreshInterconnectTargets();
                    RefreshDevicesPage();
                    var bleHint = string.Equals(_config.Source, "ble", StringComparison.OrdinalIgnoreCase)
                        ? "（注意：当前检测源为纯 BLE，请在「规则与阈值」切换为混合或 P2P 模式以按主设备 IP 判定）"
                        : "";
                    ShowInfoBar(DevicesStatusBar, ok, ok ? $"已将 {devName} ({ip}) 设为主设备{bleHint}" : msg);
                };
                Grid.SetColumn(btnPrimary, 1);
                grid.Children.Add(btnPrimary);
            }
            card.Child = grid;
            OnlineDevicesPanel.Children.Add(card);
        }

        _savedDevices = SystemBridge.LoadDeviceProfiles();
        DevicesListPanel.Children.Clear();
        TxtNoSavedDevices.Visibility = _savedDevices.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        foreach (var dev in _savedDevices)
        {
            bool isActive = activePcIdB64 is not null && string.Equals(dev.PcIdBase64, activePcIdB64, StringComparison.Ordinal);
            var card = new Border
            {
                Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"],
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(14, 10, 14, 10)
            };

            var grid = new Grid { ColumnSpacing = 10 };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var infoStack = new StackPanel { Spacing = 3 };
            var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            titleRow.Children.Add(new TextBlock
            {
                Text = dev.Name,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            if (isActive)
            {
                titleRow.Children.Add(CreateGreenStatusBadge("当前使用中"));
            }
            infoStack.Children.Add(titleRow);

            var shortId = dev.PcIdBase64.Length > 12 ? dev.PcIdBase64[..12] + "…" : dev.PcIdBase64;
            infoStack.Children.Add(new TextBlock
            {
                Text = $"PcId: {shortId}  ·  添加于 {dev.AddedAt.ToLocalTime():yyyy-MM-dd HH:mm}",
                FontSize = 12,
                Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"]
            });
            Grid.SetColumn(infoStack, 0);
            grid.Children.Add(infoStack);

            var btnRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
            if (!isActive)
            {
                var btnUse = new Button { Content = "设为当前" };
                btnUse.Click += (_, _) =>
                {
                    var (ok, msg) = SystemBridge.SwitchActiveDevice(dev.Id);
                    ShowInfoBar(DevicesStatusBar, ok, msg);
                    if (ok)
                    {
                        ApplyActiveDeviceSwitchedUi();
                        RefreshDevicesPage();
                    }
                };
                btnRow.Children.Add(btnUse);
            }

            var btnRename = new Button { Content = "重命名" };
            btnRename.Click += async (_, _) =>
            {
                if (_closed || _dialogOpen || Content?.XamlRoot is null) return;
                _dialogOpen = true;
                try
                {
                    var box = new TextBox { Text = dev.Name, PlaceholderText = "输入新名称" };
                    var dlg = new ContentDialog
                    {
                        Title = "重命名设备",
                        Content = box,
                        PrimaryButtonText = "保存",
                        CloseButtonText = "取消",
                        DefaultButton = ContentDialogButton.Primary,
                        XamlRoot = Content.XamlRoot
                    };
                    var result = await dlg.ShowAsync();
                    if (_closed || result != ContentDialogResult.Primary) return;
                    var (ok, msg) = SystemBridge.RenameDeviceProfile(dev.Id, box.Text);
                    ShowInfoBar(DevicesStatusBar, ok, msg);
                    if (ok)
                    {
                        RefreshSavedDevicesUi();
                        RefreshDevicesPage();
                    }
                }
                catch (Exception ex)
                {
                    if (!_closed) ShowInfoBar(DevicesStatusBar, false, $"重命名失败: {ex.Message}");
                }
                finally
                {
                    _dialogOpen = false;
                }
            };
            btnRow.Children.Add(btnRename);

            var btnDel = new Button { Content = "移除" };
            btnDel.Click += (_, _) =>
            {
                SystemBridge.RemoveDeviceProfile(dev.Id);
                RefreshSavedDevicesUi();
                RefreshDevicesPage();
                ShowInfoBar(DevicesStatusBar, true, $"已移除设备「{dev.Name}」");
            };
            btnRow.Children.Add(btnDel);

            Grid.SetColumn(btnRow, 1);
            grid.Children.Add(btnRow);
            card.Child = grid;
            DevicesListPanel.Children.Add(card);
        }
    }

    void BtnRefreshDevices_Click(object sender, RoutedEventArgs e)
    {
        RefreshDevicesPage();
        ShowInfoBar(DevicesStatusBar, true, "已刷新设备状态");
    }

    void BtnClearPrimaryIp_Click(object sender, RoutedEventArgs e)
    {
        _config.P2pHost = null;
        TxtP2pHost.Text = string.Empty;
        var (ok, msg) = SystemBridge.SaveConfig(_config);
        RefreshInterconnectTargets();
        RefreshDevicesPage();
        ShowInfoBar(DevicesStatusBar, ok, ok ? "已清除主设备 IP 固定，恢复自动发现" : msg);
    }

    void BtnSaveActiveDevice_Click(object sender, RoutedEventArgs e)
    {
        var (ok, msg) = SystemBridge.SaveCurrentPairingAsDevice(TxtDeviceProfileName.Text);
        ShowInfoBar(DevicesStatusBar, ok, msg);
        if (ok)
        {
            TxtDeviceProfileName.Text = "";
            RefreshSavedDevicesUi();
            RefreshDevicesPage();
        }
    }

    async void BtnUnbindActiveDevice_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _dialogOpen || Content?.XamlRoot is null) return;
        _dialogOpen = true;
        try
        {
            var dlg = new ContentDialog
            {
                Title = "确认解除当前设备绑定？",
                Content = "将删除本地 pairing.bin 与 v2 硬件公钥，已连接的手机需重新扫码才能继续使用。",
                PrimaryButtonText = "解除绑定",
                CloseButtonText = "取消",
                XamlRoot = Content.XamlRoot
            };
            var result = await dlg.ShowAsync();
            if (_closed || result != ContentDialogResult.Primary) return;

            var (ok, msg) = SystemBridge.UnbindActivePairing();
            ShowInfoBar(DevicesStatusBar, ok, msg);
            if (ok)
            {
                SyncClipboardServerState();
                SyncInterconnectServerState();
                TryAutoLoadQr();
                RefreshDevicesPage();
            }
        }
        catch (Exception ex)
        {
            if (!_closed) ShowInfoBar(DevicesStatusBar, false, $"解除绑定失败: {ex.Message}");
        }
        finally
        {
            _dialogOpen = false;
        }
    }

    async Task<(bool Confirmed, string? TargetIp, string TargetLabel)> PickInterconnectTargetDialogAsync()
    {
        if (_closed || _dialogOpen) return (false, null, string.Empty);

        List<KeyValuePair<string, (string DeviceName, DateTimeOffset LastSeen)>> list;
        lock (_interconnectGate)
        {
            list = _onlinePhones
                .Where(kv => (DateTimeOffset.Now - kv.Value.LastSeen).TotalMinutes <= 30)
                .OrderByDescending(kv => kv.Value.LastSeen)
                .ToList();
        }

        var ips = new List<string?>();
        var labels = new List<string>();
        foreach (var kv in list)
        {
            ips.Add(kv.Key);
            var primaryTag = string.Equals(_config.P2pHost?.Trim(), kv.Key, StringComparison.OrdinalIgnoreCase) ? " [主设备]" : "";
            labels.Add($"{kv.Value.DeviceName} ({kv.Key}){primaryTag}");
        }
        ips.Add(null);
        labels.Add("全部已连接设备");

        var combo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (var label in labels) combo.Items.Add(label);
        combo.SelectedIndex = 0;

        var hintText = list.Count > 0
            ? "请选择要接收文件的手机："
            : "当前暂未检测到在线手机，将加入公共待发队列，待手机上线后自动接收：";

        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(new TextBlock { Text = hintText, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(combo);

        var dlg = new ContentDialog
        {
            XamlRoot = Content.XamlRoot,
            Title = "选择接收设备",
            Content = panel,
            PrimaryButtonText = "发送",
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Primary
        };

        _dialogOpen = true;
        ContentDialogResult res;
        try
        {
            res = await dlg.ShowAsync();
        }
        finally
        {
            _dialogOpen = false;
        }
        if (res != ContentDialogResult.Primary) return (false, null, string.Empty);

        int idx = combo.SelectedIndex;
        if (idx < 0 || idx >= ips.Count) idx = 0;
        return (true, ips[idx], labels[idx]);
    }
}
