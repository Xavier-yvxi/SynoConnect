using System.Security.Cryptography;
using BtProximity.Core;
using BtProximity.Protocol;
using Microsoft.Extensions.Options;

namespace BtProximity.Service;

public sealed class ProximityWorker : BackgroundService
{
    readonly IOptionsMonitor<ServiceConfig> _cfg;
    long _keepAliveUntilTickMs;
    int _lowBatteryLockPaused;
    int _latestState = (int)PresenceState.Unknown;
    int _latestRssiRaw = int.MinValue;
    volatile string _latestSource = "hybrid";
    readonly object _directGate = new();
    Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher? _serviceDirectPublisher;
    string? _serviceDirectCode;
    long _serviceDirectExpiresTickMs;

    public ProximityWorker(IOptionsMonitor<ServiceConfig> cfg) => _cfg = cfg;

    static string NormalizeSource(string? source) => source?.Trim().ToLowerInvariant() switch
    {
        "ble" => "ble",
        "p2p" => "p2p",
        "hybrid" => "hybrid",
        // Network reachability never establishes proximity in automatic mode.
        "auto" => TransportPriority.PresenceSource,
        _ => "classic"
    };

    static bool IsCryptoSource(string source) => source is "ble" or "p2p" or "hybrid";

    static double SanitizeSeconds(double value, double fallback, double min, double max) =>
        double.IsFinite(value) ? Math.Clamp(value, min, max) : fallback;

    bool IsKeepAliveActive() => Environment.TickCount64 < Volatile.Read(ref _keepAliveUntilTickMs);

    (bool Ok, string Value) EnsureServiceWifiDirect()
    {
        lock (_directGate)
        {
            if (_serviceDirectPublisher is not null &&
                _serviceDirectCode is not null &&
                Environment.TickCount64 < _serviceDirectExpiresTickMs &&
                _serviceDirectPublisher.Status == Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatus.Started)
            {
                return (true, _serviceDirectCode);
            }
            StopServiceWifiDirectLocked();
            try
            {
                var publisher = new Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher();
                var ad = publisher.Advertisement;
                ad.IsAutonomousGroupOwnerEnabled = true;
                var settings = ad.LegacySettings;
                settings.IsEnabled = true;
                settings.Ssid = "DIRECT-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(1)) + "-Syno-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4));
                settings.Passphrase = new Windows.Security.Credentials.PasswordCredential
                    { Password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)) };
                using var started = new ManualResetEventSlim(false);
                Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatus? finalStatus = null;
                Windows.Devices.WiFiDirect.WiFiDirectError? finalError = null;
                void OnStatus(Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher p, Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatusChangedEventArgs e)
                {
                    if (e.Status is Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatus.Started
                        or Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatus.Aborted
                        or Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatus.Stopped)
                    {
                        finalStatus = e.Status;
                        finalError = e.Error;
                        started.Set();
                    }
                }
                publisher.StatusChanged += OnStatus;
                try
                {
                    publisher.Start();
                    started.Wait(TimeSpan.FromSeconds(5));
                }
                finally
                {
                    publisher.StatusChanged -= OnStatus;
                }
                if (finalStatus != Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisherStatus.Started)
                {
                    try { publisher.Stop(); } catch { }
                    return (false, $"无法开启无线直连（{finalError?.ToString() ?? "超时"}）");
                }
                var code = $"SCW1:{settings.Ssid}:{settings.Passphrase.Password}";
                _serviceDirectPublisher = publisher;
                _serviceDirectCode = code;
                _serviceDirectExpiresTickMs = Environment.TickCount64 + 30L * 60 * 1000;
                FileLog.Write("远程指令: 已通过蓝牙协商开启 Wi-Fi Direct 临时通道（30分钟有效）");
                return (true, code);
            }
            catch (Exception ex)
            {
                return (false, $"无法建立直连（{ex.HResult:X8}）");
            }
        }
    }

    void StopServiceWifiDirectLocked()
    {
        var prev = _serviceDirectPublisher;
        _serviceDirectPublisher = null;
        _serviceDirectCode = null;
        _serviceDirectExpiresTickMs = 0;
        if (prev is not null)
        {
            try { prev.Stop(); } catch { }
        }
    }

    int GetKeepAliveSeconds()
    {
        var untilMs = Volatile.Read(ref _keepAliveUntilTickMs);
        var nowMs = Environment.TickCount64;
        if (untilMs <= nowMs) return 0;
        return (int)Math.Ceiling((untilMs - nowMs) / 1000.0);
    }

    RemoteStatusSnapshot BuildSnapshot(bool ok, string? message)
    {
        var keepAliveSec = GetKeepAliveSeconds();
        var state = keepAliveSec > 0
            ? PresenceState.Present
            : (PresenceState)Volatile.Read(ref _latestState);
        var locked = SessionState.QueryConsole() == ConsoleSessionState.Locked;
        var rssiRaw = Volatile.Read(ref _latestRssiRaw);
        int? rssi = rssiRaw == int.MinValue ? null : rssiRaw;
        return new RemoteStatusSnapshot(
            State: state.ToString(),
            Locked: locked,
            Source: _latestSource,
            Rssi: rssi,
            KeepAliveSeconds: keepAliveSec,
            Ok: ok,
            Message: message,
            LowBatteryPaused: Volatile.Read(ref _lowBatteryLockPaused) == 1);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        FileLog.Write("=== 服务启动 ===");
        var opts = new PresenceOptions();
        void Apply(ServiceConfig c)
        {
            // 仅在 ExecuteAsync 单线程内调用，避免与 PresenceStateMachine 读取并发竞争
            opts.AwayAfterSeconds = SanitizeSeconds(c.AwayAfterSeconds, 15, 0, 86400);
            opts.PresentAfterSeconds = SanitizeSeconds(c.PresentAfterSeconds, 1, 0, 86400);
            var src = NormalizeSource(c.Source);
            var raw = c.Source?.Trim();
            if (!string.IsNullOrWhiteSpace(raw) &&
                !string.Equals(raw, "classic", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(raw, "ble", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(raw, "p2p", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(raw, "hybrid", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(raw, "auto", StringComparison.OrdinalIgnoreCase))
            {
                FileLog.Write($"未知检测源 \"{c.Source}\",已回退为 classic");
            }
            var p2pHostDisplay = string.IsNullOrWhiteSpace(c.P2pHost) ? "(自动发现)" : c.P2pHost;
            if (src is "ble" or "hybrid")
            {
                FileLog.Write($"配置: source={src} p2p={p2pHostDisplay}:{c.P2pPort} hybridRequireNearBle={c.HybridRequireNearBle} poll={c.BlePollSeconds}s scanTimeout={c.BleScanTimeoutSeconds}s requireUnlocked={c.BleRequireUnlocked} rssiFilter={c.UseRssiFilter} (alpha={c.RssiAlpha}, near={c.RssiNearThreshold}, far={c.RssiFarThreshold}) away={opts.AwayAfterSeconds}s present={opts.PresentAfterSeconds}s lock={c.LockEnabled} dryRun={c.DryRun} remote={c.RemoteControlEnabled}:{c.RemoteControlPort}");
            }
            else if (src == "p2p")
            {
                FileLog.Write($"配置: source=p2p host={p2pHostDisplay}:{c.P2pPort} poll={c.P2pPollSeconds}s timeout={c.P2pTimeoutSeconds}s requireUnlocked={c.BleRequireUnlocked} away={opts.AwayAfterSeconds}s present={opts.PresentAfterSeconds}s lock={c.LockEnabled} dryRun={c.DryRun} remote={c.RemoteControlEnabled}:{c.RemoteControlPort}");
            }
            else
            {
                FileLog.Write($"配置: source=classic device={c.DeviceAddress ?? c.DeviceName ?? "(未设置)"} away={opts.AwayAfterSeconds}s present={opts.PresentAfterSeconds}s lock={c.LockEnabled} dryRun={c.DryRun} remote={c.RemoteControlEnabled}:{c.RemoteControlPort}");
            }
        }

        ServiceConfig? pendingConfig = null;
        Apply(_cfg.CurrentValue);
        using var reg = _cfg.OnChange(c => Interlocked.Exchange(ref pendingConfig, c));

        var machine = new PresenceStateMachine(opts);
        using var ipc = new IpcBroadcaster(opts);
        using var remoteControl = new RemoteControlManager();
        using var statusPipe = new StatusPipeServer();
        statusPipe.Start();
        var ipcSyncGate = new object();
        var activeSource = NormalizeSource(_cfg.CurrentValue.Source);
        _latestSource = activeSource;
        bool warnedClassicIpc = false;
        LinkStatus latestRealLink = LinkStatus.Unavailable;
        PresenceState latestMachineState = PresenceState.Unknown;
        bool suppressAutoUnlockAfterRemoteLock = false;
        long remoteLockEpoch = 0;
        long lastLockReceiptUtcMs = 0;
        var lockReceipts = new Queue<long>();
        long lastConsoleLocks = SessionAwareLifetime.ConsoleLocks;
        string? lastLockReceiptReason = null;
        int consecutiveWeakRssi = 0;
        long? lastWeakSampleTick = null;
        long nextEarlyLockAttempt = 0;
        ConsoleSessionState? prevConsoleState = null;

        void RecordLockReceipt(string reason)
        {
            lastLockReceiptReason = reason;
            lastLockReceiptUtcMs = Math.Max(lastLockReceiptUtcMs + 1, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            lockReceipts.Enqueue(lastLockReceiptUtcMs);
            while (lockReceipts.Count > 16) lockReceipts.Dequeue();
            PersistLockReceipt(lastLockReceiptUtcMs);
        }

        static void PersistLockReceipt(long time)
        {
            try
            {
                if (!new PairingStore().TryLoad(out var pcId, out var key)) return;
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
                var path = Path.Combine(FileLog.Dir, "lock-receipts-" + Convert.ToHexString(pcId) + ".json");
                if (FileLog.IsReparsePoint(path)) return;
                var previous = File.Exists(path)
                    ? System.Text.Json.JsonSerializer.Deserialize<long[]>(File.ReadAllText(path)) ?? []
                    : [];
                var next = previous.Append(time).Distinct().Order().TakeLast(32).ToArray();
                var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    File.WriteAllText(temp, System.Text.Json.JsonSerializer.Serialize(next));
                    if (FileLog.HardenFile(temp)) File.Move(temp, path, overwrite: true);
                }
                finally
                {
                    if (File.Exists(temp)) File.Delete(temp);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                FileLog.Write($"锁屏回执持久化失败: {ex.GetType().Name}");
            }
        }

        bool IsAutoUnlockSuppressed()
        {
            lock (ipcSyncGate) return suppressAutoUnlockAfterRemoteLock;
        }

        void ConfigureIpc(ServiceConfig c, string src)
        {
            bool allowIpc = c.IpcEnabled && IsCryptoSource(src);
            if (c.IpcEnabled && !IsCryptoSource(src))
            {
                if (!warnedClassicIpc)
                {
                    FileLog.Write("IPC: 检测源 classic 不具备加密挑战应答，已禁止通过 IPC 广播 DeviceNear（请改用 ble/p2p/hybrid）");
                    warnedClassicIpc = true;
                }
            }
            else
            {
                warnedClassicIpc = false;
            }
            ipc.Configure(allowIpc, c.IpcPipeName, c.IpcRequireProcessName);
        }

        void SyncIpcStateLocked(PresenceState machineState, LinkStatus realLink, bool keepAliveActive)
        {
            if (!IsCryptoSource(activeSource))
            {
                ipc.UpdateState(PresenceState.Unknown);
                return;
            }
            // KeepAlive 仅用于抑制自动锁屏，绝不在真实链路断开时误推 DeviceNear 解锁
            if (keepAliveActive && realLink != LinkStatus.Connected)
            {
                ipc.UpdateState(realLink == LinkStatus.Disconnected ? PresenceState.Away : PresenceState.Unknown);
                return;
            }
            // 远程锁屏后抑制自动解锁，直到手机端点击解锁或设备离开后再靠近
            if (suppressAutoUnlockAfterRemoteLock && machineState == PresenceState.Present)
            {
                ipc.UpdateState(PresenceState.Away);
                return;
            }
            if (machineState == PresenceState.Present && !IsWifiGeofenceAllowed(_cfg.CurrentValue))
            {
                ipc.UpdateState(PresenceState.Away);
                return;
            }
            ipc.UpdateState(machineState);
        }

        static bool IsWifiGeofenceAllowed(ServiceConfig cfg)
        {
            var raw = cfg.TrustedWifiSsids;
            if (string.IsNullOrWhiteSpace(raw)) return true;
            var trusted = raw.Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (trusted.Length == 0) return true;

            // 1. 优先检查 Windows 本机当前已连接的 Wi-Fi SSID（实时准确，不依赖手机定位权限或桌面端 UI）
            try
            {
                foreach (var profile in Windows.Networking.Connectivity.NetworkInformation.GetConnectionProfiles())
                {
                    if (profile.IsWlanConnectionProfile &&
                        profile.GetNetworkConnectivityLevel() != Windows.Networking.Connectivity.NetworkConnectivityLevel.None)
                    {
                        var pcSsid = profile.WlanConnectionProfileDetails?.GetConnectedSsid()?.Trim().Trim('"');
                        if (!string.IsNullOrEmpty(pcSsid) &&
                            trusted.Any(t => string.Equals(t.Trim('"'), pcSsid, StringComparison.OrdinalIgnoreCase)))
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }

            // 2. 有线台式机回退：检查手机端最近 90 秒内上报的 Wi-Fi SSID（超时视为过期失效，防止离家后误放行）
            try
            {
                var wifiPath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "BtProximity", "phone_wifi.txt");
                if (!File.Exists(wifiPath)) return false;
                if ((DateTime.UtcNow - File.GetLastWriteTimeUtc(wifiPath)).TotalSeconds > 90) return false;
                var current = File.ReadAllText(wifiPath).Trim().Trim('"');
                if (string.IsNullOrEmpty(current)) return false;
                return trusted.Any(t => string.Equals(t.Trim('"'), current, StringComparison.OrdinalIgnoreCase));
            }
            catch
            {
                return false;
            }
        }

        RemoteStatusSnapshot HandleRemoteCommand(RemoteCommand cmd)
        {
            switch (cmd)
            {
                case RemoteCommand.Status:
                    return BuildSnapshot(ok: true, message: null);

                case RemoteCommand.LockNow:
                    long myEpoch;
                    lock (ipcSyncGate)
                    {
                        myEpoch = ++remoteLockEpoch;
                        Volatile.Write(ref _keepAliveUntilTickMs, 0);
                        suppressAutoUnlockAfterRemoteLock = true;
                        ipc.CancelUnlockPulse();
                        ipc.UpdateState(PresenceState.Away);
                    }
                    FileLog.Write("远程指令: 立即锁屏（已暂停自动解锁，需手机端解锁或离开后重连）");
                    var (lockedOk, lockMsg) = TryLock(_cfg.CurrentValue, manual: true);
                    if (!lockedOk)
                    {
                        lock (ipcSyncGate)
                        {
                            if (remoteLockEpoch == myEpoch)
                            {
                                suppressAutoUnlockAfterRemoteLock = false;
                                SyncIpcStateLocked(latestMachineState, latestRealLink, IsKeepAliveActive());
                            }
                        }
                    }
                    return BuildSnapshot(ok: lockedOk, message: lockMsg);

                case RemoteCommand.KeepAlive15m:
                    Volatile.Write(ref _keepAliveUntilTickMs, Environment.TickCount64 + 15L * 60 * 1000);
                    FileLog.Write($"远程指令: 临时保持15分钟(至 {DateTimeOffset.Now.AddMinutes(15):HH:mm:ss})");
                    return BuildSnapshot(ok: true, message: "已开启15分钟临时保持");

                case RemoteCommand.UnlockOnce:
                    var curCfg = _cfg.CurrentValue;
                    if (!curCfg.IpcEnabled)
                    {
                        FileLog.Write("远程指令: UnlockOnce 拒绝(IpcEnabled=false)");
                        return BuildSnapshot(ok: false, message: "IPC 解锁未启用");
                    }
                    bool triggered;
                    lock (ipcSyncGate)
                    {
                        remoteLockEpoch++;
                        triggered = ipc.TriggerUnlockOnce();
                        if (triggered) suppressAutoUnlockAfterRemoteLock = false;
                    }
                    if (!triggered)
                    {
                        FileLog.Write("远程指令: UnlockOnce 拒绝(IPC 未就绪或当前为非加密源)");
                        return BuildSnapshot(ok: false, message: "电脑未锁定或 IPC 未就绪，请确认锁屏状态和检测源");
                    }
                    FileLog.Write("远程指令: 已推送一次 DeviceNear 解锁脉冲");
                    return BuildSnapshot(ok: true, message: "已推送解锁信号");

                case RemoteCommand.LowBatteryPause:
                    Volatile.Write(ref _lowBatteryLockPaused, 1);
                    FileLog.Write("手机低电量保护: 已自动关闭断联后锁屏");
                    return BuildSnapshot(ok: true, message: "低电量保护已暂停断联锁屏");

                case RemoteCommand.LowBatteryResume:
                    Volatile.Write(ref _lowBatteryLockPaused, 0);
                    FileLog.Write("手机电量已恢复: 已自动恢复断联后锁屏");
                    return BuildSnapshot(ok: true, message: "电量已恢复，已开启断联锁屏");

                case RemoteCommand.RequestWifiDirect:
                {
                    var (ok, val) = EnsureServiceWifiDirect();
                    return BuildSnapshot(ok: ok, message: val);
                }

                default:
                    return BuildSnapshot(ok: false, message: $"未知指令: {(byte)cmd}");
            }
        }

        using var classicMonitor = new BluetoothLinkMonitor();
        using var bleMonitor = new BleLinkMonitor();
        using var p2pMonitor = new P2pLinkMonitor();
        Action<string> onPeerIpSeen = ip => p2pMonitor.NotifyDiscoveredPeer(ip);
        ConfigureIpc(_cfg.CurrentValue, activeSource);
        remoteControl.Sync(_cfg.CurrentValue, HandleRemoteCommand, onPeerIpSeen);

        bool wasConfirmedPresent = false;
        machine.StateChanged += ch =>
        {
            FileLog.Write($"状态: {ch.From} -> {ch.To}");
            bool keepAliveActive;
            lock (ipcSyncGate)
            {
                latestMachineState = ch.To;
                Volatile.Write(ref _latestState, (int)ch.To);
                keepAliveActive = IsKeepAliveActive();
                SyncIpcStateLocked(ch.To, latestRealLink, keepAliveActive);
            }
            if (ch.To == PresenceState.Present)
            {
                wasConfirmedPresent = true;
                lastWeakSampleTick = null;
                nextEarlyLockAttempt = 0;
                consecutiveWeakRssi = 0;
            }
            if (ch.To == PresenceState.Away && wasConfirmedPresent)
            {
                wasConfirmedPresent = false;
                if (Volatile.Read(ref _lowBatteryLockPaused) == 1)
                    FileLog.Write("离开，但手机处于低电量保护期间，跳过自动锁屏");
                else if (keepAliveActive)
                    FileLog.Write("离开，但处于临时保持期间(KeepAlive)，不锁屏");
                else
                {
                    var curCfg = _cfg.CurrentValue;
                    var (lockedOk, _) = TryLock(curCfg, manual: false);
                    if (lockedOk)
                    {
                        if (curCfg.PauseMediaOnAwayLock)
                            TryControlSessionMedia(pause: true);
                    }
                }
            }
            else if (ch is { From: PresenceState.Away, To: PresenceState.Present })
            {
                var curCfg = _cfg.CurrentValue;
                if (curCfg.ResumeMediaOnPresentUnlock)
                    TryControlSessionMedia(pause: false);
                if (!string.IsNullOrWhiteSpace(curCfg.OnPresentUnlockCommand))
                    TryRunPresentCommand(curCfg.OnPresentUnlockCommand);
            }
        };

        var c0 = _cfg.CurrentValue;
        if (activeSource == "classic" && string.IsNullOrWhiteSpace(c0.DeviceAddress) && string.IsNullOrWhiteSpace(c0.DeviceName))
        {
            try { FileLog.Write("未配置设备。已配对设备: " + string.Join("; ", await BluetoothLinkMonitor.ListPairedAsync(ct))); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            catch (Exception e) { FileLog.Write($"枚举失败: {e.GetType().Name}"); }
        }

        var last = (LinkStatus?)null;
        bool bleUsedInHybrid = false;
        Task? drainingP2pTask = null;
        Task? drainingBleTask = null;

        async Task DrainInflightAsync()
        {
            if (drainingP2pTask is not null)
            {
                try { await drainingP2pTask; } catch { }
                drainingP2pTask = null;
            }
            if (drainingBleTask is not null)
            {
                try { await drainingBleTask; } catch { }
                drainingBleTask = null;
            }
        }

        using var unbindNoticeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var unbindNoticeTask = bleMonitor.RunUnbindNoticeLoopAsync(unbindNoticeCts.Token);
        var bleRemoteTask = BtProximity.BleClient.BleRemote.RunAsync(() => remoteControl.CurrentHost, unbindNoticeCts.Token);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    if (drainingP2pTask?.IsCompleted == true) drainingP2pTask = null;
                    if (drainingBleTask?.IsCompleted == true) drainingBleTask = null;

                    if (Interlocked.Exchange(ref pendingConfig, null) is { } changed)
                        Apply(changed);

                    var c = _cfg.CurrentValue;
                    var src = NormalizeSource(c.Source);
                    if (src != activeSource)
                    {
                        FileLog.Write($"检测源切换: {activeSource} -> {src}");
                        await DrainInflightAsync();
                        classicMonitor.ResetState();
                        bleMonitor.ResetState();
                        p2pMonitor.ResetState();
                        bleUsedInHybrid = false;
                        Volatile.Write(ref _latestRssiRaw, int.MinValue);
                        lock (ipcSyncGate)
                        {
                            activeSource = src;
                            _latestSource = activeSource;
                            latestRealLink = LinkStatus.Unavailable;
                            wasConfirmedPresent = false;
                            consecutiveWeakRssi = 0;
                            lastWeakSampleTick = Environment.TickCount64;
                            nextEarlyLockAttempt = 0;
                            ipc.ResetUnlockObservation();
                            ipc.UpdateState(PresenceState.Unknown);
                        }
                        machine.OnLinkStatus(DateTimeOffset.UtcNow, LinkStatus.Unavailable);
                        lock (ipcSyncGate)
                        {
                            latestMachineState = machine.State;
                            Volatile.Write(ref _latestState, (int)machine.State);
                        }
                        last = null;
                    }

                    ConfigureIpc(c, activeSource);
                    remoteControl.Sync(c, HandleRemoteCommand, onPeerIpSeen);

                    var now = DateTimeOffset.UtcNow;
                    var consoleState = SessionState.QueryConsole();
                    var consoleLocks = SessionAwareLifetime.ConsoleLocks;
                    if (SessionAwareLifetime.TracksSessionEvents)
                    {
                        for (long i = Math.Max(lastConsoleLocks, consoleLocks - 16); i < consoleLocks; i++)
                            RecordLockReceipt("电脑已锁屏");
                        lastConsoleLocks = consoleLocks;
                    }
                    else if (consoleState == ConsoleSessionState.Locked && prevConsoleState == ConsoleSessionState.Unlocked)
                        RecordLockReceipt("电脑已锁屏");
                    if (consoleState == ConsoleSessionState.Unlocked && prevConsoleState == ConsoleSessionState.Locked)
                    {
                        consecutiveWeakRssi = 0;
                        lastWeakSampleTick = Environment.TickCount64;
                        nextEarlyLockAttempt = 0;
                    }
                    if (consoleState != ConsoleSessionState.Unknown) prevConsoleState = consoleState;
                    bool? pcLocked = consoleState switch
                    {
                        ConsoleSessionState.Locked => true,
                        ConsoleSessionState.Unlocked => false,
                        _ => null
                    };
                    bool fastUnlock = machine.State != PresenceState.Present
                        && !IsAutoUnlockSuppressed()
                        && consoleState == ConsoleSessionState.Locked;
                    LinkStatus st;
                    if (activeSource == "hybrid")
                    {
                        if (c.HybridRequireNearBle)
                        {
                            await DrainInflightAsync();
                            var p2pTask = p2pMonitor.ReadAsync(c, now, ct, fastUnlock);
                            var bleTask = bleMonitor.ReadAsync(c, now, ct, fastUnlock, onPeerIpSeen, pcLocked);
                            await Task.WhenAll(p2pTask, bleTask);
                            bleUsedInHybrid = true;
                            st = HybridLinkCombiner.Combine(await p2pTask, await bleTask, requireNearBle: true);
                        }
                        else if (fastUnlock)
                        {
                            if (drainingP2pTask is null && p2pMonitor.LastStatus == LinkStatus.Connected)
                            {
                                var p2pSt = await p2pMonitor.ReadAsync(c, now, ct, true);
                                if (p2pSt == LinkStatus.Connected)
                                {
                                    if (bleUsedInHybrid && drainingBleTask is null)
                                    {
                                        bleMonitor.ResetState();
                                        bleUsedInHybrid = false;
                                    }
                                    st = LinkStatus.Connected;
                                }
                                else if (drainingBleTask is null)
                                {
                                    bleUsedInHybrid = true;
                                    var bleSt = await bleMonitor.ReadAsync(c, now, ct, true, onPeerIpSeen, pcLocked);
                                    st = HybridLinkCombiner.Combine(p2pSt, bleSt, requireNearBle: false);
                                }
                                else
                                {
                                    st = p2pSt;
                                }
                            }
                            else if (drainingP2pTask is not null && drainingBleTask is not null)
                            {
                                st = last ?? LinkStatus.Unavailable;
                            }
                            else if (drainingBleTask is not null)
                            {
                                st = await p2pMonitor.ReadAsync(c, now, ct, true);
                            }
                            else if (drainingP2pTask is not null)
                            {
                                bleUsedInHybrid = true;
                                st = await bleMonitor.ReadAsync(c, now, ct, true, onPeerIpSeen, pcLocked);
                            }
                            else
                            {
                                var race = await HybridLinkCombiner.RaceFastUnlockAsync(
                                    p2pCt => p2pMonitor.ReadAsync(c, now, p2pCt, true),
                                    bleCt => bleMonitor.ReadAsync(c, now, bleCt, true, onPeerIpSeen, pcLocked),
                                    ct);
                                drainingP2pTask = race.DrainingP2pTask;
                                drainingBleTask = race.DrainingBleTask;
                                if (race.BleUsed)
                                {
                                    bleUsedInHybrid = true;
                                }
                                else if (race.Status == LinkStatus.Connected && bleUsedInHybrid && drainingBleTask is null)
                                {
                                    bleMonitor.ResetState();
                                    bleUsedInHybrid = false;
                                }
                                st = race.Status;
                            }
                        }
                        else
                        {
                            if (drainingP2pTask is not null)
                            {
                                try { await drainingP2pTask; } catch { }
                                drainingP2pTask = null;
                            }
                            var p2pSt = await p2pMonitor.ReadAsync(c, now, ct, false);
                            if (p2pSt == LinkStatus.Connected)
                            {
                                if (bleUsedInHybrid && drainingBleTask is null)
                                {
                                    bleMonitor.ResetState();
                                    bleUsedInHybrid = false;
                                }
                                st = LinkStatus.Connected;
                            }
                            else if (drainingBleTask is null)
                            {
                                bleUsedInHybrid = true;
                                var bleSt = await bleMonitor.ReadAsync(c, now, ct, false, onPeerIpSeen, pcLocked);
                                st = HybridLinkCombiner.Combine(p2pSt, bleSt, requireNearBle: false);
                            }
                            else
                            {
                                st = p2pSt;
                            }
                        }
                    }
                    else if (activeSource == "p2p")
                    {
                        if (drainingP2pTask is not null)
                        {
                            try { await drainingP2pTask; } catch { }
                            drainingP2pTask = null;
                        }
                        st = await p2pMonitor.ReadAsync(c, now, ct, fastUnlock);
                    }
                    else if (activeSource == "ble")
                    {
                        if (drainingBleTask is not null)
                        {
                            try { await drainingBleTask; } catch { }
                            drainingBleTask = null;
                        }
                        st = await bleMonitor.ReadAsync(c, now, ct, fastUnlock, onPeerIpSeen, pcLocked);
                    }
                    else
                    {
                        st = await classicMonitor.ReadAsync(c, now, ct);
                    }

                    lock (ipcSyncGate)
                    {
                        latestRealLink = st;
                    }
                    var rssi = activeSource is "ble" or "hybrid" ? bleMonitor.LastRssi : null;
                    Volatile.Write(ref _latestRssiRaw, rssi ?? int.MinValue);

                    long? liveLatencyMs = null;
                    string liveAuthText = "暂无";
                    if (activeSource == "p2p")
                    {
                        liveLatencyMs = p2pMonitor.LastLatencyMs;
                        liveAuthText = "P2P " + (p2pMonitor.LastAuthText ?? "暂无");
                    }
                    else if (activeSource == "ble")
                    {
                        liveLatencyMs = bleMonitor.LastLatencyMs;
                        liveAuthText = "BLE " + (bleMonitor.LastAuthText ?? "暂无");
                    }
                    else if (activeSource == "hybrid")
                    {
                        if (!bleUsedInHybrid || p2pMonitor.LastStatus == LinkStatus.Connected)
                        {
                            liveLatencyMs = p2pMonitor.LastLatencyMs;
                            liveAuthText = "P2P " + (p2pMonitor.LastAuthText ?? "暂无");
                        }
                        else
                        {
                            liveLatencyMs = bleMonitor.LastLatencyMs;
                            liveAuthText = "BLE " + (bleMonitor.LastAuthText ?? "暂无");
                        }
                    }

                    var tickNow = DateTimeOffset.UtcNow;
                    if (st != last) { FileLog.Write($"链路({activeSource}): {st}"); last = st; }

                    var keepAliveActive = IsKeepAliveActive();
                    // A rejected challenge is not evidence of a physical departure.
                    bool rejected = (activeSource is "ble" or "hybrid" && bleMonitor.Rejected)
                        || (activeSource is "p2p" or "hybrid" && p2pMonitor.Rejected);
                    var physical = IsCryptoSource(activeSource) ? ReturnRecovery.ForUnlock(st, rejected) : LinkStatus.Unavailable;
                    var effectiveLink = keepAliveActive ? LinkStatus.Connected : ReturnRecovery.ForUnlock(st, rejected);
                    machine.OnLinkStatus(tickNow, effectiveLink);
                    machine.Tick(tickNow);
                    var sampleTick = bleMonitor.AuthenticatedRssiSampleTick;
                    var nowTick = Environment.TickCount64;
                    bool eligible = c.PreDisconnectLockEnabled && c.LockEnabled && !c.DryRun &&
                        !keepAliveActive && Volatile.Read(ref _lowBatteryLockPaused) == 0 &&
                        machine.State == PresenceState.Present && consoleState == ConsoleSessionState.Unlocked &&
                        rssi.HasValue && sampleTick.HasValue && nowTick - sampleTick.Value < 10_000;
                    if (!eligible)
                    {
                        consecutiveWeakRssi = 0;
                        lastWeakSampleTick = nowTick;
                    }
                    if (eligible && nowTick >= nextEarlyLockAttempt &&
                        sampleTick.GetValueOrDefault() > (lastWeakSampleTick ?? long.MinValue))
                    {
                        lastWeakSampleTick = sampleTick;
                        if (PreDisconnectLock.ShouldTrigger(
                            c.PreDisconnectLockEnabled,
                            machine.State == PresenceState.Present,
                            c.LockEnabled,
                            c.DryRun,
                            keepAliveActive,
                            Volatile.Read(ref _lowBatteryLockPaused) == 1,
                            false,
                            rssi,
                            (int)Math.Round(c.RssiFarThreshold),
                                ref consecutiveWeakRssi))
                        {
                            nextEarlyLockAttempt = nowTick + 5000;
                            FileLog.Write($"连续两次新信号达到远距阈值 (RSSI {rssi})，请求提前锁屏");
                            var (preOk, _) = TryLock(c, manual: false);
                            if (preOk && c.PauseMediaOnAwayLock)
                                TryControlSessionMedia(pause: true);
                        }
                    }
                    string unlockStatus;
                    lock (ipcSyncGate)
                    {
                        latestMachineState = machine.State;
                        Volatile.Write(ref _latestState, (int)machine.State);
                        ipc.ObservePhysicalLink(tickNow, physical);
                        if (suppressAutoUnlockAfterRemoteLock && physical == LinkStatus.Disconnected && ipc.DepartureConfirmed)
                        {
                            suppressAutoUnlockAfterRemoteLock = false;
                            FileLog.Write("远程锁屏后已确认离开，允许重新靠近时认证");
                        }
                        SyncIpcStateLocked(machine.State, st, IsKeepAliveActive());
                        unlockStatus = !ipc.IsEnabled ? "IPC 未启用或检测源不支持" :
                            suppressAutoUnlockAfterRemoteLock ? "主动锁屏保护，等待离开或手机解锁" :
                            physical == LinkStatus.Unavailable && rejected ? "认证被拒绝，未作为离开依据" :
                            st != LinkStatus.Connected ? "等待设备重新连接并通过认证" :
                            !IsWifiGeofenceAllowed(c) ? "不在可信 Wi-Fi 范围内" :
                            pcLocked == false ? "电脑已解锁" :
                            pcLocked == null ? "等待确认电脑锁屏状态" :
                            machine.State != PresenceState.Present ? "等待靠近判定" : ipc.DescribeUnlock();
                    }

                    statusPipe.Update(new ServiceStatusSnapshot(
                        State: machine.State.ToString(),
                        LinkStatus: st.ToString(),
                        Source: activeSource,
                        Rssi: rssi,
                        LatencyMs: liveLatencyMs,
                        LastAuthText: liveAuthText,
                        BleDiagnostic: activeSource == "ble" || (activeSource == "hybrid" && bleUsedInHybrid)
                            ? bleMonitor.LastAuthText ?? "等待检测" : activeSource == "hybrid" ? "备用" : "未启用",
                        P2pDiagnostic: activeSource is "hybrid" or "p2p" ? p2pMonitor.LastAuthText ?? "等待检测" : "未启用",
                        UnlockDiagnostic: unlockStatus,
                        UpdatedAtUtcMs: tickNow.ToUnixTimeMilliseconds(),
                        LastLockReceiptUtcMs: Volatile.Read(ref lastLockReceiptUtcMs),
                        LastLockReceiptReason: lastLockReceiptReason,
                        LockReceiptTimes: lockReceipts.ToArray()));
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception e) { FileLog.Write($"循环异常: {e.GetType().Name} {e.Message}"); }
                try
                {
                    var delayMs = machine.State != PresenceState.Present
                        && !IsAutoUnlockSuppressed()
                        && SessionState.QueryConsole() == ConsoleSessionState.Locked
                        ? 250
                        : 1000;
                    await Task.Delay(delayMs, ct);
                }
                catch (OperationCanceledException) { break; }
            }
        }
        finally
        {
            unbindNoticeCts.Cancel();
            await Task.WhenAll(DrainInflightAsync(), unbindNoticeTask, bleRemoteTask);
        }
        FileLog.Write("=== 服务停止 ===");
    }

    static (bool Ok, string Message) TryLock(ServiceConfig c, bool manual)
    {
        if (!manual && !c.LockEnabled)
        {
            FileLog.Write("离开,但 LockEnabled=false,不锁屏");
            return (false, "自动锁屏已禁用");
        }
        if (!manual && c.DryRun)
        {
            FileLog.Write("离开,DryRun:不锁屏");
            return (false, "演练模式(DryRun=true)，未实际锁屏");
        }
        var ss = SessionState.QueryConsole();
        if (ss == ConsoleSessionState.Locked)
        {
            FileLog.Write("会话已处于锁定状态,不需要锁屏");
            return (true, "屏幕已锁定");
        }
        if (ss != ConsoleSessionState.Unlocked)
        {
            FileLog.Write($"会话状态为 {ss},不需要锁屏");
            return (false, $"当前会话状态为 {ss}，无法锁屏");
        }
        try
        {
            var helper = Path.Combine(AppContext.BaseDirectory, "LockHelper.exe");
            var launched = UserSessionLauncher.Launch(helper);
            var msg = launched ? "已请求锁屏" : "无活动控制台会话,未锁屏";
            FileLog.Write(msg);
            return (launched, msg);
        }
        catch (Exception e)
        {
            FileLog.Write($"锁屏失败: {e.GetType().Name} {e.Message}");
            return (false, $"锁屏失败: {e.Message}");
        }
    }

    static void TryControlSessionMedia(bool pause)
    {
        try
        {
            var helper = Path.Combine(AppContext.BaseDirectory, "LockHelper.exe");
            var arg = pause ? "--pause-media" : "--resume-media";
            if (UserSessionLauncher.Launch(helper, arg))
            {
                FileLog.Write(pause ? "媒体控制: 已请求暂停当前播放媒体" : "媒体控制: 已请求恢复媒体播放");
            }
        }
        catch (Exception e)
        {
            FileLog.Write($"媒体控制失败({(pause ? "pause" : "resume")}): {e.GetType().Name} {e.Message}");
        }
    }

    static void TryRunPresentCommand(string rawCommand)
    {
        try
        {
            var trimmed = rawCommand.Trim();
            if (string.IsNullOrEmpty(trimmed)) return;
            var b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(trimmed));
            var helper = Path.Combine(AppContext.BaseDirectory, "LockHelper.exe");
            if (UserSessionLauncher.Launch(helper, $"--run-cmd {b64}"))
            {
                FileLog.Write($"靠近脚本: 已在用户会话启动预设命令");
            }
        }
        catch (Exception e)
        {
            FileLog.Write($"靠近脚本执行失败: {e.GetType().Name} {e.Message}");
        }
    }

    /// <summary>管理 RemoteControlHost 生命周期与 pairing.bin 热重载。</summary>
    sealed class RemoteControlManager : IDisposable
    {
        const long RetryIntervalMs = 10_000;

        readonly PairingStore _store = new();
        volatile RemoteControlHost? _host;
        public RemoteControlHost? CurrentHost => _host;
        int _port;
        DateTime _pairingMtimeUtc = DateTime.MinValue;
        long _nextRetryTickMs;
        string? _lastError;

        public void Sync(
            ServiceConfig cfg,
            Func<RemoteCommand, RemoteStatusSnapshot> handler,
            Action<string>? onPeerIpSeen = null)
        {
            if (!cfg.RemoteControlEnabled)
            {
                if (_host is not null)
                {
                    StopHost();
                    FileLog.Write("远程遥控服务已关闭");
                }
                _lastError = null;
                return;
            }

            var port = cfg.RemoteControlPort is >= 1 and <= 65535
                ? cfg.RemoteControlPort
                : RemoteControlProtocol.DefaultPort;

            if (!_store.Exists)
            {
                if (_host is not null)
                {
                    StopHost();
                    FileLog.Write("远程遥控服务已停止(缺少 pairing.bin)");
                }
                _pairingMtimeUtc = DateTime.MinValue;
                return;
            }

            DateTime mtime;
            try { mtime = File.GetLastWriteTimeUtc(_store.Path); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                StopHost();
                _pairingMtimeUtc = DateTime.MinValue;
                return;
            }

            if (_host is not null && _port == port && mtime == _pairingMtimeUtc)
            {
                if (_host.DiscoveryError is not null && Environment.TickCount64 >= _nextRetryTickMs)
                {
                    _host.Start();
                    ReportDiscoveryStatus(_host, port);
                }
                return;
            }

            var nowTick = Environment.TickCount64;
            if (_host is null && _port == port && mtime == _pairingMtimeUtc && nowTick < _nextRetryTickMs)
                return;

            if (!_store.TryLoad(out var pcId, out var key))
            {
                const string error = "远程遥控服务未启动：无法读取或解密 pairing.bin";
                if (_lastError != error) FileLog.Write(error);
                _lastError = error;
                StopHost();
                _pairingMtimeUtc = mtime;
                _port = port;
                _nextRetryTickMs = Environment.TickCount64 + RetryIntervalMs;
                return;
            }

            RemoteControlHost? next = null;
            try
            {
                // 先释放旧端口监听，避免同端口重建冲突
                StopHost();
                next = new RemoteControlHost(port, key, pcId, handler, onPeerIpSeen: onPeerIpSeen);
                next.Start();
                _host = next;
                next = null;
                _port = port;
                _pairingMtimeUtc = mtime;
                _nextRetryTickMs = 0;
                _lastError = null;
                FileLog.Write($"远程遥控服务已启动: tcp/{port}");
                ReportDiscoveryStatus(_host, port);
            }
            catch (Exception e)
            {
                next?.Dispose();
                _port = port;
                _pairingMtimeUtc = mtime;
                _nextRetryTickMs = Environment.TickCount64 + RetryIntervalMs;
                var msg = $"{e.GetType().Name} {e.Message}";
                if (_lastError != msg)
                {
                    _lastError = msg;
                    FileLog.Write($"远程遥控服务启动失败(tcp/{port}): {msg}");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        void ReportDiscoveryStatus(RemoteControlHost host, int port)
        {
            var error = host.DiscoveryError;
            if (error is null)
            {
                FileLog.Write($"电脑自动发现已启动: udp/{port}");
                _nextRetryTickMs = 0;
            }
            else
            {
                if (_lastError != error) FileLog.Write($"电脑自动发现启动失败(udp/{port}): {error}");
                _nextRetryTickMs = Environment.TickCount64 + RetryIntervalMs;
            }
            _lastError = error;
        }

        void StopHost()
        {
            var prev = _host;
            _host = null;
            if (prev is not null)
            {
                try { prev.Dispose(); } catch { }
            }
        }

        public void Dispose() => StopHost();
    }
}
