using System.Text.Json;
using BtProximity.Protocol;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace BtProximity.App;

public sealed partial class MainWindow
{
    sealed record NavMenuPrefs(List<string> Order, HashSet<string> Hidden);

    SynoShareHost? _synoShareHost;
    bool _updatingShareCombo;
    string _synoShareDeviceId = "";
    readonly List<string> _synoShareOwnerTokens = new();
    readonly List<NavigationViewItem> _defaultNavItems = new();
    NavMenuPrefs _navPrefs = new([], []);

    static string NavPrefsPath => Path.Combine(SystemBridge.DataDir, "ui_nav_prefs.json");
    static string SynoShareIdPath => Path.Combine(SystemBridge.DataDir, "synoshare_id.txt");
    static string SynoShareOwnersPath => Path.Combine(SystemBridge.DataDir, "synoshare_owners.txt");

    void RegisterSynoShareOwnerToken(string? token)
    {
        var clean = token?.Trim().ToLowerInvariant();
        if (clean is not { Length: 64 } || !clean.All(Uri.IsHexDigit)) return;
        lock (_synoShareOwnerTokens)
        {
            if (_synoShareOwnerTokens.Contains(clean, StringComparer.Ordinal)) return;
            _synoShareOwnerTokens.Insert(0, clean);
            if (_synoShareOwnerTokens.Count > 16)
                _synoShareOwnerTokens.RemoveRange(16, _synoShareOwnerTokens.Count - 16);
            try
            {
                Directory.CreateDirectory(SystemBridge.DataDir);
                File.WriteAllLines(SynoShareOwnersPath, _synoShareOwnerTokens);
            }
            catch { }
            _synoShareHost?.SetOwnerTokens(_synoShareOwnerTokens);
        }
    }

    List<string> GetSynoShareOwnerTokensSnapshot()
    {
        lock (_synoShareOwnerTokens) return new List<string>(_synoShareOwnerTokens);
    }

    void InitSynoShareAndNav()
    {
        LoadAndApplyNavCustomization();
        InitSynoShare();
    }

    void DisposeSynoShare()
    {
        var host = _synoShareHost;
        _synoShareHost = null;
        try { host?.Dispose(); } catch { }
    }

    void InitSynoShare()
    {
        try
        {
            Directory.CreateDirectory(SystemBridge.DataDir);
            if (File.Exists(SynoShareIdPath))
                _synoShareDeviceId = File.ReadAllText(SynoShareIdPath).Trim();
            if (string.IsNullOrWhiteSpace(_synoShareDeviceId))
            {
                _synoShareDeviceId = Guid.NewGuid().ToString("N");
                File.WriteAllText(SynoShareIdPath, _synoShareDeviceId);
            }

            _synoShareHost = new SynoShareHost(
                deviceId: _synoShareDeviceId,
                getDeviceName: EffectiveLocalSendAlias,
                getDownloadDir: GetReceivedDownloadsDir,
                confirmReceiveAsync: ConfirmSynoShareReceiveAsync,
                onFileSaved: path => DispatcherQueue.TryEnqueue(() =>
                {
                    if (_closed) return;
                    var name = Path.GetFileName(path);
                    ShowInfoBar(InterconnectStatusBar, true, $"Syno互传已接收：{name}");
                    ShowWindowsToast("SynoConnect", "Syno互传接收成功", name);
                }),
                onLog: msg => DispatcherQueue.TryEnqueue(() =>
                {
                    if (!_closed) AppendInterconnectFeed($"[{DateTime.Now:HH:mm:ss}] {msg}");
                }));
            _synoShareHost.VisibilityChanged += () => DispatcherQueue.TryEnqueue(() =>
            {
                if (!_closed) UpdateSynoShareUi();
            });
            if (File.Exists(SynoShareOwnersPath))
            {
                lock (_synoShareOwnerTokens)
                {
                    _synoShareOwnerTokens.Clear();
                    foreach (var line in File.ReadAllLines(SynoShareOwnersPath))
                    {
                        var clean = line.Trim().ToLowerInvariant();
                        if (clean is { Length: 64 } && clean.All(Uri.IsHexDigit) && !_synoShareOwnerTokens.Contains(clean, StringComparer.Ordinal))
                            _synoShareOwnerTokens.Add(clean);
                    }
                    _synoShareHost.SetOwnerTokens(_synoShareOwnerTokens);
                }
            }
            _synoShareHost.Start();
            UpdateSynoShareUi();
        }
        catch (Exception ex)
        {
            TxtShareStatus.Text = $"Syno互传初始化失败：{ex.Message}";
        }
    }

    static string GetReceivedDownloadsDir()
    {
        var dl = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "SynoConnect");
        Directory.CreateDirectory(dl);
        return dl;
    }

    Task<bool> ConfirmSynoShareReceiveAsync(SynoShareOffer offer)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!DispatcherQueue.TryEnqueue(async () =>
        {
            if (_closed || _dialogOpen || Content?.XamlRoot is null)
            {
                tcs.TrySetResult(false);
                return;
            }
            _dialogOpen = true;
            try
            {
                var sizeText = offer.FileSize >= 1024 * 1024
                    ? $"{offer.FileSize / (1024.0 * 1024.0):F2} MB"
                    : $"{Math.Max(1, offer.FileSize / 1024.0):F1} KB";
                var dlg = new ContentDialog
                {
                    Title = "Syno互传 · 接收文件确认",
                    Content = $"来自「{offer.SenderName}」({offer.SenderPlatform} · {offer.RemoteIp})\n文件：{offer.FileName}\n大小：{sizeText}\n\n是否接收并保存到下载目录？",
                    PrimaryButtonText = "接收",
                    CloseButtonText = "拒绝",
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = Content.XamlRoot,
                };
                var response = dlg.ShowAsync().AsTask();
                if (await Task.WhenAny(response, Task.Delay(TimeSpan.FromSeconds(25))) != response)
                {
                    dlg.Hide();
                    tcs.TrySetResult(false);
                }
                else tcs.TrySetResult(await response == ContentDialogResult.Primary);
            }
            catch
            {
                tcs.TrySetResult(false);
            }
            finally
            {
                _dialogOpen = false;
            }
        })) tcs.TrySetResult(false);
        return tcs.Task;
    }

    string GetShareVisibilityShortText()
    {
        if (_synoShareHost is null) return "未初始化";
        var (mode, rem) = _synoShareHost.GetVisibility();
        return mode switch
        {
            ShareVisibility.SelfOnly => "仅自己",
            ShareVisibility.Everyone10Min => $"所有人 {Math.Max(1, (rem + 59) / 60)}分",
            ShareVisibility.Off => "已关闭",
            _ => "仅自己",
        };
    }

    string CycleShareVisibilityFromFlyout()
    {
        if (_synoShareHost is null) return "未初始化";
        _synoShareHost.CycleVisibility();
        UpdateSynoShareUi();
        return GetShareVisibilityShortText();
    }

    void UpdateSynoShareUi()
    {
        if (_synoShareHost is null) return;
        var (mode, remSec) = _synoShareHost.GetVisibility();
        _updatingShareCombo = true;
        try
        {
            CmbShareVisibility.SelectedIndex = mode switch
            {
                ShareVisibility.SelfOnly => 0,
                ShareVisibility.Everyone10Min => 1,
                ShareVisibility.Off => 2,
                _ => 0,
            };
        }
        finally { _updatingShareCombo = false; }

        TxtShareStatus.Text = mode switch
        {
            ShareVisibility.SelfOnly => "当前可见性：仅配对互传（默认，关闭 Syno互传的附近发现）",
            ShareVisibility.Everyone10Min => $"当前可见性：所有人可见（剩余 {remSec / 60:D2}:{remSec % 60:D2} 后自动恢复仅自己）",
            ShareVisibility.Off => "当前可见性：已关闭（拒绝 Syno互传的扫描与接收）",
            _ => "",
        };
        _trayFlyout?.UpdateShareVisibility(GetShareVisibilityShortText());
    }

    void CmbShareVisibility_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_updatingShareCombo || _synoShareHost is null) return;
        var tag = (CmbShareVisibility.SelectedItem as ComboBoxItem)?.Tag as string;
        var next = tag switch
        {
            "everyone" => ShareVisibility.Everyone10Min,
            "off" => ShareVisibility.Off,
            _ => ShareVisibility.SelfOnly,
        };
        _synoShareHost.SetVisibility(next);
        UpdateSynoShareUi();
    }

    static Border WrapSharePeerCard(UIElement child) => new()
    {
        Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"],
        BorderBrush = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
        BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(8),
        Padding = new Thickness(14, 10, 14, 10),
        Child = child,
    };

    async void BtnScanSharePeers_Click(object sender, RoutedEventArgs e)
    {
        if (_synoShareHost is null) return;
        var (vis, _) = _synoShareHost.GetVisibility();
        SharePeersPanel.Children.Clear();
        if (vis == ShareVisibility.Off)
        {
            SharePeersPanel.Children.Add(new TextBlock { Text = "Syno互传已关闭，请先开启「所有人可见（10分钟）」。", FontSize = 12 });
            return;
        }
        if (vis == ShareVisibility.SelfOnly)
        {
            List<KeyValuePair<string, (string DeviceName, DateTimeOffset LastSeen)>> ownDevices;
            lock (_interconnectGate)
            {
                ownDevices = _onlinePhones
                    .Where(kv => (DateTimeOffset.Now - kv.Value.LastSeen).TotalMinutes <= 30)
                    .OrderByDescending(kv => kv.Value.LastSeen)
                    .ToList();
            }
            foreach (var dev in ownDevices)
            {
                var row = new Grid { ColumnSpacing = 10 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var label = new TextBlock
                {
                    Text = $"我的设备 · {dev.Value.DeviceName} ({dev.Key})",
                    VerticalAlignment = VerticalAlignment.Center,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                };
                var sendBtn = new Button { Content = "发送文件" };
                sendBtn.Click += (_, _) => BtnSendFileToPhone_Click(this, new RoutedEventArgs());
                Grid.SetColumn(label, 0);
                Grid.SetColumn(sendBtn, 1);
                row.Children.Add(label);
                row.Children.Add(sendBtn);
                SharePeersPanel.Children.Add(WrapSharePeerCard(row));
            }
            BtnScanSharePeers.IsEnabled = false;
            var scanningHint = new TextBlock { Text = "正在扫描同一局域网内的其他自有电脑…", FontSize = 12 };
            SharePeersPanel.Children.Add(scanningHint);
            try
            {
                var selfName = EffectiveLocalSendAlias();
                var ownPeers = (await SynoShareHost.DiscoverPeersAsync(
                        _synoShareDeviceId, selfName, ownerTokens: GetSynoShareOwnerTokensSnapshot()))
                    .Where(p => p.IsOwnDevice)
                    .ToList();
                SharePeersPanel.Children.Remove(scanningHint);
                foreach (var peer in ownPeers)
                {
                    var row = new Grid { ColumnSpacing = 10 };
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    var label = new TextBlock
                    {
                        Text = $"我的设备 · {peer.DeviceName} ({peer.Platform} · {peer.Ip})",
                        VerticalAlignment = VerticalAlignment.Center,
                        TextTrimming = TextTrimming.CharacterEllipsis,
                    };
                    var sendBtn = new Button { Content = "发送文件" };
                    sendBtn.Click += async (_, _) => await SendFileToSharePeerAsync(peer);
                    Grid.SetColumn(label, 0);
                    Grid.SetColumn(sendBtn, 1);
                    row.Children.Add(label);
                    row.Children.Add(sendBtn);
                    SharePeersPanel.Children.Add(WrapSharePeerCard(row));
                }
                if (ownDevices.Count == 0 && ownPeers.Count == 0)
                {
                    SharePeersPanel.Children.Add(new TextBlock
                    {
                        Text = "当前为「仅对自己设备可见」，暂未发现已配对手机或其他自有电脑（需同一部手机连接过两台电脑以同步自有设备凭据，或临时开启「所有人可见」）。",
                        FontSize = 12,
                        TextWrapping = TextWrapping.Wrap,
                    });
                }
            }
            finally
            {
                BtnScanSharePeers.IsEnabled = true;
            }
            return;
        }

        BtnScanSharePeers.IsEnabled = false;
        SharePeersPanel.Children.Add(new TextBlock { Text = "正在扫描同一局域网内开启「所有人可见」的设备…", FontSize = 12 });
        try
        {
            var selfName = EffectiveLocalSendAlias();
            var peers = await SynoShareHost.DiscoverPeersAsync(
                _synoShareDeviceId, selfName, ownerTokens: GetSynoShareOwnerTokensSnapshot());
            SharePeersPanel.Children.Clear();
            if (peers.Count == 0)
            {
                SharePeersPanel.Children.Add(new TextBlock { Text = "未发现开启「所有人可见（10分钟）」的附近设备。", FontSize = 12 });
                return;
            }
            foreach (var peer in peers)
            {
                var row = new Grid { ColumnSpacing = 10 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var prefix = peer.IsOwnDevice ? "我的设备 · " : "";
                var label = new TextBlock
                {
                    Text = $"{prefix}{peer.DeviceName} ({peer.Platform} · {peer.Ip})",
                    VerticalAlignment = VerticalAlignment.Center,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                };
                var sendBtn = new Button { Content = "发送文件" };
                sendBtn.Click += async (_, _) => await SendFileToSharePeerAsync(peer);
                Grid.SetColumn(label, 0);
                Grid.SetColumn(sendBtn, 1);
                row.Children.Add(label);
                row.Children.Add(sendBtn);
                SharePeersPanel.Children.Add(WrapSharePeerCard(row));
            }
        }
        finally
        {
            BtnScanSharePeers.IsEnabled = true;
        }
    }

    async Task SendFileToSharePeerAsync(SynoSharePeer peer)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var file = await picker.PickSingleFileAsync();
        if (file is null) return;

        var selfName = EffectiveLocalSendAlias();
        ShowInfoBar(InterconnectStatusBar, true, $"正在等待 {peer.DeviceName} 确认接收 {file.Name}…");
        var (ok, msg) = await SynoShareHost.SendFileAsync(
            peer.Ip, peer.Port, _synoShareDeviceId, selfName, file.Path, ownerToken: peer.MatchedOwnerToken);
        ShowInfoBar(InterconnectStatusBar, ok, msg);
    }

    // --- 自定义左侧菜单栏（排序与显示） ---

    void LoadAndApplyNavCustomization()
    {
        if (_defaultNavItems.Count == 0)
        {
            foreach (var obj in NavView.MenuItems)
            {
                if (obj is NavigationViewItem item) _defaultNavItems.Add(item);
            }
        }
        try
        {
            if (File.Exists(NavPrefsPath))
            {
                var loaded = JsonSerializer.Deserialize<NavMenuPrefs>(File.ReadAllText(NavPrefsPath));
                if (loaded is not null) _navPrefs = loaded;
            }
        }
        catch { }
        ApplyNavOrderAndVisibility();
        BuildNavCustomPanel();
    }

    void SaveNavPrefs()
    {
        try
        {
            Directory.CreateDirectory(SystemBridge.DataDir);
            File.WriteAllText(NavPrefsPath, JsonSerializer.Serialize(_navPrefs));
        }
        catch { }
    }

    void ApplyNavOrderAndVisibility()
    {
        var defaultTags = _defaultNavItems
            .Select(i => i.Tag as string ?? "")
            .Where(t => !string.IsNullOrEmpty(t))
            .ToList();
        var order = _navPrefs.Order.Where(t => defaultTags.Contains(t)).ToList();
        foreach (var t in defaultTags)
        {
            if (!order.Contains(t)) order.Add(t);
        }
        _navPrefs = new NavMenuPrefs(order, _navPrefs.Hidden);

        NavView.MenuItems.Clear();
        foreach (var tag in order)
        {
            var item = _defaultNavItems.FirstOrDefault(i => (i.Tag as string) == tag);
            if (item is null) continue;
            bool lockedVisible = tag is "overview" or "rules";
            item.Visibility = (!lockedVisible && _navPrefs.Hidden.Contains(tag))
                ? Visibility.Collapsed
                : Visibility.Visible;
            NavView.MenuItems.Add(item);
        }
    }

    void BuildNavCustomPanel()
    {
        NavCustomPanel.Children.Clear();
        var order = _navPrefs.Order;
        for (int idx = 0; idx < order.Count; idx++)
        {
            var tag = order[idx];
            var item = _defaultNavItems.FirstOrDefault(i => (i.Tag as string) == tag);
            if (item is null) continue;
            bool lockedVisible = tag is "overview" or "rules";
            int capturedIdx = idx;

            var row = new Grid { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var cb = new CheckBox
            {
                Content = item.Content?.ToString() ?? tag,
                IsChecked = lockedVisible || !_navPrefs.Hidden.Contains(tag),
                IsEnabled = !lockedVisible,
                VerticalAlignment = VerticalAlignment.Center,
            };
            cb.Checked += (_, _) => { _navPrefs.Hidden.Remove(tag); ApplyNavOrderAndVisibility(); SaveNavPrefs(); };
            cb.Unchecked += (_, _) => { _navPrefs.Hidden.Add(tag); ApplyNavOrderAndVisibility(); SaveNavPrefs(); };

            var upBtn = new Button { Content = "↑", IsEnabled = idx > 0 };
            upBtn.Click += (_, _) =>
            {
                if (capturedIdx <= 0) return;
                (order[capturedIdx - 1], order[capturedIdx]) = (order[capturedIdx], order[capturedIdx - 1]);
                ApplyNavOrderAndVisibility();
                BuildNavCustomPanel();
                SaveNavPrefs();
            };

            var downBtn = new Button { Content = "↓", IsEnabled = idx < order.Count - 1 };
            downBtn.Click += (_, _) =>
            {
                if (capturedIdx >= order.Count - 1) return;
                (order[capturedIdx + 1], order[capturedIdx]) = (order[capturedIdx], order[capturedIdx + 1]);
                ApplyNavOrderAndVisibility();
                BuildNavCustomPanel();
                SaveNavPrefs();
            };

            Grid.SetColumn(cb, 0);
            Grid.SetColumn(upBtn, 1);
            Grid.SetColumn(downBtn, 2);
            row.Children.Add(cb);
            row.Children.Add(upBtn);
            row.Children.Add(downBtn);
            NavCustomPanel.Children.Add(row);
        }
    }

    void BtnResetNavCustom_Click(object sender, RoutedEventArgs e)
    {
        _navPrefs = new NavMenuPrefs([], []);
        ApplyNavOrderAndVisibility();
        BuildNavCustomPanel();
        SaveNavPrefs();
    }
}
