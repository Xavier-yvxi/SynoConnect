using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;

namespace BtProximity.App;

public sealed partial class MainWindow
{
    sealed record GuideStep(string TargetName, string Title, string Body, string EnTitle, string EnBody);

    sealed record PageGuide(string Glyph, string Title, string EnTitle, GuideStep[] Steps);

    static readonly Dictionary<string, PageGuide> PageGuideDefinitions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["overview"] = new("\uE80F", "总览与首次连接", "Overview & First Connection",
        [
            new("BtnToggleService",
                "第 1 步：启动后台守护服务",
                "这里用于启动或停止后台服务。服务运行后才会持续检测手机靠近/离开，并响应手机发来的锁屏和解锁指令。",
                "Step 1: Start Background Service",
                "Use this button to start or stop the background service for proximity detection and remote lock/unlock."),
            new("nav:pair",
                "第 2 步：前往「配对」扫码绑定",
                "完成或跳过教程后，点击左侧「配对」，用手机扫码绑定。请让两端连接同一可互访的 Wi-Fi。",
                "Step 2: Pair Your Phone",
                "After finishing or skipping the guide, select Pairing and scan the QR code on the same Wi-Fi network."),
            new("BtnRunDiagnostics",
                "第 3 步：连接异常时点「连接诊断」",
                "这里可以一键查看服务状态、配对密钥、蓝牙和当前 WLAN IPv4 地址。若手机搜不到电脑，可手动填写诊断出的 WLAN IP。",
                "Step 3: Run Connection Diagnostics",
                "Inspect service status, pairing key, Bluetooth, and WLAN IPv4 addresses. Enter the WLAN IP manually on your phone if auto-discovery fails."),
            new("BtnShowOnboarding",
                "第 4 步：需要手把手引导？点「初次设置」",
                "首次使用可点击「初次设置」按引导完成服务启动、扫码配对与解锁配置；先从手机试发一次锁屏，再去「安全与解锁」配置一键解锁。",
                "Step 4: Guided First-Time Setup",
                "Click First-time setup anytime to walk through starting the service, pairing, and configuring unlock credentials."),
        ]),

        ["pair"] = new("\uED14", "配对、重新配对与硬件公钥", "Pairing & Hardware Key",
        [
            new("BtnNewPair",
                "第 1 步：生成配对二维码",
                "首次绑定点击「生成新密钥」并让手机扫码。注意：重新生成会替换旧密钥，旧手机需要重新扫码。",
                "Step 1: Generate Pairing QR",
                "Click Generate New Key for first-time setup and scan with your phone. Generating a new key replaces the previous pairing."),
            new("BtnLoadPair",
                "第 2 步：重新显示当前二维码",
                "已经配对过但需要换回或查看当前二维码时，点击「读取当前二维码」，不会覆盖已有绑定。",
                "Step 2: Show Existing QR",
                "Click Load Current QR to display the active pairing code without resetting existing bindings."),
            new("BtnCopyPairCode",
                "第 3 步：无法扫码时复制备用配对串",
                "摄像头不便扫码时，可复制配对串通过安全渠道粘贴到手机。配对串包含密钥，请勿发到公开群聊或截图。",
                "Step 3: Copy Fallback Pairing Code",
                "If scanning is inconvenient, copy the pairing string and paste it on your phone via a private channel."),
            new("TxtV2PubKey",
                "第 4 步：可选的硬件公钥 (v2)",
                "如启用 BTP2 硬件密钥验证，先在手机「配对」页导出 `btp2pub:` 公钥，再粘贴到这里导入。",
                "Step 4: Optional Hardware Key (v2)",
                "For BTP2 hardware-backed authentication, export the btp2pub: key on Android and paste it here."),
        ]),

        ["rules"] = new("\uE713", "检测规则、锁屏延迟与防误锁", "Detection Rules & Anti-False-Lock",
        [
            new("CmbSource",
                "第 1 步：选择检测源",
                "新装默认「自动」，使用 BLE 判断在场。手机遥控依次尝试已建立的 Wi-Fi Direct、局域网和普通 BLE。蓝牙 6.0 专用链路与 Wi-Fi Aware 暂未启用。",
                "Step 1: Choose Detection Source",
                "P2P + BLE Hybrid is recommended for best accuracy and speed. Ensure Bluetooth and P2P are enabled on your phone."),
            new("NumAwaySeconds",
                "第 2 步：设置离开锁屏时长",
                "调整手机离开几秒后自动锁屏。建议先打开下方的「演练模式」，离开座位观察日志，确认合适后再关闭演练。",
                "Step 2: Set Away Lock Delay",
                "Set how many seconds after leaving before locking. Test with Dry-run mode first to tune the delay without locking."),
            new("BtnCalibrateRssi",
                "第 3 步：按当前坐姿校准蓝牙信号",
                "坐在常用位置点击这里，系统会读取当前蓝牙 RSSI 并建议靠近/离开阈值，减少信号波动引起的误锁。",
                "Step 3: Calibrate BLE Signal",
                "Sit at your desk and click here to calibrate near/far RSSI thresholds based on your actual signal."),
            new("BtnSaveRules",
                "第 4 步：保存规则使其生效",
                "修改检测源、延迟、可信 Wi-Fi 或联动命令后，记得点击「保存规则」，新策略会立即应用到后台服务。",
                "Step 4: Save Rules",
                "Click Save Rules after adjusting settings so the background service applies your updated policy immediately."),
        ]),

        ["security"] = new("\uE72E", "安全设置、靠近解锁与手动解锁", "Security & Unlock Credentials",
        [
            new("BtnRegisterCp",
                "第 1 步：注册自动解锁组件",
                "先点击「一键注册解锁组件」，让 Windows 锁屏界面支持接收来自 SynoConnect 的安全解锁请求。",
                "Step 1: Register Unlock Component",
                "Click Register Unlock Component so the Windows lock screen can accept verified unlock requests."),
            new("TxtCredUser",
                "第 2 步：填写当前 Windows 账户",
                "输入当前登录的用户名（本地账户名或微软账号邮箱）与登录密码，之后点击保存；系统密码修改后需同步更新。",
                "Step 2: Enter Windows Account",
                "Enter your Windows username (local account or Microsoft email) and password, then save. Update if your password changes."),
            new("BtnSaveCred",
                "第 3 步：保存解锁凭据（DPAPI 加密）",
                "点击「保存解锁凭据」，密码将使用本机 DPAPI 加密保存。如需停用自动解锁，可点击旁边的「清除已保存凭据」。",
                "Step 3: Save Encrypted Credentials",
                "Click Save Credentials to store them locally with DPAPI encryption. Use Clear Credentials anytime to revoke."),
            new("BtnSaveSecurity",
                "第 4 步：保存 IPC 设置并测试",
                "确认通道设置后点击保存。提示：按 Win+L 手动锁屏后，需手机先离开再靠近，或直接在手机端验证身份手动解锁。",
                "Step 4: Save IPC Settings",
                "Click Save IPC Settings. Note: after Win+L manual lock, auto-unlock requires leaving and returning, or manual phone unlock."),
        ]),

        ["logs"] = new("\uE9D9", "日志筛选与连接排查", "Logs & Troubleshooting",
        [
            new("CmbLogFilter",
                "第 1 步：按类型快速筛选日志",
                "用「状态切换」查看靠近/离开/锁屏时间点，用「仅异常/报错」快速定位端口、权限或认证失败原因。",
                "Step 1: Filter Log Entries",
                "Filter by State Changes to review lock/unlock timings, or Errors Only to spot permission and connection issues."),
            new("TxtLogSearch",
                "第 2 步：关键词搜索",
                "可输入 IP、设备名或错误关键词过滤日志，复现一次问题后按时间线对照排查会非常清晰。",
                "Step 2: Search Keywords",
                "Search by IP, device name, or error text right after reproducing an issue."),
            new("BtnCopyDiagLogs",
                "第 3 步：复制脱敏诊断摘要",
                "需要反馈或排查问题时，点「复制诊断摘要」可复制规则参数和最近 30 条日志的分类统计，不含原始日志、设备名或 IP 地址。",
                "Step 3: Copy Diagnostic Summary",
                "Click Copy Diagnostics for a concise troubleshooting report. Review before sharing publicly."),
        ]),

        ["clipboard"] = new("\uE8C8", "文字、截图与验证码剪贴板", "Clipboard Sync",
        [
            new("BtnClipboardReadNow",
                "第 1 步：先手动测试同步",
                "确认两端已配对并开启剪贴板开关后，可先复制一段纯文本并点「立即读取电脑剪贴板」，再在手机总览点拉取验证。",
                "Step 1: Test Manual Clipboard Sync",
                "With both devices paired on the same LAN, copy plain text and test reading/pulling before enabling auto-sync."),
            new("TxtClipboardPreview",
                "第 2 步：查看最近同步内容",
                "手机推送的文本、截屏或识别到的验证码会显示在这里；安全起见，配对串会被自动拦截不同步。",
                "Step 2: Preview Synced Content",
                "Incoming text, screenshots, or OTP codes appear here. Pairing strings are automatically blocked for safety."),
            new("BtnClipboardCopy",
                "第 3 步：一键复制或清空记录",
                "需要重新使用历史内容时点「复制当前预览」，无需保留时可随时清空同步记录。",
                "Step 3: Copy or Clear History",
                "Re-copy the latest previewed item or clear clipboard history anytime."),
        ]),

        ["interconnect"] = new("\uE8AB", "设备互联、文件、通知和投屏", "Interconnect, Files & Mirroring",
        [
            new("CmbInterconnectTarget",
                "第 1 步：选择目标手机",
                "发送文件、链接或查找手机前先在这里选定目标设备；仅需群发文件时再选全部设备。",
                "Step 1: Choose Target Phone",
                "Select the destination phone before sending files, links, or ringing."),
            new("BtnSendFileToPhone",
                "第 2 步：互传文件与打开接收目录",
                "点「选择文件发到手机」或直接拖放到窗口/悬浮投送区；状态显示「已保存」即表示手机确认收件。",
                "Step 2: Send & Receive Files",
                "Send files via picker, drag-and-drop, or the floating drop zone. 'Saved' confirms your phone wrote the file."),
            new("BtnPhoneMirror",
                "第 3 步：手机投屏与触控反控",
                "点击「手机投屏与触控」并在手机弹窗授权屏幕采集，即可在电脑窗口实时查看并操控手机画面。",
                "Step 3: Screen Mirroring & Control",
                "Click Screen Mirroring and approve capture on your phone to view and control it from your PC."),
            new("BtnSendTestNotif",
                "第 4 步：测试通知镜像",
                "在手机开启通知转发授权后，点「发送测试通知」验证 Windows 通知中心能否正常弹出横幅。",
                "Step 4: Test Notification Mirroring",
                "After granting notification access on Android, click Send Test Notification to verify Windows toast delivery."),
            new("DirectToggle",
                "第 5 步：没有共同 Wi-Fi 时直连",
                "先配对，再开启无线直连。手机在「配对」页扫描临时二维码并确认连接，显示已验证后即可传输。30 分钟后网络关闭，完成后建议手动关闭。",
                "Step 5: Connect without a shared Wi-Fi network",
                "Enable Wi-Fi Direct, scan the code from Pairing on your paired phone and confirm. Wait for verification before sending. The network closes after 30 minutes."),
        ]),

        ["devices"] = new("\uE8EA", "保存、切换与解绑设备", "Manage & Unbind Devices",
        [
            new("TxtDeviceProfileName",
                "第 1 步：保存命名设备档案",
                "为当前配对手机起一个名字（如「主力手机」），点击「添加到管理列表」，方便在多台设备间快速切换。",
                "Step 1: Save Named Device Profile",
                "Name your paired phone and add it to the list for quick switching across multiple devices."),
            new("BtnUnbindActiveDevice",
                "第 2 步：安全解除当前绑定",
                "不再使用当前设备时点击「解除当前绑定」。解绑后电脑会清除密钥，并尝试通知仍在附近的旧手机。",
                "Step 2: Unbind Current Device",
                "Click Unbind Current Device to revoke keys and notify the old phone if reachable."),
        ]),

        ["about"] = new("\uE946", "关于、更新与教程索引", "About & Updates",
        [
            new("BtnAboutCheckUpdate",
                "第 1 步：检查应用内更新",
                "点击「检查更新」直接对比 GitHub 最新版本，有新版时可在应用内查看更新日志并一键下载安装。",
                "Step 1: Check for Updates",
                "Click Check Updates to compare against the latest GitHub release and download/install in-app."),
            new("BtnFullGuide",
                "第 2 步：随时重看引导",
                "点「完整功能教程」可查看所有章节。完成或跳过后，可在每页右上角重新开始本页教程。",
                "Step 2: Replay Guides Anytime",
                "Open the complete guide here. After finishing or skipping, use View page guide to start over."),
        ]),
    };

    int _activePageGuideStepIndex;
    long _guideRevision;
    bool _guideLayoutPending;
    bool _guideScrolling;

    void StopGuideTransition()
    {
        var sb = _pageGuideTransitionSb;
        _pageGuideTransitionSb = null;
        if (sb == null) return;
        // Capture animated values before Stop restores the previous base values.
        var ring = (PageGuideRingTranslate.X, PageGuideRingTranslate.Y, PageGuideHighlightRing.Width, PageGuideHighlightRing.Height);
        var card = (PageGuideTranslate.X, PageGuideTranslate.Y);
        sb.Stop();
        PageGuideRingTranslate.X = ring.X;
        PageGuideRingTranslate.Y = ring.Y;
        PageGuideHighlightRing.Width = ring.Width;
        PageGuideHighlightRing.Height = ring.Height;
        PageGuideTranslate.X = card.X;
        PageGuideTranslate.Y = card.Y;
        PageGuideCard.Opacity = PageGuideHighlightRing.Opacity = 1;
    }

    void UpdateGuideShield()
    {
        GuideTransitionShield.Visibility = Visibility.Visible;
    }

    void GuideScrollChanged(object sender, ScrollViewerViewChangedEventArgs e)
    {
        if (_activePageGuideTag == null) return;
        _guideScrolling = e.IsIntermediate;
        if (_guideScrolling || _guideLayoutPending) { UpdateGuideShield(); return; }
        if (_activePageGuideTag != null &&
            PageGuideOverlay.Visibility == Visibility.Visible &&
            PageGuideDefinitions.TryGetValue(_activePageGuideTag, out var guide))
            PositionPageGuideSpotlight(guide.Steps[_activePageGuideStepIndex]);
    }

    void BtnReplayPageGuide_Click(object sender, RoutedEventArgs e)
    {
        if (_activePageGuideTag == null && NavView.SelectedItem is NavigationViewItem { Tag: string tag })
            ShowPageGuide(tag);
    }

    void BtnPageGuidePrev_Click(object sender, RoutedEventArgs e)
    {
        if (_activePageGuideTag is null || !PageGuideDefinitions.TryGetValue(_activePageGuideTag, out var guide))
            return;
        if (_activePageGuideStepIndex <= 0) return;
        _activePageGuideStepIndex--;
        RenderPageGuideStep(guide, animateCard: true);
    }

    void BtnPageGuideNext_Click(object sender, RoutedEventArgs e)
    {
        if (_activePageGuideTag is null || !PageGuideDefinitions.TryGetValue(_activePageGuideTag, out var guide))
        {
            LeaveGuide(GuideExit.Completed);
            return;
        }
        if (_activePageGuideStepIndex + 1 < guide.Steps.Length)
        {
            _activePageGuideStepIndex++;
            RenderPageGuideStep(guide, animateCard: true);
        }
        else
        {
            LeaveGuide(GuideExit.Completed);
        }
    }

    void PageGuideOverlay_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (!_guideLayoutPending && PageGuideOverlay.Visibility == Visibility.Visible &&
            _activePageGuideTag is not null &&
            PageGuideDefinitions.TryGetValue(_activePageGuideTag, out var guide) &&
            _activePageGuideStepIndex >= 0 &&
            _activePageGuideStepIndex < guide.Steps.Length)
        {
            PositionPageGuideSpotlight(guide.Steps[_activePageGuideStepIndex]);
        }
    }

    FrameworkElement? ResolveGuideTarget(string targetName)
    {
        if (targetName.StartsWith("nav:", StringComparison.OrdinalIgnoreCase))
        {
            var navTag = targetName[4..];
            foreach (var item in NavView.MenuItems)
            {
                if (item is NavigationViewItem nvi &&
                    string.Equals(nvi.Tag as string, navTag, StringComparison.OrdinalIgnoreCase))
                {
                    return nvi;
                }
            }
            return null;
        }

        return Content is FrameworkElement root ? root.FindName(targetName) as FrameworkElement : null;
    }

    void RenderPageGuideStep(PageGuide guide, bool animateCard)
    {
        if (guide.Steps.Length == 0) return;
        var idx = Math.Clamp(_activePageGuideStepIndex, 0, guide.Steps.Length - 1);
        _activePageGuideStepIndex = idx;
        var step = guide.Steps[idx];
        _guideLayoutPending = true;
        UpdateGuideShield();
        StopGuideTransition();
        if (_activePageGuideTag is { } page) StoreGuideProgress(page, idx);
        var isEn = AppLoc.IsEnglish;

        PageGuideIcon.Glyph = guide.Glyph;
        TxtPageGuideStepBadge.Text = isEn
            ? $"Step {idx + 1} / {guide.Steps.Length} · {guide.EnTitle}"
            : $"第 {idx + 1} / {guide.Steps.Length} 步 · {guide.Title}";
        TxtPageGuideTitle.Text = isEn ? step.EnTitle : step.Title;
        TxtPageGuideBody.Text = isEn
            ? step.EnBody + "\n\nFinish or skip the guide to use the highlighted controls."
            : step.Body + "\n\n完成或跳过教程后，即可操作高亮区域。";

        BtnPageGuidePrev.Visibility = idx > 0 ? Visibility.Visible : Visibility.Collapsed;
        BtnPageGuidePrev.Content = isEn ? "Back" : "上一步";
        var isLast = idx == guide.Steps.Length - 1;
        BtnPageGuideNext.Content = isEn
            ? (isLast ? "Done" : "Next")
            : (isLast ? "完成" : "下一步");

        PageGuideDotsPanel.Children.Clear();
        var accentBrush = Application.Current.Resources.TryGetValue("AccentFillColorDefaultBrush", out var ab) && ab is Brush b1
            ? b1 : new SolidColorBrush(Microsoft.UI.Colors.DodgerBlue);
        var mutedBrush = Application.Current.Resources.TryGetValue("ControlStrokeColorDefaultBrush", out var mb) && mb is Brush b2
            ? b2 : new SolidColorBrush(Microsoft.UI.Colors.Gray);
        for (int i = 0; i < guide.Steps.Length; i++)
        {
            PageGuideDotsPanel.Children.Add(new Border
            {
                Width = i == idx ? 18 : 7,
                Height = 7,
                CornerRadius = new CornerRadius(3.5),
                Background = i == idx ? accentBrush : mutedBrush,
                Opacity = i == idx ? 1.0 : 0.45,
            });
        }

        var revision = ++_guideRevision;
        GuideBodyScroll.ChangeView(null, 0, null, true);
        BtnPageGuideNext.Focus(FocusState.Programmatic);
        var target = ResolveGuideTarget(step.TargetName);
        if (target is not null && !step.TargetName.StartsWith("nav:", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                target.StartBringIntoView(new BringIntoViewOptions
                {
                    AnimationDesired = false,
                    VerticalAlignmentRatio = 0.35,
                });
            }
            catch { }
        }

        DispatcherQueue.TryEnqueue(DispatcherQueuePriority.Low, () =>
        {
            if (_closed || revision != _guideRevision || PageGuideOverlay.Visibility != Visibility.Visible) return;
            MainContentScroll.UpdateLayout();
            if (revision != _guideRevision || _activePageGuideTag == null) return;
            _guideLayoutPending = false;
            PositionPageGuideSpotlight(step, animate: animateCard);
        });
    }

    Microsoft.UI.Xaml.Media.Animation.Storyboard? _pageGuideTransitionSb;

    static void SetBlockerRect(Rectangle rect, double x, double y, double w, double h)
    {
        if (w <= 0 || h <= 0)
        {
            rect.Visibility = Visibility.Collapsed;
            return;
        }
        rect.Margin = new Thickness(x, y, 0, 0);
        rect.Width = w;
        rect.Height = h;
        rect.Visibility = Visibility.Visible;
    }

    Rect? _guideBounds;

    void GuideLayoutUpdated(object? sender, object e)
    {
        if (_guideLayoutPending || _guideScrolling || _activePageGuideTag is not { } tag) return;
        var step = PageGuideDefinitions[tag].Steps[_activePageGuideStepIndex];
        var target = ResolveGuideTarget(step.TargetName);
        Rect? current = null;
        if (target is { ActualWidth: > 0, ActualHeight: > 0 })
        {
            try
            {
                current = target.TransformToVisual(PageGuideOverlay)
                    .TransformBounds(new Rect(0, 0, target.ActualWidth, target.ActualHeight));
            }
            catch { }
        }
        if (!Nullable.Equals(current, _guideBounds)) PositionPageGuideSpotlight(step);
    }

    void PositionPageGuideSpotlight(GuideStep step, bool animate = false)
    {
        var overlayW = PageGuideOverlay.ActualWidth;
        var overlayH = PageGuideOverlay.ActualHeight;
        if (overlayW <= 0 || overlayH <= 0) return;

        var target = ResolveGuideTarget(step.TargetName);
        Rect? holeRect = null, hitRect = null;
        _guideBounds = null;
        if (target is not null && target.ActualWidth > 0 && target.ActualHeight > 0)
        {
            try
            {
                var bounds = target.TransformToVisual(PageGuideOverlay)
                    .TransformBounds(new Rect(0, 0, target.ActualWidth, target.ActualHeight));
                _guideBounds = bounds;
                var viewport = new Rect(0, 0, overlayW, overlayH);
                if (!step.TargetName.StartsWith("nav:", StringComparison.OrdinalIgnoreCase))
                    viewport = MainContentScroll.TransformToVisual(PageGuideOverlay).TransformBounds(
                        new Rect(0, 0, MainContentScroll.ActualWidth, MainContentScroll.ActualHeight));
                var left = Math.Max(0, Math.Max(bounds.Left, viewport.Left));
                var top = Math.Max(0, Math.Max(bounds.Top, viewport.Top));
                var right = Math.Min(overlayW, Math.Min(bounds.Right, viewport.Right));
                var bottom = Math.Min(overlayH, Math.Min(bounds.Bottom, viewport.Bottom));
                if (right - left > 4 && bottom - top > 4)
                {
                    hitRect = new Rect(left, top, right - left, bottom - top);
                    var x = Math.Max(0, left - 6);
                    var y = Math.Max(0, top - 6);
                    holeRect = new Rect(x, y, Math.Min(overlayW, right + 6) - x, Math.Min(overlayH, bottom + 6) - y);
                }
            }
            catch { }
        }

        var group = new GeometryGroup { FillRule = FillRule.EvenOdd };
        group.Children.Add(new RectangleGeometry { Rect = new Rect(0, 0, overlayW, overlayH) });

        if (hitRect is { } hr && holeRect is { } visual)
        {
            group.Children.Add(CreateRoundedRectGeometry(visual, 10));
            SetBlockerRect(PageGuideBlockTop, 0, 0, overlayW, hr.Y);
            SetBlockerRect(PageGuideBlockBottom, 0, hr.Bottom, overlayW, overlayH - hr.Bottom);
            SetBlockerRect(PageGuideBlockLeft, 0, hr.Y, hr.X, hr.Height);
            SetBlockerRect(PageGuideBlockRight, hr.Right, hr.Y, overlayW - hr.Right, hr.Height);
        }
        else
        {
            SetBlockerRect(PageGuideBlockTop, 0, 0, overlayW, overlayH);
            PageGuideBlockBottom.Visibility = Visibility.Collapsed;
            PageGuideBlockLeft.Visibility = Visibility.Collapsed;
            PageGuideBlockRight.Visibility = Visibility.Collapsed;
            PageGuideHighlightRing.Visibility = Visibility.Collapsed;
        }

        PageGuideDimMask.Data = group;

        const double margin = 16;
        var cardW = Math.Clamp(overlayW - 2 * margin, 1, 376);
        PageGuideCard.Width = cardW;
        PageGuideCard.MaxHeight = Math.Max(1, overlayH - 2 * margin);
        PageGuideCard.Measure(new Size(cardW, PageGuideCard.MaxHeight));
        var cardH = PageGuideCard.DesiredSize.Height;
        const double gap = 14;

        double cardX = (overlayW - cardW) / 2;
        double cardY = (overlayH - cardH) / 2;

        if (holeRect is { } r)
        {
            var spaceBelow = overlayH - (r.Y + r.Height) - margin;
            var spaceAbove = r.Y - margin;
            var spaceRight = overlayW - (r.X + r.Width) - margin;
            var spaceLeft = r.X - margin;

            if (spaceBelow >= cardH + gap)
            {
                cardX = r.X + (r.Width - cardW) / 2;
                cardY = r.Y + r.Height + gap;
            }
            else if (spaceAbove >= cardH + gap)
            {
                cardX = r.X + (r.Width - cardW) / 2;
                cardY = r.Y - cardH - gap;
            }
            else if (spaceRight >= cardW + gap)
            {
                cardX = r.X + r.Width + gap;
                cardY = r.Y + (r.Height - cardH) / 2;
            }
            else if (spaceLeft >= cardW + gap)
            {
                cardX = r.X - cardW - gap;
                cardY = r.Y + (r.Height - cardH) / 2;
            }
            else
            {
                cardX = (overlayW - cardW) / 2;
                cardY = r.Y + r.Height / 2 < overlayH / 2
                    ? Math.Max(margin, overlayH - cardH - margin)
                    : margin;
            }
        }

        var finalCardX = Math.Clamp(cardX, margin, Math.Max(margin, overlayW - cardW - margin));
        var finalCardY = Math.Clamp(cardY, margin, Math.Max(margin, overlayH - cardH - margin));

        StopGuideTransition();

        if (!animate)
        {
            if (holeRect is { } hrDirect)
            {
                PageGuideHighlightRing.Width = hrDirect.Width;
                PageGuideHighlightRing.Height = hrDirect.Height;
                PageGuideRingTranslate.X = hrDirect.X;
                PageGuideRingTranslate.Y = hrDirect.Y;
                PageGuideHighlightRing.Visibility = Visibility.Visible;
            }
            PageGuideTranslate.X = finalCardX;
            PageGuideTranslate.Y = finalCardY;
            PageGuideCard.Opacity = 1;
            UpdateGuideShield();
            return;
        }

        try
        {
            var ease = new Microsoft.UI.Xaml.Media.Animation.CubicEase { EasingMode = Microsoft.UI.Xaml.Media.Animation.EasingMode.EaseOut };
            var dur = new Duration(TimeSpan.FromMilliseconds(240));
            var sb = new Microsoft.UI.Xaml.Media.Animation.Storyboard();

            void AddAnim(DependencyObject targetObj, string prop, double from, double to, bool dependent = false, int ms = 240)
            {
                var a = new Microsoft.UI.Xaml.Media.Animation.DoubleAnimation
                {
                    From = from,
                    To = to,
                    Duration = new Duration(TimeSpan.FromMilliseconds(ms)),
                    EasingFunction = ease,
                    EnableDependentAnimation = dependent,
                };
                Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTarget(a, targetObj);
                Microsoft.UI.Xaml.Media.Animation.Storyboard.SetTargetProperty(a, prop);
                sb.Children.Add(a);
            }

            if (holeRect is { } hrAnim)
            {
                var wasVisible = PageGuideHighlightRing.Visibility == Visibility.Visible &&
                                 PageGuideHighlightRing.Width > 0 && PageGuideHighlightRing.Height > 0;
                PageGuideHighlightRing.Visibility = Visibility.Visible;
                if (wasVisible)
                {
                    AddAnim(PageGuideRingTranslate, "X", PageGuideRingTranslate.X, hrAnim.X);
                    AddAnim(PageGuideRingTranslate, "Y", PageGuideRingTranslate.Y, hrAnim.Y);
                    AddAnim(PageGuideHighlightRing, "Width", PageGuideHighlightRing.Width, hrAnim.Width, dependent: true);
                    AddAnim(PageGuideHighlightRing, "Height", PageGuideHighlightRing.Height, hrAnim.Height, dependent: true);
                }
                else
                {
                    PageGuideRingTranslate.X = hrAnim.X;
                    PageGuideRingTranslate.Y = hrAnim.Y;
                    PageGuideHighlightRing.Width = hrAnim.Width;
                    PageGuideHighlightRing.Height = hrAnim.Height;
                    AddAnim(PageGuideHighlightRing, "Opacity", 0, 1, ms: 200);
                }
            }

            AddAnim(PageGuideTranslate, "X", PageGuideTranslate.X, finalCardX);
            AddAnim(PageGuideTranslate, "Y", PageGuideTranslate.Y, finalCardY);
            AddAnim(PageGuideCard, "Opacity", 0.55, 1, ms: 180);

            _pageGuideTransitionSb = sb;
            var revision = _guideRevision;
            sb.Completed += (_, _) =>
            {
                if (revision != _guideRevision || !ReferenceEquals(sb, _pageGuideTransitionSb)) return;
                StopGuideTransition();
                UpdateGuideShield();
            };
            UpdateGuideShield();
            sb.Begin();
        }
        catch
        {
            StopGuideTransition();
            if (holeRect is { } hrFallback)
            {
                PageGuideHighlightRing.Width = hrFallback.Width;
                PageGuideHighlightRing.Height = hrFallback.Height;
                PageGuideRingTranslate.X = hrFallback.X;
                PageGuideRingTranslate.Y = hrFallback.Y;
                PageGuideHighlightRing.Visibility = Visibility.Visible;
            }
            PageGuideTranslate.X = finalCardX;
            PageGuideTranslate.Y = finalCardY;
            PageGuideCard.Opacity = 1;
            UpdateGuideShield();
        }
    }

    static PathGeometry CreateRoundedRectGeometry(Rect rect, double radius)
    {
        var r = Math.Min(radius, Math.Min(rect.Width / 2, rect.Height / 2));
        var figure = new PathFigure
        {
            StartPoint = new Point(rect.X + r, rect.Y),
            IsClosed = true,
            IsFilled = true,
        };
        figure.Segments.Add(new LineSegment { Point = new Point(rect.Right - r, rect.Y) });
        figure.Segments.Add(new ArcSegment
        {
            Point = new Point(rect.Right, rect.Y + r),
            Size = new Size(r, r),
            SweepDirection = SweepDirection.Clockwise,
        });
        figure.Segments.Add(new LineSegment { Point = new Point(rect.Right, rect.Bottom - r) });
        figure.Segments.Add(new ArcSegment
        {
            Point = new Point(rect.Right - r, rect.Bottom),
            Size = new Size(r, r),
            SweepDirection = SweepDirection.Clockwise,
        });
        figure.Segments.Add(new LineSegment { Point = new Point(rect.X + r, rect.Bottom) });
        figure.Segments.Add(new ArcSegment
        {
            Point = new Point(rect.X, rect.Bottom - r),
            Size = new Size(r, r),
            SweepDirection = SweepDirection.Clockwise,
        });
        figure.Segments.Add(new LineSegment { Point = new Point(rect.X, rect.Y + r) });
        figure.Segments.Add(new ArcSegment
        {
            Point = new Point(rect.X + r, rect.Y),
            Size = new Size(r, r),
            SweepDirection = SweepDirection.Clockwise,
        });
        return new PathGeometry { Figures = { figure } };
    }

    async void BtnFullGuide_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || _dialogOpen || Content.XamlRoot is not { } root) return;
        var isEn = AppLoc.IsEnglish;
        var sections = new StackPanel { Spacing = 8, MinWidth = 300, MaxWidth = 560 };
        foreach (var (tag, guide) in PageGuideDefinitions)
        {
            var body = string.Join("\n\n", guide.Steps.Select(s =>
                $"{(isEn ? s.EnTitle : s.Title)}\n{(isEn ? s.EnBody : s.Body)}"));
            sections.Children.Add(new Expander
            {
                Header = isEn ? guide.EnTitle : guide.Title,
                IsExpanded = tag == "overview",
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Content = new TextBlock { Text = body, TextWrapping = TextWrapping.Wrap, LineHeight = 22 },
            });
        }

        var dialog = new ContentDialog
        {
            XamlRoot = root,
            Title = isEn ? "Complete feature guide" : "完整功能教程",
            CloseButtonText = isEn ? "Close" : "关闭",
            Content = new ScrollViewer { Content = sections, MaxHeight = 430, HorizontalScrollMode = ScrollMode.Disabled },
        };
        _dialogOpen = true;
        try { await dialog.ShowAsync(); }
        finally { _dialogOpen = false; }
    }
}
