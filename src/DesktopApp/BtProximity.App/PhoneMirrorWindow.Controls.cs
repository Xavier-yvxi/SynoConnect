using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Microsoft.Win32;
using Windows.Graphics;
using Windows.System;
using System.Buffers.Binary;

namespace BtProximity.App;

public sealed partial class PhoneMirrorWindow
{
    const byte PktCharacter = 0x14, PktPing = 0x15, PktPanel = 0x16;
    readonly DispatcherTimer _probe = new() { Interval = TimeSpan.FromSeconds(2) };
    bool _windowActive;
    bool _userFocused;
    long _lastPing, _rtt = -1;
    SizeInt32 _previousClient;
    RectInt32? _normalBounds;
    bool _restored;
    const string MirrorKey = @"Software\SynoConnect\Mirror";
    bool IsNormal => AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Restored };
    bool IsFull => AppWindow.Presenter.Kind == AppWindowPresenterKind.FullScreen;
    bool CanForward => !_closed && _windowActive && _userFocused && _activeSession is { Disposed: false } &&
        BtnKeyboard.IsChecked == true && MirrorStage.FocusState != FocusState.Unfocused &&
        ReferenceEquals(FocusManager.GetFocusedElement(RootMirrorGrid.XamlRoot), MirrorStage);

    void InitControls()
    {
        Activated += (_, e) => _windowActive = e.WindowActivationState != WindowActivationState.Deactivated;
        MirrorStage.LostFocus += (_, _) => _userFocused = false;
        RootMirrorGrid.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler(Shortcut), true);
        _probe.Tick += async (_, _) =>
        {
            if (_closed || _activeSession == null || _sendLock.CurrentCount == 0) return;
            if (_lastPing != 0 && Environment.TickCount64 - _lastPing < 8000) return;
            if (_lastPing != 0) _rtt = -1;
            _lastPing = Environment.TickCount64;
            var ticks = new byte[8];
            BinaryPrimitives.WriteInt64BigEndian(ticks, _lastPing);
            if (BtnDark.IsChecked == true) _ = SendPacketAsync(PktPanel, [1]);
            await SendPacketAsync(PktPing, ticks);
        };
        _probe.Start();
        AppWindow.Changed += (_, e) =>
        {
            if (!_closed && IsNormal && (e.DidPositionChange || e.DidSizeChange)) RememberBounds();
        };
        Closed += (_, _) =>
        {
            _probe.Stop();
            if (_normalBounds is not { } b) return;
            try
            {
                using var k = Registry.CurrentUser.CreateSubKey(MirrorKey);
                k.SetValue("Bounds", $"{b.X},{b.Y},{b.Width},{b.Height}");
            }
            catch { }
        };
    }

    void RememberBounds()
    {
        if (!IsNormal || _lastFitFrameW <= 0) return;
        var p = AppWindow.Position;
        var s = AppWindow.Size;
        if (s.Width >= 200 && s.Height >= 180) _normalBounds = new RectInt32(p.X, p.Y, s.Width, s.Height);
    }

    bool RestoreBounds(int frameW, int frameH)
    {
        if (_restored) return false;
        _restored = true;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(MirrorKey);
            if (key?.GetValue("Bounds") is not string saved) return false;
            var values = saved.Split(',').Select(int.Parse).ToArray();
            if (values.Length != 4 || values[2] < 200 || values[3] < 180) return false;
            var bounds = new RectInt32(values[0], values[1], values[2], values[3]);
            var area = DisplayArea.GetFromRect(bounds, DisplayAreaFallback.Primary).WorkArea;
            int cw = AppWindow.Size.Width - AppWindow.ClientSize.Width;
            int ch = AppWindow.Size.Height - AppWindow.ClientSize.Height;
            double ratio = (double)frameW / frameH;
            var h = Math.Min(Math.Min(bounds.Height, area.Height) - ch, (int)((area.Width - cw) / ratio));
            if (h < 100 || h * ratio < 150) return false;
            int width = (int)Math.Round(h * ratio) + cw, height = h + ch;
            _resizingAspect = true;
            AppWindow.MoveAndResize(new RectInt32(
                Math.Clamp(bounds.X, area.X, area.X + area.Width - width),
                Math.Clamp(bounds.Y, area.Y, area.Y + area.Height - height), width, height));
            return true;
        }
        catch { return false; }
        finally { _resizingAspect = false; }
    }

    void Shortcut(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.F11 && !(IsFull && e.Key == VirtualKey.Escape)) return;
        e.Handled = true;
        if (!e.KeyStatus.WasKeyDown) ToggleFull();
    }

    void ToggleFull()
    {
        if (!IsFull) RememberBounds();
        AppWindow.SetPresenter(IsFull ? AppWindowPresenterKind.Default : AppWindowPresenterKind.FullScreen);
        BtnFull.Content = IsFull ? "退出全屏" : "全屏";
        BtnPinTop_Click(BtnPinTop, new RoutedEventArgs());
        FocusStage();
    }

    void BtnFull_Click(object sender, RoutedEventArgs e) => ToggleFull();

    void FocusStage()
    {
        _userFocused = MirrorStage.Focus(FocusState.Programmatic);
    }

    void Keyboard_Click(object sender, RoutedEventArgs e)
    {
        if (BtnKeyboard.IsChecked == true) FocusStage();
    }

    void Panel_Click(object sender, RoutedEventArgs e)
    {
        if (_activeSession == null) { BtnDark.IsChecked = false; return; }
        _ = SendPacketAsync(PktPanel, [BtnDark.IsChecked == true ? (byte)1 : (byte)0]);
        TxtMirrorHint.Text = BtnDark.IsChecked == true ? "已请求关闭手机面板 · 部分系统不支持 · 按电源键可恢复" : "已请求恢复手机面板";
        FocusStage();
    }

    string RttText => _rtt < 0 ? "RTT —" : $"RTT {_rtt} ms";
}
