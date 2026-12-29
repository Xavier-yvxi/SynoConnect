using System.Buffers.Binary;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using BtProximity.Protocol;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Graphics;
using Windows.Storage.Streams;

namespace BtProximity.App;

public sealed partial class PhoneMirrorWindow : Window
{
    const byte PktFrame = 0x01;
    const byte PktStatus = 0x02;
    const byte PktH264 = 0x03;
    const byte PktTouch = 0x10;
    const byte PktKey = 0x11;
    const byte PktScroll = 0x12;
    const byte PktText = 0x13;
    const byte PktStop = 0x1F;

    [DllImport(@"Native\MirrorDecoder.dll", CallingConvention = CallingConvention.StdCall)]
    static extern IntPtr H264DecoderCreate();

    [DllImport(@"Native\MirrorDecoder.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int H264DecoderDecode(
        IntPtr handle,
        in byte nal,
        int nalLen,
        byte[] outBgra,
        int maxOutBytes,
        out int outW,
        out int outH);

    [DllImport(@"Native\MirrorDecoder.dll", CallingConvention = CallingConvention.StdCall)]
    static extern void H264DecoderDestroy(IntPtr handle);

    const int MaxMirrorDimension = 4096;

    sealed class ActiveSession(NetworkStream stream, byte[] key, CancellationTokenSource cts)
    {
        public NetworkStream Stream { get; } = stream;
        public byte[] Key { get; } = key;
        public CancellationTokenSource Cts { get; } = cts;
        public bool Disposed { get; set; }
    }

    readonly Action _onStopRequested;
    readonly SemaphoreSlim _sendLock = new(1, 1);

    ActiveSession? _activeSession;
    bool _isPressed;
    long _lastMoveSentTicks;
    int _decodingFrame;
    int _frameCount;
    long _fpsTickBase = Environment.TickCount64;
    volatile bool _closed;

    // H.264 按需分配三缓冲渲染状态（避免未投屏或 JPEG 模式下白占 43MB LOH）
    byte[] _decodeBgraBuf = [];
    byte[] _stagingBgraBuf = [];
    byte[] _renderBgraBuf = [];
    readonly object _blitGate = new();
    int _blitQueued;
    bool _stagingHasFrame;
    int _pendingW;
    int _pendingH;
    int _pendingOrigW;
    int _pendingOrigH;
    WriteableBitmap? _wb;
    int _wbW;
    int _wbH;
    int _streamOrigW;
    int _streamOrigH;
    bool? _lastIsLandscape;
    int _lastFitFrameW;
    int _lastFitFrameH;
    bool _hoveringToolbar;
    bool _resizingAspect;
    readonly DispatcherTimer _toolbarHideTimer = new() { Interval = TimeSpan.FromMilliseconds(750) };

    public PhoneMirrorWindow(Action onStopRequested)
    {
        _onStopRequested = onStopRequested;
        InitializeComponent();
        AppWindow.Resize(new SizeInt32(430, 880));
        InitControls();
        var icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico");
        if (File.Exists(icoPath)) AppWindow.SetIcon(icoPath);
        _toolbarHideTimer.Tick += (_, _) =>
        {
            _toolbarHideTimer.Stop();
            if (!_hoveringToolbar && TxtPhoneInput.FocusState == FocusState.Unfocused)
                SetToolbarsVisible(showTop: false, showBottom: false);
        };
        SizeChanged += OnMirrorWindowSizeChanged;
        Closed += (_, _) =>
        {
            _closed = true;
            _toolbarHideTimer.Stop();
            _ = StopAndCancelSessionAsync();
            lock (_blitGate)
            {
                _stagingHasFrame = false;
                _stagingBgraBuf = [];
                _renderBgraBuf = [];
            }
            _wb = null;
            _onStopRequested();
        };
    }

    void SetToolbarsVisible(bool showTop, bool showBottom)
    {
        TopToolbar.Opacity = showTop ? 1 : 0;
        TopToolbar.IsHitTestVisible = showTop;
        BottomToolbar.Opacity = showBottom ? 1 : 0;
        BottomToolbar.IsHitTestVisible = showBottom;
    }

    void RootMirrorGrid_PointerMoved(object sender, PointerRoutedEventArgs e)
    {
        var h = RootMirrorGrid.ActualHeight;
        if (h <= 0) return;
        var y = e.GetCurrentPoint(RootMirrorGrid).Position.Y;
        var edgePx = Math.Max(56, TopToolbar.ActualHeight);
        bool nearTop = y <= edgePx;
        bool nearBottom = y >= h - Math.Max(72, BottomToolbar.ActualHeight) || TxtPhoneInput.FocusState != FocusState.Unfocused;
        if (nearTop || nearBottom || _hoveringToolbar)
        {
            _toolbarHideTimer.Stop();
            SetToolbarsVisible(
                showTop: nearTop || (_hoveringToolbar && TopToolbar.Opacity > 0.5),
                showBottom: nearBottom || (_hoveringToolbar && BottomToolbar.Opacity > 0.5));
        }
        else if (TopToolbar.Opacity > 0 || BottomToolbar.Opacity > 0)
        {
            if (!_toolbarHideTimer.IsEnabled) _toolbarHideTimer.Start();
        }
    }

    void RootMirrorGrid_PointerExited(object sender, PointerRoutedEventArgs e)
    {
        if (!_hoveringToolbar && TxtPhoneInput.FocusState == FocusState.Unfocused)
            _toolbarHideTimer.Start();
    }

    void Toolbar_PointerEntered(object sender, PointerRoutedEventArgs e)
    {
        _hoveringToolbar = true;
        _toolbarHideTimer.Stop();
    }

    void Toolbar_PointerExited(object sender, PointerRoutedEventArgs e)
    {
        _hoveringToolbar = false;
        if (TxtPhoneInput.FocusState == FocusState.Unfocused)
            _toolbarHideTimer.Start();
    }

    void TxtPhoneInput_GotFocus(object sender, RoutedEventArgs e)
    {
        _toolbarHideTimer.Stop();
        SetToolbarsVisible(showTop: TopToolbar.Opacity > 0.5, showBottom: true);
    }

    void TxtPhoneInput_LostFocus(object sender, RoutedEventArgs e)
    {
        if (!_hoveringToolbar)
            _toolbarHideTimer.Start();
    }

    async Task StopAndCancelSessionAsync()
    {
        try
        {
            using var stopCts = new CancellationTokenSource(300);
            await SendPacketAsync(PktStop, [], forceSend: true, sendCt: stopCts.Token).ConfigureAwait(false);
        }
        catch { }

        await _sendLock.WaitAsync().ConfigureAwait(false);
        try
        {
            try { _activeSession?.Cts.Cancel(); } catch { }
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public async Task AttachStreamAsync(NetworkStream stream, byte[] sessionKey, CancellationToken outerCt)
    {
        if (_closed) return;

        var myCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        var sendKey = (byte[])sessionKey.Clone();
        var recvKey = (byte[])sessionKey.Clone();
        var mySession = new ActiveSession(stream, sendKey, myCts);

        await _sendLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_closed)
            {
                mySession.Disposed = true;
                CryptographicOperations.ZeroMemory(sendKey);
                CryptographicOperations.ZeroMemory(recvKey);
                myCts.Dispose();
                return;
            }
            var prev = _activeSession;
            _activeSession = mySession;
            if (prev is not null)
            {
                try { prev.Cts.Cancel(); } catch { }
            }
        }
        finally
        {
            _sendLock.Release();
        }

        var ct = myCts.Token;

        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            if (!ReferenceEquals(_activeSession, mySession)) return;
            _rtt = -1;
            _lastPing = 0;
            BtnDark.IsChecked = false;
            _userFocused = false;
            TxtMirrorStatus.Text = "已连接 · 等待首帧画面…";
        });

        IntPtr h264Decoder = IntPtr.Zero;
        _streamOrigW = 0;
        _streamOrigH = 0;
        try
        {
            try { h264Decoder = H264DecoderCreate(); } catch { h264Decoder = IntPtr.Zero; }
            using var aes = new AesGcm(recvKey, InterconnectProtocol.TagLen);
            var hdr = new byte[5];
            var iv = new byte[InterconnectProtocol.IvLen];
            var cipherBuf = new byte[256 * 1024];
            var plainBuf = new byte[256 * 1024];

            while (!ct.IsCancellationRequested && !_closed)
            {
                await TcpChallengeProtocol.ReadExactlyAsync(stream, hdr, ct).ConfigureAwait(false);
                byte pktType = hdr[0];
                int cipherLen = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(1, 4));
                if (cipherLen < InterconnectProtocol.TagLen || cipherLen > 8 * 1024 * 1024) break;

                await TcpChallengeProtocol.ReadExactlyAsync(stream, iv, ct).ConfigureAwait(false);
                if (cipherBuf.Length < cipherLen) cipherBuf = new byte[cipherLen];
                await TcpChallengeProtocol.ReadExactlyAsync(stream, cipherBuf.AsMemory(0, cipherLen), ct).ConfigureAwait(false);

                int plainLen = cipherLen - InterconnectProtocol.TagLen;
                if (plainBuf.Length < plainLen) plainBuf = new byte[plainLen];
                aes.Decrypt(
                    iv,
                    cipherBuf.AsSpan(0, plainLen),
                    cipherBuf.AsSpan(plainLen, InterconnectProtocol.TagLen),
                    plainBuf.AsSpan(0, plainLen));

                if (pktType == PktH264 && plainLen > 8 && h264Decoder != IntPtr.Zero)
                {
                    DecodeAndRenderH264(ref h264Decoder, plainBuf, plainLen);
                }
                else if (pktType == PktFrame && plainLen > 8)
                {
                    int origW = BinaryPrimitives.ReadInt32BigEndian(plainBuf.AsSpan(0, 4));
                    int origH = BinaryPrimitives.ReadInt32BigEndian(plainBuf.AsSpan(4, 4));
                    var jpegBytes = plainBuf.AsSpan(8, plainLen - 8).ToArray();
                    RenderJpegFrame(origW, origH, jpegBytes);
                }
                else if (pktType == PktStatus)
                {
                    var msg = System.Text.Encoding.UTF8.GetString(plainBuf, 0, plainLen);
                    var receivedAt = Environment.TickCount64;
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        if (_closed || !ReferenceEquals(_activeSession, mySession)) return;
                        if (msg.StartsWith("RTT:", StringComparison.Ordinal) && long.TryParse(msg.AsSpan(4), out var sent))
                        {
                            if (sent == _lastPing && sent > 0)
                            {
                                _rtt = Math.Max(0, receivedAt - sent);
                                _lastPing = 0;
                            }
                            return;
                        }
                        if (!_closed)
                        {
                            if (msg == "设备不支持熄屏投屏") BtnDark.IsChecked = false;
                            TxtMirrorHint.Text = msg;
                            if (msg.Contains("失败") || msg.Contains("不支持") || msg.Contains("无法"))
                            {
                                SetToolbarsVisible(true, false);
                                _toolbarHideTimer.Start();
                            }
                            if (TxtWaitingOverlay.Visibility == Visibility.Visible)
                                TxtMirrorStatus.Text = msg;
                        }
                    });
                }
            }
        }
        catch (OperationCanceledException) { }
        catch
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                if (!_closed && (_activeSession == null || ReferenceEquals(_activeSession, mySession)))
                {
                    BtnDark.IsChecked = false;
                    TxtMirrorStatus.Text = "投屏连接已断开";
                }
            });
        }
        finally
        {
            if (h264Decoder != IntPtr.Zero)
            {
                try { H264DecoderDestroy(h264Decoder); } catch { }
            }
            CryptographicOperations.ZeroMemory(recvKey);
            await _sendLock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (ReferenceEquals(_activeSession, mySession))
                {
                    _activeSession = null;
                }
                mySession.Disposed = true;
                CryptographicOperations.ZeroMemory(mySession.Key);
            }
            finally
            {
                _sendLock.Release();
            }
            if (_closed)
            {
                lock (_blitGate)
                {
                    _decodeBgraBuf = [];
                    _stagingBgraBuf = [];
                    _renderBgraBuf = [];
                }
            }
            myCts.Dispose();
        }
    }

    static bool TryCalculateBgraSize(int w, int h, out int byteCount)
    {
        byteCount = 0;
        if (w <= 0 || h <= 0 || w > MaxMirrorDimension || h > MaxMirrorDimension)
            return false;
        long bytes = (long)w * h * 4L;
        if (bytes <= 0 || bytes > int.MaxValue)
            return false;
        byteCount = (int)bytes;
        return true;
    }

    void DecodeAndRenderH264(ref IntPtr h264Decoder, byte[] plainBuf, int plainLen)
    {
        int origW = BinaryPrimitives.ReadInt32BigEndian(plainBuf.AsSpan(0, 4));
        int origH = BinaryPrimitives.ReadInt32BigEndian(plainBuf.AsSpan(4, 4));
        if (_streamOrigW > 0 && _streamOrigH > 0 && (_streamOrigW != origW || _streamOrigH != origH))
        {
            // 分辨率或横竖屏突变时主动重建 Media Foundation H.264 解码器，消除驱动流切换花屏/卡顿
            try { H264DecoderDestroy(h264Decoder); } catch { }
            try { h264Decoder = H264DecoderCreate(); } catch { h264Decoder = IntPtr.Zero; }
            if (h264Decoder == IntPtr.Zero) return;
        }
        _streamOrigW = origW;
        _streamOrigH = origH;

        if (TryCalculateBgraSize(origW, origH, out int minBytes))
        {
            if (_decodeBgraBuf.Length < minBytes) _decodeBgraBuf = new byte[minBytes];
        }
        else if (_decodeBgraBuf.Length == 0)
        {
            _decodeBgraBuf = new byte[16];
        }

        int nalLen = plainLen - 8;
        ref readonly byte nalRef = ref MemoryMarshal.GetReference(plainBuf.AsSpan(8, nalLen));
        int res = H264DecoderDecode(h264Decoder, in nalRef, nalLen, _decodeBgraBuf, _decodeBgraBuf.Length, out int w, out int h);
        if (res == 1 && TryCalculateBgraSize(w, h, out _))
        {
            RenderH264BgraFrame(origW, origH, w, h);
        }
        else if (res == -2 && TryCalculateBgraSize(w, h, out int neededBytes))
        {
            _decodeBgraBuf = new byte[neededBytes];
        }
    }

    void RenderH264BgraFrame(int origW, int origH, int w, int h)
    {
        if (_closed) return;
        if (!TryCalculateBgraSize(w, h, out int byteCount)) return;
        lock (_blitGate)
        {
            // O(1) 引用交换，绝不在锁内拷贝像素，避免阻塞解码与网络线程
            (_decodeBgraBuf, _stagingBgraBuf) = (_stagingBgraBuf, _decodeBgraBuf);
            if (_decodeBgraBuf.Length < byteCount) _decodeBgraBuf = new byte[byteCount];
            _pendingW = w;
            _pendingH = h;
            _pendingOrigW = origW;
            _pendingOrigH = origH;
            _stagingHasFrame = true;
        }
        if (Interlocked.Exchange(ref _blitQueued, 1) == 1) return;

        bool queued = DispatcherQueue.TryEnqueue(() =>
        {
            try
            {
                Interlocked.Exchange(ref _blitQueued, 0);
                if (_closed) return;
                int bw, bh, ow, oh;
                byte[] renderBuf;
                lock (_blitGate)
                {
                    if (!_stagingHasFrame) return;
                    (_stagingBgraBuf, _renderBgraBuf) = (_renderBgraBuf, _stagingBgraBuf);
                    _stagingHasFrame = false;
                    bw = _pendingW;
                    bh = _pendingH;
                    ow = _pendingOrigW;
                    oh = _pendingOrigH;
                    renderBuf = _renderBgraBuf;
                }

                if (!TryCalculateBgraSize(bw, bh, out int len) || renderBuf.Length < len) return;

                if (_wb is null || _wbW != bw || _wbH != bh)
                {
                    _wb = new WriteableBitmap(bw, bh);
                    _wbW = bw;
                    _wbH = bh;
                    MirrorImage.Source = _wb;
                    AdjustWindowOrientationIfNeeded(bw, bh);
                }
                using (var pxStream = _wb.PixelBuffer.AsStream())
                {
                    pxStream.Position = 0;
                    pxStream.Write(renderBuf, 0, len);
                }
                _wb.Invalidate();
                TxtWaitingOverlay.Visibility = Visibility.Collapsed;

                _frameCount++;
                var now = Environment.TickCount64;
                if (now - _fpsTickBase >= 1000)
                {
                    var fps = _frameCount * 1000.0 / (now - _fpsTickBase);
                    TxtMirrorStatus.Text = $"H.264 硬解 · {ow}×{oh} · {fps:0.0} FPS · {RttText}";
                    _frameCount = 0;
                    _fpsTickBase = now;
                }
            }
            catch { }
        });
        if (!queued)
        {
            Interlocked.Exchange(ref _blitQueued, 0);
        }
    }

    static byte[] EncryptPacket(byte[] key, byte[] iv, byte[] plain)
    {
        var cipherAndTag = new byte[plain.Length + InterconnectProtocol.TagLen];
        using var aes = new AesGcm(key, InterconnectProtocol.TagLen);
        aes.Encrypt(iv, plain, cipherAndTag.AsSpan(0, plain.Length), cipherAndTag.AsSpan(plain.Length, InterconnectProtocol.TagLen));
        return cipherAndTag;
    }

    void AdjustWindowOrientationIfNeeded(int frameW, int frameH)
    {
        if (_closed || frameW <= 0 || frameH <= 0) return;
        bool isLandscape = frameW > frameH;
        if (_lastIsLandscape == isLandscape && _lastFitFrameW == frameW && _lastFitFrameH == frameH) return;
        _lastIsLandscape = isLandscape;
        _lastFitFrameW = frameW;
        _lastFitFrameH = frameH;
        if (!IsNormal || RestoreBounds(frameW, frameH)) return;
        try
        {
            var area = Microsoft.UI.Windowing.DisplayArea
                .GetFromWindowId(AppWindow.Id, Microsoft.UI.Windowing.DisplayAreaFallback.Primary)
                .WorkArea;
            int chromeW = Math.Max(0, AppWindow.Size.Width - AppWindow.ClientSize.Width);
            int chromeH = Math.Max(0, AppWindow.Size.Height - AppWindow.ClientSize.Height);
            if (chromeH == 0) chromeH = 38;
            if (chromeW == 0) chromeW = 16;

            int maxClientW = Math.Max(320, area.Width - chromeW - 24);
            int maxClientH = Math.Max(420, (int)(area.Height * 0.90) - chromeH);
            int clientW, clientH;
            if (isLandscape)
            {
                clientW = Math.Min(1080, maxClientW);
                clientH = (int)Math.Round(clientW * (double)frameH / frameW);
                if (clientH > maxClientH)
                {
                    clientH = maxClientH;
                    clientW = (int)Math.Round(clientH * (double)frameW / frameH);
                }
            }
            else
            {
                clientH = Math.Min(920, maxClientH);
                clientW = (int)Math.Round(clientH * (double)frameW / frameH);
                if (clientW > maxClientW)
                {
                    clientW = maxClientW;
                    clientH = (int)Math.Round(clientW * (double)frameH / frameW);
                }
            }

            int targetW = clientW + chromeW;
            int targetH = clientH + chromeH;
            _resizingAspect = true;
            try
            {
                AppWindow.Resize(new SizeInt32(targetW, targetH));
            }
            finally
            {
                _resizingAspect = false;
            }
            int x = area.X + Math.Max(0, (area.Width - targetW) / 2);
            int y = area.Y + Math.Max(0, (area.Height - targetH) / 2);
            AppWindow.Move(new Windows.Graphics.PointInt32(x, y));
        }
        catch { }
    }

    void OnMirrorWindowSizeChanged(object sender, WindowSizeChangedEventArgs args)
    {
        if (_closed) return;
        var previous = _previousClient;
        _previousClient = AppWindow.ClientSize;
        if (_resizingAspect || !IsNormal || _lastFitFrameW <= 0 || _lastFitFrameH <= 0) return;
        try
        {
            int chromeW = Math.Max(0, AppWindow.Size.Width - AppWindow.ClientSize.Width);
            int chromeH = Math.Max(0, AppWindow.Size.Height - AppWindow.ClientSize.Height);
            var area = Microsoft.UI.Windowing.DisplayArea
                .GetFromWindowId(AppWindow.Id, Microsoft.UI.Windowing.DisplayAreaFallback.Primary).WorkArea;
            double ratio = (double)_lastFitFrameW / _lastFitFrameH;
            var size = AppWindow.ClientSize;
            bool widthDrives = previous.Width > 0 &&
                Math.Abs(size.Width - previous.Width) > Math.Abs(size.Height - previous.Height) * ratio;
            double maxH = Math.Min(area.Height - chromeH, (area.Width - chromeW) / ratio);
            double minH = Math.Max(180, 240 / ratio);
            if (maxH <= 0) return;
            int clientH = (int)Math.Clamp(widthDrives ? size.Width / ratio : size.Height, Math.Min(minH, maxH), maxH);
            int expectedClientW = (int)Math.Round(clientH * ratio);
            if (Math.Abs(size.Width - expectedClientW) <= 2 && Math.Abs(size.Height - clientH) <= 2) return;
            _resizingAspect = true;
            try
            {
                AppWindow.Resize(new SizeInt32(expectedClientW + chromeW, clientH + chromeH));
            }
            finally
            {
                _resizingAspect = false;
            }
        }
        catch { }
    }

    void RenderJpegFrame(int origW, int origH, byte[] jpegBytes)
    {
        if (_closed) return;
        if (Interlocked.CompareExchange(ref _decodingFrame, 1, 0) != 0) return;
        _lastJpegBytes = jpegBytes;
        bool queued = DispatcherQueue.TryEnqueue(async () =>
        {
            try
            {
                if (_closed) return;
                using var ras = new InMemoryRandomAccessStream();
                await ras.WriteAsync(jpegBytes.AsBufferFromBytes());
                ras.Seek(0);
                var bmp = new BitmapImage();
                await bmp.SetSourceAsync(ras);
                if (_closed) return;
                MirrorImage.Source = bmp;
                AdjustWindowOrientationIfNeeded(origW, origH);
                TxtWaitingOverlay.Visibility = Visibility.Collapsed;

                _frameCount++;
                var now = Environment.TickCount64;
                if (now - _fpsTickBase >= 1000)
                {
                    var fps = _frameCount * 1000.0 / (now - _fpsTickBase);
                    TxtMirrorStatus.Text = $"已连接 · {origW}×{origH} · {fps:0.0} FPS · {RttText}";
                    _frameCount = 0;
                    _fpsTickBase = now;
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _decodingFrame, 0);
            }
        });
        if (!queued)
        {
            Interlocked.Exchange(ref _decodingFrame, 0);
        }
    }

    async Task SendPacketAsync(byte pktType, byte[] plain, bool forceSend = false, CancellationToken sendCt = default)
    {
        if (_closed && !forceSend) return;

        var intended = _activeSession;
        if (intended is null) return;
        try { await _sendLock.WaitAsync(sendCt).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }
        try
        {
            var session = _activeSession;
            if (!ReferenceEquals(session, intended)) return;
            if (session is null || session.Disposed || (_closed && !forceSend)) return;
            var iv = new byte[InterconnectProtocol.IvLen];
            RandomNumberGenerator.Fill(iv);
            var cipherAndTag = EncryptPacket(session.Key, iv, plain);
            var pkt = new byte[1 + 4 + InterconnectProtocol.IvLen + cipherAndTag.Length];
            pkt[0] = pktType;
            BinaryPrimitives.WriteInt32BigEndian(pkt.AsSpan(1, 4), cipherAndTag.Length);
            iv.CopyTo(pkt, 5);
            cipherAndTag.CopyTo(pkt, 5 + InterconnectProtocol.IvLen);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(sendCt, session.Cts.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                await session.Stream.WriteAsync(pkt, timeout.Token).ConfigureAwait(false);
                await session.Stream.FlushAsync(timeout.Token).ConfigureAwait(false);
            }
            catch { session.Cts.Cancel(); }
        }
        catch { }
        finally
        {
            _sendLock.Release();
        }
    }

    bool TryGetNormalizedPoint(PointerRoutedEventArgs e, out float nx, out float ny)
    {
        var w = MirrorImage.ActualWidth;
        var h = MirrorImage.ActualHeight;
        if (w <= 1 || h <= 1)
        {
            nx = 0; ny = 0;
            return false;
        }
        var pt = e.GetCurrentPoint(MirrorImage).Position;
        double x = pt.X, y = pt.Y;
        if (_lastFitFrameW > 0 && _lastFitFrameH > 0)
        {
            var scale = Math.Min(w / _lastFitFrameW, h / _lastFitFrameH);
            x -= (w - _lastFitFrameW * scale) / 2;
            y -= (h - _lastFitFrameH * scale) / 2;
            w = _lastFitFrameW * scale;
            h = _lastFitFrameH * scale;
            if (!_isPressed && (x < 0 || y < 0 || x > w || y > h)) { nx = ny = 0; return false; }
        }
        nx = (float)Math.Clamp(x / w, 0.0, 1.0);
        ny = (float)Math.Clamp(y / h, 0.0, 1.0);
        return true;
    }

    void SendTouch(byte action, float nx, float ny)
    {
        var buf = new byte[9];
        buf[0] = action;
        BinaryPrimitives.WriteSingleBigEndian(buf.AsSpan(1, 4), nx);
        BinaryPrimitives.WriteSingleBigEndian(buf.AsSpan(5, 4), ny);
        _ = SendPacketAsync(PktTouch, buf);
    }

    void MirrorImage_PointerPressed(object sender, PointerRoutedEventArgs e)
    {
        FocusStage();
        var ptr = e.GetCurrentPoint(MirrorImage);
        if (ptr.Properties.IsRightButtonPressed || ptr.Properties.IsMiddleButtonPressed)
        {
            e.Handled = true;
            SendAndroidKeyCode(ptr.Properties.IsRightButtonPressed ? 4 : 3);
            return;
        }
        if (!ptr.Properties.IsLeftButtonPressed) return;
        if (!TryGetNormalizedPoint(e, out var nx, out var ny)) return;
        _isPressed = true;
        MirrorImage.CapturePointer(e.Pointer);
        SendTouch(0, nx, ny);
    }

    void MirrorImage_PointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (!_isPressed) return;
        var now = Environment.TickCount64;
        if (now - _lastMoveSentTicks < 16) return;
        if (!TryGetNormalizedPoint(e, out var nx, out var ny)) return;
        _lastMoveSentTicks = now;
        SendTouch(1, nx, ny);
    }

    void MirrorImage_PointerReleased(object sender, PointerRoutedEventArgs e)
    {
        if (!_isPressed) return;
        var mapped = TryGetNormalizedPoint(e, out var nx, out var ny);
        _isPressed = false;
        try { MirrorImage.ReleasePointerCapture(e.Pointer); } catch { }
        SendTouch(2, mapped ? nx : 0, mapped ? ny : 0);
    }

    void MirrorImage_PointerCanceled(object sender, PointerRoutedEventArgs e)
    {
        if (!_isPressed) return;
        var mapped = TryGetNormalizedPoint(e, out var nx, out var ny);
        _isPressed = false;
        try { MirrorImage.ReleasePointerCapture(e.Pointer); } catch { }
        SendTouch(2, mapped ? nx : 0, mapped ? ny : 0);
    }

    void MirrorImage_PointerWheelChanged(object sender, PointerRoutedEventArgs e)
    {
        if (!TryGetNormalizedPoint(e, out var nx, out var ny)) return;
        var delta = e.GetCurrentPoint(MirrorImage).Properties.MouseWheelDelta;
        float dy = delta > 0 ? 1.0f : -1.0f;
        var buf = new byte[12];
        BinaryPrimitives.WriteSingleBigEndian(buf.AsSpan(0, 4), nx);
        BinaryPrimitives.WriteSingleBigEndian(buf.AsSpan(4, 4), ny);
        BinaryPrimitives.WriteSingleBigEndian(buf.AsSpan(8, 4), dy);
        _ = SendPacketAsync(PktScroll, buf);
    }

    void SendAndroidKeyCode(int keyCode)
    {
        var buf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(buf, keyCode);
        _ = SendPacketAsync(PktKey, buf);
    }

    bool SendTextToPhone(string? text)
    {
        if (string.IsNullOrEmpty(text) || _activeSession == null) return false;
        var utf8 = System.Text.Encoding.UTF8.GetBytes(text);
        if (utf8.Length > 64 * 1024)
        {
            TxtMirrorStatus.Text = "文本超过 64 KiB，请分段发送";
            TxtMirrorHint.Text = "内容未发送，请缩短后重试。";
            SetToolbarsVisible(true, true);
            return false;
        }
        _ = SendPacketAsync(PktText, utf8);
        return true;
    }

    void BtnNavKey_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string s && int.TryParse(s, out var keyCode))
        {
            SendAndroidKeyCode(keyCode);
        }
    }

    void BtnSendPhoneText_Click(object sender, RoutedEventArgs e)
    {
        var txt = TxtPhoneInput.Text;
        if (string.IsNullOrEmpty(txt)) return;
        if (SendTextToPhone(txt)) TxtPhoneInput.Text = "";
    }

    void TxtPhoneInput_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Enter)
        {
            e.Handled = true;
            var txt = TxtPhoneInput.Text;
            if (!string.IsNullOrEmpty(txt))
            {
                if (SendTextToPhone(txt)) TxtPhoneInput.Text = "";
            }
            else
            {
                SendAndroidKeyCode(66); // KEYCODE_ENTER
            }
        }
    }

    void MirrorStage_PointerPressed(object sender, PointerRoutedEventArgs e)
    {
        FocusStage();
    }

    async void RootMirrorGrid_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (!CanForward) return;

        if (e.Key == Windows.System.VirtualKey.F11 || (e.Key == Windows.System.VirtualKey.Escape && IsFull)) return;
        var ctrlDown = (Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(Windows.System.VirtualKey.Control)
            & Windows.UI.Core.CoreVirtualKeyStates.Down) != 0;
        if (ctrlDown && e.Key == Windows.System.VirtualKey.V)
        {
            e.Handled = true;
            try
            {
                var target = _activeSession;
                var view = Windows.ApplicationModel.DataTransfer.Clipboard.GetContent();
                if (view.Contains(Windows.ApplicationModel.DataTransfer.StandardDataFormats.Text))
                {
                    var clipText = await view.GetTextAsync();
                    if (CanForward && ReferenceEquals(target, _activeSession) && !string.IsNullOrEmpty(clipText))
                        SendTextToPhone(clipText);
                }
            }
            catch { }
            return;
        }

        int? mapped = e.Key switch
        {
            Windows.System.VirtualKey.Back => 67,       // KEYCODE_DEL
            Windows.System.VirtualKey.Delete => 112,    // KEYCODE_FORWARD_DEL
            Windows.System.VirtualKey.Enter => 66,      // KEYCODE_ENTER
            Windows.System.VirtualKey.Escape => 4,      // KEYCODE_BACK
            Windows.System.VirtualKey.Tab => 61,        // KEYCODE_TAB
            Windows.System.VirtualKey.Up => 19,
            Windows.System.VirtualKey.Down => 20,
            Windows.System.VirtualKey.Left => 21,
            Windows.System.VirtualKey.Right => 22,
            Windows.System.VirtualKey.Home => 122,      // KEYCODE_MOVE_HOME
            Windows.System.VirtualKey.End => 123,       // KEYCODE_MOVE_END
            Windows.System.VirtualKey.PageUp => 92,     // KEYCODE_PAGE_UP
            Windows.System.VirtualKey.PageDown => 93,   // KEYCODE_PAGE_DOWN
            Windows.System.VirtualKey.Space => 62,
            _ => null
        };
        if (mapped is int kc)
        {
            e.Handled = true;
            SendAndroidKeyCode(kc);
        }
    }

    void RootMirrorGrid_CharacterReceived(UIElement sender, CharacterReceivedRoutedEventArgs args)
    {
        if (!CanForward) return;
        var ch = args.Character;
        if (char.IsControl(ch) || ch == ' ')
            return;
        args.Handled = true;
        if (ch is >= '!' and <= '~') _ = SendPacketAsync(PktCharacter, [(byte)ch]);
        else
        {
            TxtMirrorHint.Text = "中文和其他非英文字符请在下方输入框提交";
            SetToolbarsVisible(true, true);
        }
    }

    void BtnPinTop_Click(object sender, RoutedEventArgs e)
    {
        if (AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter p)
        {
            p.IsAlwaysOnTop = BtnPinTop.IsChecked == true;
        }
    }

    byte[]? _lastJpegBytes;

    async void BtnSaveMirrorFrame_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var dir = SystemBridge.GetReceivedFilesDir();
            Directory.CreateDirectory(dir);
            if (_wb is null || _wbW <= 0 || _wbH <= 0)
            {
                var jpg = _lastJpegBytes;
                if (jpg is null || jpg.Length == 0) return;
                var jpgPath = Path.Combine(dir, $"Mirror_{DateTime.Now:yyyyMMdd_HHmmss}.jpg");
                await File.WriteAllBytesAsync(jpgPath, jpg);
                TxtMirrorHint.Text = AppLoc.T($"已保存投屏截图：{Path.GetFileName(jpgPath)}", $"Saved screenshot: {Path.GetFileName(jpgPath)}");
                return;
            }
            int w = _wbW, h = _wbH;
            byte[] pixels;
            using (var src = _wb.PixelBuffer.AsStream())
            {
                pixels = new byte[w * h * 4];
                src.Position = 0;
                int read = await src.ReadAsync(pixels, 0, pixels.Length);
                if (read < pixels.Length) return;
            }
            var outPath = Path.Combine(dir, $"Mirror_{DateTime.Now:yyyyMMdd_HHmmss}.png");
            await using var fs = new FileStream(outPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
            var encoder = await Windows.Graphics.Imaging.BitmapEncoder.CreateAsync(
                Windows.Graphics.Imaging.BitmapEncoder.PngEncoderId,
                fs.AsRandomAccessStream());
            encoder.SetPixelData(
                Windows.Graphics.Imaging.BitmapPixelFormat.Bgra8,
                Windows.Graphics.Imaging.BitmapAlphaMode.Premultiplied,
                (uint)w,
                (uint)h,
                96,
                96,
                pixels);
            await encoder.FlushAsync();
            TxtMirrorHint.Text = $"已保存投屏截图：{Path.GetFileName(outPath)}";
        }
        catch (Exception ex)
        {
            TxtMirrorHint.Text = $"保存截图失败：{ex.Message}";
        }
    }

    void BtnStopMirror_Click(object sender, RoutedEventArgs e) => Close();
}

static class BufferExt
{
    public static IBuffer AsBufferFromBytes(this byte[] data)
    {
        using var dw = new DataWriter();
        dw.WriteBytes(data);
        return dw.DetachBuffer();
    }
}
