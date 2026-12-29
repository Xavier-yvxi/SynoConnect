using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Devices.WiFiDirect;
using Windows.Storage.Streams;

namespace BtProximity.App;

public sealed partial class MainWindow
{
    WiFiDirectAdvertisementPublisher? _directPublisher;
    readonly DispatcherTimer _directExpiry = new() { Interval = TimeSpan.FromMinutes(30) };

    void DirectExpired(object? sender, object e) => StopDirect("直连已到期，请重新开启。");

    void StopDirect(string message = "已关闭无线直连")
    {
        var publisher = _directPublisher;
        _directPublisher = null;
        _directExpiry.Stop();
        _directExpiry.Tick -= DirectExpired;
        if (publisher != null)
        {
            publisher.StatusChanged -= DirectChanged;
            try { publisher.Stop(); } catch { }
        }
        DirectCode.Source = null;
        DirectCode.Visibility = Visibility.Collapsed;
        DirectStatus.Text = message;
        DirectToggle.Content = "开启无线直连";
    }

    void DirectToggle_Click(object sender, RoutedEventArgs e)
    {
        if (_directPublisher != null) { StopDirect(); return; }
        try
        {
            var publisher = new WiFiDirectAdvertisementPublisher();
            _directPublisher = publisher;
            var ad = publisher.Advertisement;
            ad.IsAutonomousGroupOwnerEnabled = true;
            var settings = ad.LegacySettings;
            settings.IsEnabled = true;
            settings.Ssid = "DIRECT-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(1)) + "-Syno-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4));
            settings.Passphrase = new Windows.Security.Credentials.PasswordCredential
                { Password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)) };
            DirectStatus.Text = "正在创建临时网络…";
            DirectToggle.Content = "关闭无线直连";
            publisher.StatusChanged += DirectChanged;
            publisher.Start();
            _directExpiry.Tick += DirectExpired;
            _directExpiry.Start();
        }
        catch (Exception ex) { StopDirect($"无法建立直连，请检查无线网卡并关闭移动热点（{ex.HResult:X8}）。"); }
    }

    void DirectChanged(WiFiDirectAdvertisementPublisher publisher, WiFiDirectAdvertisementPublisherStatusChangedEventArgs args)
    {
        var status = args.Status;
        var error = args.Error;
        DispatcherQueue.TryEnqueue(async () =>
        {
            if (_closed || publisher != _directPublisher) return;
            if (status != WiFiDirectAdvertisementPublisherStatus.Started)
            {
                if (status is WiFiDirectAdvertisementPublisherStatus.Aborted or WiFiDirectAdvertisementPublisherStatus.Stopped)
                    StopDirect($"直连已停止（{error}），请检查 Wi-Fi、驱动及移动热点。");
                return;
            }
            try
            {
                var network = publisher.Advertisement.LegacySettings;
                var code = $"SCW1:{network.Ssid}:{network.Passphrase.Password}";
                using var stream = new InMemoryRandomAccessStream();
                await stream.WriteAsync(SystemBridge.RenderQrPng(code, 8).AsBuffer());
                stream.Seek(0);
                var bmp = new BitmapImage();
                await bmp.SetSourceAsync(stream);
                if (_closed || publisher != _directPublisher) return;
                DirectCode.Source = bmp;
                DirectCode.Visibility = Visibility.Visible;
                DirectStatus.Text = "临时网络已开启。用已配对手机扫码，勿分享二维码。30 分钟后自动断开，包括正在传输的文件。";
            }
            catch
            {
                if (!_closed && publisher == _directPublisher) StopDirect("无法生成直连二维码，请重试。");
            }
        });
    }
}
