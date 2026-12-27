using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Graphics;

namespace BtProximity.App;

public sealed partial class TransferPopupWindow : Window
{
    [DllImport("user32.dll")]
    static extern uint GetDpiForWindow(IntPtr hWnd);

    readonly TaskCompletionSource<bool> _tcs = new();
    readonly DispatcherTimer _autoCloseTimer;
    readonly int _autoCloseSeconds;
    readonly Action? _onCancelTransfer;
    string? _savedFilePath;
    bool _closed;

    public Task<bool> ResultTask => _tcs.Task;

    public TransferPopupWindow(
        string title,
        string fileName,
        long fileSize,
        Action? onCancelTransfer = null,
        int autoCloseSeconds = 5)
    {
        _onCancelTransfer = onCancelTransfer;
        _autoCloseSeconds = Math.Clamp(autoCloseSeconds, 0, 60);
        InitializeComponent();

        HeaderText.Text = title;
        FileInfoText.Text = $"{fileName}（{FormatSize(fileSize)}）";

        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        var dpi = GetDpiForWindow(hwnd);
        var scale = dpi > 0 ? dpi / 96.0 : 1.0;
        var winId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(winId);
        var w = (int)Math.Round(340 * scale);
        var h = (int)Math.Round(172 * scale);
        appWindow.Resize(new SizeInt32(w, h));
        if (appWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsAlwaysOnTop = true;
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.SetBorderAndTitleBar(true, false);
        }
        DropZoneWindow.ApplyFluentWindowChrome(hwnd);

        try
        {
            var area = DisplayArea.GetFromWindowId(appWindow.Id, DisplayAreaFallback.Primary).WorkArea;
            var margin = (int)Math.Round(16 * scale);
            appWindow.Move(new PointInt32(area.X + area.Width - w - margin, area.Y + area.Height - h - margin));
        }
        catch { }

        _autoCloseTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(Math.Max(1, _autoCloseSeconds)) };
        _autoCloseTimer.Tick += (_, _) =>
        {
            _autoCloseTimer.Stop();
            if (!_closed) Close();
        };

        Closed += (_, _) =>
        {
            _closed = true;
            _autoCloseTimer.Stop();
            FinishDecision(false);
        };
    }

    public void StartAsTransferring(long totalBytes = 0)
    {
        FinishDecision(true);
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            HeaderText.Text = "正在接收手机文件";
            ConfirmButtonsPanel.Visibility = Visibility.Collapsed;
            ProgressPanel.Visibility = Visibility.Visible;
            TransferProgressBar.IsIndeterminate = totalBytes <= 0;
            BtnCancelTransfer.Visibility = _onCancelTransfer is not null ? Visibility.Visible : Visibility.Collapsed;
        });
    }

    public void UpdateProgress(long bytesReceived, long totalBytes)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            if (totalBytes > 0)
            {
                TransferProgressBar.IsIndeterminate = false;
                var pct = Math.Clamp(bytesReceived * 100.0 / totalBytes, 0.0, 100.0);
                TransferProgressBar.Value = pct;
                ProgressDetailText.Text = $"已接收 {FormatSize(bytesReceived)} / {FormatSize(totalBytes)} ({pct:0}%)";
            }
            else
            {
                TransferProgressBar.IsIndeterminate = true;
                ProgressDetailText.Text = $"已接收 {FormatSize(bytesReceived)}…";
            }
        });
    }

    public void MarkCompleted(string savedFilePath)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            _savedFilePath = savedFilePath;
            HeaderText.Text = "文件接收完成";
            ProgressPanel.Visibility = Visibility.Collapsed;
            ConfirmButtonsPanel.Visibility = Visibility.Collapsed;
            BtnCancelTransfer.Visibility = Visibility.Collapsed;
            DoneButtonsPanel.Visibility = Visibility.Visible;
            _autoCloseTimer.Stop();
            if (_autoCloseSeconds > 0)
            {
                _autoCloseTimer.Interval = TimeSpan.FromSeconds(_autoCloseSeconds);
                _autoCloseTimer.Start();
            }
        });
    }

    public void MarkFailedOrCancelled(string title)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_closed) return;
            HeaderText.Text = title;
            ProgressPanel.Visibility = Visibility.Collapsed;
            ConfirmButtonsPanel.Visibility = Visibility.Collapsed;
            BtnCancelTransfer.Visibility = Visibility.Collapsed;
            DoneButtonsPanel.Visibility = Visibility.Collapsed;
            _autoCloseTimer.Stop();
            _autoCloseTimer.Interval = TimeSpan.FromSeconds(2);
            _autoCloseTimer.Start();
        });
    }

    static string FormatSize(long bytes) => bytes >= 1024 * 1024
        ? $"{bytes / 1024.0 / 1024.0:0.0} MB"
        : $"{bytes / 1024.0:0.#} KB";

    void FinishDecision(bool accepted)
    {
        _tcs.TrySetResult(accepted);
    }

    void BtnAccept_Click(object sender, RoutedEventArgs e)
    {
        FinishDecision(true);
        HeaderText.Text = AppLoc.T("正在接收文件", "Receiving File");
        ConfirmButtonsPanel.Visibility = Visibility.Collapsed;
        ProgressPanel.Visibility = Visibility.Visible;
        TransferProgressBar.IsIndeterminate = true;
        BtnCancelTransfer.Visibility = _onCancelTransfer is not null ? Visibility.Visible : Visibility.Collapsed;
    }

    void BtnReject_Click(object sender, RoutedEventArgs e)
    {
        FinishDecision(false);
        Close();
    }

    void BtnCancelTransfer_Click(object sender, RoutedEventArgs e)
    {
        BtnCancelTransfer.IsEnabled = false;
        _onCancelTransfer?.Invoke();
        Close();
    }

    void BtnOpenFile_Click(object sender, RoutedEventArgs e)
    {
        _autoCloseTimer.Stop();
        if (!string.IsNullOrWhiteSpace(_savedFilePath) && File.Exists(_savedFilePath))
        {
            try { Process.Start(new ProcessStartInfo(_savedFilePath) { UseShellExecute = true }); } catch { }
        }
        Close();
    }

    void BtnOpenFolder_Click(object sender, RoutedEventArgs e)
    {
        _autoCloseTimer.Stop();
        var dir = !string.IsNullOrWhiteSpace(_savedFilePath)
            ? Path.GetDirectoryName(_savedFilePath) ?? SystemBridge.GetReceivedFilesDir()
            : SystemBridge.GetReceivedFilesDir();
        try
        {
            if (!string.IsNullOrWhiteSpace(_savedFilePath) && File.Exists(_savedFilePath))
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{_savedFilePath}\"") { UseShellExecute = true });
            else
                Process.Start(new ProcessStartInfo(dir) { UseShellExecute = true });
        }
        catch { }
        Close();
    }
}
