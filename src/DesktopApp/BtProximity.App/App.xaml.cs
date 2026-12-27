using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using WinRT.Interop;

namespace BtProximity.App;

public partial class App : Application
{
    private const string MutexName = @"Local\SynoConnect.SingleInstance.Mutex";
    private const string ActivateEventName = @"Local\SynoConnect.BringToFront.Event";
    private const string SendQueueMutexName = @"Local\SynoConnect.SendQueue.Mutex";
    public static readonly string PendingSendQueuePath = Path.Combine(Path.GetTempPath(), "synoconnect_send_queue.txt");
    public static readonly string PendingToastUriPath = Path.Combine(Path.GetTempPath(), "synoconnect_toast_uri.txt");

    public static void WithSendQueueLock(Action action)
    {
        using var m = new Mutex(initiallyOwned: false, SendQueueMutexName);
        var held = false;
        try
        {
            try { held = m.WaitOne(3000); }
            catch (AbandonedMutexException) { held = true; }
            action();
        }
        finally
        {
            if (held) { try { m.ReleaseMutex(); } catch { } }
        }
    }
    public static bool LaunchedMinimized { get; private set; }
    private const int SW_SHOW = 5;
    private const int SW_RESTORE = 9;
    private const uint SWP_NOSIZE = 0x0001;
    private const uint SWP_NOMOVE = 0x0002;
    private const uint SWP_SHOWWINDOW = 0x0040;
    private static readonly IntPtr HWND_TOPMOST = new(-1);
    private static readonly IntPtr HWND_NOTOPMOST = new(-2);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int dwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    private static void ReportFatalCrash(string stage, Exception? ex)
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SynoConnect");
            Directory.CreateDirectory(dir);
            var logPath = Path.Combine(dir, "startup_crash.log");
            var body = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {stage}\r\n{ex}\r\n\r\n";
            File.AppendAllText(logPath, body);
            MessageBoxW(IntPtr.Zero,
                $"SynoConnect 启动失败（{stage}）：\r\n{ex?.GetType().Name}: {ex?.Message}\r\n\r\n详细日志已保存至：\r\n{logPath}",
                "SynoConnect 启动异常",
                0x00000010); // MB_ICONERROR
        }
        catch { }
    }

    private Window? _window;
    private Mutex? _instanceMutex;
    private EventWaitHandle? _activateEvent;
    private CancellationTokenSource? _listenCts;
    private Thread? _activateThread;

    public App()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            ReportFatalCrash("AppDomain.UnhandledException", e.ExceptionObject as Exception);
        UnhandledException += (_, e) =>
        {
            ReportFatalCrash("Xaml.UnhandledException", e.Exception);
        };
        WindowsToastService.EnsureProcessAumid();
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            var (hasSendArgs, toastUri) = QueueLaunchArgsIfPresent();
            if (_instanceMutex is null)
            {
                _instanceMutex = new Mutex(initiallyOwned: true, MutexName, out var createdNew);
                if (!createdNew)
                {
                    SignalExistingInstance();
                    _instanceMutex.Dispose();
                    _instanceMutex = null;
                    Environment.Exit(0);
                    return;
                }

                _activateEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
                _listenCts = new CancellationTokenSource();
                StartActivateListener(_activateEvent, _listenCts);
            }

            if (_window is null)
            {
                _window = new MainWindow();
                _window.Closed += (_, _) => CleanupSingleInstance();
            }
            if (!string.IsNullOrWhiteSpace(toastUri) && _window is MainWindow mw)
            {
                mw.HandleToastActivationUri(toastUri);
            }
            else if (LaunchedMinimized && !hasSendArgs)
            {
                try { _window.AppWindow.Hide(); } catch { }
            }
            else
            {
                BringWindowToFront(_window);
            }
        }
        catch (Exception ex)
        {
            ReportFatalCrash("OnLaunched", ex);
            Environment.Exit(1);
        }
    }

    private static (bool HasSend, string? ToastUri) QueueLaunchArgsIfPresent()
    {
        var hasSend = false;
        string? toastUri = null;
        try
        {
            var argv = Environment.GetCommandLineArgs();
            var toQueue = new List<string>();
            for (int i = 1; i < argv.Length; i++)
            {
                if (string.Equals(argv[i], "--minimized", StringComparison.OrdinalIgnoreCase))
                {
                    LaunchedMinimized = true;
                }
                else if (string.Equals(argv[i], "--toast-uri", StringComparison.OrdinalIgnoreCase) && i + 1 < argv.Length)
                {
                    toastUri = argv[++i]?.Trim('"', ' ');
                }
                else if (argv[i].StartsWith("synoconnect://", StringComparison.OrdinalIgnoreCase))
                {
                    toastUri = argv[i].Trim('"', ' ');
                }
                else if (string.Equals(argv[i], "--send", StringComparison.OrdinalIgnoreCase) && i + 1 < argv.Length)
                {
                    var p = argv[++i]?.Trim('"', ' ');
                    if (!string.IsNullOrEmpty(p) && (File.Exists(p) || Directory.Exists(p)))
                    {
                        toQueue.Add(p);
                        hasSend = true;
                    }
                }
            }
            if (toQueue.Count > 0 || !string.IsNullOrWhiteSpace(toastUri))
            {
                WithSendQueueLock(() =>
                {
                    if (toQueue.Count > 0)
                        File.AppendAllLines(PendingSendQueuePath, toQueue);
                    if (!string.IsNullOrWhiteSpace(toastUri))
                        File.WriteAllText(PendingToastUriPath, toastUri);
                });
            }
        }
        catch { }
        return (hasSend, toastUri);
    }

    private static void SignalExistingInstance()
    {
        try
        {
            var cur = Process.GetCurrentProcess();
            foreach (var p in Process.GetProcessesByName(cur.ProcessName))
            {
                if (p.Id == cur.Id) continue;
                try { AllowSetForegroundWindow(p.Id); } catch { }
                if (p.MainWindowHandle != IntPtr.Zero)
                {
                    if (IsIconic(p.MainWindowHandle)) ShowWindow(p.MainWindowHandle, SW_RESTORE);
                    SetForegroundWindow(p.MainWindowHandle);
                }
            }
        }
        catch { }

        try
        {
            if (EventWaitHandle.TryOpenExisting(ActivateEventName, out var ev))
            {
                using (ev) ev.Set();
            }
        }
        catch { }
    }

    private void StartActivateListener(EventWaitHandle ev, CancellationTokenSource cts)
    {
        var ct = cts.Token;
        var t = new Thread(() =>
        {
            try
            {
                var handles = new WaitHandle[] { ev, ct.WaitHandle };
                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        var idx = WaitHandle.WaitAny(handles);
                        if (idx != 0) break;
                        var w = _window;
                        w?.DispatcherQueue.TryEnqueue(() =>
                        {
                            string? pendingUri = null;
                            WithSendQueueLock(() =>
                            {
                                if (File.Exists(PendingToastUriPath))
                                {
                                    pendingUri = File.ReadAllText(PendingToastUriPath).Trim();
                                    File.Delete(PendingToastUriPath);
                                }
                            });
                            if (!string.IsNullOrWhiteSpace(pendingUri) && w is MainWindow mw)
                            {
                                mw.HandleToastActivationUri(pendingUri);
                            }
                            else
                            {
                                BringWindowToFront(w);
                                (w as MainWindow)?.ProcessPendingCliSends();
                            }
                        });
                    }
                    catch
                    {
                        break;
                    }
                }
            }
            finally
            {
                try { ev.Dispose(); } catch { }
                try { cts.Dispose(); } catch { }
            }
        })
        {
            IsBackground = true,
            Name = "SynoConnect-ActivateListener"
        };
        _activateThread = t;
        t.Start();
    }

    internal static void BringWindowToFront(Window window)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(window);
            if (hwnd != IntPtr.Zero)
            {
                if (IsIconic(hwnd))
                    ShowWindow(hwnd, SW_RESTORE);
                else
                    ShowWindow(hwnd, SW_SHOW);

                SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
                SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
                SetForegroundWindow(hwnd);
            }
        }
        catch { }
        window.Activate();
    }

    private void CleanupSingleInstance()
    {
        var cts = _listenCts;
        var thread = _activateThread;
        _listenCts = null;
        _activateEvent = null;
        _activateThread = null;
        try { cts?.Cancel(); } catch { }
        try { thread?.Join(1000); } catch { }
        try { _instanceMutex?.ReleaseMutex(); } catch { }
        try { _instanceMutex?.Dispose(); } catch { }
        _instanceMutex = null;
    }
}
