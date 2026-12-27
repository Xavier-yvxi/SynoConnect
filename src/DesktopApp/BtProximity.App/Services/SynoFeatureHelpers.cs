using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace BtProximity.App;

/// <summary>
/// Rust 原生内核 (syno_core.dll) P/Invoke 封装，附带托管回退以保证测试/开发环境兼容性。
/// </summary>
public static class SynoRustCore
{
    const string DllName = "Native\\syno_core.dll";

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    static extern uint syno_core_version();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    static extern int syno_sha256_file(byte[] pathUtf8, nuint pathLen, byte[] outHash32);

    public static bool IsNativeAvailable()
    {
        try { return syno_core_version() >= 1; }
        catch { return false; }
    }

    public static string ComputeFileSha256Hex(string filePath)
    {
        try
        {
            var utf8 = Encoding.UTF8.GetBytes(filePath);
            var hash = new byte[32];
            if (syno_sha256_file(utf8, (nuint)utf8.Length, hash) == 0)
                return Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch { }

        using var fs = File.OpenRead(filePath);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }
}

/// <summary>
/// 手机来电/语音时自动压低电脑主音量（Core Audio COM），挂断后精准恢复。
/// </summary>
public static class WindowsAudioDucker
{
    static readonly object Gate = new();
    static bool _isDucked;
    static float _savedScalar = -1f;
    static bool _savedMute;

    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    class MMDeviceEnumeratorComObject { }

    [Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IMMDeviceEnumerator
    {
        int NotImpl1();
        [PreserveSig]
        int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice ppDevice);
    }

    [Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IMMDevice
    {
        [PreserveSig]
        int Activate(ref Guid iid, int dwClsCtx, IntPtr pActivationParams, [MarshalAs(UnmanagedType.IUnknown)] out object ppInterface);
    }

    [Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IAudioEndpointVolume
    {
        // vtable: Register/Unregister/GetChannelCount/SetMasterVolumeLevel = 4 slots
        int NotImpl1(); int NotImpl2(); int NotImpl3(); int NotImpl4();
        [PreserveSig]
        int SetMasterVolumeLevelScalar(float fLevel, ref Guid pguidEventContext);
        int NotImpl5(); // GetMasterVolumeLevel
        [PreserveSig]
        int GetMasterVolumeLevelScalar(out float pfLevel);
        // SetChannelVolumeLevel/Scalar, GetChannelVolumeLevel/Scalar = 4 slots
        int NotImpl6(); int NotImpl7(); int NotImpl8(); int NotImpl9();
        [PreserveSig]
        int SetMute([MarshalAs(UnmanagedType.Bool)] bool bMute, ref Guid pguidEventContext);
        [PreserveSig]
        int GetMute([MarshalAs(UnmanagedType.Bool)] out bool pbMute);
    }

    static IAudioEndpointVolume? GetEndpointVolume()
    {
        try
        {
            var enumerator = (IMMDeviceEnumerator)new MMDeviceEnumeratorComObject();
            // eRender = 0, eMultimedia = 1
            if (enumerator.GetDefaultAudioEndpoint(0, 1, out var device) != 0 || device is null)
                return null;
            var iid = typeof(IAudioEndpointVolume).GUID;
            if (device.Activate(ref iid, 23 /* CLSCTX_ALL */, IntPtr.Zero, out var obj) != 0)
                return null;
            return obj as IAudioEndpointVolume;
        }
        catch
        {
            return null;
        }
    }

    public static void SetCallActive(bool active)
    {
        lock (Gate)
        {
            var vol = GetEndpointVolume();
            if (vol is null) return;
            var ctx = Guid.Empty;
            if (active)
            {
                if (_isDucked) return;
                if (vol.GetMasterVolumeLevelScalar(out var cur) == 0 &&
                    vol.GetMute(out var curMute) == 0)
                {
                    _savedScalar = cur;
                    _savedMute = curMute;
                    _isDucked = true;
                    if (!curMute && cur > 0.15f)
                    {
                        var target = Math.Max(0.06f, cur * 0.20f);
                        vol.SetMasterVolumeLevelScalar(target, ref ctx);
                    }
                }
            }
            else
            {
                if (!_isDucked) return;
                _isDucked = false;
                if (_savedScalar >= 0f)
                    vol.SetMasterVolumeLevelScalar(_savedScalar, ref ctx);
                vol.SetMute(_savedMute, ref ctx);
                _savedScalar = -1f;
            }
        }
    }
}

/// <summary>
/// 无线触控板与快捷宏指令执行器（Win32 SendInput）。
/// </summary>
public static class RemoteInputExecutor
{
    const uint INPUT_MOUSE = 0;
    const uint INPUT_KEYBOARD = 1;
    const uint MOUSEEVENTF_MOVE = 0x0001;
    const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    const uint MOUSEEVENTF_LEFTUP = 0x0004;
    const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
    const uint MOUSEEVENTF_WHEEL = 0x0800;
    const uint KEYEVENTF_KEYUP = 0x0002;

    [StructLayout(LayoutKind.Sequential)]
    struct INPUT
    {
        public uint type;
        public InputUnion U;
    }

    [StructLayout(LayoutKind.Explicit)]
    struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct MOUSEINPUT
    {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [DllImport("user32.dll", SetLastError = true)]
    static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool LockWorkStation();

    [DllImport("user32.dll")]
    static extern bool MessageBeep(uint uType);

    public static void PlayFindPcSound()
    {
        try
        {
            MessageBeep(0x00000040); // MB_ICONASTERISK
            Task.Run(() =>
            {
                try
                {
                    Console.Beep(1046, 180);
                    Console.Beep(1318, 180);
                    Console.Beep(1567, 260);
                }
                catch { }
            });
        }
        catch { }
    }

    public static void MoveMouse(int dx, int dy)
    {
        if (dx == 0 && dy == 0) return;
        var inp = new[]
        {
            new INPUT
            {
                type = INPUT_MOUSE,
                U = new InputUnion { mi = new MOUSEINPUT { dx = dx, dy = dy, dwFlags = MOUSEEVENTF_MOVE } }
            }
        };
        SendInput(1, inp, Marshal.SizeOf<INPUT>());
    }

    public static void ClickMouse(string? button)
    {
        var (down, up) = (button?.ToLowerInvariant()) switch
        {
            "right" => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            "middle" => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
            _ => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP)
        };
        var inp = new[]
        {
            new INPUT { type = INPUT_MOUSE, U = new InputUnion { mi = new MOUSEINPUT { dwFlags = down } } },
            new INPUT { type = INPUT_MOUSE, U = new InputUnion { mi = new MOUSEINPUT { dwFlags = up } } },
        };
        SendInput(2, inp, Marshal.SizeOf<INPUT>());
    }

    public static void ScrollMouse(int delta)
    {
        if (delta == 0) return;
        var inp = new[]
        {
            new INPUT
            {
                type = INPUT_MOUSE,
                U = new InputUnion { mi = new MOUSEINPUT { mouseData = unchecked((uint)delta), dwFlags = MOUSEEVENTF_WHEEL } }
            }
        };
        SendInput(1, inp, Marshal.SizeOf<INPUT>());
    }

    public static void SendKeyCombo(params ushort[] vks)
    {
        if (vks.Length == 0) return;
        var inputs = new INPUT[vks.Length * 2];
        for (int i = 0; i < vks.Length; i++)
            inputs[i] = new INPUT { type = INPUT_KEYBOARD, U = new InputUnion { ki = new KEYBDINPUT { wVk = vks[i] } } };
        for (int i = 0; i < vks.Length; i++)
            inputs[vks.Length + i] = new INPUT { type = INPUT_KEYBOARD, U = new InputUnion { ki = new KEYBDINPUT { wVk = vks[vks.Length - 1 - i], dwFlags = KEYEVENTF_KEYUP } } };
        SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<INPUT>());
    }

    public static void ExecuteAction(string? action)
    {
        switch (action?.ToLowerInvariant())
        {
            case "vol_up": SendKeyCombo(0xAF); break;
            case "vol_down": SendKeyCombo(0xAE); break;
            case "vol_mute": SendKeyCombo(0xAD); break;
            case "play_pause": SendKeyCombo(0xB3); break;
            case "next": SendKeyCombo(0xB0); break;
            case "prev": SendKeyCombo(0xB1); break;
            case "screenshot": SendKeyCombo(0x5B, 0x10, 0x53); break; // Win + Shift + S
            case "task_mgr": SendKeyCombo(0x11, 0x10, 0x1B); break;   // Ctrl + Shift + Esc
            case "desktop": SendKeyCombo(0x5B, 0x44); break;          // Win + D
            case "alt_tab": SendKeyCombo(0x12, 0x09); break;          // Alt + Tab
            case "lock": LockWorkStation(); break;
        }
    }
}

public static class ExplorerContextMenuHelper
{
    static readonly string[] RegSubKeys =
    [
        @"Software\Classes\*\shell\SynoConnectSend",
        @"Software\Classes\Directory\shell\SynoConnectSend"
    ];

    public static bool IsRegistered()
    {
        try
        {
            foreach (var subKey in RegSubKeys)
            {
                using var k = Registry.CurrentUser.OpenSubKey(subKey, false);
                if (k is null) return false;
            }
            return true;
        }
        catch { return false; }
    }

    public static bool SetRegistered(bool enable)
    {
        try
        {
            if (enable)
            {
                var exe = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exe)) return false;
                foreach (var subKey in RegSubKeys)
                {
                    using var k = Registry.CurrentUser.CreateSubKey(subKey);
                    k?.SetValue(null, "通过 SynoConnect 发送到手机");
                    k?.SetValue("Icon", $"\"{exe}\",0");
                    using var cmd = k?.CreateSubKey("command");
                    cmd?.SetValue(null, $"\"{exe}\" --send \"%1\"");
                }
            }
            else
            {
                foreach (var subKey in RegSubKeys)
                {
                    Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
                }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }
}

public static class StartupRegistryHelper
{
    // 应用 manifest 为 requireAdministrator：HKCU\Run 会被 Windows 登录时静默跳过，
    // 因此改用「最高权限」计划任务（登录触发）实现开机自启。
    const string RunRegSubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string ValueName = "SynoConnect";
    const string TaskName = "SynoConnect-AutoStart";

    static int RunSchtasks(string args)
    {
        try
        {
            var psi = new ProcessStartInfo("schtasks.exe", args)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            if (p is null) return -1;
            p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            p.WaitForExit(10000);
            return p.HasExited ? p.ExitCode : -1;
        }
        catch { return -1; }
    }

    public static bool IsRegistered() => RunSchtasks($"/Query /TN \"{TaskName}\"") == 0;

    public static bool SetRegistered(bool enable)
    {
        try
        {
            if (enable)
            {
                var exe = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exe)) return false;
                var tr = $"\\\"{exe}\\\" --minimized";
                var rc = RunSchtasks($"/Create /TN \"{TaskName}\" /TR \"{tr}\" /SC ONLOGON /RL HIGHEST /DELAY 0000:10 /F");
                if (rc != 0) return false;
            }
            else
            {
                RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
            }
            // 清理旧版本遗留的无效 Run 项
            using (var k = Registry.CurrentUser.OpenSubKey(RunRegSubKey, writable: true))
                k?.DeleteValue(ValueName, throwOnMissingValue: false);
            return true;
        }
        catch
        {
            return false;
        }
    }
}

public static class NetworkMacHelper
{
    public static List<string> GetActivePhysicalMacs()
    {
        var list = new List<string>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var desc = (nic.Description + " " + nic.Name).ToLowerInvariant();
                if (desc.Contains("virtual") || desc.Contains("vmware") || desc.Contains("hyper-v") || desc.Contains("tap") || desc.Contains("tun"))
                    continue;
                var bytes = nic.GetPhysicalAddress().GetAddressBytes();
                if (bytes.Length == 6)
                {
                    var mac = string.Join(":", bytes.Select(b => b.ToString("X2")));
                    if (!list.Contains(mac)) list.Add(mac);
                }
            }
        }
        catch { }
        return list;
    }
}
