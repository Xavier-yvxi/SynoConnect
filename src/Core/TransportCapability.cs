using System.Runtime.InteropServices;

namespace BtProximity.Core;

public enum TransportTier
{
    Bluetooth6 = 0,
    WifiAwareNan = 1,
    WifiDirect = 2,
    Lan = 3,
    Ble = 4,
}

public sealed record EndpointCapabilities(
    int BluetoothLmpVersion,
    bool Bluetooth6Supported,
    bool WifiAwareSupported,
    string BluetoothLabel);

public sealed record TransportAttemptResult<T>(
    bool Success,
    TransportTier Tier,
    T? Value,
    string? Error = null,
    bool StopFallback = false);

public static class TransportPriority
{
    public const int LmpBluetooth6 = 14;

    public static readonly IReadOnlyList<TransportTier> OrderedTiers =
    [
        TransportTier.Bluetooth6,
        TransportTier.WifiAwareNan,
        TransportTier.WifiDirect,
        TransportTier.Lan,
        TransportTier.Ble,
    ];

    public static string FormatBluetoothVersion(int lmpVersion) => lmpVersion switch
    {
        <= 5 => "未知",
        6 => "4.0",
        7 => "4.1",
        8 => "4.2",
        9 => "5.0",
        10 => "5.1",
        11 => "5.2",
        12 => "5.3",
        13 => "5.4",
        14 => "6.0",
        _ => "6.x",
    };

    public static string FormatTierName(TransportTier tier) => tier switch
    {
        TransportTier.Bluetooth6 => "蓝牙 6.0",
        TransportTier.WifiAwareNan => "Wi-Fi Aware (NAN)",
        TransportTier.WifiDirect => "Wi-Fi Direct",
        TransportTier.Lan => "局域网",
        TransportTier.Ble => "普通 BLE",
        _ => tier.ToString(),
    };

    public static IReadOnlyList<TransportTier> BuildFallbackChain(
        EndpointCapabilities pc,
        EndpointCapabilities phone,
        bool wifiDirectActive = false,
        bool lanAvailable = true,
        bool bleAvailable = true)
    {
        var chain = new List<TransportTier>(5);
        if (pc.Bluetooth6Supported && phone.Bluetooth6Supported)
            chain.Add(TransportTier.Bluetooth6);
        if (pc.WifiAwareSupported && phone.WifiAwareSupported)
            chain.Add(TransportTier.WifiAwareNan);
        if (wifiDirectActive)
            chain.Add(TransportTier.WifiDirect);
        if (lanAvailable)
            chain.Add(TransportTier.Lan);
        if (bleAvailable)
            chain.Add(TransportTier.Ble);
        return chain;
    }

    public static TransportTier SelectPreferredTier(
        EndpointCapabilities pc,
        EndpointCapabilities phone,
        bool wifiDirectActive = false,
        bool lanAvailable = true)
    {
        var chain = BuildFallbackChain(pc, phone, wifiDirectActive, lanAvailable, bleAvailable: true);
        return chain.Count > 0 ? chain[0] : TransportTier.Ble;
    }

    public static async Task<TransportAttemptResult<T>> ExecuteWithFallbackAsync<T>(
        IReadOnlyList<TransportTier> chain,
        Func<TransportTier, CancellationToken, Task<TransportAttemptResult<T>>> attempt,
        CancellationToken ct = default)
    {
        TransportAttemptResult<T>? lastFailure = null;
        foreach (var tier in chain)
        {
            ct.ThrowIfCancellationRequested();
            var res = await attempt(tier, ct).ConfigureAwait(false);
            if (res.Success || res.StopFallback)
                return res;
            lastFailure = res;
        }
        return lastFailure ?? new TransportAttemptResult<T>(false, TransportTier.Ble, default, "无可用传输通道");
    }

    // Presence detection remains independent of transport fallback.
    public const string PresenceSource = "ble";

    public static string DescribeSelection(
        EndpointCapabilities pc,
        EndpointCapabilities phone,
        bool wifiDirectActive = false)
    {
        var preferred = FormatTierName(SelectPreferredTier(pc, phone, wifiDirectActive));
        return $"回退链：蓝牙6.0 → NAN → Wi-Fi Direct → 局域网 → BLE（优先 {preferred} · 电脑蓝牙 {pc.BluetoothLabel} / 手机 {phone.BluetoothLabel}）";
    }
}

public static class WindowsRadioCapability
{
    static readonly Guid GuidDevClassBluetooth = new("e0cbf06c-cd8b-4647-bb8a-263b43f0f974");
    const uint DigcfPresent = 0x00000002;
    const uint DevPropTypeByte = 0x00000003;

    [StructLayout(LayoutKind.Sequential)]
    struct SpDevinfoData
    {
        public uint CbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct DevPropKey
    {
        public Guid FmtId;
        public uint Pid;
    }

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr SetupDiGetClassDevs(
        ref Guid classGuid,
        string? enumerator,
        IntPtr hwndParent,
        uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiEnumDeviceInfo(
        IntPtr deviceInfoSet,
        uint memberIndex,
        ref SpDevinfoData deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiGetDevicePropertyW(
        IntPtr deviceInfoSet,
        ref SpDevinfoData deviceInfoData,
        ref DevPropKey propertyKey,
        out uint propertyType,
        byte[] propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize,
        uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    public static EndpointCapabilities DetectLocal()
    {
        int bestLmp = 0;
        if (OperatingSystem.IsWindows())
        {
            bestLmp = QueryMaxRadioLmpVersion();
        }
        var label = TransportPriority.FormatBluetoothVersion(bestLmp);
        return new EndpointCapabilities(
            BluetoothLmpVersion: bestLmp,
            Bluetooth6Supported: bestLmp >= TransportPriority.LmpBluetooth6,
            WifiAwareSupported: false, // Windows 10/11 公开 WinRT API 暂未提供通用 Wi-Fi Aware (NAN)
            BluetoothLabel: label);
    }

    static int QueryMaxRadioLmpVersion()
    {
        int maxLmp = 0;
        var cls = GuidDevClassBluetooth;
        var hDevInfo = SetupDiGetClassDevs(ref cls, null, IntPtr.Zero, DigcfPresent);
        if (hDevInfo == IntPtr.Zero || hDevInfo == new IntPtr(-1))
            return 0;

        try
        {
            var key = new DevPropKey
            {
                FmtId = new Guid("A92F26CA-EDA7-4B1D-9DB2-27B68AA5A2EB"),
                Pid = 4, // DEVPKEY_Bluetooth_RadioLmpVersion
            };
            var devData = new SpDevinfoData { CbSize = (uint)Marshal.SizeOf<SpDevinfoData>() };
            var buf = new byte[4];
            for (uint i = 0; SetupDiEnumDeviceInfo(hDevInfo, i, ref devData); i++)
            {
                if (SetupDiGetDevicePropertyW(hDevInfo, ref devData, ref key, out var propType, buf, (uint)buf.Length, out _, 0) &&
                    propType == DevPropTypeByte &&
                    buf[0] > maxLmp)
                {
                    maxLmp = buf[0];
                }
            }
        }
        catch { }
        finally
        {
            SetupDiDestroyDeviceInfoList(hDevInfo);
        }
        return maxLmp;
    }
}
