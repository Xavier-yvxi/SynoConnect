using System.Runtime.InteropServices;

namespace BtProximity.Core;

public enum TransportTier
{
    Bluetooth6 = 0,
    WifiAwareNan = 1,
    WifiP2p = 2,
}

public sealed record EndpointCapabilities(
    int BluetoothLmpVersion,
    bool Bluetooth6Supported,
    bool WifiAwareSupported,
    string BluetoothLabel);

public static class TransportPriority
{
    public const int LmpBluetooth6 = 14;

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

    public static TransportTier SelectPreferredTier(EndpointCapabilities pc, EndpointCapabilities phone)
    {
        if (pc.Bluetooth6Supported && phone.Bluetooth6Supported)
            return TransportTier.Bluetooth6;
        if (pc.WifiAwareSupported && phone.WifiAwareSupported)
            return TransportTier.WifiAwareNan;
        return TransportTier.WifiP2p;
    }

    // Radio feature advertisements are diagnostic only. Use authenticated BLE for presence.
    public const string PresenceSource = "ble";

    public static string DescribeSelection(EndpointCapabilities pc, EndpointCapabilities phone) =>
        $"蓝牙能力：电脑 {pc.BluetoothLabel} / 手机 {phone.BluetoothLabel} · 未启用精确测距或 NAN";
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
