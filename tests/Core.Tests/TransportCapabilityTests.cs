using BtProximity.Core;
using Xunit;

namespace Core.Tests;

public class TransportCapabilityTests
{
    [Fact]
    public void SelectsBluetooth6_WhenBothEndpointsSupportBluetooth6()
    {
        var pc = new EndpointCapabilities(14, true, false, "6.0");
        var phone = new EndpointCapabilities(14, true, true, "6.0");
        Assert.Equal(TransportTier.Bluetooth6, TransportPriority.SelectPreferredTier(pc, phone));
        Assert.Equal("ble", TransportPriority.PresenceSource);
    }

    [Fact]
    public void SelectsWifiAware_WhenBluetoothBelow6_AndBothSupportNan()
    {
        var pc = new EndpointCapabilities(13, false, true, "5.4");
        var phone = new EndpointCapabilities(13, false, true, "5.4");
        Assert.Equal(TransportTier.WifiAwareNan, TransportPriority.SelectPreferredTier(pc, phone));
    }

    [Fact]
    public void FallsBackToWifiP2p_WhenEitherSideBelowBluetooth6_AndNanNotBothSupported()
    {
        var pc = new EndpointCapabilities(14, true, false, "6.0");
        var phone = new EndpointCapabilities(13, false, true, "5.4");
        Assert.Equal(TransportTier.WifiP2p, TransportPriority.SelectPreferredTier(pc, phone));
        Assert.Equal("ble", TransportPriority.PresenceSource);
        Assert.DoesNotContain("测距与通讯优先", TransportPriority.DescribeSelection(pc, phone));
    }

    [Fact]
    public void FormatsLmpVersions()
    {
        Assert.Equal("5.4", TransportPriority.FormatBluetoothVersion(13));
        Assert.Equal("6.0", TransportPriority.FormatBluetoothVersion(14));
        Assert.Equal("未知", TransportPriority.FormatBluetoothVersion(0));
    }
}
