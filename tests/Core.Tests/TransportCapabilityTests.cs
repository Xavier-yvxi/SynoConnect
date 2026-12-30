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
    public void FallsBackThroughFiveTierOrder_WhenUpperTiersUnavailable()
    {
        var pc = new EndpointCapabilities(14, true, false, "6.0");
        var phone = new EndpointCapabilities(13, false, true, "5.4");
        Assert.Equal(TransportTier.WifiDirect, TransportPriority.SelectPreferredTier(pc, phone, wifiDirectActive: true));
        Assert.Equal(TransportTier.Lan, TransportPriority.SelectPreferredTier(pc, phone, wifiDirectActive: false));
        Assert.Equal("ble", TransportPriority.PresenceSource);

        var chain = TransportPriority.BuildFallbackChain(pc, phone, wifiDirectActive: true, lanAvailable: true, bleAvailable: true);
        Assert.Equal([TransportTier.WifiDirect, TransportTier.Lan, TransportTier.Ble], chain);
        Assert.Equal(
            [TransportTier.Bluetooth6, TransportTier.WifiAwareNan, TransportTier.WifiDirect, TransportTier.Lan, TransportTier.Ble],
            TransportPriority.OrderedTiers);
    }

    [Fact]
    public async Task ExecuteWithFallbackAsync_AdvancesOnFailure_AndStopsOnDispatchedCommand()
    {
        var tried = new List<TransportTier>();
        var res = await TransportPriority.ExecuteWithFallbackAsync<string>(
            [TransportTier.WifiDirect, TransportTier.Lan, TransportTier.Ble],
            (tier, _) =>
            {
                tried.Add(tier);
                return Task.FromResult(tier == TransportTier.Lan
                    ? new TransportAttemptResult<string>(true, tier, "ok")
                    : new TransportAttemptResult<string>(false, tier, null, "unreachable"));
            },
            TestContext.Current.CancellationToken);

        Assert.True(res.Success);
        Assert.Equal(TransportTier.Lan, res.Tier);
        Assert.Equal([TransportTier.WifiDirect, TransportTier.Lan], tried);

        tried.Clear();
        var stopped = await TransportPriority.ExecuteWithFallbackAsync<string>(
            [TransportTier.WifiDirect, TransportTier.Lan, TransportTier.Ble],
            (tier, _) =>
            {
                tried.Add(tier);
                return Task.FromResult(new TransportAttemptResult<string>(false, tier, null, "auth rejected", StopFallback: true));
            },
            TestContext.Current.CancellationToken);

        Assert.False(stopped.Success);
        Assert.Equal([TransportTier.WifiDirect], tried);
    }

    [Fact]
    public void FormatsLmpVersions()
    {
        Assert.Equal("5.4", TransportPriority.FormatBluetoothVersion(13));
        Assert.Equal("6.0", TransportPriority.FormatBluetoothVersion(14));
        Assert.Equal("未知", TransportPriority.FormatBluetoothVersion(0));
    }
}
