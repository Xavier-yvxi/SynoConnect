using BtProximity.Core;
using Xunit;

public class ReplayAndRssiTests
{
    [Fact]
    public void Parse_and_replay_detects_present_then_away()
    {
        var lines = new[]
        {
            "# 录制", "2026-01-01T00:00:00Z Connected", "", "2026-01-01T00:01:00Z Disconnected",
        };
        var ev = LinkLogReplayer.Parse(lines);
        Assert.Equal(2, ev.Count);
        var ch = LinkLogReplayer.Replay(ev, new PresenceOptions { AwayAfterSeconds = 15, PresentAfterSeconds = 3 });
        Assert.Equal(new[] { PresenceState.Present, PresenceState.Away }, ch.Select(c => c.To).ToArray());
        Assert.Equal(new DateTimeOffset(2026, 1, 1, 0, 0, 3, TimeSpan.Zero), ch[0].At);
        Assert.Equal(new DateTimeOffset(2026, 1, 1, 0, 1, 15, TimeSpan.Zero), ch[1].At);
    }

    [Fact]
    public void Replay_short_blip_makes_no_away()
    {
        var ev = LinkLogReplayer.Parse(new[]
        {
            "2026-01-01T00:00:00Z Connected", "2026-01-01T00:01:00Z Disconnected", "2026-01-01T00:01:05Z Connected",
        });
        var ch = LinkLogReplayer.Replay(ev, new PresenceOptions());
        Assert.DoesNotContain(ch, c => c.To == PresenceState.Away);
    }

    [Fact]
    public void Parse_bad_line_throws()
    {
        Assert.Throws<FormatException>(() => LinkLogReplayer.Parse(new[] { "garbage" }));
        Assert.Throws<FormatException>(() => LinkLogReplayer.Parse(new[] { "2026-01-01T00:00:00Z Maybe" }));
        Assert.Throws<FormatException>(() => LinkLogReplayer.Parse(new[] { "2026-01-01T00:00:00Z 999" }));
    }

    [Fact]
    public void Rssi_hysteresis_holds_zone_between_thresholds()
    {
        var f = new RssiFilter(new RssiOptions { Alpha = 1, NearThreshold = -65, FarThreshold = -80 });
        Assert.Equal(ProximityZone.Near, f.Add(-60));
        Assert.Equal(ProximityZone.Near, f.Add(-72));   // 迟滞区保持
        Assert.Equal(ProximityZone.Far, f.Add(-85));
        Assert.Equal(ProximityZone.Far, f.Add(-72));    // 迟滞区保持
        Assert.Equal(ProximityZone.Near, f.Add(-64));
    }

    [Fact]
    public void Rssi_smoothing_ignores_single_spike()
    {
        var f = new RssiFilter(new RssiOptions { Alpha = 0.2, NearThreshold = -65, FarThreshold = -80 });
        for (int i = 0; i < 10; i++) f.Add(-60);
        Assert.Equal(ProximityZone.Near, f.Add(-100)); // 平滑值 -68,仍在迟滞区,保持 Near
    }

    [Fact]
    public void Rssi_reset_and_validation()
    {
        var f = new RssiFilter(new RssiOptions());
        f.Add(-50); f.Reset();
        Assert.Equal(ProximityZone.Unknown, f.Zone);
        Assert.Null(f.Smoothed);
        Assert.Throws<ArgumentNullException>(() => new RssiFilter(null!));
        Assert.Throws<ArgumentException>(() => new RssiFilter(new RssiOptions { NearThreshold = -80, FarThreshold = -70 }));
        Assert.Throws<ArgumentException>(() => new RssiFilter(new RssiOptions { Alpha = 0 }));
        Assert.Throws<ArgumentException>(() => new RssiFilter(new RssiOptions { Alpha = double.NaN }));
        Assert.Throws<ArgumentException>(() => new RssiFilter(new RssiOptions { Alpha = double.PositiveInfinity }));
        Assert.Throws<ArgumentException>(() => new RssiFilter(new RssiOptions { NearThreshold = double.NaN }));
        Assert.Throws<ArgumentException>(() => new RssiFilter(new RssiOptions { NearThreshold = double.PositiveInfinity }));
        Assert.Throws<ArgumentException>(() => new RssiFilter(new RssiOptions { FarThreshold = double.NegativeInfinity }));
    }

    [Fact]
    public void Rssi_add_rejects_nan_and_infinity_without_poisoning_ema()
    {
        var f = new RssiFilter(new RssiOptions { Alpha = 1, NearThreshold = -65, FarThreshold = -80 });
        Assert.Equal(ProximityZone.Near, f.Add(-60));
        Assert.Throws<ArgumentOutOfRangeException>(() => f.Add(double.NaN));
        Assert.Throws<ArgumentOutOfRangeException>(() => f.Add(double.PositiveInfinity));
        Assert.Throws<ArgumentOutOfRangeException>(() => f.Add(double.NegativeInfinity));
        Assert.Equal(-60, f.Smoothed);
        Assert.Equal(ProximityZone.Near, f.Zone);
    }
}
