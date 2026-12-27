using BtProximity.Core;
using Xunit;

public class PresenceStateMachineTests
{
    static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    static DateTimeOffset At(double s) => T0.AddSeconds(s);
    static PresenceStateMachine Make(out List<PresenceChange> log, double away = 15, double present = 3)
    {
        var m = new PresenceStateMachine(new PresenceOptions { AwayAfterSeconds = away, PresentAfterSeconds = present });
        var l = new List<PresenceChange>();
        m.StateChanged += l.Add;
        log = l;
        return m;
    }

    [Fact]
    public void Initial_is_unknown()
    {
        var m = Make(out _);
        Assert.Equal(PresenceState.Unknown, m.State);
    }

    [Fact]
    public void Connected_long_enough_becomes_present()
    {
        var m = Make(out var log);
        m.OnLinkStatus(At(0), LinkStatus.Connected);
        m.Tick(At(2.9));
        Assert.Equal(PresenceState.Unknown, m.State);
        m.Tick(At(3));
        Assert.Equal(PresenceState.Present, m.State);
        Assert.Single(log);
    }

    [Fact]
    public void Short_disconnect_is_debounced()
    {
        var m = Make(out var log);
        m.OnLinkStatus(At(0), LinkStatus.Connected);
        m.Tick(At(5));
        m.OnLinkStatus(At(10), LinkStatus.Disconnected);
        m.Tick(At(20));                       // 断开 10s < 15s
        m.OnLinkStatus(At(21), LinkStatus.Connected);
        m.Tick(At(60));
        Assert.Equal(PresenceState.Present, m.State);
        Assert.Single(log);                   // 只有一次 Unknown->Present
    }

    [Fact]
    public void Long_disconnect_becomes_away()
    {
        var m = Make(out var log);
        m.OnLinkStatus(At(0), LinkStatus.Connected);
        m.Tick(At(5));
        m.OnLinkStatus(At(10), LinkStatus.Disconnected);
        m.Tick(At(24.9));
        Assert.Equal(PresenceState.Present, m.State);
        m.Tick(At(25));
        Assert.Equal(PresenceState.Away, m.State);
        Assert.Equal(PresenceState.Present, log[^1].From);
    }

    [Fact]
    public void Repeated_same_status_does_not_reset_timer()
    {
        var m = Make(out _);
        m.OnLinkStatus(At(0), LinkStatus.Disconnected);
        m.OnLinkStatus(At(7), LinkStatus.Disconnected);
        m.OnLinkStatus(At(14), LinkStatus.Disconnected);
        m.OnLinkStatus(At(15), LinkStatus.Disconnected);
        Assert.Equal(PresenceState.Away, m.State);
    }

    [Fact]
    public void Flapping_never_triggers_away()
    {
        var m = Make(out var log);
        m.OnLinkStatus(At(0), LinkStatus.Connected);
        m.Tick(At(4));
        for (int i = 0; i < 20; i++)
        {
            m.OnLinkStatus(At(10 + i * 10), LinkStatus.Disconnected);
            m.OnLinkStatus(At(15 + i * 10), LinkStatus.Connected);
        }
        Assert.Equal(PresenceState.Present, m.State);
        Assert.Single(log);
    }

    [Fact]
    public void Unavailable_goes_unknown_and_never_away()
    {
        var m = Make(out _);
        m.OnLinkStatus(At(0), LinkStatus.Connected);
        m.Tick(At(5));
        m.OnLinkStatus(At(10), LinkStatus.Unavailable);
        Assert.Equal(PresenceState.Unknown, m.State);
        m.Tick(At(1000));
        Assert.Equal(PresenceState.Unknown, m.State);
    }

    [Fact]
    public void Recovery_after_unavailable_reevaluates()
    {
        var m = Make(out _);
        m.OnLinkStatus(At(0), LinkStatus.Unavailable);
        m.OnLinkStatus(At(10), LinkStatus.Connected);
        m.Tick(At(13));
        Assert.Equal(PresenceState.Present, m.State);
    }

    [Fact]
    public void Backward_clock_jump_does_not_freeze_away_transition()
    {
        var m = Make(out _);
        m.OnLinkStatus(At(1000), LinkStatus.Connected);
        m.Tick(At(1005));
        Assert.Equal(PresenceState.Present, m.State);

        // 模拟 NTP 或手动回调系统时钟 1000 秒后手机离开
        m.OnLinkStatus(At(10), LinkStatus.Disconnected);
        m.Tick(At(24.9));
        Assert.Equal(PresenceState.Present, m.State);
        m.Tick(At(25));
        Assert.Equal(PresenceState.Away, m.State);
    }

    [Fact]
    public void Backward_clock_jump_preserves_elapsed_duration_in_same_status()
    {
        var m = Make(out _);
        m.OnLinkStatus(At(1000), LinkStatus.Connected);
        m.Tick(At(1005));
        Assert.Equal(PresenceState.Present, m.State);

        m.OnLinkStatus(At(1010), LinkStatus.Disconnected);
        m.Tick(At(1020)); // 已断开 10s
        Assert.Equal(PresenceState.Present, m.State);

        // 时钟回跳至 At(50), 应保留已累计的 10s, 再过 5s 触发 Away
        m.Tick(At(50));
        Assert.Equal(PresenceState.Present, m.State);
        m.Tick(At(54.9));
        Assert.Equal(PresenceState.Present, m.State);
        m.Tick(At(55));
        Assert.Equal(PresenceState.Away, m.State);
    }

    [Fact]
    public void Options_from_json()
    {
        var o = PresenceOptions.FromJson("{\"awayAfterSeconds\":20,\"presentAfterSeconds\":2}");
        Assert.Equal(20, o.AwayAfterSeconds);
        Assert.Equal(2, o.PresentAfterSeconds);
    }

    [Fact]
    public void Negative_and_non_finite_options_rejected()
    {
        Assert.Throws<ArgumentException>(() => PresenceOptions.FromJson("{\"awayAfterSeconds\":-1}"));
        Assert.Throws<ArgumentException>(() => new PresenceStateMachine(new PresenceOptions { AwayAfterSeconds = double.NaN }));
        Assert.Throws<ArgumentException>(() => new PresenceStateMachine(new PresenceOptions { AwayAfterSeconds = double.PositiveInfinity }));
        Assert.Throws<ArgumentException>(() => new PresenceStateMachine(new PresenceOptions { AwayAfterSeconds = double.NegativeInfinity }));
        Assert.Throws<ArgumentException>(() => new PresenceStateMachine(new PresenceOptions { PresentAfterSeconds = double.NaN }));
        Assert.Throws<ArgumentException>(() => new PresenceStateMachine(new PresenceOptions { PresentAfterSeconds = double.PositiveInfinity }));
        Assert.Throws<ArgumentNullException>(() => new PresenceStateMachine(null!));
    }
}
