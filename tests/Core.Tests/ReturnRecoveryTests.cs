using BtProximity.Core;
using Xunit;

public class ReturnRecoveryTests
{
    readonly UnlockGate gate = new(new PresenceOptions { AwayAfterSeconds = 15, PresentAfterSeconds = 1 });

    void Observe(int second, LinkStatus status, bool rejected = false, bool locked = true)
        => gate.Observe(DateTimeOffset.UnixEpoch.AddSeconds(second), ReturnRecovery.ForUnlock(status, rejected), locked, second * 1000L);

    [Fact]
    public void ChangingDetectionSourceRequiresNewDeparture()
    {
        Observe(0, LinkStatus.Disconnected);
        Observe(15, LinkStatus.Disconnected);
        Assert.True(gate.DepartureConfirmed);
        gate.ResetObservation();
        Observe(16, LinkStatus.Connected);
        Observe(17, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 17000));
    }

    [Fact]
    public void RejectedChallengeCannotTriggerAwayLock()
    {
        var state = new PresenceStateMachine(new PresenceOptions { AwayAfterSeconds = 15, PresentAfterSeconds = 0 });
        var now = DateTimeOffset.UnixEpoch;
        state.OnLinkStatus(now, LinkStatus.Connected);
        for (var i = 1; i <= 20; i++)
            state.OnLinkStatus(now.AddSeconds(i), ReturnRecovery.ForUnlock(LinkStatus.Disconnected, rejected: true));
        Assert.Equal(PresenceState.Unknown, state.State);
        state.OnLinkStatus(now.AddSeconds(21), LinkStatus.Connected);
        Assert.Equal(PresenceState.Present, state.State);
    }

    [Fact]
    public void RebuildingGattDoesNotUndoWinL()
    {
        Observe(0, LinkStatus.Connected, locked: false);
        Observe(1, LinkStatus.Connected, locked: false);
        Observe(2, LinkStatus.Connected);
        for (int i = 3; i < 35; i++) Observe(i, LinkStatus.Disconnected, rejected: true);
        Assert.False(gate.DepartureConfirmed);
        Observe(35, LinkStatus.Disconnected);
        Observe(37, LinkStatus.Connected);
        Observe(38, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 38000));
        gate.RequestPhone(39000, 5000);
        Assert.True(gate.TryConsume(true, false, 39000));
        Assert.False(gate.TryConsume(true, true, 39001));
    }

    [Fact]
    public void GenuineReturnAfterGattErrorsRequiresFreshStableAuthentication()
    {
        Observe(0, LinkStatus.Connected, locked: false);
        Observe(1, LinkStatus.Connected, locked: false);
        Observe(2, LinkStatus.Disconnected);
        Observe(17, LinkStatus.Disconnected);
        Assert.True(gate.DepartureConfirmed);
        Observe(18, LinkStatus.Disconnected, rejected: true);
        Observe(22, LinkStatus.Unavailable);
        Assert.False(gate.TryConsume(true, true, 22000));
        Observe(23, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 23000));
        Observe(24, LinkStatus.Connected);
        Assert.True(gate.PendingAutomatic(24000));
        Assert.True(gate.TryConsume(true, true, 24000));
        Assert.False(gate.TryConsume(true, true, 24001));
        Observe(25, LinkStatus.Connected, locked: false);
        Observe(26, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 26000));
    }

    [Fact]
    public void IpRecoveryAloneCannotAuthorizeLogin()
    {
        var recovery = new ReturnRecovery();
        recovery.Failed();
        Assert.False(recovery.NeedsDiscovery);
        recovery.Reset();
        recovery.Failed();
        Assert.False(recovery.NeedsDiscovery);
        recovery.Failed();
        Assert.True(recovery.NeedsDiscovery);
        Assert.False(gate.TryConsume(true, true, 10000));
        recovery.Reset();
        Assert.False(recovery.NeedsDiscovery);
    }

    [Fact]
    public void StrictHybridDoesNotUnlockOnP2pAlone()
    {
        Observe(0, LinkStatus.Disconnected);
        Observe(15, LinkStatus.Disconnected);
        var incomplete = HybridLinkCombiner.Combine(LinkStatus.Connected, LinkStatus.Disconnected, true);
        Observe(16, incomplete);
        Observe(20, incomplete);
        Assert.False(gate.TryConsume(true, true, 20000));
        var valid = HybridLinkCombiner.Combine(LinkStatus.Connected, LinkStatus.Connected, true);
        Observe(21, valid);
        Observe(22, valid);
        Assert.True(gate.TryConsume(true, true, 22000));
    }
}
