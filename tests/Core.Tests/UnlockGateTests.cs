using BtProximity.Core;
using Xunit;

public class UnlockGateTests
{
    readonly UnlockGate gate = new(new PresenceOptions { AwayAfterSeconds = 15, PresentAfterSeconds = 2 });
    void Sample(int second, LinkStatus link, bool locked = true) =>
        gate.Observe(DateTimeOffset.UnixEpoch.AddSeconds(second), link, locked, second * 1000L);

    [Fact]
    public void RetryingDeliveryKeepsIdAndDeadline()
    {
        gate.RequestPhone(100, 500);
        var id = Assert.IsType<Guid>(gate.PendingDelivery(true, false, 101));
        Assert.Equal(id, gate.PendingDelivery(true, false, 599));
        Assert.Null(gate.PendingDelivery(true, false, 600));
        gate.RequestPhone(700, 500);
        gate.CompleteDelivery(id);
        Assert.NotNull(gate.PendingDelivery(true, false, 701));
        gate.Cancel();
        Assert.Null(gate.PendingDelivery(true, true, 702));
    }

    [Fact]
    public void WinLWhilePresentCannotUnlockEvenAfterUnknownOrShortDrop()
    {
        Sample(0, LinkStatus.Connected, false);
        Sample(2, LinkStatus.Connected, false);
        Sample(3, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 3000));
        Sample(4, LinkStatus.Disconnected);
        Sample(18, LinkStatus.Disconnected);
        Sample(19, LinkStatus.Unavailable);
        Sample(20, LinkStatus.Connected);
        Sample(22, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 22000));
    }

    [Fact]
    public void ConfirmedDepartureAndReturnGrantsOnce()
    {
        Sample(0, LinkStatus.Disconnected);
        Sample(15, LinkStatus.Disconnected);
        Sample(16, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 16000));
        Sample(18, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, false, 18000));
        Assert.True(gate.TryConsume(true, true, 18000));
        Assert.False(gate.TryConsume(true, true, 18001));
        Sample(19, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 19000));
    }

    [Fact]
    public void PhoneGrantWorksOnceWithoutDepartureAndCannotSurviveUnlockOrTimeout()
    {
        gate.RequestPhone(0, 10000);
        Assert.True(gate.TryConsume(true, false, 1));
        Assert.False(gate.TryConsume(true, true, 2));
        gate.RequestPhone(3, 10000);
        Assert.False(gate.TryConsume(false, true, 4));
        Assert.False(gate.TryConsume(true, true, 5));
        gate.RequestPhone(6, 10000);
        Assert.False(gate.TryConsume(true, true, 10006));
    }

    [Fact]
    public void ReturnBeforeManualLockDoesNotAuthorizeNextLock()
    {
        Sample(0, LinkStatus.Disconnected, false);
        Sample(15, LinkStatus.Disconnected, false);
        Sample(16, LinkStatus.Connected, false);
        Sample(18, LinkStatus.Connected, false);
        Sample(19, LinkStatus.Connected);
        Assert.False(gate.TryConsume(true, true, 19000));
    }
}
