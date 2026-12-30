using BtProximity.Core;
using Xunit;

namespace Core.Tests;

public class PreDisconnectLockTests
{
    [Fact]
    public void TriggersOnlyAfterConsecutiveWeakSamplesWhilePresent()
    {
        int weak = 0;
        Assert.False(PreDisconnectLock.ShouldTrigger(true, true, true, false, false, false, false, -82, -78, ref weak));
        Assert.Equal(1, weak);
        Assert.True(PreDisconnectLock.ShouldTrigger(true, true, true, false, false, false, false, -84, -78, ref weak));
        Assert.Equal(0, weak);
    }

    [Fact]
    public void ResetsWhenSignalRecoversOrGuardsAreActive()
    {
        int weak = 0;
        Assert.False(PreDisconnectLock.ShouldTrigger(true, true, true, false, false, false, false, -82, -78, ref weak));
        Assert.Equal(1, weak);
        Assert.False(PreDisconnectLock.ShouldTrigger(true, true, true, false, false, false, false, -65, -78, ref weak));
        Assert.Equal(0, weak);

        Assert.False(PreDisconnectLock.ShouldTrigger(true, true, true, dryRun: true, false, false, false, -90, -78, ref weak));
        Assert.False(PreDisconnectLock.ShouldTrigger(true, true, true, false, keepAliveActive: true, false, false, -90, -78, ref weak));
        Assert.False(PreDisconnectLock.ShouldTrigger(true, true, true, false, false, lowBatteryPaused: true, false, -90, -78, ref weak));
        Assert.False(PreDisconnectLock.ShouldTrigger(true, true, true, false, false, false, alreadyLockedInSession: true, -90, -78, ref weak));
    }
}
