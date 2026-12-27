using System.Diagnostics;
using BtProximity.Core;
using Xunit;

public class HybridLinkCombinerTests
{
    [Theory]
    // requireNearBle = false (P2P 优先 + BLE 回退)
    [InlineData(LinkStatus.Connected, LinkStatus.Connected, false, LinkStatus.Connected)]
    [InlineData(LinkStatus.Connected, LinkStatus.Disconnected, false, LinkStatus.Connected)]
    [InlineData(LinkStatus.Connected, LinkStatus.Unavailable, false, LinkStatus.Connected)]
    [InlineData(LinkStatus.Disconnected, LinkStatus.Connected, false, LinkStatus.Connected)]
    [InlineData(LinkStatus.Disconnected, LinkStatus.Disconnected, false, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Disconnected, LinkStatus.Unavailable, false, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Unavailable, LinkStatus.Connected, false, LinkStatus.Connected)]
    [InlineData(LinkStatus.Unavailable, LinkStatus.Disconnected, false, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Unavailable, LinkStatus.Unavailable, false, LinkStatus.Unavailable)]
    // requireNearBle = true (防中继：必须两者同时 Connected)
    [InlineData(LinkStatus.Connected, LinkStatus.Connected, true, LinkStatus.Connected)]
    [InlineData(LinkStatus.Connected, LinkStatus.Disconnected, true, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Connected, LinkStatus.Unavailable, true, LinkStatus.Unavailable)]
    [InlineData(LinkStatus.Disconnected, LinkStatus.Connected, true, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Disconnected, LinkStatus.Disconnected, true, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Disconnected, LinkStatus.Unavailable, true, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Unavailable, LinkStatus.Connected, true, LinkStatus.Unavailable)]
    [InlineData(LinkStatus.Unavailable, LinkStatus.Disconnected, true, LinkStatus.Disconnected)]
    [InlineData(LinkStatus.Unavailable, LinkStatus.Unavailable, true, LinkStatus.Unavailable)]
    public void Combine_covers_all_combinations(
        LinkStatus p2p, LinkStatus ble, bool requireNearBle, LinkStatus expected)
    {
        Assert.Equal(expected, HybridLinkCombiner.Combine(p2p, ble, requireNearBle));
    }

    [Fact]
    public async Task FastUnlock_returns_immediately_when_p2p_connects_without_waiting_for_slow_ble()
    {
        bool bleCanceled = false;
        var sw = Stopwatch.StartNew();
        var result = await HybridLinkCombiner.RaceFastUnlockAsync(
            readP2p: async ct =>
            {
                await Task.Delay(20, ct);
                return LinkStatus.Connected;
            },
            readBle: async ct =>
            {
                try
                {
                    await Task.Delay(2500, ct);
                    return LinkStatus.Disconnected;
                }
                catch (OperationCanceledException)
                {
                    bleCanceled = true;
                    return LinkStatus.Disconnected;
                }
            },
            CancellationToken.None);
        sw.Stop();

        Assert.Equal(LinkStatus.Connected, result.Status);
        Assert.False(result.BleUsed);
        Assert.True(bleCanceled);
        Assert.Null(result.DrainingBleTask);
        Assert.True(sw.ElapsedMilliseconds < 1000, $"Expected fast return, elapsed={sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public async Task FastUnlock_skips_ble_when_p2p_returns_cached_connected_synchronously()
    {
        bool bleCalled = false;
        var result = await HybridLinkCombiner.RaceFastUnlockAsync(
            readP2p: _ => Task.FromResult(LinkStatus.Connected),
            readBle: _ =>
            {
                bleCalled = true;
                return Task.FromResult(LinkStatus.Disconnected);
            },
            CancellationToken.None);

        Assert.Equal(LinkStatus.Connected, result.Status);
        Assert.False(bleCalled);
        Assert.False(result.BleUsed);
    }

    [Fact]
    public async Task FastUnlock_returns_immediately_when_ble_connects_without_waiting_for_slow_p2p()
    {
        bool p2pCanceled = false;
        var sw = Stopwatch.StartNew();
        var result = await HybridLinkCombiner.RaceFastUnlockAsync(
            readP2p: async ct =>
            {
                try
                {
                    await Task.Delay(1500, ct);
                    return LinkStatus.Disconnected;
                }
                catch (OperationCanceledException)
                {
                    p2pCanceled = true;
                    return LinkStatus.Disconnected;
                }
            },
            readBle: async ct =>
            {
                await Task.Delay(20, ct);
                return LinkStatus.Connected;
            },
            CancellationToken.None);
        sw.Stop();

        Assert.Equal(LinkStatus.Connected, result.Status);
        Assert.True(result.BleUsed);
        Assert.True(p2pCanceled);
        Assert.Null(result.DrainingP2pTask);
        Assert.True(sw.ElapsedMilliseconds < 1000, $"Expected fast return, elapsed={sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public async Task FastUnlock_combines_p2p_disconnected_and_ble_unavailable_as_disconnected()
    {
        var result = await HybridLinkCombiner.RaceFastUnlockAsync(
            readP2p: _ => Task.FromResult(LinkStatus.Disconnected),
            readBle: async ct =>
            {
                await Task.Delay(15, ct);
                return LinkStatus.Unavailable;
            },
            CancellationToken.None);

        Assert.Equal(LinkStatus.Disconnected, result.Status);
        Assert.True(result.BleUsed);
    }

    [Fact]
    public void Unlocked_hybrid_p2p_disconnected_ble_unavailable_triggers_autolock()
    {
        var t0 = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var machine = new PresenceStateMachine(new PresenceOptions { AwayAfterSeconds = 15, PresentAfterSeconds = 1 });
        machine.OnLinkStatus(t0, HybridLinkCombiner.Combine(LinkStatus.Connected, LinkStatus.Unavailable, false));
        machine.Tick(t0.AddSeconds(1));
        Assert.Equal(PresenceState.Present, machine.State);

        // 手机离开且电脑蓝牙关闭/不可用，仍应合并为 Disconnected 并按超时自动锁屏
        var combinedAway = HybridLinkCombiner.Combine(LinkStatus.Disconnected, LinkStatus.Unavailable, false);
        Assert.Equal(LinkStatus.Disconnected, combinedAway);
        machine.OnLinkStatus(t0.AddSeconds(2), combinedAway);
        machine.Tick(t0.AddSeconds(17));
        Assert.Equal(PresenceState.Away, machine.State);
    }
}
