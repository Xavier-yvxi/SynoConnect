namespace BtProximity.Core;

public readonly record struct HybridRaceResult(
    LinkStatus Status,
    bool BleUsed,
    Task? DrainingP2pTask,
    Task? DrainingBleTask);

/// <summary>
/// Hybrid 模式(P2P + BLE)的纯状态合并与快速解锁竞速逻辑。
/// </summary>
public static class HybridLinkCombiner
{
    /// <summary>
    /// 合并 P2P 与 BLE 链路状态:
    /// - requireNearBle == false: 任一 Connected 则 Connected；否则任一 Disconnected 则 Disconnected；全 Unavailable 则 Unavailable。
    /// - requireNearBle == true : 两者均 Connected 才 Connected；否则任一 Disconnected 则 Disconnected；其余情况 Unavailable。
    /// </summary>
    public static LinkStatus Combine(LinkStatus p2pStatus, LinkStatus bleStatus, bool requireNearBle)
    {
        if (requireNearBle)
        {
            if (p2pStatus == LinkStatus.Connected && bleStatus == LinkStatus.Connected)
                return LinkStatus.Connected;
            if (p2pStatus == LinkStatus.Disconnected || bleStatus == LinkStatus.Disconnected)
                return LinkStatus.Disconnected;
            return LinkStatus.Unavailable;
        }

        if (p2pStatus == LinkStatus.Connected || bleStatus == LinkStatus.Connected)
            return LinkStatus.Connected;
        if (p2pStatus == LinkStatus.Disconnected || bleStatus == LinkStatus.Disconnected)
            return LinkStatus.Disconnected;
        return LinkStatus.Unavailable;
    }

    /// <summary>
    /// 在 !requireNearBle 且 fastUnlock 场景下并发竞速 P2P 与 BLE：
    /// 任一方返回 Connected 时立即取消另一方并返回 Connected，避免慢链路拖慢解锁；
    /// 否则等待双方结束并用 <see cref="Combine"/> 合并结果。
    /// </summary>
    public static async Task<HybridRaceResult> RaceFastUnlockAsync(
        Func<CancellationToken, Task<LinkStatus>> readP2p,
        Func<CancellationToken, Task<LinkStatus>> readBle,
        CancellationToken ct,
        int cancelDrainMs = 50)
    {
        ArgumentNullException.ThrowIfNull(readP2p);
        ArgumentNullException.ThrowIfNull(readBle);

        var p2pCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<LinkStatus> p2pTask;
        try
        {
            p2pTask = readP2p(p2pCts.Token);
        }
        catch
        {
            p2pCts.Dispose();
            throw;
        }

        if (p2pTask.IsCompletedSuccessfully && p2pTask.Result == LinkStatus.Connected)
        {
            p2pCts.Dispose();
            return new HybridRaceResult(LinkStatus.Connected, BleUsed: false, null, null);
        }

        var bleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<LinkStatus> bleTask;
        try
        {
            bleTask = readBle(bleCts.Token);
        }
        catch
        {
            bleCts.Dispose();
            _ = await CancelAndDrainAsync(p2pTask, p2pCts, cancelDrainMs, ct).ConfigureAwait(false);
            throw;
        }

        var first = await Task.WhenAny(p2pTask, bleTask).ConfigureAwait(false);
        if (ReferenceEquals(first, p2pTask))
        {
            LinkStatus p2pSt;
            try
            {
                p2pSt = await p2pTask.ConfigureAwait(false);
            }
            catch
            {
                p2pCts.Dispose();
                _ = await CancelAndDrainAsync(bleTask, bleCts, cancelDrainMs, ct).ConfigureAwait(false);
                throw;
            }
            p2pCts.Dispose();

            if (p2pSt == LinkStatus.Connected)
            {
                var drainingBle = await CancelAndDrainAsync(bleTask, bleCts, cancelDrainMs, ct).ConfigureAwait(false);
                return new HybridRaceResult(LinkStatus.Connected, BleUsed: false, null, drainingBle);
            }

            LinkStatus bleSt;
            try
            {
                bleSt = await bleTask.ConfigureAwait(false);
            }
            finally
            {
                bleCts.Dispose();
            }
            return new HybridRaceResult(Combine(p2pSt, bleSt, requireNearBle: false), BleUsed: true, null, null);
        }
        else
        {
            LinkStatus bleSt;
            try
            {
                bleSt = await bleTask.ConfigureAwait(false);
            }
            catch
            {
                bleCts.Dispose();
                _ = await CancelAndDrainAsync(p2pTask, p2pCts, cancelDrainMs, ct).ConfigureAwait(false);
                throw;
            }
            bleCts.Dispose();

            if (bleSt == LinkStatus.Connected)
            {
                var drainingP2p = await CancelAndDrainAsync(p2pTask, p2pCts, cancelDrainMs, ct).ConfigureAwait(false);
                return new HybridRaceResult(LinkStatus.Connected, BleUsed: true, drainingP2p, null);
            }

            LinkStatus p2pSt;
            try
            {
                p2pSt = await p2pTask.ConfigureAwait(false);
            }
            finally
            {
                p2pCts.Dispose();
            }
            return new HybridRaceResult(Combine(p2pSt, bleSt, requireNearBle: false), BleUsed: true, null, null);
        }
    }

    static async Task<Task?> CancelAndDrainAsync(
        Task loserTask,
        CancellationTokenSource loserCts,
        int drainMs,
        CancellationToken outerCt)
    {
        try { loserCts.Cancel(); } catch { }
        if (!loserTask.IsCompleted && drainMs > 0)
        {
            try
            {
                await Task.WhenAny(loserTask, Task.Delay(drainMs, outerCt)).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (outerCt.IsCancellationRequested)
            {
            }
        }

        if (loserTask.IsCompleted)
        {
            try { await loserTask.ConfigureAwait(false); } catch { }
            loserCts.Dispose();
            return null;
        }

        return ObserveAndDisposeAsync(loserTask, loserCts);

        static async Task ObserveAndDisposeAsync(Task task, CancellationTokenSource cts)
        {
            try { await task.ConfigureAwait(false); }
            catch { }
            finally { cts.Dispose(); }
        }
    }
}
