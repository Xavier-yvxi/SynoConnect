namespace BtProximity.Core;

/// <summary>
/// Evaluates whether the PC should lock proactively before the link fully drops
/// (e.g. when BLE signal weakens below the far threshold while still connected).
/// </summary>
public static class PreDisconnectLock
{
    public const int DefaultRequiredWeakSamples = 2;

    public static bool ShouldTrigger(
        bool enabled,
        bool isPresent,
        bool lockEnabled,
        bool dryRun,
        bool keepAliveActive,
        bool lowBatteryPaused,
        bool alreadyLockedInSession,
        int? rssi,
        int farThreshold,
        ref int consecutiveWeakSamples,
        int requiredWeakSamples = DefaultRequiredWeakSamples)
    {
        if (!enabled || !isPresent || !lockEnabled || dryRun || keepAliveActive || lowBatteryPaused || alreadyLockedInSession)
        {
            if (!isPresent) consecutiveWeakSamples = 0;
            return false;
        }

        if (rssi is not int value || value > farThreshold)
        {
            consecutiveWeakSamples = 0;
            return false;
        }

        consecutiveWeakSamples++;
        if (consecutiveWeakSamples < Math.Max(1, requiredWeakSamples))
            return false;

        consecutiveWeakSamples = 0;
        return true;
    }
}
