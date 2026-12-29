namespace BtProximity.Core;

/// <summary>Only selects where to send the next challenge. Never grants presence.</summary>
public sealed class ReturnRecovery
{
    int _failures;
    public bool NeedsDiscovery => _failures >= 2;
    public void Failed() => _failures = Math.Min(2, _failures + 1);
    public void Reset() => _failures = 0;

    public static LinkStatus ForUnlock(LinkStatus link, bool rejected)
        => link == LinkStatus.Disconnected && rejected ? LinkStatus.Unavailable : link;
}
