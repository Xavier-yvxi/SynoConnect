namespace BtProximity.Core;

/// <summary>One grant per confirmed return or explicit phone request. Caller serializes access.</summary>
public sealed class UnlockGate
{
    readonly PresenceStateMachine _physical;
    bool _away;
    long? _automaticUntil;
    long? _phoneUntil;

    public UnlockGate(PresenceOptions options) => _physical = new(options);

    public void Observe(DateTimeOffset now, LinkStatus link, bool locked, long tick)
    {
        var previous = _physical.State;
        _physical.OnLinkStatus(now, link);
        if (_physical.State == PresenceState.Away) _away = true;
        if (link != LinkStatus.Connected) _automaticUntil = null;
        if (!locked) Cancel();
        if (previous != PresenceState.Present && _physical.State == PresenceState.Present)
        {
            if (locked && _away) _automaticUntil = tick + 10000;
            _away = false;
        }
    }

    public bool DepartureConfirmed => _away;
    public bool PendingAutomatic(long tick) => tick < _automaticUntil;
    public bool PendingPhone(long tick) => tick < _phoneUntil;

    public void RequestPhone(long tick, long durationMs)
    {
        _automaticUntil = null;
        _phoneUntil = tick + durationMs;
    }

    public void Cancel() => _automaticUntil = _phoneUntil = null;

    public bool TryConsume(bool locked, bool automaticAllowed, long tick)
    {
        if (!locked) { Cancel(); return false; }
        if (!(tick < _phoneUntil || (automaticAllowed && tick < _automaticUntil))) return false;
        Cancel();
        return true;
    }
}
