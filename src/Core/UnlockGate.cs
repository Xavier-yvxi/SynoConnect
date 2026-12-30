namespace BtProximity.Core;

/// <summary>One grant per confirmed return or explicit phone request. Caller serializes access.</summary>
public sealed class UnlockGate
{
    readonly PresenceStateMachine _physical;
    bool _away;
    long? _automaticUntil;
    long? _phoneUntil;
    Guid _grantId;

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
            if (locked && _away)
            {
                _automaticUntil = tick + 10000;
                _grantId = Guid.NewGuid();
            }
            _away = false;
        }
    }

    public void ResetObservation()
    {
        _physical.OnLinkStatus(DateTimeOffset.UtcNow, LinkStatus.Unavailable);
        _away = false;
        _automaticUntil = null;
    }

    public bool DepartureConfirmed => _away;
    public bool PendingAutomatic(long tick) => tick < _automaticUntil;
    public bool PendingPhone(long tick) => tick < _phoneUntil;

    public void RequestPhone(long tick, long durationMs)
    {
        _automaticUntil = null;
        _phoneUntil = tick + durationMs;
        _grantId = Guid.NewGuid();
    }

    public void Cancel() => _automaticUntil = _phoneUntil = null;

    public Guid? PendingDelivery(bool locked, bool automaticAllowed, long tick)
    {
        if (!locked)
        {
            Cancel();
            return null;
        }
        return PendingPhone(tick) || (automaticAllowed && PendingAutomatic(tick)) ? _grantId : null;
    }

    public void CompleteDelivery(Guid id)
    {
        if (_grantId == id) Cancel();
    }

    public bool TryConsume(bool locked, bool automaticAllowed, long tick)
    {
        if (PendingDelivery(locked, automaticAllowed, tick) is not { } id) return false;
        CompleteDelivery(id);
        return true;
    }
}
