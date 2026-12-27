namespace BtProximity.Core;

/// <summary>
/// 存在状态机。不依赖系统时钟与 Windows API:所有时间由调用方传入,便于测试与回放。
/// 线程不安全,调用方需串行化。
/// </summary>
public sealed class PresenceStateMachine
{
    private readonly PresenceOptions _opt;
    private LinkStatus? _raw;
    private DateTimeOffset _rawSince;
    private DateTimeOffset _lastTime = DateTimeOffset.MinValue;
    private bool _hasLastTime;

    public PresenceState State { get; private set; } = PresenceState.Unknown;
    public event Action<PresenceChange>? StateChanged;

    public PresenceStateMachine(PresenceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _opt = options;
    }

    /// <summary>上报链路状态。相同状态重复上报不会重置计时。</summary>
    public void OnLinkStatus(DateTimeOffset now, LinkStatus status)
    {
        AdvanceClock(now);

        if (_raw != status)
        {
            _raw = status;
            _rawSince = now;
        }

        // 适配器禁用/睡眠唤醒等无法判断的情况:不确定,既不锁也不解锁
        if (status == LinkStatus.Unavailable) Set(PresenceState.Unknown, now);
        else Evaluate(now);
    }

    /// <summary>周期性调用(如每秒一次),用于触发基于时长的转换。</summary>
    public void Tick(DateTimeOffset now)
    {
        AdvanceClock(now);
        Evaluate(now);
    }

    private void AdvanceClock(DateTimeOffset now)
    {
        if (_hasLastTime && now < _lastTime)
        {
            // 时钟回跳(如 NTP 校时或手动修改系统时间):平移 _rawSince 以保留已累计持续时长,避免状态机在时钟追上前无限期冻结。
            if (_raw is not null)
            {
                var alreadyElapsed = _lastTime > _rawSince ? _lastTime - _rawSince : TimeSpan.Zero;
                var maxBack = now - DateTimeOffset.MinValue;
                _rawSince = maxBack >= alreadyElapsed ? now - alreadyElapsed : DateTimeOffset.MinValue;
            }
            _lastTime = now;
            return;
        }

        _lastTime = now;
        _hasLastTime = true;
    }

    private void Evaluate(DateTimeOffset now)
    {
        if (_raw is null) return;

        var awayAfter = _opt.AwayAfterSeconds;
        var presentAfter = _opt.PresentAfterSeconds;
        var elapsed = (now - _rawSince).TotalSeconds;
        switch (_raw)
        {
            case LinkStatus.Disconnected when double.IsFinite(awayAfter) && awayAfter >= 0 && elapsed >= awayAfter:
                Set(PresenceState.Away, now);
                break;
            case LinkStatus.Connected when double.IsFinite(presentAfter) && presentAfter >= 0 && elapsed >= presentAfter:
                Set(PresenceState.Present, now);
                break;
        }
    }

    private void Set(PresenceState next, DateTimeOffset at)
    {
        if (next == State) return;
        var change = new PresenceChange(State, next, at);
        State = next;
        StateChanged?.Invoke(change);
    }
}
