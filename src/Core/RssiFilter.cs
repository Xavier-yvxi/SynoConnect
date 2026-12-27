namespace BtProximity.Core;

public enum ProximityZone { Unknown, Near, Far }

public sealed class RssiOptions
{
    /// <summary>指数平滑系数 (0,1],越小越平滑。</summary>
    public double Alpha { get; set; } = 0.3;
    /// <summary>平滑值 >= 此值进入 Near(dBm,例如 -65)。</summary>
    public double NearThreshold { get; set; } = -65;
    /// <summary>平滑值 <= 此值进入 Far(例如 -80)。必须 < NearThreshold,中间为迟滞区。</summary>
    public double FarThreshold { get; set; } = -80;

    public void Validate()
    {
        if (!double.IsFinite(Alpha) || Alpha <= 0 || Alpha > 1)
            throw new ArgumentException("Alpha 必须在 (0,1]", nameof(Alpha));
        if (!double.IsFinite(NearThreshold))
            throw new ArgumentException("NearThreshold 必须为有限数", nameof(NearThreshold));
        if (!double.IsFinite(FarThreshold))
            throw new ArgumentException("FarThreshold 必须为有限数", nameof(FarThreshold));
        if (FarThreshold >= NearThreshold)
            throw new ArgumentException("FarThreshold 必须小于 NearThreshold");
    }
}

/// <summary>RSSI 指数平滑 + 迟滞。迟滞区内保持上一次区域不变,防止在门限附近抖动。</summary>
public sealed class RssiFilter
{
    readonly double _alpha;
    readonly double _nearThreshold;
    readonly double _farThreshold;
    double? _ema;
    public ProximityZone Zone { get; private set; } = ProximityZone.Unknown;
    public double? Smoothed => _ema;

    public RssiFilter(RssiOptions o)
    {
        ArgumentNullException.ThrowIfNull(o);
        o.Validate();
        _alpha = o.Alpha;
        _nearThreshold = o.NearThreshold;
        _farThreshold = o.FarThreshold;
    }

    public ProximityZone Add(double rssi)
    {
        if (!double.IsFinite(rssi))
            throw new ArgumentOutOfRangeException(nameof(rssi), "RSSI 必须为有限数");
        _ema = _ema is null ? rssi : _alpha * rssi + (1 - _alpha) * _ema.Value;
        if (_ema >= _nearThreshold) Zone = ProximityZone.Near;
        else if (_ema <= _farThreshold) Zone = ProximityZone.Far;
        return Zone;
    }

    /// <summary>连接断开或长时间无读数时调用,清空历史。</summary>
    public void Reset() { _ema = null; Zone = ProximityZone.Unknown; }
}
