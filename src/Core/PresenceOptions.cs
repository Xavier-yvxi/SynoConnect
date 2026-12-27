using System.Text.Json;

namespace BtProximity.Core;

public sealed class PresenceOptions
{
    /// <summary>断开持续多少秒判定为离开(建议 10–30)。</summary>
    public double AwayAfterSeconds { get; set; } = 15;
    /// <summary>连接持续多少秒判定为靠近(建议 2–5)。</summary>
    public double PresentAfterSeconds { get; set; } = 3;

    public void Validate()
    {
        if (!double.IsFinite(AwayAfterSeconds) || AwayAfterSeconds < 0)
            throw new ArgumentException("AwayAfterSeconds 必须为有限非负数", nameof(AwayAfterSeconds));
        if (!double.IsFinite(PresentAfterSeconds) || PresentAfterSeconds < 0)
            throw new ArgumentException("PresentAfterSeconds 必须为有限非负数", nameof(PresentAfterSeconds));
    }

    public static PresenceOptions FromJson(string json)
    {
        var o = JsonSerializer.Deserialize<PresenceOptions>(json,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? new PresenceOptions();
        o.Validate();
        return o;
    }
}
