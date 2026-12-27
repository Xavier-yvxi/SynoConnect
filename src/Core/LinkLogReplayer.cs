using System.Globalization;

namespace BtProximity.Core;

/// <summary>
/// 录制数据回放:每行 "时间 状态",时间为 ISO 8601,状态为 Connected/Disconnected/Unavailable;
/// 空行与 # 开头的行忽略。回放时每秒 Tick 一次,用于离线调参。
/// </summary>
public static class LinkLogReplayer
{
    public static IReadOnlyList<(DateTimeOffset At, LinkStatus Status)> Parse(IEnumerable<string> lines)
    {
        var list = new List<(DateTimeOffset, LinkStatus)>();
        int n = 0;
        foreach (var raw in lines)
        {
            n++;
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2
                || !DateTimeOffset.TryParse(parts[0], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
                || !Enum.TryParse<LinkStatus>(parts[1], true, out var st)
                || !Enum.IsDefined(st))
                throw new FormatException($"第 {n} 行格式错误: {raw}");
            list.Add((at, st));
        }
        return list;
    }

    public static IReadOnlyList<PresenceChange> Replay(
        IReadOnlyList<(DateTimeOffset At, LinkStatus Status)> events, PresenceOptions options, DateTimeOffset? endAt = null)
    {
        var m = new PresenceStateMachine(options);
        var changes = new List<PresenceChange>();
        m.StateChanged += changes.Add;
        if (events.Count == 0) return changes;

        var t = events[0].At;
        var end = endAt ?? events[^1].At.AddSeconds(Math.Max(options.AwayAfterSeconds, options.PresentAfterSeconds) + 1);
        int i = 0;
        while (t <= end)
        {
            while (i < events.Count && events[i].At <= t) { m.OnLinkStatus(events[i].At, events[i].Status); i++; }
            m.Tick(t);
            t = t.AddSeconds(1);
        }
        return changes;
    }
}
