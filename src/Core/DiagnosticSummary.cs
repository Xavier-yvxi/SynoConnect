namespace BtProximity.Core;

public static class DiagnosticSummary
{
    // Only emit fixed categories and counts. Log lines can contain arbitrary user data.
    public static string RecentEvents(IEnumerable<string> lines)
    {
        var recent = lines.Take(30).ToArray();
        int Count(string keyword) => recent.Count(line => line.Contains(keyword, StringComparison.OrdinalIgnoreCase));
        return $"最近 {recent.Length} 条日志（仅统计）\n状态变化={Count("状态:")}，认证={Count("认证")}，" +
               $"超时={Count("超时")}，失败={Count("失败")}，异常={Count("异常")}";
    }

    public static string Source(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "classic" => "classic", "ble" => "ble", "p2p" => "p2p", "hybrid" => "hybrid", "auto" => "auto", _ => "unknown"
    };
}
