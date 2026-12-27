using System.Text.Json;

namespace BtProximity.Protocol;

public sealed record RevokedPcRecord(string PcIdBase64, string MachineName, DateTimeOffset RevokedAtUtc);

/// <summary>
/// 记录电脑端已解绑/吊销的旧 pcId（不含任何密钥），供 BLE 靠近时向旧手机推送解绑提醒。
/// </summary>
public static class RevokedPcIdStore
{
    static readonly string StorePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "BtProximity", "revoked_pcids.json");

    static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };

    public static List<RevokedPcRecord> LoadRecent()
    {
        try
        {
            if (!File.Exists(StorePath)) return [];
            var raw = File.ReadAllText(StorePath);
            var list = JsonSerializer.Deserialize<List<RevokedPcRecord>>(raw, JsonOpts) ?? [];
            var cutoff = DateTimeOffset.UtcNow.AddDays(-30);
            return list.Where(r => !string.IsNullOrWhiteSpace(r.PcIdBase64) && r.RevokedAtUtc >= cutoff).Take(8).ToList();
        }
        catch { return []; }
    }

    public static void RecordRevoked(byte[] pcId, string? machineName = null)
    {
        if (pcId is null || pcId.Length != ChallengeProtocol.PcIdLen) return;
        try
        {
            var b64 = Convert.ToBase64String(pcId);
            var name = string.IsNullOrWhiteSpace(machineName) ? Environment.MachineName : machineName.Trim();
            var list = LoadRecent();
            list.RemoveAll(r => string.Equals(r.PcIdBase64, b64, StringComparison.Ordinal));
            list.Insert(0, new RevokedPcRecord(b64, name, DateTimeOffset.UtcNow));
            if (list.Count > 8) list = list.Take(8).ToList();
            var bytes = System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(list, JsonOpts));
            ProtectedFileStorage.WriteAllBytes(StorePath, bytes, restrictAcl: false);
        }
        catch { }
    }

    public static void ClearIfMatches(byte[] pcId)
    {
        if (pcId is null || pcId.Length != ChallengeProtocol.PcIdLen) return;
        try
        {
            var b64 = Convert.ToBase64String(pcId);
            var list = LoadRecent();
            if (list.RemoveAll(r => string.Equals(r.PcIdBase64, b64, StringComparison.Ordinal)) > 0)
            {
                var bytes = System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(list, JsonOpts));
                ProtectedFileStorage.WriteAllBytes(StorePath, bytes, restrictAcl: false);
            }
        }
        catch { }
    }
}
