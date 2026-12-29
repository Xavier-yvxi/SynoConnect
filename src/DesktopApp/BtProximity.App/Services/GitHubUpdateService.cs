using System.Diagnostics;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using BtProximity.Core;

namespace BtProximity.App;

public sealed record GitHubUpdateInfo(
    bool Ok,
    bool HasUpdate,
    string CurrentVersion,
    string LatestVersion,
    string? Notes,
    string? AssetName,
    string? DownloadUrl,
    string? ExpectedSha256,
    string? HtmlUrl,
    string? Error);

public static class GitHubUpdateService
{
    public const string CurrentVersion = "0.7.02";
    const string LatestReleaseApi = "https://api.github.com/repos/Xavier-yvxi/SynoConnect/releases/latest";

    static readonly HttpClient Http = CreateClient();

    static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SynoConnect", CurrentVersion));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return client;
    }

    public static async Task<GitHubUpdateInfo> CheckForUpdateAsync(CancellationToken ct = default)
    {
        try
        {
            using var resp = await Http.GetAsync(LatestReleaseApi, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                // GitHub REST API 限流 (403/429) 时，通过网页 /releases/latest 跳转兜底读取最新版本号
                if ((int)resp.StatusCode is 403 or 429)
                {
                    var fallback = await CheckViaWebRedirectAsync(ct).ConfigureAwait(false);
                    if (fallback is not null) return fallback;
                }
                return new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, $"HTTP {(int)resp.StatusCode}");
            }

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            var tag = root.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? "").Trim() : "";
            var cleanTag = tag.TrimStart('v', 'V');
            var notes = root.TryGetProperty("body", out var bodyEl) ? bodyEl.GetString() : null;
            var htmlUrl = root.TryGetProperty("html_url", out var htmlEl) ? htmlEl.GetString() : null;

            string? assetName = null;
            string? downloadUrl = null;
            string? expectedSha256 = null;
            if (root.TryGetProperty("assets", out var assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
            {
                var preferredSuffix = AppLoc.IsEnglish ? "-en-US.msi" : "-zh-CN.msi";
                int bestRank = -1;
                foreach (var a in assetsEl.EnumerateArray())
                {
                    var name = a.TryGetProperty("name", out var nEl) ? nEl.GetString() : null;
                    var url = a.TryGetProperty("browser_download_url", out var uEl) ? uEl.GetString() : null;
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(url)) continue;

                    int rank = -1;
                    if (name.StartsWith("SynoConnect-", StringComparison.OrdinalIgnoreCase) &&
                        name.EndsWith(preferredSuffix, StringComparison.OrdinalIgnoreCase))
                        rank = 3;
                    else if (name.StartsWith("SynoConnect-", StringComparison.OrdinalIgnoreCase) &&
                             name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                        rank = 2;
                    else if (name.StartsWith("SynoConnect-Setup-", StringComparison.OrdinalIgnoreCase) &&
                             name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        rank = 1;

                    if (rank > bestRank)
                    {
                        bestRank = rank;
                        assetName = name;
                        downloadUrl = url;
                        expectedSha256 = null;
                        if (a.TryGetProperty("digest", out var dEl))
                        {
                            var dig = dEl.GetString()?.Trim();
                            if (!string.IsNullOrWhiteSpace(dig) && dig.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                                expectedSha256 = dig[7..].Trim();
                        }
                    }
                }
            }

            bool hasUpdate = IsNewerVersion(cleanTag, CurrentVersion);
            if (hasUpdate && string.IsNullOrWhiteSpace(notes))
                notes = await ReadTaggedNotesAsync(tag, cleanTag, ct).ConfigureAwait(false);
            return new GitHubUpdateInfo(true, hasUpdate, CurrentVersion, cleanTag, notes, assetName, downloadUrl, expectedSha256, htmlUrl, null);
        }
        catch (Exception ex)
        {
            return new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, ex.Message);
        }
    }

    static async Task<string?> ReadTaggedNotesAsync(string tag, string version, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(4));
        try
        {
            var url = $"https://raw.githubusercontent.com/Xavier-yvxi/SynoConnect/refs/tags/{Uri.EscapeDataString(tag)}/CHANGELOG.md";
            var markdown = await Http.GetStringAsync(url, timeout.Token).ConfigureAwait(false);
            return ReleaseNotes.FromChangelog(markdown, version);
        }
        catch (HttpRequestException) { return null; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
    }

    static async Task<GitHubUpdateInfo?> CheckViaWebRedirectAsync(CancellationToken ct)
    {
        try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false };
            using var webClient = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            webClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SynoConnect", CurrentVersion));
            using var resp = await webClient.GetAsync("https://github.com/Xavier-yvxi/SynoConnect/releases/latest", ct).ConfigureAwait(false);
            var loc = resp.Headers.Location?.ToString();
            if (string.IsNullOrWhiteSpace(loc)) return null;
            var marker = "/releases/tag/";
            var idx = loc.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return null;
            var tag = loc[(idx + marker.Length)..].Trim().Trim('/');
            var cleanTag = tag.TrimStart('v', 'V');
            var langSuffix = AppLoc.IsEnglish ? "en-US" : "zh-CN";
            var msiName = $"SynoConnect-{cleanTag}-{langSuffix}.msi";
            var dlUrl = $"https://github.com/Xavier-yvxi/SynoConnect/releases/download/{tag}/{msiName}";
            string? expectedSha = null;
            try
            {
                using var assetsResp = await webClient.GetAsync($"https://github.com/Xavier-yvxi/SynoConnect/releases/expanded_assets/{Uri.EscapeDataString(tag)}", ct).ConfigureAwait(false);
                if (assetsResp.IsSuccessStatusCode)
                {
                    var html = await assetsResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    var m = System.Text.RegularExpressions.Regex.Match(
                        html,
                        System.Text.RegularExpressions.Regex.Escape(msiName) + @"[\s\S]{0,600}?sha256:([0-9a-fA-F]{64})");
                    if (m.Success) expectedSha = m.Groups[1].Value.ToLowerInvariant();
                }
            }
            catch { }
            if (string.IsNullOrWhiteSpace(expectedSha))
                return new GitHubUpdateInfo(false, false, CurrentVersion, cleanTag, null, msiName, null, null, loc, "无法获取安装包 SHA-256 校验摘要");
            bool hasUpdate = IsNewerVersion(cleanTag, CurrentVersion);
            var notes = hasUpdate ? await ReadTaggedNotesAsync(tag, cleanTag, ct).ConfigureAwait(false) : null;
            return new GitHubUpdateInfo(true, hasUpdate, CurrentVersion, cleanTag, notes, msiName, dlUrl, expectedSha, loc, null);
        }
        catch
        {
            return null;
        }
    }

    public static async Task<string> DownloadInstallerAsync(
        string url,
        string fileName,
        string? expectedSha256 = null,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        var expected = expectedSha256?.Trim();
        if (expected is not { Length: 64 } || !expected.All(Uri.IsHexDigit))
            throw new InvalidDataException("Missing or invalid SHA-256 digest");
        if (!url.StartsWith("https://github.com/Xavier-yvxi/SynoConnect/releases/download/", StringComparison.Ordinal))
            throw new InvalidDataException("Unexpected update source");

        var safeName = Path.GetFileName(fileName);
        var destPath = Path.Combine(Path.GetTempPath(), safeName);
        using var dlClient = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        dlClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SynoConnect", CurrentVersion));
        using var resp = await dlClient.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        var total = resp.Content.Headers.ContentLength ?? -1L;
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using (var dst = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
        {
            var buf = new byte[81920];
            long readTotal = 0;
            int n;
            while ((n = await src.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
            {
                hasher.AppendData(buf, 0, n);
                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                readTotal += n;
                if (total > 0) progress?.Report(Math.Clamp((double)readTotal / total, 0, 1));
            }
        }
        var actualHex = Convert.ToHexString(hasher.GetHashAndReset());
        if (!string.Equals(actualHex, expected, StringComparison.OrdinalIgnoreCase))
        {
            try { File.Delete(destPath); } catch { }
            throw new InvalidDataException("SHA256 checksum mismatch");
        }
        return destPath;
    }

    public static void LaunchInstaller(string exePath)
    {
        Process.Start(new ProcessStartInfo(exePath) { UseShellExecute = true });
    }

    static bool IsNewerVersion(string candidate, string current)
    {
        if (Version.TryParse(candidate, out var vCand) && Version.TryParse(current, out var vCur))
            return vCand > vCur;
        return !string.IsNullOrWhiteSpace(candidate) && !string.Equals(candidate, current, StringComparison.OrdinalIgnoreCase);
    }
}
