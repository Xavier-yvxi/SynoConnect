using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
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
    string? Error, bool Preview = false);

public static class GitHubUpdateService
{
    public const string CurrentVersion = "0.7.02.5";
    public const string DisplayVersion = "0.7.02 Beta 5";
    public const bool IsCurrentPreRelease = true;
    const string GitHubReleasesApi = "https://api.github.com/repos/Xavier-yvxi/SynoConnect/releases?per_page=100";
    const string GiteeReleasesApi = "https://gitee.com/api/v5/repos/yzsnp/SynoConnect/releases?page=1&per_page=100&direction=desc";
    const string GitHubDownloadPrefix = "https://github.com/Xavier-yvxi/SynoConnect/releases/download/";
    const string GiteeDownloadPrefix = "https://gitee.com/yzsnp/SynoConnect/releases/download/";

    static readonly HttpClient Http = CreateClient();

    static bool IsChinaEnvironment()
    {
        try
        {
            if (string.Equals(RegionInfo.CurrentRegion.TwoLetterISORegionName, "CN", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        catch { }
        var tz = TimeZoneInfo.Local.Id;
        if (string.Equals(tz, "China Standard Time", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(tz, "Asia/Shanghai", StringComparison.OrdinalIgnoreCase))
            return true;
        return CultureInfo.CurrentCulture.Name.EndsWith("-CN", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsAllowedDownloadUrl(string? url) =>
        !string.IsNullOrWhiteSpace(url) &&
        (url.StartsWith(GitHubDownloadPrefix, StringComparison.Ordinal) ||
         url.StartsWith(GiteeDownloadPrefix, StringComparison.Ordinal));

    static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SynoConnect", CurrentVersion));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return client;
    }

    public static Task<GitHubUpdateInfo> CheckForUpdateAsync(CancellationToken ct = default) =>
        CheckForUpdateAsync(includeBeta: IsCurrentPreRelease, ct);

    public static async Task<GitHubUpdateInfo> CheckForUpdateAsync(bool includeBeta, CancellationToken ct = default)
    {
        var gh = CheckGitHubAsync(includeBeta, ct);
        var cn = CheckGiteeAsync(includeBeta, ct);
        var results = await Task.WhenAll(IsChinaEnvironment() ? new[] { cn, gh } : new[] { gh, cn }).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        var candidates = results.Where(x => x.Ok && x.HasUpdate)
            .OrderByDescending(x => ReleaseNotes.Rank(x.LatestVersion, x.Preview)).ToArray();
        foreach (var x in candidates)
        {
            if (IsAllowedDownloadUrl(x.DownloadUrl) && x.ExpectedSha256 is { Length: 64 } sha && sha.All(Uri.IsHexDigit))
                return x;
        }
        if (candidates.Length != 0)
            return candidates[0] with { Ok = false, HasUpdate = false, Error = "未找到带有效 SHA-256 的安装包" };
        var failure = results.FirstOrDefault(x => x.HasUpdate || x.Error == "没有可验证的更新包");
        return failure ?? results.FirstOrDefault(x => x.Ok) ?? results[0];
    }

    static IEnumerable<JsonElement> SelectReleases(JsonElement root, bool includeBeta)
    {
        var releases = root.ValueKind == JsonValueKind.Array ? root.EnumerateArray().ToArray() : new[] { root };
        return releases.Where(x => x.ValueKind == JsonValueKind.Object &&
                !(x.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True) &&
                x.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array &&
                assets.EnumerateArray().Any(a => a.TryGetProperty("name", out var name) &&
                    name.GetString() is string file && file.StartsWith("SynoConnect-", StringComparison.OrdinalIgnoreCase) &&
                    file.EndsWith(".msi", StringComparison.OrdinalIgnoreCase)))
            .Select(x => (Row: x, Rank: ReleaseNotes.Rank(
                x.TryGetProperty("tag_name", out var tag) ? tag.GetString() : null,
                x.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True)))
            .Where(x => x.Rank.HasValue && (includeBeta || x.Rank.Value.Stable == 1))
            .OrderByDescending(x => x.Rank).Select(x => x.Row);
    }

    static async Task<GitHubUpdateInfo> CheckGiteeAsync(bool includeBeta, CancellationToken ct)
    {
        try
        {
            using var giteeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            giteeCts.CancelAfter(TimeSpan.FromSeconds(8));
            var apiUrl = GiteeReleasesApi;
            using var resp = await Http.GetAsync(apiUrl, giteeCts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, $"Gitee HTTP {(int)resp.StatusCode}");

            var json = await resp.Content.ReadAsStringAsync(giteeCts.Token).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            GitHubUpdateInfo? firstCandidate = null;
            foreach (var candidate in SelectReleases(doc.RootElement, includeBeta))
            {
                var result = await ReadCandidateAsync(candidate).ConfigureAwait(false);
                if (result.Ok && result.HasUpdate && IsAllowedDownloadUrl(result.DownloadUrl) &&
                    result.ExpectedSha256 is { Length: 64 } hash && hash.All(Uri.IsHexDigit))
                    return result;
                if (firstCandidate is null || (!firstCandidate.HasUpdate && result.HasUpdate)) firstCandidate = result;
            }
            return firstCandidate is { HasUpdate: false } ? firstCandidate :
                new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, "没有可验证的更新包");

            async Task<GitHubUpdateInfo> ReadCandidateAsync(JsonElement root)
            {
                var tag = root.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? "").Trim() : "";
                var cleanTag = tag.TrimStart('v', 'V');
                if (string.IsNullOrWhiteSpace(cleanTag))
                    return new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, "Gitee 版本号无效");
                var isPre = root.TryGetProperty("prerelease", out var giteePreEl) && giteePreEl.ValueKind == JsonValueKind.True;
                var notes = root.TryGetProperty("body", out var bodyEl) ? bodyEl.GetString() : null;
                var htmlUrl = $"https://gitee.com/yzsnp/SynoConnect/releases/tag/{Uri.EscapeDataString(tag)}";

                string? assetName = null;
                string? downloadUrl = null;
                string? shaSumsUrl = null;
                if (root.TryGetProperty("assets", out var assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
                {
                    var preferredSuffix = AppLoc.IsEnglish ? "-en-US.msi" : "-zh-CN.msi";
                    int bestRank = -1;
                    foreach (var a in assetsEl.EnumerateArray())
                    {
                        var name = a.TryGetProperty("name", out var nEl) ? nEl.GetString() : null;
                        var url = a.TryGetProperty("browser_download_url", out var uEl) ? uEl.GetString() : null;
                        if (string.IsNullOrWhiteSpace(name) || !IsAllowedDownloadUrl(url)) continue;

                        if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) && IsAllowedDownloadUrl(url))
                        {
                            shaSumsUrl = url;
                            continue;
                        }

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

                        if (rank > bestRank && IsAllowedDownloadUrl(url))
                        {
                            bestRank = rank;
                            assetName = name;
                            downloadUrl = url;
                        }
                    }
                }

                string? expectedSha256 = null;
                if (!string.IsNullOrWhiteSpace(assetName) && !string.IsNullOrWhiteSpace(shaSumsUrl))
                {
                    try
                    {
                        var sumsText = await Http.GetStringAsync(shaSumsUrl, giteeCts.Token).ConfigureAwait(false);
                        var m = Regex.Match(sumsText, $@"([0-9a-fA-F]{{64}})\s+\*?{Regex.Escape(assetName)}\b");
                        if (m.Success) expectedSha256 = m.Groups[1].Value.ToLowerInvariant();
                    }
                    catch { }
                }

                bool hasUpdate = IsNewerVersion(cleanTag, CurrentVersion, isPre);
                if (hasUpdate && string.IsNullOrWhiteSpace(expectedSha256))
                    return new GitHubUpdateInfo(false, true, CurrentVersion, cleanTag, null, assetName, null, null, htmlUrl, "Gitee 缺少 SHA-256 校验文件", isPre);
                if (hasUpdate && string.IsNullOrWhiteSpace(notes))
                    notes = await ReadTaggedNotesAsync(tag, cleanTag, ct).ConfigureAwait(false);
                return new GitHubUpdateInfo(true, hasUpdate, CurrentVersion, cleanTag, notes, assetName, downloadUrl, expectedSha256, htmlUrl, null, isPre);
            }
        }
        catch (Exception ex)
        {
            return new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, $"Gitee: {ex.Message}");
        }
    }

    static async Task<GitHubUpdateInfo> CheckGitHubAsync(bool includeBeta, CancellationToken ct)
    {
        try
        {
            var apiUrl = GitHubReleasesApi;
            using var resp = await Http.GetAsync(apiUrl, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                // GitHub REST API 限流 (403/429) 时，通过网页 /releases/latest 跳转兜底读取最新版本号
                if (!includeBeta && (int)resp.StatusCode is 403 or 429)
                {
                    var fallback = await CheckViaWebRedirectAsync(ct).ConfigureAwait(false);
                    if (fallback is not null) return fallback;
                }
                return new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, $"HTTP {(int)resp.StatusCode}");
            }

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            GitHubUpdateInfo? firstCandidate = null;
            foreach (var candidate in SelectReleases(doc.RootElement, includeBeta))
            {
                var result = await ReadCandidateAsync(candidate).ConfigureAwait(false);
                if (result.Ok && result.HasUpdate && IsAllowedDownloadUrl(result.DownloadUrl) &&
                    result.ExpectedSha256 is { Length: 64 } hash && hash.All(Uri.IsHexDigit))
                    return result;
                if (firstCandidate is null || (!firstCandidate.HasUpdate && result.HasUpdate)) firstCandidate = result;
            }
            return firstCandidate is { HasUpdate: false } ? firstCandidate :
                new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, "没有可验证的更新包");

            async Task<GitHubUpdateInfo> ReadCandidateAsync(JsonElement root)
            {
                var tag = root.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? "").Trim() : "";
                var cleanTag = tag.TrimStart('v', 'V');
                var isPre = root.TryGetProperty("prerelease", out var ghPreEl) && ghPreEl.ValueKind == JsonValueKind.True;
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
                        if (string.IsNullOrWhiteSpace(name) || !IsAllowedDownloadUrl(url)) continue;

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

                bool hasUpdate = IsNewerVersion(cleanTag, CurrentVersion, isPre);
                if (hasUpdate && string.IsNullOrWhiteSpace(notes))
                    notes = await ReadTaggedNotesAsync(tag, cleanTag, ct).ConfigureAwait(false);
                return new GitHubUpdateInfo(true, hasUpdate, CurrentVersion, cleanTag, notes, assetName, downloadUrl, expectedSha256, htmlUrl, null, isPre);
            }
        }
        catch (Exception ex)
        {
            return new GitHubUpdateInfo(false, false, CurrentVersion, CurrentVersion, null, null, null, null, null, ex.Message);
        }
    }

    static async Task<string?> ReadTaggedNotesAsync(string tag, string version, CancellationToken ct)
    {
        var urls = IsChinaEnvironment()
            ? new[]
            {
                $"https://gitee.com/yzsnp/SynoConnect/raw/{Uri.EscapeDataString(tag)}/CHANGELOG.md",
                $"https://raw.githubusercontent.com/Xavier-yvxi/SynoConnect/refs/tags/{Uri.EscapeDataString(tag)}/CHANGELOG.md",
            }
            : new[]
            {
                $"https://raw.githubusercontent.com/Xavier-yvxi/SynoConnect/refs/tags/{Uri.EscapeDataString(tag)}/CHANGELOG.md",
                $"https://gitee.com/yzsnp/SynoConnect/raw/{Uri.EscapeDataString(tag)}/CHANGELOG.md",
            };

        foreach (var url in urls)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(4));
            try
            {
                var markdown = await Http.GetStringAsync(url, timeout.Token).ConfigureAwait(false);
                var parsed = ReleaseNotes.FromChangelog(markdown, version);
                if (!string.IsNullOrWhiteSpace(parsed)) return parsed;
            }
            catch (HttpRequestException) { }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        }
        return null;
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
            bool hasUpdate = ReleaseNotes.Rank(cleanTag, false) is { Stable: 1 } && IsNewerVersion(cleanTag, CurrentVersion);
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
        if (!IsAllowedDownloadUrl(url))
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

    static bool IsNewerVersion(string candidate, string current, bool candidateIsPreRelease = false) =>
        ReleaseNotes.ShouldOfferUpdate(candidate, candidateIsPreRelease, current, IsCurrentPreRelease);
}
