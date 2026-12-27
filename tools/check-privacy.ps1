param(
    [switch]$StagedOnly,
    [switch]$ScanCommits
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$repoRoot = (git rev-parse --show-toplevel 2>$null)
if (-not $repoRoot) {
    Write-Error "Not inside a Git repository."
    exit 1
}
$repoRoot = $repoRoot.Trim()
Push-Location $repoRoot

try {
    $violations = New-Object System.Collections.Generic.List[string]

    # 1. Verify Git author email does not leak local machine hostname or raw unconfigured identity
    $gitEmail = (git config user.email 2>$null)
    if ([string]::IsNullOrWhiteSpace($gitEmail)) {
        $violations.Add("[Git Identity] git user.email is not configured (configure a @users.noreply.github.com address).")
    } else {
        $gitEmail = $gitEmail.Trim()
        if ($env:COMPUTERNAME -and $gitEmail.IndexOf($env:COMPUTERNAME, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $violations.Add("[Git Identity] git user.email leaks local computer hostname: $gitEmail")
        }
        if ($env:BTP_ALLOW_CUSTOM_GIT_EMAIL -ne "1" -and $gitEmail -notmatch '@users\.noreply\.github\.com$') {
            $violations.Add("[Git Identity] git user.email '$gitEmail' is not a GitHub noreply address (@users.noreply.github.com). Set BTP_ALLOW_CUSTOM_GIT_EMAIL=1 to override.")
        }
    }

    # 2. Collect target file list (staged files for pre-commit, or all tracked files)
    if ($StagedOnly) {
        $rawFiles = git diff --cached --name-only --diff-filter=ACMR 2>$null
    } else {
        $rawFiles = git ls-files 2>$null
    }
    $files = @($rawFiles | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    # 3. Forbidden file extensions, filenames, and build/dump directories
    $forbiddenPathPatterns = @(
        @{ Name = "JVM Heap Dump (*.hprof)"; Regex = '\.hprof$' },
        @{ Name = "Debug Symbols (*.pdb)"; Regex = '\.pdb$' },
        @{ Name = "Signing Certificate/Keystore"; Regex = '\.(pfx|p12|jks|keystore|pem|key)$' },
        @{ Name = "Watch Package (*.rpk)"; Regex = '\.rpk$' },
        @{ Name = "Runtime Pairing/Credential Secret"; Regex = '(^|[/\\])(pairing|credentials|ipc)\.bin$' },
        @{ Name = "Local SDK/IDE User Config"; Regex = '(^|[/\\])(local\.properties|startup_crash\.log)$|\.csproj\.user$' },
        @{ Name = "Build/Publish Cache Directory"; Regex = '^(publish|wear-vela|node_modules)/|^src/RustCore/target/' }
    )

    foreach ($relPath in $files) {
        $norm = $relPath -replace '\\', '/'
        foreach ($fp in $forbiddenPathPatterns) {
            if ($norm -imatch $fp.Regex) {
                $violations.Add("[Forbidden File] $norm matches $($fp.Name)")
            }
        }
    }

    # 4. Content regex patterns (generic PII, local filesystem paths, hostnames, private keys, API tokens)
    $contentRules = @(
        @{ Name = "Windows User Profile Path"; Regex = '[A-Za-z]:(\\+|/+)[Uu]sers(\\|/)[A-Za-z0-9_.-]+' },
        @{ Name = "Unix User Home Path"; Regex = '(?<![A-Za-z0-9._-])/(Users|home)/[A-Za-z0-9_.-]+/' },
        @{ Name = "Local Drive Dev Path"; Regex = '[A-Za-z]:(\\+|/+)(Desktop|Documents|Downloads|Android|btp)(\\|/)' },
        @{ Name = "Local Drive Non-ASCII Path"; Regex = '[A-Za-z]:(\\+|/+)[^\x00-\x7F\r\n"''` ]+' },
        @{ Name = "Default Windows Hostname"; Regex = '\b(DESKTOP|LAPTOP|WIN)-[A-Z0-9]{4,}\b' },
        @{ Name = "PEM Private Key"; Regex = '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' },
        @{ Name = "GitHub Token"; Regex = '\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b' },
        @{ Name = "Cloud/API Secret Key"; Regex = '\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bsk-[A-Za-z0-9]{32,}\b' }
    )

    # Dynamic machine environment checks (never hardcoded in repo)
    if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Length -ge 3) {
        $escapedHost = [regex]::Escape($env:COMPUTERNAME)
        if ("SynoConnect".StartsWith($env:COMPUTERNAME, [System.StringComparison]::OrdinalIgnoreCase)) {
            $contentRules += @{ Name = "Current Machine Hostname (Domain/UNC/Host)"; Regex = "(?i)(\\\\$escapedHost\b|\b$escapedHost\\[A-Za-z0-9_.-]+|@$escapedHost\b)" }
        } else {
            $contentRules += @{ Name = "Current Machine Hostname"; Regex = "(?i)\b$escapedHost\b" }
        }
    }
    if ($env:USERNAME -and $env:USERNAME.Length -ge 3) {
        $escapedUser = [regex]::Escape($env:USERNAME)
        if ("SynoConnect".StartsWith($env:USERNAME, [System.StringComparison]::OrdinalIgnoreCase)) {
            $contentRules += @{ Name = "Current OS Username (Path/Account/Email)"; Regex = "(?i)([/\\]$escapedUser([/\\""'\s]|$)|\b$escapedUser@[A-Za-z0-9_.-]+|\b(user|username|account)\s*[:=]\s*[""']?$escapedUser\b)" }
        } else {
            $contentRules += @{ Name = "Current OS Username"; Regex = "(?i)\b$escapedUser\b" }
        }
    }

    # Optional machine-local denylist outside Git (%USERPROFILE%\.gemini\config\privacy-denylist.txt)
    $denylistLiterals = New-Object System.Collections.Generic.List[string]
    if ($env:USERPROFILE) {
        $denylistPath = Join-Path $env:USERPROFILE ".gemini\config\privacy-denylist.txt"
        if (Test-Path -LiteralPath $denylistPath) {
            foreach ($line in (Get-Content -LiteralPath $denylistPath -Encoding UTF8)) {
                $trimmed = $line.Trim()
                if ($trimmed.Length -ge 2 -and -not $trimmed.StartsWith("#")) {
                    $denylistLiterals.Add($trimmed)
                }
            }
        }
    }

    $binaryExtensions = @('.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.exe', '.dll', '.msi', '.apk', '.zip', '.jar', '.woff', '.woff2', '.ttf', '.otf')

    foreach ($relPath in $files) {
        $ext = [System.IO.Path]::GetExtension($relPath).ToLowerInvariant()
        if ($binaryExtensions -contains $ext) { continue }

        if ($StagedOnly) {
            $blobBytes = $null
            $text = (git show ":$relPath" 2>$null) -join "`n"
        } else {
            $fullPath = Join-Path $repoRoot $relPath
            if (-not (Test-Path -LiteralPath $fullPath)) { continue }
            $text = [System.IO.File]::ReadAllText($fullPath, [System.Text.Encoding]::UTF8)
        }

        if ([string]::IsNullOrEmpty($text)) { continue }

        foreach ($rule in $contentRules) {
            $m = [regex]::Match($text, $rule.Regex)
            if ($m.Success) {
                $violations.Add("[Sensitive Pattern: $($rule.Name)] in $relPath -> '$($m.Value)'")
            }
        }

        foreach ($lit in $denylistLiterals) {
            if ($text.IndexOf($lit, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $violations.Add("[Machine Denylist Match] in $relPath")
            }
        }
    }

    # 5. Optional commit history metadata scan (used by pre-push)
    if ($ScanCommits) {
        $logText = (git log --all --format="%H|%an|%ae|%cn|%ce|%s|%b" 2>$null) -join "`n"
        if (-not [string]::IsNullOrEmpty($logText)) {
            foreach ($rule in $contentRules) {
                $m = [regex]::Match($logText, $rule.Regex)
                if ($m.Success) {
                    $violations.Add("[Commit Metadata: $($rule.Name)] -> '$($m.Value)'")
                }
            }
            foreach ($lit in $denylistLiterals) {
                if ($logText.IndexOf($lit, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $violations.Add("[Commit Metadata: Machine Denylist Match]")
                }
            }
        }
    }

    if ($violations.Count -gt 0) {
        Write-Host "==========================================================" -ForegroundColor Red
        Write-Host " PRIVACY & SENSITIVE DATA CHECK FAILED ($($violations.Count) issue(s))" -ForegroundColor Red
        Write-Host "==========================================================" -ForegroundColor Red
        foreach ($v in $violations) {
            Write-Host " - $v" -ForegroundColor Yellow
        }
        exit 1
    }

    Write-Host "[OK] Privacy & sensitive-data check passed ($($files.Count) file(s) verified)." -ForegroundColor Green
    exit 0
}
finally {
    Pop-Location
}
