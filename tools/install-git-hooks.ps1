$ErrorActionPreference = "Stop"

$repoRoot = (git rev-parse --show-toplevel 2>$null)
if (-not $repoRoot) {
    Write-Error "Not inside a Git repository."
    exit 1
}
$repoRoot = $repoRoot.Trim()
$hooksDir = Join-Path $repoRoot ".git\hooks"
New-Item -ItemType Directory -Force -Path $hooksDir | Out-Null

$preCommitContent = @'
#!/bin/sh
REPO_ROOT="$(git rev-parse --show-toplevel)"
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$REPO_ROOT/tools/check-privacy.ps1" -StagedOnly
exit $?
'@

$prePushContent = @'
#!/bin/sh
REPO_ROOT="$(git rev-parse --show-toplevel)"
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$REPO_ROOT/tools/check-privacy.ps1" -ScanCommits
exit $?
'@

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Join-Path $hooksDir "pre-commit"), ($preCommitContent -replace "`r`n", "`n"), $utf8NoBom)
[System.IO.File]::WriteAllText((Join-Path $hooksDir "pre-push"), ($prePushContent -replace "`r`n", "`n"), $utf8NoBom)

Write-Host "[OK] Installed Git pre-commit and pre-push privacy hooks in $hooksDir" -ForegroundColor Green
