param(
    [switch]$BundleApk,
    [switch]$AllowPrebuiltCp
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$stage = Join-Path $env:TEMP "btp_msi_stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path "$stage\app", "$stage\cp" | Out-Null

$commonPubArgs = @(
    "-c", "Release",
    "-r", "win-x64",
    "--self-contained", "true",
    "-p:PublishReadyToRun=false",
    "-p:DebugType=None",
    "-p:DebugSymbols=false",
    "-p:SatelliteResourceLanguages=zh-Hans%3Bzh-CN%3Ben"
)

Write-Host "1/5 Publishing BtProximity.App..."
dotnet publish "$root\src\DesktopApp\BtProximity.App\BtProximity.App.csproj" `
    @commonPubArgs -p:Platform=x64 -o "$stage\app"
if ($LASTEXITCODE -ne 0) { throw "publish App failed" }

Write-Host "2/5 Publishing BtProximity.Service, LockHelper & ConfigTool (btp) into shared runtime..."
dotnet publish "$root\src\Service\BtProximity.Service\BtProximity.Service.csproj" `
    @commonPubArgs -o "$stage\app"
if ($LASTEXITCODE -ne 0) { throw "publish Service failed" }

dotnet publish "$root\src\Service\LockHelper\LockHelper.csproj" `
    @commonPubArgs -o "$stage\app"
if ($LASTEXITCODE -ne 0) { throw "publish LockHelper failed" }

$cliProj = Get-ChildItem "$root\src\ConfigTool" -Recurse -Filter "*.csproj" | Select-Object -First 1
if (-not $cliProj) { throw "Cannot find ConfigTool .csproj" }
dotnet publish $cliProj.FullName `
    @commonPubArgs -o "$stage\app"
if ($LASTEXITCODE -ne 0) { throw "publish CLI failed" }

# 清理残留 .pdb 与非中/英多语言卫星资源目录，进一步精简体积
Get-ChildItem "$stage\app" -Recurse -Filter "*.pdb" -File | Remove-Item -Force -ErrorAction SilentlyContinue
$keepCultures = @("zh-CN", "zh-Hans", "en", "en-US")
Get-ChildItem "$stage\app" -Directory | Where-Object {
    ($_.Name -match '^[a-z]{2}(-[A-Za-z0-9]{2,8})?$') -and ($keepCultures -notcontains $_.Name)
} | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

function Get-CpSourceFingerprint([string]$cpRoot) {
    $files = Get-ChildItem $cpRoot -Recurse -File -Include *.cpp,*.h,*.hpp,CMakeLists.txt,*.def,*.rc,*.ico,*.bmp,*.manifest |
        Where-Object { $_.FullName -notmatch '\\build(_release)?\\' } |
        Sort-Object FullName
    $sb = New-Object System.Text.StringBuilder
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($cpRoot.Length).TrimStart('\')
        $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
        [void]$sb.AppendLine("$rel=$h")
    }
    $rcIcon = Join-Path (Split-Path (Split-Path $cpRoot)) "src\DesktopApp\BtProximity.App\Assets\AppIcon.ico"
    if (Test-Path $rcIcon) {
        $iconHash = (Get-FileHash $rcIcon -Algorithm SHA256).Hash
        [void]$sb.AppendLine("AppIcon.ico=$iconHash")
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($sb.ToString())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "")
    } finally {
        $sha.Dispose()
    }
}

Write-Host "3/5 Staging CP, APK, docs & scripts..."
$cpDir = "$root\src\CredentialProvider"
$cpDll = "$cpDir\build_release\Release\BtProximityCP.dll"
$cpSrcFp = Get-CpSourceFingerprint $cpDir
$vcvarsTmp = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if (Test-Path $vcvarsTmp) {
    Write-Host "  Building BtProximityCP.dll via CMake..."
    $cpBuild = "$stage\cp_build"
    cmd /c "`"$vcvarsTmp`" && cmake -S `"$cpDir`" -B `"$cpBuild`" -A x64 && cmake --build `"$cpBuild`" --config Release"
    if ($LASTEXITCODE -ne 0) { throw "CP DLL build failed" }
    $cpDll = "$cpBuild\Release\BtProximityCP.dll"
    $cpHash = (Get-FileHash $cpDll -Algorithm SHA256).Hash
    $cpPersistDir = "$cpDir\build_release\Release"
    New-Item -ItemType Directory -Force -Path $cpPersistDir | Out-Null
    Copy-Item $cpDll "$cpPersistDir\BtProximityCP.dll" -Force
    Set-Content -Path "$cpPersistDir\BtProximityCP.sha256" -Value "$cpHash $cpSrcFp" -Encoding ASCII
} elseif ($AllowPrebuiltCp -and (Test-Path $cpDll)) {
    $cpStamp = Join-Path (Split-Path $cpDll) "BtProximityCP.sha256"
    if (-not (Test-Path $cpStamp)) {
        throw "Prebuilt BtProximityCP.dll missing SHA-256 stamp ($cpStamp)."
    }
    $stampParts = ((Get-Content $cpStamp -Raw).Trim()) -split '\s+'
    if ($stampParts.Length -lt 2) {
        throw "Prebuilt BtProximityCP.dll stamp missing source fingerprint ($cpStamp)."
    }
    $expectedHash = $stampParts[0]
    $expectedFp = $stampParts[1]
    $actualHash = (Get-FileHash $cpDll -Algorithm SHA256).Hash
    if ($actualHash -ne $expectedHash) {
        throw "Prebuilt BtProximityCP.dll SHA-256 mismatch."
    }
    if ($cpSrcFp -ne $expectedFp) {
        throw "Prebuilt BtProximityCP.dll source fingerprint mismatch (CP sources changed)."
    }
    Write-Host "  Using verified prebuilt BtProximityCP.dll ($cpDll, SHA256=$actualHash)"
} else {
    throw "Cannot build BtProximityCP.dll: vcvars64.bat not found (pass -AllowPrebuiltCp to use an existing DLL)."
}
Copy-Item $cpDll "$stage\cp\BtProximityCP.dll" -Force
Copy-Item "$root\tools\uninstall-service.ps1" "$stage\uninstall-service.ps1" -Force
if (Test-Path "C:\Program Files\BtProximity\使用说明.md") {
    Copy-Item "C:\Program Files\BtProximity\使用说明.md" "$stage\使用说明.md" -Force
} elseif (Test-Path "$root\docs\xiaomi-keepalive.md") {
    Copy-Item "$root\docs\xiaomi-keepalive.md" "$stage\使用说明.md" -Force
}

$anyApk = Get-ChildItem $root -Filter "SynoConnect-*.apk" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($anyApk) {
    $ver = $anyApk.BaseName -replace '^SynoConnect-', ''
    $verCode = $null
    $sdkRoot = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "Android\Sdk" } else { "" }
    $aapt2 = Get-ChildItem "$sdkRoot\build-tools\*\aapt2.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($aapt2) {
        $badging = & $aapt2.FullName dump badging $anyApk.FullName 2>$null | Select-Object -First 1
        if ($badging -match "versionCode='(\d+)'") { $verCode = [int]$Matches[1] }
        if ($badging -match "versionName='([^']+)'") { $ver = $Matches[1] }
    }
    if (-not $verCode) {
        $gradlePath = Join-Path $root "android\app\build.gradle.kts"
        if (Test-Path $gradlePath) {
            $gradleText = Get-Content $gradlePath -Raw
            if ($gradleText -match 'versionCode\s*=\s*(\d+)') { $verCode = [int]$Matches[1] }
        }
    }
    if (-not $verCode) { throw "Cannot determine versionCode for $($anyApk.Name)" }
    $apkSha256 = (Get-FileHash $anyApk.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $releaseManifestJson = '{"versionCode":' + $verCode + ',"versionName":"' + $ver + '","apkFile":"' + $anyApk.Name + '","sha256":"' + $apkSha256 + '"}'
    [System.IO.File]::WriteAllText("$root\android-update.json", $releaseManifestJson, [System.Text.UTF8Encoding]::new($false))
    Write-Host "  Generated release android-update.json: $releaseManifestJson"
    if ($BundleApk) {
        New-Item -ItemType Directory -Force -Path "$stage\app\apk" | Out-Null
        Copy-Item $anyApk.FullName "$stage\app\apk\$($anyApk.Name)" -Force
        [System.IO.File]::WriteAllText("$stage\app\apk\update.json", $releaseManifestJson, [System.Text.UTF8Encoding]::new($false))
        Write-Host "  Bundled APK update.json: $releaseManifestJson"
    }
}

Write-Host "4/5 Building InstallerAction.dll (x64)..."
$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
$cpp = "$root\src\Installer\InstallerAction.cpp"
$dllOut = "$stage\InstallerAction.dll"
cmd /c "`"$vcvars`" && cl /nologo /utf-8 /LD /MT /O2 /EHsc /DUNICODE /D_UNICODE `"$cpp`" /Fo:`"$stage\InstallerAction.obj`" /Fe:`"$dllOut`""
if ($LASTEXITCODE -ne 0) { throw "cl InstallerAction.cpp failed" }

Write-Host "5/5 Building single-language MSIs (zh-CN & en-US)..."
$productCode = "{" + ([guid]::NewGuid().ToString().ToUpper()) + "}"
$msiZh = "$root\SynoConnect-0.6.99-zh-CN.msi"
$msiEn = "$root\SynoConnect-0.6.99-en-US.msi"

wix build "$root\src\Installer\BtProximity.wxs" `
    -arch x64 `
    -culture zh-CN `
    -loc "$root\src\Installer\zh-CN.wxl" `
    -pdbtype none `
    -ext WixToolset.UI.wixext `
    -d "StageDir=$stage" `
    -d "InstallerDir=$root\src\Installer" `
    -d "ProductCode=$productCode" `
    -d "LangId=2052" `
    -d "Codepage=936" `
    -d "AppLang=zh-CN" `
    -o $msiZh
if ($LASTEXITCODE -ne 0) { throw "wix build zh-CN failed" }

wix build "$root\src\Installer\BtProximity.wxs" `
    -arch x64 `
    -culture en-US `
    -loc "$root\src\Installer\en-US.wxl" `
    -pdbtype none `
    -ext WixToolset.UI.wixext `
    -d "StageDir=$stage" `
    -d "InstallerDir=$root\src\Installer" `
    -d "ProductCode=$productCode" `
    -d "LangId=1033" `
    -d "Codepage=1252" `
    -d "AppLang=en-US" `
    -o $msiEn
if ($LASTEXITCODE -ne 0) { throw "wix build en-US failed" }

Remove-Item "$root\SynoConnect-*.wixpdb" -Force -ErrorAction SilentlyContinue
Remove-Item "$root\SynoConnect-Setup-0.6.97.exe" -Force -ErrorAction SilentlyContinue
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue }

$fiZh = Get-Item $msiZh
$fiEn = Get-Item $msiEn
Write-Host ("MSI_ZH_READY=" + $fiZh.FullName + " SIZE=" + $fiZh.Length)
Write-Host ("MSI_EN_READY=" + $fiEn.FullName + " SIZE=" + $fiEn.Length)
