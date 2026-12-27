# 构建 Android App 并运行单元测试。
# 要求: JDK 17+、Android SDK (ANDROID_HOME)、Gradle 8.10.2 (或 gradlew)。
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path.TrimEnd('\')
$androidDir = Join-Path $repoRoot 'android'

Push-Location $androidDir
try {
    $gradleCmd = if (Get-Command gradle -ErrorAction SilentlyContinue) { 'gradle' } else { '.\gradlew.bat' }
    & $gradleCmd --no-daemon assembleRelease testDebugUnitTest
    if ($LASTEXITCODE -ne 0) {
        throw "gradle 构建或单元测试失败 (exit=$LASTEXITCODE)"
    }
}
finally {
    Pop-Location
}

Write-Host "APK: $(Join-Path $androidDir 'app\build\outputs\apk\release\app-release.apk')"
