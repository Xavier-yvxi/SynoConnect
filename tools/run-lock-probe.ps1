#Requires -RunAsAdministrator
# 以管理员身份运行。会在约 15 秒后锁定当前屏幕一次,请先保存工作。
# 解锁后查看结果: Get-Content C:\ProgramData\BtProximity\lock-probe.log -Encoding UTF8
$ErrorActionPreference = 'Stop'

$serviceName = 'BtLockProbe'
$logDir = 'C:\ProgramData\BtProximity'
$log = Join-Path $logDir 'lock-probe.log'
$exe = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\src\Service\LockProbe\publish\LockProbe.exe') -ErrorAction Stop).ProviderPath

if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "找不到 LockProbe.exe: $exe"
}
if (((Get-Item -LiteralPath $exe -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "安全拒绝: LockProbe.exe 是重解析点/符号链接: $exe"
}
if ((Test-Path -LiteralPath $logDir) -and (((Get-Item -LiteralPath $logDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
    throw "安全拒绝: 日志目录是重解析点/符号链接: $logDir"
}
if ((Test-Path -LiteralPath $log) -and (((Get-Item -LiteralPath $log -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
    throw "安全拒绝: 日志文件是重解析点/符号链接: $log"
}

function Remove-ProbeService {
    & sc.exe stop $serviceName 2>$null | Out-Null
    for ($i = 0; $i -lt 10; $i++) {
        if (-not (Get-Process -Name 'LockProbe' -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 300
    }
    Get-Process -Name 'LockProbe' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    & sc.exe delete $serviceName 2>$null | Out-Null
    if (@(0, 1060, 1072) -notcontains $LASTEXITCODE) {
        Write-Warning "sc.exe delete $serviceName 返回异常退出码: $LASTEXITCODE"
    }
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 300
    }
}

Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
Remove-ProbeService

$created = $false
try {
    New-Service -Name $serviceName -BinaryPathName "`"$exe`"" -StartupType Manual | Out-Null
    $created = $true
    & sc.exe start $serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe start $serviceName 失败 (exit=$LASTEXITCODE)"
    }
    Write-Host '服务已启动,15 秒后将锁屏。'
    Start-Sleep 25
}
finally {
    if ($created -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
        Remove-ProbeService
    }
}

if (Test-Path -LiteralPath $log -PathType Leaf) {
    Get-Content -LiteralPath $log -Encoding UTF8
}
else {
    Write-Warning "未生成日志文件: $log"
}
