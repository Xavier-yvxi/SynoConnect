#Requires -RunAsAdministrator
# 以管理员身份运行:安装并启动 Session 0 蓝牙探针服务(SYSTEM 账户),等待 20 秒后输出结果
$ErrorActionPreference = 'Stop'

$serviceName = 'BtSessionProbe'
$logDir = 'C:\ProgramData\BtProximity'
$log = Join-Path $logDir 'session-probe.log'
$exe = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\src\Service\SessionProbe\publish\SessionProbe.exe') -ErrorAction Stop).ProviderPath

if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "找不到 SessionProbe.exe: $exe"
}
if (((Get-Item -LiteralPath $exe -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "安全拒绝: SessionProbe.exe 是重解析点/符号链接: $exe"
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
        if (-not (Get-Process -Name 'SessionProbe' -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 300
    }
    Get-Process -Name 'SessionProbe' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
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
    Start-Sleep 20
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
Write-Host "`n服务已卸载。结果也在 $log"
