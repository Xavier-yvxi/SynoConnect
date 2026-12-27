#Requires -RunAsAdministrator
# 以管理员身份运行。卸载服务,保留配置和日志。
$ErrorActionPreference = 'Stop'

$serviceName = 'BtProximity'
$installDir = 'C:\Program Files\BtProximity'

function Invoke-Sc([string[]]$Arguments, [int[]]$AllowedExitCodes = @(0)) {
    & sc.exe @Arguments | Out-Null
    if ($AllowedExitCodes -notcontains $LASTEXITCODE) {
        throw "sc.exe $($Arguments -join ' ') 失败 (exit=$LASTEXITCODE)"
    }
}

Invoke-Sc @('stop', $serviceName) @(0, 1060, 1062)
for ($i = 0; $i -lt 16; $i++) {
    if (-not (Get-Process -Name 'BtProximity.Service' -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 500
}
$leftover = Get-Process -Name 'BtProximity.Service' -ErrorAction SilentlyContinue
if ($leftover) {
    Write-Host '服务进程未在 8 秒内退出,正在强制结束...' -ForegroundColor Yellow
    $leftover | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep 1
}

Invoke-Sc @('delete', $serviceName) @(0, 1060, 1072)
for ($i = 0; $i -lt 20; $i++) {
    if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 500
}

if (Test-Path -LiteralPath $installDir) {
    $item = Get-Item -LiteralPath $installDir -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "安全拒绝: 检测到重解析点/符号链接，拒绝递归删除: $installDir"
    }
    Remove-Item -LiteralPath $installDir -Recurse -Force
}

& schtasks.exe /Delete /TN 'SynoConnect-AutoStart' /F 2>$null | Out-Null
Remove-Item -Path 'HKCU:\Software\Classes\*\shell\SynoConnectSend', 'HKCU:\Software\Classes\Directory\shell\SynoConnectSend', 'HKCU:\Software\Classes\AppUserModelId\SynoConnect.Desktop', 'HKLM:\Software\Classes\AppUserModelId\SynoConnect.Desktop' -Recurse -Force -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SynoConnect' -ErrorAction SilentlyContinue

Write-Host '已卸载。'
