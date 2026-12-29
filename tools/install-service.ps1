#Requires -RunAsAdministrator
# 以管理员身份运行。安装 BtProximity 服务(SYSTEM,开机自启,崩溃自动重启)。
# 首次安装使用混合检测并启用自动锁屏，已有配置保留。
$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot 'service'
$srcExe = Join-Path $src 'BtProximity.Service.exe'
$dst = 'C:\Program Files\BtProximity'
$cfgDir = 'C:\ProgramData\BtProximity'
$serviceName = 'BtProximity'

if (-not (Test-Path -LiteralPath $srcExe -PathType Leaf)) {
    throw "找不到服务程序: $srcExe (请先发布服务到 $src)"
}

function Assert-NotReparsePoint([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "安全拒绝: 检测到重解析点/符号链接: $Path"
        }
    }
}

function Protect-AdminPath([string]$Path, [bool]$IsDirectory) {
    Assert-NotReparsePoint $Path
    $sysSid = New-Object Security.Principal.SecurityIdentifier([Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $admSid = New-Object Security.Principal.SecurityIdentifier([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)

    if ($IsDirectory) {
        $sec = New-Object Security.AccessControl.DirectorySecurity
        $sec.SetOwner($admSid)
        $sec.SetAccessRuleProtection($true, $false)
        $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [Security.AccessControl.PropagationFlags]::None
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sysSid, [Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [Security.AccessControl.AccessControlType]::Allow)))
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($admSid, [Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl -LiteralPath $Path -AclObject $sec
    }
    else {
        $sec = New-Object Security.AccessControl.FileSecurity
        $sec.SetOwner($admSid)
        $sec.SetAccessRuleProtection($true, $false)
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sysSid, [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)))
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($admSid, [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl -LiteralPath $Path -AclObject $sec
    }
}

function Invoke-Sc([string[]]$Arguments, [int[]]$AllowedExitCodes = @(0)) {
    & sc.exe @Arguments | Out-Null
    if ($AllowedExitCodes -notcontains $LASTEXITCODE) {
        throw "sc.exe $($Arguments -join ' ') 失败 (exit=$LASTEXITCODE)"
    }
}

Assert-NotReparsePoint $dst
Assert-NotReparsePoint $cfgDir

# 停止并清理旧服务(1060=服务不存在, 1062=服务未启动, 1072=已标记删除)
Invoke-Sc @('stop', $serviceName) @(0, 1060, 1062)
for ($i = 0; $i -lt 16; $i++) {
    if (-not (Get-Process -Name 'BtProximity.Service' -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 500
}
$leftover = Get-Process -Name 'BtProximity.Service' -ErrorAction SilentlyContinue
if ($leftover) {
    Write-Host '旧服务进程未在 8 秒内退出,正在强制结束...' -ForegroundColor Yellow
    $leftover | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep 1
}

Invoke-Sc @('delete', $serviceName) @(0, 1060, 1072)
for ($i = 0; $i -lt 20; $i++) {
    if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 500
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw "旧服务 $serviceName 仍处于待删除状态，请稍后重试"
}

New-Item -ItemType Directory -Force -Path $dst, $cfgDir | Out-Null
Protect-AdminPath $cfgDir $true
Copy-Item -Path "$src\*" -Destination $dst -Recurse -Force

$cfg = Join-Path $cfgDir 'config.json'
Assert-NotReparsePoint $cfg
if (-not (Test-Path -LiteralPath $cfg)) {
    $json = '{ "DeviceName": null, "DeviceAddress": null, "AwayAfterSeconds": 15, "PresentAfterSeconds": 1, "Source": "hybrid", "BlePollSeconds": 5, "BleScanTimeoutSeconds": 4, "BleRequireUnlocked": false, "LockEnabled": true, "DryRun": false, "Language": "zh-CN" }'
    Set-Content -LiteralPath $cfg -Value $json -Encoding UTF8
}
Protect-AdminPath $cfg $false

$dstExe = Join-Path $dst 'BtProximity.Service.exe'
if (-not (Test-Path -LiteralPath $dstExe -PathType Leaf)) {
    throw "复制后缺少服务程序: $dstExe"
}

# 使用 New-Service 写入带双引号的 ImagePath，避免 sc.exe 去除外层引号导致未加引号服务路径漏洞
New-Service -Name $serviceName -BinaryPathName "`"$dstExe`"" -DisplayName 'BtProximity' -StartupType Automatic | Out-Null
Invoke-Sc @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/10000/restart/30000')
Invoke-Sc @('start', $serviceName)

Start-Sleep 5
Write-Host "已安装并启动。配置: $cfg   日志: $cfgDir\service.log"
$logFile = Join-Path $cfgDir 'service.log'
if (Test-Path -LiteralPath $logFile -PathType Leaf) {
    Assert-NotReparsePoint $logFile
    Get-Content -LiteralPath $logFile -Encoding UTF8 -Tail 10
}
