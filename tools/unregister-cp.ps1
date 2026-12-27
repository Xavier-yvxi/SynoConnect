#Requires -RunAsAdministrator
<#
.SYNOPSIS
    卸载 BtProximity Credential Provider 的 COM 与认证提供程序注册表项。
.DESCRIPTION
    默认仅移除注册表项;如需同时删除已复制到 System32 的 DLL,可传入 -RemoveDllPath。
#>
param(
    # 占位 CLSID,需与 src\CredentialProvider\BtProximityCP.h 保持一致。
    [string]$Clsid = '{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}',

    [string]$RemoveDllPath = '',

    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# 管理员权限二次校验
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '请以管理员身份运行此脚本。'
}

if ($Clsid -notmatch '^\{[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}$') {
    throw "CLSID 格式无效: $Clsid"
}

$cpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid"
$clsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$Clsid"
$inprocKey = "$clsidKey\InprocServer32"

# 在删除注册表项前读取已注册的 InprocServer32 路径，严格校验 -RemoveDllPath，防止误删任意文件
$validatedRemoveDll = $null
if (-not [string]::IsNullOrWhiteSpace($RemoveDllPath)) {
    if ($RemoveDllPath.StartsWith('\\') -or ($RemoveDllPath -notmatch '^[A-Za-z]:\\')) {
        throw "安全拒绝: -RemoveDllPath 必须为本地绝对路径: $RemoveDllPath"
    }
    $targetDll = [IO.Path]::GetFullPath($RemoveDllPath)
    if ([IO.Path]::GetExtension($targetDll) -ine '.dll') {
        throw "安全拒绝: -RemoveDllPath 必须为 .dll 文件: $targetDll"
    }

    $registeredDll = $null
    if (Test-Path -LiteralPath $inprocKey) {
        $registeredDll = (Get-ItemProperty -LiteralPath $inprocKey -Name '(Default)' -ErrorAction SilentlyContinue).'(Default)'
    }
    if ([string]::IsNullOrWhiteSpace($registeredDll)) {
        throw "安全拒绝: 注册表 $inprocKey 中未记录已注册的 DLL 路径，拒绝删除任意文件: $targetDll"
    }
    $expectedDll = [IO.Path]::GetFullPath($registeredDll)
    if ($targetDll -ine $expectedDll) {
        throw "安全拒绝: -RemoveDllPath ($targetDll) 与已注册的 InprocServer32 ($expectedDll) 不一致，拒绝删除"
    }
    if (Test-Path -LiteralPath $targetDll) {
        $item = Get-Item -LiteralPath $targetDll -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "安全拒绝: 目标 DLL 为重解析点/符号链接，拒绝删除: $targetDll"
        }
    }
    $validatedRemoveDll = $targetDll
}

Write-Warning "即将卸载 Credential Provider 注册表项: $Clsid"
if ($validatedRemoveDll) {
    Write-Warning "并将删除已注册的 DLL: $validatedRemoveDll"
}
if (-not $Force) {
    $confirm = Read-Host '确认在虚拟机/受控环境中卸载,请输入 UNREGISTER 继续'
    if ($confirm -cne 'UNREGISTER') {
        Write-Host '已取消卸载。'
        exit 1
    }
}

if (Test-Path -LiteralPath $cpKey) {
    Remove-Item -LiteralPath $cpKey -Recurse -Force
    Write-Host "已删除: $cpKey"
}
else {
    Write-Host "不存在(跳过): $cpKey"
}

if (Test-Path -LiteralPath $clsidKey) {
    Remove-Item -LiteralPath $clsidKey -Recurse -Force
    Write-Host "已删除: $clsidKey"
}
else {
    Write-Host "不存在(跳过): $clsidKey"
}

if ($validatedRemoveDll) {
    if (Test-Path -LiteralPath $validatedRemoveDll -PathType Leaf) {
        Remove-Item -LiteralPath $validatedRemoveDll -Force
        Write-Host "已删除 DLL: $validatedRemoveDll"
    }
    else {
        Write-Host "DLL 不存在(跳过): $validatedRemoveDll"
    }
}

Write-Host '卸载完成。'
