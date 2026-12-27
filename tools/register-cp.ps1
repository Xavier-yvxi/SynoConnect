#Requires -RunAsAdministrator
<#
.SYNOPSIS
    在测试虚拟机中注册 BtProximity Credential Provider COM DLL。
.DESCRIPTION
    警告:Credential Provider 直接加载到系统的 LogonUI.exe (SYSTEM 权限)。
    错误的 DLL 或注册表项可能导致无法登录。仅限已打快照的虚拟机中使用!
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$DllPath,

    # 占位 CLSID,需与 src\CredentialProvider\BtProximityCP.h 保持一致。
    [string]$Clsid = '{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}',

    [string]$ProviderName = 'BtProximity Credential Provider'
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

# 1) 解析并校验本地路径、后缀与 System32 位置(拒绝 UNC、Provider 路径与用户可写目录)
$resolvedInfo = Resolve-Path -LiteralPath $DllPath -ErrorAction Stop
if ($resolvedInfo.Provider.Name -ne 'FileSystem') {
    throw "安全拒绝: 仅允许本地文件系统路径 (当前 Provider: $($resolvedInfo.Provider.Name))"
}
$providerPath = $resolvedInfo.ProviderPath
if ($providerPath.StartsWith('\\') -or ([Uri]::new($providerPath)).IsUnc -or ($providerPath -notmatch '^[A-Za-z]:\\')) {
    throw "安全拒绝: 拒绝 UNC 或非本地盘符路径: $providerPath"
}
$resolvedDll = [IO.Path]::GetFullPath($providerPath)
if (-not (Test-Path -LiteralPath $resolvedDll -PathType Leaf)) {
    throw "找不到 DLL 文件: $resolvedDll"
}
if ([IO.Path]::GetExtension($resolvedDll) -ine '.dll') {
    throw "安全拒绝: 目标文件必须为 .dll: $resolvedDll"
}

$sys32Dir = [IO.Path]::GetFullPath([Environment]::GetFolderPath('System')).TrimEnd('\')
$dllParent = [IO.Path]::GetDirectoryName($resolvedDll).TrimEnd('\')
if ($dllParent -ine $sys32Dir) {
    throw "安全拒绝: Credential Provider DLL 必须直接位于 $sys32Dir 目录下 (当前: $resolvedDll)"
}

# 2) 校验目标文件及所有祖先目录均不是重解析点(符号链接/目录联接)
$cursor = $resolvedDll
while ($cursor) {
    $item = Get-Item -LiteralPath $cursor -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "安全拒绝: 路径包含重解析点/符号链接: $cursor"
    }
    $parent = [IO.Path]::GetDirectoryName($cursor)
    if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cursor) { break }
    $cursor = $parent
}

# 3) 校验 DLL 所有者及 ACL：仅 SYSTEM / Administrators / TrustedInstaller 可写或修改权限
$trustedSids = @(
    'S-1-5-18',     # NT AUTHORITY\SYSTEM
    'S-1-5-32-544', # BUILTIN\Administrators
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # NT SERVICE\TrustedInstaller
)
$acl = Get-Acl -LiteralPath $resolvedDll
$ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
if ($trustedSids -notcontains $ownerSid) {
    throw "安全拒绝: DLL 所有者不受信任 ($ownerSid)，必须为 SYSTEM / Administrators / TrustedInstaller"
}
$writeRightsMask = [int](
    [Security.AccessControl.FileSystemRights]::WriteData -bor
    [Security.AccessControl.FileSystemRights]::AppendData -bor
    [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership
) -bor 0x10000000 -bor 0x40000000 # GENERIC_ALL | GENERIC_WRITE

foreach ($rule in $acl.Access) {
    if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
    if (([int]$rule.FileSystemRights -band $writeRightsMask) -eq 0) { continue }
    $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if ($trustedSids -notcontains $sid) {
        throw "安全拒绝: 非管理员主体 ($($rule.IdentityReference) / $sid) 对 DLL 拥有写/修改权限"
    }
}

# 4) 校验 PE 二进制头：必须为合法的 x64 (AMD64) DLL
$fs = [IO.File]::OpenRead($resolvedDll)
try {
    $br = New-Object IO.BinaryReader($fs)
    if ($fs.Length -lt 0x40) {
        throw "安全拒绝: 文件过小，不是有效的 PE DLL: $resolvedDll"
    }
    if ($br.ReadUInt16() -ne 0x5A4D) {
        throw "安全拒绝: 缺少 MZ 头，不是有效的 PE DLL: $resolvedDll"
    }
    $fs.Position = 0x3C
    $peOffset = $br.ReadInt32()
    if ($peOffset -lt 0x40 -or ($peOffset + 24) -gt $fs.Length) {
        throw "安全拒绝: PE 头偏移无效，不是有效的 PE DLL: $resolvedDll"
    }
    $fs.Position = $peOffset
    if ($br.ReadUInt32() -ne 0x00004550) {
        throw "安全拒绝: 缺少 PE 签名，不是有效的 PE DLL: $resolvedDll"
    }
    $machine = $br.ReadUInt16()
    if ($machine -ne 0x8664) {
        throw ('安全拒绝: Credential Provider DLL 必须为 x64 (0x8664)，实际为 0x{0:X4}' -f $machine)
    }
    $fs.Position = $peOffset + 22
    $characteristics = $br.ReadUInt16()
    if (($characteristics -band 0x2000) -eq 0) {
        throw "安全拒绝: 目标文件未设置 IMAGE_FILE_DLL 标志: $resolvedDll"
    }
}
finally {
    $fs.Dispose()
}

Write-Warning '即将注册 Credential Provider 到 HKLM,可能会影响 Windows 登录界面。'
Write-Warning "DLL:   $resolvedDll"
Write-Warning "CLSID: $Clsid"
Write-Host ''
$confirm = Read-Host '确认你正在已打快照的虚拟机中操作,请输入 I_AM_IN_A_VM 继续'
if ($confirm -cne 'I_AM_IN_A_VM') {
    Write-Host '已取消注册。'
    exit 1
}

$cpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid"
$clsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$Clsid"
$inprocKey = "$clsidKey\InprocServer32"

New-Item -Path $cpKey -Force | Out-Null
Set-ItemProperty -LiteralPath $cpKey -Name '(Default)' -Value $ProviderName

New-Item -Path $inprocKey -Force | Out-Null
Set-ItemProperty -LiteralPath $clsidKey -Name '(Default)' -Value $ProviderName
Set-ItemProperty -LiteralPath $inprocKey -Name '(Default)' -Value $resolvedDll
Set-ItemProperty -LiteralPath $inprocKey -Name 'ThreadingModel' -Value 'Apartment'

Write-Host '注册完成。若出现异常,请回滚 VM 快照或按 docs/cp-guide.md §4 进入安全模式删除注册表项。'
