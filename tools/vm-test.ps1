param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('snapshot', 'revert', 'start', 'stop', 'status', 'check-tools', 'deploy', 'run', 'collect')]
    [string]$Action,
    [Parameter(Mandatory = $true)]
    [string]$VmxPath,
    [string]$VmrunPath = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe',
    [string]$SnapshotName = 'clean-baseline',
    [string]$GuestUser = 'testuser',
    [SecureString]$GuestPassword,
    [string]$GuestPass = '',
    [string]$HostPath = '',
    [string]$GuestPath = 'C:\BtProximity-test',
    [string]$GuestCommand = '',
    [string[]]$GuestArgs = @(),
    [switch]$Headless
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $VmrunPath)) { throw "vmrun.exe not found: $VmrunPath" }
if (-not (Test-Path -LiteralPath $VmxPath))   { throw "VMX file not found: $VmxPath" }

function Invoke-Vmrun([string[]]$ArgsList, [switch]$AllowFailure) {
    & $VmrunPath -T ws @ArgsList
    if (-not $AllowFailure -and $LASTEXITCODE -ne 0) {
        throw "vmrun exited with code $LASTEXITCODE"
    }
    return $LASTEXITCODE
}

function Invoke-VmrunWithGuestAuth([string[]]$TailArgs, [switch]$AllowFailure) {
    $bstr = [IntPtr]::Zero
    try {
        if ($GuestPassword) {
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($GuestPassword)
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        elseif (-not [string]::IsNullOrEmpty($env:BTP_VM_GUEST_PASS)) {
            $plain = $env:BTP_VM_GUEST_PASS
        }
        elseif (-not [string]::IsNullOrEmpty($GuestPass)) {
            Write-Warning '建议改用 -GuestPassword (SecureString) 或环境变量 BTP_VM_GUEST_PASS，避免在命令行历史暴露明文密码。'
            $plain = $GuestPass
        }
        else {
            $sec = Read-Host -Prompt "请输入虚拟机用户 $GuestUser 的密码" -AsSecureString
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        $argsList = @('-gu', $GuestUser, '-gp', $plain) + $TailArgs
        return Invoke-Vmrun $argsList -AllowFailure:$AllowFailure
    }
    finally {
        $plain = $null
        if ($bstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

switch ($Action) {
    'status' {
        Write-Host '=== Running VMs ==='
        Invoke-Vmrun @('list') | Out-Null
        Write-Host '=== Snapshots ==='
        Invoke-Vmrun @('listSnapshots', $VmxPath) | Out-Null
    }
    'snapshot' {
        Invoke-Vmrun @('snapshot', $VmxPath, $SnapshotName) | Out-Null
        Invoke-Vmrun @('listSnapshots', $VmxPath) | Out-Null
    }
    'revert' {
        Invoke-Vmrun @('revertToSnapshot', $VmxPath, $SnapshotName) | Out-Null
        Write-Host "Reverted to snapshot: $SnapshotName"
    }
    'start' {
        $mode = if ($Headless) { 'nogui' } else { 'gui' }
        Invoke-Vmrun @('start', $VmxPath, $mode) | Out-Null
        Write-Host "Started VM ($mode)"
    }
    'stop' {
        Invoke-Vmrun @('stop', $VmxPath, 'soft') | Out-Null
        Write-Host 'Stopped VM (soft)'
    }
    'check-tools' {
        Invoke-Vmrun @('checkToolsState', $VmxPath) | Out-Null
    }
    'deploy' {
        if (-not $HostPath -or -not (Test-Path -LiteralPath $HostPath)) { throw "HostPath missing: $HostPath" }
        # 重复 deploy 时目录可能已存在，先探测再创建
        $existsCode = Invoke-VmrunWithGuestAuth @('directoryExistsInGuest', $VmxPath, $GuestPath) -AllowFailure
        if ($existsCode -ne 0) {
            Invoke-VmrunWithGuestAuth @('CreateDirectoryInGuest', $VmxPath, $GuestPath) | Out-Null
        }
        $dest = Join-Path $GuestPath (Split-Path $HostPath -Leaf)
        Invoke-VmrunWithGuestAuth @('copyFileFromHostToGuest', $VmxPath, $HostPath, $dest) | Out-Null
        Write-Host "Copied $HostPath -> $dest"
    }
    'run' {
        if (-not $GuestCommand) { throw 'Specify -GuestCommand' }
        $cmdArgs = @('runProgramInGuest', $VmxPath, $GuestCommand)
        if ($GuestArgs.Count -gt 0) { $cmdArgs += $GuestArgs }
        Invoke-VmrunWithGuestAuth $cmdArgs | Out-Null
    }
    'collect' {
        if (-not $HostPath) { throw 'Specify -HostPath (destination on host)' }
        Invoke-VmrunWithGuestAuth @('copyFileFromGuestToHost', $VmxPath, $GuestPath, $HostPath) | Out-Null
        Write-Host "Collected $GuestPath -> $HostPath"
    }
}
