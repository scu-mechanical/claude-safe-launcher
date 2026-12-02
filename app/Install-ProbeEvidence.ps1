#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param([switch]$RefreshReader)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'ClaudeSafeLauncher'
$name = 'ClaudeSafeLauncher-ProbeEvidence'
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'native-hashes.json') -Raw | ConvertFrom-Json
$hashes = @{
    'ProbeDropReader.exe' = $manifest.'ProbeDropReader.exe'
}
if ($RefreshReader) {
    $task = Get-ScheduledTask -TaskName $name
    $reader = Join-Path $root 'ProbeDropReader.exe'
    if (!(Test-Path -LiteralPath $reader) -or @($task.Actions).Count -ne 1 -or
        $task.Actions.Execute -ne $reader -or $task.Actions.Arguments) {
        throw 'The existing evidence task does not use the expected protected reader.'
    }
} else {
    $hashes['ClaudeNetworkProbe.exe'] = $manifest.'ClaudeNetworkProbe.exe'
}
if (!(Test-Path -LiteralPath (Join-Path $root 'programs.txt'))) { throw 'Install the Claude application firewall first.' }
$rootInfo = Get-Item -LiteralPath $root -Force
if ($rootInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected installation folder link.' }
$trusted = @('S-1-5-18','S-1-5-32-544')
function Assert-ProtectedPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected link: $Path" }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw "Unexpected owner: $Path" }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and
            ([int]$rule.FileSystemRights -band 0xD0156)) { throw "Unexpected write access: $Path" }
    }
}
Assert-ProtectedPath $root
foreach ($file in @('ProbeDropReader.exe','ClaudeNetworkProbe.exe','probe-drops.txt')) {
    $dest = Join-Path $root $file
    if (Test-Path -LiteralPath $dest) { Assert-ProtectedPath $dest }
}
foreach ($file in $hashes.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file)).Hash -ne $hashes[$file]) { throw "Payload checksum failed: $file" }
}
$operation = if ($RefreshReader) { 'Refresh the existing reader executable only' } else { 'Install the on-demand WFP evidence reader' }
if (!$PSCmdlet.ShouldProcess($name, $operation)) { return }
foreach ($file in $hashes.Keys) {
    $dest = Join-Path $root $file
    if ((Test-Path -LiteralPath $dest) -and (Get-FileHash -LiteralPath $dest).Hash -eq $hashes[$file]) { continue }
    $tmp = Join-Path $root ([guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::Copy((Join-Path $PSScriptRoot $file), $tmp, $false)
        if ((Get-FileHash -LiteralPath $tmp).Hash -ne $hashes[$file]) { throw 'Staged checksum failed.' }
        if (Test-Path -LiteralPath $dest) {
            for ($attempt = 1; ; $attempt++) {
                try {
                    [IO.File]::Replace($tmp, $dest, [System.Management.Automation.Language.NullString]::Value)
                    break
                } catch {
                    $code = $_.Exception.GetBaseException().HResult -band 0xffff
                    if ($attempt -ge 5 -or $code -notin 5,32,33) { throw }
                    Start-Sleep -Milliseconds 200
                }
            }
        } else {
            [IO.File]::Move($tmp, $dest)
        }
    } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp } }
}
if ($RefreshReader) {
    Write-Host 'Existing probe evidence reader updated.'
    return
}
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$action = New-ScheduledTaskAction -Execute (Join-Path $root 'ProbeDropReader.exe') -WorkingDirectory $root
$principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 1)
$null = Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$scheduler.GetFolder('\').GetTask($name).SetSecurityDescriptor("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$sid)",0)
Write-Host 'Probe evidence reader installed.'
