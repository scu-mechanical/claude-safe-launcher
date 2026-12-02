#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
if (!$PSCmdlet.ShouldProcess('ClaudeSafeLauncher','Remove only Claude Safe Launcher rules and tasks')) { return }
if (Get-Process -Name claude,claude-code -ErrorAction SilentlyContinue) { throw 'Save work and quit Claude before rollback.' }
$task = Get-ScheduledTask -TaskName 'ClaudeSafeLauncher-Emergency' -ErrorAction SilentlyContinue
if ($task -and $task.State -eq 'Running') { throw 'Emergency task still running; retry shortly.' }
$reader = Get-ScheduledTask -TaskName 'ClaudeSafeLauncher-ProbeEvidence' -ErrorAction SilentlyContinue
if ($reader -and $reader.State -eq 'Running') { throw 'Evidence reader is running; retry shortly.' }
if ($reader) { Unregister-ScheduledTask -TaskName $reader.TaskName -Confirm:$false }
if ($task) { Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false }
$worker = Join-Path (Split-Path -Parent $PSScriptRoot) 'support\GuardWorker.exe'
foreach ($scope in @('--incident','--strict')) {
    & $worker --tool filters remove $scope
    if($LASTEXITCODE){ throw "Could not remove product scope $scope. It is safe to retry." }
}
$root=Join-Path $env:ProgramFiles 'ClaudeSafeLauncher'
if ((Test-Path -LiteralPath $root) -and ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected installation folder link.' }
foreach($name in @('incident.lock','programs.txt','ClaudeNetworkProbe.exe','IncidentAction.exe','ProbeDropReader.exe','probe-drops.txt')){
    $file=Join-Path $root $name
    if(Test-Path -LiteralPath $file){ Remove-Item -LiteralPath $file }
}
Write-Host 'Claude guard firewall rules removed. Other firewall rules and network adapters were not changed.'
