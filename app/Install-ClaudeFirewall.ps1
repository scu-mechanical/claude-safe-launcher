#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ClaudePrograms.ps1')
$apps = Get-ClaudePrograms
$cfg = Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA 'ClaudeSafeLauncher\config.json') -Encoding UTF8 -Raw | ConvertFrom-Json
$port = [int]$cfg.upstream_port
if ($port -notin (1..65535)) { throw 'Invalid proxy port.' }
$root = Join-Path $env:ProgramFiles 'ClaudeSafeLauncher'
$probe = Join-Path $root 'ClaudeNetworkProbe.exe'
$helper = Join-Path $root 'IncidentAction.exe'
$paths = @($apps.Paths) + @($probe)
$taskName = 'ClaudeSafeLauncher-Emergency'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$worker = Join-Path (Split-Path -Parent $PSScriptRoot) 'support\GuardWorker.exe'
$hashes = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'native-hashes.json') -Raw | ConvertFrom-Json
foreach ($item in @('ClaudeNetworkProbe.exe','IncidentAction.exe','ProbeDropReader.exe')) {
    if ((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $item)).Hash -ne $hashes.$item) { throw "Native payload checksum mismatch: $item" }
}
if (!(Test-Path -LiteralPath $worker -PathType Leaf)) { throw 'Missing bundled worker; extract the full ZIP.' }
$paths | ForEach-Object { Write-Host "TCP 127.0.0.1:$port only: $_" }
if (!$PSCmdlet.ShouldProcess($root, 'Install persistent application filters and fixed emergency task')) { return }
if (Get-Process -Name claude,claude-code -ErrorAction SilentlyContinue) { throw 'Save work and quit Claude before installing or resetting rules.' }
if ((Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State -eq 'Running') { throw 'Emergency task is still running.' }
foreach ($item in @($root,$probe,$helper,(Join-Path $root 'programs.txt'),(Join-Path $root 'incident.lock'))) {
    if ((Test-Path -LiteralPath $item) -and ((Get-Item -LiteralPath $item -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unexpected reparse point: $item" }
}
$null = New-Item -ItemType Directory -Path $root -Force
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)')
Set-Acl -LiteralPath $root -AclObject $acl
foreach ($bin in @('ClaudeNetworkProbe.exe','IncidentAction.exe')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $bin) -Destination (Join-Path $root $bin) -Force }
[IO.File]::WriteAllLines((Join-Path $root 'programs.txt'),[string[]]$paths,[Text.UTF8Encoding]::new($false))
$action = New-ScheduledTaskAction -Execute $helper -WorkingDirectory $root
$principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 1)
$null = Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$scheduler.GetFolder('\').GetTask($taskName).SetSecurityDescriptor("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$sid)",0)
& $worker --tool filters install @paths --strict --port $port --reader $sid
if ($LASTEXITCODE) { throw 'Strict filter installation failed.' }
& $worker --tool filters inspect @paths --strict --port $port
if ($LASTEXITCODE) { throw 'Filter read-back failed.' }
& $worker --tool filters remove --incident
if ($LASTEXITCODE) { throw 'Emergency latch reset failed.' }
$marker=Join-Path $root 'incident.lock'
if(Test-Path -LiteralPath $marker){ Remove-Item -LiteralPath $marker }
& (Join-Path $PSScriptRoot 'Install-ProbeEvidence.ps1')
Write-Host 'Strict filters installed. Start Claude with the normal-user secure launcher.'
