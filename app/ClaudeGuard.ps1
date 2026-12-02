[CmdletBinding()]
param([ValidateSet('Inspect','FindProxy','StartSession')][string]$Mode = 'StartSession')
$ErrorActionPreference = 'Stop'
$worker = Join-Path (Split-Path -Parent $PSScriptRoot) 'support\GuardWorker.exe'
$config = Join-Path $env:LOCALAPPDATA 'ClaudeSafeLauncher\config.json'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
if ($Mode -eq 'FindProxy') {
    $paths = @(Get-Process -Name 'v2rayN' -ErrorAction SilentlyContinue |
        Where-Object Path | ForEach-Object { Join-Path (Split-Path -Parent $_.Path) 'binConfigs\config.json' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Sort-Object -Unique)
    if ($paths.Count -ne 1) { Write-Output 'No unique running v2rayN config was found. Choose binConfigs/config.json manually.'; exit 1 }
    Write-Output $paths[0]
    exit 0
}
function Get-ClaudeStartup {
    $base='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Claude_pzs8sxrjxfjjc'
    if(Test-Path -LiteralPath $base) {
        Get-ChildItem -LiteralPath $base -Recurse -ErrorAction SilentlyContinue | Where-Object PSChildName -eq 'ClaudeStartup' | ForEach-Object {
            $state=(Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).State
            if($state -in 2,4) { 'MSIX ClaudeStartup enabled' }
        }
    }
    foreach($path in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
        if(Test-Path -LiteralPath $path) { $reg=Get-Item -LiteralPath $path
            foreach($n in $reg.GetValueNames()){ if(($n+' '+$reg.GetValue($n)) -match '(?i)claude'){ 'Run entry: '+$n } }
        }
    }
    foreach($p in @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))){
        Get-ChildItem -LiteralPath $p -Filter '*claude*' -ErrorAction SilentlyContinue | ForEach-Object { 'Startup folder: '+$_.Name }
    }
}
. (Join-Path $PSScriptRoot 'ClaudePrograms.ps1')
$apps=Get-ClaudePrograms
$paths=@($apps.Paths)
if($Mode -eq 'Inspect'){
    $port=(Get-Content -LiteralPath $config -Encoding UTF8 -Raw | ConvertFrom-Json).upstream_port
    $probe=Join-Path $env:ProgramFiles 'ClaudeSafeLauncher\ClaudeNetworkProbe.exe'
    & $worker --tool filters inspect @paths $probe --strict --port $port
    exit $LASTEXITCODE
}
if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Launch Claude from a normal Windows session.' }
$env:CLAUDE_START_EVENTS='1'
if(@(Get-ClaudeStartup).Count) { Write-Output 'GUARD_AUTOSTART' }
$options = @()
foreach ($name in @('dns','ipv6','stun')) {
    if ($name -in ($env:CLAUDE_GUARD_SKIP -split ',')) { $options += @('--skip-check',$name) }
}
& $worker --tool guard --desktop $apps.Desktop --engines @paths @options
exit $LASTEXITCODE
