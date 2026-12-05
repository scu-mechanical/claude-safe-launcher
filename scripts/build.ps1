[CmdletBinding()]
param([string]$Python = 'python', [string]$Dependencies, [string]$OutputDirectory,
      [ValidatePattern('^v\d+\.\d+\.\d+-preview$')][string]$Version = 'v0.1.4-preview')
$ErrorActionPreference = 'Stop'
$source = Split-Path -Parent $PSScriptRoot
if (!$OutputDirectory) { $OutputDirectory = Join-Path $source 'dist' }
$build = Join-Path $source '.build'
$native = Join-Path $build 'native'
$package = Join-Path $OutputDirectory 'ClaudeSafeLauncher'
$null = New-Item -ItemType Directory -Path $native,$OutputDirectory,$package -Force
$csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path -LiteralPath $csc)) { throw '.NET Framework x64 C# compiler not installed.' }
foreach ($name in @('ClaudeNetworkProbe','ProbeDropReader','IncidentAction','LauncherMaintenance')) {
    $inputs = @(Join-Path (Join-Path $source 'native') "$name.cs")
    $options = @('/target:winexe')
    if ($name -eq 'ClaudeNetworkProbe') { $options = @('/target:exe') }
    if ($name -eq 'IncidentAction') {
        $inputs += Join-Path (Join-Path $source 'native') 'SessionBroker.cs'
        $options += '/main:IncidentAction'
    }
    if ($name -eq 'LauncherMaintenance') {
        $inputs += @((Join-Path $source 'native\PortableCleanup.cs'), (Join-Path $source 'native\Ipv6Inventory.cs'))
        $options += @('/reference:Microsoft.CSharp.dll','/reference:System.Web.Extensions.dll')
    }
    & $csc /nologo /codepage:65001 /platform:x64 /optimize+ @options "/out:$native\$name.exe" @inputs
    if ($LASTEXITCODE) { throw "Could not compile $name." }
}
$hashes = @{}
Get-ChildItem -LiteralPath $native -Filter '*.exe' | ForEach-Object {
    $hashes[$_.Name] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
}
$manifest = Join-Path $native 'native-hashes.json'
$hashes | ConvertTo-Json | Set-Content -LiteralPath $manifest -Encoding ASCII
$dataArgs = @()
foreach ($name in @('ClaudeNetworkProbe.exe','IncidentAction.exe','ProbeDropReader.exe','LauncherMaintenance.exe','native-hashes.json')) {
    $dataArgs += @('--add-data', ((Join-Path $native $name) + ':.'))
}
$prefix = @('-m', 'PyInstaller')
if ($Dependencies) {
    $resolved = (Resolve-Path -LiteralPath $Dependencies).Path
    $prefix = @('-c', 'import sys; d=sys.argv.pop(1); sys.path.insert(0,d); import PyInstaller.__main__ as p; p.run(sys.argv[1:])', $resolved)
}
$entry = Join-Path $source 'app\entry.py'
$common = @('--noconfirm','--clean','--noupx','--onedir','--workpath',(Join-Path $build 'pyinstaller'),'--specpath',$build)
& $Python @prefix @common --distpath $OutputDirectory --windowed --name ClaudeSafeLauncher @dataArgs $entry
if ($LASTEXITCODE) { throw 'Desktop build failed.' }
& $Python @prefix @common --distpath $build --console --name GuardWorker $entry
if ($LASTEXITCODE) { throw 'Worker build failed.' }
$support = Join-Path $package 'support'
$null = New-Item -ItemType Directory -Path $support -Force
Get-ChildItem -LiteralPath (Join-Path $build 'GuardWorker') | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $support -Recurse -Force
}
foreach ($file in @('README.md','LICENSE')) {
    Copy-Item -LiteralPath (Join-Path $source $file) -Destination (Join-Path $package $file) -Force
}
$notices = Join-Path $package 'third-party-notices'
$null = New-Item -ItemType Directory -Path $notices -Force
$homeDir = & $Python -I -c 'import sys; print(sys.base_prefix)'
$pythonLicense = Join-Path $homeDir 'LICENSE.txt'
if (!(Test-Path -LiteralPath $pythonLicense)) { throw 'Python distribution license is missing.' }
Copy-Item -LiteralPath $pythonLicense -Destination (Join-Path $notices 'Python.txt') -Force
$tkVersion = & $Python -I -c "import tkinter; print(tkinter.Tcl().call('info','patchlevel'))"
if ($LASTEXITCODE -or $tkVersion -notmatch '^\d+\.\d+\.\d+$') { throw 'Could not identify the packaged Tcl version.' }
$tkLicense = Join-Path $homeDir 'tcl\tk8.6\license.terms'
if (Test-Path -LiteralPath $tkLicense) { Copy-Item -LiteralPath $tkLicense -Destination (Join-Path $notices 'Tk.txt') -Force }
$tclTag = 'core-' + ($tkVersion -replace '\.','-')
Invoke-WebRequest -UseBasicParsing -ErrorAction Stop -Uri "https://raw.githubusercontent.com/tcltk/tcl/$tclTag/license.terms" -OutFile (Join-Path $notices 'Tcl.txt')
$openssl = & $Python -I -c 'import ssl; print(ssl.OPENSSL_VERSION.split()[1])'
Invoke-WebRequest -UseBasicParsing -ErrorAction Stop -Uri "https://raw.githubusercontent.com/openssl/openssl/openssl-$openssl/LICENSE.txt" -OutFile (Join-Path $notices 'OpenSSL.txt')
$depDir = if ($Dependencies) { $resolved } else { & $Python -c 'import pathlib, PyInstaller; print(pathlib.Path(PyInstaller.__file__).parent.parent)' }
foreach ($pattern in @('pyinstaller-*.dist-info','pyinstaller_hooks_contrib-*.dist-info')) {
    $info = Get-ChildItem -LiteralPath $depDir -Directory -Filter $pattern | Select-Object -First 1
    if (!$info) { throw "Missing package license information for $pattern." }
    $licenses = @(Get-ChildItem -LiteralPath $info.FullName -Recurse -File |
        Where-Object { $_.Name -match '^(LICENSE|COPYING)' })
    if (!$licenses) { throw "No license files found in $($info.Name)." }
    foreach ($item in $licenses) { Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $notices ($info.Name + '-' + $item.Name)) -Force }
}
$packagePath = (Resolve-Path -LiteralPath $package).Path
$uninstallList = @('uninstall-files.txt')
$uninstallList += Get-ChildItem -LiteralPath $packagePath -Recurse -File |
    Where-Object Name -ne 'uninstall-files.txt' |
    ForEach-Object { $_.FullName.Substring($packagePath.Length + 1) }
$uninstallList | Set-Content -LiteralPath (Join-Path $packagePath 'uninstall-files.txt') -Encoding UTF8
$zip = Join-Path $OutputDirectory "ClaudeSafeLauncher-Windows-x64-$Version.zip"
Compress-Archive -LiteralPath $package -DestinationPath $zip -Force
$checksum = Get-FileHash -LiteralPath $zip -Algorithm SHA256
'{0}  {1}' -f $checksum.Hash.ToLowerInvariant(),(Split-Path -Leaf $zip) |
    Set-Content -LiteralPath (Join-Path $OutputDirectory 'SHA256SUMS.txt') -Encoding ASCII
Write-Output $zip
